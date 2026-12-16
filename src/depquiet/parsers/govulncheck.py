"""Parse ``govulncheck -format json`` output into Vulnerability objects.

govulncheck (golang.org/x/vuln) prints a stream of JSON messages, one object
after another: a ``config``, ``progress`` lines, an ``osv`` entry per advisory
that touches a required module, and ``finding`` messages. A finding's ``trace``
says how far the vulnerable code reaches the program, by its first frame:

- a ``function``: a vulnerable symbol is called (source mode), or is in the
  binary (binary mode); the last frame is where the program's code calls it;
- a ``package`` only: a vulnerable package is imported;
- a ``module`` only: the module is required, no vulnerable package imported.

For one advisory and one module, govulncheck reports each level it reached,
so the deepest frame decides. What the absence of a deeper frame means depends
on the scan level in ``config``: at ``symbol`` (the default) a package finding
with no symbol finding means no call was found; at ``package`` calls were not
checked; at ``module`` neither imports nor calls were. Each finding records
only what its scan level can say: depquiet never reads "not checked" as "not
called". Go links statically and has no loading by name, so a module whose
packages nothing in the analyzed build imports is not in the program.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from depquiet.models import Severity, Vulnerability, short_title

_LEVELS = {"module": 0, "package": 1, "symbol": 2}
_REACH = {0: "required", 1: "imported", 2: "called"}
# Toolchain modules: the fix is a newer Go, not a dependency upgrade.
_GO_ITSELF = {"stdlib", "toolchain"}
_MAX_SYMBOLS = 5


def is_govulncheck(report: Any) -> bool:
    """A wrapped message stream, as ``cli`` reads it from stdin."""
    return isinstance(report, dict) and isinstance(report.get("govulncheck"), list)


def wrap_messages(messages: list[Any]) -> dict[str, Any] | None:
    """The stream as one report, or None if it is not govulncheck's."""
    if not messages or not all(isinstance(m, dict) for m in messages):
        return None
    keys = {"config", "progress", "osv", "finding", "SBOM"}
    if not all(m and set(m) <= keys for m in messages):
        return None
    if not any("config" in m or "finding" in m for m in messages):
        return None
    return {"govulncheck": messages}


def _frame_name(frame: dict[str, Any]) -> str:
    function = frame.get("function") or ""
    receiver = (frame.get("receiver") or "").lstrip("*")
    name = f"{receiver}.{function}" if receiver else function
    package = frame.get("package") or frame.get("module") or ""
    return f"{package}.{name}" if name else package


def _frame_place(frame: dict[str, Any]) -> str:
    position = frame.get("position") or {}
    filename, line = position.get("filename"), position.get("line")
    return f" ({filename}:{line})" if filename and line else ""


def _trace_text(trace: list[dict[str, Any]]) -> str:
    """``main.main (main.go:14) -> gjson.Result.Get``: caller first."""
    frames = [f for f in trace if isinstance(f, dict)]
    steps = [f"{_frame_name(f)}{_frame_place(f)}" for f in reversed(frames)]
    return " -> ".join(steps)


class _Hit:
    def __init__(self, module: str, version: str, fixed: str) -> None:
        self.module = module
        self.version = version
        self.fixed = fixed
        self.level = -1
        self.packages: list[str] = []
        self.symbols: list[str] = []
        self.trace = ""


class GovulncheckParser:
    """Parse ``govulncheck -format json ./...`` output."""

    name = "govulncheck"

    @staticmethod
    def detect(project: Path) -> bool:
        """govulncheck output is piped in with ``--stdin``, never detected."""
        return False

    @staticmethod
    def parse(report: dict[str, Any], project: Path) -> list[Vulnerability]:
        messages = [m for m in report.get("govulncheck", []) if isinstance(m, dict)]
        config: dict[str, Any] = {}
        entries: dict[str, dict[str, Any]] = {}
        hits: dict[tuple[str, str], _Hit] = {}
        for message in messages:
            if isinstance(message.get("config"), dict):
                config = message["config"]
            entry = message.get("osv")
            if isinstance(entry, dict) and entry.get("id"):
                entries[entry["id"]] = entry
            finding = message.get("finding")
            if not isinstance(finding, dict):
                continue
            trace = [f for f in finding.get("trace") or [] if isinstance(f, dict)]
            if not finding.get("osv") or not trace or not trace[0].get("module"):
                continue
            first = trace[0]
            key = (finding["osv"], first["module"])
            hit = hits.get(key)
            if hit is None:
                hit = hits[key] = _Hit(
                    first["module"], first.get("version", ""), finding.get("fixed_version", "")
                )
            level = 2 if first.get("function") else 1 if first.get("package") else 0
            package = first.get("package") or ""
            if package and package not in hit.packages:
                hit.packages.append(package)
            if level == 2:
                symbol = _frame_name(first)
                if symbol not in hit.symbols:
                    hit.symbols.append(symbol)
                if not hit.trace:
                    hit.trace = _trace_text(trace)
            hit.level = max(hit.level, level)

        # A report that names no scan level is read as package level: absent
        # symbol frames are then "not checked", never "nothing called".
        scan_level = _LEVELS.get(str(config.get("scan_level") or "package"), 0)
        binary = config.get("scan_mode") in ("binary", "extract")
        vulns: list[Vulnerability] = []
        for (osv_id, _module), hit in hits.items():
            entry = entries.get(osv_id, {})
            vulns.append(_vulnerability(osv_id, entry, hit, scan_level, binary))
        return vulns

    @classmethod
    def scan(cls, project: Path) -> list[Vulnerability]:
        """govulncheck must be piped via ``--stdin``; scan is a no-op."""
        return []


def _reach(hit: _Hit, scan_level: int, binary: bool) -> tuple[str, str]:
    """What govulncheck established for this module, in words."""
    packages = ", ".join(hit.packages)
    if hit.level == 2:
        symbols = ", ".join(hit.symbols[:_MAX_SYMBOLS])
        more = len(hit.symbols) - _MAX_SYMBOLS
        symbols += f" and {more} more" if more > 0 else ""
        if binary:
            return "called", f"govulncheck found vulnerable code in the binary: {symbols}."
        note = f"govulncheck found a call to vulnerable code: {symbols}."
        return "called", note + (f" Call path: {hit.trace}." if hit.trace else "")
    if hit.level == 1:
        if scan_level == 2 and binary:
            return "imported", (
                f"govulncheck: the binary contains the vulnerable package {packages} but "
                "none of its vulnerable functions. Kept for review."
            )
        if scan_level == 2:
            return "imported", (
                f"govulncheck: the program imports the vulnerable package {packages} but "
                "it found no call to its vulnerable functions. Calls through reflection, "
                "unsafe or linkname are outside its analysis, so this is kept for review."
            )
        where = "The binary contains" if binary else "The program imports"
        return "", (
            f"govulncheck (package level): {where} the vulnerable package {packages}; "
            "calls were not checked."
        )
    if scan_level >= 1 and binary:
        return "required", (
            "govulncheck: the binary includes the module but none of its vulnerable packages."
        )
    if scan_level >= 1:
        return "required", (
            "govulncheck: the module is required, but the analyzed packages import none of "
            "its vulnerable packages (for the packages, platform and build tags it analyzed)."
        )
    return "", "govulncheck (module level): the module is required; imports were not checked."


def _vulnerability(
    osv_id: str, entry: dict[str, Any], hit: _Hit, scan_level: int, binary: bool
) -> Vulnerability:
    reach, note = _reach(hit, scan_level, binary)
    symbols: list[str] = []
    for affected in entry.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        if (affected.get("package") or {}).get("name") != hit.module:
            continue
        imports = (affected.get("ecosystem_specific") or {}).get("imports") or []
        for item in imports:
            if isinstance(item, dict):
                symbols += [f"{item.get('path', '')}.{s}" for s in item.get("symbols") or []]
    text = entry.get("summary") or entry.get("details") or ""
    url = (entry.get("database_specific") or {}).get("url") or (
        f"https://pkg.go.dev/vuln/{osv_id}" if osv_id.startswith("GO-") else ""
    )
    fixed = hit.fixed
    if hit.module in _GO_ITSELF and fixed:
        note += f" The fix is Go {fixed.removeprefix('v').removeprefix('go')} or later."
    aliases = [a for a in entry.get("aliases") or [] if isinstance(a, str)]
    return Vulnerability(
        cve=osv_id,
        package=hit.module,
        version=hit.version,
        # The Go vulnerability database gives no severity.
        severity=Severity.MODERATE,
        severity_known=False,
        title=short_title(text) if text else osv_id,
        url=url,
        fix_version=fixed,
        vulnerable_functions=symbols,
        is_direct=True,
        aliases=aliases,
        reported_reach=reach,
        reported_reach_note=note,
    )
