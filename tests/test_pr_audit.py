import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import pr_audit


def entry(*events, name="signalk-server"):
    return {
        "package": {"ecosystem": "npm", "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": [dict([e]) for e in events]}],
    }


NEW = entry(("introduced", "0"), ("fixed", "2.19.0-beta.5"))
OLD = entry(("introduced", "0"), ("fixed", "2.9.0"))
RECORD = {
    "id": "GHSA-test",
    "status": "open",
    "path": "x.json",
    "correction": pr_audit.PULL + "1",
    "affected": [NEW],
}


def test_a_pull_request_that_matches_is_not_reported():
    assert pr_audit.audit([RECORD], lambda n, p: {"affected": [NEW]}) == []


def test_the_old_range_left_next_to_the_new_one_is_reported():
    (found,) = pr_audit.audit([RECORD], lambda n, p: {"affected": [OLD, NEW]})
    assert found["only_in_pr"] == pr_audit.rows([OLD])
    assert found["only_in_record"] == []


def test_a_repeated_row_is_reported():
    (found,) = pr_audit.audit([RECORD], lambda n, p: {"affected": [NEW, NEW]})
    assert found["only_in_pr"] == pr_audit.rows([NEW])


def test_an_unreadable_pull_request_is_reported_not_skipped():
    assert pr_audit.audit([RECORD], lambda n, p: None) == [
        {"id": "GHSA-test", "pr": "1", "unread": True}
    ]


def test_merged_corrections_are_not_read():
    def read(n, p):
        raise AssertionError("read a merged correction")

    assert pr_audit.audit([{**RECORD, "status": "merged"}], read) == []


def test_a_dropped_or_shortened_cvss_vector_is_named():
    v3, v4 = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N"
    now = {"severity": [{"score": v3 + "/E:H"}, {"score": v4}]}
    assert pr_audit.lost_severity({"severity": [{"score": v3}]}, now) == [v3 + "/E:H", v4]
    assert pr_audit.lost_severity(now, now) == []


def test_reading_all_files_leaves_out_the_ones_that_do_not_exist(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)

    git("init", "-q")
    where = tmp_path / "advisories" / "github-reviewed"
    where.mkdir(parents=True)
    (where / "a.json").write_text('{"id": "A", "note": "ñ"}', encoding="utf-8")
    (where / "b.json").write_text('{"id": "B"}\n')
    git("add", ".")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x")
    for n in "123":
        git("update-ref", f"refs/pr-audit/{n}", "HEAD")
    got = pr_audit.read_all(tmp_path, [("1", "a.json"), ("2", "none.json"), ("3", "b.json")])
    assert {n: a["id"] for n, a in got.items()} == {"1": "A", "3": "B"}
