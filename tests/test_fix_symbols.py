"""Function-level fix evidence: which functions a fix changes, and whether anything runs them.

The real case behind the design: requests' fix for CVE-2024-47081 changes
``utils.get_netrc_auth``. A project that calls ``requests.get`` reaches it
through ``api.request`` -> ``Session.request`` -> ``Session.prepare_request``;
a project that only imports ``requests.structures`` never does. Each test below
is a way a "not referenced" could be wrong, and must not be.
"""

from __future__ import annotations

import re
import textwrap

from depquiet.fixsymbols import Change, Index, diff_change, judge, read_module


def change(module: str, *functions: str, classes: tuple[str, ...] = ()) -> dict[str, Change]:
    return {module: Change(functions=set(functions), classes=set(classes))}


def readings(**modules: str) -> dict:
    out = {}
    for name, text in modules.items():
        dotted = name.replace("__", ".")
        package = dotted.endswith(".__init__") or "." not in dotted
        dotted = dotted.removesuffix(".__init__")
        out[dotted] = read_module(textwrap.dedent(text), dotted, package=package)
    return out


def run(fix: dict[str, Change], package: dict, project: str, *, others: dict | None = None):
    project_reading = read_module(textwrap.dedent(project), "")
    outside = [("app.py", project_reading), *((others or {}).items())]
    index = Index(package, {k: v for k, v in (others or {}).items()})
    return judge(fix, index, outside, loaded=set(package))


PKG = readings(
    pkg="""
    from .api import get
    from .models import Thing
    """,
    pkg__api="""
    from .sessions import Session

    def request(method, url):
        session = Session()
        return session.request(method, url)

    def get(url):
        return request("GET", url)
    """,
    pkg__sessions="""
    from .utils import get_netrc_auth

    class Session:
        def prepare_request(self, url):
            return get_netrc_auth(url)

        def request(self, method, url):
            return self.prepare_request(url)
    """,
    pkg__utils="""
    def get_netrc_auth(url):
        return None

    def check(version):
        major, minor, patch = version.split(".")
        return patch
    """,
    pkg__models="""
    class Thing:
        def __iter__(self):
            return iter([])

        @property
        def size(self):
            return 0
    """,
)


def test_a_call_chain_from_the_project_reaches_the_changed_function() -> None:
    found = run(change("pkg.utils", "get_netrc_auth"), PKG, "import pkg\npkg.get('u')\n")
    assert found.verdict == "referenced"
    assert found.where == "app.py:2"
    assert "uses get, which calls request in pkg.api" in found.detail
    assert "pkg.sessions.Session.prepare_request -> get_netrc_auth (name get_netrc_auth)" in (
        found.callers
    )


def test_importing_the_package_without_reaching_the_function_is_not_referenced() -> None:
    found = run(change("pkg.utils", "get_netrc_auth"), PKG, "from pkg.models import Thing\nThing\n")
    assert found.verdict == "not_referenced"
    assert "get_netrc_auth" in found.detail


def test_a_local_variable_does_not_stand_for_the_global_of_that_name() -> None:
    """requests.check_compatibility unpacks a local ``patch``; ``requests.patch`` is a function."""
    package = readings(
        pkg="""
        from .api import patch

        def check(version):
            major, minor, patch = version.split(".")
            return patch

        check("1.2.3")
        """,
        pkg__api="""
        def patch(url):
            return url
        """,
    )
    assert run(change("pkg.api", "patch"), package, "import pkg\n").verdict == "not_referenced"


def test_a_dict_get_elsewhere_is_not_a_call_to_a_changed_get_method() -> None:
    package = readings(
        pkg="""
        class Session:
            def get(self, url):
                return url
        """
    )
    other = readings(
        lib="""
    def lookup(d):
        return d.get("a")
    """
    )
    found = run(change("pkg", "Session.get"), package, "import lib\n", others=other)
    assert found.verdict == "not_referenced"
    # The project's own code counts with any object: it may hold a Session.
    assert run(change("pkg", "Session.get"), package, "x.get('a')\n").verdict == "referenced"


def test_a_changed_dunder_counts_wherever_its_class_is_used() -> None:
    found = run(change("pkg.models", "Thing.__iter__"), PKG, "import pkg\nlist(pkg.Thing())\n")
    assert found.verdict == "referenced"
    assert "Thing" in found.detail


def test_reading_a_changed_property_counts() -> None:
    found = run(change("pkg.models", "Thing.size"), PKG, "def f(t):\n    return t.size\n")
    assert found.verdict == "referenced"


def test_a_star_import_resolves() -> None:
    found = run(change("pkg.api", "get"), PKG, "from pkg.api import *\nget('u')\n")
    assert found.verdict == "referenced"


def test_a_project_subclass_calling_the_method_on_self_counts() -> None:
    project = """
    from pkg.sessions import Session

    class Mine(Session):
        def go(self):
            return self.prepare_request("u")
    """
    found = run(change("pkg.sessions", "Session.prepare_request"), PKG, project)
    assert found.verdict == "referenced"


def test_a_decorator_that_may_register_the_function_is_unknown() -> None:
    package = readings(
        pkg="""
        from .hooks import register

        @register
        def on_event(payload):
            return payload
        """,
        pkg__hooks="""
        def register(f):
            return f
        """,
    )
    found = run(change("pkg", "on_event"), package, "import pkg\n")
    assert found.verdict == "unknown"
    assert "decorator" in found.detail


def test_a_computed_lookup_is_unknown_only_when_what_it_finds_is_called() -> None:
    dispatch = readings(
        pkg="""
        class Handler:
            def on_quit(self):
                return 1

            def handle(self, name):
                return getattr(self, name)()
        """
    )
    assert run(change("pkg", "Handler.on_quit"), dispatch, "import pkg\n").verdict == "unknown"
    pickling = readings(
        pkg="""
        class Handler:
            names = ["a"]

            def on_quit(self):
                return 1

            def __getstate__(self):
                return {n: getattr(self, n, None) for n in self.names}
        """
    )
    assert run(change("pkg", "Handler.on_quit"), pickling, "import pkg\n").verdict == (
        "not_referenced"
    )


def test_a_prefix_lookup_reaches_methods_with_that_prefix() -> None:
    package = readings(
        pkg="""
        class Visitor:
            def visit_Call(self, node):
                return node

            def visit(self, node):
                return getattr(self, "visit_" + type(node).__name__)(node)
        """
    )
    assert run(change("pkg", "Visitor.visit_Call"), package, "import pkg\n").verdict == (
        "referenced"
    )
    # django.forms.widgets: getattr(self, "_" + name) names no method in particular.
    private = readings(
        pkg="""
        class Media:
            def _handle(self):
                return 1

            def get(self, name):
                return getattr(self, "_" + name)()
        """
    )
    assert run(change("pkg", "Media._handle"), private, "import pkg\n").verdict == "unknown"


def test_a_module_level_change_in_a_loaded_module_runs_at_import() -> None:
    fix = {"pkg.utils": Change(module_level=[3])}
    found = run(fix, PKG, "import pkg\n")
    assert found.verdict == "referenced"
    assert "imported" in found.detail


def test_code_the_installed_version_does_not_have_is_unknown() -> None:
    found = run(change("pkg.utils", "renamed_later"), PKG, "import pkg\n")
    assert found.verdict == "unknown"
    assert "the code moved" in found.detail


def test_a_string_naming_the_function_counts() -> None:
    found = run(change("pkg.utils", "get_netrc_auth"), PKG, 'HOOK = "pkg.utils:get_netrc_auth"\n')
    assert found.verdict == "referenced"


def test_the_diff_maps_lines_to_functions() -> None:
    old = textwrap.dedent(
        """
        import os

        LIMIT = 10

        def parse(data):
            # read it
            return data

        class Box:
            size = 1

            def open(self):
                return self.size
        """
    )
    new = textwrap.dedent(
        """
        import os
        import re

        LIMIT = 10

        def _check(data):
            return re.match("x", data)

        def parse(data):
            # read it, carefully
            _check(data)
            return data

        class Box:
            size = 1

            def open(self):
                return self.size
        """
    )
    found = diff_change(old, new)
    assert found.functions == {"parse"}  # _check is new: what calls it changed
    assert found.module_level == []  # an added import and a comment run nothing new
    moved = diff_change(old, old.replace("size = 1", "size = 2"))
    assert moved.classes == {"Box"}
    limit = diff_change(old, old.replace("LIMIT = 10", "LIMIT = 5"))
    assert limit.constants == {"LIMIT"} and not limit.module_level
    call = diff_change(old, old.replace("LIMIT = 10", "LIMIT = 10\nsetup()"))
    assert call.module_level  # a new call runs at import
    guarded = old + '\nif __name__ == "__main__":\n    parse(1)\n'
    assert not diff_change(guarded, guarded.replace("parse(1)", "parse(2)")).module_level


def test_reading_an_attribute_of_that_name_is_not_a_call() -> None:
    """requests' exceptions read ``response.request`` (data); ``Session.request`` is a method."""
    package = readings(
        pkg="""
        class Session:
            def request(self, url):
                return url

        class Error(Exception):
            def __init__(self, response):
                self.request = response.request
        """
    )
    found = run(change("pkg", "Session.request"), package, "import pkg\nraise pkg.Error(None)\n")
    assert found.verdict == "not_referenced"


VALUES = readings(
    pkg="""
    import re
    from .decoder import decode

    PATTERN = "[a-z]+"
    WORD = re.compile(PATTERN)

    def words(text):
        return WORD.findall(text)

    def unused():
        return 1
    """,
    pkg__decoder="""
    class Decoder:
        def __call__(self, data):
            return data

    decode = Decoder()

    class Fancy(Decoder):
        pass
    """,
)


def test_a_changed_constant_counts_where_it_is_used() -> None:
    """soupsieve's fixes change regex constants; compiling one at import is not using it."""
    fix = {"pkg": Change(constants={"PATTERN"})}
    assert run(fix, VALUES, "import pkg\npkg.words('a')\n").verdict == "referenced"
    assert run(fix, VALUES, "import pkg\npkg.unused()\n").verdict == "not_referenced"


def test_an_object_built_at_import_stands_for_its_class() -> None:
    """pyasn1: decode = Decoder() at import; Decoder.__call__ runs when decode is called."""
    fix = change("pkg.decoder", "Decoder.__call__")
    assert run(fix, VALUES, "from pkg import decode\ndecode(b'x')\n").verdict == "referenced"
    found = run(fix, VALUES, "import pkg\npkg.unused()\n")
    assert found.verdict == "not_referenced"  # built and subclassed at import, never called


def test_reading_metadata_of_a_function_is_not_a_call() -> None:
    """setuptools: setup.__doc__ = ... at import reads the function, calls nothing."""
    package = readings(
        pkg="""
        def setup(**attrs):
            return attrs

        setup.__doc__ = "Set up."
        """
    )
    assert run(change("pkg", "setup"), package, "import pkg\n").verdict == "not_referenced"


HOLDERS = readings(
    pkg="""
    from .codec import decode, save, read

    def unused():
        return 1
    """,
    pkg__codec="""
    from .registry import register_save, deprecated

    class Single:
        def __call__(self, data):
            return data

    class Decoder:
        def __init__(self):
            self.single = Single()

        def __call__(self, data):
            return self.single(data)

    decode = Decoder()

    def save(image):
        return image

    register_save("AVIF", save)

    def _read(path):
        return path

    read = deprecated(_read)
    """,
    pkg__registry="""
    def register_save(name, func):
        return func

    def deprecated(func):
        return func
    """,
)


def test_an_object_kept_by_a_constructor_is_not_a_call() -> None:
    """pyasn1: Decoder.__init__ keeps a SingleItemDecoder; its __call__ changed."""
    fix = change("pkg.codec", "Single.__call__")
    assert run(fix, HOLDERS, "import pkg\npkg.unused()\n").verdict == "not_referenced"
    assert run(fix, HOLDERS, "from pkg import decode\ndecode(b'x')\n").verdict == "referenced"


def test_a_function_registered_at_import_is_unknown() -> None:
    """Pillow: Image.register_save("AVIF", _save) runs when an AVIF is saved."""
    found = run(change("pkg.codec", "save"), HOLDERS, "import pkg\npkg.unused()\n")
    assert found.verdict == "unknown"
    assert "registers save" in found.detail
    assert run(change("pkg.codec", "save"), HOLDERS, "import pkg\npkg.save(1)\n").verdict == (
        "referenced"
    )


def test_a_function_wrapped_at_import_counts_where_the_wrapper_is_used() -> None:
    """setuptools: read_configuration = _deprecation_notice(...) wraps, calls nothing."""
    fix = change("pkg.codec", "_read")
    assert run(fix, HOLDERS, "import pkg\npkg.unused()\n").verdict == "not_referenced"
    assert run(fix, HOLDERS, "import pkg\npkg.read('p')\n").verdict == "referenced"


def test_a_method_of_an_outside_module_is_not_a_changed_method() -> None:
    """Pillow: re.compile() at import is not FontFile.compile; subprocess.run() not Loop.run."""
    package = readings(
        pkg="""
        import re

        PATTERN = re.compile("x")

        class FontFile:
            def compile(self):
                return 1

        class Loop:
            def run(self):
                return 1
        """
    )
    fix = change("pkg", "FontFile.compile", "Loop.run")
    project = "import subprocess\nimport pkg\nsubprocess.run(['ls'])\n"
    assert run(fix, package, project).verdict == "not_referenced"
    # An object kept in a module-level name has an unknown type: its calls count.
    kept = "import pkg\nLOOP = pkg.Loop\nloop = LOOP()\nloop.run()\n"
    assert run(fix, package, kept).verdict == "referenced"


def test_the_ceiling_drops_untyped_matches_and_dynamic_lookups() -> None:
    """Measurement only (the benchmark): the best a type-aware analysis could say."""
    package = readings(
        pkg="""
        class Runner:
            def run(self):
                return 1
        """
    )
    project = "import pkg\n\ndef main(job):\n    return job.run()\n"
    fix = change("pkg", "Runner.run")
    assert run(fix, package, project).verdict == "referenced"  # job may be a Runner
    outside = [("app.py", read_module(project, ""))]
    typed = judge(fix, Index(package, {}), outside, set(package), assume=frozenset({"typed"}))
    assert typed.verdict == "not_referenced"
    dispatch = readings(
        pkg="""
        class Handler:
            def on_quit(self):
                return 1

            def handle(self, name):
                return getattr(self, name)()
        """
    )
    fix = change("pkg", "Handler.on_quit")
    assert run(fix, dispatch, "import pkg\n").verdict == "unknown"
    both = frozenset({"typed", "static"})
    assert judge(fix, Index(dispatch, {}), [], set(dispatch), assume=both).verdict == (
        "not_referenced"
    )


def test_modules_are_parsed_only_when_their_words_matter() -> None:
    from depquiet.fixsymbols import Lazy, Pending

    parsed: list[str] = []
    texts = {
        "other.util": "import pkg\n\ndef go(r):\n    return r.read()\n",
        "other.noise": "def unrelated():\n    return 1\n",
    }

    def load(name: str):
        parsed.append(name)
        return read_module(texts[name], name)

    outside = [
        (
            name,
            Pending(lambda t=text: frozenset(re.findall(r"\w+", t)), lambda n=name: load(n)),
        )
        for name, text in texts.items()
    ]
    package = readings(pkg="class Stream:\n    def read(self):\n        return 1\n")
    found = judge(
        change("pkg", "Stream.read"), Index(package, Lazy(texts, load)), outside, set(package)
    )
    assert found.verdict == "referenced"
    assert "other.noise" not in parsed
