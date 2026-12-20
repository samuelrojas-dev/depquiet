import io
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import twin_names

ADV = {
    "id": "GHSA-test",
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "@hapi/joi"},
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "16.0.0"}, {"last_affected": "17.1.1"}],
                }
            ],
        },
        {
            "package": {"ecosystem": "npm", "name": "joi"},
            "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "17.2.0"}, {"fixed": "17.13.6"}]}
            ],
        },
    ],
}


def releases(eco, name):
    if name == "@hapi/joi":
        return {v: (None, f"hapi/{v}") for v in ("16.0.0", "17.1.1")}
    return {v: (None, f"joi/{v}") for v in ("14.3.1", "17.1.1", "17.2.0", "17.13.6")}


def tgz(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo("package/" + name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_finds_the_release_one_name_leaves_out():
    gaps = twin_names.gaps(ADV, releases)
    assert [(g["left_out"], g["version"]) for g in gaps] == [("joi", "17.1.1")]


def test_same_code_ignores_the_manifest_and_one_renamed_file():
    code = {f"lib/f{i}.js": f"code {i}".encode() for i in range(20)}
    a = tgz({**code, "package.json": b'{"name":"@hapi/joi"}'})
    b = tgz({**code, "package.json": b'{"name":"joi"}', "lib/f0.js": b"banner joi"})
    got = twin_names.same_code(
        {"urls": ("a", "b"), "covered": "@hapi/joi", "left_out": "joi"}, fetch={"a": a, "b": b}.get
    )
    assert got["same"] and got["differ_count"] == 1


def test_different_packages_sharing_version_numbers_are_not_the_same_code():
    a = tgz({f"lib/a{i}.js": b"x" for i in range(10)})
    b = tgz({f"lib/b{i}.js": b"x" for i in range(10)})
    got = twin_names.same_code(
        {"urls": ("a", "b"), "covered": "x", "left_out": "y"}, fetch={"a": a, "b": b}.get
    )
    assert not got["same"]


def test_pypi_names_that_normalize_alike_are_one_project():
    assert twin_names.same_project("PyPI", "DIRAC", "dirac")
    assert not twin_names.same_project("npm", "joi", "@hapi/joi")
