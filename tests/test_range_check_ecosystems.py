"""The Maven study's reading of a POM's <scm> block (benchmarks/range_check/ecosystems.py)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

STUDY = Path(__file__).resolve().parents[1] / "benchmarks" / "range_check"


@pytest.fixture(scope="module")
def eco():
    sys.path.insert(0, str(STUDY))
    try:
        spec = importlib.util.spec_from_file_location(
            "range_check_ecosystems", STUDY / "ecosystems.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(STUDY))


@pytest.mark.parametrize(
    ("scm", "repo"),
    [
        ("<url>https://github.com/apache/dolphinscheduler</url>", "apache/dolphinscheduler"),
        (
            "<connection>scm:git:git@github.com:eclipse-ee4j/el-ri.git</connection>",
            "eclipse-ee4j/el-ri",
        ),
        (
            "<connection>scm:git:https://gitbox.apache.org/repos/asf/linkis.git</connection>",
            "apache/linkis",
        ),
        (
            "<url>https://gitbox.apache.org/repos/asf?p=commons-text.git;a=summary</url>",
            "apache/commons-text",
        ),
        (
            "<connection>scm:git:http://git-wip-us.apache.org/repos/asf/struts.git</connection>",
            "apache/struts",
        ),
        ("<url>http://svn.apache.org/viewvc/commons/proper/text/trunk</url>", ""),
        ("", ""),
    ],
)
def test_scm_names_the_github_repository(eco, scm, repo) -> None:
    assert eco._scm_repository(scm) == repo


PLUGIN_POM = """<project>
  <parent><groupId>org.jenkins-ci.plugins</groupId><artifactId>plugin</artifactId>
    <version>4.80</version></parent>
  <artifactId>script-security</artifactId>
  <properties>
    <gitHubRepo>jenkinsci/${project.artifactId}-plugin</gitHubRepo>
  </properties>
  <scm><connection>scm:git:https://github.com/${gitHubRepo}.git</connection></scm>
</project>"""

PARENT_POM = """<project><artifactId>pom</artifactId>
  <scm><url>https://github.com/example/${project.artifactId}</url></scm></project>"""


def _maven(eco, monkeypatch, poms):
    """A Maven source whose downloads come from ``poms`` (url suffix -> text)."""

    def fake_get(url, raw=False):
        if url.endswith("maven-metadata.xml"):
            return b"<metadata><release>1.0</release></metadata>"
        for suffix, text in poms.items():
            if url.endswith(suffix):
                return text.encode()
        return None

    monkeypatch.setattr(eco, "_get", fake_get)
    return eco.Maven(Path("."))


def test_scm_fills_properties_from_the_pom(eco, monkeypatch):
    maven = _maven(eco, monkeypatch, {"script-security-1.0.pom": PLUGIN_POM})
    assert maven.scm("org.jenkins-ci.plugins:script-security") == "jenkinsci/script-security-plugin"


def test_project_artifact_id_in_a_parent_names_the_child(eco, monkeypatch):
    child = "<project><parent><groupId>g</groupId><artifactId>pom</artifactId>"
    child += "<version>2</version></parent><artifactId>widget</artifactId></project>"
    maven = _maven(eco, monkeypatch, {"widget-1.0.pom": child, "pom-2.pom": PARENT_POM})
    assert maven.scm("g:widget") == "example/widget"


@pytest.mark.parametrize(
    ("pom", "why"),
    [
        ("<project><artifactId>a</artifactId></project>", "no <scm>"),
        ("<project><scm><url>https://svn.example.org/a</url></scm></project>", "not on GitHub"),
        (
            "<project><scm><url>https://github.com/${nowhere}</url></scm></project>",
            "unresolved ${...}",
        ),
    ],
)
def test_the_reason_a_pom_names_no_github_repository_is_kept(eco, monkeypatch, pom, why):
    maven = _maven(eco, monkeypatch, {"a-1.0.pom": pom})
    assert maven.scm("g:a") == ""
    assert maven.why["g:a"] == why


def test_why_skipped_counts_categories_and_pairs(eco):
    rows = [
        dict(pom="no <scm>", fix_repository="apache/tomcat"),
        dict(pom="no <scm>", fix_repository="apache/tomcat"),
        dict(pom="jenkinsci/jenkins", fix_repository="jenkinsci/other-plugin"),
    ]
    text = eco.why_skipped(rows)
    assert "    2 no <scm>" in text
    assert "    1 another GitHub repository" in text
    assert "    2 no <scm> -> apache/tomcat" in text


def test_a_childs_scm_uses_a_property_its_parent_defines(eco, monkeypatch):
    child = "<project><parent><groupId>g</groupId><artifactId>plugin</artifactId>"
    child += "<version>2</version></parent><artifactId>git-client</artifactId>"
    child += "<scm><url>https://github.com/${gitHubRepo}</url></scm></project>"
    parent = "<project><artifactId>plugin</artifactId><properties>"
    parent += "<gitHubRepo>jenkinsci/${project.artifactId}-plugin</gitHubRepo></properties>"
    parent += "<scm><url>https://github.com/jenkinsci/plugin-pom</url></scm></project>"
    maven = _maven(eco, monkeypatch, {"git-client-1.0.pom": child, "plugin-2.pom": parent})
    assert maven.scm("g:git-client") == "jenkinsci/git-client-plugin"


@pytest.mark.parametrize(
    ("package", "pom", "fix", "same"),
    [
        ("org.apache.tomcat.embed:tomcat-embed-core", "<project/>", ("apache", "tomcat"), True),
        ("org.apache.camel:camel-core", "<project/>", ("apache", "camel"), True),
        ("org.apache.camel:camel-core", "<project/>", ("apache", "tomcat"), False),
        ("org.example.camel:camel-core", "<project/>", ("apache", "camel"), False),
        (
            "org.apache.camel:camel-core",
            "<project><scm><url>https://github.com/other/camel</url></scm></project>",
            ("apache", "camel"),
            False,
        ),
    ],
)
def test_apache_poms_without_scm_name_the_project_by_group_id(
    eco, monkeypatch, package, pom, fix, same
):
    artifact = package.partition(":")[2]
    monkeypatch.setattr(eco, "_MAVEN", _maven(eco, monkeypatch, {f"{artifact}-1.0.pom": pom}))
    commit = type("Commit", (), {"owner": fix[0], "repo": fix[1]})()
    assert eco.same_project("Maven", package, commit) is same


def test_a_package_central_lacks_is_read_from_the_jenkins_repository(eco, monkeypatch):
    jenkins = "https://repo.jenkins-ci.org/releases/org/jenkins-ci/main/jenkins-core"
    meta = b"<metadata><release>2.2</release><versions><version>2.1</version>"
    meta += b"<version>2.2</version></versions></metadata>"
    pom = "<project><scm><url>https://github.com/jenkinsci/jenkins</url></scm></project>"
    asked = []

    def fake_get(url, raw=False):
        asked.append(url)
        if url == f"{jenkins}/maven-metadata.xml":
            return meta
        if url == f"{jenkins}/2.2/jenkins-core-2.2.pom":
            return pom.encode()
        return None

    days = {
        f"{jenkins}/2.1/jenkins-core-2.1.pom": "2020-01-02",
        f"{jenkins}/2.2/jenkins-core-2.2.pom": "",
    }
    monkeypatch.setattr(eco, "_get", fake_get)
    monkeypatch.setattr(eco, "_modified", days.__getitem__)
    maven = eco.Maven(Path("."))
    package = "org.jenkins-ci.main:jenkins-core"
    assert maven.scm(package) == "jenkinsci/jenkins"
    assert asked[0].startswith(eco.Maven.BASE)  # Central is asked first
    # A version with no Last-Modified day is left out rather than guessed.
    assert maven.released(package, None) == {"2.1": "2020-01-02"}
    assert maven._path(package) == jenkins


def test_packagist_tags_count_only_when_packagist_lists_them(eco, monkeypatch, tmp_path):
    tags = "".join(
        f"{i}\trefs/tags/{t}\n" for i, t in enumerate(["4.4.01", "4.5.00", "4.5.07", "4.6.00"])
    )
    listed = {"packages": {"nukeviet/nukeviet": [{"version": "4.6.00"}, {"version": "4.4.01"}]}}
    monkeypatch.setattr(eco, "_get", lambda url, raw=False: listed)
    source = eco.GitTags(tmp_path, "Packagist")
    monkeypatch.setattr(
        source, "_git", lambda repo, *args, **kw: SimpleNamespace(stdout=tags, returncode=0)
    )
    commit = SimpleNamespace(owner="nukeviet", repo="nukeviet")
    assert set(source.released("nukeviet/nukeviet", commit)) == {"4.4.01", "4.6.00"}


def _parent(group, artifact, version="1.0"):
    return (
        f"<parent><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
        f"<version>{version}</version></parent>"
    )


def test_scm_with_attributes_is_read(eco, monkeypatch):
    core = f"<project>{_parent('org.jenkins-ci.main', 'jenkins-parent')}</project>"
    parent = (
        '<project><scm child.scm.url.inherit.append.path="false">'
        "<connection>scm:git:https://github.com/jenkinsci/jenkins.git</connection></scm></project>"
    )
    maven = _maven(
        eco, monkeypatch, {"jenkins-core-1.0.pom": core, "jenkins-parent-1.0.pom": parent}
    )
    assert maven.scm("org.jenkins-ci.main:jenkins-core") == "jenkinsci/jenkins"


def test_scm_filled_five_parents_up(eco, monkeypatch):
    # XWiki: the module's <scm> comes from xwiki-platform, the owner from xwiki-commons.
    url = "<url>https://github.com/${xwiki.github.owner}/${xwiki.github.repository}/tree/master/</url>"
    g = "org.xwiki.platform"
    poms = {
        "xwiki-platform-oldcore-1.0.pom": f"<project>{_parent(g, 'xwiki-platform-core')}</project>",
        "xwiki-platform-core-1.0.pom": f"<project>{_parent(g, 'xwiki-platform')}</project>",
        "xwiki-platform-1.0.pom": f"<project>{_parent('org.xwiki.commons', 'xwiki-commons-pom')}"
        f"<properties><xwiki.github.repository>xwiki-platform</xwiki.github.repository></properties>"
        f"<scm>{url}</scm></project>",
        "xwiki-commons-pom-1.0.pom": (
            f"<project>{_parent('org.xwiki.commons', 'xwiki-commons')}</project>"
        ),
        "xwiki-commons-1.0.pom": "<project><properties>"
        "<xwiki.github.owner>xwiki</xwiki.github.owner>"
        "<xwiki.github.repository>xwiki-commons</xwiki.github.repository></properties>"
        f"<scm>{url}</scm></project>",
    }
    maven = _maven(eco, monkeypatch, poms)
    assert maven.scm(f"{g}:xwiki-platform-oldcore") == "xwiki/xwiki-platform"


@pytest.mark.parametrize(
    ("tag", "normalized"),
    [
        ("v1.2.3", "1.2.3"),
        ("1.2.3.0", "1.2.3"),
        ("1.2", "1.2.0"),
        ("1.02.0.4", "1.2.0.4"),
        ("2.0.0-RC.1+build", "2.0.0-rc.1"),
    ],
)
def test_nuget_version_is_normalized_as_nuget_org_lists_it(eco, tag, normalized):
    assert eco.nuget_version(tag) == normalized


@pytest.mark.parametrize(
    ("package", "repo", "same"),
    [
        ("Newtonsoft.Json", "JamesNK/Newtonsoft.Json", True),
        ("Umbraco.Cms.Core", "umbraco/Umbraco-CMS", True),
        ("Microsoft.AspNetCore.Http", "dotnet/aspnetcore", True),
        ("Microsoft.Data.SqlClient", "dotnet/SqlClient", True),
        ("Newtonsoft.Json", "dotnet/runtime", False),
        ("Umbraco.Cms.Core", "umbraco/Umbraco.Forms", False),
        ("SixLabors.ImageSharp", "SixLabors/ImageSharp", True),
        ("Duende.IdentityServer", "DuendeSoftware/IdentityServer", False),
        ("Magick.NET-Q16-AnyCPU", "ImageMagick/ImageMagick", False),
        ("Microsoft.Identity.Web", "microsoft/vscode", False),
    ],
)
def test_nuget_package_and_fix_repository(eco, package, repo, same):
    owner, name = repo.split("/")
    assert eco.same_project("NuGet", package, SimpleNamespace(owner=owner, repo=name)) is same


def test_nuget_tags_count_only_when_nuget_org_lists_them(eco, monkeypatch, tmp_path):
    tags = "".join(f"{i}\trefs/tags/{t}\n" for i, t in enumerate(["v1.0.0", "v1.1.0", "2.0.0.0"]))
    monkeypatch.setattr(eco, "_get", lambda url, raw=False: {"versions": ["1.0.0", "2.0.0"]})
    source = eco.GitTags(tmp_path, "NuGet")
    monkeypatch.setattr(
        source, "_git", lambda repo, *args, **kw: SimpleNamespace(stdout=tags, returncode=0)
    )
    commit = SimpleNamespace(owner="JamesNK", repo="Newtonsoft.Json")
    assert set(source.released("Newtonsoft.Json", commit)) == {"1.0.0", "2.0.0"}
