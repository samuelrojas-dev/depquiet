import json
from datetime import date
from pathlib import Path

import pytest

from depquiet import services
from depquiet.cli import main

TODAY = date(2026, 12, 29)

# One line of a program for each way to call each service.
CALLS = {
    "Perspective API": [
        'URL = "https://commentanalyzer.googleapis.com/v1alpha1/comments:analyze"',
        'client = discovery.build("commentanalyzer", "v1alpha1", developerKey=key)',
        "const api = google.commentanalyzer({version: 'v1alpha1', auth: key})",
    ],
    "Custom Search JSON API": [
        'requests.get("https://www.googleapis.com/customsearch/v1", params=params)',
        'requests.get("https://customsearch.googleapis.com/customsearch/v1?q=" + q)',
        'service = build("customsearch", "v1", developerKey=key)',
        "const search = google.customsearch('v1')",
    ],
    "Content API for Shopping": [
        'URL = "https://shoppingcontent.googleapis.com/content/v2.1/products"',
        'URL = "https://www.googleapis.com/content/v2.1/" + merchant',
        "service = build('content', 'v2.1', credentials=credentials)",
        "const content = google.content('v2.1')",
    ],
    "GitHub Models": [
        'client = OpenAI(base_url="https://models.github.ai/inference", api_key=token)',
        'URL = "https://models.inference.ai.azure.com/chat/completions"',
    ],
    "Azure AD Graph": ['URL = "https://graph.windows.net/" + tenant + "/users"'],
    "Firebase Dynamic Links": [
        'URL = "https://firebasedynamiclinks.googleapis.com/v1/shortLinks?key=" + key',
        "domainUriPrefix: 'https://acmeapp.page.link',",
        "import links from '@react-native-firebase/dynamic-links'",
        "const settings = {url, handleCodeInApp: true, dynamicLinkDomain: domain}",
    ],
    "Bing Search APIs": [
        'URL = "https://api.bing.microsoft.com/v7.0/search"',
        'URL = "https://api.cognitive.microsoft.com/bing/v7.0/search"',
    ],
    "Office 365 connectors of Teams": [
        'HOOK = "https://acme.webhook.office.com/webhookb2/00000000"',
        'HOOK = "https://outlook.office.com/webhook/00000000"',
    ],
    "Assistants API": [
        'bot = client.beta.assistants.create(model="gpt-6-luna")',
        "const run = await openai.beta.threads.runs.create(thread.id, {})",
        'URL = "https://api.openai.com/v1/threads"',
        'headers = {"OpenAI-Beta": "assistants=v2"}',
    ],
    "prompts kept at OpenAI (/v1/prompts)": [
        'client.responses.create(prompt={"id": "pmpt_68a0b1c2d3e4f5a6b7c8d9e0"})  # openai',
    ],
    "Evals API": ["run = openai_client.evals.runs.create(eval_id, name='x')"],
    "Videos API": ["video = openai.videos.create(model='sora-2', prompt=text)"],
    "fine-tuning API": [
        "job = openai.fine_tuning.jobs.create(training_file=f, model=m)",
        "const job = await openai.fineTuning.jobs.create({training_file: f})",
    ],
    "beta of the Realtime API": [
        'connect("wss://api.openai.com/v1/realtime", headers={"OpenAI-Beta": "realtime=v1"})',
    ],
    "translation of audio (/v1/audio/translations)": [
        "text = openai.audio.translations.create(model='whisper-1', file=f)",
    ],
    "files.upload": [
        "slack.files_upload(channels='#builds', file='report.pdf')",
        "await slack.files.upload({channels: id, file: stream})",
        'URL = "https://slack.com/api/files.upload"',
    ],
    "search of issues of Jira Cloud (/rest/api/3/search)": [
        'URL = f"{base}/rest/api/3/search?jql={jql}"',
        "const url = base + '/rest/api/3/search'",
    ],
    "api-inference.huggingface.co": [
        'URL = "https://api-inference.huggingface.co/models/acme/zorbly"',
    ],
}


def read(tmp_path: Path, name: str, text: str, **options: object) -> services.Report:
    (tmp_path / name).write_text(text, encoding="utf-8")
    return services.read(tmp_path, today=TODAY, **options)  # type: ignore[arg-type]


def installed(site: Path, name: str, version: str, files: dict[str, str]) -> None:
    info = site / f"{name.replace('-', '_')}-{version}.dist-info"
    info.mkdir(parents=True)
    for file, text in files.items():
        path = site / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    rows = [*files, f"{info.name}/RECORD"]
    (info / "RECORD").write_text("".join(f"{row},,\n" for row in rows), encoding="utf-8")


def environment(project: Path) -> Path:
    (project / ".venv").mkdir()
    (project / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    site = project / ".venv" / "lib" / "python3.13" / "site-packages"
    site.mkdir(parents=True)
    return site


# ---------------------------------------------------------------------- the table


def test_there_is_a_call_here_for_every_service() -> None:
    assert set(CALLS) == {s.name for s in services.known()}


@pytest.mark.parametrize(
    ("name", "line"), [(name, line) for name, listed in CALLS.items() for line in listed]
)
def test_each_way_to_call_a_service_is_seen(tmp_path: Path, name: str, line: str) -> None:
    suffix = ".js" if line.startswith(("const ", "await ")) else ".py"
    report = read(tmp_path, f"app{suffix}", f"\n{line}\n")
    assert [(p.where, p.service.name) for p in report.calls] == [(f"app{suffix}:2", name)]
    assert not report.maybe


def test_each_service_has_a_page_and_lower_case_words() -> None:
    for service in services.known():
        assert service.source.startswith("https://")
        assert service.has
        assert all(word == word.lower() for word in service.has)
        assert not {name for name in service.clients if name != name.lower()}


# ------------------------------------------------------------------- what is not a call


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("app.py", '# URL = "https://api.bing.microsoft.com/v7.0/search"\n'),
        ("app.py", 'def f():\n    """Like https://api.bing.microsoft.com/v7.0 did."""\n'),
        ("app.py", 'URL = "https://notapi.bing.microsoft.com/v7.0/search"\n'),
        ("app.py", 'URL = f"{base}/rest/api/3/search/jql"\n'),
        ("app.py", "dbx.files_upload(data, '/report.pdf')\n"),
        ("app.py", "file = client.files.upload(file='report.pdf')\n"),
        ("app.py", "import slack\nslack.files_upload_v2(channel=c, file=f)\n"),
        ("app.py", "from openai.types.beta.threads import Run\n"),
        ("app.py", 'WATCHED = ["openai.resources.beta.threads.runs"]\n'),
        ("app.py", "client.videos.create(title='a talk')\n"),
        ("app.py", 'connect("wss://api.acme.example", headers={"OpenAI-Beta": "realtime=v1"})\n'),
        ("test_app.py", 'URL = "https://api.bing.microsoft.com/v7.0/search"\n'),
    ],
)
def test_this_is_not_a_call(tmp_path: Path, name: str, text: str) -> None:
    report = read(tmp_path, name, text)
    assert not report.calls
    assert not report.maybe


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("from openai import AzureOpenAI\nc.beta.threads.create()\n", "Assistants API"),
        (
            "import dropbox, slack\nx.files_upload(a, b)\n",
            "files.upload",
        ),
        (
            'URL = f"{base}/rest/api/2/search"\n',
            "search of issues of Jira Cloud (/rest/api/3/search)",
        ),
    ],
)
def test_it_says_when_it_cannot_tell(tmp_path: Path, text: str, name: str) -> None:
    report = read(tmp_path, "app.py", text)
    assert not report.calls
    assert [p.service.name for p in report.maybe] == [name]
    assert "I cannot tell, look at them" in "\n".join(services.lines(report))


def test_an_address_in_a_json_file_can_be_only_data(tmp_path: Path) -> None:
    line = '{"url": "https://api.bing.microsoft.com/v7.0"}'
    report = read(tmp_path, "addresses.json", line)
    assert (len(report.calls), len(report.maybe)) == (0, 1)
    assert len(read(tmp_path, "settings.yaml", line).calls) == 1


@pytest.mark.parametrize(
    ("name", "line"),
    [
        ("pubspec.yaml", "  firebase_dynamic_links: ^6.0.0"),
        ("main.dart", "final links = FirebaseDynamicLinks.instance;"),
        ("build.gradle", "    implementation 'com.google.firebase:firebase-dynamic-links'"),
        ("AndroidManifest.xml", '<data android:host="acme.page.link" android:scheme="https"/>'),
        ("Runner.entitlements", "<string>applinks:acme.page.link</string>"),
    ],
)
def test_it_reads_apps_of_phones(tmp_path: Path, name: str, line: str) -> None:
    report = read(tmp_path, name, f"{line}\n")
    assert [p.service.name for p in report.calls] == ["Firebase Dynamic Links"]


@pytest.mark.parametrize(
    ("name", "line"),
    [
        ("app.py", 'text = f"https://{domain}.page.link/?link={url}"'),
        ("app.js", "const url = `https://${name}.page.link/abcd`;"),
        ("app.py", 'make(domain="acme.page.link")'),
        ("app.ts", "const domain = 'acme.page.link';"),
        ("app.entitlements", "<string>applinks:*.page.link</string>"),
        ("app.html", '<a href="https://acme.page.link">'),
    ],
)
def test_the_links_of_firebase(tmp_path: Path, name: str, line: str) -> None:
    assert len(read(tmp_path, name, f"{line}\n").calls) == 1


@pytest.mark.parametrize(
    ("name", "line"),
    [
        ("app.py", "def links(self) -> Iterator[zorbly.page.Link]: ..."),
        ("app.py", "url = item.page.link"),
        ("app.js", "go(item.page.link); const a = {url: item.page.link, b: 1};"),
        ("app.js", "const a = `${item.page.link}`;"),
        ("app.vue", '<a :href="item.page.link">{{ item.page.link }}</a>'),
        ("app.vue", '<a v-bind:href="item.page.link">'),
        ("app.html", '<a [href]="item.page.link">'),
        ("app.html", '<a href="https://zorbly.dev/acme.page.link.html">'),
        ("app.js", "const a = 'zorbly.page.links';"),
    ],
)
def test_a_property_called_link_is_not_a_link_of_firebase(
    tmp_path: Path, name: str, line: str
) -> None:
    report = read(tmp_path, name, f"{line}\n")
    assert (report.calls, report.maybe) == ([], [])


@pytest.mark.parametrize(
    ("name", "line"),
    [("app.properties", "DOMAIN=acme.page.link"), ("app.yaml", "  domain: acme.page.link")],
)
def test_a_link_without_quotes_is_only_a_maybe(tmp_path: Path, name: str, line: str) -> None:
    report = read(tmp_path, name, f"{line}\n")
    assert (len(report.calls), len(report.maybe)) == (0, 1)


@pytest.mark.parametrize(
    "line",
    [
        'PAGE = "https://console.cloud.google.com/enable?apiid=customsearch.googleapis.com"',
        'NAMES = {"search": "customsearch.googleapis.com"}',
        'WRAPS = ["openai.resources.fine_tuning.jobs.jobs"]',
    ],
)
def test_the_name_of_a_service_is_not_a_call(tmp_path: Path, line: str) -> None:
    report = read(tmp_path, "app.py", f"{line}\n")
    assert (report.calls, report.maybe) == ([], [])


def test_workflows_of_github(tmp_path: Path) -> None:
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    text = """permissions:
  models: read
jobs:
  spam:
    steps:
      - uses: github/ai-moderator@0123456789abcdef0123456789abcdef01234567 # v1.1.4
"""
    (folder / "moderator.yml").write_text(text, encoding="utf-8")
    report = services.read(tmp_path, today=TODAY)
    where = ".github/workflows/moderator.yml"
    assert [(p.where, p.service.name) for p in report.calls] == [(f"{where}:6", "GitHub Models")]
    assert not report.maybe  # the same file, and it is sure already
    (folder / "other.yml").write_text("permissions:\n  models: read\n", encoding="utf-8")
    report = services.read(tmp_path, today=TODAY)
    assert [p.where for p in report.maybe] == [".github/workflows/other.yml:2"]
    assert "github/ai-moderator says that it detected no spam" in " ".join(
        " ".join(services.lines(report)).split()
    )


def test_a_program_that_tries_the_new_search_first_has_no_alert(tmp_path: Path) -> None:
    text = 'NEW = "/rest/api/3/search/jql"\nOLD = "/rest/api/2/search"\n'
    report = read(tmp_path, "app.py", text)
    assert not report.calls
    assert not report.maybe


# ---------------------------------------------------------------------------- the days


def test_the_days_decide(tmp_path: Path) -> None:
    text = (
        'A = "https://www.googleapis.com/customsearch/v1"\nB = "https://api.bing.microsoft.com"\n'
    )
    (tmp_path / "app.py").write_text(text, encoding="utf-8")

    def names(today: date, within: int) -> list[str]:
        report = services.read(tmp_path, today=today, within=within)
        return [p.service.name for p in report.calls]

    assert names(TODAY, 0) == ["Bing Search APIs"]
    assert names(TODAY, 3) == ["Custom Search JSON API", "Bing Search APIs"]
    assert names(TODAY, 2) == ["Bing Search APIs"]
    assert names(date(2027, 1, 1), 0) == ["Custom Search JSON API", "Bing Search APIs"]
    assert names(date(2025, 8, 10), 0) == []
    bing = next(s for s in services.known() if s.name == "Bing Search APIs")
    assert bing.when(date(2025, 8, 9)) == "goes on 11 August 2025, in 2 days"
    assert bing.when(date(2025, 8, 10)) == "goes on 11 August 2025, tomorrow"
    assert bing.when(date(2025, 8, 11)) == "off since 11 August 2025"


def test_what_goes_next_comes_first(tmp_path: Path) -> None:
    text = (
        'B = "https://api.bing.microsoft.com"\nA = "https://www.googleapis.com/customsearch/v1"\n'
    )
    said = "\n".join(services.lines(read(tmp_path, "app.py", text)))
    assert "Custom Search JSON API (Google), goes on 1 January 2027, in 3 days" in said
    assert "Bing Search APIs (Microsoft), off since 11 August 2025" in said
    assert said.index("Custom Search") < said.index("Bing Search APIs")
    assert "https://developers.google.com/custom-search/v1/overview" in said


# ------------------------------------------------------------------------ the packages

SEARCH = """import json

URL = "https://api.bing.microsoft.com/v7.0"


class ZorblySearch:
    pass
"""
LATE = """def __getattr__(name):
    from zorbly import search

    return getattr(search, name)
"""


def test_a_package_that_the_project_loads(tmp_path: Path) -> None:
    site = environment(tmp_path)
    installed(site, "zorbly", "1.2.0", {"zorbly/__init__.py": "", "zorbly/search.py": SEARCH})
    report = read(tmp_path, "app.py", "import zorbly.search\n")
    (one,) = report.inside
    assert (one.package, one.version, one.on, one.loaded) == ("zorbly", "1.2.0", "PyPI", True)
    assert one.places == ("zorbly/search.py:3",)
    assert not report.found  # a reminder: it does not change the exit code


def test_a_package_that_loads_its_parts_late(tmp_path: Path) -> None:
    site = environment(tmp_path)
    installed(site, "zorbly", "1.2.0", {"zorbly/__init__.py": LATE, "zorbly/search.py": SEARCH})
    report = read(tmp_path, "app.py", "\nfrom zorbly import ZorblySearch\n")
    (one,) = report.inside
    assert one.imports == "app.py:2 imports ZorblySearch"
    said = "\n".join(services.lines(report))
    assert "Your code uses it: app.py:2 imports ZorblySearch" in said


def test_a_line_of_a_package_that_may_go_elsewhere_is_not_listed(tmp_path: Path) -> None:
    site = environment(tmp_path)
    code = "from openai import AzureOpenAI\n\nrun = client.beta.threads.create()\n"
    installed(site, "zorbly", "1.2.0", {"zorbly/__init__.py": code})
    assert not read(tmp_path, "app.py", "import zorbly\n").inside


def test_a_part_that_the_project_does_not_load_is_only_counted(tmp_path: Path) -> None:
    site = environment(tmp_path)
    installed(site, "zorbly", "1.2.0", {"zorbly/__init__.py": "", "zorbly/search.py": SEARCH})
    report = read(tmp_path, "app.py", "import zorbly\n")
    assert [i.loaded for i in report.inside] == [False]
    said = "\n".join(services.lines(report))
    assert "zorbly/search.py" not in said
    assert "zorbly has code for one too" in said
    assert "zorbly/search.py:3" in "\n".join(services.lines(report, everything=True))


def test_a_package_of_npm(tmp_path: Path) -> None:
    folder = tmp_path / "node_modules" / "@acme" / "zorbly"
    folder.mkdir(parents=True)
    (folder / "package.json").write_text('{"name": "@acme/zorbly", "version": "2.0.0"}')
    code = 'fetch("https://commentanalyzer.googleapis.com/v1alpha1/comments:analyze")'
    (folder / "index.js").write_text(f"{code}\n")
    (folder / "index.d.ts").write_text(f"{code}\n")
    report = read(tmp_path, "app.js", "import '@acme/zorbly'\n")
    (one,) = report.inside
    assert (one.package, one.on, one.places, one.loaded) == (
        *("@acme/zorbly", "npm", ("index.js:1",)),
        None,
    )
    assert "@acme/zorbly 2.0.0  Perspective API (Google)" in "\n".join(services.lines(report))


def test_a_library_that_a_package_brings_inside_is_not_its_code(tmp_path: Path) -> None:
    site = environment(tmp_path)
    installed(site, "zorbly", "1.2.0", {"zorbly/_vendor/search.py": SEARCH})
    assert not read(tmp_path, "app.py", "import zorbly\n").inside


def test_the_library_of_a_service_is_not_news(tmp_path: Path) -> None:
    site = environment(tmp_path)
    code = 'URL = "https://slack.com/api/files.upload"\n'
    installed(site, "slack-sdk", "3.40.0", {"slack_sdk/__init__.py": code})
    report = read(tmp_path, "app.py", "import slack_sdk\n")
    assert report.packages == 1
    assert not report.inside


# ------------------------------------------------------------------------ the command


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    app = tmp_path / "app.py"
    app.write_text("print('hello')\n", encoding="utf-8")
    assert main(["services", str(tmp_path)]) == 0
    said = capsys.readouterr().out
    assert "I found no call to a service that shuts down before" in said
    assert "NOT CHECKED: your packages" in said

    app.write_text('URL = "https://api.bing.microsoft.com/v7.0"\n', encoding="utf-8")
    assert main(["services", str(tmp_path), "--json"]) == 1
    got = json.loads(capsys.readouterr().out)
    assert [c["where"] for c in got["calls"]] == ["app.py:1"]
    assert got["calls"][0]["off"] == "2025-08-11"
    assert main(["services", str(tmp_path), "--exclude", "app.py"]) == 0
    capsys.readouterr()

    assert main(["services", str(tmp_path / "nothing")]) == 2
    assert main(["services", str(tmp_path), "--env", str(tmp_path)]) == 2
    capsys.readouterr()
    assert main(["services", "--list"]) == 0
    listed = capsys.readouterr().out
    assert all(service.name in listed for service in services.known())
