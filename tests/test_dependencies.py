import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import fakes
import pytest

from leaktrail.cli import main
from leaktrail.dependencies import osv, versions
from leaktrail.dependencies.files import Dependencies, Package, add, is_dependency_file
from leaktrail.findings import Vulnerability
from leaktrail.reports import html, terminal
from leaktrail.scanner import scan
from sample_repo import SampleRepo


def read(path, text, others=()):
    found = Dependencies()
    add(found, path, text, others)
    packages = {
        (p.ecosystem, p.name, p.version, all(paths.values()))
        for p, paths in found.packages.items()
    }
    return packages, found.unpinned, found.unreadable


# path, text, {(ecosystem, name, version, only for development)}, without exact version
FILES = {
    "npm": ("app/package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "own", "version": "1.0.0"},
        "packages/part": {"version": "1.0.0"},
        "node_modules/part": {"link": True, "resolved": "packages/part"},
        "node_modules/a": {"version": "1.2.3"},
        "node_modules/a/node_modules/@scope/b": {"version": "2.0.0-rc.1", "dev": True},
        "node_modules/alias": {"name": "real", "version": "3.0.0"},
    }}), {("npm", "a", "1.2.3", False), ("npm", "@scope/b", "2.0.0-rc.1", True),
          ("npm", "real", "3.0.0", False)}, 0),
    "old npm": ("package-lock.json", json.dumps({"dependencies": {
        "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0", "dev": True}}},
        "alias": {"version": "npm:@x/real@3.0.0"},
        "code": {"version": "git+https://user:password-1@example.com/x.git#1"},
    }}), {("npm", "a", "1.0.0", False), ("npm", "b", "2.0.0", True),
          ("npm", "@x/real", "3.0.0", False)}, 1),
    "yarn": ("yarn.lock", '''# yarn lockfile v1

"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.2.0"
  dependencies:
    version "9.9.9"

left-pad@1.x:
  version "1.3.0"
''', {("npm", "@babel/core", "7.2.0", False), ("npm", "left-pad", "1.3.0", False)}, 0),
    "new yarn": ("yarn.lock", '''__metadata:
  version: 8

"alias@npm:@x/real@^1.0.0, alias@npm:@x/real@^1.1.0":
  version: 1.4.0

"own@workspace:.":
  version: 0.0.0-use.local

"react@npm:^18.0.0":
  version: 18.2.0
''', {("npm", "@x/real", "1.4.0", False), ("npm", "react", "18.2.0", False)}, 0),
    "pnpm": ("pnpm-lock.yaml", '''lockfileVersion: '9.0'
importers:
  a@9.9.9:
packages:

  '@babel/core@7.0.0':
    resolution: {integrity: sha512-x}

  react-dom@18.2.0(react@18.2.0):
    resolution: {}

  /@old/name/1.2.3_react@17.0.0:
    dev: true

  /older/2.0.0:
snapshots:
  b@8.8.8:
''', {("npm", "@babel/core", "7.0.0", False), ("npm", "react-dom", "18.2.0", False),
      ("npm", "@old/name", "1.2.3", False), ("npm", "older", "2.0.0", False)}, 0),
    "package.json": ("package.json", json.dumps({
        "dependencies": {"a": "1.2.3", "b": "^1.0.0", "own": "workspace:*"},
        "devDependencies": {"c": "=2.0.0"},
    }), {("npm", "a", "1.2.3", False), ("npm", "c", "2.0.0", True)}, 1),
    "composer": ("composer.lock", json.dumps({
        "packages": [{"name": "Guzzle/Guzzle", "version": "v6.5.0"},
                     {"name": "x/branch", "version": "dev-main"}],
        "packages-dev": [{"name": "x/tests", "version": "1.0"}],
    }), {("Packagist", "guzzle/guzzle", "v6.5.0", False),
         ("Packagist", "x/tests", "1.0", True)}, 1),
    "composer.json": ("composer.json", json.dumps({
        "require": {"php": ">=8", "ext-json": "*", "x/y": "^2.0"}, "require-dev": [],
    }), set(), 1),
    "installed.json": ("lib/vendor/composer/installed.json", json.dumps({
        "packages": [{"name": "x/y", "version": "1.0"}, {"name": "x/z", "version": "2.0"}],
        "dev-package-names": ["x/z"],
    }), {("Packagist", "x/y", "1.0", False), ("Packagist", "x/z", "2.0", True)}, 0),
    "requirements": ("requirements-dev.txt", """\
# comment
-r other.txt
Flask_Login[extra] == 0.6.2 ; python_version > "3"
django==4.2.1  # why
jinja2>=2.0
ranged==1.0,<2
wild==1.*
https://user:password-1@example.com/x.zip
""", {("PyPI", "flask-login", "0.6.2", False), ("PyPI", "django", "4.2.1", False)}, 4),
    "poetry": ("poetry.lock", '''
[[package]]
name = "Jinja2"
version = "3.0.0"
[[package]]
name = "from-git"
version = "1.0"
[package.source]
type = "git"
''', {("PyPI", "jinja2", "3.0.0", False)}, 0),
    "uv": ("uv.lock", '''
[[package]]
name = "own"
version = "0.1.0"
source = { editable = "." }
[[package]]
name = "flask"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
''', {("PyPI", "flask", "2.0.0", False)}, 0),
    "pipenv": ("Pipfile.lock", json.dumps({
        "default": {"a": {"version": "==1.0"}}, "develop": {"b": {"version": "==2.0"}},
    }), {("PyPI", "a", "1.0", False), ("PyPI", "b", "2.0", True)}, 0),
    "pyproject": ("pyproject.toml", '[project]\ndependencies = ["a==1.0", "b>2"]\n',
                  {("PyPI", "a", "1.0", False)}, 1),
    "go": ("go.mod", '''module example.com/own
go 1.22
require example.com/one v1.0.0
require (
	example.com/two v2.0.0+incompatible // indirect
	example.com/three v0.0.0-20200101000000-abcdefabcdef
	example.com/local v1.0.0
	example.com/moved v1.0.0
)
replace example.com/local => ../local
replace (
	example.com/moved v1.0.0 => example.com/fork v1.5.0
)
exclude example.com/one v0.9.0
''', {("Go", "example.com/one", "1.0.0", False),
      ("Go", "example.com/two", "2.0.0+incompatible", False),
      ("Go", "example.com/three", "0.0.0-20200101000000-abcdefabcdef", False),
      ("Go", "example.com/fork", "1.5.0", False)}, 0),
    "maven": ("pom.xml", '''<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"><version>5.0</version>
<groupId>org.own</groupId>
<properties><log.version>2.14.1</log.version></properties>
<dependencyManagement><dependencies><dependency><groupId>g</groupId>
<artifactId>managed</artifactId><version>1.1</version></dependency></dependencies>
</dependencyManagement><dependencies>
<dependency><groupId>g</groupId><artifactId>managed</artifactId></dependency>
<dependency><groupId>g</groupId><artifactId>log</artifactId>
<version>${log.version}</version></dependency>
<dependency><groupId>g</groupId><artifactId>t</artifactId><version>4.0</version>
<scope>test</scope></dependency>
<dependency><groupId>g</groupId><artifactId>none</artifactId></dependency>
</dependencies></project>''',
        {("Maven", "g:managed", "1.1", False), ("Maven", "g:log", "2.14.1", False),
         ("Maven", "g:t", "4.0", True)}, 1),
    "gradle": ("app/build.gradle.kts", '''dependencies {
    implementation("g:a:1.0")
    testImplementation 'g:b:2.0'
    api("g:c:$version")
    implementation(project(":own"))
}''', {("Maven", "g:a", "1.0", False), ("Maven", "g:b", "2.0", True)}, 1),
    "gradle lock": ("gradle.lockfile", '''# comment
g:a:1.0=compileClasspath,testCompileClasspath
g:b:2.0=testCompileClasspath
empty=annotationProcessor
''', {("Maven", "g:a", "1.0", False), ("Maven", "g:b", "2.0", True)}, 0),
    "nuget": ("src/App.csproj", '''<Project><ItemGroup>
<PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
<PackageReference Include="B"><Version>2.0.0</Version></PackageReference>
<PackageReference Include="C" Version="[1.0,2.0)" />
</ItemGroup></Project>''', {("NuGet", "Newtonsoft.Json", "12.0.1", False),
                            ("NuGet", "B", "2.0.0", False)}, 1),
    "nuget lock": ("packages.lock.json", json.dumps({"dependencies": {"net8.0": {
        "A": {"type": "Direct", "resolved": "1.0.0"}, "own": {"type": "Project"},
    }}}), {("NuGet", "A", "1.0.0", False)}, 0),
    "nuget packages": ("packages.config", '<packages><package id="A" version="1.0" '
                       'developmentDependency="true"/></packages>',
                       {("NuGet", "A", "1.0", True)}, 0),
    "cargo": ("Cargo.lock", '''
[[package]]
name = "own"
version = "0.1.0"
[[package]]
name = "time"
version = "0.1.42"
source = "registry+https://github.com/rust-lang/crates.io-index"
''', {("crates.io", "time", "0.1.42", False)}, 0),
    "ruby": ("Gemfile.lock", '''PATH
  specs:
    own (1.0)
GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.15.0-x86_64-linux)
      racc (~> 1.4)
    rack (2.0.1)
''', {("RubyGems", "nokogiri", "1.15.0", False), ("RubyGems", "rack", "2.0.1", False)}, 0),
    "wordpress plugin": ("wp-content/plugins/My-Form/form.php",
                         "<?php\r\n/**\r\n * Plugin Name: Form\r\n * Version: 2.0.3\r\n */",
                         {("WordPress:Plugin", "my-form", "2.0.3", False)}, 0),
    "other plugin file": ("wp-content/plugins/my-form/other.php",
                          "<?php\n/* Version: 1 */", set(), 0),
    "plugin without version": ("plugins/x/x.php", "<?php /* Plugin Name: X */", set(), 1),
    "wordpress theme": ("wp-content/themes/shop/style.css",
                        "/*\nTheme Name: Shop\nVersion: 8.2 */",
                        {("WordPress:Theme", "shop", "8.2", False)}, 0),
    "wordpress": ("site/wp-includes/version.php", "<?php\n$wp_version = '5.8';",
                  {("Bitnami", "wordpress", "5.8", False)}, 0),
}


@pytest.mark.parametrize("name", FILES)
def test_dependency_files(name):
    path, text, expected, unpinned = FILES[name]
    assert is_dependency_file(path)
    assert read(path, text) == (expected, unpinned, 0)


@pytest.mark.parametrize("path", [
    "node_modules/a/package.json", "vendor/x/y/composer.lock", "notes.txt", "installed.json",
    "wp-content/plugins/a/package-lock.json", "wp-content/plugins/a/vendor/composer/x.json",
    "src/style.css", "wp-content/plugins/a/src/deep.php", "package.json.md",
])
def test_other_files_are_not_read(path):
    assert not is_dependency_file(path)


def test_a_lock_file_replaces_the_file_with_ranges():
    text = '{"dependencies": {"a": "^1.0.0"}}'
    assert read("app/package.json", text, {"package-lock.json"}) == (set(), 0, 0)
    assert read("app/package.json", text, {"other/package-lock.json"}) == (set(), 1, 0)


BOMB = '<!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><project>&b;</project>'


@pytest.mark.parametrize("path, text", [
    ("package-lock.json", "[" * 100_000), ("package-lock.json", "[]"),
    ("package-lock.json", '{"packages": {"node_modules/a": 3}}'), ("yarn.lock", ""),
    ("composer.lock", '{"packages": [{}]}'), ("pom.xml", BOMB), ("pom.xml", "<a>"),
    ("Cargo.lock", "= ="), ("poetry.lock", "package = 3"), ("App.csproj", ""),
    ("Pipfile.lock", '{"default": {"a": "1"}}'),
])
def test_damaged_files_do_not_stop_the_scan(path, text):
    packages, _, unreadable = read(path, text)
    assert packages == set()
    assert unreadable == (path != "yarn.lock")


@pytest.mark.parametrize("low, high", [
    ("1.9", "1.10"), ("1.0-beta", "1.0"), ("1.0.0-alpha.1", "1.0.0-beta"),
    ("1.0-rc1", "1.0"), ("1.0", "1.0.1"), ("1.0", "1.0-p1"), ("8.2.5", "8.2.5.1"),
    ("0.0.0-20200101", "0.0.1"), ("2.0.0-rc.2", "2.0.0-rc.10"),
])
def test_version_order(low, high):
    assert versions.compare(low, high) < 0 < versions.compare(high, low)


@pytest.mark.parametrize("one, other", [
    ("1.0", "1.0.0"), ("v2.1", "2.1"), ("1.0-beta", "1.0.0-beta"), ("1.0+build5", "1.0"),
])
def test_equal_versions(one, other):
    assert versions.compare(one, other) == 0


@pytest.mark.parametrize("version, expected", [
    ("0.9", True), ("1.5", False), ("1.7", False), ("2.0", True), ("2.3", True),
    ("2.3.1", False),
])
def test_ranges(version, expected):
    events = [{"introduced": "0"}, {"fixed": "1.5"}, {"introduced": "2.0"},
              {"last_affected": "2.3"}]
    assert versions.contains(events, version) is expected


@pytest.mark.parametrize("vector, score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.1/AV:N", None), ("nonsense", None),
])
def test_score(vector, score):
    assert osv._score(vector) == score


def record(name, ecosystem, events, id="GHSA-1", **more):
    return {"id": id, "summary": f"Weakness of {name}", "affected": [{
        "package": {"name": name, "ecosystem": ecosystem},
        "ranges": [{"type": "ECOSYSTEM", "events": events}],
    }], **more}


class FakeOsv:
    """A database on this computer that answers like the real one."""

    def __init__(self):
        self.records, self.questions, self.failures = {}, [], []
        self.pages = {}

    def answer(self, path, question):
        self.questions.append((path, question))
        if self.failures:
            return self.failures.pop(0), {}
        if path == "/v1/querybatch":
            if any(q.get("version") == "0-bad" for q in question["queries"]):
                return 400, {"message": "Invalid version."}
            return 200, {"results": [
                {"vulns": [{"id": r["id"]} for r in self._find(q)]} if self._find(q) else {}
                for q in question["queries"]
            ]}
        found = self._find(question)
        page = int(question.get("page_token", 0))
        answer = {"vulns": found[page : page + 1]}
        if page + 1 < len(found):
            answer["next_page_token"] = str(page + 1)
        return 200, answer

    def _find(self, question):
        # Like the real one, it finds nothing for a WordPress plugin with a version.
        if question["package"]["ecosystem"].startswith("WordPress") and "version" in question:
            return []
        return self.records.get(question["package"]["name"], [])


@pytest.fixture
def database(monkeypatch):
    fake = FakeOsv()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            status, answer = fake.answer(self.path, json.loads(body))
            data = json.dumps(answer).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, args=(0.01,))
    thread.start()
    monkeypatch.setattr(osv, "API", f"http://127.0.0.1:{server.server_port}/v1/")
    monkeypatch.setattr(osv.time, "sleep", lambda _: None)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    yield fake
    server.shutdown()
    thread.join()
    server.server_close()


def test_wordpress_versions_are_compared_here(database):
    database.records["form"] = [
        record("form", "WordPress:Plugin", [{"introduced": "0"}, {"fixed": "2.0.4"}], "CVE-1"),
        record("form", "WordPress:Plugin", [{"introduced": "0"}, {"last_affected": "1.0"}],
               "CVE-2"),
        record("form", "WordPress:Plugin", [{"introduced": "0"}, {"last_affected": "3.0"}],
               "CVE-3"),
    ]
    old, new = (Package("WordPress:Plugin", "form", v) for v in ("2.0.3", "3.1"))
    found, complete = osv.check([old, new])
    assert complete
    assert {w.id: (w.fixed, w.last_affected) for w in found[old]} == {
        "CVE-1": ("2.0.4", None), "CVE-3": (None, "3.0"),
    }
    assert new not in found
    # The fix of the first weakness still has the third one.
    assert osv.safe_version(found[old]) == (None, "3.0")


@pytest.mark.parametrize("weaknesses, expected", [
    ([("2.0", None), ("1.10", None)], ("2.0", None)),
    ([("2.0", None), (None, "1.9")], ("2.0", None)),
    ([("2.0", None), (None, "2.0.0")], (None, "2.0.0")),
    ([(None, None)], (None, None)),
])
def test_version_to_update_to(weaknesses, expected):
    assert osv.safe_version(
        Vulnerability("CVE-1", (), "", "low", fixed, last, "") for fixed, last in weaknesses
    ) == expected


def test_records_of_the_same_weakness_become_one(database):
    events = [{"introduced": "0"}, {"fixed": "2.0"}]
    vector = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    database.records["a"] = [
        record("a", "PyPI", events, "PYSEC-1", aliases=["CVE-1"], severity=vector),
        record("a", "PyPI", events, "GHSA-1", aliases=["CVE-1"],
               database_specific={"severity": "MODERATE"}),
        record("a", "PyPI", events, "PYSEC-2", severity=vector),
        record("a", "PyPI", events, "PYSEC-3", withdrawn="2026-01-01T00:00:00Z"),
        record("a", "PyPI", events, "MAL-1"),
        record("a", "PyPI", events, "GO-9"),
    ]
    package = Package("PyPI", "a", "1.0")
    found = osv.check([package])[0][package]
    assert [(w.id, w.severity) for w in found] == [
        ("MAL-1", "critical"), ("PYSEC-2", "critical"), ("GHSA-1", "medium"),
        ("GO-9", "medium"),
    ]
    assert found[2].aliases == ("CVE-1", "PYSEC-1")


def test_one_bad_version_does_not_hide_the_others(database):
    database.records["a"] = [record("a", "npm", [{"introduced": "0"}])]
    good = Package("npm", "a", "1.0")
    packages = [good, *(Package("npm", f"n{i}", "1.0") for i in range(5)),
                Package("npm", "z", "0-bad")]
    found, complete = osv.check(packages)
    assert list(found) == [good]
    assert not complete


def test_a_short_failure_is_tried_again(database):
    database.failures = [503, 429]
    assert osv.check([Package("npm", "a", "1.0")]) == ({}, True)
    database.failures = [503, 503, 503]
    assert osv.check([Package("npm", "a", "1.0")]) == ({}, False)


def test_strange_records_are_still_reported(database):
    database.records["a"] = [{"id": "GHSA-1", "affected": 3}]
    package = Package("npm", "a", "1.0")
    assert osv.check([package])[0][package][0].id == "unknown"


ATTACK = "<script>alert(1)</script>\x1b[2J"


def make_repo(path):
    repo = SampleRepo(path)
    repo.write("package-lock.json", json.dumps({"packages": {
        "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0"},
    }}))
    repo.write("requirements.txt", "loose>=1\n")
    repo.commit("Add")
    return repo


@pytest.mark.parametrize("output_format", ["text", "json", "html"])
def test_reports(tmp_path, database, capsys, output_format):
    make_repo(tmp_path)
    database.records["a"] = [record(
        "a", "npm", [{"introduced": "0"}, {"fixed": "1.2.0"}],
        summary=f"Bad {ATTACK}", database_specific={"severity": "HIGH"},
    )]
    arguments = ["scan", str(tmp_path), "--format", output_format]
    assert main([*arguments, "--check-dependencies"]) == 0
    output = capsys.readouterr().out
    assert "\x1b" not in output
    if output_format == "json":
        report = json.loads(output)
        assert report["scan"]["dependencies"] == 2
        assert report["scan"]["dependencies_unpinned"] == 1
        assert report["scan"]["dependencies_complete"] is True
        (finding,) = report["dependency_findings"]
        assert finding["name"] == "a" and finding["fixed_version"] == "1.2.0"
        assert finding["paths"] == ["package-lock.json"]
        return
    assert "2 dependencies with an exact version, 1 of them" in output
    assert "1 dependencies were not looked up" in output
    assert "ixed in 1.2.0" in output
    if output_format == "html":
        assert "<script>alert" not in output
        assert 'data-kind="dependency" data-severity="high"' in output
        assert "Update a to version 1.2.0 or later." in output
    else:
        assert "HIGH  Dependency with known weaknesses  a 1.0.0" in output


def test_nothing_is_sent_unless_asked(tmp_path, database, capsys):
    make_repo(tmp_path)
    result = scan(tmp_path)
    assert database.questions == []
    assert result.dependencies is None
    assert "ependencies" not in terminal.render(result)
    assert "osv.dev" not in html.render(result)


def test_only_names_and_versions_are_sent(tmp_path, database):
    secret = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36)
    repo = SampleRepo(tmp_path)
    repo.write("private-folder/package-lock.json", json.dumps({"packages": {
        "node_modules/a": {"version": "1.0.0", "resolved": f"https://x:{secret}@example.com/"},
        f"node_modules/{secret}": {"version": "1.0.0"},
        "node_modules/b": {"version": f"1.0.0-{secret}"},
    }}))
    repo.write("requirements.txt", f"git+https://{secret}@example.com/x\n")
    repo.commit("Add")
    result = scan(tmp_path, check_dependencies=True)
    assert database.questions == [("/v1/querybatch", {"queries": [
        {"package": {"ecosystem": "npm", "name": "a"}, "version": "1.0.0"}
    ]})]
    assert (result.dependencies, result.dependencies_unpinned) == (1, 3)


def test_only_the_last_commit_is_checked(tmp_path, database):
    repo = make_repo(tmp_path)
    repo.git("rm", "-q", "package-lock.json")
    repo.commit("Remove")
    assert scan(tmp_path, check_dependencies=True).dependencies == 0
    assert database.questions == []


def test_an_unreachable_database_is_reported(tmp_path, database, capsys):
    make_repo(tmp_path)
    database.failures = [500] * 3
    assert main(["scan", str(tmp_path), "--check-dependencies"]) == 0
    assert "osv.dev did not answer" in capsys.readouterr().out


def test_a_file_that_is_too_large_is_reported(tmp_path, database):
    make_repo(tmp_path)
    result = scan(tmp_path, max_bytes=20, check_dependencies=True)
    assert not result.dependencies_complete


def test_the_scan_does_not_run_a_package_manager(tmp_path, database, monkeypatch):
    make_repo(tmp_path)
    started = []
    start = subprocess.Popen.__init__

    def record_start(self, command, *arguments, **options):
        started.append(command)
        start(self, command, *arguments, **options)

    monkeypatch.setattr(subprocess.Popen, "__init__", record_start)
    scan(tmp_path, check_dependencies=True)
    assert started and all("git" in command[0].rpartition("\\")[2] for command in started)


def test_a_newly_published_weakness_is_not_in_the_baseline(tmp_path, database):
    from leaktrail import baseline

    make_repo(tmp_path)
    events = [{"introduced": "0"}]
    database.records["a"] = [record("a", "npm", events, "CVE-1")]
    known = baseline.render(scan(tmp_path, check_dependencies=True))
    # The same weakness, now listed by another database as well.
    database.records["a"].append(record("a", "npm", events, "GHSA-1", aliases=["CVE-1"]))
    result = scan(tmp_path, check_dependencies=True)
    baseline.hide_known(result, known)
    assert (result.dependency_findings, result.baseline_hidden) == ([], 1)
    database.records["a"].append(record("a", "npm", events, "GHSA-2"))
    result = scan(tmp_path, check_dependencies=True)
    baseline.hide_known(result, known)
    assert len(result.dependency_findings) == 1
