"""Single-file HTML report. It loads nothing from the internet."""

import base64
import hashlib
from collections import Counter
from datetime import datetime
from html import escape as escape_html
from importlib import resources

from leaktrail import __version__
from leaktrail.detectors.rules import SEVERITIES
from leaktrail.findings import CodeFinding, DependencyFinding, Finding, MaliciousFinding
from leaktrail.reports import wording
from leaktrail.scanner import ScanResult

_MAX_PLACES = 20
_MAX_FIRST = 5
_URGENT = ("critical", "high")
# still_present: (value for the filter, label)
_STATUS = {
    True: ("current", "Still in the code"),
    False: ("history", "History only"),
    None: ("unknown", "Unknown if still in the code"),
}
_STATUS_LABELS = {**dict(_STATUS.values()), "branch": "Still on another branch"}


def render(result: ScanResult) -> str:
    style, script = _asset("report.css"), _asset("report.js")
    # Even if some text got past the escaping, the browser would refuse to run
    # it or to contact another computer.
    policy = (
        f"default-src 'none'; style-src {_hash(style)}; script-src {_hash(script)}; "
        "base-uri 'none'; form-action 'none'"
    )
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>LeakTrail report</title>
<style>{style}</style>
</head>
<body>
<header>
<h1>LeakTrail report</h1>
<p class="quiet">Made on {datetime.now():%Y-%m-%d %H:%M} by LeakTrail {__version__}.
Secrets are masked, but names, email addresses and file names are not.
Think before sharing this file.</p>
</header>
<main>
{_overview(result)}
{_body(result)}
</main>
<script>{script}</script>
</body>
</html>
"""
    # Plain ASCII looks the same whatever encoding the file is saved in.
    return page.encode("ascii", "xmlcharrefreplace").decode("ascii")


def _asset(name: str) -> str:
    source = resources.files("leaktrail.reports").joinpath(name)
    return source.read_text(encoding="ascii")


def _hash(text: str) -> str:
    digest = hashlib.sha256(text.encode("ascii")).digest()
    return f"'sha256-{base64.b64encode(digest).decode()}'"


def _text(text: str) -> str:
    """Make any text safe to place in the page."""
    return escape_html(wording.escape(text), quote=True)


def _overview(result: ScanResult) -> str:
    parts = [f"<p>{_text(' '.join(wording.summary(result)))}</p>"]
    parts += [
        f'<p class="warning"><strong>Warning:</strong> {_text(warning)}</p>'
        for warning in wording.warnings(result)
    ]
    return "\n".join(parts)


def _body(result: ScanResult) -> str:
    findings, suspects = result.findings, result.malicious_findings
    code, dependencies = result.code_findings, result.dependency_findings
    parts = []
    new = "new " if result.baseline_hidden is not None else ""
    start = _START if findings else (
        f"<p><strong>No {new}secrets were found.</strong> LeakTrail can miss some, "
        "so this does not prove that there are none.</p>"
    )
    if not suspects:
        parts.append(start)
    if findings or suspects or code or dependencies:
        parts.append(_first(result))
        parts.append(_filters(findings, suspects, code, dependencies))
    if suspects:
        cards = "\n".join(
            _malicious_card(number, finding) for number, finding in enumerate(suspects, 1)
        )
        parts.append(
            f'{_MALICIOUS_START}\n<section aria-label="Malicious code">\n{cards}\n</section>'
        )
        # It is about the secrets, which follow.
        parts.append(start)
    if findings:
        cards = "\n".join(
            _card(number, finding) for number, finding in enumerate(findings, 1)
        )
        parts.append(f'<section aria-label="Secrets">\n{cards}\n</section>')
    if code:
        cards = "\n".join(
            _code_card(number, finding) for number, finding in enumerate(code, 1)
        )
        parts.append(
            f'{_CODE_START}\n<section aria-label="Risky code and settings">\n{cards}\n</section>'
        )
    if dependencies:
        cards = "\n".join(
            _dependency_card(number, finding)
            for number, finding in enumerate(dependencies, 1)
        )
        parts.append(
            f'{_DEPENDENCY_START}\n<section aria-label="Dependencies">\n{cards}\n</section>'
        )
    if findings:
        parts.append(_CLEAN_HISTORY)
    return "\n".join(parts)


def _first(result: ScanResult) -> str:
    """Link to the findings that matter most, whatever kind they are."""
    everything = [
        *((f"malicious-{number}", finding, f"{finding.name}, in {_first_place(finding)}",
           finding.confidence, finding.in_tests)
          for number, finding in enumerate(result.malicious_findings, 1)),
        *((f"finding-{number}", finding, f"{finding.name}, in {_first_place(finding)}",
           finding.confidence, finding.in_tests)
          for number, finding in enumerate(result.findings, 1)),
        *((f"code-{number}", finding, f"{finding.name}, in {finding.path}:{finding.line}",
           finding.confidence, finding.in_tests)
          for number, finding in enumerate(result.code_findings, 1)),
        *((f"dependency-{number}", finding,
           f"{finding.name} {finding.version}, with known weaknesses", "high", False)
          for number, finding in enumerate(result.dependency_findings, 1)),
    ]
    # Only what is serious and probably real. The sort keeps the order of equals, so
    # planted code comes first, and then secrets.
    urgent = sorted(
        (entry for entry in everything
         if entry[1].severity in _URGENT and entry[3] == "high" and not entry[4]),
        key=lambda entry: SEVERITIES.index(entry[1].severity),
    )
    if not urgent or len(everything) <= _MAX_FIRST:
        return ""
    items = "".join(
        f'<li><a href="#{anchor}">{_text(label)}</a> ({_text(finding.severity)})</li>'
        for anchor, finding, label, *_ in urgent[:_MAX_FIRST]
    )
    more = len(urgent) - _MAX_FIRST
    rest = f"<p>After these, {more} more are critical or high.</p>" if more > 0 else ""
    return f"""<section class="start" id="fix-first">
<h2>Fix these first</h2>
<ol>{items}</ol>
{rest}</section>"""


def _first_place(finding: Finding | MaliciousFinding) -> str:
    place = finding.locations[0]
    return f"{place.path}:{place.line}" if place.kind == "file" else f"a {place.kind}"


def _filters(
    findings: list[Finding],
    suspects: list[MaliciousFinding],
    code: list[CodeFinding],
    dependencies: list[DependencyFinding],
) -> str:
    severities = Counter(
        finding.severity for finding in [*findings, *suspects, *code, *dependencies]
    )
    # Only the current files are checked for weaknesses.
    statuses = Counter(
        [_STATUS[finding.still_present][0] for finding in findings]
        + [wording.presence(finding)[0] for finding in suspects]
        + ["current"] * (len(code) + len(dependencies))
    )
    places = Counter(finding.in_tests for finding in [*findings, *suspects, *code])
    places[False] += len(dependencies)
    confidences = Counter(finding.confidence for finding in [*findings, *suspects, *code])
    confidences["high"] += len(dependencies)
    choices = [
        ("kind", "Type", [
            ("secret", "Secrets", len(findings)),
            ("malicious", "Malicious code", len(suspects)), ("code", "Risky code and settings", len(code)),
            ("dependency", "Dependencies", len(dependencies)),
        ]),
        ("severity", "Severity", [
            (name, name.capitalize(), severities[name]) for name in SEVERITIES
        ]),
        ("status", "Where", [
            (value, label, statuses[value]) for value, label in _STATUS_LABELS.items()
        ]),
        ("files", "Files", [
            ("ordinary", "Ordinary files", places[False]),
            ("tests", "Only tests, documentation or examples", places[True]),
        ]),
        ("confidence", "Confidence", [
            (name, name.capitalize(), confidences[name]) for name in ("high", "low")
        ]),
    ]
    groups = "\n".join(
        f"<fieldset><legend>{title}</legend>"
        + "".join(
            f'<label><input type="checkbox" name="{name}" value="{value}" checked> '
            f"{label} ({count})</label>"
            for value, label, count in options
            if count
        )
        + "</fieldset>"
        for name, title, options in choices
    )
    # Hidden until the script runs, because the filters need it.
    return f"""<form id="filters" hidden>
{groups}
<label class="search">Search <input type="search" id="search" autocomplete="off"
placeholder="File, author or type"></label>
<p id="shown" role="status"></p>
</form>"""


def _card(number: int, finding: Finding) -> str:
    status, label = _STATUS[finding.still_present]
    severity = _text(finding.severity)
    origin = wording.origin(finding.introduced)
    return f"""<article id="finding-{number}" data-kind="secret" data-severity="{severity}" \
data-status="{status}" data-files="{_files(finding)}" data-confidence="{_text(finding.confidence)}">
<h2><span class="badge {severity}">{severity.capitalize()}</span> \
<span data-search>{_text(finding.name)}</span></h2>
<p><code>{_text(finding.masked)}</code> <span class="status {status}">{label}</span></p>
<p data-search>{_text(origin[0].upper() + origin[1:])}.</p>
<h3>Where it was found</h3>
{_places(finding)}
{_note(finding, "It was only found")}<h3>How to fix it</h3>
{_fix(finding)}
<p class="quiet">Rule: {_text(finding.rule_id)}. Confidence: {_text(finding.confidence)}.</p>
</article>"""


def _malicious_card(number: int, finding: MaliciousFinding) -> str:
    status, label = wording.presence(finding)
    severity = _text(finding.severity)
    origin = wording.origin(finding.introduced)
    branches = wording.branches(finding)
    steps = "".join(f"<li>{_text(step)}</li>" for step in finding.fix)
    doubt = (
        "<p>This one may be a false alarm. Ask the person who added it what it is for.</p>"
        if finding.confidence == "low" else ""
    )
    return f"""<article id="malicious-{number}" data-kind="malicious" \
data-severity="{severity}" data-status="{status}" data-files="{_files(finding)}" \
data-confidence="{_text(finding.confidence)}">
<h2><span class="badge {severity}">{severity.capitalize()}</span> \
<span data-search>{_text(finding.name)}</span></h2>
<p>{_text(finding.description)} <span class="status {status}">{label}</span></p>
<p data-search>{_text(origin[0].upper() + origin[1:])}.</p>
<h3>Where it was found</h3>
<ul data-search>{_place_list(finding)}</ul>
{f"<p data-search>It is {_text(branches)}.</p>" if branches else ""}
{_note(finding, "It was only found")}<h3>What to do</h3>
{doubt}<ol>{steps}</ol>
<p>To read that version of the file without running it, use this command in the repository.
It can also contain secrets.</p>
<pre>git show {_text(finding.locations[0].object_id)}</pre>
<p class="quiet">Rule: {_text(finding.rule_id)}. Confidence: {_text(finding.confidence)}.</p>
</article>"""


def _code_card(number: int, finding: CodeFinding) -> str:
    severity = _text(finding.severity)
    origin = wording.origin(finding.last_changed, "line last changed")
    steps = "".join(f"<li>{_text(step)}</li>" for step in finding.fix)
    doubt = (
        "<p>This one may be a false alarm. Check whether "
        + ("this file is used for something that others can reach"
           if wording.is_setting(finding) else "a visitor can really influence this line")
        + ".</p>"
        if finding.confidence == "low" else ""
    )
    standards = wording.standards(finding)
    return f"""<article id="code-{number}" data-kind="code" data-severity="{severity}" \
data-status="current" data-files="{_files(finding)}" \
data-confidence="{_text(finding.confidence)}">
<h2><span class="badge {severity}">{severity.capitalize()}</span> \
<span data-search>{_text(finding.name)}</span></h2>
<p data-search><code>{_text(finding.path)}:{finding.line}</code></p>
<p>{_text(finding.description)}</p>
{_note(finding, "This file is")}<p data-search>{_text(origin[0].upper() + origin[1:])}.</p>
<h3>How to fix it</h3>
{doubt}<ol>{steps}</ol>
<p class="quiet">Rule: {_text(finding.rule_id)}. Confidence: {_text(finding.confidence)}.\
{f" {_text(standards)}." if standards else ""}</p>
</article>"""


def _dependency_card(number: int, finding: DependencyFinding) -> str:
    severity = _text(finding.severity)
    use = " Only used for development." if finding.development else ""
    paths = "".join(f"<li><code>{_text(path)}</code></li>" for path in finding.paths)
    remedies = [wording.remedy(weakness) for weakness in finding.vulnerabilities]
    weaknesses = "".join(
        f'<li><a href="{_text(weakness.url)}" rel="noreferrer">{_text(weakness.id)}</a> '
        f"({_text(weakness.severity)}): {_text(weakness.summary)} "
        f"<strong>{_text(remedy[0].upper() + remedy[1:])}.</strong></li>"
        for weakness, remedy in zip(finding.vulnerabilities, remedies)
    )
    steps = "".join(f"<li>{_text(step)}</li>" for step in finding.fix)
    return f"""<article id="dependency-{number}" data-kind="dependency" \
data-severity="{severity}" data-status="current" data-files="ordinary" \
data-confidence="high">
<h2><span class="badge {severity}">{severity.capitalize()}</span> \
<span data-search>{_text(finding.name)} {_text(finding.version)}</span></h2>
<p data-search>{_text(wording.ecosystem(finding))}, with known weaknesses.{use}</p>
<h3>Known weaknesses</h3>
<ul data-search>{weaknesses}</ul>
<h3>Where it is named</h3>
<ul data-search>{paths}</ul>
<h3>How to fix it</h3>
<ol>{steps}</ol>
</article>"""


def _files(finding: Finding | MaliciousFinding | CodeFinding) -> str:
    return "tests" if finding.in_tests else "ordinary"


def _note(finding: Finding | MaliciousFinding | CodeFinding, start: str) -> str:
    if not finding.in_tests:
        return ""
    return f"<p>{start} in tests, documentation or examples.</p>\n"


def _place_list(finding: Finding | MaliciousFinding) -> str:
    groups = wording.group(finding.locations)
    # The steps say to edit these files, so leave out only places where the
    # secret is known to be gone.
    listed = [
        group
        for number, group in enumerate(groups)
        if number < _MAX_PLACES or group[0].still_present is not False
    ]
    items = "".join(
        f"<li>{_text(wording.place(group))}"
        + (" <strong>still there</strong>" if group[0].still_present else "")
        + "</li>"
        for group in listed
    )
    if len(groups) > len(listed):
        items += (
            f"<li>and {len(groups) - len(listed)} more places in the history. "
            "The JSON report lists them all.</li>"
        )
    return items


def _places(finding: Finding) -> str:
    # Only the id goes into the command. A path from a hostile repository
    # could be made to run something when pasted into a terminal.
    object_id = _text(finding.locations[0].object_id)
    return f"""<ul data-search>{_place_list(finding)}</ul>
<details><summary>See the real value</summary>
<p>To find out which key or password this is, run this command in the repository.
<strong>It prints the real secret</strong>, so do not share your screen.</p>
<pre>git show {object_id}</pre>
</details>"""


def _fix(finding: Finding) -> str:
    """Revoking always comes first, and cleaning the history last."""
    steps = "".join(f"<li>{_text(step)}</li>" for step in finding.fix)
    parts = []
    if finding.confidence == "low":
        parts.append(
            "<p>This one may be a false alarm. If the value is not a real "
            "password or key, you do not need to do anything.</p>"
        )
    parts.append(f"<h4>1. Make the leaked secret useless</h4><ol>{steps}</ol>")
    if finding.still_present is False:
        parts.append(
            "<h4>2. Check the current code</h4><p>The secret is not in the last "
            "commit of the branch that was scanned. Check your other branches.</p>"
        )
    else:
        parts.append(
            "<h4>2. Take it out of the current code</h4><p>Delete every copy of the "
            "value from the files above. One file can hold several. Load the new one from an environment variable or a "
            "secret manager instead, then commit the change.</p>"
        )
    parts.append(
        "<h4>3. Clean the history, if you still need to</h4><p>Once the secret no "
        'longer works, this is often unnecessary. See <a href="#clean-history">how '
        "to clean the history</a>.</p>"
    )
    return "\n".join(parts)


_MALICIOUS_START = """<section class="start" id="malicious-code">
<h2>Signs of malicious code</h2>
<p>Someone may have put this code here on purpose, to attack you or your visitors. Look at these
findings first. <strong>Do not run the code.</strong></p>
<p>LeakTrail only knows common tricks. It misses others, and it does not replace an antivirus
program. It can also report code that is harmless, such as the test of a security tool. The
author is whoever the commit names, and git does not check that, so it is not proof.</p>
</section>"""

_CODE_START = """<section class="start" id="risky-code">
<h2>Risky code and settings</h2>
<p>These lines are in the files of the last commit. Open each file at the line shown, check whether the description fits, and follow the steps.</p>
<p>LeakTrail follows a value only inside one function, so it misses some weaknesses.
It can also report code that is safe for a reason it does not see.</p>
</section>"""

_DEPENDENCY_START = """<section class="start" id="dependencies">
<h2>Dependencies with known weaknesses</h2>
<p>These are packages, plugins and themes that your project uses. The weaknesses are
published, so attackers know them too. The list comes from the public database
<a href="https://osv.dev" rel="noreferrer">OSV</a>.</p>
<p>Your project may not use the part that is weak. Updating is usually less work than finding out.</p>
</section>"""

_START = """<section class="start">
<h2>Start here</h2>
<p>A secret in git stays readable in old commits, even after you delete it from the
code. Treat every real secret below as already copied by someone else.</p>
<ol>
<li>Work from the top. The most serious findings come first.</li>
<li>For each one, <strong>make the leaked secret stop working first</strong>.
Its steps are under "How to fix it".</li>
<li>Then take it out of the code. Clean the history last, and only if you need to.</li>
</ol>
<p>If you do not manage the account a secret belongs to, tell the person who does
right away.</p>
</section>"""

_CLEAN_HISTORY = """<section id="clean-history">
<h2>How to clean the history</h2>
<p><strong>Do this only after the secret has stopped working.</strong> Cleaning does
not undo a leak: other people's copies, forks and the hosting website can still have
the old commits.</p>
<p>It also replaces the commits of the whole repository. Everyone who uses it needs a
new copy afterwards, so agree on a time with them, and merge or close open pull
requests first.</p>
<ol>
<li>Ask everyone to push their work and then stop pushing.</li>
<li>Install <a href="https://github.com/newren/git-filter-repo"
rel="noreferrer">git-filter-repo</a> 2.47 or later.</li>
<li>Make a new clone and open a terminal in it. Do not use your normal working copy.</li>
<li>Next to the clone, not inside it, create a file named <code>secrets.txt</code> with
one real secret on each line.</li>
<li>Replace those secrets everywhere, including in commit and tag messages:
<pre>git filter-repo --sensitive-data-removal --replace-text ../secrets.txt \
--replace-message ../secrets.txt</pre>
A private key covers several lines, so this does not work for it. Remove its whole file
from the history instead. Next to the clone, create a file named <code>paths.txt</code>. For
each file to remove, add a line with <code>literal:</code> and the path shown in the finding,
such as <code>literal:config/server.key</code>. Then run:
<pre>git filter-repo --sensitive-data-removal --invert-paths --paths-from-file ../paths.txt</pre>
<strong>Do not paste a path from the report into a command.</strong> A file name can contain
characters that make your terminal run something.</li>
<li>Scan the clone with LeakTrail again, and check that the secrets are gone.</li>
<li>Replace the history on the server. <strong>This cannot be undone.</strong>
<pre>git push --force --mirror origin</pre>
If git says that <code>origin</code> does not exist, add it again with
<code>git remote add origin</code> and the address you cloned from. On GitHub, errors
about <code>refs/pull</code> are expected. Other errors usually mean that a branch is
protected.</li>
<li>Delete <code>secrets.txt</code> and <code>paths.txt</code>. Ask everyone to delete their old copy and make a new
clone, because pushing from an old copy can bring the secret back.</li>
<li>Ask the hosting service to remove old commits it still keeps. GitHub explains this in
<a href="https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/\
removing-sensitive-data-from-a-repository" rel="noreferrer">Removing sensitive data from
a repository</a>.</li>
</ol>
</section>"""
