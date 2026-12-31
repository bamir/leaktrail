"""Ask the OSV database which packages have published weaknesses.

This is the only part of LeakTrail that uses the network. It sends package
names and versions to api.osv.dev, and nothing else from the repository.
"""

import http.client
import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Collection, Iterable
from concurrent.futures import ThreadPoolExecutor

from leaktrail import __version__
from leaktrail.dependencies import versions
from leaktrail.dependencies.files import Package
from leaktrail.detectors.rules import SEVERITIES
from leaktrail.findings import Vulnerability

API = "https://api.osv.dev/v1/"
_BATCH = 500  # packages in one question
_WORKERS = 8
_TIMEOUT = 30  # seconds
_ATTEMPTS = 3
_MAX_PAGES = 20
_MAX_ANSWER = 64 * 1024 * 1024
_MAX_SUMMARY = 200
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")

_RATINGS = {"critical": "critical", "high": "high", "moderate": "medium",
            "medium": "medium", "low": "low"}
# Which record describes a weakness that several databases list.
_PREFERRED = ("GHSA", "CVE", "BIT", "GO", "PYSEC", "RUSTSEC")


class OsvError(Exception):
    """The database could not be asked, or its answer made no sense."""


class _Rejected(OsvError):
    """The database did not accept the question."""


def check(packages: Collection[Package]) -> tuple[dict[Package, list[Vulnerability]], bool]:
    """Return the known weaknesses of each package, and whether all were checked."""
    waiting = sorted(packages, key=lambda p: (p.ecosystem, p.name, p.version))
    groups = [waiting[i : i + _BATCH] for i in range(0, len(waiting), _BATCH)]
    affected: list[Package] = []
    try:
        # One at a time, so that a computer without internet gives up early.
        answers = [_affected(group) for group in groups]
    except OsvError:
        return {}, False
    affected = [package for found, _ in answers for package in found]
    complete = all(is_complete for _, is_complete in answers)
    found: dict[Package, list[Vulnerability]] = {}
    with ThreadPoolExecutor(_WORKERS) as pool:
        for package, records in zip(affected, pool.map(_try_records, affected)):
            if records is None:
                complete = False
            elif weaknesses := _weaknesses(package, records):
                found[package] = weaknesses
    return found, complete


def safe_version(weaknesses: Iterable[Vulnerability]) -> tuple[str | None, str | None]:
    """Return the version to update to, or else the version to go beyond.

    OSV often knows only the last affected version. Updating to a fix of one
    weakness does not help if another one still affects that version.
    """
    weaknesses = list(weaknesses)
    fixed = max((w.fixed for w in weaknesses if w.fixed), key=versions.key, default=None)
    last = max((w.last_affected for w in weaknesses if w.last_affected),
               key=versions.key, default=None)
    if last and (fixed is None or versions.compare(last, fixed) >= 0):
        return None, last
    return fixed, None


def _is_wordpress(package: Package) -> bool:
    return package.ecosystem.startswith("WordPress")


def _question(package: Package) -> dict:
    question = {"package": {"ecosystem": package.ecosystem, "name": package.name}}
    # OSV cannot compare versions of WordPress plugins and themes. Asked with
    # one, it finds nothing, so ask for all weaknesses and compare them here.
    if not _is_wordpress(package):
        question["version"] = package.version
    return question


def _affected(packages: list[Package]) -> tuple[list[Package], bool]:
    """Return which of these packages the database knows weaknesses for."""
    questions = {"queries": [_question(package) for package in packages]}
    try:
        results = _ask("querybatch", questions).get("results")
    except _Rejected:
        # One version that it does not understand spoils the whole question.
        if len(packages) == 1:
            return [], False
        half = len(packages) // 2
        first, second = _affected(packages[:half]), _affected(packages[half:])
        return first[0] + second[0], first[1] and second[1]
    if not isinstance(results, list) or len(results) != len(packages):
        raise OsvError("unexpected answer")
    # Later pages do not matter here: the records are read separately.
    return [
        package for package, result in zip(packages, results)
        if isinstance(result, dict) and (result.get("vulns") or result.get("next_page_token"))
    ], True


def _try_records(package: Package) -> list[dict] | None:
    try:
        return _records(package)
    except OsvError:
        return None


def _records(package: Package) -> list[dict]:
    question = _question(package)
    records = []
    for _ in range(_MAX_PAGES):
        answer = _ask("query", question)
        found = answer.get("vulns", [])
        if not isinstance(found, list):
            raise OsvError("unexpected answer")
        records += [record for record in found if isinstance(record, dict)]
        if not answer.get("next_page_token"):
            return records
        question["page_token"] = answer["next_page_token"]
    raise OsvError("too many pages")


def _ask(path: str, question: dict) -> dict:
    request = urllib.request.Request(
        API + path,
        data=json.dumps(question).encode(),
        headers={"Content-Type": "application/json",
                 "User-Agent": f"leaktrail/{__version__}"},
    )
    for attempt in range(1, _ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:
                answer = json.loads(response.read(_MAX_ANSWER))
        except urllib.error.HTTPError as error:
            error.close()
            if error.code == 400:
                raise _Rejected("the question was not accepted") from None
            if error.code != 429 and error.code < 500:
                raise OsvError(f"error {error.code}") from None
        except (OSError, http.client.HTTPException):
            pass  # no connection, or it was lost
        except (ValueError, RecursionError):
            raise OsvError("unexpected answer") from None
        else:
            if isinstance(answer, dict):
                return answer
            raise OsvError("unexpected answer")
        if attempt < _ATTEMPTS:
            time.sleep(attempt)
    raise OsvError("no answer")


def _weaknesses(package: Package, records: list[dict]) -> list[Vulnerability]:
    try:
        matching = [
            record for record in records
            if not record.get("withdrawn") and _ID.fullmatch(record["id"])
            and (not _is_wordpress(package) or _is_affected(package, record))
        ]
        found = [_describe(package, group) for group in _same(matching)]
    except (KeyError, TypeError, AttributeError, ValueError):
        # Say that the package has a problem, even if the details are odd.
        return [Vulnerability(
            id="unknown", aliases=(), severity="medium", fixed=None, last_affected=None,
            summary="OSV lists a weakness that LeakTrail could not read.",
            url="https://osv.dev/list",
        )]
    found.sort(key=lambda weakness: (SEVERITIES.index(weakness.severity), weakness.id))
    return found


def _same(records: list[dict]) -> list[list[dict]]:
    """Group the records that describe the same weakness."""
    groups: list[tuple[set[str], list[dict]]] = []
    for record in records:
        names = {record["id"], *record.get("aliases", ())}
        members = [record]
        rest = []
        for group in groups:
            if group[0] & names:
                names |= group[0]
                members += group[1]
            else:
                rest.append(group)
        groups = [*rest, (names, members)]
    return [sorted(members, key=_preference) for _, members in groups]


def _preference(record: dict) -> tuple[int, str]:
    source = record["id"].partition("-")[0]
    order = _PREFERRED.index(source) if source in _PREFERRED else len(_PREFERRED)
    return order, record["id"]


def _describe(package: Package, records: list[dict]) -> Vulnerability:
    first = records[0]
    names = {name for record in records for name in (record["id"], *record.get("aliases", ()))}
    texts = [record.get(part) for part in ("summary", "details") for record in records]
    summary = next((text.strip() for text in texts if text and text.strip()), "")
    summary = summary.splitlines()[0] if summary else "No description."
    if len(summary) > _MAX_SUMMARY:
        summary = summary[: _MAX_SUMMARY - 3].rstrip() + "..."
    fixed, last_affected = _limits(package, records)
    return Vulnerability(
        id=first["id"],
        aliases=tuple(sorted(name for name in names - {first["id"]} if _ID.fullmatch(name))),
        summary=summary,
        severity=_severity(records),
        fixed=fixed,
        last_affected=last_affected,
        url=f"https://osv.dev/vulnerability/{first['id']}",
    )


def _ranges(package: Package, record: dict) -> Iterable[list[dict]]:
    for affected in record.get("affected", ()):
        named = affected.get("package", {})
        if (
            named.get("name", "").lower() == package.name.lower()
            and named.get("ecosystem", "").partition(":")[0]
            == package.ecosystem.partition(":")[0]
        ):
            for entry in affected.get("ranges", ()):
                if entry.get("type") != "GIT":
                    yield entry.get("events", [])


def _is_affected(package: Package, record: dict) -> bool:
    return any(
        versions.contains(events, package.version) for events in _ranges(package, record)
    )


def _limits(package: Package, records: list[dict]) -> tuple[str | None, str | None]:
    """Return the first fixed version, or else the last one known to be affected."""
    fixed, last = [], []
    for record in records:
        for events in _ranges(package, record):
            if not versions.contains(events, package.version):
                continue
            for event in events:
                for kind, value in event.items():
                    if (
                        kind in ("fixed", "last_affected")
                        and versions.is_version(value) and len(value) <= 100
                        and versions.compare(value, package.version) >= 0
                    ):
                        (fixed if kind == "fixed" else last).append(value)
    if fixed:
        return min(fixed, key=versions.key), None
    return None, min(last, key=versions.key, default=None)


def _severity(records: list[dict]) -> str:
    if any(record["id"].startswith("MAL-") for record in records):
        return "critical"  # the package itself is an attack
    for record in records:
        rating = str(record.get("database_specific", {}).get("severity", "")).lower()
        if rating in _RATINGS:
            return _RATINGS[rating]
    scores = [
        score
        for record in records
        for entry in (*record.get("severity", ()),
                      *(s for a in record.get("affected", ()) for s in a.get("severity", ())))
        if entry.get("type") == "CVSS_V3" and (score := _score(entry["score"])) is not None
    ]
    if not scores:
        return "medium"  # not rated, or only in a way that is not read here
    score = max(scores)
    return ("critical" if score >= 9 else "high" if score >= 7
            else "medium" if score >= 4 else "low")


_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_WEIGHTS["I"] = _WEIGHTS["A"] = _WEIGHTS["C"]
_PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _score(vector: str) -> float | None:
    """The base score of a CVSS 3 vector, as its specification defines it."""
    metrics = dict(part.split(":", 1) for part in vector.split("/") if ":" in part)
    try:
        weights = {name: table[metrics[name]] for name, table in _WEIGHTS.items()}
        changed = {"U": False, "C": True}[metrics["S"]]
        privileges = _PRIVILEGES[metrics["S"]][metrics["PR"]]
    except KeyError:
        return None
    lost = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
    impact = (
        7.52 * (lost - 0.029) - 3.25 * (lost - 0.02) ** 15 if changed else 6.42 * lost
    )
    if impact <= 0:
        return 0.0
    ease = 8.22 * weights["AV"] * weights["AC"] * privileges * weights["UI"]
    total = min((impact + ease) * (1.08 if changed else 1), 10)
    # Round up to one decimal, without the errors of binary fractions.
    whole = round(total * 100_000)
    return whole / 100_000 if whole % 10_000 == 0 else (whole // 10_000 + 1) / 10
