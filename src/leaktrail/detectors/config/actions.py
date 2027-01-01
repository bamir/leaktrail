"""Checks for GitHub Actions, which often hold the keys to publish a project."""

import re
from collections.abc import Iterator

from leaktrail.detectors.config import commands, yaml

# What anyone on GitHub can choose, by opening an issue or a pull request.
_UNTRUSTED = re.compile(
    r"(?i)\bgithub\.(?:head_ref\b|event\.(?:"
    r"(?:issue|pull_request|discussion)\.(?:title|body)\b"
    r"|(?:comment|review|review_comment)\.body\b"
    r"|pull_request\.head\.(?:ref|label|repo\.default_branch)\b"
    r"|workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:name|email)))\b"
    r"|(?:head_commit|commits(?:\.\*|\[\d{1,3}\]))\.(?:message|author\.(?:name|email))\b"
    r"|pages(?:\.\*|\[\d{1,3}\])\.page_name\b))"
)
_EXPRESSION = re.compile(r"\$\{\{([^{}]{1,500})\}\}")
# These only give true or false.
_TESTS = re.compile(
    r"(?i)\b(?:contains|startsWith|endsWith)\([^()]{0,300}\)"
    r"|[\w.]{1,100}\s{0,5}[!=]=\s{0,5}(?:'[^']{0,200}'|[\w.]{1,100})"
)
_ALL_SECRETS = re.compile(r"(?i)\btojson\(\s{0,9}secrets\s{0,9}\)")
# Code of whoever opened the pull request.
_THEIR_CODE = re.compile(
    r"(?i)github\.head_ref\b|github\.event\.pull_request\.head\.(?:sha|ref)\b"
    r"|github\.event\.workflow_run\.head_(?:sha|branch)\b|refs/pull/"
    r"|github\.event\.pull_request\.number\b"
)
# These start for anyone, and can use the secrets of the repository.
_OPEN_TO_ALL = frozenset((
    "issues", "issue_comment", "discussion", "discussion_comment", "pull_request_target",
    "workflow_run", "gollum",
))
_RUNS_THEIR_CODE = frozenset(("pull_request_target", "workflow_run", "issue_comment"))
# A condition that probably keeps strangers out.
_GUARD = re.compile(
    r"(?i)label|author_association|\.fork\b|full_name|head_repository|permission"
    # Naming who may run it is a guard. Leaving out one bot is not.
    r"|(?:\b(?:triggering_)?actor|\buser\.login)\s{0,5}(?:==|\))"
    r"|==\s{0,5}github\.(?:(?:triggering_)?actor\b|event\.[\w.]{1,60}\.login\b)")
_ACTION = re.compile(r"([\w.-]{1,100})/[\w./-]{1,300}@([^\s@]{1,200})")
_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_VERSION = re.compile(r"(?:[\w.-]{1,60}/)?v?\d[\w.+-]{0,60}")
_OWN_ACTIONS = frozenset(("actions", "github"))


def find(text: str, path: str) -> Iterator[tuple[int, str, bool]]:
    triggers: set[str] = set()
    conditions: dict[tuple[str | int, ...], bool] = {}  # of each job and step
    checkouts: list[tuple[int, tuple[str | int, ...]]] = []
    last_run: dict[tuple[str | int, ...], int] = {}  # the last thing that each job runs
    uses: dict[tuple[str | int, ...], str] = {}  # the action of each step
    injected: list[int] = []
    for entry in yaml.read(text):
        names, value, key = entry.path, entry.value, entry.key
        if names[:1] == ("on",):
            triggers.update(
                [names[1]] if len(names) > 1 and isinstance(names[1], str)
                else re.findall(r"\w{1,50}", value)
            )
            continue
        parent = names[:-1]
        if key == "if" and _GUARD.search(value):
            conditions[parent] = True
        elif key == "uses":
            uses[parent] = value
            if value.startswith("./"):
                last_run[names[:2]] = entry.start
            yield from _unpinned(value, entry.start)
        elif key == "run":
            last_run[names[:2]] = entry.start
            yield from commands.find(value, entry.start)
        elif key == "permissions" and value == "write-all":
            yield entry.start, "cfg-actions-all-permissions", True
        elif key in ("ref", "repository") and names[-2:-1] == ("with",) and (
            _THEIR_CODE.search(value)
        ):
            checkouts.append((entry.start, names[:-2]))
        if key == "run" or key == "script" and names[-2:-1] == ("with",):
            for expression in _EXPRESSION.finditer(value):
                if _UNTRUSTED.search(_TESTS.sub("", expression.group(1))):
                    # In a block, the position is that of the line.
                    injected.append(entry.start + expression.start())
        for found in _ALL_SECRETS.finditer(value):
            yield entry.start + found.start(), "cfg-actions-all-secrets", True

    for start in injected:
        yield start, "cfg-actions-script-injection", bool(triggers & _OPEN_TO_ALL)
    if triggers & _RUNS_THEIR_CODE:
        for start, step in checkouts:
            # The action can be named after its settings.
            if not uses.get(step, "").startswith("actions/checkout@"):
                continue
            job = step[:2]
            is_guarded = conditions.get(job, False) or conditions.get(step, False)
            yield start, "cfg-actions-untrusted-checkout", (
                not is_guarded and last_run.get(job, 0) > start)


def _unpinned(value: str, start: int) -> Iterator[tuple[int, str, bool]]:
    action = _ACTION.fullmatch(value)
    if action is None or action[1].lower() in _OWN_ACTIONS or _COMMIT.fullmatch(action[2]):
        return
    # A version can be moved too, but a branch is meant to.
    yield start, "cfg-actions-unpinned", not _VERSION.fullmatch(action[2])
