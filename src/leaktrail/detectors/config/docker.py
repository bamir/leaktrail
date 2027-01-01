"""Checks for Dockerfiles and shell scripts."""

import re
from collections.abc import Iterator

from leaktrail.detectors.config import commands

_INSTRUCTION = re.compile(r"(?im)^[ \t]{0,40}(FROM|USER|ENTRYPOINT|CMD)[ \t]{1,40}([^\n]{1,500})")
_FROM = re.compile(r"(?i)(?:--platform=\S{1,100}\s{1,9})?([^\s#]{1,300})(?:\s{1,9}AS\s{1,9}([\w.-]{1,100}))?")
_ROOT = re.compile(r"(?i)(?:root|0)(?::\S{1,50})?")
# These start as root on purpose, and then switch to another user themselves.
_SWITCHES_ITSELF = re.compile(
    r"(?i)(?:^|/)(?:postgres|postgis|mysql|mariadb|redis|valkey|mongo|nginx|httpd|memcached|"
    r"rabbitmq|traefik|caddy|haproxy|registry|wordpress|php)(?::|@|$)"
)
_OTHER_USER = re.compile(r"(?i)non-?root|rootless|unprivileged|chiseled")


def find(text: str, path: str) -> Iterator[tuple[int, str, bool]]:
    yield from commands.find(text)
    stages: dict[str, str | None] = {}  # the user that each stage ends with
    name = image = ""
    user: str | None = None
    start = user_start = -1
    does_run = False
    for found in _INSTRUCTION.finditer(text):
        word, rest = found[1].upper(), found[2].strip()
        if word == "FROM":
            if start >= 0:
                stages[name] = user
            source = _FROM.match(rest)
            image = source[1] if source else ""
            name = (source[2] or "").lower() if source else ""
            start, does_run = found.start(1), False
            is_stage = image.lower() in stages
            user = stages.get(image.lower())
            user_start = start
            if source and not is_stage and _is_unpinned(image):
                yield start, "cfg-docker-unpinned-image", True
        elif word == "USER":
            if rest:
                user, user_start = rest.split()[0], found.start(1)
        else:
            does_run = True
    if start < 0 or "$" in (user or ""):
        return
    if user is not None:
        if _ROOT.fullmatch(user):
            yield user_start, "cfg-docker-root", True
    elif does_run and not _SWITCHES_ITSELF.search(image) and not _OTHER_USER.search(image):
        yield start, "cfg-docker-root", False


def find_in_script(text: str, path: str) -> Iterator[tuple[int, str, bool]]:
    yield from commands.find(text)


def _is_unpinned(image: str) -> bool:
    if image.lower() == "scratch" or "$" in image or "@" in image:
        return False
    tag = image.rpartition("/")[2].partition(":")[2]
    return tag in ("", "latest")
