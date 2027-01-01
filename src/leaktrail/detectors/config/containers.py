"""Checks for Docker Compose and Kubernetes."""

import re
from collections.abc import Iterator

from leaktrail.detectors.config import yaml

_SOCKET = re.compile(r"/(?:var/)?run/(?:docker|containerd/containerd|crio/crio|podman/podman)\.sock\b")
# Programs that are often left without a password, or with a weak one.
_DATABASE_PORTS = frozenset((
    "1433", "2375", "3306", "5432", "5984", "6379", "9200", "11211", "27017",
))
_PORT = re.compile(r"(?:(\[[0-9a-f:.]{1,45}\]|[\w.-]{1,99}):)?(\d{1,5}):(\d{1,5})(?:/tcp)?")
_LOCAL = re.compile(r"(?i)127\.|localhost|\[?::1\]?$")
_PASSWORD = re.compile(r"(?i)(?:password|passwd|_pass|_pwd)$")
_DEFAULTS = frozenset(
    "admin administrator password passw0rd root toor postgres mysql guest test changeme "
    "change_me secret default 1234 12345 123456 12345678 example minioadmin".split()
)
_WITHOUT_PASSWORD = {
    "POSTGRES_HOST_AUTH_METHOD": ("trust",),
    "MYSQL_ALLOW_EMPTY_PASSWORD": ("yes", "true", "1"),
    "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD": ("yes", "true", "1"),
    "ALLOW_EMPTY_PASSWORD": ("yes", "true", "1"),
}
_HOST_ACCESS = frozenset(("hostPID", "hostIPC", "hostNetwork"))
_DANGEROUS_RIGHTS = frozenset(("ALL", "SYS_ADMIN", "CAP_SYS_ADMIN"))


def find_compose(text: str, path: str) -> Iterator[tuple[int, str, bool]]:
    ports: dict[tuple[str | int, ...], dict[str, tuple[str, int]]] = {}  # written as objects
    for entry in yaml.read(text):
        key, value, start = entry.key, entry.value, entry.start
        if key == "privileged" and value == "true":
            yield start, "cfg-container-privileged", True
        elif key == "cap_add" and any(
            right.upper() in _DANGEROUS_RIGHTS for right in yaml.texts(value)
        ):
            yield start, "cfg-container-privileged", False
        elif (key == "volumes" or key == "source" and "volumes" in entry.path) and (
            _SOCKET.search(value)
        ):
            yield start, "cfg-container-socket", True
        elif entry.path[-3:-2] == ("ports",) and key in ("target", "published", "host_ip"):
            ports.setdefault(entry.path[:-1], {})[key] = value, start
        elif key == "ports":
            for port in yaml.texts(value):
                published = _PORT.fullmatch(port)
                if published and published[3] in _DATABASE_PORTS and not (
                    published[1] and _LOCAL.match(published[1])
                ):
                    yield start, "cfg-database-port", False
                    break
        elif "environment" in entry.path:
            if key == "environment":  # - NAME=value
                key, _, value = value.partition("=")
            if _has_known_password(key, value):
                yield start, "cfg-default-password", False
    for port in ports.values():
        target, start = port.get("target", ("", 0))
        address = port.get("host_ip", ("", 0))[0]
        if target in _DATABASE_PORTS and "published" in port and not _LOCAL.match(address):
            yield start, "cfg-database-port", False


def _has_known_password(name: str, value: str) -> bool:
    return bool(_PASSWORD.search(name)) and value.lower() in _DEFAULTS or (
        value.lower() in _WITHOUT_PASSWORD.get(name.upper(), ()))


def find_kubernetes(text: str, path: str) -> Iterator[tuple[int, str, bool]]:
    if "apiVersion:" not in text or "kind:" not in text:
        return
    document, kind = -1, ""
    rules: dict[tuple[str | int, ...], dict[str, int]] = {}
    for entry in yaml.read(text):
        names, key, value, start = entry.path, entry.key, entry.value, entry.start
        if entry.document != document:
            document, kind, rules = entry.document, "", {}
        if names == ("kind",):
            kind = value
        elif key == "privileged" and value == "true" and "securityContext" in names:
            yield start, "cfg-container-privileged", True
        elif names[-2:-1] == ("capabilities",) and key == "add" or (
            names[-3:-1] == ("capabilities", "add")
        ):
            if any(right.upper() in _DANGEROUS_RIGHTS for right in yaml.texts(value)):
                yield start, "cfg-container-privileged", False
        elif key in _HOST_ACCESS and value == "true":
            yield start, "cfg-kubernetes-host-access", False
        elif key == "path" and "hostPath" in names and _SOCKET.search(value):
            yield start, "cfg-container-socket", True
        elif names[:1] == ("rules",) and key in ("verbs", "resources") and len(names) > 2:
            if kind in ("Role", "ClusterRole") and "*" in yaml.texts(value):
                wide = rules.setdefault(names[:2], {})
                wide[key] = start
                if len(wide) == 2:
                    yield start, "cfg-kubernetes-all-rights", True
        elif names == ("roleRef", "name") and value == "cluster-admin":
            yield start, "cfg-kubernetes-all-rights", False
