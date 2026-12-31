"""Read names and exact versions from dependency files.

These files come from the scanned repository, so nothing in them is trusted.
No package manager is started, because that could run code of the repository.
"""

import json
import re
import tomllib
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from xml.etree import ElementTree

from leaktrail.dependencies.versions import is_version


@dataclass(frozen=True)
class Package:
    ecosystem: str  # as OSV names it
    name: str
    version: str


@dataclass
class Dependencies:
    # For each package: the files that name it -> only used for development.
    packages: dict[Package, dict[str, bool]] = field(default_factory=dict)
    # Dependencies without an exact version, which cannot be compared.
    unpinned: int = 0
    unreadable: int = 0  # files


# A parser yields (name, version, only for development). The version is None
# when the file does not give an exact one.
_Entry = tuple[str, str | None, bool]
_Parser = Callable[[str], Iterator[_Entry]]

# Addresses can hold passwords, so only plain names and versions may pass.
_NAME = re.compile(r"[@A-Za-z0-9_][A-Za-z0-9_.@/:~+-]{0,200}")
_VERSION = re.compile(r"[vV]?\d[A-Za-z0-9_.+!~-]{0,99}")
_EXACT = re.compile(r"[=vV]{0,2}\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]{1,50})?")
_MAX_HEADER = 8192  # WordPress reads no further either


def is_dependency_file(path: str) -> bool:
    return _reader(path) is not None


def add(found: Dependencies, path: str, text: str, others: Collection[str]) -> None:
    """Add what one file names. The others are all dependency files at HEAD."""
    ecosystem, parser = _reader(path)
    if _is_covered(path, others):
        return
    try:
        entries = list(parser(text.removeprefix("\ufeff")))
    except (ValueError, TypeError, AttributeError, KeyError, SyntaxError,
            RecursionError):  # not the expected format; SyntaxError is for XML
        found.unreadable += 1
        return
    for name, version, development in entries:
        if (
            not isinstance(name, str) or not isinstance(version, str)
            or not _NAME.fullmatch(name) or "://" in name
            or not _VERSION.fullmatch(version)
        ):
            found.unpinned += 1
            continue
        package = Package(ecosystem, _normal(ecosystem, name), version)
        paths = found.packages.setdefault(package, {})
        paths[path] = paths.get(path, True) and development


def _normal(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem in ("Packagist", "WordPress:Plugin",
                                         "WordPress:Theme") else name


def _reader(path: str) -> tuple[str, _Parser] | None:
    parts = PurePosixPath(path.lower()).parts
    if not parts or "node_modules" in parts:
        return None
    name = parts[-1]
    in_plugin = "wp-content/plugins/" in path.lower()
    if name == "installed.json" and parts[-3:-1] == ("vendor", "composer") and not in_plugin:
        return "Packagist", _composer_lock
    if "vendor" in parts:  # copies of other projects, with files of their own
        return None
    if name in _FILES and not in_plugin:
        return _FILES[name]
    if name.endswith(".txt") and not in_plugin and (
        "requirements" in name or parts[-2:-1] == ("requirements",)
    ):
        return "PyPI", _requirements
    if name.endswith((".csproj", ".fsproj", ".vbproj")):
        return "NuGet", _nuget_project
    # The parts of a plugin are updated by its maker, so only the plugin itself
    # is looked up. Both names here are the folder name on wordpress.org.
    if found := _WORDPRESS_PLUGIN.search(path):
        slug = found.group(1) or found.group(2)
        return "WordPress:Plugin", _wordpress_header("Plugin", slug)
    if found := _WORDPRESS_THEME.search(path):
        return "WordPress:Theme", _wordpress_header("Theme", found.group(1))
    if parts[-2:] == ("wp-includes", "version.php"):
        return "Bitnami", _wordpress_core
    return None


def _is_covered(path: str, others: Collection[str]) -> bool:
    """Whether a lock file with exact versions belongs to this file."""
    file = PurePosixPath(path)
    name = file.name.lower()
    locks = _LOCKS.get(name) or _LOCKS.get(file.suffix.lower(), ())
    # Workspaces keep one lock file in a folder above.
    return any(str(folder / lock) in others for folder in file.parents for lock in locks)


# JavaScript


def _npm_lock(text: str) -> Iterator[_Entry]:
    lock = json.loads(text)
    if "packages" not in lock:
        yield from _old_npm_lock(lock)
        return
    for path, entry in lock["packages"].items():
        name = path.rpartition("node_modules/")[2]
        # The others are parts of this project itself.
        if "node_modules/" in path and not entry.get("link"):
            yield entry.get("name", name), entry.get("version"), bool(entry.get("dev"))


def _old_npm_lock(lock: dict) -> Iterator[_Entry]:
    waiting = [lock]
    while waiting:
        for name, entry in waiting.pop().get("dependencies", {}).items():
            version = entry.get("version")
            if version.startswith("npm:"):  # installed under another name
                name, _, version = version[4:].rpartition("@")
            yield name, version, bool(entry.get("dev"))
            waiting.append(entry)


def _yarn_lock(text: str) -> Iterator[_Entry]:
    name = None
    for line in text.splitlines():
        if line and line[0] not in " \t#":
            # "react@^18.0.0", or "alias@npm:react@^18.0.0"
            first = line.rstrip(":").split(",")[0].strip().strip('"')
            name, _, wanted = first[1:].partition("@")
            name = first[0] + name
            wanted = wanted.removeprefix("npm:")
            if not wanted or wanted.startswith(("workspace:", "link:", "portal:", "file:")):
                name = None
            elif "@" in wanted[1:] and not wanted.startswith("patch:") and "://" not in wanted:
                name = wanted.rpartition("@")[0]
        elif name and line.startswith(("  version ", "  version: ")):
            yield name, line.split(None, 1)[1].strip().strip('"'), False
            name = None


# "/@scope/name/1.0.0:" in old files, "'@scope/name@1.0.0(peer@2.0.0)':" in new ones
_PNPM = re.compile(
    r"  ['\"]?/?((?:@[\w.-]{1,100}/)?[\w.-]{1,150})[@/](\d[\w.+-]{0,99})[^:]{0,2000}:"
)


def _pnpm_lock(text: str) -> Iterator[_Entry]:
    section = ""
    for line in text.splitlines():
        if line[:1].strip():
            section = line
        elif section == "packages:" and (found := _PNPM.match(line)):
            # Old files add the versions of other packages after a "_".
            yield found.group(1), found.group(2).partition("_")[0], False


def _package_json(text: str) -> Iterator[_Entry]:
    project = json.loads(text)
    for group in ("dependencies", "optionalDependencies", "devDependencies"):
        for name, version in project.get(group, {}).items():
            if not version.startswith(("workspace:", "file:", "link:")):
                yield name, _exact(version), group == "devDependencies"


def _exact(version: str) -> str | None:
    return version.lstrip("=") if _EXACT.fullmatch(version) else None


# PHP


def _composer_lock(text: str) -> Iterator[_Entry]:
    lock = json.loads(text)
    if isinstance(lock, list):  # installed.json of Composer 1
        lock = {"packages": lock}
    development = set(lock.get("dev-package-names", ()))
    for group in ("packages", "packages-dev"):
        for entry in lock.get(group) or ():
            is_development = group == "packages-dev" or entry["name"] in development
            yield entry["name"], entry.get("version"), is_development


def _composer_json(text: str) -> Iterator[_Entry]:
    project = json.loads(text)
    for group in ("require", "require-dev"):
        for name, version in dict(project.get(group) or {}).items():
            if "/" in name:  # the others are PHP itself and its extensions
                yield name, _exact(version), group == "require-dev"


# Python

_REQUIREMENT = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._-]{0,100})\s{0,9}(?:\[[^\]]{0,200}\])?\s{0,9}"
    r"(?:={2,3}\s{0,9}([A-Za-z0-9.!+_-]{1,100})(?=[\s;\\#]|$)(?!\s{0,9},))?"
)


def _requirement(line: str, development: bool = False) -> _Entry:
    found = _REQUIREMENT.match(line)
    # Anything else is an address, which may hold a password.
    return (found.group(1), found.group(2), development) if found else ("", None, False)


def _requirements(text: str) -> Iterator[_Entry]:
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith(("#", "-")):
            yield _requirement(line)


def _pyproject(text: str) -> Iterator[_Entry]:
    project = tomllib.loads(text)
    for line in project.get("project", {}).get("dependencies", ()):
        yield _requirement(line)
    poetry = project.get("tool", {}).get("poetry", {})
    for name, version in poetry.get("dependencies", {}).items():
        if name != "python":
            yield name, _exact(version) if isinstance(version, str) else None, False


def _python_lock(text: str) -> Iterator[_Entry]:
    for entry in tomllib.loads(text).get("package", ()):
        source = entry.get("source", {})
        kind = source.get("type", "legacy")
        # Leave out the project itself, and code from other places.
        if kind == "legacy" and not source.keys() & {
            "editable", "virtual", "directory", "path", "git"
        }:
            yield entry["name"], entry.get("version"), entry.get("category") == "dev"


def _pipfile_lock(text: str) -> Iterator[_Entry]:
    lock = json.loads(text)
    for group in ("default", "develop"):
        for name, entry in lock.get(group, {}).items():
            version = entry.get("version", "").removeprefix("==")
            yield name, version, group == "develop"


# Go


def _go_mod(text: str) -> Iterator[_Entry]:
    required, replaced = {}, {}
    block = ""
    for line in text.splitlines():
        words = line.partition("//")[0].split()
        if not words:
            continue
        if words == [")"]:
            block = ""
            continue
        if words[-1] == "(":
            block = words[0]
            continue
        if not block:
            directive, words = words[0], words[1:]
        else:
            directive = block
        if directive == "require" and len(words) == 2:
            required[words[0].strip('"')] = words[1]
        elif directive == "replace" and "=>" in words:
            # Without a version, it is replaced by a folder of the project.
            replaced[words[0]] = words[words.index("=>") + 1 :]
    for name, version in required.items():
        if name in replaced:
            if len(replaced[name]) != 2:
                continue
            name, version = replaced[name]
        yield name, version.removeprefix("v"), False


# Java


def _xml(text: str) -> ElementTree.Element:
    # A document type can define text that expands to fill the memory.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("document types are not read")
    root = ElementTree.fromstring(re.sub(r"^\s*<\?xml[^>]{0,200}\?>", "", text, count=1))
    for element in root.iter():
        if isinstance(element.tag, str):
            element.tag = element.tag.rpartition("}")[2]
    return root


def _maven(text: str) -> Iterator[_Entry]:
    root = _xml(text)
    values = {
        f"${{{entry.tag}}}": (entry.text or "").strip()
        for entry in root.iterfind("properties/*")
    }
    for name in ("version", "groupId"):
        own = root.findtext(name) or root.findtext(f"parent/{name}") or ""
        values[f"${{project.{name}}}"] = own.strip()
    managed = {
        tuple((entry.findtext(part) or "").strip() for part in ("groupId", "artifactId"))
        for entry in root.iterfind("dependencyManagement/dependencies/dependency")
        if entry.findtext("version")
    }
    for entry in root.iter("dependency"):
        group, artifact, version, scope = (
            (entry.findtext(part) or "").strip()
            for part in ("groupId", "artifactId", "version", "scope")
        )
        if not version and (group, artifact) in managed:
            continue  # listed with its version elsewhere in this file
        group, version = values.get(group, group), values.get(version, version)
        yield f"{group}:{artifact}", version or None, scope == "test"


_GRADLE_LOCK = re.compile(r"([\w.-]{1,150}:[\w.-]{1,150}):([\w.+-]{1,100})=(.*)")
_GRADLE = re.compile(
    r"^\s{0,40}(api|implementation|compile|compileOnly|runtimeOnly|annotationProcessor|"
    r"kapt|classpath|testImplementation|testRuntimeOnly|androidTestImplementation)"
    r"[ (]{1,3}[\"']([\w.-]{1,150}:[\w.-]{1,150}):([^\"'\s:@]{1,100})[\"':@]",
    re.MULTILINE,
)


def _gradle_lock(text: str) -> Iterator[_Entry]:
    for line in text.splitlines():
        if found := _GRADLE_LOCK.fullmatch(line.strip()):
            uses = found.group(3).lower().split(",")
            yield found.group(1), found.group(2), all("test" in use for use in uses)


def _gradle(text: str) -> Iterator[_Entry]:
    for use, name, version in _GRADLE.findall(text):
        # "1.+" and "$version" are not exact versions.
        exact = version if is_version(version) and not version.endswith("+") else None
        yield name, exact, "test" in use.lower()


# C#


def _nuget_lock(text: str) -> Iterator[_Entry]:
    for packages in json.loads(text)["dependencies"].values():
        for name, entry in packages.items():
            if entry.get("type") != "Project":
                yield name, entry.get("resolved"), False


def _nuget_project(text: str) -> Iterator[_Entry]:
    for entry in _xml(text).iter():
        if entry.tag in ("PackageReference", "PackageVersion") and entry.get("Include"):
            version = entry.get("Version") or entry.findtext("Version")
            yield entry.get("Include"), version, False


def _nuget_packages(text: str) -> Iterator[_Entry]:
    for entry in _xml(text).iter("package"):
        yield entry.get("id"), entry.get("version"), (
            entry.get("developmentDependency") == "true"
        )


# Rust and Ruby


def _cargo_lock(text: str) -> Iterator[_Entry]:
    for entry in tomllib.loads(text).get("package", ()):
        if entry.get("source", "").startswith("registry+"):
            yield entry["name"], entry.get("version"), False


_GEM = re.compile(r"    ([\w.-]{1,150}) \((\d[\w.]{0,99})(?:-[\w.-]{1,100})?\)")


def _gemfile_lock(text: str) -> Iterator[_Entry]:
    section = ""
    for line in text.splitlines():
        if line[:1].strip():
            section = line.strip()
        elif section == "GEM" and (found := _GEM.fullmatch(line)):
            yield found.group(1), found.group(2), False


# WordPress

_WORDPRESS_PLUGIN = re.compile(
    r"(?:^|/)plugins/(?:([\w.-]{1,150})/[^/]{1,200}|([\w.-]{1,150}))\.php$"
)
_WORDPRESS_THEME = re.compile(r"(?:^|/)themes/([\w.-]{1,150})/style\.css$")


def _wordpress_header(kind: str, slug: str) -> _Parser:
    def parse(text: str) -> Iterator[_Entry]:
        header = text[:_MAX_HEADER]
        # Most files of a plugin have no header, and are not its main file.
        if _header_field(header, f"{kind} Name"):
            yield slug, _header_field(header, "Version"), False

    return parse


def _header_field(text: str, name: str) -> str | None:
    found = re.search(
        rf"^(?:[ \t]{{0,50}}<\?php)?[ \t/*#@]{{0,50}}{name}:([^\r\n]{{1,200}})",
        text, re.MULTILINE | re.IGNORECASE,
    )
    return found.group(1).replace("*/", "").strip() or None if found else None


_WORDPRESS_VERSION = re.compile(r"\$wp_version\s{0,9}=\s{0,9}['\"]([^'\"\r\n]{1,60})['\"]")


def _wordpress_core(text: str) -> Iterator[_Entry]:
    if found := _WORDPRESS_VERSION.search(text):
        yield "wordpress", found.group(1), False


_FILES: dict[str, tuple[str, _Parser]] = {
    "package-lock.json": ("npm", _npm_lock),
    "npm-shrinkwrap.json": ("npm", _npm_lock),
    "yarn.lock": ("npm", _yarn_lock),
    "pnpm-lock.yaml": ("npm", _pnpm_lock),
    "package.json": ("npm", _package_json),
    "composer.lock": ("Packagist", _composer_lock),
    "composer.json": ("Packagist", _composer_json),
    "poetry.lock": ("PyPI", _python_lock),
    "uv.lock": ("PyPI", _python_lock),
    "pdm.lock": ("PyPI", _python_lock),
    "pipfile.lock": ("PyPI", _pipfile_lock),
    "pyproject.toml": ("PyPI", _pyproject),
    "go.mod": ("Go", _go_mod),
    "pom.xml": ("Maven", _maven),
    "gradle.lockfile": ("Maven", _gradle_lock),
    "build.gradle": ("Maven", _gradle),
    "build.gradle.kts": ("Maven", _gradle),
    "packages.lock.json": ("NuGet", _nuget_lock),
    "directory.packages.props": ("NuGet", _nuget_project),
    "packages.config": ("NuGet", _nuget_packages),
    "cargo.lock": ("crates.io", _cargo_lock),
    "gemfile.lock": ("RubyGems", _gemfile_lock),
}

_JAVASCRIPT_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
                     "pnpm-lock.yaml")
_NUGET_LOCKS = ("packages.lock.json", "Directory.Packages.props")
_LOCKS = {
    "package.json": _JAVASCRIPT_LOCKS,
    "composer.json": ("composer.lock",),
    "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock"),
    "build.gradle": ("gradle.lockfile",),
    "build.gradle.kts": ("gradle.lockfile",),
    ".csproj": _NUGET_LOCKS,
    ".fsproj": _NUGET_LOCKS,
    ".vbproj": _NUGET_LOCKS,
}
