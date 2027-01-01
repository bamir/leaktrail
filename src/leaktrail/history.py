"""Read every unique piece of content in a git repository's history.

The repository may be hostile, so git is only used to list and print stored
objects. Nothing here checks out files, runs hooks or contacts a remote.
"""

import os
import re
import subprocess
import tempfile
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
_BINARY_CHECK_BYTES = 8000
_MAX_ERROR_BYTES = 2000
_CHUNK_BYTES = 64 * 1024
_BLAMED_LINE = re.compile(rb"([0-9a-f]{40}|[0-9a-f]{64}) \d+ (\d+)(?: \d+)?\r?$")

# Variables that would point git at a different repository than the one asked
# for. They are set, for example, when LeakTrail is started from a git hook.
_REDIRECTING_VARIABLES = (
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_SHALLOW_FILE",
)


class HistoryError(Exception):
    """The history could not be read completely."""


@dataclass(frozen=True)
class Item:
    """One unique piece of text from the history."""

    kind: str  # "file", "commit message" or "tag message"
    object_id: str
    path: str  # empty for commit messages
    text: str = field(repr=False)


@dataclass(frozen=True)
class Change:
    """A file that is different in the next commit."""

    path: str
    old: str | None = field(repr=False)  # None when it is new or not text
    new: str | None = field(repr=False)  # None when it is removed or not text
    is_large: bool = False  # the new contents were not read


@dataclass
class ReadStats:
    files: int = 0
    messages: int = 0
    skipped_binary: int = 0
    skipped_large: int = 0
    missing: int = 0


class Repository:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        if not self.path.is_dir():
            raise HistoryError(f"not a folder: {self.path}")
        self._git = _find_git(top_folder(self.path))
        self._environment = _git_environment()
        answer = self._run("rev-parse", "--is-shallow-repository")
        self.is_shallow = answer.strip() == b"true"

    def read(
        self, stats: ReadStats, max_bytes: int = DEFAULT_MAX_BYTES
    ) -> Iterator[Item]:
        """Yield each unique file version and message once, updating stats."""
        contents = self._start(
            "cat-file", "--batch", stdin=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
        try:
            for kind, object_id, size, path in self._list_objects(stats):
                if kind == "tree":
                    continue
                if size > max_bytes:
                    stats.skipped_large += 1
                    continue
                data = _request(contents, object_id)
                if kind != "blob":
                    stats.messages += 1
                    # Headers (author, signature, ...) end at the first blank line.
                    message = data.partition(b"\n\n")[2]
                    yield Item(
                        f"{kind} message",
                        object_id,
                        path if kind == "tag" else "",
                        message.decode("utf-8", "replace"),
                    )
                    continue
                text = _decode(data)
                if text is None:
                    stats.skipped_binary += 1
                    continue
                stats.files += 1
                yield Item("file", object_id, path, text)
        finally:
            _stop(contents)

    def changes(
        self, files: Collection[str]
    ) -> Iterator[tuple[int, str, list[tuple[str, str]]]]:
        """Yield (position, commit, [(file version, path), ...]), oldest first.

        Every commit is listed, but only with the given file versions that it
        added. A commit always comes after its parents.
        """
        errors = tempfile.TemporaryFile()
        listing = self._start(
            "rev-list", "--all", "--missing=print", "--date-order", "--reverse",
            stderr=errors,
        )
        # Unlike git log, diff-tree ignores the settings that make git start a
        # program to check signatures.
        details = self._start(
            "diff-tree", "--stdin", "--always", "--root", "-r", "-c", "--raw", "-z",
            "--no-abbrev", "--no-renames", "--no-relative", "--no-ext-diff",
            "--no-textconv",
            stdin=listing.stdout,
            stderr=subprocess.DEVNULL,
        )
        listing.stdout.close()
        position, commit = -1, ""
        found: list[tuple[str, str]] = []
        try:
            fields = _split(details.stdout)
            for entry in fields:
                if not entry.startswith(b":"):
                    if commit:
                        yield position, commit, found
                    # A missing commit is printed on a line of its own before it.
                    commit = entry.rpartition(b"\n")[2].decode()
                    position, found = position + 1, []
                    continue
                path = next(fields, b"")
                # ":modes ids status", with one colon, mode and id per parent.
                # The last id is the content after the commit.
                object_id = entry.split(b" ")[-2].decode()
                if object_id in files:
                    found.append((object_id, path.decode("utf-8", "replace")))
            if listing.wait() != 0:
                errors.seek(0)
                raise HistoryError(_describe(errors.read(_MAX_ERROR_BYTES)))
            if details.wait() != 0:
                raise HistoryError("git stopped while reading the changes")
            if commit:
                yield position, commit, found
        finally:
            _stop(details)
            _stop(listing)
            errors.close()

    def branches(self) -> dict[str, list[str]]:
        """Return the names of the branches for each different set of files.

        The key is the id of the folder in the last commit of these branches. This
        includes the branches of a server, as they were when last downloaded.
        """
        names: dict[str, list[str]] = {}
        listing = self._run(
            "for-each-ref", "--format=%(tree) %(symref) %(refname)", "refs/heads", "refs/remotes"
        )
        for line in listing.splitlines():
            tree, pointer, name = line.split(b" ", 2)
            # "origin/HEAD" is only another name for a branch.
            if tree and not pointer:
                names.setdefault(tree.decode(), []).append(
                    name.split(b"/", 2)[2].decode("utf-8", "replace")
                )
        return names

    def files_in(self, tree: str, files: Collection[str]) -> Iterator[tuple[str, str]]:
        """Yield (file version, path) for each given file version in a folder."""
        listing = self._start(
            "ls-tree", "-r", "-z", "--full-tree", tree, stderr=subprocess.DEVNULL
        )
        try:
            for entry in _split(listing.stdout):
                details, _, path = entry.partition(b"\t")
                object_id = details.split(b" ")[2].decode()
                if object_id in files:
                    yield object_id, path.decode("utf-8", "replace")
            if listing.wait() != 0:
                raise HistoryError("git could not list the files of a branch")
        finally:
            _stop(listing)

    def current_paths(self, files: Collection[str]) -> dict[str, set[str]]:
        """Return the paths at HEAD of each given file version that is there."""
        paths: dict[str, set[str]] = {}
        try:
            self._run("rev-parse", "--verify", "--quiet", "HEAD")
        except HistoryError:
            # Nothing has been committed on this branch yet. If HEAD does not
            # even name a branch, it is damaged, and this raises an error.
            self._run("symbolic-ref", "--quiet", "HEAD")
            return paths
        listing = self._start(
            "ls-tree", "-r", "-z", "--full-tree", "HEAD", stderr=subprocess.DEVNULL
        )
        try:
            for entry in _split(listing.stdout):
                details, _, path = entry.partition(b"\t")
                object_id = details.split(b" ")[2].decode()
                if object_id in files:
                    paths.setdefault(object_id, set()).add(
                        path.decode("utf-8", "replace")
                    )
            if listing.wait() != 0:
                raise HistoryError("git could not list the current files")
        finally:
            _stop(listing)
        return paths

    def current_files(self) -> Iterator[tuple[str, bytes]]:
        """Yield (file version, path) for each ordinary file at HEAD."""
        try:
            self._run("rev-parse", "--verify", "--quiet", "HEAD")
        except HistoryError:
            # See current_paths.
            self._run("symbolic-ref", "--quiet", "HEAD")
            return
        listing = self._start(
            "ls-tree", "-r", "-z", "--full-tree", "HEAD", stderr=subprocess.DEVNULL
        )
        try:
            for entry in _split(listing.stdout):
                details, _, path = entry.partition(b"\t")
                mode, _, object_id = details.split(b" ")
                # Leave out symbolic links and submodules.
                if mode.startswith(b"100"):
                    yield object_id.decode(), path
            if listing.wait() != 0:
                raise HistoryError("git could not list the current files")
        finally:
            _stop(listing)

    def last_changes(self, path: bytes, lines: Collection[int]) -> dict[int, str]:
        """Return the commit that last changed each of these lines at HEAD."""
        # Git reads this path from the folder that it was started in.
        top = self._run("rev-parse", "--show-cdup").rstrip(b"\r\n")
        # Windows limits the length of a command, so ask for the whole file
        # when there are many lines.
        try:
            name = os.fsdecode(top + path)
        except UnicodeDecodeError:
            raise HistoryError("a file name is not valid on this system") from None
        ranges = [f"-L{line},{line}" for line in lines] if len(lines) <= 50 else []
        blame = self._start(
            # The repository could name a file with commits to leave out.
            "-c", "blame.ignoreRevsFile=",
            "blame", "--porcelain", "-w", "--no-textconv", "--no-progress",
            *ranges, "HEAD", "--", name,
            stderr=subprocess.DEVNULL,
        )
        commits: dict[int, str] = {}
        try:
            for entry in blame.stdout:
                # Each line of the file follows its details, after a tab.
                if found := _BLAMED_LINE.match(entry):
                    line = int(found.group(2))
                    if line in lines:
                        commits[line] = found.group(1).decode()
            if blame.wait() != 0:
                raise HistoryError("git could not tell who changed a file")
            if len(commits) < len(lines):
                raise HistoryError("git did not say who changed some lines")
        finally:
            _stop(blame)
        return commits

    def staged(self, max_bytes: int = DEFAULT_MAX_BYTES) -> Iterator[Change]:
        """Yield each file that the next commit would add, change or remove."""
        environment = dict(self._environment)
        # "git commit -a" prepares the commit in another index, and names it
        # for its hooks. Reading the usual one would miss what is committed.
        index = os.environ.get("GIT_INDEX_FILE")
        if index and top_folder(Path.cwd()) == top_folder(self.path):
            environment["GIT_INDEX_FILE"] = os.path.abspath(index)
        try:
            base = self._run("rev-parse", "--verify", "--quiet", "HEAD")
        except HistoryError:
            # See current_paths. Compare with a folder without files.
            self._run("symbolic-ref", "--quiet", "HEAD")
            base = self._run("hash-object", "-t", "tree", "--stdin")
        listing = self._start(
            "diff-index", "--cached", "--raw", "-z", "--no-abbrev", "--no-renames",
            "--no-relative", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all",
            base.decode().strip(), "--",
            stderr=subprocess.DEVNULL, env=environment,
        )
        sizes = self._start(
            "cat-file", "--batch-check=%(objectsize)",
            stdin=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        contents = self._start(
            "cat-file", "--batch", stdin=subprocess.PIPE, stderr=subprocess.DEVNULL
        )

        def read(mode: bytes, object_id: str) -> tuple[str | None, bool]:
            if mode in (b"000000", b"160000"):  # nothing there, or a submodule
                return None, False
            try:
                sizes.stdin.write(object_id.encode() + b"\n")
                sizes.stdin.flush()
                size = int(sizes.stdout.readline())
            except (OSError, ValueError):
                raise HistoryError(f"git could not read object {object_id}") from None
            if size > max_bytes:
                return None, True
            return _decode(_request(contents, object_id)), False

        try:
            fields = _split(listing.stdout)
            for entry in fields:
                old_mode, new_mode, old_id, new_id, _ = entry[1:].split(b" ")
                path = next(fields, b"").decode("utf-8", "replace")
                old, _ = read(old_mode, old_id.decode())
                new, is_large = read(new_mode, new_id.decode())
                yield Change(path, old, new, is_large)
            if listing.wait() != 0:
                raise HistoryError("git could not list the staged files")
        finally:
            _stop(contents)
            _stop(sizes)
            _stop(listing)

    def hooks_folder(self) -> Path | None:
        """The folder with the hooks of this repository.

        None when a setting names another one. That one can be shared between
        repositories, or belong to a tool that manages hooks.
        """
        answers = [
            self._run("rev-parse", "--git-path", "hooks"),
            self._run("rev-parse", "--git-common-dir"),
        ]
        hooks, own = (
            (self.path / os.fsdecode(answer.rstrip(b"\r\n"))).resolve() for answer in answers
        )
        return hooks if hooks == own / "hooks" else None

    def headers(self, object_ids: Collection[str]) -> dict[str, bytes]:
        """Return the header (author, date, ...) of each commit or tag."""
        if not object_ids:
            return {}
        contents = self._start(
            "cat-file", "--batch", stdin=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
        try:
            return {
                object_id: _request(contents, object_id).partition(b"\n\n")[0]
                for object_id in object_ids
            }
        finally:
            _stop(contents)

    def shallow_boundary(self) -> frozenset[str]:
        """The commits of a shallow clone whose parents are missing."""
        if not self.is_shallow:
            return frozenset()
        name = self._run("rev-parse", "--git-path", "shallow").rstrip(b"\r\n")
        try:
            return frozenset((self.path / os.fsdecode(name)).read_text("ascii").split())
        except (OSError, ValueError):
            raise HistoryError("could not read where the history was cut off") from None

    def _list_objects(self, stats: ReadStats) -> Iterator[tuple[str, str, int, str]]:
        """Yield (type, id, size, path) for everything a branch or tag reaches."""
        # Errors go to a file. A pipe that nobody reads while the listing runs
        # could fill up and freeze git.
        errors = tempfile.TemporaryFile()
        listing = self._start(
            "rev-list", "--objects", "--all", "--missing=print", stderr=errors
        )
        # git copies the path through as %(rest), so no list is kept in memory.
        details = self._start(
            "cat-file",
            "--batch-check=%(objecttype) %(objectname) %(objectsize) %(rest)",
            stdin=listing.stdout,
            stderr=subprocess.DEVNULL,
        )
        listing.stdout.close()
        try:
            for line in details.stdout:
                kind, _, rest = line.rstrip(b"\n").partition(b" ")
                if kind not in (b"blob", b"commit", b"tag", b"tree"):
                    stats.missing += 1
                    continue
                object_id, size, path = rest.split(b" ", 2)
                yield (
                    kind.decode(),
                    object_id.decode(),
                    int(size),
                    path.decode("utf-8", "replace"),
                )
            if listing.wait() != 0:
                errors.seek(0)
                raise HistoryError(_describe(errors.read(_MAX_ERROR_BYTES)))
            if details.wait() != 0:
                raise HistoryError("git stopped while listing the history")
        finally:
            _stop(details)
            _stop(listing)
            errors.close()

    def _command(self, arguments: tuple[str, ...]) -> list[str]:
        return [
            self._git,
            "--no-pager",
            # Ignoring grafts makes git print a long hint that hides real errors.
            "-c", "advice.graftFileDeprecated=false",
            # The repository can name a program here, and diff-tree would run it.
            "-c", "core.fsmonitor=false",
            "-C", os.fspath(self.path),
            *arguments,
        ]

    def _start(self, *arguments: str, **streams) -> subprocess.Popen:
        return subprocess.Popen(
            self._command(arguments),
            stdout=subprocess.PIPE,
            **{"stdin": subprocess.DEVNULL, "env": self._environment, **streams},
        )

    def _run(self, *arguments: str) -> bytes:
        result = subprocess.run(
            self._command(arguments),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=self._environment,
        )
        if result.returncode != 0:
            raise HistoryError(_describe(result.stderr))
        return result.stdout


def top_folder(path: Path) -> Path:
    """The top of the repository that contains path, found without git."""
    path = path.resolve()
    for folder in (path, *path.parents):
        if (folder / ".git").exists():
            return folder
    return path


def _find_git(repository: Path) -> str:
    """Find git on PATH, but never inside the repository being scanned.

    Windows also looks in the current folder, and PATH itself can contain a
    folder of the repository. Either could hold a planted program.
    """
    name = "git.exe" if os.name == "nt" else "git"
    for folder in os.get_exec_path():
        candidate = os.path.join(folder, name)
        if (
            os.path.isabs(folder)
            and os.path.isfile(candidate)
            and os.access(candidate, os.X_OK)
            and not Path(folder).resolve().is_relative_to(repository)
            and not Path(candidate).resolve().is_relative_to(repository)
        ):
            return candidate
    raise HistoryError("git was not found. Install git and try again.")


def _git_environment() -> dict[str, str]:
    environment = {
        name: value
        for name, value in os.environ.items()
        if name.upper() not in _REDIRECTING_VARIABLES
    }
    environment.update(
        # A partial clone fetches missing objects on demand, using commands
        # from the repository's own configuration. Block that two ways, since
        # older versions of git do not know the first setting.
        GIT_NO_LAZY_FETCH="1",
        GIT_ALLOW_PROTOCOL="none",
        # Replacement objects and grafts can hide the real history.
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_GRAFT_FILE=os.devnull,
        GIT_OPTIONAL_LOCKS="0",
        GIT_TERMINAL_PROMPT="0",
    )
    return environment


def _request(process: subprocess.Popen, object_id: str) -> bytes:
    try:
        process.stdin.write(object_id.encode() + b"\n")
        process.stdin.flush()
        header = process.stdout.readline().split()
        size = int(header[2])
        data = process.stdout.read(size)
        process.stdout.read(1)  # newline after the content
    except (OSError, IndexError, ValueError):
        raise HistoryError(f"git could not read object {object_id}") from None
    if len(data) != size:
        raise HistoryError(f"git could not read object {object_id}")
    return data


def _split(stream: IO[bytes]) -> Iterator[bytes]:
    """Yield the pieces of a stream in which each one ends with a zero byte."""
    rest = b""
    while chunk := stream.read(_CHUNK_BYTES):
        *pieces, rest = (rest + chunk).split(b"\0")
        yield from pieces


def _decode(data: bytes) -> str | None:
    """Return text, or None for binary content."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        # UTF-16 looks binary, but PowerShell writes text files this way.
        return data.decode("utf-16", "replace")
    if b"\0" in data[:_BINARY_CHECK_BYTES]:
        return None
    return data.decode("utf-8", "replace")


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.kill()
    process.wait()
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _describe(error: bytes) -> str:
    text = error.decode("utf-8", "replace").strip()
    return text or "git could not read the repository"
