"""Read every unique piece of content in a git repository's history.

The repository may be hostile, so git is only used to list and print stored
objects. Nothing here checks out files, runs hooks or contacts a remote.
"""

import os
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
_BINARY_CHECK_BYTES = 8000
_MAX_ERROR_BYTES = 2000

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
        self._git = _find_git(_top_folder(self.path))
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
            "-C", os.fspath(self.path),
            *arguments,
        ]

    def _start(self, *arguments: str, **streams) -> subprocess.Popen:
        return subprocess.Popen(
            self._command(arguments),
            stdout=subprocess.PIPE,
            env=self._environment,
            **{"stdin": subprocess.DEVNULL, **streams},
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


def _top_folder(path: Path) -> Path:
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
