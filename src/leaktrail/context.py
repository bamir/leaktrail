"""Find out who added a secret, when, and whether it is still in the code."""

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone

from leaktrail.findings import Location, Origin
from leaktrail.history import HistoryError, Repository

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class Place:
    """Where a secret was found, before its context is known."""

    kind: str
    object_id: str
    path: str
    line: int


@dataclass
class Context:
    """What the history says about the places where secrets were found."""

    redact: Callable[[str], str]
    # For each file version: path -> (position in the history, commit).
    added: dict[str, dict[str, tuple[int, str]]] = field(default_factory=dict)
    # For each commit whose message holds a secret: position in the history.
    positions: dict[str, int] = field(default_factory=dict)
    # For each file version: its paths at HEAD. None if HEAD is unreadable.
    current: dict[str, set[str]] | None = None
    boundary: frozenset[str] = frozenset()
    headers: dict[str, bytes] = field(default_factory=dict)
    complete: bool = True

    def describe(
        self, places: list[Place], ignored: Callable[[str], bool] = lambda path: False
    ) -> tuple[Origin | None, tuple[Location, ...]]:
        """Return where something first appeared, and everywhere it was found.

        Copies of a file at a path that is ignored do not count.
        """
        found = [entry for place in places for entry in self._locate(place, ignored)]
        # A tag has no position, so it only counts when nothing else was found.
        first = min(
            (entry for entry in found if entry[0] is not None),
            key=lambda entry: entry[0],
            default=None,
        )
        if first is not None:
            location = first[1]
            origin = self._origin(location.commit, location.commit, location.kind)
        elif all(place.kind == "tag message" for place in places):
            origin = self._origin(places[0].object_id, None, places[0].kind)
        else:
            origin = None

        found.sort(
            key=lambda entry: (
                not entry[1].still_present,
                entry[0] is None,
                entry[0] or 0,
                entry[1].path,
                entry[1].line,
            )
        )
        # Hiding a secret in two file names can make them equal.
        return origin, tuple(dict.fromkeys(location for _, location in found))

    def _locate(
        self, place: Place, ignored: Callable[[str], bool]
    ) -> list[tuple[int | None, Location]]:
        location = Location(
            kind=place.kind,
            object_id=place.object_id,
            path=self.redact(place.path),
            line=place.line,
            commit=None,
            still_present=False,
        )
        if place.kind == "commit message":
            position = self.positions.get(place.object_id)
            return [(position, replace(location, commit=place.object_id))]
        if place.kind != "file":
            return [(None, location)]

        added = self.added.get(place.object_id, {})
        current = (self.current or {}).get(place.object_id, set())
        entries = []
        paths = {path for path in added.keys() | current if not ignored(path)}
        for path in paths or {place.path}:
            position, commit = added.get(path, (None, None))
            entries.append(
                (
                    position,
                    replace(
                        location,
                        path=self.redact(path),
                        commit=commit,
                        still_present=None if self.current is None else path in current,
                    ),
                )
            )
        return entries

    def _origin(self, object_id: str, commit: str | None, kind: str) -> Origin | None:
        header = self.headers.get(object_id)
        if header is None:
            return None
        person = _parse_person(header)
        if person is None:
            return None
        author, email, date = person
        # Everything in the oldest commit of a shallow clone looks new there,
        # so naming its author could blame the wrong person.
        if kind == "file" and object_id in self.boundary:
            return Origin(commit, None, None, date, exact=False)
        return Origin(commit, self.redact(author), self.redact(email), date)


def load(
    repository: Repository, places: list[Place], redact: Callable[[str], str]
) -> Context:
    """Read the context of these places.

    A damaged or partial repository can make this fail. The secrets were found
    all the same, so the result is then marked incomplete instead.
    """
    context = Context(redact)
    files = {place.object_id for place in places if place.kind == "file"}
    messages = {place.object_id for place in places if place.kind == "commit message"}
    tags = {place.object_id for place in places if place.kind == "tag message"}
    if not places:
        context.current = {}
        return context
    try:
        context.current = repository.current_paths(files)
    except HistoryError:
        context.complete = False
    try:
        context.boundary = repository.shallow_boundary()
        if files or messages:
            for position, commit, changes in repository.changes(files):
                if commit in messages:
                    context.positions[commit] = position
                for object_id, path in changes:
                    paths = context.added.setdefault(object_id, {})
                    paths.setdefault(path, (position, commit))
    except HistoryError:
        # A partial answer could name the wrong commit as the first one.
        context.added.clear()
        context.positions.clear()
        context.complete = False
    # One of every path, because some of the paths may not count later.
    commits = {commit for paths in context.added.values() for _, commit in paths.values()}
    try:
        context.headers.update(repository.headers(commits | messages | tags))
    except HistoryError:
        context.complete = False
    return context


def on_branches(
    repository: Repository,
    files: set[str],
    redact: Callable[[str], str],
    ignored: Callable[[str], bool],
) -> dict[str, set[str]] | None:
    """Find the branches whose last commit has each of these file versions.

    Copies at a path that is ignored do not count.
    Returns None if git could not tell.
    """
    found: dict[str, set[str]] = {}
    if not files:
        return found
    try:
        for tree, names in repository.branches().items():
            for object_id, path in repository.files_in(tree, files):
                if not ignored(path):
                    found.setdefault(object_id, set()).update(map(redact, names))
    except HistoryError:
        return None
    return found


def last_changes(
    repository: Repository, places: dict[bytes, set[int]], redact: Callable[[str], str]
) -> tuple[dict[tuple[bytes, int], Origin | None], bool]:
    """Find who last changed these lines of the current files.

    Returns the answers, and whether git could give all of them.
    """
    context = Context(redact)
    commits: dict[tuple[bytes, int], str] = {}
    try:
        context.boundary = repository.shallow_boundary()
    except HistoryError:
        # Without it, the wrong person could be blamed.
        return {}, False
    for path, lines in places.items():
        try:
            found = repository.last_changes(path, lines)
        except HistoryError:
            context.complete = False
            continue
        commits.update({(path, line): commit for line, commit in found.items()})
    try:
        context.headers.update(repository.headers(set(commits.values())))
    except HistoryError:
        context.complete = False
    origins = {
        place: context._origin(commit, commit, "file")
        for place, commit in commits.items()
    }
    return origins, context.complete


def _parse_person(header: bytes) -> tuple[str, str, str | None] | None:
    """Return (name, email, date) from the header of a commit or tag.

    Tags made by very old versions of git do not name anyone.
    """
    for line in header.split(b"\n"):
        if line.startswith((b"author ", b"tagger ")):
            person, _, moment = line.partition(b" ")[2].rpartition(b"> ")
            name, _, email = person.partition(b"<")
            return (
                name.decode("utf-8", "replace").strip(),
                email.decode("utf-8", "replace").strip(),
                _parse_date(moment),
            )
    return None


def _parse_date(moment: bytes) -> str | None:
    """Turn git's "seconds offset" into an ISO 8601 date, or None if invalid."""
    try:
        seconds, offset = moment.decode("ascii").split()
        minutes = int(offset[-4:-2]) * 60 + int(offset[-2:])
        if offset.startswith("-"):
            minutes = -minutes
        date = _EPOCH + timedelta(seconds=int(seconds))
        return date.astimezone(timezone(timedelta(minutes=minutes))).isoformat()
    except (ValueError, OverflowError):
        return None
