"""Check texts for secrets, risky code and malicious code, on several processors if that helps.

Raw secrets never leave the process that finds them: only the masked value and
a keyed hash go back to the scan.
"""

import hmac
from collections import deque
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass

from leaktrail.detectors import Detector, malicious
from leaktrail.detectors.code.language import Problem, TooDeep
from leaktrail.detectors.languages import language_of
from leaktrail.findings import mask
from leaktrail.history import HistoryError, Item

# Starting processes takes a moment, so small repositories do without them.
_ALONE = 8_000_000  # characters
_BATCH = 1_000_000


@dataclass(frozen=True)
class Found:
    """A secret in one text, without its raw value."""

    rule_id: str
    masked: str
    fingerprint: bytes
    line: int


@dataclass(frozen=True)
class Suspect:
    """A place in one text that looks malicious, without the code itself."""

    rule_id: str
    is_sure: bool
    fingerprint: bytes
    line: int


@dataclass(frozen=True)
class Checked:
    """What was found in one text."""

    found: list[Found]
    # Risky code, or None if the text is not current code or is nested too deeply.
    problems: list[tuple[bytes, Problem]] | None
    suspects: list[Suspect]


# An item, with the paths it has at HEAD if it is code.
Task = tuple[Item, list[bytes] | None]


def check_all(
    detector: Detector, key: bytes, tasks: Iterable[Task], processes: int
) -> Iterator[tuple[Item, Checked]]:
    """Check every text. The results come in the same order."""
    tasks = iter(tasks)
    size = 0
    for item, paths in tasks:
        yield item, _check(detector, key, item, paths)
        size += len(item.text)
        if processes > 1 and size > _ALONE:
            break
    else:
        return

    pool = ProcessPoolExecutor(processes, initializer=_start, initargs=(detector, key))
    # Only a few batches wait at a time, so that memory use stays low.
    waiting = deque()
    try:
        for batch in _batches(tasks):
            waiting.append((batch, pool.submit(_check_batch, batch)))
            if len(waiting) > processes * 2:
                yield from _results(*waiting.popleft())
        while waiting:
            yield from _results(*waiting.popleft())
    except BrokenProcessPool:
        raise HistoryError(
            "a part of the scan stopped unexpectedly. The computer may be out of memory"
        ) from None
    finally:
        pool.shutdown(cancel_futures=True)


def _batches(tasks: Iterator[Task]) -> Iterator[list[Task]]:
    batch, size = [], 0
    for task in tasks:
        batch.append(task)
        size += len(task[0].text)
        if size >= _BATCH:
            yield batch
            batch, size = [], 0
    if batch:
        yield batch


def _results(batch: list[Task], future) -> Iterator[tuple[Item, Checked]]:
    for (item, _), checked in zip(batch, future.result(), strict=True):
        yield item, checked


_state: tuple[Detector, bytes]


def _start(detector: Detector, key: bytes) -> None:
    global _state
    _state = detector, key


def _check_batch(batch: list[Task]) -> list[Checked]:
    return [_check(*_state, item, paths) for item, paths in batch]


def _check(
    detector: Detector, key: bytes, item: Item, paths: list[bytes] | None
) -> Checked:
    found = []
    line, position = 1, 0
    for match in detector.find(item.text, item.path):
        line += item.text.count("\n", position, match.start)
        position = match.start
        value = match.secret.encode("utf-8", "surrogatepass")
        found.append(Found(
            match.rule.id, mask(match.secret, match.rule),
            hmac.digest(key, value, "sha256"), line,
        ))
    problems = None
    if paths is not None:
        try:
            problems = _problems(item.text, paths)
        except TooDeep:
            pass
    suspects = _suspects(key, item) if item.kind == "file" else []
    return Checked(found, problems, suspects)


def _suspects(key: bytes, item: Item) -> list[Suspect]:
    suspects = []
    line, position = 1, 0
    for place in malicious.find(item.text, item.path):
        line += item.text.count("\n", position, place.start)
        position = place.start
        same = f"path {item.path}" if place.same is None else f"text {place.same}"
        value = f"{place.rule_id} {same}".encode("utf-8", "surrogatepass")
        suspects.append(Suspect(
            place.rule_id, place.is_sure, hmac.digest(key, value, "sha256"), line
        ))
    return suspects


def _problems(text: str, paths: list[bytes]) -> list[tuple[bytes, Problem]]:
    """Check one file version. Copies of it can have names of different languages."""
    found: dict[tuple[str, str], list[Problem]] = {}
    problems = []
    for path in paths:
        name = path.decode("utf-8", "replace")
        language = language_of(name)
        key = language.name, name.rpartition(".")[2].lower()
        if key not in found:
            found[key] = language.find(text, name)
        problems += [(path, problem) for problem in found[key]]
    return problems
