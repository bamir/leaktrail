"""Everything that the checks of current files can read, by the name of the file."""

from leaktrail.detectors.code import LANGUAGES
from leaktrail.detectors.code.language import Language
from leaktrail.detectors.config import SETTINGS

ALL = (*LANGUAGES, *SETTINGS)


def language_of(path: str) -> Language | None:
    """The language of a file. None if it is not checked."""
    return next((language for language in ALL if language.matches(path)), None)
