"""Find risky patterns in current code. Each language has its own checks."""

from leaktrail.detectors.code.csharp import CSHARP
from leaktrail.detectors.code.go import GO
from leaktrail.detectors.code.java import JAVA
from leaktrail.detectors.code.javascript import JAVASCRIPT
from leaktrail.detectors.code.language import Language
from leaktrail.detectors.code.python import PYTHON
from leaktrail.detectors.php import PHP

LANGUAGES = (PHP, PYTHON, JAVASCRIPT, JAVA, CSHARP, GO)


def language_of(path: str) -> Language | None:
    """The language of a file, going by its name. None if it is not checked."""
    return next((language for language in LANGUAGES if language.matches(path)), None)
