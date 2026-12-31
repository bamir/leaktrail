"""Find risky patterns in PHP code."""

from leaktrail.detectors.code.language import Language
from leaktrail.detectors.php import checks

PHP = Language(
    name="PHP",
    suffixes=(".php", ".phtml", ".inc", ".php5", ".php7", ".php8"),
    rules_file="php.toml",
    check=lambda text, path: checks.find(text),
)
