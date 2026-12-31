"""Recognize tests, documentation and examples by their path."""

import re

_FOLDERS = frozenset(
    "test tests testing testdata test-data test_data test-fixtures test_fixtures "
    "__tests__ __mocks__ __fixtures__ mocks fixture fixtures spec specs e2e "
    "doc docs documentation example examples sample samples".split()
)
# "Shop.Tests", "unit-tests" and "integration_test".
_TEST_FOLDER = re.compile(r"[._-][Tt]ests?$|[a-z0-9]Tests?$")
_FILE = re.compile(
    r"^(?i:test_[^/]*\.py|conftest\.py|(?:readme|changelog|contributing)(?:\.[a-z]+)?)$"
    r"|(?i:[._-](?:test|tests|spec)\.[a-z]{1,4}$)"  # api_test.go, api.spec.ts
    r"|[a-z0-9]Tests?\.(?:java|kt|cs|php|scala|swift|groovy)$"  # ShopTest.java
    r"|(?i:\.(?:md|mdx|rst|adoc|example|sample)$)"
)


def is_test_or_docs(path: str) -> bool:
    """True if a file is probably not part of what runs in production.

    The path decides, so this can be wrong. It may lower how serious a finding
    looks, but must never hide one.
    """
    *folders, name = path.split("/")
    return bool(_FILE.search(name)) or any(
        folder.lower() in _FOLDERS or _TEST_FOLDER.search(folder) for folder in folders
    )
