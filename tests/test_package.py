import re
from pathlib import Path

from leaktrail import __version__

ROOT = Path(__file__).parent.parent
REPOSITORY = "https://github.com/bamir/leaktrail/blob/main/"
IMAGES = "https://raw.githubusercontent.com/bamir/leaktrail/main/"


def test_readme_links_work_outside_of_github():
    text = (ROOT / "README.md").read_text("utf-8")
    links = re.findall(r'\]\(([^)\s]+)\)|(?:src|srcset|href)="([^"]+)"', text)
    for link in (a or b for a, b in links):
        # PyPI shows the same text, and cannot follow links to files next to it.
        assert link.startswith(("https://", "#")), link
        for start in (REPOSITORY, IMAGES):
            if link.startswith(start):
                assert (ROOT / link.removeprefix(start).partition("#")[0]).is_file(), link


def test_changelog_describes_this_version():
    assert f"## {__version__}\n" in (ROOT / "CHANGELOG.md").read_text("utf-8")
