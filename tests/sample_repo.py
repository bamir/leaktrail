"""Build a git repository full of fake secrets, including deleted ones.

Run it directly to get a copy for trying LeakTrail or another scanner:

    python tests/sample_repo.py some-new-folder
"""

import os
import subprocess
import sys
from pathlib import Path

import fakes

_ENVIRONMENT = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}

HARMLESS = """\
password = "changeme"
password = os.environ["DB_PASSWORD"]
api_key = "your-api-key-here"
token = "${API_TOKEN}"
secret_name = "prod/database/main-01"
password_label = "Your password must have 8 characters"
"""


class SampleRepo:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", "main")

    def git(self, *arguments: str) -> str:
        return subprocess.run(
            ["git", "-C", os.fspath(self.path), *arguments],
            env={**os.environ, **_ENVIRONMENT},
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        ).stdout.strip()

    def write(self, name: str, content: str | bytes) -> None:
        target = self.path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(
            content if isinstance(content, bytes) else content.encode()
        )

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")


def build(path: Path) -> tuple[SampleRepo, set[tuple[str, str]]]:
    """Create the repository. Returns it with every (rule id, path) planted."""
    repo = SampleRepo(path)
    planted = set()
    repo.write("harmless.py", HARMLESS)
    repo.commit("Start")

    # Every known type is added, then deleted, so it exists only in the history.
    for rule_id, examples in fakes.known_secrets().items():
        for number, (text, _) in enumerate(examples):
            name = f"deleted/{rule_id}-{number}.txt"
            repo.write(name, text + "\n")
            planted.add((rule_id, name))
    repo.commit("Add settings")
    repo.git("rm", "-rq", "deleted")
    repo.commit("Remove settings")

    for name, text, _ in fakes.generic_secrets():
        repo.write(f"current/{name}", text + "\n")
        planted.add(("generic-secret", f"current/{name}"))
    repo.commit("Add passwords")

    text = fakes.known_secrets()["npm-token"][0][0]
    repo.git("checkout", "-q", "-b", "side-branch")
    repo.write("branch.txt", text + "\nbranch\n")
    planted.add(("npm-token", "branch.txt"))
    repo.commit("Work on a branch")

    # A commit that only a tag points to.
    repo.git("checkout", "-q", "--detach", "main")
    repo.write("tagged.txt", text + "\ntag\n")
    planted.add(("npm-token", "tagged.txt"))
    repo.commit("Release")
    repo.git("tag", "v1")
    repo.git("checkout", "-q", "main")
    return repo, planted


if __name__ == "__main__":
    if len(sys.argv) != 2 or Path(sys.argv[1]).exists():
        raise SystemExit("usage: python tests/sample_repo.py NEW_FOLDER")
    build(Path(sys.argv[1]))
