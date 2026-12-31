"""Fetch the files that CredData has labels for, without running its scripts.

    python benchmark/fetch_creddata.py CREDDATA_FOLDER OUTPUT_FOLDER

CredData (https://github.com/Samsung/CredData) marks which lines of open-source
projects hold a secret. The files hold real, public secrets: never print or
publish them.
"""

import binascii
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

_ENVIRONMENT = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
_PATH = re.compile(r"data/[0-9a-f]{8}/[\w./-]+")


def git(folder: str, *arguments: str, given: str | None = None) -> bytes:
    return subprocess.run(
        ["git", "-C", folder, "-c", "core.hooksPath=", "-c", "protocol.allow=never",
         "-c", "protocol.https.allow=always", *arguments],
        input=given.encode() if given else None, stdin=None if given else subprocess.DEVNULL,
        env=_ENVIRONMENT, check=True, capture_output=True, timeout=300,
    ).stdout


def fetch(creddata: Path, output: Path, repo_id: str, url: str) -> str:
    name = f"{binascii.crc32(binascii.unhexlify(repo_id)):08x}"
    with open(creddata / "meta" / f"{name}.csv", encoding="utf-8", newline="") as file:
        wanted = {row["FileID"]: row["FilePath"] for row in csv.DictReader(file)}
    if (output / "done" / name).exists():
        return "ok"
    if not url.startswith("https://github.com/"):
        return "unexpected address"
    if any(not _PATH.fullmatch(p) or ".." in p for p in wanted.values()):
        return "unexpected path"
    folder = tempfile.mkdtemp(prefix=f"{name}-", dir=output)
    try:
        git(folder, "init", "-q")
        git(folder, "remote", "add", "origin", url)
        # First only the list of files, then only the labelled ones.
        git(folder, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", repo_id[:40])
        blobs = {}
        for entry in git(folder, "ls-tree", "-rz", repo_id[:40]).split(b"\0")[:-1]:
            details, _, path = entry.partition(b"\t")
            file_id = hashlib.sha256(path).hexdigest()[:8]
            if file_id in wanted and details.split()[1] == b"blob":
                blobs[file_id] = details.split()[2].decode()
        if blobs:
            git(folder, "fetch", "-q", "--no-tags", "--no-write-fetch-head",
                "--filter=blob:none", "--stdin", "origin",
                given="\n".join(sorted(set(blobs.values()))) + "\n")
        for file_id, blob in blobs.items():
            target = output / wanted[file_id]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(git(folder, "cat-file", "blob", blob))
        if missing := len(wanted) - len(blobs):
            return f"{missing} of {len(wanted)} files missing"
        (output / "done" / name).touch()
        return "ok"
    except subprocess.SubprocessError as error:
        return (getattr(error, "stderr", None) or b"timeout").decode(errors="replace")[-150:]
    finally:
        shutil.rmtree(folder, onexc=_make_writable)


def _make_writable(function, path, _):
    os.chmod(path, 0o700)  # git marks its files read-only, which stops Windows
    function(path)


def main() -> None:
    creddata, output = Path(sys.argv[1]), Path(sys.argv[2])
    (output / "done").mkdir(parents=True, exist_ok=True)
    projects = json.loads((creddata / "snapshot.json").read_text("utf-8"))
    with ThreadPoolExecutor(12) as pool:
        results = pool.map(lambda item: fetch(creddata, output, *item), projects.items())
        problems = [(url, r) for url, r in zip(projects.values(), results) if r != "ok"]
    print(f"{len(projects) - len(problems)} of {len(projects)} projects are complete")
    for url, problem in problems:
        print(url, ascii(problem))


if __name__ == "__main__":
    main()
