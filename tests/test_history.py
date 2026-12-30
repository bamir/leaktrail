import io
import os
import subprocess

import pytest

from leaktrail import history
from leaktrail.history import HistoryError, ReadStats, Repository
from sample_repo import SampleRepo


@pytest.fixture
def repo(tmp_path):
    return SampleRepo(tmp_path / "repo")


def read(repo, **options):
    stats = ReadStats()
    items = list(Repository(repo.path).read(stats, **options))
    return items, stats


def file_texts(items):
    return sorted(item.text for item in items if item.kind == "file")


def test_empty_repository(repo):
    assert read(repo) == ([], ReadStats())


def test_identical_content_is_read_once(repo):
    repo.write("one.txt", "same")
    repo.write("two.txt", "same")
    repo.commit("First")
    repo.write("three.txt", "same")
    repo.commit("Second")
    items, stats = read(repo)
    assert file_texts(items) == ["same"]
    assert (stats.files, stats.messages) == (1, 2)


def test_deleted_branch_tag_and_stash_content_is_read(repo):
    repo.write("file.txt", "deleted")
    repo.commit("Add")
    repo.write("file.txt", "current")
    repo.commit("Change")
    repo.git("checkout", "-q", "-b", "other")
    repo.write("file.txt", "on a branch")
    repo.commit("Branch")
    repo.git("checkout", "-q", "--detach", "main")
    repo.write("file.txt", "on a tag")
    repo.commit("Tag")
    repo.git("tag", "v1")
    repo.git("checkout", "-q", "main")
    repo.write("file.txt", "stashed")
    repo.git("stash")
    items, _ = read(repo)
    assert file_texts(items) == [
        "current", "deleted", "on a branch", "on a tag", "stashed",
    ]


def test_messages_are_read_without_headers(repo):
    repo.commit("Subject\n\nBody of the commit")
    repo.git("tag", "-a", "v1", "-m", "Tag text")
    items, _ = read(repo)
    assert {(item.kind, item.path, item.text) for item in items} == {
        ("commit message", "", "Subject\n\nBody of the commit\n"),
        ("tag message", "v1", "Tag text\n"),
    }


def test_binary_and_large_files_are_counted(repo):
    repo.write("image.bin", b"\x89PNG\0\0")
    repo.write("large.txt", "x" * 1001)
    repo.write("small.txt", "x" * 1000)
    repo.commit("Add")
    items, stats = read(repo, max_bytes=1000)
    assert file_texts(items) == ["x" * 1000]
    assert (stats.skipped_binary, stats.skipped_large) == (1, 1)


def test_other_encodings_are_read(repo):
    repo.write("powershell.txt", "text".encode("utf-16"))
    repo.write("latin.txt", "caf\xe9".encode("latin-1"))
    repo.commit("Add")
    assert file_texts(read(repo)[0]) == ["caf\ufffd", "text"]


def test_unusual_paths(repo):
    repo.write("a folder/ü file.txt", "text")
    repo.commit("Add")
    assert [i.path for i in read(repo)[0] if i.kind == "file"] == ["a folder/ü file.txt"]


def test_shallow_clone_is_detected(repo, tmp_path):
    repo.commit("One")
    repo.commit("Two")
    assert not Repository(repo.path).is_shallow
    clone = tmp_path / "clone"
    repo.git("clone", "-q", "--depth", "1", repo.path.as_uri(), str(clone))
    assert Repository(clone).is_shallow


def test_missing_objects_are_counted_and_never_fetched(repo, tmp_path):
    repo.write("file.txt", "old content")
    repo.commit("One")
    repo.git("rm", "-q", "file.txt")
    repo.commit("Two")
    repo.git("config", "uploadpack.allowFilter", "true")
    clone = tmp_path / "clone"
    repo.git(
        "clone", "-q", "--no-checkout", "--filter=blob:none",
        repo.path.as_uri(), str(clone),
    )
    # A hostile repository could name any program here.
    marker = tmp_path / "program-was-run"
    subprocess.run(
        ["git", "-C", str(clone), "config", "remote.origin.uploadpack",
         f"touch '{marker.as_posix()}'; git-upload-pack"],
        check=True,
    )
    items, stats = read(SampleRepoView(clone))
    assert stats.missing == 1
    assert file_texts(items) == []
    assert not marker.exists()


class SampleRepoView:
    def __init__(self, path):
        self.path = path


def test_replaced_content_does_not_hide_the_original(repo):
    repo.write("file.txt", "original")
    repo.commit("Add")
    original = repo.git("rev-parse", "HEAD:file.txt")
    repo.write("other.txt", "decoy")
    decoy = repo.git("hash-object", "-w", "other.txt")
    repo.git("replace", original, decoy)
    assert "original" in file_texts(read(repo)[0])


def test_git_variables_cannot_redirect_the_scan(repo, tmp_path, monkeypatch):
    repo.write("file.txt", "right")
    repo.commit("Add")
    other = SampleRepo(tmp_path / "other")
    other.write("file.txt", "wrong")
    other.commit("Add")
    monkeypatch.setenv("GIT_DIR", str(other.path / ".git"))
    assert file_texts(read(repo)[0]) == ["right"]


def test_damaged_repository_is_an_error(repo):
    repo.write("file.txt", "text")
    repo.commit("Add")
    commit = repo.git("rev-parse", "HEAD")
    damaged = repo.path / ".git" / "objects" / commit[:2] / commit[2:]
    damaged.chmod(0o600)
    damaged.write_bytes(b"not an object")
    with pytest.raises(HistoryError):
        read(repo)


def test_not_a_repository(tmp_path):
    with pytest.raises(HistoryError):
        Repository(tmp_path)
    with pytest.raises(HistoryError):
        Repository(tmp_path / "nowhere")


def test_git_is_never_taken_from_the_current_folder(tmp_path, monkeypatch):
    planted = tmp_path / ("git.exe" if os.name == "nt" else "git")
    planted.write_text("planted")
    planted.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join([".", ""]))
    with pytest.raises(HistoryError, match="git was not found"):
        history._find_git(tmp_path / "elsewhere")


def test_git_is_never_taken_from_the_scanned_repository(repo, monkeypatch):
    name = "git.exe" if os.name == "nt" else "git"
    repo.write(f"tools/{name}", "planted")
    (repo.path / "tools" / name).chmod(0o755)
    repo.commit("Add")
    monkeypatch.setenv(
        "PATH", os.pathsep.join([str(repo.path / "tools"), os.environ["PATH"]])
    )
    assert "tools" not in Repository(repo.path)._git
    assert "tools" not in Repository(repo.path / "tools")._git


@pytest.mark.skipif(os.name == "nt", reason="uses a shell script")
def test_many_git_warnings_do_not_freeze_the_scan(repo, tmp_path, monkeypatch):
    repo.write("file.txt", "text")
    repo.commit("Add")
    noisy = tmp_path / "bin" / "git"
    noisy.parent.mkdir()
    noisy.write_text(
        "#!/bin/sh\n"
        'case "$*" in *rev-list*) head -c 300000 /dev/zero >&2;; esac\n'
        f'exec "{Repository(repo.path)._git}" "$@"\n'
    )
    noisy.chmod(0o755)
    monkeypatch.setenv(
        "PATH", os.pathsep.join([str(noisy.parent), os.environ["PATH"]])
    )
    assert file_texts(read(repo)[0]) == ["text"]


def test_broken_branch_is_not_ignored(repo):
    repo.commit("Add")
    (repo.path / ".git" / "refs" / "heads" / "broken").write_text("1" * 40 + "\n")
    try:
        _, stats = read(repo)
    except HistoryError as error:
        assert "broken" in str(error)
        assert "graft" not in str(error)
    else:
        # Newer versions of git list the commit as missing instead of stopping.
        assert stats.missing == 1


@pytest.mark.parametrize("size", [1, 2, 3, 7, 100])
def test_records_are_joined_across_reads(monkeypatch, size):
    monkeypatch.setattr(history, "_CHUNK_BYTES", size)
    records = [b"first", b"", b"a longer one", b"x"]
    stream = io.BytesIO(b"".join(record + b"\0" for record in records))
    assert list(history._split(stream)) == records


def test_damaged_head_is_not_an_empty_branch(repo):
    repo.write("file.txt", "text")
    repo.commit("Add")
    opened = Repository(repo.path)
    (repo.path / ".git" / "refs" / "heads" / "main").write_bytes(b"garbage\n")
    with pytest.raises(HistoryError):
        opened.current_paths({"any"})
