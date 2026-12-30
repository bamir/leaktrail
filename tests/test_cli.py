import pytest

from leaktrail import __version__
from leaktrail.cli import main


def test_version(capsys):
    with pytest.raises(SystemExit) as result:
        main(["--version"])
    assert result.value.code == 0
    assert capsys.readouterr().out.strip() == f"leaktrail {__version__}"


def test_help_says_the_tool_is_not_finished(capsys):
    assert main([]) == 0
    assert "Early development" in capsys.readouterr().out
