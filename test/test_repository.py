"""The repository has what the statement asks for (p. 12): its folders and README, and no code in the report."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("name", ["output", "test", "script", "README.md"])
def test_required_by_the_statement(name):
    assert (ROOT / name).exists()


def test_no_code_in_the_report():
    code = re.compile(r"\\begin\{(lstlisting|verbatim|minted|Verbatim)\}|\\(lstinputlisting|inputminted)")
    for path in (ROOT / "report").rglob("*.tex"):
        assert not code.search(path.read_text(encoding="utf-8")), path
