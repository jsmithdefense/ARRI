"""
Judge tests for CR-31: the documentation (section L, with section I).

The tests look for facts and headings, not for full sentences.

How the judge reads the contract (judge choices, for the writer):
- L1: the section has the heading "## Access cleanup check" and ends at the
  next heading of the same level.
- I, L1: a limit is one paragraph, one list item or one table row. It has the
  words of the test, in each order. A word can have an other ending.
- L3: the statement about the files can be in the section or in an other part
  of docs/REFERENCE.md.
- L1: the old limit "it does not compare the tenant before and after a change"
  is not true after CR-31.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent / "fixtures" / "cr31" / "judge_support.py"
_NAME = "_arri_judge_cr31_support"
if _NAME in sys.modules:
    cx = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    cx = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = cx
    _spec.loader.exec_module(cx)


def _section() -> str:
    m = re.search(r"(?ms)^## Access cleanup check\s*$(.*?)(?=^## |\Z)", cx.reference())
    assert m, "L1: docs/REFERENCE.md has no section '## Access cleanup check'"
    return m.group(1)


def _blocks(text: str) -> list[str]:
    """Each paragraph, list item and table row as one line."""
    out: list[str] = []
    for line in text.splitlines():
        start = re.match(r"\s*([-*+]|\d+[.)]|\|)\s?", line)
        if not line.strip():
            out.append("")
        elif start or not out or not out[-1]:
            out.append(line.strip())
        else:
            out[-1] += " " + line.strip()
    return [cx.flat(x) for x in out if x]


def _has(text: str, *words: str) -> bool:
    return all(re.search(w, text, re.I) for w in words)


@pytest.mark.parametrize("command", ["arri cleanup scan", "arri cleanup check"])
def test_l1_the_commands(command) -> None:
    assert command in _section()


def test_l1_the_demo_and_the_file() -> None:
    text = _section()
    assert re.search(r"arri cleanup check[^\n]*--demo", text)
    assert re.search(r"arri cleanup check (?!--demo)\S+", text), "L1: the command with the first scan file"


def test_l1_the_old_demo_flag_is_not_a_part_of_the_command() -> None:
    assert not re.search(r"arri --demo cleanup", cx.reference() + cx.readme()), "A3: this is a usage error"


@pytest.mark.parametrize("state", cx.STATES)
def test_l1_the_five_states(state) -> None:
    lines = [x for x in _blocks(_section()) if re.search(rf"[`\"*|]\s*{re.escape(state)}\s*[`\"*|]", x)]
    assert lines, f"L1: the state {state!r} is not in the section"
    assert any(len(x.split()) > len(state.split()) + 4 for x in lines), f"L1: no meaning for the state {state!r}"


@pytest.mark.parametrize("words", [
    ("user",), ("app identit",), ("Entra",), ("Azure role assignment",), ("group member|members of",),
])
def test_l1_what_a_scan_reads(words) -> None:
    assert _has(_section(), *words), f"L1: {words}"


@pytest.mark.parametrize("thing", [
    "app permission", "app owner|owners of (an )?app", "last use", r"PIM", "deny assignment", "Lighthouse",
    r"subscriptions? that you did not select|did not select",
])
def test_l1_what_arri_does_not_read(thing) -> None:
    assert re.search(thing, _section(), re.I), f"L1, F3: {thing}"


@pytest.mark.parametrize("column", ["restorable_until", "other_roles_held"])
def test_l1_the_two_columns(column) -> None:
    lines = [x for x in _blocks(_section()) if column in x]
    assert any(len(x.split()) > 8 for x in lines), f"L1: no meaning for the column {column}"


def test_l1_the_restore_time() -> None:
    assert _has(_section(), r"\b30 days\b", "restor")


def test_l1_the_permissions() -> None:
    text = _section()
    assert _has(text, r"same sign-in", r"read[- ]only|only reads"), "L1: the permissions"


LIMITS = {
    "a different role": (r"different role", r"other_roles_held"),
    "a removal that failed": (r"still there", r"planned|fail"),
    "a disabled account": (r"disabled", r"still there"),
    "an on-premises directory": (r"on-premises", r"synchroni[sz]", r"restor|come back"),
    "a deleted resource group": (r"resource group", r"delet", r"could not confirm"),
    "hidden members": (r"hidden member", r"could not confirm"),
    "made again": (r"made again|created again|again", r"\bnew\b", r"\bgone\b"),
    "a condition": (r"condition", r"does not show|not show"),
    "apps of Microsoft": (r"Microsoft", r"app identit|\bapps?\b", r"own"),
    "two moments": (r"two moments|between the (two )?scans|between them", r"does not show|not show"),
    "no change during the check": (r"do not change", r"check"),
    "an old count": (r"count", r"\bold\b|late", r"again"),
    "a deleted subscription": (r"deleted subscription|subscription (that is|was) deleted", r"management group"),
    "a deleted nested group": (r"nested group", r"restor"),
    "a new assignment": (r"\bnew\b", r"leaves? out", r"does not show|not show"),
    "an app made again": (r"application ID", r"made again|created again|again", r"same app"),
    "a new group": (r"new group", r"could not confirm", r"again"),
    "a role that moved": (r"different management group", r"moved|moves", r"could not confirm"),
    "a group in a different tenant": (r"group in a different tenant|different tenant", r"members", r"does not read|not read"),
}


@pytest.mark.parametrize("limit", sorted(LIMITS))
def test_i_l1_the_limits(limit) -> None:
    assert any(_has(x, *LIMITS[limit]) for x in _blocks(_section())), f"I: the limit '{limit}' is not in the section"


def test_l1_an_old_limit_that_is_not_true_now() -> None:
    assert "does not compare the tenant before and after" not in cx.flat(cx.reference())


@pytest.mark.parametrize("command", ["arri cleanup scan", "arri cleanup check"])
def test_l2_the_readme(command) -> None:
    """The word limit is in tests/test_v030_cr25_readme.py. That file also gives each command to the parser."""
    assert command in cx.readme(), f"L2: README.md does not name {command}"


def test_l3_the_files_stay_on_the_computer() -> None:
    text = _section()
    assert any(
        _has(x, r"scan files?|files", r"CSV", r"computer|machine", r"stay|local|leave") for x in _blocks(text)
    ), "L3: the files stay on the computer"
    assert any(_has(x, r"\bmodel\b", r"\bno\b|\bnot\b|never") for x in _blocks(text)), "L3: no model gets the files"
