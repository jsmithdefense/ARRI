"""
Judge tests for CR-26: the docs for the live scan with only the Reader role.

The tests read docs/REFERENCE.md. They do not call Azure or a model.
The count of 8 validated items (C1) is in test_v030_cr22_texts.py.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

_PATH = Path(__file__).resolve().parent / "fixtures" / "cr22" / "judge_support.py"
_NAME = "_arri_judge_cr22_support"
if _NAME in sys.modules:
    c22 = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    c22 = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = c22
    _spec.loader.exec_module(c22)

GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _section(pattern: str, label: str) -> str:
    """Return the text of one section of the reference."""
    found = re.search(pattern, c22.reference())
    assert found, f"{label}: the section is missing in docs/REFERENCE.md"
    return found.group(1)


def _validated() -> str:
    return _section(r"(?ms)^## What is validated\n(.*?)(?=^## |\Z)", "C2")


def _limits() -> list[str]:
    """Return the bullets of 'Known limits'. A bullet can span many lines."""
    text = _section(r"(?ms)^### Known limits\n(.*?)(?=^#{1,3} |\Z)", "C4")
    return [b.strip() for b in re.split(r"(?m)^- ", text)[1:]]


def _reader_only(item: str) -> bool:
    return bool(re.search(r"\bReader\b", item)) and bool(re.search(r"only|alone", item, re.I))


def test_c2_one_done_item_for_the_reader_only_scan() -> None:
    done = re.findall(r"(?m)^- \[x\] (.*)$", _validated())
    hits = [d for d in done if "Reader" in d and "2026-12-20" in d]
    assert len(hits) == 1, f"C2: expected 1 done item with 'Reader' and '2026-12-20', found {len(hits)}: {done}"


def test_c3_no_open_item_for_the_reader_only_scan() -> None:
    todo = re.findall(r"(?m)^- \[ \] (.*)$", _validated())
    assert len(todo) == 9, f"C3: expected 9 open items, found {len(todo)}: {todo}"
    reader = [t for t in todo if _reader_only(t)]
    assert not reader, f"C3: an open item is still about a Reader-only scan: {reader}"


def test_c3_open_items_keep_the_unproven_claims() -> None:
    todo = re.findall(r"(?m)^- \[ \] (.*)$", _validated())
    assert any(re.search(r"management[- ]group", t, re.I) and re.search(r"inherit", t, re.I) for t in todo), f"C3: no open item about management-group inheritance: {todo}"
    assert any(re.search(r"\blarge\b", t, re.I) and re.search(r"tenant", t, re.I) for t in todo), f"C3: no open item about large tenants: {todo}"


def _service_bullet() -> str:
    hits = [b for b in _limits() if all(k in b for k in ("Key Vault", "Data Lake Storage", "Cosmos DB"))]
    assert len(hits) == 1, f"C4: expected 1 limit bullet naming Key Vault, Data Lake Storage and Cosmos DB, found {len(hits)}"
    return hits[0]


def _tier_bullet() -> str:
    hits = [b for b in _limits() if re.search(r"tier other", b, re.I) and re.search(r"type of access", b, re.I)]
    assert len(hits) == 1, f"C5: expected 1 limit bullet with 'tier other' and 'type of access', found {len(hits)}"
    return hits[0]


def test_c4_limit_about_access_inside_a_service() -> None:
    bullet = _service_bullet()
    assert re.search(r"\b(not|no)\b|does not", bullet, re.I), f"C4: the bullet does not say that ARRI does not read it: {bullet}"
    assert re.search(r"access policies", bullet, re.I), f"C4: the bullet does not name Key Vault access policies: {bullet}"
    assert re.search(r"\bACLs?\b", bullet), f"C4: the bullet does not name ACLs: {bullet}"
    links = re.findall(r"\]\(https://learn\.microsoft\.com/[^)\s]+\)", bullet)
    assert len(links) >= 3, f"C4: expected at least 3 learn.microsoft.com links, found {len(links)}: {bullet}"


def test_c5_limit_about_the_order_in_the_tier_other() -> None:
    bullet = _tier_bullet()
    assert re.search(r"width", bullet, re.I) and re.search(r"scopes", bullet, re.I), f"C5: the bullet does not name the width and the scopes: {bullet}"


def test_c6_the_new_bullets_have_no_guid() -> None:
    for name, bullet in (("C4", _service_bullet()), ("C5", _tier_bullet())):
        assert not GUID.search(bullet), f"C6 ({name} bullet): a GUID is in the text: {bullet}"
