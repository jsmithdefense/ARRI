"""
Judge tests for CR-31: `arri cleanup check --demo` (rules A3, G1 to G3). The
test of the deleted user of the demo is in tests/test_v040_cr31_restorable.py.

No test calls Azure or Microsoft Graph, and no test signs in.

How the judge reads the contract (judge choices, for the builder):
- G1: the form of cleanup_lookup.json is free. The tests look only at its IDs.
- G1: the ID rule of tests/test_fixture_hygiene.py permits only placeholders
  and the IDs of Azure built-in roles. Thus the Entra role IDs of the demo are
  placeholders.
- G2: a removed Entra role or group member can have the state "gone" or "gone,
  but the same access is still held another way".
- F9: the demo has no sign-in line, thus its tenant ID is not in the terminal.
"""

from __future__ import annotations

import importlib.util
import json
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

DEMO = cx.SRC / "demo"
SCANS = ("cleanup_before.json", "cleanup_after.json")
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def _read(name: str) -> dict:
    path = DEMO / name
    assert path.is_file(), f"G1: src/arri/demo/{name} is not there"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def demo(monkeypatch, tmp_path, capsys):
    wire, azure = cx.Wire(), cx.FakeAzure()
    run = cx.run_cli(
        monkeypatch, tmp_path, capsys, ["cleanup", "check", "--demo"], wire=wire, azure=azure, subs=AssertionError("judge: A3"),
        sign_in=AssertionError("judge: A3: a sign-in in the demo"),
    )
    assert not wire.requests and not azure.calls and not run.prompts, "A3: the demo makes no call"
    assert run.code == 0, run.err
    return run


# ===========================================================================
# A3, G3. The run
# ===========================================================================


def test_a3_g3_the_demo_runs_without_a_sign_in(demo) -> None:
    text = cx.flat(demo.out)
    assert cx.DEMO_LINE in text and "Signed in as" not in text
    assert [p.name.startswith("cleanup_check_") for p in demo.files()] == [True], "A3: a CSV file and no scan file"
    assert str(demo.csv_path()) in demo.out.replace("\n", "")
    assert cx.NOT_READ in text and "First scan: " in text and text.endswith(cx.PROTECT)
    for note in cx.FIXED_NOTES:
        assert note in text, f"F4: {note}"
    assert _read(SCANS[0])["metadata"]["tenant_id"] not in demo.all, "F9"
    assert demo.err == ""


# ===========================================================================
# G1. The files
# ===========================================================================


@pytest.mark.parametrize("name", SCANS)
def test_g1_the_demo_scans_are_full_scan_documents(name) -> None:
    from arri.cleanup_scan import load_scan

    doc = _read(name)
    assert load_scan(DEMO / name) == doc
    want = cx.pair(lambda s: s.user(cx.U1))[0].doc()
    assert set(doc) == set(want) and set(doc["metadata"]) == set(want["metadata"]), "D2, D3"
    assert set(doc["lists"]) == set(want["lists"]), "D4"
    for key in ("users", "app_identities", "entra_role_assignments", "azure_role_assignments", "group_members"):
        for row in doc[key]:
            assert set(row) == set(want[key][0]), f"D5: {key}: {sorted(row)}"
    for key in ("users", "app_identities", "entra_role_assignments"):
        assert doc["lists"][key]["count"] == len(doc[key]), f"D4: the count of {key}"
    for s, entry in doc["lists"]["azure_role_assignments"].items():
        assert entry["count"] == sum(s in r["found_in"] for r in doc["azure_role_assignments"]), f"D4: the count of {s}"
    for g, entry in doc["lists"]["group_members"].items():
        assert entry["count"] == sum(r["group_id"].lower() == g for r in doc["group_members"]), f"D4: the count of {g}"
    known = set(doc["lists"]["azure_role_assignments"])
    assert all(r["found_in"] and set(r["found_in"]) <= known for r in doc["azure_role_assignments"])
    for entry in [v for k, v in doc["lists"].items() if "complete" in v] + [
        e for k in ("azure_role_assignments", "group_members") for e in doc["lists"][k].values()
    ]:
        assert entry["complete"] is (entry["reason"] == ""), f"B: {entry}"


def test_g1_the_two_scans_belong_together() -> None:
    one, two = (_read(n)["metadata"] for n in SCANS)
    assert one["tenant_id"] == two["tenant_id"] and one["scan_id"] != two["scan_id"]
    assert one["finished_at"] < two["started_at"]


@pytest.mark.parametrize("name", [*SCANS, "cleanup_lookup.json"])
def test_g1_the_ids(name) -> None:
    text = json.dumps(_read(name))
    roles = {r.lower() for r in cx.js.builtin_roles()}
    bad = {g for g in GUID.findall(text) if not g.startswith("00000000-0000-0000-0000-0000000000") and g.lower() not in roles}
    assert not bad, f"G1: these IDs are not permitted: {sorted(bad)}"


# ===========================================================================
# G2. The cases
# ===========================================================================


def test_g2_each_state(demo) -> None:
    states = {r["state"] for r in demo.rows() if r["item"] != "list"}
    assert states == set(cx.STATES), f"G2: these states are not in the demo: {set(cx.STATES) - states}"


def test_g2_a_removed_azure_role_that_a_group_still_gives(demo) -> None:
    hits = [r for r in demo.rows() if r["item"] == "Azure role" and r["state"] == cx.HELD]
    assert any("Still held: " in r["note"] and " through the group " in r["note"] for r in hits), "G2"


def test_g2_a_removed_azure_role_with_a_different_role_there(demo) -> None:
    hits = [r for r in demo.rows() if r["item"] == "Azure role" and r["state"] == cx.GONE]
    assert any(" at " in r["other_roles_held"] for r in hits), "G2"


@pytest.mark.parametrize("item", ["Entra role", "group member"])
def test_g2_a_removed_item(demo, item) -> None:
    assert [r for r in demo.rows() if r["item"] == item and r["state"] in (cx.GONE, cx.HELD)], f"G2: no removed {item}"


def test_g2_a_subscription_that_the_second_scan_did_not_read(demo) -> None:
    rows = demo.rows()
    lists = [r for r in rows if r["item"] == "list" and re.fullmatch(r"Azure roles of subscription .+, second scan", r["name"])]
    assert lists, "G2, F5: no list row for the subscription"
    assert [r for r in rows if r["item"] == "Azure role" and r["state"] == cx.UNSURE and cx.SECOND_NOT_FULL in r["note"]]


def test_g2_the_rows_follow_the_rules(demo) -> None:
    """The state "gone" needs a lookup, and each role row that is gone has the PIM note."""
    for r in demo.rows():
        if r["state"] in (cx.GONE, cx.HELD):
            assert r["checked_at"], f"E3: no lookup for {r['item']} {r['name']}"
        if r["state"] == cx.GONE and r["item"] not in ("user", "app identity"):
            assert cx.PIM in r["note"], f"E7: {r['item']} {r['name']}"
