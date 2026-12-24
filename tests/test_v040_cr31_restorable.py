"""
Judge tests for CR-31, rule E8 (ruling J17): an account or a group that an
administrator can restore. Each test that depends on the state or on the text
of such an account is in this file, also those of F1, F2 and G2.

The main rule: Azure keeps a role assignment when its principal is deleted.
Thus an Azure assignment that is not there was removed separately, and a
restore of the account does not bring it back.

Most tests give two documents and a fake lookup to compare_scans. No test
calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- E8: an account that the second scan did not list and that the lookup found
  is there. It has no value in the column.
- E8: a user row with "could not confirm" can have "not known" in the column or
  not. The tests do not look at it.
- E8: the text of the note depends on the item. When the item is not there, a
  restore can bring it back. Each other item is there, or its check gave no
  clear answer. Then a restore can make the access usable again. The full table
  is in tests/test_v040_wrong_statements.py.
- E8: an Azure row with "could not confirm" has two forms. The assignment is
  not there ("The item is gone."): no value. Nobody could check the assignment:
  the value of the account.
- F1: the text in parentheses comes after the name of the item. Only the part
  "gone" must have it.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent / "fixtures" / "cr31" / "model.py"
_NAME = "_arri_judge_cr31_model"
if _NAME in sys.modules:
    model = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    model = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = model
    _spec.loader.exec_module(model)

cx = model.cx
pid, pair, compare, FakeLookup = cx.pid, cx.pair, cx.compare, cx.FakeLookup
S1, S2, U1, U2, APP1, G1, G2 = cx.S1, cx.S2, cx.U1, cx.U2, cx.APP1, cx.G1, cx.G2
DAY, OTHER_DAY = "2027-01-19", "2027-01-05"
DELETED = "/v1.0/directory/deletedItems/"


def col(row) -> tuple:
    return row.state, row.restorable_until, row.note


# ===========================================================================
# E8. The account
# ===========================================================================


@pytest.mark.parametrize("kind", ["user", "app identity"])
def test_e8_e3_a_deleted_account_is_gone_with_a_date(kind) -> None:
    """E3.3: the deleted items prove that the account is not there. No control is necessary."""
    b, a = pair()
    b.user(U1) if kind == "user" else b.app(APP1)
    who = U1 if kind == "user" else APP1
    r = compare(b, a, FakeLookup(a).blind(kind).set(kind, who, "not_there", restorable=DAY))
    row = r.user(U1) if kind == "user" else r.app(APP1)
    assert col(row) == (cx.GONE, DAY, cx.RESTORE)
    assert r.lookup.count(kind) == 1, "E3: a control without a need"


def test_e8_an_account_with_no_restore() -> None:
    b, a = pair()
    b.user(U1)
    assert col(compare(b, a).user(U1)) == (cx.GONE, "", "")


def test_e8_not_known() -> None:
    b, a = pair()
    b.user(U1)
    r = compare(b, a, FakeLookup(a).set("user", U1, "not_there", restorable=cx.NOT_KNOWN))
    assert col(r.user(U1)) == (cx.GONE, cx.NOT_KNOWN, cx.RESTORE_UNKNOWN)


# ===========================================================================
# E8. The role assignments of the account
# ===========================================================================


def _roles(value: str = DAY, result: str = "not_there", reason: str = ""):
    """U1 is deleted. It has an assignment that stays, one that is gone, one that nobody can check and a new one."""
    b, a = pair()
    b.user(U1)
    stay = [s.azure("61", U1) for s in (b, a)][0]
    gone = b.azure("62", U1, role=cx.READER, scope=cx.rg("rg-a"))
    unclear = b.azure("63", U1, role=cx.CONTRIB, scope=cx.sub(S2))
    new = a.azure("64", U1.upper(), role=cx.CONTRIB)
    b.entra("judge-stay", U1), a.entra("judge-stay", U1)
    b.entra("judge-go", U1, role=cx.E_READER)
    lookup = FakeLookup(a).set("user", U1, result, reason, value).set("Azure role", unclear, "unclear", "HTTP 403")
    return compare(b, a, lookup), stay, gone, unclear, new


def test_e8_each_role_assignment_of_the_account_that_can_come_back_has_the_date() -> None:
    r, stay, _, unclear, new = _roles()
    assert col(r.azure(stay)) == (cx.STILL, DAY, f"{cx.RESTORE_USABLE} {cx.PRINCIPAL_GONE}"), "E8, E9, E11"
    assert col(r.entra("judge-stay")) == (cx.STILL, DAY, f"{cx.RESTORE_USABLE} {cx.PRINCIPAL_GONE}")
    assert col(r.entra("judge-go")) == (cx.GONE, DAY, f"{cx.PIM} {cx.RESTORE}"), "E11: PIM, then restore"
    row = r.azure(unclear)
    assert (row.state, row.restorable_until) == (cx.UNSURE, DAY) and row.note.endswith(cx.RESTORE_USABLE)
    assert col(r.azure(new)) == (cx.NEW, DAY, cx.RESTORE_USABLE), "E8: for each state, with one exception"


@pytest.mark.parametrize("value, result, reason", [
    (DAY, "not_there", ""), (cx.NOT_KNOWN, "not_there", ""), ("", "unclear", "HTTP 403"),
], ids=["date", "deleted_items", "lookup"])
def test_e8_a_removed_azure_role_does_not_come_back(value, result, reason) -> None:
    """The account can come back. Its removed Azure assignment does not."""
    r, _, gone, _, _ = _roles(value, result, reason)
    assert col(r.azure(gone)) == (cx.GONE, "", cx.PIM), "E8: no value and no restore note"


def test_e8_an_azure_role_that_is_held_another_way_has_no_date() -> None:
    b, a = pair(lambda s: s.azure("61", U1))
    b.user(U1)
    x = b.azure("62", U1, scope=cx.rg("rg-a"))
    row = compare(b, a, FakeLookup(a).set("user", U1, "not_there", restorable=DAY)).azure(x)
    assert (row.state, row.restorable_until) == (cx.HELD, "") and "restore" not in row.note.lower(), f"E8: {row.note!r}"


@pytest.mark.parametrize("value, result, reason", [
    (DAY, "not_there", ""), (cx.NOT_KNOWN, "not_there", ""), ("", "unclear", "HTTP 403"),
], ids=["date", "deleted_items", "lookup"])
def test_e8_an_azure_role_that_is_not_there_but_not_confirmed(value, result, reason) -> None:
    """
    Two Azure rows are "could not confirm". The first assignment is not there,
    and only the access is not known: no value. Nobody could check the second
    assignment: it can still be there, thus it has the value.
    """
    b, a = pair()
    b.user(U1)
    x = b.azure("61", U1, scope=cx.rg("rg-a"))
    y = b.azure("62", U1)
    lookup = FakeLookup(a).set("user", U1, result, reason, value).set("Azure role", y, "unclear", "HTTP 403")
    r = compare(b, a, lookup)
    row = r.azure(x)
    assert row.state == cx.UNSURE and row.note.startswith(cx.ACCESS_UNKNOWN), f"E5: {row.note!r}"
    assert row.restorable_until == "", "E8: the assignment is not there, thus a restore does not bring it back"
    for text in (cx.RESTORE, cx.RESTORE_USABLE, cx.RESTORE_UNKNOWN, cx.USABLE_UNKNOWN):
        assert text not in row.note, f"E8: {row.note!r}"
    row, want = r.azure(y), value or cx.NOT_KNOWN
    assert (row.state, row.restorable_until) == (cx.UNSURE, want) and not row.note.startswith("The item is gone.")
    assert row.note.endswith(cx.RESTORE_USABLE if want == DAY else cx.USABLE_UNKNOWN), f"E8: {row.note!r}"


def test_e8_an_azure_role_of_a_deleted_group_that_is_not_confirmed() -> None:
    """The first scan did not read the members of the group. Thus the access of the members is not known."""
    b, a = pair()
    b.group(G1, complete=False, reason="The group has hidden members.")
    x = b.azure("61", G1, "Group")
    b.entra("judge-go", G1, "Group")
    r = compare(b, a, FakeLookup(a).set("group", G1, "not_there", restorable=DAY))
    row = r.azure(x)
    assert row.state == cx.UNSURE and row.note.startswith(cx.ACCESS_UNKNOWN), f"E5: {row.note!r}"
    assert row.restorable_until == "" and "restore" not in row.note.lower(), f"E8: {row.note!r}"
    row = r.entra("judge-go")
    assert row.state == cx.UNSURE and row.note.startswith(cx.ACCESS_UNKNOWN), f"E5: {row.note!r}"
    assert row.restorable_until == DAY and row.note.endswith(cx.RESTORE), "E8: the exception is only for Azure"


def test_e8_an_entra_role_that_is_held_another_way_has_the_date() -> None:
    b, a = pair(lambda s: s.entra("judge-stay", U1))
    b.user(U1), b.entra("judge-go", U1, scope=cx.UNIT)
    row = compare(b, a, FakeLookup(a).set("user", U1, "not_there", restorable=DAY)).entra("judge-go")
    assert (row.state, row.restorable_until) == (cx.HELD, DAY) and row.note.endswith(cx.RESTORE)


def test_e8_an_azure_role_that_only_the_lookup_found() -> None:
    b, a = pair()
    b.user(U1)
    x = b.azure("61", U1)
    lookup = FakeLookup(a).set("user", U1, "not_there", restorable=DAY).set("Azure role", x, "found")
    want = f"{cx.FOUND_DIRECT} {cx.RESTORE_USABLE} {cx.PRINCIPAL_GONE}"
    assert col(compare(b, a, lookup).azure(x)) == (cx.STILL, DAY, want)


@pytest.mark.parametrize("value, result, reason", [
    (cx.NOT_KNOWN, "not_there", ""), ("", "unclear", "HTTP 403"),
], ids=["deleted_items", "lookup"])
def test_e8_not_known_on_each_role_assignment(value, result, reason) -> None:
    r, stay, _, unclear, _ = _roles(value, result, reason)
    there, gone = cx.USABLE_UNKNOWN, cx.RESTORE_UNKNOWN
    rows = ((r.azure(stay), there), (r.azure(unclear), there), (r.entra("judge-stay"), there), (r.entra("judge-go"), gone))
    for row, text in rows:
        assert row.restorable_until == cx.NOT_KNOWN, f"E8: {row.item} {row.state}"
        assert [t for t in (there, gone, cx.RESTORE, cx.RESTORE_USABLE) if t in row.note] == [text], f"E8: {row.note!r}"


def test_e8_not_known_when_the_account_had_no_lookup() -> None:
    """The gate: the second scan did not read the users. Thus the account had no lookup."""
    b, a = pair()
    b.user(U1), b.app(APP1)
    b.entra("judge-one", U1), b.entra("judge-two", APP1, "ServicePrincipal", cx.E_READER)
    x = [s.azure("61", U1) for s in (b, a)][0]
    a.broke("users"), a.broke("app_identities")
    r = compare(b, a)
    for row, state, text in (
        (r.entra("judge-one"), cx.GONE, cx.RESTORE_UNKNOWN), (r.entra("judge-two"), cx.UNSURE, cx.RESTORE_UNKNOWN),
        (r.azure(x), cx.STILL, cx.USABLE_UNKNOWN),
    ):
        assert (row.state, row.restorable_until) == (state, cx.NOT_KNOWN) and text in row.note, f"E8: {row.note!r}"


@pytest.mark.parametrize("case", ["found", "in_both", "never_known", "no_restore"])
def test_e8_no_value_without_a_reason(case) -> None:
    b, a = pair()
    lookup = FakeLookup(a)
    if case != "never_known":
        b.user(U1)
    if case == "in_both":
        a.user(U1)
    if case == "found":
        lookup.set("user", U1, "found")
    b.entra("judge-go", U1)
    lookup.use(a)
    row = compare(b, a, lookup).entra("judge-go")
    assert (row.state, row.restorable_until) == (cx.GONE, "") and "restore" not in row.note, f"E8: {row.note!r}"


# ===========================================================================
# E8. The groups and their members
# ===========================================================================


def test_e8_a_deleted_member_of_a_group() -> None:
    b, a = pair(lambda s: s.azure("61", G1, "Group"))
    b.user(U1)
    b.group(G1, members=[U1, U2]), a.group(G1, members=[U2])
    row = compare(b, a, FakeLookup(a).set("user", U1, "not_there", restorable=DAY)).member(G1, U1)
    assert col(row) == (cx.GONE, DAY, f"{cx.PIM} {cx.RESTORE}")


@pytest.mark.parametrize("member_day, want", [("", DAY), (OTHER_DAY, OTHER_DAY), (cx.NOT_KNOWN, cx.NOT_KNOWN)])
def test_e8_the_member_first_and_then_the_group(member_day, want) -> None:
    b, a = pair()
    b.user(U1), b.group(G1, members=[U1])
    if not member_day:
        a.user(U1)
    x = b.azure("61", G1, "Group")
    b.entra("judge-go", G1, "Group")
    lookup = FakeLookup(a).set("group", G1, "not_there", restorable=DAY).set("user", U1, "not_there", restorable=member_day)
    r = compare(b, a, lookup)
    row = r.member(G1, U1)
    assert (row.state, row.restorable_until) == (cx.GONE, want)
    assert row.note == f"{cx.GROUP_GONE} {cx.PIM} {cx.RESTORE_UNKNOWN if want == cx.NOT_KNOWN else cx.RESTORE}"
    assert col(r.entra("judge-go")) == (cx.GONE, DAY, f"{cx.PIM} {cx.RESTORE}"), "E8: the Entra role of the group"
    assert col(r.azure(x)) == (cx.GONE, "", cx.PIM), "E8: the Azure assignment of the group does not come back"
    assert r.lookup.count("group", G1) == 1, "E4: one lookup for each group"


def test_e8_a_group_in_the_deleted_items_needs_no_control() -> None:
    b, a = pair()
    b.group(G1, members=[U1])
    b.entra("judge-go", G1, "Group")
    r = compare(b, a, FakeLookup(a).blind("group").set("group", G1, "not_there", restorable=DAY))
    assert r.member(G1, U1).state == cx.GONE and r.entra("judge-go").restorable_until == DAY
    assert r.lookup.count("group") == 1


def test_e8_the_group_of_an_assignment_gets_a_lookup() -> None:
    """The group has no member, thus only its assignment asks for the lookup."""
    b, a = pair()
    b.group(G1)
    b.entra("judge-go", G1, "Group")
    r = compare(b, a, FakeLookup(a).set("group", G1, "not_there", restorable=DAY))
    assert col(r.entra("judge-go")) == (cx.GONE, DAY, f"{cx.PIM} {cx.RESTORE}")


def test_e8_a_nested_group_that_is_a_member_gets_a_lookup() -> None:
    b, a = pair(lambda s: s.azure("61", G1, "Group"))
    b.group(G1, members=[(G2, "Group"), U1]), a.group(G1, members=[U1])
    r = compare(b, a, FakeLookup(a).set("group", G2, "not_there", restorable=DAY))
    assert r.member(G1, G2).restorable_until == DAY and r.lookup.count("group", G2) == 1


def test_e8_a_group_that_was_not_looked_up() -> None:
    """The gate stops the lookup of the assignment, thus nothing asks for the group."""
    b, a = pair()
    b.group(G1)
    x = b.azure("61", G1, "Group")
    a.broke(S1)
    row = compare(b, a).azure(x)
    assert (row.state, row.restorable_until) == (cx.UNSURE, cx.NOT_KNOWN) and cx.USABLE_UNKNOWN in row.note


def test_e8_a_group_lookup_with_no_clear_answer() -> None:
    b, a = pair()
    b.group(G1)
    b.entra("judge-go", G1, "Group")
    row = compare(b, a, FakeLookup(a).set("group", G1, "unclear", "HTTP 403")).entra("judge-go")
    assert (row.state, row.restorable_until) == (cx.GONE, cx.NOT_KNOWN)


def test_e8_e9_a_deleted_group_whose_assignment_stays() -> None:
    b, a = pair(lambda s: s.azure("61", G1, "Group"))
    b.group(G1, members=[U1]), a.group(G1, "", found=False)
    r = compare(b, a, FakeLookup(a).set("group", G1, "not_there", restorable=DAY))
    x = cx.assignment_id(cx.sub(S1), pid("61"))
    assert col(r.azure(x)) == (cx.STILL, DAY, f"{cx.RESTORE_USABLE} {cx.PRINCIPAL_GONE}")
    assert col(r.member(G1, U1)) == (cx.GONE, DAY, f"{cx.GROUP_GONE} {cx.PIM} {cx.RESTORE}")


# ===========================================================================
# E8, E11 with version 5 (M3, M5)
# ===========================================================================


@pytest.mark.parametrize("both", [False, True], ids=["second", "both"])
def test_m3_e8_a_group_lookup_says_nothing_about_a_person(both) -> None:
    """The users list and the group read of a living user fail. A group with this ID is not there."""
    b, a = pair()
    for scan in (b, a):
        failed = both or scan is a
        if failed:
            scan.broke("users")
            scan.group(U1, found=False)
        else:
            scan.user(U1)
        stay = scan.azure("71", U1, "Unknown" if failed else "User")
    row = compare(b, a, FakeLookup(a).set("group", U1, "not_there", restorable=DAY)).azure(stay)
    assert row.state == cx.STILL and row.restorable_until != DAY, f"E8: {row.restorable_until!r}"
    assert cx.RESTORE_USABLE not in row.note and cx.PRINCIPAL_GONE not in row.note, row.note


def test_m5_e11_the_notes_of_an_app_that_was_made_again() -> None:
    """E11: E5, the text about the app, E7, E8."""
    b, a = pair()
    b.app(APP1, app_id=pid("ca")), a.app(cx.APP2, app_id=pid("ca"))
    b.entra("judge-gone", APP1, "ServicePrincipal")
    b.entra("judge-held", APP1, "ServicePrincipal", cx.E_READER)
    a.entra("judge-new", cx.APP2, "ServicePrincipal", cx.E_READER)
    r = compare(b, a, FakeLookup(a).set("app identity", APP1, "not_there", restorable=DAY))
    assert col(r.app(APP1)) == (cx.GONE, DAY, f"{cx.APP_AGAIN} {cx.RESTORE}")
    assert col(r.entra("judge-gone")) == (cx.GONE, DAY, f"{cx.APP_AGAIN} {cx.PIM} {cx.RESTORE}")
    held = r.entra("judge-held")
    assert held.state == cx.HELD and held.note.endswith(f"{cx.APP_AGAIN} {cx.RESTORE}"), f"E11: {held.note!r}"


# ===========================================================================
# F1, F2. The terminal
# ===========================================================================


def _summary(rows) -> str:
    from arri.cleanup_compare import summary_lines

    return cx.flat("\n".join(summary_lines(rows)))


@pytest.mark.parametrize("value", [DAY, cx.NOT_KNOWN])
def test_f2_the_number_of_rows_with_a_restore(value) -> None:
    """Three rows are gone: the user, the Entra role and the Azure role. The Azure role does not come back."""
    r, *_ = _roles(value)
    gone = [x for x in r.rows if x.state == cx.GONE]
    assert sorted(x.item for x in gone) == ["Azure role", "Entra role", "user"]
    text = _summary(r.rows)
    assert "Gone: 3 (for 2 of these, a restore is possible or not known). Gone, but" in text, f"F2: {text}"
    assert "Of the 3 that are gone, " in text and text.endswith("another role in the same place."), "F2: line 3 has one count"


def test_f2_only_gone_rows_count_for_the_restore() -> None:
    """The rows "still there" and "gone, but ..." have a date too. They do not count."""
    b, a = pair(lambda s: (s.entra("judge-stay", U1), s.azure("61", U1)))
    b.user(U1), b.entra("judge-go", U1, scope=cx.UNIT)
    r = compare(b, a, FakeLookup(a).set("user", U1, "not_there", restorable=DAY))
    assert sum(bool(x.restorable_until) for x in r.rows) == 4
    assert "Gone: 1 (for 1 of these, a restore is possible or not known)." in _summary(r.rows)


@pytest.mark.parametrize("known", [True, False], ids=["date", "not_known"])
def test_f1_f2_the_restore_in_the_terminal(monkeypatch, tmp_path, capsys, known) -> None:
    def change(live) -> None:
        if not known:
            live.wire.on(DELETED + U1, cx.fail(403, "Authorization_RequestDenied"))

    run = model.check(monkeypatch, tmp_path, capsys, *model.story(), change=change)
    assert run.code == 0, run.err
    text = cx.flat(run.out)
    assert "Gone: 4 (for 1 of these, a restore is possible or not known)." in text
    # The part "gone" is the last part. The Azure role of user 13 is its first item (F7).
    part = text[text.index("resource group rg-a in subscription judge-sub-two") : text.index(cx.FIXED_NOTES[0])]
    want = f"(can be restored until {model.RESTORABLE})" if known else "(restore not known)"
    assert part.count("(can be restored until ") + part.count("(restore not known)") == 1, f"F1: {part}"
    assert want in part and "judge-user-11" in part[: part.index(want)], f"F1: {part}"
    (row,) = [x for x in run.rows() if x["item"] == "user" and x["principal_id"] == U1]
    assert (row["state"], row["restorable_until"]) == (cx.GONE, model.RESTORABLE if known else cx.NOT_KNOWN)


# ===========================================================================
# G2. The demo
# ===========================================================================


def test_g2_the_demo_has_a_user_that_can_be_restored(monkeypatch, tmp_path, capsys) -> None:
    run = cx.run_cli(monkeypatch, tmp_path, capsys, ["cleanup", "check", "--demo"])
    rows = run.rows()
    users = [r for r in rows if r["item"] == "user" and r["state"] == cx.GONE and r["restorable_until"][:2] == "20"]
    assert users, "G2: no deleted user that can be restored"
    ids = {r["principal_id"] for r in users}
    text = cx.flat(run.out)
    assert "(can be restored until " + users[0]["restorable_until"] + ")" in text, "F1"
    stay = [r for r in rows if r["item"] == "Azure role" and r["principal_id"] in ids and r["state"] == cx.STILL]
    assert stay, "G2: the Azure assignment of the deleted user stays"
    for r in stay:
        assert r["restorable_until"][:2] == "20" and cx.PRINCIPAL_GONE in r["note"] and cx.RESTORE_USABLE in r["note"]
