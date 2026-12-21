"""
Judge tests for CR-31: the compare, part 1 (section E: the keys, E1, E2, E3,
the group step of E4, E7, E9, E10 and E11). Part 2, the same access, is in
tests/test_v040_cr31_access.py. The states with a restore are in
tests/test_v040_cr31_restorable.py.

The tests give two documents and a fake lookup to compare_scans. No test calls
Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- E3: the note of a state "could not confirm" holds the text of the contract.
  It can hold more text around it. The tests look for the text.
- E3.3: the reason "ARRI could not prove that this lookup works." can stand
  alone or after "ARRI could not check this item directly: ".
- E3.3: a restore value "not known" does not prove that the item is in the
  deleted items. The control is then necessary.
- E3.3: a group that is not there makes its members not there. The control of
  the group kind must be good for this too.
- E9: a principal that is not in the first scan gets no note.
"""

from __future__ import annotations

import importlib.util
import random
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

pid, pair, compare, FakeLookup, assert_not_gone = cx.pid, cx.pair, cx.compare, cx.FakeLookup, cx.assert_not_gone
S1, S2, U1, U2, APP1, G1, G2 = cx.S1, cx.S2, cx.U1, cx.U2, cx.APP1, cx.G1, cx.G2
E1 = "judge-Entra-1"
OWNER_AT_S1 = cx.assignment_id(cx.sub(S1), pid("61"))


def world(scan: cx.Scan) -> None:
    """One item of each kind."""
    scan.user(U1, "judge-one")
    scan.app(APP1, "judge-app")
    scan.azure("61", U1)
    scan.entra(E1, U1)
    scan.azure("62", G1, "Group", cx.READER)
    scan.group(G1, "judge-group", [(U1, "User", "judge-one"), (APP1, "ServicePrincipal", "judge-app")])


# kind -> (how to take the item out of a scan, how to find its row, the list name, the ID for the lookup)
KINDS = {
    "user": (lambda s: s.drop("users", U1), lambda r: r.user(U1), "users", U1),
    "app identity": (lambda s: s.drop("apps", APP1), lambda r: r.app(APP1), "app_identities", APP1),
    "Azure role": (lambda s: s.drop("azure_rows", OWNER_AT_S1), lambda r: r.azure(OWNER_AT_S1), S1, OWNER_AT_S1),
    "Entra role": (lambda s: s.drop("entra_rows", E1), lambda r: r.entra(E1), "entra_role_assignments", E1),
    "group member": (lambda s: s.drop_member(G1, U1), lambda r: r.member(G1, U1), None, (G1, U1)),
}
kinds = pytest.mark.parametrize("kind", list(KINDS))
# The kinds with a control lookup.
controlled = pytest.mark.parametrize("kind", ["user", "app identity", "Azure role", "Entra role"])


def cut(scan: cx.Scan, kind: str, reason: str = "HTTP 503") -> None:
    """Make the list of one kind not complete."""
    if kind == "group member":
        scan.groups[G1].update(complete=False, reason=reason)
    else:
        scan.broke(KINDS[kind][2], reason)


# ===========================================================================
# E1, E2 and the keys
# ===========================================================================


def test_e1_in_both_scans() -> None:
    b, a = pair(world)
    r = compare(b, a)
    assert r.states()[cx.STILL] == len(r.rows) and r.lookup.calls == [], "E1: no lookup is necessary"
    assert {x.note for x in r.rows} == {""} and {x.checked_at for x in r.rows} == {""}
    assert len(r.rows) == 2 + 2 + 6 + 2 + 3, "F5: one row for each item"


def test_e1_a_disabled_account_has_a_note() -> None:
    b, a = pair()
    b.user(U1), b.app(APP1)
    a.user(U1, enabled=False), a.app(APP1, enabled=False)
    r = compare(b, a)
    for row in (r.user(U1), r.app(APP1)):
        assert (row.state, row.note) == (cx.STILL, cx.DISABLED)


def test_e1_an_account_that_was_disabled_before() -> None:
    b, a = pair()
    b.user(U1, enabled=False), a.user(U1, enabled=True)
    assert compare(b, a).user(U1).note == "", "E1: the note is about the second scan"


@kinds
def test_e2_only_in_the_second_scan(kind) -> None:
    b, a = pair(world)
    KINDS[kind][0](b)
    r = compare(b, a)
    row = KINDS[kind][1](r)
    assert (row.state, row.note) == (cx.NEW, "")
    assert r.lookup.count(kind) == 0, "E2: no lookup is necessary"


@kinds
def test_e2_the_first_scan_did_not_read_the_list(kind) -> None:
    b, a = pair(world)
    KINDS[kind][0](b)
    cut(b, kind)
    row = KINDS[kind][1](compare(b, a))
    assert (row.state, row.note) == (cx.UNSURE, cx.FIRST_NOT_FULL)


@pytest.mark.parametrize("broken, state", [((S1,), cx.NEW), ((S2,), cx.NEW), ((S1, S2), cx.UNSURE)])
def test_e2_one_full_subscription_is_sufficient(broken, state) -> None:
    b, a = pair()
    x = a.azure("63", cx.A_APP, "ServicePrincipal", cx.READER, cx.mg(), [S1, S2])
    for s in broken:
        b.broke(s)
    assert compare(b, a).azure(x).state == state


def test_e2_a_member_of_a_group_that_had_no_role() -> None:
    b, a = pair()
    a.group(G1, members=[U1])
    a.azure("62", G1, "Group")
    assert compare(b, a).member(G1, U1).state == cx.NEW


def test_e_keys_the_case_of_an_id_does_not_count() -> None:
    upper = pid("af").upper()
    b, a = pair()
    b.user(upper.lower(), "judge-one"), a.user(upper, "judge-one")
    b.app(pid("ae")), a.app(pid("ae").upper())
    x = b.azure("63", upper.lower(), scope=cx.rg("RG-Judge"))
    a.azure("63", upper, scope=cx.rg("RG-Judge").lower(), aid=x.upper())
    for s, gid, mid in ((b, pid("ba"), upper.lower()), (a, pid("ba").upper(), upper)):
        s.azure("64", gid, "Group", cx.READER)
        s.group(gid, "judge-group", [mid])
    r = compare(b, a)
    assert r.states()[cx.STILL] == len(r.rows), [(x.item, x.state) for x in r.rows if x.state != cx.STILL]


def test_e_keys_the_case_of_an_entra_assignment_id_counts() -> None:
    """Two assignments that differ only in the case of the ID. One is removed."""
    b, a = pair()
    for s in (b, a):
        s.user(U1), s.user(U2)
        s.entra("judge-aB", U1)
    b.entra("judge-Ab", U2, role=cx.E_READER)
    r = compare(b, a)
    assert r.entra("judge-Ab").state == cx.GONE and r.entra("judge-aB").state == cx.STILL
    assert r.lookup.count("Entra role", "judge-Ab") == 1


def test_e_keys_one_name_at_two_scopes_is_two_assignments() -> None:
    b, a = pair(lambda s: s.azure("63", U1, scope=cx.rg("rg-a")))
    x = b.azure("63", U1, role=cx.READER, scope=cx.rg("rg-b"))
    r = compare(b, a)
    assert r.azure(x).state == cx.GONE, "E: the key is the full ID"


def test_e_keys_a_name_is_never_a_key() -> None:
    """A person who was deleted and made again is one gone row and one new row (section I)."""
    b, a = pair()
    b.user(U1, "judge-same"), a.user(U2, "judge-same")
    r = compare(b, a)
    assert (r.user(U1).state, r.user(U2).state) == (cx.GONE, cx.NEW)


def test_i_a_condition_that_changes_in_place_does_not_show() -> None:
    b, a = pair()
    x = b.azure("63", U1)
    a.azure("63", U1, condition=True)
    assert compare(b, a).azure(x).state == cx.STILL


# ===========================================================================
# E3, step 1. The list gate
# ===========================================================================


@kinds
def test_e3_the_second_scan_did_not_read_the_list(kind) -> None:
    """FALSE GONE: the item is not in a list that has no end."""
    b, a = pair(world)
    KINDS[kind][0](a)
    cut(a, kind, "HTTP 403 AuthorizationFailed")
    r = compare(b, a)
    row = KINDS[kind][1](r)
    assert_not_gone(row, f"the list of {kind} is not complete")
    assert row.state == cx.UNSURE
    assert cx.SECOND_NOT_FULL + "HTTP 403 AuthorizationFailed" in row.note, f"E3: {row.note!r}"
    assert r.lookup.count(kind, KINDS[kind][3]) == 0, "E3: no lookup behind the gate"


@pytest.mark.parametrize("broken", [S1, S2])
def test_e3_each_subscription_of_found_in_must_be_complete(broken) -> None:
    """FALSE GONE: one of the two lists of a management group assignment has no end."""
    b, a = pair()
    x = b.azure("63", U1, scope=cx.mg(), found_in=[S1, S2])
    a.broke(broken, "HTTP 403 AuthorizationFailed")
    row = compare(b, a).azure(x)
    assert_not_gone(row, "one subscription of found_in is not complete")
    assert row.state == cx.UNSURE and cx.SECOND_NOT_FULL in row.note


def test_e3_a_subscription_that_the_second_scan_does_not_have() -> None:
    """FALSE GONE: no status for a list is not a complete list."""
    b, a = pair()
    x = b.azure("63", U1, scope=cx.sub(S2))
    a.drop("azure_rows", *[r["id"] for r in a.azure_rows if r["found_in"] == [S2]])
    del a.subs[S2]
    y = b.azure("64", U1, scope=cx.mg(), found_in=[S1, S2])
    r = compare(b, a)
    for row in (r.azure(x), r.azure(y)):
        assert_not_gone(row, "the second scan has no list of the subscription")
        assert row.state == cx.UNSURE and cx.SECOND_NOT_FULL in row.note, f"E3: {row.note!r}"


def test_e3_an_other_subscription_has_no_effect() -> None:
    b, a = pair()
    x = b.azure("63", U1)
    a.broke(S2)
    assert compare(b, a).azure(x).state == cx.GONE


# ===========================================================================
# E3, step 2. The lookup
# ===========================================================================


@kinds
def test_e3_the_lookup_finds_the_item(kind) -> None:
    """FALSE GONE: a complete list can leave out an item."""
    b, a = pair(world)
    KINDS[kind][0](a)
    r = compare(b, a, FakeLookup(a).set(kind, KINDS[kind][3], "found"))
    row = KINDS[kind][1](r)
    assert_not_gone(row, "the direct check finds the item")
    assert (row.state, row.note, row.checked_at) == (cx.STILL, cx.FOUND_DIRECT, cx.CHECKED)


@kinds
def test_e3_the_lookup_is_not_clear(kind) -> None:
    b, a = pair(world)
    KINDS[kind][0](a)
    r = compare(b, a, FakeLookup(a).set(kind, KINDS[kind][3], "unclear", "HTTP 403 judgeCode"))
    row = KINDS[kind][1](r)
    assert_not_gone(row, "the direct check has no answer")
    assert row.state == cx.UNSURE and cx.NOT_CHECKED + "HTTP 403 judgeCode" in row.note
    assert row.checked_at == cx.CHECKED


@kinds
def test_e3_the_item_is_not_there(kind) -> None:
    b, a = pair(world)
    KINDS[kind][0](a)
    r = compare(b, a)
    row = KINDS[kind][1](r)
    assert (row.state, row.checked_at) == (cx.GONE, cx.CHECKED)
    # E7: PIM is about role assignments and group members only.
    assert row.note == ("" if kind in ("user", "app identity") else cx.PIM)
    assert r.lookup.count(kind, KINDS[kind][3]) == 1, "E4: one lookup for each item"


def test_h_the_lookup_gets_the_scan_row() -> None:
    b, a = pair(world)
    for take, *_ in KINDS.values():
        take(a)
    r = compare(b, a)
    first = b.doc()
    known = [("user", x) for x in first["users"]] + [("app identity", x) for x in first["app_identities"]]
    known += [("Azure role", x) for x in first["azure_role_assignments"]]
    known += [("Entra role", x) for x in first["entra_role_assignments"]]
    known += [("group member", x) for x in first["group_members"]]
    for kind, row in r.lookup.rows:
        if kind == "group":
            assert set(row) == {"id", "name"} and row["id"].lower() == G1, f"H: the group row is {row}"
        else:
            assert (kind, row) in known, f"H: the lookup got a row that is not a scan row: {kind} {row}"


# ===========================================================================
# E3, step 3. The control
# ===========================================================================


@controlled
def test_e3_a_lookup_that_finds_nothing_proves_nothing(kind) -> None:
    """FALSE GONE: Microsoft gives 404 also for an item that the account cannot read."""
    b, a = pair(world)
    KINDS[kind][0](a)
    row = KINDS[kind][1](compare(b, a, FakeLookup(a).blind(kind)))
    assert_not_gone(row, f"each lookup of {kind} answers not there")
    assert row.state == cx.UNSURE and cx.NO_PROOF in row.note, f"E3: {row.note!r}"


@controlled
def test_e3_the_control_is_not_clear(kind) -> None:
    b, a = pair(world)
    take, find, _, ident = KINDS[kind]
    take(a)
    lookup = FakeLookup(a).set(kind, ident, "not_there")
    for r in {"user": a.users, "app identity": a.apps, "Azure role": a.azure_rows, "Entra role": a.entra_rows}[kind]:
        lookup.set(kind, r["id"], "unclear", "HTTP 403")
    row = find(compare(b, a, lookup))
    assert_not_gone(row, "the control has no answer")
    assert cx.NO_PROOF in row.note


@controlled
def test_e3_the_second_scan_has_no_item_for_the_control(kind) -> None:
    b, a = pair()
    b.user(U1), b.app(APP1), b.azure("61", U1), b.entra(E1, U1)
    # The rows went away, but the list says that it is complete.
    for rows in ("users", "apps", "azure_rows", "entra_rows"):
        setattr(a, rows, [])
    row = KINDS[kind][1](compare(b, a))
    assert_not_gone(row, "there is no item for the control")
    assert row.state == cx.UNSURE and cx.NO_PROOF in row.note


@controlled
def test_e3_one_control_for_each_kind_and_only_for_a_need(kind) -> None:
    b, a = pair(world)
    b.user(U2), b.app(cx.APP2), b.azure("6a", U2), b.entra("judge-Entra-2", U2)
    KINDS[kind][0](a)
    r = compare(b, a)
    first = {
        "user": a.users[0]["id"], "app identity": a.apps[0]["id"], "Entra role": a.entra_rows[0]["id"],
        "Azure role": a.azure_rows[0]["id"],
    }[kind]
    assert r.lookup.count(kind, first) == 1, "E3: the control is the first item, one time"
    asked = {c for c in r.lookup.calls if c[0] == kind}
    assert len(asked) == 3, f"E3: two items and one control: {asked}"


@controlled
def test_e3_no_control_when_the_item_is_found(kind) -> None:
    b, a = pair(world)
    KINDS[kind][0](a)
    r = compare(b, a, FakeLookup(a).set(kind, KINDS[kind][3], "found"))
    assert r.lookup.count(kind) == 1, "E3: a control without a need"


@pytest.mark.parametrize("kind", ["user", "app identity"])
def test_e3_a_restore_value_that_is_not_known_needs_the_control(kind) -> None:
    b, a = pair(world)
    KINDS[kind][0](a)
    lookup = FakeLookup(a).blind(kind).set(kind, KINDS[kind][3], "not_there", restorable=cx.NOT_KNOWN)
    assert_not_gone(KINDS[kind][1](compare(b, a, lookup)), "the deleted items gave no answer")


def test_e3_the_azure_control_is_for_each_subscription() -> None:
    """FALSE GONE: a good lookup in one subscription proves nothing for the other one."""
    b, a = pair()
    one, two = b.azure("61", U1, scope=cx.sub(S1)), b.azure("62", U1, role=cx.READER, scope=cx.rg("rg-a", S2))
    lookup = FakeLookup(a)
    for r in a.azure_rows:
        if S2 in r["found_in"]:
            lookup.set("Azure role", r["id"], "not_there")
    r = compare(b, a, lookup)
    assert r.azure(one).state == cx.GONE
    assert_not_gone(r.azure(two), "the lookup finds nothing in this subscription")
    assert cx.NO_PROOF in r.azure(two).note


@pytest.mark.parametrize("bad, state", [((0,), cx.GONE), ((1,), cx.GONE), ((0, 1), cx.UNSURE)])
def test_e3_the_two_candidates_of_the_azure_control(bad, state) -> None:
    """The first assignment inside the subscription, then the first other one that it listed."""
    b, a = pair()
    x = b.azure("61", U1)
    top = {"principal": cx.A_APP, "ptype": "ServicePrincipal", "role": cx.READER, "found_in": [S1, S2]}
    a.azure_rows = [r for r in a.azure_rows if S1 not in r["found_in"]]
    outer = a.azure("65", scope=cx.mg(), **top)
    inside = a.azure("66", cx.A_APP, "ServicePrincipal", cx.READER, cx.rg("rg-z"))
    later = a.azure("67", cx.A_APP, "ServicePrincipal", cx.CONTRIB, cx.rg("rg-z"))
    lookup = FakeLookup(a)
    for i in bad:
        lookup.set("Azure role", (inside, outer)[i], "not_there")
    r = compare(b, a, lookup)
    assert r.azure(x).state == state
    assert r.lookup.count("Azure role", inside) == 1
    assert r.lookup.count("Azure role", later) == 0, "E3: only two candidates"


def test_e3_the_scope_of_the_azure_control_has_a_boundary() -> None:
    """An ID that starts with the same text is not the same subscription."""
    b, a = pair()
    x = b.azure("61", U1)
    a.azure_rows = [r for r in a.azure_rows if S1 not in r["found_in"]]
    near = a.azure("65", cx.A_APP, "ServicePrincipal", cx.READER, cx.sub(S1) + "0/resourceGroups/rg", found_in=[S2])
    r = compare(b, a)
    assert r.lookup.count("Azure role", near) == 0
    assert_not_gone(r.azure(x), "no assignment of this subscription for the control")


# ===========================================================================
# E3, E4. The group members
# ===========================================================================


def _no_role(scan: cx.Scan) -> None:
    """The group holds no role now. Thus the second scan has no entry for it."""
    scan.drop("azure_rows", *[r["id"] for r in scan.azure_rows if r["principal_id"] == G1])
    scan.drop("groups", G1)


def test_e4_a_group_with_no_role_now_and_the_member_is_there() -> None:
    """FALSE GONE: the group left the scan. Its members did not leave the group."""
    b, a = pair(world)
    _no_role(a)
    r = compare(b, a, FakeLookup(a).set("group member", (G1, U1), "found").set("group member", (G1, APP1), "found"))
    for who in (U1, APP1):
        row = r.member(G1, who)
        assert_not_gone(row, "the group holds no role now, and the member is in it")
        assert (row.state, row.note) == (cx.STILL, f"{cx.FOUND_DIRECT} {cx.GROUP_NO_ROLE}")
    assert r.lookup.count("group", G1) == 1, "E4: one lookup for each group"


def test_e4_the_no_role_note_is_only_for_a_group_without_an_entry() -> None:
    b, a = pair(world)
    a.drop_member(G1, U1)
    assert compare(b, a, FakeLookup(a).set("group member", (G1, U1), "found")).member(G1, U1).note == cx.FOUND_DIRECT


def test_e4_the_group_is_gone() -> None:
    b, a = pair(world)
    _no_role(a)
    r = compare(b, a, FakeLookup(a).set("group", G1, "not_there"))
    row = r.member(G1, U1)
    assert (row.state, row.note, row.checked_at) == (cx.GONE, f"{cx.GROUP_GONE} {cx.PIM}", cx.CHECKED)
    assert r.lookup.count("group", G1) == 1 and r.lookup.count("group member") == 0, "E4: the group is gone, so no list"


def test_e4_the_group_is_gone_and_its_assignment_stays() -> None:
    """The second scan has the group, with group_found false and a complete, empty entry."""
    b, a = pair(world)
    a.drop("groups", G1)
    a.group(G1, "", found=False)
    row = compare(b, a).member(G1, U1)
    assert row.state == cx.GONE and row.note.startswith(cx.GROUP_GONE)


def test_e4_the_group_lookup_is_not_clear() -> None:
    b, a = pair(world)
    _no_role(a)
    r = compare(b, a, FakeLookup(a).set("group", G1, "unclear", "HTTP 403 judgeCode"))
    row = r.member(G1, U1)
    assert_not_gone(row, "the direct check of the group has no answer")
    assert row.state == cx.UNSURE and "HTTP 403 judgeCode" in row.note
    assert r.lookup.count("group", G1) == 1 and r.lookup.count("group member") == 0


def test_e3_the_control_of_a_group() -> None:
    """FALSE GONE: each group lookup answers not there."""
    b, a = pair(world)
    _no_role(a)
    r = compare(b, a, FakeLookup(a).blind("group"))
    assert_not_gone(r.member(G1, U1), "no control for the group lookup")
    assert cx.NO_PROOF in r.member(G1, U1).note
    assert r.lookup.count("group", cx.A_GROUP) == 1, "E3: the control is the first group of the second scan"


def test_e3_the_control_of_a_group_is_a_group_that_was_found() -> None:
    b, a = pair(world)
    _no_role(a)
    # The first entry is a group that is not there. It is no control.
    entry = {G2: {"complete": True, "reason": "", "count": 0, "name": "", "group_found": False}}
    a.groups = {**entry, **a.groups}
    r = compare(b, a, FakeLookup(a).set("group", G1, "not_there"))
    assert r.member(G1, U1).state == cx.GONE
    assert r.lookup.count("group", cx.A_GROUP) == 1 and r.lookup.count("group", G2) == 0


def test_e3_no_group_for_the_control() -> None:
    b, a = pair(world)
    _no_role(a)
    a.drop("groups", cx.A_GROUP)
    row = compare(b, a, FakeLookup(a).set("group", G1, "not_there")).member(G1, U1)
    assert_not_gone(row, "the second scan has no group for the control")


def test_e4_a_member_needs_no_control() -> None:
    """B10 is the check of a member list."""
    b, a = pair(world)
    a.drop_member(G1, U1)
    r = compare(b, a, FakeLookup(a).blind("group member"))
    assert r.member(G1, U1).state == cx.GONE


# ===========================================================================
# E9. The principal is gone, and the assignment stays
# ===========================================================================


@pytest.mark.parametrize("kind", ["user", "app identity", "group"])
def test_e9_an_assignment_of_a_principal_that_is_gone(kind) -> None:
    b, a = pair()
    who = {"user": U1, "app identity": APP1, "group": G1}[kind]
    ptype = {"user": "User", "app identity": "ServicePrincipal", "group": "Group"}[kind]
    {"user": b.user, "app identity": b.app, "group": lambda g: b.group(g, members=[cx.A_USER])}[kind](who)
    if kind == "group":
        a.group(G1, "", found=False)
    x = b.azure("63", who, ptype), a.azure("63", who, ptype)
    y = b.entra(E1, who, ptype), a.entra(E1, who, ptype)
    r = compare(b, a)
    for row in (r.azure(x[0]), r.entra(y[0])):
        assert (row.state, row.note) == (cx.STILL, cx.PRINCIPAL_GONE), f"E9: {row.state} {row.note!r}"
    if kind == "group":
        assert r.lookup.count("group", G1) == 1


@pytest.mark.parametrize("fault", ["gate", "unclear", "found", "blind"])
def test_e9_no_note_without_a_proof(fault) -> None:
    b, a = pair()
    b.user(U1), b.group(G1, members=[cx.A_USER]), a.group(G1, "", found=False)
    x = [s.azure("63", U1) for s in (b, a)][0]
    y = [s.azure("64", G1, "Group") for s in (b, a)][0]
    lookup = FakeLookup(a)
    if fault == "gate":
        a.broke("users")
        lookup.use(a).set("group", G1, "unclear", "HTTP 403")
    elif fault == "blind":
        lookup.blind("user", "group")
    else:
        lookup.set("user", U1, fault, "HTTP 403").set("group", G1, fault, "HTTP 403")
    r = compare(b, a, lookup)
    for row in (r.azure(x), r.azure(y)):
        assert row.state == cx.STILL and cx.PRINCIPAL_GONE not in row.note, f"E9: {fault}: {row.note!r}"


def test_e9_an_assignment_that_only_the_lookup_found() -> None:
    b, a = pair()
    b.user(U1)
    x = b.azure("63", U1)
    row = compare(b, a, FakeLookup(a).set("Azure role", x, "found")).azure(x)
    assert (row.state, row.note) == (cx.STILL, f"{cx.FOUND_DIRECT} {cx.PRINCIPAL_GONE}"), "E9, E11: the order of the notes"


# ===========================================================================
# E10. The scope names, and the columns of a row
# ===========================================================================


@pytest.mark.parametrize("scope, found, want", [
    (cx.sub(S1), None, "subscription judge-sub-one"),
    (cx.rg("RG-Judge", S2), None, "resource group RG-Judge in subscription judge-sub-two"),
    (cx.res("judgeAcct", "RG-Judge"), None, "resource RG-Judge/judgeAcct in subscription judge-sub-one"),
    (cx.sub(S1) + "/providers/Microsoft.Judge/things/judgeThing", None, "resource judgeThing in subscription judge-sub-one"),
    (cx.mg("judge-mg"), [S1], "management group judge-mg"),
    ("/", [S1, S2], "root (/)"),
], ids=["subscription", "resource_group", "resource", "no_group", "management_group", "root"])
def test_e10_azure_scope_names(scope, found, want) -> None:
    b, a = pair()
    x = [s.azure("63", U1, scope=scope, found_in=found) for s in (b, a)][0]
    row = compare(b, a).azure(x)
    assert (row.scope_name, row.scope) == (want, scope)


def test_e10_a_subscription_without_a_name_shows_its_id() -> None:
    b, a = pair(subs=((S1, "judge-sub-one"), (S2, "")))
    x = [s.azure("63", U1, scope=cx.sub(S2)) for s in (b, a)][0]
    assert compare(b, a).azure(x).scope_name == f"subscription {S2}"


@pytest.mark.parametrize("scope, want", [("/", "the whole tenant"), (cx.UNIT, cx.UNIT)])
def test_e10_entra_scope_names(scope, want) -> None:
    b, a = pair()
    for s in (b, a):
        s.entra(E1, U1, scope=scope)
    row = compare(b, a).entra(E1)
    assert (row.scope_name, row.scope) == (want, scope)


def test_f5_the_columns_of_the_rows() -> None:
    b, a = pair(world)
    r = compare(b, a)
    for row in r.rows:
        assert all(isinstance(getattr(row, c), str) for c in cx.COLUMNS), f"F5: {row}"
        assert (row.first_scan, row.second_scan) == (cx.FIRST_ID, cx.SECOND_ID)
    mail = "judge-one@judge.invalid"
    row = r.user(U1)
    assert (row.name, row.account, row.principal_id) == ("judge-one", mail, U1)
    row = r.app(APP1)
    assert (row.name, row.principal_id) == ("judge-app", APP1)
    row = r.azure(OWNER_AT_S1)
    assert (row.name, row.account, row.principal_type, row.role, row.principal_id) == ("judge-one", mail, "User", cx.OWNER, U1)
    assert row.assignment_id == OWNER_AT_S1
    row = r.entra(E1)
    assert (row.name, row.account, row.role, row.assignment_id) == ("judge-one", mail, cx.E_ADMIN, E1)
    row = r.member(G1, U1)
    assert (row.name, row.account, row.group, row.group_id, row.principal_type) == ("judge-one", mail, "judge-group", G1, "User")
    row = r.azure(cx.assignment_id(cx.sub(S1), pid("62")))
    assert (row.name, row.principal_id) == ("judge-group", G1), "F5: the name of a group comes from the lists"


def test_f5_the_name_of_an_account_that_is_gone() -> None:
    b, a = pair(world)
    a.drop("users", U1), a.drop("azure_rows", OWNER_AT_S1)
    r = compare(b, a)
    assert (r.user(U1).name, r.azure(OWNER_AT_S1).name) == ("judge-one", "judge-one"), "F5: the first scan has the name"
    assert r.azure(OWNER_AT_S1).account == "judge-one@judge.invalid"


def test_f5_a_principal_that_nobody_knows() -> None:
    b, a = pair(lambda s: s.azure("63", pid("6f"), "Unknown"))
    row = compare(b, a).azure(cx.assignment_id(cx.sub(S1), pid("63")))
    assert (row.name, row.account, row.principal_id) == ("", "", pid("6f"))


# ===========================================================================
# F7. The order
# ===========================================================================


def test_f7_the_order_of_the_rows() -> None:
    b, a = pair(world)
    b.user(U2, "judge-two"), b.app(cx.APP2)
    for i, (scope, role) in enumerate([(cx.rg("rg-b"), cx.OWNER), (cx.rg("rg-a"), cx.OWNER), (cx.sub(), cx.READER)]):
        b.azure(f"9{i}", U2, role=role, scope=scope)
    b.azure("95", U1, role=cx.CONTRIB, scope=cx.rg("rg-c"))
    a.azure("96", U1, role=cx.CONTRIB)
    a.user(cx.U3, "judge-three")
    b.azure("97", U2, role=cx.CONTRIB, scope=cx.sub(S2))
    a.broke(S2)
    r = compare(b, a)
    order = [cx.HELD, cx.UNSURE, cx.GONE, cx.NEW, cx.STILL]
    assert {x.state for x in r.rows} == set(order), "judge: the case must have each state"
    keys = [(order.index(x.state), x.item, x.name, x.scope, x.assignment_id) for x in r.rows]
    assert keys == sorted(keys), "F7: the order is state, item, name, scope, assignment_id"
    mixed = b.doc()
    random.Random(1).shuffle(mixed["azure_role_assignments"])
    again = compare(mixed, a)
    assert [(x.item, x.assignment_id, x.principal_id) for x in again.rows] == [
        (x.item, x.assignment_id, x.principal_id) for x in r.rows
    ], "F7: the order of the first scan has no effect"
