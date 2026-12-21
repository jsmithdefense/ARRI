"""
Judge tests for CR-31: the compare, part 2 (rules E5 and E6). An item is
removed. Is the same access still held another way? What other roles stay?

The first tests are about a false "gone": for each way that the contract
names, a wrong but plausible program says plain "gone".

The tests give two documents and a fake lookup to compare_scans. No test calls
Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- E5: the REASON after "is held another way: " has no exact text in the
  contract, except when it is the reason of a list. The tests look for the text
  before it.
- E5: the texts of a note come one after the other (E11). The tests look for
  each text in the note. "Still held: " ends before the sentence about the
  members.
- E5: an assignment with the type "Unknown" and a group_members entry has a
  group as principal ("A group" in E5).
- E6: the column is empty on each state that is not "gone" or "gone, but ...".
- E6: "not known" is necessary when a group with a different role at this place
  has a list that is not complete.
"""

from __future__ import annotations

import importlib.util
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
S1, S2, U1, U2, U3, APP1, G1, G2, G3 = cx.S1, cx.S2, cx.U1, cx.U2, cx.U3, cx.APP1, cx.G1, cx.G2, cx.G3
OWNER, READER, CONTRIB = cx.OWNER, cx.READER, cx.CONTRIB
AT_RG = "resource group rg-a in subscription judge-sub-one"
AT_SUB = "subscription judge-sub-one"
USERS = pytest.mark.parametrize("ptype", ["User", "Unknown"])


def held(row, *texts: str) -> None:
    assert_not_gone(row, "the same access is still held another way")
    assert row.state == cx.HELD, f"E5: {row.state}: {row.note!r}"
    for text in texts:
        assert text in row.note, f"E5: {text!r} is not in {row.note!r}"


def unsure(row, why: str, reason: str = "") -> None:
    assert_not_gone(row, why)
    assert row.state == cx.UNSURE, f"E5: {row.state}: {row.note!r}"
    assert cx.ACCESS_UNKNOWN + reason in row.note, f"E5: {row.note!r}"
    assert row.other_roles_held == "", "E6: the column is only for the two gone states"


# ===========================================================================
# E5. A path that is there
# ===========================================================================


@pytest.mark.parametrize("wide, found, where", [
    (cx.sub(S1), None, AT_SUB),
    (cx.rg("rg-a"), None, AT_RG),
    (cx.rg("RG-A").replace("resourceGroups", "resourcegroups"), None, "resource group RG-A in subscription judge-sub-one"),
    (cx.mg(), [S1], "management group judge-mg"),
    (cx.mg(), [S1, S2], "management group judge-mg"),
    ("/", [S1, S2], "root (/)"),
], ids=["subscription", "same", "same_other_case", "management_group", "wide_group", "root"])
@USERS
def test_e5_the_same_role_at_the_same_or_a_wider_scope(wide, found, where, ptype) -> None:
    """FALSE GONE: the role at a wider scope gives the same access."""
    b, a = pair(lambda s: s.azure("71", U1, ptype, OWNER, wide, found))
    x = b.azure("72", U1, ptype, OWNER, cx.rg("rg-a"))
    held(compare(b, a).azure(x), f"Still held: {OWNER} directly at {where}")


def test_e5_the_role_id_and_not_the_name() -> None:
    b, a = pair(lambda s: s.azure("71", U1))
    x = b.azure("72", U1, scope=cx.rg())
    a.azure_rows[-1].update(role_id=cx.AZURE_ROLES[OWNER].upper(), role_name="UNKNOWN_ROLE")
    held(compare(b, a).azure(x))
    b, a = pair()
    x = b.azure("72", U1, scope=cx.rg())
    a.azure("73", U1, role=READER)
    a.azure_rows[-1]["role_name"] = OWNER
    assert compare(b, a).azure(x).state == cx.GONE, "E5: an equal name is not the same role"


@pytest.mark.parametrize("scope, found, item", [
    (cx.rg("rg-a"), None, cx.rg("rg-ab")),
    (cx.rg("rg-ab"), None, cx.rg("rg-a")),
    (cx.rg("rg-a"), None, cx.sub(S1)),
    (cx.sub(S2), None, cx.sub(S1)),
    (cx.sub(S2), None, cx.rg("rg-a")),
    (cx.mg("judge-other"), [S2], cx.rg("rg-a")),
], ids=["prefix", "longer", "narrower", "other_sub", "other_sub_group", "other_management_group"])
def test_e5_a_scope_that_does_not_contain_the_item(scope, found, item) -> None:
    b, a = pair(lambda s: s.azure("71", U1, scope=scope, found_in=found))
    x = b.azure("72", U1, scope=item)
    row = compare(b, a).azure(x)
    assert row.state == cx.GONE, f"E5: {row.note!r}"


def test_e5_management_groups_and_found_in() -> None:
    """The wide group has all the subscriptions of the item. The other group does not."""
    b, a = pair(lambda s: (s.azure("71", U1, scope=cx.mg("judge-low"), found_in=[S1]),
                           s.azure("73", U2, scope=cx.mg("judge-top"), found_in=[S1, S2])))
    x = b.azure("72", U1, scope=cx.mg("judge-mid"), found_in=[S1, S2])
    y = b.azure("74", U2, scope=cx.mg("judge-mid"), found_in=[S1, S2])
    z = b.azure("75", U2, scope="/", found_in=[S1, S2])
    r = compare(b, a)
    assert r.azure(x).state == cx.GONE
    held(r.azure(y), "management group judge-top")
    assert r.azure(z).state == cx.GONE, "E5: only the root contains the root"


@pytest.mark.parametrize("first, second", [([S1], [S1, S2]), ([S1, S2], [S1]), ([S1], [S2])])
def test_e5_found_in_is_the_union_of_the_two_scans(first, second) -> None:
    """FALSE GONE: one list leaves out a management group assignment that the other scan has."""
    b, a = pair()
    b.azure("71", U1, scope=cx.mg("judge-top"), found_in=first)
    a.azure("71", U1, scope=cx.mg("judge-top"), found_in=second)
    x = b.azure("72", U1, scope=cx.mg("judge-mid"), found_in=[S1, S2])
    held(compare(b, a).azure(x), "management group judge-top")


@pytest.mark.parametrize("scope, item, same", [("/", "/", True), ("/", cx.UNIT, True), (cx.UNIT, cx.UNIT, True), (cx.UNIT, "/", False)])
def test_e5_entra_scopes(scope, item, same) -> None:
    b, a = pair(lambda s: s.entra("judge-stay", U1, scope=scope))
    b.entra("judge-go", U1, scope=item)
    row = compare(b, a).entra("judge-go")
    if same:
        held(row, f"{cx.E_ADMIN} directly at {'the whole tenant' if scope == '/' else cx.UNIT}")
    else:
        assert row.state == cx.GONE


def test_e5_azure_and_entra_are_different_kinds() -> None:
    b, a = pair(lambda s: s.entra("judge-stay", U1))
    x = b.azure("72", U1, scope="/", found_in=[S1, S2])
    a.entra_rows[-1]["role_id"] = cx.AZURE_ROLES[OWNER]
    assert compare(b, a).azure(x).state == cx.GONE


@USERS
def test_e5_through_a_group(ptype) -> None:
    """FALSE GONE: the group still gives the role."""
    def both(s):
        s.azure("71", G1, "Group", OWNER, cx.sub())
        s.group(G1, "judge-group", [(U1, "User"), (U2, "User")])

    b, a = pair(both)
    x = b.azure("72", U1, ptype, OWNER, cx.rg("rg-a"))
    held(compare(b, a).azure(x), f"Still held: {OWNER} through the group judge-group at {AT_SUB}")


def test_e5_through_a_group_that_is_new() -> None:
    b, a = pair()
    x = b.azure("72", U1)
    a.azure("73", G1, "Group"), a.group(G1, "judge-group", [U1])
    held(compare(b, a).azure(x), "through the group judge-group")


def test_e5_through_an_entra_role_of_a_group() -> None:
    b, a = pair(lambda s: (s.entra("judge-stay", G1, "Group"), s.group(G1, "judge-group", [U1])))
    b.entra("judge-go", U1, scope=cx.UNIT)
    held(compare(b, a).entra("judge-go"), f"{cx.E_ADMIN} through the group judge-group at the whole tenant")


def test_e5_the_case_of_the_ids_in_a_path_does_not_count() -> None:
    who, gid = pid("af"), pid("ba")
    b, a = pair(lambda s: (s.azure("71", gid.upper(), "Group"), s.group(gid, "judge-group", [who.upper()])))
    x = b.azure("72", who, scope=cx.rg().upper().replace("/SUBSCRIPTIONS", "/subscriptions"))
    held(compare(b, a).azure(x), "through the group judge-group")


def test_e5_the_note_of_a_condition() -> None:
    b, a = pair(lambda s: s.azure("71", U1, condition=True))
    x = b.azure("72", U1, scope=cx.rg())
    held(compare(b, a).azure(x), f"Still held: {OWNER} directly at {AT_SUB} (with a condition)")


def test_e5_three_paths_sorted_and_the_number_of_the_others() -> None:
    def both(s):
        s.azure("71", U1, scope="/", found_in=[S1, S2])
        s.azure("73", U1, scope=cx.sub())
        s.azure("74", U1, scope=cx.mg("judge-b"), found_in=[S1, S2])
        s.azure("75", U1, scope=cx.mg("judge-a"), found_in=[S1, S2])
        s.azure("76", G1, "Group"), s.group(G1, "judge-group", [U1])

    b, a = pair(both)
    x = b.azure("72", U1, scope=cx.rg())
    want = (
        f"Still held: {OWNER} directly at management group judge-a; {OWNER} directly at management group judge-b; "
        f"{OWNER} directly at root (/); and 2 more"
    )
    held(compare(b, a).azure(x), want)


def test_e5_a_path_counts_also_when_a_list_is_not_complete() -> None:
    def both(s):
        s.azure("71", U1)
        s.azure("73", G1, "Group"), s.group(G1, members=[U2], complete=False, reason=cx.HIDDEN)

    b, a = pair(both)
    x = b.azure("72", U1, scope=cx.rg())
    held(compare(b, a).azure(x), "directly at")


def test_e5_an_assignment_of_a_deleted_account_counts() -> None:
    b, a = pair(lambda s: s.azure("71", U1))
    b.user(U1)
    x = b.azure("72", U1, scope=cx.rg())
    held(compare(b, a).azure(x), "directly at")


def test_e5_no_pim_note_without_the_state_gone() -> None:
    """E7 is about the state gone only."""
    b, a = pair(lambda s: s.azure("71", U1))
    x = b.azure("72", U1, scope=cx.rg())
    assert cx.PIM not in compare(b, a).azure(x).note


# ===========================================================================
# E5. All direct checks run before the same-access check
# ===========================================================================


@pytest.mark.parametrize("order", [("61", "62"), ("62", "61")])
@pytest.mark.parametrize("through", ["directly", "group"])
def test_e5_a_path_that_only_the_lookup_found(order, through) -> None:
    """FALSE GONE: the second scan leaves out the wider assignment, and the direct check finds it."""
    b, a = pair(lambda s: s.group(G1, "judge-group", [U1]) if through == "group" else None)
    go, stay = order
    names = sorted(order)
    for name in names:
        if name == go:
            x = b.azure(name, U1, scope=cx.rg())
        elif through == "directly":
            y = b.azure(name, U1)
        else:
            y = b.azure(name, G1, "Group")
    r = compare(b, a, FakeLookup(a).set("Azure role", y, "found"))
    assert r.azure(y).state == cx.STILL
    held(r.azure(x), f"at {AT_SUB}")


def test_e5_a_membership_that_only_the_lookup_found() -> None:
    """FALSE GONE: the member list leaves out the person, and the second read finds them."""
    b, a = pair(lambda s: s.azure("71", G1, "Group"))
    b.group(G1, "judge-group", [U1, U2]), a.group(G1, "judge-group", [U2])
    x = b.azure("72", U1)
    r = compare(b, a, FakeLookup(a).set("group member", (G1, U1), "found"))
    held(r.azure(x), "through the group judge-group")


def test_e5_a_group_and_a_membership_that_only_the_lookup_found() -> None:
    """FALSE GONE: the assignment of the group is left out, thus the group has no entry in the second scan."""
    b, a = pair()
    b.group(G1, "judge-group", [U1])
    y, x = b.azure("71", G1, "Group"), b.azure("72", U1, scope=cx.rg())
    r = compare(b, a, FakeLookup(a).set("Azure role", y, "found").set("group member", (G1, U1), "found"))
    held(r.azure(x), "through the group judge-group")


# ===========================================================================
# E5. "Not known"
# ===========================================================================


def test_e5_a_wider_assignment_with_no_clear_answer() -> None:
    """FALSE GONE: the wider assignment of the same person can still be there."""
    b, a = pair()
    x, y = b.azure("72", U1, scope=cx.rg()), b.azure("71", U1)
    lookup = FakeLookup(a).set("Azure role", y, "unclear", "HTTP 403")
    unsure(compare(b, a, lookup).azure(x), "a wider assignment of this person has no clear answer")


def test_e5_an_assignment_of_a_group_with_no_clear_answer() -> None:
    """FALSE GONE: the group can still hold the role, and it can have this person."""
    b, a = pair()
    x, y = b.azure("72", U1, scope=cx.rg()), b.azure("71", G1, "Group")
    b.group(G1, members=[U2])
    lookup = FakeLookup(a).set("Azure role", y, "unclear", "HTTP 403")
    unsure(compare(b, a, lookup).azure(x), "an assignment of a group has no clear answer")


@pytest.mark.parametrize("other", ["narrower", "role", "person", "kind", "foreign"])
def test_e5_an_unclear_assignment_that_cannot_give_the_access(other) -> None:
    b, a = pair()
    x = b.azure("72", U1, scope=cx.rg())
    who = {"person": (U2, "User"), "foreign": (pid("39"), "ForeignGroup")}.get(other, (U1, "User"))
    if other == "foreign":
        b.group(pid("39"), complete=False, reason=cx.FOREIGN, found=False)
    if other == "kind":
        b.entra("judge-odd", U1)
        lookup = FakeLookup(a).set("Entra role", "judge-odd", "unclear")
    else:
        y = b.azure("71", *who, READER if other == "role" else OWNER, cx.res() if other == "narrower" else cx.sub())
        lookup = FakeLookup(a).set("Azure role", y, "unclear")
    assert compare(b, a, lookup).azure(x).state == cx.GONE


@pytest.mark.parametrize("reason", [cx.HIDDEN, cx.NESTED_HIDDEN, cx.NESTED_UNREAD, cx.NO_COUNT, cx.count_text(1, 2), "HTTP 403"])
def test_e5_a_group_with_a_list_that_is_not_complete(reason) -> None:
    """FALSE GONE: the group holds the same role, and this person can be a member that ARRI does not see."""
    b, a = pair(lambda s: s.azure("71", G1, "Group"))
    b.group(G1, members=[U2]), a.group(G1, members=[U2], complete=False, reason=reason)
    x = b.azure("72", U1, scope=cx.rg())
    unsure(compare(b, a).azure(x), "a group with the same role has a list that is not complete", reason)


@pytest.mark.parametrize("ptype", ["Group", "Unknown"])
@pytest.mark.parametrize("kind", ["Azure role", "Entra role"])
def test_e5_a_group_read_that_failed(kind, ptype) -> None:
    """FALSE GONE: with a failed group read, the holder has the type "Unknown". Its entry shows that it can be a group."""
    b, a = pair()
    for s in (b, a):
        s.group(G1, "", complete=False, reason="HTTP 503", found=False)
        s.entra("judge-stay", G1, ptype) if kind == "Entra role" else s.azure("71", G1, ptype)
    if kind == "Entra role":
        b.entra("judge-go", U1)
        row = compare(b, a).entra("judge-go")
    else:
        x = b.azure("72", U1)
        row = compare(b, a).azure(x)
    unsure(row, "ARRI could not read a holder of the same role")


def test_e5_a_group_that_only_the_first_scan_knows_as_a_group() -> None:
    """FALSE GONE: the entry of one scan is sufficient. The second scan has the type Unknown and no entry."""
    b, a = pair()
    b.group(G1, members=[U2]), b.azure("71", G1, "Group"), a.azure("71", G1, "Unknown")
    x = b.azure("72", U1, scope=cx.rg())
    unsure(compare(b, a).azure(x), "a group with the same role has no entry in the second scan")


def test_e5_a_group_without_an_entry_in_the_second_scan() -> None:
    """FALSE GONE: the direct check finds the assignment of the group. This person can be a new member."""
    b, a = pair()
    b.group(G1, members=[U2])
    y, x = b.azure("71", G1, "Group"), b.azure("72", U1, scope=cx.rg())
    r = compare(b, a, FakeLookup(a).set("Azure role", y, "found").set("group member", (G1, U2), "found"))
    unsure(r.azure(x), "the group has no member list in the second scan")


def test_e5_a_membership_with_no_clear_answer() -> None:
    """FALSE GONE: the list is complete, and the second read of the group has no clear answer for this person."""
    b, a = pair(lambda s: s.azure("71", G1, "Group"))
    b.group(G1, members=[U1, U2]), a.group(G1, members=[U2])
    x = b.azure("72", U1, scope=cx.rg())
    r = compare(b, a, FakeLookup(a).set("group member", (G1, U1), "unclear", cx.HIDDEN))
    assert r.member(G1, U1).state == cx.UNSURE
    unsure(r.azure(x), "the membership in a group with the same role has no clear answer")


@pytest.mark.parametrize("other", ["narrower", "role", "foreign", "member"])
def test_e5_a_group_that_cannot_hide_the_access(other) -> None:
    def both(s):
        if other == "foreign":
            s.azure("71", pid("39"), "ForeignGroup")
            s.group(pid("39"), complete=False, reason=cx.FOREIGN, found=False)
        else:
            scope = {"narrower": cx.res(), "member": cx.sub(S2)}.get(other, cx.sub(S1))
            s.azure("71", G1, "Group", READER if other == "role" else OWNER, scope)
            s.group(G1, complete=False, reason=cx.HIDDEN)

    b, a = pair(both)
    x = b.azure("72", U1, scope=cx.rg())
    assert compare(b, a).azure(x).state == cx.GONE, "E5: only the same role at the same or a wider scope counts"


# ===========================================================================
# E5. The assignment of a group
# ===========================================================================


def _group_role(members, complete: bool = True, reason: str = "") -> tuple:
    """The assignment of G1 is removed. G1 has no role now."""
    b, a = pair()
    b.group(G1, "judge-group", members, complete, reason)
    lookup_members = [m if isinstance(m, str) else m[0] for m in members]
    x = b.azure("72", G1, "Group")
    return b, a, x, lookup_members


def _with_members(a, gid, members) -> FakeLookup:
    lookup = FakeLookup(a)
    for m in members:
        lookup.set("group member", (gid, m), "found")
    return lookup


def test_e5_the_role_of_a_group_is_gone() -> None:
    b, a, x, ms = _group_role([U1, U2])
    row = compare(b, a, _with_members(a, G1, ms)).azure(x)
    assert (row.state, row.note, row.other_roles_held) == (cx.GONE, cx.PIM, "")


def test_e5_some_members_still_have_the_role() -> None:
    """FALSE GONE: the group lost the role, and two of its members have it another way."""
    b, a, x, ms = _group_role([U1, U2, (APP1, "ServicePrincipal"), (G2, "Group")])
    for s in (b, a):
        s.azure("71", U1), s.azure("73", G3, "Group"), s.group(G3, "judge-other", [U2])
    row = compare(b, a, _with_members(a, G1, ms)).azure(x)
    held(row, cx.members_text(2, 3))
    assert "Still held: " not in row.note, "E5: this text is only for the paths of the group itself"


def test_e5_the_group_has_a_path_and_a_member_also() -> None:
    b, a, x, ms = _group_role([U1, U2])
    for s in (b, a):
        s.azure("71", G1, "Group", scope=cx.mg(), found_in=[S1, S2])
        s.azure("73", U1)
    a.group(G1, "judge-group", [U1, U2])
    row = compare(b, a).azure(x)
    # The members have the path of the group too.
    held(row, f"Still held: {OWNER} directly at management group judge-mg", cx.members_text(2, 2))
    assert row.note.index("Still held: ") < row.note.index("2 of 2"), "E5: the paths come first"


def test_e5_a_group_in_an_other_group_with_the_role() -> None:
    """FALSE GONE: the group is a member of a group that has the role."""
    b, a, x, ms = _group_role([U1])
    for s in (b, a):
        s.azure("71", G2, "Group"), s.group(G2, "judge-outer", [(G1, "Group"), U1])
    held(compare(b, a, _with_members(a, G1, ms)).azure(x), "through the group judge-outer", cx.members_text(1, 1))


def test_e5_the_first_scan_did_not_read_the_members_of_the_group() -> None:
    """FALSE GONE: a member that ARRI does not know can have the role."""
    b, a, x, ms = _group_role([U1], False, cx.HIDDEN)
    unsure(compare(b, a, _with_members(a, G1, ms)).azure(x), "the members of the group are not known", cx.HIDDEN)


def test_e5_a_member_can_be_in_a_group_with_hidden_members() -> None:
    """FALSE GONE: H is also each member that the group had."""
    b, a, x, ms = _group_role([U1])
    for s in (b, a):
        s.azure("71", G2, "Group"), s.group(G2, "judge-hidden", complete=False, reason=cx.HIDDEN)
    unsure(compare(b, a, _with_members(a, G1, ms)).azure(x), "a member can be in the hidden group", cx.HIDDEN)


def test_e5_a_member_has_a_wider_assignment_with_no_clear_answer() -> None:
    b, a, x, ms = _group_role([U1])
    y = b.azure("71", U1)
    lookup = _with_members(a, G1, ms).set("Azure role", y, "unclear", "HTTP 403")
    unsure(compare(b, a, lookup).azure(x), "the wider assignment of a member has no clear answer")


# ===========================================================================
# E5. A group member
# ===========================================================================


def _member(both=None, roles=((OWNER, None),)) -> tuple:
    """U1 leaves the group G1. G1 keeps its roles."""
    def world(s):
        for i, (role, scope) in enumerate(roles):
            s.azure(f"8{i}", G1, "Group", role, scope or cx.sub())
        if both:
            both(s)

    b, a = pair(world)
    b.group(G1, "judge-group", [U1, U2]), a.group(G1, "judge-group", [U2])
    return b, a


def test_e5_a_member_who_left() -> None:
    b, a = _member()
    row = compare(b, a).member(G1, U1)
    assert (row.state, row.note) == (cx.GONE, cx.PIM), "E5: the role of the group itself is no path for this person"


def test_e5_one_role_that_is_still_held_is_sufficient() -> None:
    """FALSE GONE: the note names the role."""
    b, a = _member(lambda s: s.azure("71", U1, role=READER), roles=((OWNER, None), (READER, cx.rg()), (CONTRIB, None)))
    held(compare(b, a).member(G1, U1), f"Still held: {READER} directly at {AT_SUB}")


def test_e5_a_member_through_an_other_group() -> None:
    b, a = _member(lambda s: (s.azure("71", G2, "Group"), s.group(G2, "judge-other", [U1])))
    held(compare(b, a).member(G1, U1), f"Still held: {OWNER} through the group judge-other at {AT_SUB}")


def test_e5_a_member_with_the_entra_role_of_the_group() -> None:
    b, a = _member(lambda s: (s.entra("judge-group-role", G1, "Group"), s.entra("judge-own", U1)))
    held(compare(b, a).member(G1, U1), f"{cx.E_ADMIN} directly at the whole tenant")


def test_e5_the_roles_are_those_of_the_first_scan() -> None:
    """The role of the group is removed too. The person still has it directly."""
    b, a = pair()
    b.group(G1, "judge-group", [U1])
    b.azure("80", G1, "Group", scope=cx.rg())
    b.azure("71", U1), a.azure("71", U1)
    held(compare(b, a).member(G1, U1), f"{OWNER} directly at {AT_SUB}")


def test_e5_a_member_when_the_second_scan_did_not_read_a_role_list() -> None:
    """FALSE GONE: the person can have the role directly in the list that has no end."""
    b, a = _member()
    a.broke(S1, "HTTP 403 AuthorizationFailed")
    unsure(compare(b, a).member(G1, U1), "the list of the role is not complete", "HTTP 403 AuthorizationFailed")
    b, a = _member(lambda s: s.entra("judge-group-role", G1, "Group"))
    a.broke("entra_role_assignments", "HTTP 403")
    unsure(compare(b, a).member(G1, U1), "the list of the Entra roles is not complete")


@pytest.mark.parametrize("name", [S1, S2, "entra_role_assignments"])
def test_e5_a_member_when_the_first_scan_did_not_read_a_role_list(name) -> None:
    """FALSE GONE: the group can have a role that ARRI does not know, and the person can still have it."""
    b, a = _member()
    b.broke(name, "HTTP 403 judgeCode")
    unsure(compare(b, a).member(G1, U1), "a list of role assignments of the first scan is not complete", "HTTP 403 judgeCode")


def test_e5_a_list_of_the_first_scan_matters_only_for_a_member() -> None:
    b, a = pair()
    x = b.azure("72", U1)
    b.broke(S2)
    assert compare(b, a).azure(x).state == cx.GONE


def test_e5_a_member_and_a_hidden_group_with_the_same_role() -> None:
    b, a = _member(lambda s: (s.azure("71", G2, "Group"), s.group(G2, complete=False, reason=cx.HIDDEN)))
    unsure(compare(b, a).member(G1, U1), "the person can be in the hidden group", cx.HIDDEN)


def test_e5_the_group_is_gone_and_the_person_still_has_the_role() -> None:
    b, a = pair(lambda s: s.azure("71", U1))
    b.group(G1, "judge-group", [U1]), b.azure("80", G1, "Group")
    row = compare(b, a, FakeLookup(a).set("group", G1, "not_there")).member(G1, U1)
    held(row, cx.GROUP_GONE, "Still held: ")
    assert row.note.startswith(cx.GROUP_GONE), "E11: the group text comes before the paths"


# ===========================================================================
# E6. other_roles_held
# ===========================================================================


def test_e6_the_other_roles_at_this_place() -> None:
    def both(s):
        s.azure("71", U1, role=READER)
        s.azure("73", U1, scope=cx.rg())
        s.azure("74", G1, "Group", CONTRIB, cx.mg(), [S1, S2]), s.group(G1, members=[U1])
        s.azure("75", U1, role=CONTRIB, scope=cx.sub(S2))
        s.azure("76", U2, role=CONTRIB)
        s.entra("judge-stay", U1)

    b, a = pair(both)
    x = b.azure("72", U1)
    row = compare(b, a).azure(x)
    assert row.state == cx.GONE, "E6: a different role, or a narrower scope, is not the same access"
    assert row.other_roles_held == f"{CONTRIB} at management group judge-mg; {OWNER} at {AT_RG}; {READER} at {AT_SUB}"


def test_e6_three_roles_and_the_number_of_the_others() -> None:
    groups = [f"rg-{i}" for i in "abcde"]
    b, a = pair(lambda s: [s.azure(f"8{i}", U1, role=READER, scope=cx.rg(g)) for i, g in enumerate(groups)])
    x = b.azure("72", U1)
    want = "; ".join(f"{READER} at resource group {g} in subscription judge-sub-one" for g in groups[:3])
    assert compare(b, a).azure(x).other_roles_held == want + "; and 2 more"


def test_e6_the_paths_are_not_in_the_column() -> None:
    b, a = pair(lambda s: (s.azure("71", U1), s.azure("73", U1, role=READER)))
    x = b.azure("72", U1, scope=cx.rg())
    row = compare(b, a).azure(x)
    held(row)
    assert row.other_roles_held == f"{READER} at {AT_SUB}"


def test_e6_entra_roles() -> None:
    b, a = pair(lambda s: s.entra("judge-stay", U1, role=cx.E_READER, scope=cx.UNIT))
    b.entra("judge-go", U1)
    row = compare(b, a).entra("judge-go")
    assert (row.state, row.other_roles_held) == (cx.GONE, f"{cx.E_READER} at {cx.UNIT}")


def test_e6_the_members_of_a_group() -> None:
    def both(s):
        s.azure("71", U1, role=READER)

    b, a = pair(both)
    b.group(G1, members=[U1, U2])
    x = b.azure("72", G1, "Group")
    lookup = _with_members(a, G1, [U1, U2])
    assert compare(b, a, lookup).azure(x).other_roles_held == "1 of 2 members have other roles here"
    for s in (b, a):
        s.azure("73", G1, "Group", CONTRIB)
    a.group(G1, members=[U1, U2])
    row = compare(b, a).azure(x)
    assert row.state == cx.GONE
    assert row.other_roles_held == f"{CONTRIB} at {AT_SUB}; 2 of 2 members have other roles here"


def test_e6_a_group_member() -> None:
    """The scopes are those of the roles that the group had, of the two kinds."""
    b, a = _member(
        lambda s: (s.entra("judge-group-role", G1, "Group", scope=cx.UNIT), s.azure("71", U1, role=READER, scope=cx.rg()),
                   s.entra("judge-own", U1, role=cx.E_READER), s.azure("73", U1, role=READER, scope=cx.sub(S2)))
    )
    row = compare(b, a).member(G1, U1)
    assert (row.state, row.other_roles_held) == (cx.GONE, f"{cx.E_READER} at the whole tenant; {READER} at {AT_RG}")


@pytest.mark.parametrize("fault", ["hidden", "unclear", "no_entry"])
def test_e6_not_known(fault) -> None:
    """A different role at this place is in doubt. The state is still gone."""
    b, a = pair()
    x = b.azure("72", U1)
    b.group(G1, members=[U2])
    y = b.azure("71", G1, "Group", READER)
    lookup = FakeLookup(a)
    if fault == "hidden":
        a.azure("71", G1, "Group", READER), a.group(G1, complete=False, reason=cx.HIDDEN)
        lookup.use(a)
    elif fault == "unclear":
        lookup.set("Azure role", y, "unclear", "HTTP 403").set("group member", (G1, U2), "found")
    else:
        lookup.set("Azure role", y, "found").set("group member", (G1, U2), "found")
    row = compare(b, a, lookup).azure(x)
    assert (row.state, row.other_roles_held) == (cx.GONE, cx.NOT_KNOWN)


def test_e6_a_role_that_is_known_comes_before_not_known() -> None:
    def both(s):
        s.azure("71", G1, "Group", READER), s.group(G1, complete=False, reason=cx.HIDDEN)
        s.azure("73", U1, role=CONTRIB)

    b, a = pair(both)
    x = b.azure("72", U1)
    assert compare(b, a).azure(x).other_roles_held == f"{CONTRIB} at {AT_SUB}"


def test_e6_only_on_the_two_gone_states() -> None:
    def both(s):
        s.user(U1), s.group(G1, members=[U1])
        s.azure("71", U1, role=READER), s.azure("73", G1, "Group", CONTRIB)

    b, a = pair(both)
    b.user(U2)
    y = b.azure("74", U1, role=cx.MONITOR, scope=cx.rg())
    a.azure("75", U1, role=OWNER)
    r = compare(b, a, FakeLookup(a).set("Azure role", y, "unclear"))
    for row in r.rows:
        if row.state not in (cx.GONE, cx.HELD) or row.item in ("user", "app identity"):
            assert row.other_roles_held == "", f"E6: {row.item} {row.state}: {row.other_roles_held!r}"
