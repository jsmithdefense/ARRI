"""
Judge tests for CR-31: the changes M1 to M7 of version 5 of the contract, the
changes N1 to N3 of version 6, and the change O1 of version 7, in the compare.
Independent reviews found inputs that gave a plain "gone".

- M1: Microsoft gives a wrong 404 for a group.
- M2, M3: the users list and the group read of a living person fail.
- N1 (in place of M4): a group that somebody deleted a long time ago, and an
  account that cannot see groups.
- M5, N2: an app that was deleted and made again.
- M6, N3: a role that is now at a different management group.
- O1: a management group that moved below a different one.
- M7: an assignment ID that was used again.

The other parts are in these files: B7 and B13 in test_v040_cr31_scan.py,
E4 in test_v040_cr31_lookup.py, M8 in test_v040_cr31_cli.py, M9 in
test_v040_cr31_csv.py and test_v040_cr31_output.py, the restore dates in
test_v040_cr31_restorable.py.

The tests give two documents and a fake lookup to compare_scans. No test calls
Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- M6: the rule is also for a group member. "The item" is then each role that
  the group held in the first scan at a management group.
- M5: the case of an application ID does not count, as for each other ID.
- When two "not known" reasons are true, each of them is correct. Thus a test
  for one exact reason has only one.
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
S1, S2, S3, U1, U2, U3, G1, G2 = cx.S1, cx.S2, cx.S3, cx.U1, cx.U2, cx.U3, cx.G1, cx.G2
APP1, APP2, A_GROUP = cx.APP1, cx.APP2, cx.A_GROUP
OWNER, READER = cx.OWNER, cx.READER
TOP, LOW = cx.mg("judge-top"), cx.mg("judge-low")
KINDS = pytest.mark.parametrize("kind", ["Azure role", "Entra role"])
TYPES = pytest.mark.parametrize("ptype", ["Group", "Unknown"])


def role(scan, kind: str, name: str, who: str, ptype: str, wide: bool = False, other: bool = False) -> str:
    """Add a role. wide: at the scope above. other: a different role."""
    if kind == "Azure role":
        return scan.azure(name, who, ptype, READER if other else OWNER, cx.sub(S1) if wide else cx.rg())
    return scan.entra(f"judge-{name}", who, ptype, cx.E_READER if other else cx.E_ADMIN, "/" if wide else cx.UNIT)


def row_of(result, kind: str, ident: str):
    return result.azure(ident) if kind == "Azure role" else result.entra(ident)


def unsure(row, reason: str) -> None:
    assert_not_gone(row, reason)
    assert row.state == cx.UNSURE, f"E5: {row.state}: {row.note!r}"
    assert cx.ACCESS_UNKNOWN + reason in row.note, f"E5: {row.note!r}"


def held(row, *texts: str) -> None:
    assert_not_gone(row, "the same access is still held another way")
    assert row.state == cx.HELD, f"E5: {row.state}: {row.note!r}"
    for text in texts:
        assert text in row.note, f"E5: {text!r} is not in {row.note!r}"


def gone(row, *texts: str) -> None:
    assert row.state == cx.GONE, f"E5: {row.state}: {row.note!r}"
    for text in texts:
        assert text in row.note, f"{text!r} is not in {row.note!r}"


# ===========================================================================
# M1. A wrong 404 for a group (B7, E5)
# ===========================================================================


def _wrong_404(kind: str, ptype: str):
    """
    User 11 lost a role. The group 31 has the same role in both scans, and user
    11 is a new member of it. The second scan gets 404 for the group.
    """
    b, a = pair()
    x = role(b, kind, "72", U1, "User")
    for scan in (b, a):
        role(scan, kind, "71", G1, ptype if scan is a else "Group", wide=True)
    b.group(G1, members=[U2])
    a.group(G1, found=False)
    return b, a, x


@TYPES
@KINDS
@pytest.mark.parametrize("answer", ["found", "unclear"])
def test_m1_e5_the_lookup_does_not_confirm_the_404(kind, ptype, answer) -> None:
    """FALSE GONE: the group is there, and it gives the same access."""
    b, a, x = _wrong_404(kind, ptype)
    lookup = FakeLookup(a).set("group", G1, answer, "HTTP 503" if answer == "unclear" else "")
    unsure(row_of(compare(b, a, lookup), kind, x), cx.NO_GROUP_PROOF)
    assert lookup.count("group", G1) == 1, "E4: one lookup for each group"


@TYPES
@KINDS
def test_m1_e5_the_lookup_confirms_the_404(kind, ptype) -> None:
    """The group is gone, and the control works. Then the group has no members."""
    b, a, x = _wrong_404(kind, ptype)
    lookup = FakeLookup(a)
    gone(row_of(compare(b, a, lookup), kind, x))
    assert lookup.count("group", G1) == 1 and lookup.count("group", A_GROUP) == 1, "E3: the control of a group"


@KINDS
@pytest.mark.parametrize("control", ["not_there", "unclear", "no_group"])
def test_m1_e3_the_404_of_the_lookup_needs_the_control(kind, control) -> None:
    """FALSE GONE: this lookup finds no group, also not a group that is there."""
    b, a, x = _wrong_404(kind, "Group")
    lookup = FakeLookup(a)
    if control == "no_group":
        a.drop("groups", A_GROUP)
        lookup.use(a)
    else:
        lookup.set("group", A_GROUP, control)
    unsure(row_of(compare(b, a, lookup), kind, x), cx.NO_GROUP_PROOF)


@TYPES
@KINDS
@pytest.mark.parametrize("answer", ["found", "unclear", "not_there"])
def test_m1_e5_a_role_holder_that_is_new(kind, ptype, answer) -> None:
    """FALSE GONE: Microsoft can give 404 for a new group for some minutes, also to the lookup."""
    b, a = pair()
    x = role(b, kind, "72", U1, "User")
    role(a, kind, "71", G2, ptype, wide=True)
    a.group(G2, found=False)
    unsure(row_of(compare(b, a, FakeLookup(a).set("group", G2, answer)), kind, x), cx.NEW_HOLDER)


def test_m1_e5_a_member_and_a_role_holder_that_is_new() -> None:
    """The same for a person who left a group."""
    b, a = pair(lambda s: (s.azure("71", G1, "Group"), s.group(G1, members=[U2])))
    b.members.append({"group_id": G1, "member_id": U1, "member_type": "User", "name": "judge"})
    a.azure("73", G2, "Unknown")
    a.group(G2, found=False)
    unsure(compare(b, a).member(G1, U1), cx.NEW_HOLDER)


def test_m1_e6_a_role_holder_that_is_new_and_a_different_role() -> None:
    """The new holder cannot give the same access. It can give a different role at this place."""
    b, a = pair()
    x = role(b, "Azure role", "72", U1, "User")
    role(a, "Azure role", "71", G2, "Unknown", wide=True, other=True)
    a.group(G2, found=False)
    row = compare(b, a).azure(x)
    gone(row)
    assert row.other_roles_held == cx.NOT_KNOWN, f"E6: {row.other_roles_held!r}"


@TYPES
@KINDS
@pytest.mark.parametrize("answer, now", [
    ("found", "no_entry"), ("unclear", "no_entry"), ("found", "entry"), ("not_there", "no_entry"),
])
def test_m1_e5_the_role_of_a_group_with_404_in_the_first_scan(kind, ptype, answer, now) -> None:
    """FALSE GONE: the first scan has no members of this group, but the group is there."""
    b, a = pair()
    x = role(b, kind, "72", G1, ptype)
    b.group(G1, found=False)
    if now == "entry":
        role(a, kind, "73", G1, "Group", other=True)
        a.group(G1, members=[U1])
    lookup = FakeLookup(a).set("group", G1, answer)
    row = row_of(compare(b, a, lookup), kind, x)
    if answer == "not_there":
        gone(row)
        assert lookup.count("group", A_GROUP) == 1, "E3: also two times 404 needs the control"
    else:
        unsure(row, cx.NO_GROUP_PROOF)


# ===========================================================================
# N1. The control when no living group holds a role (B13, E3)
# ===========================================================================

SAMPLE = pid("3c")


def _no_living_group(scan) -> None:
    """The anchor group has no role, thus it has no entry."""
    scan.drop("groups", A_GROUP)
    scan.drop("azure_rows", *(cx.assignment_id(cx.sub(s), pid("5" + s[-1])) for s in (S1, S2)))


def _old_group(kind: str, ptype: str):
    """
    Somebody deleted the group 31 before the first scan, and its role stays.
    Users 11 and 12 lost the same role at a narrower scope.
    """
    b, a = pair(lambda s: (role(s, kind, "71", G1, ptype, wide=True), s.group(G1, found=False), _no_living_group(s)))
    rows = [role(b, kind, "72", U1, "User"), role(b, kind, "74", U2, "User")]
    return b, a, rows, cx.assignment_id(cx.sub(S1), pid("71")) if kind == "Azure role" else "judge-71"


@TYPES
@KINDS
def test_n1_e3_an_old_deleted_group_with_a_sample_group(kind, ptype) -> None:
    """If not, this old assignment puts each other row in doubt."""
    b, a, rows, stay = _old_group(kind, ptype)
    r = compare(b.sample(SAMPLE), a.sample(SAMPLE))
    for x in rows:
        gone(row_of(r, kind, x))
    row = row_of(r, kind, stay)
    assert row.state == cx.STILL
    assert (cx.PRINCIPAL_GONE in row.note) == (ptype == "Group"), f"E9: only for a group: {row.note!r}"
    assert r.lookup.count("group", G1) == 1 and r.lookup.count("group", SAMPLE) == 1, "E3, E4: one lookup for each"
    assert r.lookup.count("group") == 2, r.lookup.calls


@TYPES
@KINDS
@pytest.mark.parametrize("sample", ["not_there", "unclear", "empty", "first_scan_only"])
def test_n1_e3_an_old_deleted_group_without_a_control(kind, ptype, sample) -> None:
    """FALSE GONE: the lookup finds no group at all. Thus the group 31 can be there."""
    b, a, rows, stay = _old_group(kind, ptype)
    lookup = FakeLookup()
    if sample in ("not_there", "unclear"):
        b.sample(SAMPLE), a.sample(SAMPLE)
        lookup.set("group", SAMPLE, sample)
    if sample == "first_scan_only":
        b.sample(SAMPLE)
    r = compare(b, a, lookup)
    for x in rows:
        unsure(row_of(r, kind, x), cx.NO_GROUP_PROOF)
    row = row_of(r, kind, stay)
    assert row.state == cx.STILL and cx.PRINCIPAL_GONE not in row.note, f"E9: {row.note!r}"


def test_n1_e3_the_sample_group_for_a_group_that_the_cleanup_deleted() -> None:
    """The last group with a role is gone. Then its members are "gone" only with the control."""
    for sample, state in ((SAMPLE, cx.GONE), ("", cx.UNSURE)):
        b, a = pair(_no_living_group)
        b.azure("71", G1, "Group")
        b.group(G1, members=[U1])
        row = compare(b, a.sample(sample), FakeLookup(a).set("group", G1, "not_there")).member(G1, U1)
        assert row.state == state, f"E3: {row.state}: {row.note!r}"
        assert sample or cx.NO_PROOF in row.note, row.note


def test_n1_e3_the_sample_group_is_only_for_a_group() -> None:
    """An other kind of lookup has its own control."""
    b, a = pair(_no_living_group)
    x = role(b, "Azure role", "72", U1, "User")
    b.user(U1)
    r = compare(b.sample(SAMPLE), a.sample(SAMPLE))
    gone(r.azure(x))
    assert r.user(U1).state == cx.GONE and r.lookup.count("group") == 0, "E3: a control without a need"


def _blind_account(kind: str, ptype: str, first: bool):
    """
    This account gets 404 for each group. The living group 31 has a role in the
    two scans. User 11 lost the same role, and is a member. first: also the
    first scan could not see the group.
    """
    b, a = pair()
    for scan in (b, a):
        role(scan, kind, "71", G1, "Group" if scan is b and not first else ptype, wide=True)
        scan.groups[A_GROUP].update(group_found=False)
        scan.members.clear()
    b.group(G1, members=[] if first else [U1, U2], found=not first)
    a.group(G1, found=False)
    return b, a, FakeLookup().blind("group")


@TYPES
@KINDS
@pytest.mark.parametrize("first", [True, False], ids=["both_scans", "second_scan"])
def test_n1_an_account_that_cannot_see_groups(kind, ptype, first) -> None:
    """FALSE GONE: 404 two times is no proof when the account gets it for each group."""
    b, a, lookup = _blind_account(kind, ptype, first)
    x = role(b, kind, "72", U1, "User")
    y = role(b, kind, "73", U1, "User", other=True)
    r = compare(b, a, lookup)
    unsure(row_of(r, kind, x), cx.NO_GROUP_PROOF)
    gone(row_of(r, kind, y))  # No group has this role, thus the answer is known.
    assert not [w.note for w in r.rows if cx.PRINCIPAL_GONE in w.note], "E9: a living group"
    if not first:
        assert_not_gone(r.member(G1, U1), "the account cannot see the group")
        assert r.member(G1, U1).state == cx.UNSURE


@TYPES
@KINDS
@pytest.mark.parametrize("sample", ["", SAMPLE], ids=["no_sample", "sample"])
def test_n1_the_removed_role_of_a_group_that_the_account_cannot_see(kind, ptype, sample) -> None:
    """FALSE GONE: the members of the group are not known, and one of them can have the role another way."""
    b, a, lookup = _blind_account(kind, ptype, True)
    x = role(b, kind, "72", G1, ptype)
    a.azure_rows = [r for r in a.azure_rows if r["principal_id"] != G1]
    a.entra_rows = [r for r in a.entra_rows if r["principal_id"] != G1]
    a.drop("groups", G1)
    unsure(row_of(compare(b, a.sample(sample), lookup), kind, x), cx.NO_GROUP_PROOF)


@pytest.mark.parametrize("read", ["404", "403"])
def test_n1_e3_a_group_that_the_first_scan_did_not_find_needs_the_control(read) -> None:
    b, a = pair(lambda s: s.azure("71", G1, "Group"))
    x = role(b, "Azure role", "72", U1, "User")
    b.group(G1, complete=read == "404", reason="" if read == "404" else "HTTP 403", found=False)
    a.group(G1, found=False)
    unsure(compare(b, a, FakeLookup().set("group", A_GROUP, "not_there")).azure(x), cx.NO_GROUP_PROOF)


def test_n1_e3_a_group_that_the_first_scan_found_needs_the_control() -> None:
    b, a = pair(lambda s: s.azure("71", G1, "Group"))
    b.group(G1, members=[U2])
    a.group(G1, found=False)
    a.drop("groups", A_GROUP)
    row = compare(b, a).member(G1, U2)
    assert_not_gone(row, "no control")
    assert row.state == cx.UNSURE and cx.NO_PROOF in row.note, row.note


# ===========================================================================
# M2, M3. A living person whose reads fail (E5, E9)
# ===========================================================================

BAD = pytest.mark.parametrize("bad", [("first",), ("second",), ("first", "second")], ids=["first", "second", "both"])
READ = pytest.mark.parametrize("read", ["fails", "404"])
PERSON = pytest.mark.parametrize("person", [U3, APP1], ids=["user", "app"])


def _reads_fail(b, a, bad, read: str, person: str, wide: bool = True):
    """
    The person has Owner in the two scans, and Azure gives no type. In the bad
    scans, the users list or the app list has no row, and the group read of the
    person fails or gives 404.
    """
    for name, scan in (("first", b), ("second", a)):
        kind, bag = ("User", "users") if person == U3 else ("ServicePrincipal", "apps")
        if name in bad:
            setattr(scan, bag, [])
            scan.broke("users" if person == U3 else "app_identities", "HTTP 503")
            scan.group(person, complete=read == "404", reason="" if read == "404" else "HTTP 403", found=False)
            kind = "Unknown"
        else:
            scan.user(U3) if person == U3 else scan.app(APP1)
        role(scan, "Azure role", "71", person, kind, wide=wide)
    return cx.assignment_id(cx.sub(S1) if wide else cx.rg(), pid("71"))


@PERSON
@READ
@BAD
def test_m2_e5_a_member_with_a_failed_read_stays_a_member(bad, read, person) -> None:
    """FALSE GONE: the person is a member with the role, and not a nested group. N of M counts each member."""
    b, a = pair()
    _reads_fail(b, a, bad, read, person)
    x = role(b, "Azure role", "72", G1, "Group")
    b.group(G1, members=[(person, "User" if person == U3 else "ServicePrincipal"), U1])
    held(compare(b, a).azure(x), cx.members_text(1, 2))


@PERSON
@READ
@pytest.mark.parametrize("bad, shown", [
    (("first",), "list"), (("second",), "list"), (("first",), "member"), (("second",), "member"), (("first", "second"), "member"),
], ids=["first-list", "second-list", "first-member", "second-member", "both-member"])
def test_m2_e5_a_person_with_a_failed_read_is_not_a_group(bad, shown, read, person) -> None:
    """One scan shows the person: in a list, or as a member of a group. Then the rows of other people stay gone."""
    b, a = pair()
    _reads_fail(b, a, bad, read, person)
    if shown == "member":
        kind = "User" if person == U3 else "ServicePrincipal"
        for scan in (b, a):
            scan.group(A_GROUP, "judge-anchor-group", [(person, kind)])
    x = role(b, "Azure role", "72", U1, "User")
    gone(compare(b, a).azure(x))


def test_m2_e5_an_id_that_no_scan_shows_as_a_person_can_be_a_group() -> None:
    """FALSE GONE: the two scans could not read this holder."""
    b, a = pair()
    _reads_fail(b, a, ("first", "second"), "fails", U3)
    x = role(b, "Azure role", "72", U1, "User")
    unsure(compare(b, a).azure(x), "HTTP 403")


@PERSON
@READ
@BAD
def test_m3_e9_a_living_person_is_not_gone(bad, read, person) -> None:
    """Microsoft gives 404 for the ID of a person when ARRI asks for a group."""
    b, a = pair()
    stay = _reads_fail(b, a, bad, read, person)
    row = compare(b, a, FakeLookup(a).set("group", person, "not_there")).azure(stay)
    assert row.state == cx.STILL and cx.PRINCIPAL_GONE not in row.note, f"E9: {row.note!r}"


# ===========================================================================
# M5. An app that was deleted and made again (E5)
# ===========================================================================


def _again(new_id=None, old_id=None, both=None):
    """The app 21 is only in the first scan. The app 22 is only in the second scan."""
    b, a = pair(both)
    b.app(APP1, "judge-old", app_id=pid("ca") if old_id is None else old_id)
    a.app(APP2, "judge-new", app_id=pid("ca") if new_id is None else new_id)
    return b, a


def test_m5_e5_the_two_app_identities() -> None:
    b, a = _again()
    r = compare(b, a)
    gone(r.app(APP1))
    assert r.app(APP1).note == cx.APP_AGAIN, r.app(APP1).note
    assert (r.app(APP2).state, r.app(APP2).note) == (cx.NEW, "")


@KINDS
@pytest.mark.parametrize("way", ["same", "wide", "group"])
def test_m5_e5_the_new_app_has_the_role(kind, way) -> None:
    """FALSE GONE: the app has the same application ID, and it still has the access."""
    b, a = _again()
    x = role(b, kind, "72", APP1, "ServicePrincipal")
    if way == "group":
        role(a, kind, "73", G1, "Group")
        a.group(G1, "judge-crew", [(APP2, "ServicePrincipal")])
    else:
        role(a, kind, "73", APP2, "ServicePrincipal", wide=way == "wide")
    row = row_of(compare(b, a), kind, x)
    held(row, "Still held: ", " through the group judge-crew at " if way == "group" else " directly at ", cx.APP_AGAIN)
    assert row.note.index("Still held: ") < row.note.index(cx.APP_AGAIN), "E11"


@pytest.mark.parametrize("new_id", [pid("ca").upper(), pid("ca")], ids=["other_case", "same"])
def test_m5_e5_the_new_app_does_not_have_the_role(new_id) -> None:
    b, a = _again(new_id)
    x = role(b, "Azure role", "72", APP1, "ServicePrincipal")
    row = compare(b, a).azure(x)
    gone(row)
    assert row.note == f"{cx.APP_AGAIN} {cx.PIM}", f"E11: {row.note!r}"


def test_m5_e5_a_membership_of_the_old_app() -> None:
    """FALSE GONE: the new app is in the group again."""
    b, a = _again(both=lambda s: s.azure("71", G1, "Group"))
    b.group(G1, "judge-crew", [(APP1, "ServicePrincipal")])
    a.group(G1, "judge-crew", [(APP2, "ServicePrincipal")])
    held(compare(b, a).member(G1, APP1), "through the group judge-crew", cx.APP_AGAIN)


def test_m5_e5_the_old_app_as_a_member_of_a_group_that_lost_its_role() -> None:
    """FALSE GONE: the new app has the role directly."""
    b, a = _again()
    x = role(b, "Azure role", "72", G1, "Group")
    b.group(G1, members=[(APP1, "ServicePrincipal"), U1])
    role(a, "Azure role", "73", APP2, "ServicePrincipal")
    row = compare(b, a).azure(x)
    held(row, cx.members_text(1, 2))
    assert cx.APP_AGAIN not in row.note, "E5: this is a row of the group, and not of the app"


def test_m5_e6_the_new_app_has_a_different_role() -> None:
    b, a = _again()
    x = role(b, "Azure role", "72", APP1, "ServicePrincipal")
    role(a, "Azure role", "73", APP2, "ServicePrincipal", wide=True, other=True)
    row = compare(b, a).azure(x)
    gone(row)
    assert row.other_roles_held == f"{READER} at subscription judge-sub-one", f"E6: {row.other_roles_held!r}"


@pytest.mark.parametrize("answer", ["in_the_list", "found", "unclear"])
def test_m5_e5_an_assignment_of_the_old_app_that_stays(answer) -> None:
    """The note is only on a row that is not there."""
    b, a = _again(both=lambda s: s.azure("71", APP1, "ServicePrincipal"))
    x = cx.assignment_id(cx.sub(S1), pid("71"))
    lookup = FakeLookup()
    if answer != "in_the_list":
        a.drop("azure_rows", x)
        lookup.set("Azure role", x, answer, "HTTP 403")
    row = compare(b, a, lookup).azure(x)
    assert row.state == (cx.UNSURE if answer == "unclear" else cx.STILL), row.state
    assert (cx.PRINCIPAL_GONE in row.note) == (answer != "unclear") and cx.APP_AGAIN not in row.note, row.note


@pytest.mark.parametrize("old_id, new_id", [("", ""), (pid("ca"), pid("cb"))], ids=["empty", "different"])
def test_m5_e5_a_different_app(old_id, new_id) -> None:
    b, a = _again(new_id, old_id)
    x = role(b, "Azure role", "72", APP1, "ServicePrincipal")
    role(a, "Azure role", "73", APP2, "ServicePrincipal")
    r = compare(b, a)
    gone(r.azure(x))
    assert cx.APP_AGAIN not in r.azure(x).note + r.app(APP1).note


@pytest.mark.parametrize("row", ["Azure role", "Entra role", "member", "group"])
@pytest.mark.parametrize("fault", ["second", "first"])
def test_m5_e5_arri_cannot_see_if_the_app_was_made_again(row, fault) -> None:
    """
    FALSE GONE: the second scan did not read each app identity. Or the first
    scan did not, and it does not show the application ID of the old app.
    """
    b, a = pair()
    if fault == "second":
        b.app(APP1)
        a.broke("app_identities")
    else:
        b.broke("app_identities")
    if row in ("Azure role", "Entra role"):
        x = role(b, row, "72", APP1, "ServicePrincipal")
        got = row_of(compare(b, a), row, x)
    else:
        b.group(G1, members=[(APP1, "ServicePrincipal")])
        x = b.azure("71", G1, "Group")
        if row == "member":
            a.azure("71", G1, "Group")
            a.group(G1, members=[])
        r = compare(b, a)
        got = r.member(G1, APP1) if row == "member" else r.azure(x)
    unsure(got, cx.APP_NOT_CHECKED)


@KINDS
@pytest.mark.parametrize("fault", ["second", "first", "both"])
@pytest.mark.parametrize("read", ["404", "fails"])
def test_n2_e5_an_app_that_no_scan_shows_as_an_app(kind, fault, read) -> None:
    """
    FALSE GONE: Azure or Entra gives no type for the holder, and the app list has
    no row for it. Thus its type is "Unknown". The new app has the role again.
    """
    b, a = pair()
    x = role(b, kind, "72", APP1, "Unknown")
    b.group(APP1, complete=read == "404", reason="" if read == "404" else "HTTP 403", found=False)
    if fault != "second":
        b.broke("app_identities")
    if fault != "first":
        a.broke("app_identities")
    else:
        a.app(APP2)
    role(a, kind, "73", APP2, "ServicePrincipal" if fault == "first" else "Unknown")
    row = row_of(compare(b, a, FakeLookup().set("group", APP1, "not_there")), kind, x)
    assert_not_gone(row, "the app was made again")
    assert row.state == cx.UNSURE, f"E5: {row.state}: {row.note!r}"
    if read == "404" and fault == "first":
        assert cx.ACCESS_UNKNOWN + cx.APP_NOT_CHECKED in row.note, f"E5: {row.note!r}"


@KINDS
def test_n2_e5_an_unknown_holder_and_two_full_app_lists(kind) -> None:
    """The holder is an old deleted object. The two lists show that no app has its place."""
    b, a = pair()
    x = role(b, kind, "72", pid("6f"), "Unknown")
    b.group(pid("6f"), found=False)
    gone(row_of(compare(b, a, FakeLookup().set("group", pid("6f"), "not_there")), kind, x))


@pytest.mark.parametrize("case", ["in_the_list", "old_orphan", "user", "path"])
def test_m5_e5_an_app_list_that_has_no_effect(case) -> None:
    b, a = pair()
    who, ptype = (U1, "User") if case == "user" else (APP1, "ServicePrincipal")
    x = role(b, "Azure role", "72", who, ptype)
    if case != "old_orphan":
        a.broke("app_identities")
        b.app(APP1)
    if case == "in_the_list":
        a.app(APP1)
    if case == "path":
        role(a, "Azure role", "73", APP1, "ServicePrincipal", wide=True)
    row = compare(b, a).azure(x)
    assert row.state == (cx.HELD if case == "path" else cx.GONE), f"E5: {row.state}: {row.note!r}"


# ===========================================================================
# M6. A role that is now at a different management group (E5)
# ===========================================================================


@pytest.mark.parametrize("found", [[S1], [S3]], ids=["common", "nothing_in_common"])
@pytest.mark.parametrize("way", ["directly", "group", "members"])
def test_m6_n3_e5_the_new_role_can_be_at_a_wider_scope(way, found) -> None:
    """FALSE GONE: a subscription left the wider management group. Thus found_in does not show that it is wider."""
    b, a = pair()
    holder, ptype = (G1, "Group") if way == "members" else (U1, "User")
    x = b.azure("72", holder, ptype, scope=LOW, found_in=[S1, S2])
    if way == "members":
        b.group(G1, members=[U1])
    if way == "group":
        a.group(G2, members=[U1])
    a.azure("73", *((G2, "Group") if way == "group" else (U1, "User")), scope=TOP, found_in=found)
    unsure(compare(b, a).azure(x), cx.OTHER_PARENT)


@pytest.mark.parametrize("found", [[S1], [S3]], ids=["common", "nothing_in_common"])
def test_m6_n3_e5_a_person_who_left_the_group(found) -> None:
    """The group held the role at the management group."""
    b, a = pair(lambda s: s.azure("71", G1, "Group", scope=LOW, found_in=[S1, S2]))
    b.group(G1, members=[U1, U2])
    a.group(G1, members=[U2])
    a.azure("73", U1, scope=TOP, found_in=found)
    unsure(compare(b, a).member(G1, U1), cx.OTHER_PARENT)


def test_m6_e5_a_group_that_arri_cannot_read_has_the_new_role() -> None:
    """The usual reason: ARRI cannot tell if the person has the new role."""
    b, a = pair()
    x = b.azure("72", U1, scope=LOW, found_in=[S1, S2])
    a.group(G2, complete=False, reason=cx.HIDDEN)
    a.azure("73", G2, "Group", scope=TOP, found_in=[S1])
    unsure(compare(b, a).azure(x), cx.HIDDEN)


@pytest.mark.parametrize("case", ["child_in_both", "other_role", "other_person", "item_below"])
def test_m6_e5_a_role_at_a_management_group_that_gives_no_doubt(case) -> None:
    """A role at a child management group that is in both scans is not wider. This stays as it was."""
    b, a = pair()
    item, found = (TOP, [S1, S2]) if case != "item_below" else (cx.rg(), None)
    x = b.azure("72", U1, scope=item, found_in=found)
    new = {"scope": LOW, "found_in": [S2] if case == "item_below" else [S1]}
    if case == "child_in_both":
        b.azure("73", U1, **new)
    a.azure("73", U2 if case == "other_person" else U1, role=READER if case == "other_role" else OWNER, **new)
    gone(compare(b, a).azure(x))


def test_m6_e5_a_new_role_that_contains_the_item() -> None:
    b, a = pair()
    x = b.azure("72", U1, scope=LOW, found_in=[S1])
    a.azure("73", U1, scope=TOP, found_in=[S1, S2])
    held(compare(b, a).azure(x), "management group judge-top")


# ===========================================================================
# O1. A management group that moved (E5, condition b)
# ===========================================================================

SIDE = cx.mg("judge-side")


def _moved(who: str = U1, other: str = "", ptype: str = "User", role_name: str = OWNER, one=(S3,), two=(S2, S3)):
    """
    The case of section O. The user has Owner at judge-low (S1, S2) and at
    judge-side (S3). Then judge-low goes below judge-side, S1 leaves it, and
    somebody removes the role at judge-low. other: the principal at judge-side.
    one, two: the found_in of the role at judge-side in each scan.
    """
    b, a = pair()
    x = b.azure("72", who, "Group" if who == G1 else "User", scope=LOW, found_in=[S1, S2])
    for scan, found in ((b, one), (a, two)):
        scan.azure("73", other or who, ptype, role=role_name, scope=SIDE, found_in=found)
    return b, a, x


@pytest.mark.parametrize("way", ["directly", "group", "members", "member_through_group"])
def test_o1_e5_the_management_group_moved_below_the_other_one(way) -> None:
    """FALSE GONE: judge-side now contains judge-low."""
    holder = G1 if way.startswith("member") else U1
    other = G2 if way.endswith("group") else U1
    b, a, x = _moved(holder, other, "Group" if other == G2 else "User")
    for scan in (b, a):
        if other == G2:
            scan.group(G2, "judge-crew", [U1])
    if holder == G1:
        b.group(G1, members=[U1, U2])
    unsure(compare(b, a).azure(x), cx.OTHER_PARENT)


def test_o1_e5_a_person_who_left_the_group() -> None:
    """FALSE GONE: the group keeps its role at judge-low, and the person has the role at judge-side."""
    b, a, _ = _moved(U1)
    for scan in (b, a):
        scan.azure("71", G1, "Group", scope=LOW, found_in=[S1, S2] if scan is b else [S2])
    b.group(G1, members=[U1, U2])
    a.group(G1, members=[U2])
    unsure(compare(b, a).member(G1, U1), cx.OTHER_PARENT)


@pytest.mark.parametrize("one, two", [([S2, S3], [S3]), ([S2, S3], [S2, S3]), ([S3], [S2])], ids=["first", "both", "second"])
def test_o1_e5_found_in_is_the_union_of_the_two_scans(one, two) -> None:
    """One scan is sufficient for a subscription in common."""
    b, a, x = _moved(one=one, two=two)
    unsure(compare(b, a).azure(x), cx.OTHER_PARENT)


def test_o1_e5_a_group_that_arri_cannot_read_has_the_role() -> None:
    """The usual reason: ARRI cannot tell if the person has the role at judge-side."""
    b, a, x = _moved(U1, G2, "Group")
    for scan in (b, a):
        scan.group(G2, complete=False, reason=cx.HIDDEN)
    unsure(compare(b, a).azure(x), cx.HIDDEN)


@pytest.mark.parametrize("case", ["inside", "no_common", "other_role", "other_person", "no_management_group"])
def test_o1_e5_a_role_in_the_two_scans_that_gives_no_doubt(case) -> None:
    """In a tenant where nothing moved, two management groups contain one another or have nothing in common."""
    change: dict = {
        "inside": {"one": [S2], "two": [S2]}, "no_common": {}, "other_role": {"role_name": READER}, "other_person": {"other": U2},
        "no_management_group": {},
    }[case]
    if case == "no_common":
        change["two"] = [S3]
    b, a, x = _moved(**change)
    if case == "no_management_group":
        for scan in (b, a):
            scan.azure_rows.pop()
            scan.azure("74", U1, scope=cx.sub(S2))
    gone(compare(b, a).azure(x))


@pytest.mark.parametrize("one, two", [([S3], [S1, S2]), ([S1, S2], [S1, S2]), ([S1], [S2]), ([S1, S2, S3], [S2, S3])],
                         ids=["second", "both", "union", "first"])
def test_o1_e5_the_other_management_group_contains_the_item(one, two) -> None:
    """A path is stronger than a doubt. found_in is the union of the two scans."""
    b, a, x = _moved(one=one, two=two)
    held(compare(b, a).azure(x), f"Still held: {OWNER} directly at management group judge-side")


def test_o1_e6_a_different_role_at_a_management_group_that_moved() -> None:
    """judge-side has no clear place. ARRI can leave it out, or say "not known"."""
    b, a, x = _moved(role_name=READER)
    row = compare(b, a).azure(x)
    gone(row)
    assert row.other_roles_held in ("", cx.NOT_KNOWN), f"E6: {row.other_roles_held!r}"


# ===========================================================================
# M7. An assignment ID that was used again (keys, E4)
# ===========================================================================


def test_m7_e_the_same_id_with_a_different_principal() -> None:
    """FALSE STILL THERE: the assignment of user 11 is gone."""
    b, a = pair()
    x = b.azure("72", U1)
    a.azure("72", U2)
    r = compare(b, a)
    gone(r.azure(x, principal_id=U1))
    assert r.azure(x, principal_id=U2).state == cx.NEW


@pytest.mark.parametrize("old, new", [(OWNER, READER), (READER, OWNER)])
def test_m7_e_the_same_id_with_a_different_role(old, new) -> None:
    b, a = pair()
    x = b.azure("72", U1, role=old)
    a.azure("72", U1, role=new)
    r = compare(b, a)
    gone(r.azure(x, role=old))
    assert r.azure(x, role=old).other_roles_held == f"{new} at subscription judge-sub-one", "E6"
    assert r.azure(x, role=new).state == cx.NEW


def test_m7_e5_the_same_id_and_the_access_is_there_another_way() -> None:
    """The old and the new assignment are two items, also in the paths."""
    b, a = pair()
    x = b.azure("72", U1, scope=cx.sub(S1))
    a.azure("72", G1, "Group", scope=cx.sub(S1))
    a.group(G1, "judge-crew", [U1])
    r = compare(b, a)
    held(r.azure(x, principal_id=U1), f"Still held: {OWNER} through the group judge-crew at subscription judge-sub-one")
    assert r.azure(x, principal_id=G1).state == cx.NEW


def test_m7_e_the_case_of_the_principal_and_of_the_role_does_not_count() -> None:
    b, a = pair()
    who = pid("af")
    x = b.azure("72", who)
    a.azure("72", who.upper())
    a.azure_rows[-1]["role_id"] = a.azure_rows[-1]["role_id"].upper()
    assert compare(b, a).azure(x).state == cx.STILL


# ===========================================================================
# E5. An assignment with no principal
# ===========================================================================


@pytest.mark.parametrize("wide, state", [(True, cx.UNSURE), (False, cx.GONE)], ids=["wider", "narrower"])
def test_e5_an_unclear_assignment_with_no_principal(wide, state) -> None:
    """FALSE GONE: ARRI does not know who has this role."""
    b, a = pair()
    x = b.azure("72", U1, scope=cx.rg())
    y = b.azure("71", "", "Unknown", scope=cx.sub(S1) if wide else cx.res())
    row = compare(b, a, FakeLookup(a).set("Azure role", y, "unclear", "HTTP 403")).azure(x)
    assert row.state == state, f"E5: {row.state}: {row.note!r}"
