"""
Judge tests for CR-31: random models of a tenant and of a cleanup.

Each case has a truth (users, app identities, groups with nesting, Azure and
Entra role assignments), a random cleanup, and two scan documents. The oracle
of tests/fixtures/cr31/model.py reads only the truth. The seeds are fixed.

- Without faults, each state must be the state that the oracle gives. Thus a
  normal cleanup never gives "could not confirm".
- With faults, a plain "gone" must be true: the item is not there, and the same
  access is not there. The faults are: lists that are not complete, a users
  list with no row, rows that a complete list leaves out, a group read that
  fails for a user, an app identity or a group, a wrong 404 for a living group,
  a new group that Microsoft does not find yet, an account that cannot see
  groups (404 for each group, each time), lookups with no clear answer, lookups
  that find nothing, hidden groups, a deleted resource group, and management
  groups and subscriptions that moved (section O).
- A cleanup can also make an app again, add a group, move a role to a different
  management group, or use an assignment ID again (sections M and N).
- No row says that a living principal is gone.
- The last test does the same through run_cleanup_scan and LiveLookup, on a
  fake Microsoft Graph and a fake Azure client. Its faults are HTTP answers.

No test calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- For an assignment of a group, "the same access" also counts the members that
  the group had in the first scan (E5).
- The model keeps these cases out. The contract gives a plain "gone" for them,
  and the judge told the lead:
  1. An assignment that is new after the first scan, or new in one list after a
     move, and that a complete list leaves out (section I).
  2. A lookup that finds the control item, and that does not find an other
     living item of the same kind (section M, "not changed").
  3. A wrong 404 in the first scan for a group that the cleanup then deletes
     (section N, "accepted"). Also when the account could see no group in the
     first scan, and can see them now, or sees only the deleted groups.
  4. A move of a management group or of a subscription that the two scans do
     not show (section I, model.move_hides): the two roles have no subscription
     in common, or the role above has no selected subscription. Also the role
     above has only a part of the subscriptions that the item had. Then it looks
     like a role inside the item, and condition (b) gives no doubt.
"""

from __future__ import annotations

import copy
import importlib.util
import random
import re
import sys
from collections import Counter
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
CASES = 1500
FAULT_CASES = 4000
LIVE_CASES = 200


def _states(before, after, lookup) -> dict:
    from arri.cleanup_compare import compare_scans

    rows = compare_scans(before, after, lookup)
    out = {model.row_id(r): r for r in rows}
    assert len(out) == len(rows), "an item has more than one row"
    return out


def _check_truth(seed: int, first, now, rows: dict, full_first: bool = True, moved: tuple = ()) -> None:
    """
    Each firm state must agree with the truth. full_first: the first scan read
    each list, and the hierarchy is the same. Without it, the scope rule of E5
    for management groups can say "still held" for a narrower group: that error
    is not a false gone. moved: the two documents, when the hierarchy changed.
    """
    old = model.items(first)
    for key, row in rows.items():
        there = model.is_there(now, key)
        where = f"seed {seed}: {key}: {row.note!r}"
        assert row.state in cx.STATES, where
        if row.state in (cx.GONE, cx.HELD):
            assert not there, f"FALSE GONE: the item is there. {where}"
            assert key in old, where
            left = model.ways(first, now, key)
            if moved and row.state == cx.GONE:
                left = [way for way in left if not model.move_hides(*moved, *way)]  # Case 4.
            if row.state == cx.GONE:
                assert not left, f"FALSE GONE: the same access is there. {where}"
            elif full_first:
                assert left, f"the access is not there, and the state says that it is. {where}"
        elif row.state in (cx.STILL, cx.NEW):
            assert there, f"the item is not there. {where}"
        if cx.PRINCIPAL_GONE in row.note:
            who = row.principal_id
            assert not now.kind_of(who) and who != model.FOREIGN_GROUP, f"E9: the principal is there. {where}"


# ===========================================================================
# The oracle itself
# ===========================================================================


def test_the_oracle_on_cases_that_a_person_can_read() -> None:
    t = model.Tenant(users={cx.U1: "one", cx.U2: "two"}, groups={cx.G1: "outer", cx.G2: "inner"})
    t.direct = [(cx.G1, cx.G2), (cx.G2, cx.U1)]
    a = t.add("Azure role", cx.U1, cx.OWNER, cx.rg("rg-a"), cx.pid("80"))
    b = t.add("Azure role", cx.G1, cx.OWNER, model.LOW, cx.pid("81"))
    assert t.members(cx.G1) == [cx.G2, cx.U1]
    now = copy.deepcopy(t)
    now.assignments = [x for x in now.assignments if x.key != a.key]
    assert model.expected(t, now)[a.key] == cx.HELD, "the nested group at the management group gives the role"
    now.direct.remove((cx.G2, cx.U1))
    want = model.expected(t, now)
    assert want[a.key] == cx.GONE and want[b.key] == cx.STILL
    assert want[("group member", cx.G1, cx.U1)] == cx.GONE
    assert model.covers("Azure role", model.LOW, cx.sub(cx.S1)) and not model.covers("Azure role", model.LOW, cx.sub(cx.S3))
    assert not model.covers("Azure role", cx.rg("rg-a"), cx.rg("rg-ab"))


# ===========================================================================
# E1 to E5 on random tenants
# ===========================================================================


def test_a_normal_cleanup_gives_the_state_of_the_oracle() -> None:
    """
    E1 to E5: without a fault, each state is exact, and nothing is "could not
    confirm". The only exception is a role that is now at a different
    management group (M6).
    """
    seen: Counter = Counter()
    for seed in range(CASES):
        rng = random.Random(f"judge-normal-{seed}")
        first = model.build(rng)
        now = model.cleanup(rng, first)
        rows = _states(
            model.document(first, cx.FIRST_ID), model.document(now, cx.SECOND_ID), model.TruthLookup(now)
        )
        _check_truth(seed, first, now, rows)
        want = model.expected(first, now)
        assert set(rows) == set(want), f"seed {seed}: the rows are not the items of the two scans"
        bad = [(k, rows[k].state, want[k], rows[k].note) for k in want if rows[k].state != want[k]]
        assert not bad, f"seed {seed}: (item, state, the oracle, note): {bad[:3]}"
        seen.update(want.values())
    assert min(seen[s] for s in (cx.GONE, cx.HELD, cx.STILL, cx.NEW)) > 100, f"judge: weak cases: {seen}"


def test_no_change_gives_still_there_and_no_lookup() -> None:
    """E1: the same truth two times."""
    for seed in range(50):
        first = model.build(random.Random(f"judge-same-{seed}"))
        lookup = model.TruthLookup(first)
        rows = _states(model.document(first, cx.FIRST_ID), model.document(first, cx.SECOND_ID), lookup)
        assert {r.state for r in rows.values()} == {cx.STILL}
        # E9: ARRI asks for a holder that gave 404 to the group read, one time. Then it can need one control.
        old = {("group", who) for who, _ in model.OLD_HOLDERS}
        control = set(lookup.calls) - old
        assert len(set(lookup.calls)) == len(lookup.calls), "E4: one lookup for each group"
        assert not control or (old & set(lookup.calls) and len(control) == 1), f"E3: a lookup without a need: {control}"
        assert all(kind == "group" for kind, *_ in control), f"E3: a lookup without a need: {control}"


def test_faults_never_give_a_false_gone() -> None:
    """B6 to B10, C2 to C5, E2 to E5: with faults, "gone" and "gone, but ..." stay true."""
    seen: Counter = Counter()
    for seed in range(FAULT_CASES):
        rng = random.Random(f"judge-faults-{seed}")
        level = rng.choice((0.05, 0.15, 0.3))
        first = model.build(rng)
        now = model.cleanup(rng, first)
        if rng.random() < 0.15:
            model.drop_resource_group(rng, first, now)
        model.hide_groups(rng, first, now)
        early = model.lose(rng, first, level) if rng.random() < 0.4 else model.Faults()
        no_groups = rng.random() < 0.08
        if no_groups and rng.random() < 0.7:
            early.no_groups = True
        elif rng.random() < 0.04:
            early.wrong = set(first.groups)
        early.wrong &= set(now.groups)  # Case 3.
        moved = rng.random() < 0.25
        if moved:
            model.move_scopes(rng, first, now)
        before = model.document(first, cx.FIRST_ID, early)
        late = model.second_faults(rng, first, now, before, level)
        late.no_groups = no_groups
        after = model.document(now, cx.SECOND_ID, late)
        rows = _states(before, after, model.TruthLookup(now, late))
        docs = (before, after) if moved else ()
        _check_truth(seed, first, now, rows, full_first=not early.any() and not moved, moved=docs)
        seen.update(r.state for r in rows.values())
    # The faults must not hide each result. If not, this test proves nothing.
    assert seen[cx.GONE] > 2000 and seen[cx.HELD] > 300 and seen[cx.UNSURE] > 2000, f"judge: weak cases: {seen}"


# ===========================================================================
# The same through the scan and the live lookup
# ===========================================================================


def _broken(rng: random.Random, plain, level: float):
    """A Microsoft Graph with faults. Each path keeps its fault."""
    bad: dict = {}

    def answer(req):
        if req.path not in bad:
            bad[req.path] = _http_fault(rng, req.path) if rng.random() < level else None
        return bad[req.path] or plain(req)

    return answer


def _http_fault(rng: random.Random, path: str):
    faults = [
        cx.fail(403, "Authorization_RequestDenied"), cx.fail(400, "BadRequest"), cx.fail(503, "ServiceNotAvailable"),
        cx.text("<html>judge</html>"), cx.ok([]), cx.TIMEOUT, cx.REFUSED, cx.CUT_BODY,
    ]
    if not re.fullmatch(r"/v1\.0/groups/[^/]+", path):
        # B7 has no rule for a group with HTTP 200 and without an ID.
        faults += [cx.ok({"value": None}), cx.page([]), cx.page([], "https://judge-other.invalid/v1.0/next")]
    return rng.choice(faults)


@pytest.mark.parametrize("both", [True, False], ids=["both_scans", "second_scan"])
def test_n1_an_account_that_cannot_see_groups(monkeypatch, tmp_path, capsys, both) -> None:
    """
    FALSE GONE: user 12 lost Owner at rg-a, and the group 31 still gives Owner.
    This account gets 404 for each group. The other roles are not in doubt.
    """
    first, now = model.story()

    def before(doc: dict) -> None:
        if both:
            doc.update(model.document(first, cx.FIRST_ID, model.Faults(no_groups=True)))

    def change(live) -> None:
        live.no_groups = True

    run = model.check(monkeypatch, tmp_path, capsys, first, now, before=before, change=change)
    assert run.code == 0, run.err
    states = {r["assignment_id"]: r["state"] for r in run.rows() if r["item"] == "Azure role"}
    assert states[cx.assignment_id(cx.rg("rg-a"), cx.pid("81"))] == cx.UNSURE
    assert states[cx.assignment_id(cx.rg("rg-a", cx.S2), cx.pid("82"))] == cx.GONE
    members = [r["state"] for r in run.rows() if r["item"] == "group member"]
    assert set(members) == (set() if both else {cx.UNSURE}), members


@pytest.mark.parametrize("faults", [False, True], ids=["normal", "faults"])
def test_the_scan_and_the_live_lookup(monkeypatch, faults) -> None:
    """Sections B, C and E together: the real scan and the real lookup on a fake service."""
    from arri.cleanup_compare import LiveLookup
    from arri.cleanup_scan import run_cleanup_scan

    selected = [{"id": s, "name": n} for s, n in model.SUBS]
    seen: Counter = Counter()
    for seed in range(LIVE_CASES):
        rng = random.Random(f"judge-live-{seed}")
        first = model.build(rng)
        now = model.cleanup(rng, first)
        moved = faults and rng.random() < 0.25
        if faults:
            model.hide_groups(rng, first, now)
        if moved:
            model.move_scopes(rng, first, now)
        live = model.Live(first)
        plain = live.wire.handler
        early = faults and rng.random() < 0.4
        no_groups = faults and rng.random() < 0.08
        with monkeypatch.context() as mp:
            cx.install_wire(mp, live.wire)
            if early:
                live.wire.handler = _broken(rng, plain, 0.1)
                live.wrong = {g for g in now.groups if rng.random() < 0.1}
            live.no_groups = no_groups and rng.random() < 0.7
            before = run_cleanup_scan(selected, cx.Credential(), client_factory=live.azure)
            live.wrong, live.no_groups = set(), no_groups
            live.move(now)
            if faults:
                # A complete list leaves out some items that the first scan has.
                known = [r["id"] for k in ("users", "app_identities", "entra_role_assignments", "azure_role_assignments")
                         for r in before[k]]
                old = {a.key for a in first.assignments}
                new = {a.id for a in now.assignments if a.key not in old}  # Case 1, also with an old ID.
                # Case 1 for one list: after a move, a subscription lists a role for the first time.
                new |= {a.id for a in now.of("Azure role")
                        if set(model.visible_in(a.scope, now)) - set(model.visible_in(a.scope, first))}
                live.omit = {i for i in known if rng.random() < 0.1} - new
                live.sync()
                live.wire.handler = _broken(rng, plain, 0.08)
                live.wrong = {g for g in now.groups if rng.random() < 0.1}
                live.lost = {model.NEW_GROUP} if rng.random() < 0.5 else set()
                if rng.random() < 0.3:
                    live.azure.fail[rng.choice(model.SUBS)[0]] = ("later", cx.azure_error(403, "AuthorizationFailed"))
            after = run_cleanup_scan(selected, cx.Credential(), client_factory=live.azure)
            live.wrong = set()
            rows = _states(before, after, LiveLookup(cx.Credential(), live.azure))
        cx.check_wire(live.wire)
        assert not live.azure.violations, live.azure.violations
        assert not live.wire.unknown, f"seed {seed}: the contract does not have these requests: {live.wire.unknown[:3]}"
        docs = (before, after) if moved else ()
        _check_truth(seed, first, now, rows, full_first=not early and not moved, moved=docs)
        seen.update(r.state for r in rows.values())
        if not faults:
            want = model.expected(first, now)
            bad = [(k, rows[k].state, want[k], rows[k].note) for k in want if rows[k].state != want[k]]
            assert not bad, f"seed {seed}: (item, state, the oracle, note): {bad[:3]}"
    assert seen[cx.GONE] > 150, f"judge: weak cases: {seen}"
