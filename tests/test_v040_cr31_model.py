"""
Judge tests for CR-31: random models of a tenant and of a cleanup.

Each case has a truth (users, app identities, groups with nesting, Azure and
Entra role assignments), a random cleanup, and two scan documents. The oracle
of tests/fixtures/cr31/model.py reads only the truth. The seeds are fixed.

- Without faults, each state must be the state that the oracle gives. Thus a
  normal cleanup never gives "could not confirm".
- With faults (lists that are not complete, rows that a complete list leaves
  out, lookups with no clear answer, lookups that find nothing, hidden groups,
  a deleted resource group), a plain "gone" must be true: the item is not
  there, and the same access is not there.
- The last test does the same through run_cleanup_scan and LiveLookup, on a
  fake Microsoft Graph and a fake Azure client. Its faults are HTTP answers.

No test calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- The model keeps two cases out. Section I names the first one: an assignment
  that is new after the first scan and that a complete list leaves out. The
  second one is a limit of the control of E3: a lookup that finds the control
  item, and that does not find an other item of the same kind.
- For an assignment of a group, "the same access" also counts the members that
  the group had in the first scan (E5).
"""

from __future__ import annotations

import copy
import importlib.util
import random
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


def _check_truth(seed: int, first, now, rows: dict, full_first: bool = True) -> None:
    """
    Each firm state must agree with the truth. full_first: the first scan read
    each list. Without it, the scope rule of E5 for management groups can say
    "still held" for a narrower group: that error is not a false gone.
    """
    old = model.items(first)
    for key, row in rows.items():
        there = model.is_there(now, key)
        where = f"seed {seed}: {key}: {row.note!r}"
        assert row.state in cx.STATES, where
        if row.state in (cx.GONE, cx.HELD):
            assert not there, f"FALSE GONE: the item is there. {where}"
            assert key in old, where
            left = model.access_left(first, now, key)
            if row.state == cx.GONE:
                assert not left, f"FALSE GONE: the same access is there. {where}"
            elif full_first:
                assert left, f"the access is not there, and the state says that it is. {where}"
        elif row.state in (cx.STILL, cx.NEW):
            assert there, f"the item is not there. {where}"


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
    """E1 to E5: without a fault, each state is exact, and nothing is "could not confirm"."""
    seen: Counter = Counter()
    for seed in range(CASES):
        rng = random.Random(f"judge-normal-{seed}")
        first = model.build(rng)
        now = model.cleanup(rng, first)
        rows = _states(
            model.document(first, cx.FIRST_ID), model.document(now, cx.SECOND_ID), model.TruthLookup(now)
        )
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
        assert lookup.calls == [], "E3: a lookup without a need"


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
        before = model.document(first, cx.FIRST_ID, early)
        late = model.second_faults(rng, first, now, before, level)
        after = model.document(now, cx.SECOND_ID, late)
        rows = _states(before, after, model.TruthLookup(now, late))
        _check_truth(seed, first, now, rows, full_first=not early.any())
        seen.update(r.state for r in rows.values())
    # The faults must not hide each result. If not, this test proves nothing.
    assert seen[cx.GONE] > 2000 and seen[cx.HELD] > 300 and seen[cx.UNSURE] > 2000, f"judge: weak cases: {seen}"


# ===========================================================================
# The same through the scan and the live lookup
# ===========================================================================


def _http_fault(rng: random.Random):
    return rng.choice(
        [
            cx.fail(403, "Authorization_RequestDenied"), cx.fail(400, "BadRequest"), cx.fail(503, "ServiceNotAvailable"),
            cx.text("<html>judge</html>"), cx.ok({"value": None}), cx.ok([]), cx.page([]), cx.TIMEOUT, cx.REFUSED,
            cx.page([], "https://judge-other.invalid/v1.0/next"), cx.CUT_BODY,
        ]
    )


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
        if faults:
            model.hide_groups(rng, first, now)
        live = model.Live(first)
        with monkeypatch.context() as mp:
            cx.install_wire(mp, live.wire)
            before = run_cleanup_scan(selected, cx.Credential(), client_factory=live.azure)
            live.move(now)
            if faults:
                # A complete list leaves out some items that the first scan has.
                known = [r["id"] for k in ("users", "app_identities", "entra_role_assignments", "azure_role_assignments")
                         for r in before[k]]
                live.omit = {i for i in known if rng.random() < 0.1}
                live.sync()
                plain = live.wire.handler

                def broken(req, plain=plain, bad={}):  # noqa: B006  (one cache for each case)
                    if req.path not in bad:
                        bad[req.path] = _http_fault(rng) if rng.random() < 0.08 else None
                    return bad[req.path] or plain(req)

                live.wire.handler = broken
                if rng.random() < 0.3:
                    live.azure.fail[rng.choice(model.SUBS)[0]] = ("later", cx.azure_error(403, "AuthorizationFailed"))
            after = run_cleanup_scan(selected, cx.Credential(), client_factory=live.azure)
            rows = _states(before, after, LiveLookup(cx.Credential(), live.azure))
        cx.check_wire(live.wire)
        assert not live.azure.violations, live.azure.violations
        assert not live.wire.unknown, f"seed {seed}: the contract does not have these requests: {live.wire.unknown[:3]}"
        _check_truth(seed, first, now, rows)
        seen.update(r.state for r in rows.values())
        if not faults:
            want = model.expected(first, now)
            bad = [(k, rows[k].state, want[k], rows[k].note) for k in want if rows[k].state != want[k]]
            assert not bad, f"seed {seed}: (item, state, the oracle, note): {bad[:3]}"
    assert seen[cx.GONE] > 150, f"judge: weak cases: {seen}"
