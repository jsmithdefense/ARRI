"""
Judge tests for v0.3.0, CR-24: the notice about a role definition that ARRI
cannot read (W1 to W7). The judge wrote them from the contract, before the code.

No test calls Azure, Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- W1 "None for all four lists in each block": one block with data makes the
  definition usable, also when another block has no data.
- W2: the two subscriptions of these tests both give the assignment (it is at
  a management group). The contract is not clear for an assignment that only
  one subscription gives, when only the other one has the definition. No test
  pins that case.
- W4, terminal: the notices are between the ranking text and the line
  "Report saved to". W4, PDF: they are between the ranking text and the
  text about equal ranks. Nothing else is there.
- W6: the pins hold the values from before CR-24.
- W7: the tests check facts, not sentences.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

_PATH = Path(__file__).resolve().parent / "fixtures" / "cr22" / "judge_support.py"
_NAME = "_arri_judge_cr22_support"
if _NAME in sys.modules:
    c22 = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    c22 = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = c22
    _spec.loader.exec_module(c22)

page = c22.load("_arri_judge_cr16_page", c22.TESTS / "test_v020_cr16.py")
gui = c22.load("_arri_judge_cr17_gui_base", c22.TESTS / "test_v020_gui.py")
live = c22.load("_arri_judge_cr23_live", c22.TESTS / "test_v030_cr23_live.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).

cs, js, pid, P = c22.cs, c22.js, c22.pid, c22.P
S1, S2 = c22.S1, c22.S2
KEY = "role_definition_note"
# A part of the text that no output shows when the number is 0.
PART = "could not read the role definition of"
MG = js.mg_scope("judge-mg")
# Two custom roles. Each one can change access.
ROLE_A, ROLE_B = pid("c1"), pid("c2")
NAMES = {ROLE_A: "judge-role-a", ROLE_B: "judge-role-b"}


def note(n: int) -> str | None:
    """W3: the exact text."""
    if n == 0:
        return None
    if n == 1:
        return "ARRI could not read the role definition of 1 assignment. Its principal can rank too low."
    return f"ARRI could not read the role definition of {n} assignments. Their principals can rank too low."


# ---------------------------------------------------------------------------
# The fake tenant
# ---------------------------------------------------------------------------

_NONE = {"actions": None, "notActions": None, "dataActions": None, "notDataActions": None}
_EMPTY = {"actions": [], "notActions": [], "dataActions": [], "notDataActions": []}
_GOOD = {**_EMPTY, "actions": ["*/read"]}
_SDK_NONE = SimpleNamespace(actions=None, not_actions=None, data_actions=None, not_data_actions=None)
_SDK_EMPTY = SimpleNamespace(actions=[], not_actions=[], data_actions=[], not_data_actions=[])
ABSENT = "absent"  # Azure gives no definition.
NO_FIELD = "no_field"  # The definition has no attribute permissions.

NOT_USABLE = {
    "absent": ABSENT,
    "no_field": NO_FIELD,
    "permissions_none": None,
    "no_block": [],
    "none_block": [_NONE],
    "none_block_of_the_sdk": [_SDK_NONE],
    "two_none_blocks": [_NONE, _NONE],
}
USABLE = {
    "empty_lists": [_EMPTY],
    "empty_lists_of_the_sdk": [_SDK_EMPTY],
    "one_empty_list": [{**_NONE, "notDataActions": []}],
    "only_actions": [{**_NONE, "actions": ["*/read"]}],
    "only_data_actions": [{**_NONE, "dataActions": ["Microsoft.Storage/*/read"]}],
    "good_block_then_none_block": [_GOOD, _NONE],
    "none_block_then_good_block": [_NONE, _GOOD],
}


def _tenant(changes: dict | None = None, subs=((S1, "judge-sub-one"),), **kwargs):
    """
    A tenant with the roles A and B. changes: (subscription, role GUID) -> a
    value of NOT_USABLE or USABLE. It applies to the preview read and to the
    default read.
    """
    roles = {g: cs.custom(n, {"actions": ["Microsoft.Authorization/*"]}) for g, n in NAMES.items()}
    t = cs.CondTenant(list(subs), roles, **kwargs)
    changes = changes or {}

    def edit(sub, preview, items):
        out = []
        for item in items:
            value = changes.get((sub, item.name), item.permissions)
            if isinstance(value, str) and value == ABSENT:
                continue
            if isinstance(value, str) and value == NO_FIELD:
                del item.permissions
            else:
                item.permissions = value
            out.append(item)
        return out

    t.edit = edit
    return t


def _hold(t, who: str, role: str, scope: str | None = None, **kwargs) -> str:
    """Add one assignment of the role A or B."""
    return t.add(who, "User", NAMES[role], scope or js.sub_scope(S1), role_guid=role, **kwargs)


def _get(data: dict, label: str):
    """Give the value of the key. An absent key is an error: the value must be None."""
    assert KEY in data, f"W4: {label} has no key {KEY}: {sorted(data)}"
    return data[KEY]


def _check(run, n: int, label: str = "W2") -> None:
    """The result and the report file have the text one time, or None."""
    for name, data, part in (("the result", run.result, "summary"), ("the report file", run.report, "metadata")):
        got = _get(data[part], name)
        assert got == note(n), f"{label}: {name}: {got!r}, not {note(n)!r}"
        assert json.dumps(data).count(PART) == (1 if n else 0), f"{label}: {name} has the text in an other place too"


# ===========================================================================
# W1. Which assignments count
# ===========================================================================


@pytest.mark.parametrize("sdk", [False, True], ids=["dict", "sdk"])
@pytest.mark.parametrize("name", list(NOT_USABLE))
def test_w1_a_definition_that_is_not_usable(monkeypatch, tmp_path, name, sdk) -> None:
    t = _tenant({(S1, ROLE_A): NOT_USABLE[name]}, sdk=sdk)
    _hold(t, P(1), ROLE_A)
    _hold(t, P(2), ROLE_B)
    run = cs.scan(monkeypatch, tmp_path, t)
    _check(run, 1, f"W1: {name}")
    # W5: a role with no definition does not set the notice about conditions.
    want = None if name == "absent" else cs.NOTE
    assert run.result["summary"]["condition_note"] == want, f"W5: {name}: {run.result['summary']}"


@pytest.mark.parametrize("name", list(USABLE))
def test_w1_a_usable_definition_does_not_count(monkeypatch, tmp_path, name) -> None:
    t = _tenant({(S1, ROLE_A): USABLE[name]})
    _hold(t, P(1), ROLE_A)
    run = cs.scan(monkeypatch, tmp_path, t)
    if name.startswith("empty_lists"):
        a = cs.first_assignment(run, P(1))
        assert a["classification"] == "custom_or_unknown", "judge: the role has a class"
    _check(run, 0, f"W1: {name}")


def test_w1_a_readable_role_with_no_class_does_not_count(monkeypatch, tmp_path) -> None:
    t = _tenant({(S1, ROLE_A): [{**_EMPTY, "actions": ["*/read"], "notActions": ["*/read"]}]})
    _hold(t, P(1), ROLE_A)
    run = cs.scan(monkeypatch, tmp_path, t)
    a = cs.first_assignment(run, P(1))
    assert (a["role_name"], a["classification"]) == (NAMES[ROLE_A], "custom_or_unknown"), "judge: the role has a class"
    _check(run, 0, "W1")


def test_w1_a_role_with_no_class_next_to_a_role_with_no_definition(monkeypatch, tmp_path) -> None:
    t = _tenant({(S1, ROLE_A): [_EMPTY], (S1, ROLE_B): ABSENT})
    _hold(t, P(1), ROLE_A)
    _hold(t, P(2), ROLE_A)
    _hold(t, P(3), ROLE_B)
    _check(cs.scan(monkeypatch, tmp_path, t), 1, "W1")


def test_w1_only_assigned_roles_count(monkeypatch, tmp_path) -> None:
    t = _tenant({(S1, ROLE_A): ABSENT, (S1, ROLE_B): None})
    t.add(P(1), "User", cs.OWNER, js.sub_scope(S1))
    _check(cs.scan(monkeypatch, tmp_path, t), 0, "W1")


def test_w1_the_case_of_the_role_id_does_not_count(monkeypatch, tmp_path) -> None:
    t = _tenant()
    t.add(P(1), "User", cs.OWNER, js.sub_scope(S1), role_guid=cs.gid(cs.OWNER).upper())
    _check(cs.scan(monkeypatch, tmp_path, t), 0, "W1")


def test_w1_only_the_preview_read_has_no_data(monkeypatch, tmp_path) -> None:
    """The default read gives a usable definition. Only the notice about conditions shows."""
    t = _tenant()
    _hold(t, P(1), ROLE_A)

    def edit(sub, preview, items):
        for item in items:
            if preview and item.name == ROLE_A:
                item.permissions = None
        return items

    t.edit = edit
    run = cs.scan(monkeypatch, tmp_path, t)
    _check(run, 0, "W1")
    assert run.result["summary"]["condition_note"] == cs.NOTE, run.result["summary"]


# ===========================================================================
# W2, W3. The number and the text
# ===========================================================================


@pytest.mark.parametrize("n", [1, 2, 3, 11])
def test_w2_w3_the_number_of_assignments(monkeypatch, tmp_path, n) -> None:
    """The number is not the number of principals, of roles or of all assignments."""
    t = _tenant({(S1, ROLE_A): ABSENT, (S1, ROLE_B): [_NONE]})
    t.add(P(9), "User", cs.READER, js.sub_scope(S1))
    t.add(P(1), "User", cs.CONTRIBUTOR, js.sub_scope(S1))
    for i in range(n):
        _hold(t, P(1 + i % 2), (ROLE_A, ROLE_B)[i % 2], js.sub_scope(S1, f"rg-{i}"))
    run = cs.scan(monkeypatch, tmp_path, t)
    assert run.result["summary"]["total_assignments"] == n + 2, "judge: the tenant"
    _check(run, n)


TWO = ((S1, "judge-sub-one"), (S2, "judge-sub-two"))
ORDERS = {"s1_first": TWO, "s2_first": TWO[::-1]}


@pytest.mark.parametrize("second", ["absent", "none_block"])
def test_w2_a_duplicate_counts_once(monkeypatch, tmp_path, second) -> None:
    t = _tenant({(S1, ROLE_A): ABSENT, (S2, ROLE_A): NOT_USABLE[second]}, TWO)
    _hold(t, P(1), ROLE_A, MG, visible_in=[S1, S2])
    run = cs.scan(monkeypatch, tmp_path, t)
    assert run.result["summary"]["total_assignments"] == 1, "judge: the assignment is not a duplicate"
    _check(run, 1)


def test_w2_a_duplicate_and_other_assignments(monkeypatch, tmp_path) -> None:
    t = _tenant({(s, ROLE_A): ABSENT for s in (S1, S2)}, TWO)
    _hold(t, P(1), ROLE_A, MG, visible_in=[S1, S2])
    _hold(t, P(1), ROLE_A, js.sub_scope(S1))
    _hold(t, P(1), ROLE_A, js.sub_scope(S2))
    _check(cs.scan(monkeypatch, tmp_path, t), 3)


@pytest.mark.parametrize("order", list(ORDERS))
@pytest.mark.parametrize("bad", [S1, S2], ids=["s1_bad", "s2_bad"])
@pytest.mark.parametrize("name", ["absent", "permissions_none", "none_block"])
def test_w2_usable_in_one_subscription(monkeypatch, tmp_path, name, bad, order) -> None:
    t = _tenant({(bad, ROLE_A): NOT_USABLE[name]}, ORDERS[order])
    _hold(t, P(1), ROLE_A, MG, visible_in=[S1, S2])
    _check(cs.scan(monkeypatch, tmp_path / "one", t), 0)
    # The role B has no usable definition in the two subscriptions. Only it counts.
    t = _tenant({(bad, ROLE_A): NOT_USABLE[name], (S1, ROLE_B): ABSENT, (S2, ROLE_B): ABSENT}, ORDERS[order])
    _hold(t, P(1), ROLE_A, MG, visible_in=[S1, S2])
    _hold(t, P(2), ROLE_B, MG, visible_in=[S1, S2])
    _check(cs.scan(monkeypatch, tmp_path / "two", t), 1)


# ===========================================================================
# W4, W5. The places. Each notice alone, the two together, and none
# ===========================================================================

# (the number of W2, the read of the conditions failed)
STATES = {"none": (0, False), "role_only": (2, False), "condition_only": (0, True), "both": (2, True)}


def _state(name: str):
    n, unread = STATES[name]
    t = _tenant({(S1, ROLE_A): ABSENT} if n else None, fail={S1: "call"} if unread else None)
    _hold(t, P(1), ROLE_A)
    _hold(t, P(2), ROLE_A)
    t.add(P(3), "User", cs.OWNER, js.sub_scope(S1))
    return t, [x for x in (cs.NOTE if unread else None, note(n)) if x]


@pytest.mark.parametrize("state", list(STATES))
def test_w4_w5_result_and_report(monkeypatch, tmp_path, state) -> None:
    n, unread = STATES[state]
    run = cs.scan(monkeypatch, tmp_path, _state(state)[0])
    _check(run, n, "W4")
    for data in (run.result["summary"], run.report["metadata"]):
        assert data["condition_note"] == (cs.NOTE if unread else None), f"W5: {data}"


@pytest.mark.parametrize("quiet", [False, True], ids=["full", "quiet"])
@pytest.mark.parametrize("state", list(STATES))
def test_w4_terminal(monkeypatch, tmp_path, capsys, state, quiet) -> None:
    t, want = _state(state)
    cli = js.run_cli_fake(monkeypatch, tmp_path, capsys, t, cs.graph_for(t), argv=("--quiet",) if quiet else ())
    lines = cli.out.splitlines()
    (end,) = [i for i, x in enumerate(lines) if x.startswith("Report saved to ")]
    got = lines[lines.index(cs.RANKING_TEXT) + 1 : end]
    assert got == want, f"W4: the lines after the ranking text are {got}"
    assert (cli.out + cli.err).count(PART) == (1 if STATES[state][0] else 0), "W4: the terminal shows the notice in an other place too"


def _pdf_notes(monkeypatch, path: Path) -> list[str]:
    """The texts of the PDF between the ranking text and the text about equal ranks."""
    texts = js.pdf_texts(monkeypatch, path)
    got = texts[texts.index(cs.RANKING_TEXT) + 1 : texts.index(js.EQUAL_RANK_TEXT)]
    assert js.joined(texts).count(PART) == sum(PART in x for x in got), "W4: the PDF shows the notice in an other place too"
    return got


@pytest.mark.parametrize("state", list(STATES))
def test_w4_pdf(monkeypatch, tmp_path, state) -> None:
    t, want = _state(state)
    run = cs.scan(monkeypatch, tmp_path, t)
    got = _pdf_notes(monkeypatch, run.report_path)
    assert got == want, f"W4: the PDF: {got}"


def test_w4_pdf_of_a_saved_report_after_an_other_scan(monkeypatch, tmp_path) -> None:
    t, want = _state("role_only")
    first = cs.scan(monkeypatch, tmp_path / "first", t).report_path
    last = cs.scan(monkeypatch, tmp_path / "last", _state("none")[0]).report_path
    assert _pdf_notes(monkeypatch, first) == want, "W4: the PDF of the first report"
    assert _pdf_notes(monkeypatch, last) == [], "W4: the PDF of the last report"


@pytest.mark.parametrize("state", ["role_only", "both"])
def test_w4_pdf_of_an_older_report(monkeypatch, tmp_path, state) -> None:
    run = cs.scan(monkeypatch, tmp_path, _state(state)[0])
    run.report["metadata"].pop(KEY, None)
    run.report_path.write_text(json.dumps(run.report), encoding="utf-8")
    assert _pdf_notes(monkeypatch, run.report_path) == ([cs.NOTE] if state == "both" else []), "W4: the PDF of an older report"


def _below_the_first_10():
    """11 principals with full control, and then the holder of a role with no definition."""
    t = _tenant({(S1, ROLE_A): ABSENT})
    for i in range(1, 12):
        t.add(P(i), "User", cs.CONTRIBUTOR, js.sub_scope(S1))
    _hold(t, P(12), ROLE_A)
    return t


@pytest.mark.parametrize("quiet", [False, True], ids=["full", "quiet"])
def test_w4_a_holder_below_the_first_10_in_the_terminal(monkeypatch, tmp_path, capsys, quiet) -> None:
    t = _below_the_first_10()
    cli = js.run_cli_fake(monkeypatch, tmp_path, capsys, t, cs.graph_for(t), argv=("--quiet",) if quiet else ())
    assert P(12) not in cli.out and f"judge-{P(12)[-2:]}" not in cli.out, "judge: the terminal shows the holder"
    assert cli.out.splitlines().count(note(1)) == 1, f"W4: the terminal has no notice:\n{cli.out[-1500:]}"


def test_w4_a_holder_that_the_result_does_not_hold(monkeypatch, tmp_path) -> None:
    run = cs.scan(monkeypatch, tmp_path, _below_the_first_10(), top_n=10)
    assert P(12) not in [p["principal_id"] for p in run.result["principals"]], "judge: the result holds the principal"
    _check(run, 1, "W4")
    assert _pdf_notes(monkeypatch, run.report_path) == [note(1)], "W4: the PDF"


@pytest.mark.parametrize("state", list(STATES))
def test_w4_mcp(monkeypatch, tmp_path, state) -> None:
    (n, unread), (t, _) = STATES[state], _state(state)
    cs.seams(monkeypatch, tmp_path, t)
    full, _ = cs.mcp_tool("azure_rbac_analyze")
    most, _ = cs.mcp_tool("azure_rbac_most_access")
    for label, data, part in (("azure_rbac_analyze", full, full["summary"]), ("azure_rbac_most_access", most, most)):
        assert _get(part, label) == note(n), f"W4: {label}: {part[KEY]!r}"
        assert part["condition_note"] == (cs.NOTE if unread else None), f"W5: {label}"
        assert json.dumps(data).count(PART) == (1 if n else 0), f"W4: {label} has the text in an other place too"


def test_w4_mcp_with_a_short_list(monkeypatch, tmp_path) -> None:
    cs.seams(monkeypatch, tmp_path, _below_the_first_10())
    full, _ = cs.mcp_tool("azure_rbac_analyze", top_n=1)
    most, _ = cs.mcp_tool("azure_rbac_most_access", limit=1)
    assert len(full["principals"]) == len(most["principals"]) == 1
    assert (_get(full["summary"], "azure_rbac_analyze"), _get(most, "azure_rbac_most_access")) == (note(1), note(1))


# ---------------------------------------------------------------------------
# W4. The GUI
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("state", list(STATES))
def test_w4_gui_results(ctx, state) -> None:
    (n, unread), (t, _) = STATES[state], _state(state)
    api = c22.gui_api(ctx, t, cs.graph_for(t))
    gui._sub_list(api.list_subscriptions())
    assert api.start_scan([S1])["ok"] is True
    assert gui._wait(api)["state"] == "done", "judge: the scan did not end in done"
    summary = api.results()["summary"]
    assert _get(summary, "results()") == note(n), f"W4: {summary}"
    assert summary["condition_note"] == (cs.NOTE if unread else None), f"W5: {summary}"


def _tags() -> list[str]:
    """The tags of index.html, with no comments."""
    text = (c22.SRC / "gui" / "web" / "index.html").read_text(encoding="utf-8")
    return re.findall(r"<[^>]+>", re.sub(r"(?s)<!--.*?-->", "", text))


def test_w4_gui_element() -> None:
    tags = _tags()
    found = [i for i, x in enumerate(tags) if 'id="role-definition-note"' in x]
    assert len(found) == 1, f"W4: index.html has {len(found)} elements #role-definition-note"
    (first,) = [i for i, x in enumerate(tags) if 'id="condition-note"' in x]
    role, condition = tags[found[0]], tags[first]
    classes = [sorted(re.search(r'class="([^"]*)"', x).group(1).split()) if "class=" in x else [] for x in (role, condition)]
    assert classes[0] == classes[1], f"W4: the classes are {classes[0]}, not {classes[1]}"
    assert re.search(r"\shidden\b", role), f"W4: the element is not hidden at the start: {role}"
    # The start tag and the end tag of #condition-note, and then the new element.
    assert found[0] == first + 2, "W4: the element is not directly after #condition-note"


def _page(tmp_path, query: str, steps: list | None = None) -> dict:
    """Run the page. page._run_page fails when the page sets HTML (textContent, W4)."""
    out = page._run_page(tmp_path, "?fast=1" + query, page.TO_STEP5 + [page._snap("five")] + (steps or []))
    page._no_timeouts(out)
    return out["snaps"]


def _item(snap: dict) -> dict:
    item = snap["cr24"]["role"]
    assert item is not None, "W4: the page has no element #role-definition-note"
    return item


@pytest.mark.parametrize("unread", [False, True], ids=["alone", "with_condition_note"])
def test_w4_gui_page_shows_the_notice(tmp_path, unread) -> None:
    snap = _page(tmp_path, "&roles=unread" + ("&conditions=unread" if unread else ""))["five"]
    assert _item(snap) == {"text": note(3), "visible": True}, f"W4: {snap['cr24']}"
    assert snap["cr24"]["condition"] == {"text": cs.NOTE if unread else "", "visible": unread}, f"W5: {snap['cr24']}"
    text = cs.one_line(snap["page_text"])
    assert text.count(note(3)) == 1, "W4: the page text"
    assert not unread or f"{cs.NOTE} {note(3)}" in text, "W4: the notice is not directly after the notice about conditions"


@pytest.mark.parametrize("query", ["", "&roles=absent", "&conditions=unread"], ids=["null", "no_key", "condition_only"])
def test_w4_gui_page_hides_the_element(tmp_path, query) -> None:
    snap = _page(tmp_path, query)["five"]
    assert _item(snap) == {"text": "", "visible": False}, f"W3: {snap['cr24']}"
    assert PART not in snap["page_text"] and "undefined" not in snap["page_text"]
    unread = "conditions" in query
    assert snap["cr24"]["condition"] == {"text": cs.NOTE if unread else "", "visible": unread}, f"W5: {snap['cr24']}"


def test_w4_gui_page_hides_the_element_after_a_new_scan(tmp_path) -> None:
    again = [
        page._click(page.BACK),
        page._wait_current("Scan"),
        {"do": "user_click", "id": "scan"},
        page._settle(300),
        page._click(page.CONTINUE),
        {"do": "wait_for", "calls": {"start_scan": 2}, "timeout": 8000, "label": "second scan"},
        page._wait_current("Insight"),
        page._settle(500),
        page._snap("second"),
    ]
    snaps = _page(tmp_path, "&roles=first", again)
    assert _item(snaps["five"]) == {"text": note(3), "visible": True}, f"W4: {snaps['five']['cr24']}"
    assert _item(snaps["second"]) == {"text": "", "visible": False}, f"W3: {snaps['second']['cr24']}"


# ===========================================================================
# W6. Nothing else changes
# ===========================================================================


def _mixed():
    """Two subscriptions, and each kind of definition. P(5) is a deleted principal."""
    t = _tenant({(S1, ROLE_A): ABSENT, (S2, ROLE_A): ABSENT, (S1, ROLE_B): ABSENT}, TWO)
    t.add(P(1), "User", cs.OWNER, js.sub_scope(S1))
    t.add(P(2), "User", cs.CONTRIBUTOR, js.sub_scope(S1))
    _hold(t, P(3), ROLE_A, MG, visible_in=[S1, S2])
    t.add(P(4), "User", cs.READER, MG, visible_in=[S1, S2])
    t.add(P(5), "User", NAMES[ROLE_A], js.sub_scope(S2, "rg-a"), role_guid=ROLE_A)
    _hold(t, P(6), ROLE_B, MG, visible_in=[S1, S2])
    return t


def _mixed_graph(t):
    graph = cs.graph_for(t)
    return graph.everywhere(P(5), ("http", 404))


# The values from before CR-24: the ID, the rank, the tier, the role, the class.
MIXED = [
    (P(6), 1, "change_access", NAMES[ROLE_B], "privilege_escalation"),
    (P(1), 2, "change_access", cs.OWNER, "privilege_escalation"),
    (P(2), 3, "full_control", cs.CONTRIBUTOR, "resource_control_broad"),
    (P(3), 4, "other", "UNKNOWN_ROLE", "custom_or_unknown"),
    (P(5), 5, "other", "UNKNOWN_ROLE", "custom_or_unknown"),
    (P(4), 6, "read_only", cs.READER, "read_only"),
]
_PREVIEW, _DEFAULT, _LIST = (cs.PREVIEW, "definitions"), (None, "definitions"), (None, "assignments")


def test_w6_ranks_totals_and_orphans(monkeypatch, tmp_path) -> None:
    t = _mixed()
    run = js.run_fake(monkeypatch, tmp_path, t, _mixed_graph(t))
    for items, who, role in ((run.result["principals"], "principal_id", "role_name"), (run.report["principals"], "id", "role")):
        got = [(p[who], p["rank"], p["access_tier"], p["assignments"][0][role], p["assignments"][0]["classification"]) for p in items]
        assert got == MIXED, f"W6: {got}"
    summary, meta = run.result["summary"], run.report["metadata"]
    assert (summary["total_assignments"], summary["unique_roles_assigned"], summary["principals_found"]) == (6, 5, 6), summary
    assert (meta["total_assignments"], meta["unique_roles"], meta["principals_found"], meta["report_format"]) == (6, 5, 6, 2), meta
    for data in (run.result, run.report):
        (orphan,) = data["orphaned_assignments"]
        assert P(5) in json.dumps(orphan), f"W6: {orphan}"
    assert summary["condition_note"] is None, "W5: a role with no definition sets the notice about conditions"


def test_w6_the_notice_of_the_mixed_tenant(monkeypatch, tmp_path) -> None:
    t = _mixed()
    _check(js.run_fake(monkeypatch, tmp_path, t, _mixed_graph(t)), 2, "W1")


def test_w6_the_only_new_key(monkeypatch, tmp_path) -> None:
    """The other keys of the summary and of the metadata are the keys from before CR-24."""
    run = cs.scan(monkeypatch, tmp_path, _state("both")[0])
    assert set(run.result["summary"]) - {KEY} == {
        "subscriptions_analyzed", "subscriptions_skipped", "total_assignments", "unique_roles_assigned",
        "principals_found", "ai_enrichment", "condition_note", "signed_in_as",
    }, sorted(run.result["summary"])
    assert set(run.report["metadata"]) - {KEY} == {
        "generated_timestamp", "report_format", "subscriptions_analyzed", "subscriptions_skipped", "total_assignments",
        "unique_roles", "principals_found", "principals_shown", "unresolved_principal_count", "ranking", "condition_note",
        "tenant_id", "report_id",
    }, sorted(run.report["metadata"])


def test_w6_the_number_of_requests(monkeypatch, tmp_path) -> None:
    t = _mixed()
    graph = _mixed_graph(t)
    js.run_fake(monkeypatch, tmp_path, t, graph)
    # S1 and S2 do not have the role A. Thus ARRI also does the default read, as before CR-24.
    for sub in (S1, S2):
        got = [(version, what) for s, version, what in t.calls if s == sub]
        assert got == [_LIST, _PREVIEW, _DEFAULT], f"W6: the Azure requests of {sub}: {got}"
    # One request for each principal, and three for the deleted one.
    assert len(graph.requests) == 5 + 3, f"W6: {len(graph.requests)} Graph requests"


def test_w6_the_number_of_requests_with_all_definitions(monkeypatch, tmp_path) -> None:
    t = _state("none")[0]
    run = cs.scan(monkeypatch, tmp_path, t)
    assert [(v, what) for _, v, what in t.calls] == [_LIST, _PREVIEW], f"W6: {t.calls}"
    assert len(run.graph.requests) == 3


def test_w6_the_demo_has_no_notice(monkeypatch, tmp_path, capsys) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path / "api")
    assert PART not in json.dumps(run.result) + json.dumps(run.report)
    assert _pdf_notes(monkeypatch, run.report_path) == []
    cli = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    lines = cli.out.splitlines()
    assert lines[lines.index(cs.RANKING_TEXT) + 1].startswith("Report saved to "), "W6: the demo output has a new line"
    assert PART not in cli.out + cli.err


def test_w6_the_value_of_the_demo_is_none(monkeypatch, tmp_path) -> None:
    _check(js.run_demo_analysis(monkeypatch, tmp_path), 0, "W6")


# ===========================================================================
# W7. The README
# ===========================================================================

_NOTICE = r"\b(notice|warning)\b"


def _limit() -> str:
    return live._one(live._limits(), "W7", r"\bUNKNOWN_ROLE\b")


def test_w7_the_item_names_the_notice_and_its_number() -> None:
    live._says(live._sentences(_limit()), "W7", _NOTICE, r"\b(number|count)\b|\bhow many\b", r"\bassignments?\b")


@pytest.mark.parametrize(
    "place", [r"\b(terminal|command line|CLI)\b", r"\bGUI\b", r"\bPDF\b", r"\breport file\b", r"\bMCP\b"],
    ids=["terminal", "gui", "pdf", "report_file", "mcp"],
)
def test_w7_the_item_names_each_place(place) -> None:
    assert re.search(place, _limit(), re.I), f"W7: the item does not name {place}: {_limit()}"


def test_w7_the_item_keeps_its_other_facts() -> None:
    item = _limit()
    assert re.search(r"\btier other\b|\bother tier\b", item, re.I), f"W7: {item}"
    assert "Not classified: review the actions" in item, f"W7: {item}"
    assert re.search(r"\b(can|could|may)\b[^.]{0,30}\brank too low\b", item, re.I), f"W7: {item}"
    live._says(live._sentences(item), "W7", r"\blab\b", r"\b(occur|happen|see|seen|show|find|found)", no=True)


def test_w7_the_readme_does_not_say_that_the_notice_was_tested_live() -> None:
    about = re.compile(
        r"UNKNOWN_ROLE|\b(no|missing|absent|without an?|could not read the|cannot read the) (role )?definitions?\b", re.I
    )
    claim = re.compile(r"\b(tested|validated|verified|confirmed|checked)\b", re.I)
    parts = re.split(r"\n\s*\n|\n(?=\s*(?:[-*|#]|\d+\.)\s?)", c22.readme())
    bad = []
    for part in parts:
        text = live._plain(part)
        if not about.search(text):
            continue
        if text.startswith("- [x]"):
            bad.append(text)
        bad += [
            x for x in live._sentences(part)
            if claim.search(x) and not live.NEGATION.search(x) and not re.search(r"\bfake\b", x, re.I)
        ]
    assert not bad, f"W7: the README says that this was tested: {bad}"
