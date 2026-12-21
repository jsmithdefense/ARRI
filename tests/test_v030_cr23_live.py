"""
Judge tests for v0.3.0, CR-23: the fixes from the live test (P1 to P4, T1 to
T8). The judge wrote them from the contract, before the code.

No test calls Azure, Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- P1: a path that ends with a child type and no child name is not tested.
  The contract does not tell its result. Two slashes at the end are also not
  tested.
- P2 "each other form": the pins hold the values from before CR-23. A path
  with a provider and no type, or with a type and no name, stays
  "subscription".
- T1 to T7: the tests check facts, not sentences. One item of a list, one
  paragraph or one sentence must hold the facts that belong together.
- T7: the contract gives no text for the column "What it shows" of the ranks
  1, 10, 15 and 16. The tests do not examine that cell.
- T8: the tests pin the headings, the old boxes and the sentences that stay
  in the changed paragraphs. They do not pin all the other text: read the
  diff of the README for that.
- CR-25 moved the old text of the README to docs/REFERENCE.md. The tests read
  the facts there. A test that a text is not there reads the two files.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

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

from arri.scope_utils import classify_scope, extract_scope_display_name  # noqa: E402

cs, js, pid = c22.cs, c22.js, c22.pid
S1, S2 = c22.S1, c22.S2

SUB = js.sub_scope(S1)
MG = js.mg_scope("judge-mg")
# A resource of the subscription. It has no resource group.
PLAN = f"{SUB}/providers/Microsoft.Security/pricings/judge-plan"
DATE = "2026-12-19"


# ===========================================================================
# P1. A resource with no resource group
# ===========================================================================


@pytest.mark.parametrize(
    "scope",
    [
        PLAN,
        f"{SUB}/providers/Microsoft.Judge/things/x",
        f"{SUB}/providers/Microsoft.Judge/things/x/parts/y",
        f"{SUB}/providers/Microsoft.Judge/things/x/parts/y/bits/z",
        PLAN.upper(),
        PLAN.lower(),
        f"  {PLAN}\n",
        f"{PLAN}/",
        f" {PLAN.upper()}/ ",
        f"{SUB}/providers/Microsoft.Judge/things/x/parts/y/",
    ],
)
def test_p1_a_resource_with_no_resource_group(scope) -> None:
    assert classify_scope(scope) == "resource", f"P1: classify_scope({scope!r})"


# ===========================================================================
# P2. Each other result stays
# ===========================================================================


@pytest.mark.parametrize(
    ("scope", "expected"),
    [
        ("/", "root"),
        (" / ", "root"),
        (MG, "management_group"),
        (f"{MG}/", "management_group"),
        (MG.upper(), "management_group"),
        (SUB, "subscription"),
        (f"{SUB}/", "subscription"),
        (f" {SUB.upper()} ", "subscription"),
        (f"{SUB}/resourceGroups/rg-a", "resource_group"),
        (f"{SUB}/resourceGroups/rg-a/", "resource_group"),
        (f"{SUB}/RESOURCEGROUPS/RG-A", "resource_group"),
        (f"{SUB}/resourceGroups/providers", "resource_group"),
        (f"{SUB}/resourceGroups/rg-a/providers/Microsoft.KeyVault/vaults/kv-a", "resource"),
        (f"{SUB}/resourceGroups/rg-a/providers/Microsoft.KeyVault/vaults/kv-a/", "resource"),
        (f"{SUB}/resourceGroups/rg-a/providers/Microsoft.KeyVault/vaults/kv-a/secrets/s", "resource"),
        # The empty scope and the other forms.
        ("", "subscription"),
        (None, "subscription"),
        ("   ", "subscription"),
        ("judge-text", "subscription"),
        ("/subscriptions", "subscription"),
        (f"{SUB}/resourceGroups", "subscription"),
        (f"{SUB}/things/x", "subscription"),
        (f"{SUB}/providers", "subscription"),
        (f"{SUB}/providers/Microsoft.Judge", "subscription"),
        (f"{SUB}/providers/Microsoft.Judge/things", "subscription"),
        (f"{SUB}/providers/Microsoft.Judge/things/", "subscription"),
        ("/providers/Microsoft.Judge/things/x", "subscription"),
        (f"{MG}/providers/Microsoft.Judge/things/x", "subscription"),
    ],
)
def test_p2_each_other_scope_keeps_its_result(scope, expected) -> None:
    assert classify_scope(scope) == expected, f"P2: classify_scope({scope!r})"


# ===========================================================================
# P3. The effect on the output
# ===========================================================================

P_SUB, P_RG, P_RES = c22.P(1), c22.P(2), c22.P(3)


def _tenant():
    """One Owner on the subscription, on a resource group and on the resource."""
    t = cs.CondTenant([(S1, "judge-sub-one")])
    t.add(P_RES, "User", "Owner", PLAN)
    t.add(P_RG, "User", "Owner", js.sub_scope(S1, "rg-a"))
    t.add(P_SUB, "User", "Owner", SUB)
    return t


WANT = [
    (P_SUB, "change_access", "subscription", 1),
    (P_RG, "change_access", "resource_group", 2),
    (P_RES, "change_access", "resource", 3),
]


def _owners(source: dict, sub: str = S1) -> tuple:
    (item,) = [s for s in source["subscriptions"] if s["id"] == sub]
    return item["owner_count"], [f["flag"] for f in item["owner_flags"]]


def test_p3_rank_and_breadth_in_the_result_and_in_the_report(monkeypatch, tmp_path) -> None:
    run = cs.scan(monkeypatch, tmp_path, _tenant())
    for label, items, key in (("result", run.result["principals"], "principal_id"), ("report", run.report["principals"], "id")):
        got = [(p[key], p["access_tier"], p["breadth"], p["rank"]) for p in items]
        assert got == WANT, f"P3: the {label}: {got}"
    assert cs.first_assignment(run, P_RES)["scope_type"] == "resource"
    assert run.principal(P_RES)["access_summary"] == "Owner at resource scope"


def test_p3_owner_count_and_single_owner(monkeypatch, tmp_path) -> None:
    run = cs.scan(monkeypatch, tmp_path, _tenant())
    for source in (run.result, run.report):
        assert _owners(source) == (1, ["single_owner"]), f"P3: {source['subscriptions']}"
        # The other columns still count each assignment.
        (item,) = source["subscriptions"]
        assert (item["assignment_count"], item["principal_count"], item["change_access_principals"]) == (3, 3, 3), item


@pytest.mark.parametrize(
    ("on_sub", "on_resource", "want"),
    [(0, 1, (0, [])), (0, 4, (0, [])), (2, 2, (2, [])), (3, 1, (3, [])), (4, 1, (4, ["too_many_owners"]))],
)
def test_p3_the_owner_flags_do_not_change(monkeypatch, tmp_path, on_sub, on_resource, want) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one")])
    for i in range(1, on_sub + on_resource + 1):
        t.add(c22.P(i), "User", "Owner", SUB if i <= on_sub else f"{PLAN}-{i}")
    run = cs.scan(monkeypatch, tmp_path, t)
    assert _owners(run.result) == want and _owners(run.report) == want, f"P3: {run.result['subscriptions']}"


def test_p3_the_same_rank_as_a_resource_in_a_resource_group(monkeypatch, tmp_path) -> None:
    t = _tenant()
    other = c22.P(4)
    t.add(other, "User", "Owner", js.sub_scope(S1, "rg-a", "Microsoft.KeyVault/vaults/kv-a"))
    run = cs.scan(monkeypatch, tmp_path, t)
    got = {p: (run.principal(p)["breadth"], run.principal(p)["rank"]) for p in (P_RES, other)}
    assert got == {P_RES: ("resource", 3), other: ("resource", 3)}, f"P3: {got}"


def test_p3_a_wider_scope_of_the_same_principal_stays_the_breadth(monkeypatch, tmp_path) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one")])
    t.add(P_RES, "User", "Owner", PLAN)
    t.add(P_RES, "User", "Owner", js.sub_scope(S1, "rg-a"))
    p = cs.scan(monkeypatch, tmp_path, t).principal(P_RES)
    assert (p["breadth"], p["spread"]) == ("resource_group", 1), f"P3: {p}"


def test_p3_the_cli(monkeypatch, tmp_path, capsys) -> None:
    t = _tenant()
    cli = js.run_cli_fake(monkeypatch, tmp_path, capsys, t, cs.graph_for(t))
    names = {p: f"judge-{p[-2:]}" for p in (P_SUB, P_RG, P_RES)}
    lines = [x for x in cli.out.splitlines() if re.match(r"Rank \d+ \|", x)]
    got = [(int(x.split()[1]), x.split("|")[1].strip()) for x in lines]
    assert got == [(1, names[P_SUB]), (2, names[P_RG]), (3, names[P_RES])], f"P3: the CLI: {lines}"
    assert "Owner at resource scope" in lines[2], f"P3: the CLI: {lines[2]}"
    (row,) = [x for x in cli.out.splitlines() if x.startswith("judge-sub-one") and re.search(r"\s{2,}\d", x)]
    # Assignments, principals, change access, full control, owners.
    assert re.split(r"\s{2,}", row.strip())[1:6] == ["3", "3", "3", "0", "1"], f"P3: the CLI row is {row!r}"
    assert "single owner" in row.lower(), f"P3: the CLI row has no flag: {row!r}"
    assert _owners(cli.report()) == (1, ["single_owner"])


def test_p3_the_mcp_result(monkeypatch, tmp_path) -> None:
    cs.seams(monkeypatch, tmp_path, _tenant())
    data, _ = cs.mcp_tool("azure_rbac_analyze")
    got = [(p["principal_id"], p["access_tier"], p["breadth"], p["rank"]) for p in data["principals"]]
    assert got == WANT, f"P3: the MCP result: {got}"
    assert _owners(data) == (1, ["single_owner"]), f"P3: the MCP result: {data['subscriptions']}"


# ===========================================================================
# P4. The display name
# ===========================================================================


def _good_name(name: object, label: str) -> None:
    text = str(name or "").strip()
    assert text, f"P4: {label}: the display name is empty"
    assert text.lower() not in ("subscription", "judge-sub-one", S1, SUB.lower()), f"P4: {label}: the name {text!r} is the subscription"


def test_p4_the_display_name_of_the_function() -> None:
    for scope in (PLAN, f"{PLAN}/", PLAN.upper()):
        _good_name(extract_scope_display_name(scope, "resource"), scope)


def test_p4_the_display_name_in_the_output(monkeypatch, tmp_path) -> None:
    run = cs.scan(monkeypatch, tmp_path, _tenant())
    for label, p in (("result", run.principal(P_RES)), ("report", run.rp(P_RES))):
        (a,) = p["assignments"]
        _good_name(a["scope_display_name"], label)


# ===========================================================================
# The README: helpers
# ===========================================================================

NEGATION = re.compile(r"\b(not|no|never|without|cannot|nor|neither)\b", re.I)


def _plain(text: str) -> str:
    """One line with no link targets and no marks for bold or code."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    return c22.flat(re.sub(r"\*\*|`", "", text))


def _section(title: str, level: int = 2) -> str:
    """The text below a heading, up to the next heading of that level or above."""
    m = re.search(rf"(?ms)^#{{{level}}} {re.escape(title)}\n(.*?)(?=^#{{1,{level}}} |\Z)", c22.reference())
    assert m, f"docs/REFERENCE.md has no section {'#' * level} {title}"
    return m.group(1)


def _items(text: str) -> list[str]:
    """The items of the lists of a text."""
    return [_plain(x) for x in re.findall(r"(?ms)^- (.*?)(?=^- |^\s*\n|\Z)", text)]


def _sentences(text: str) -> list[str]:
    return [x for x in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"(])", _plain(text)) if x]


def _has(text: str, patterns: tuple) -> bool:
    return all(re.search(p, text, re.I) for p in patterns)


def _one(parts: list[str], label: str, *patterns: str) -> str:
    """Give the one part that has each pattern."""
    hits = [x for x in parts if _has(x, patterns)]
    assert len(hits) == 1, f"{label}: {len(hits)} parts of docs/REFERENCE.md have all of {patterns}"
    return hits[0]


def _says(parts: list[str], label: str, *patterns: str, no: bool = False) -> None:
    """A part has each pattern. With no=True, it also has a negation, else it has none."""
    hits = [x for x in parts if _has(x, patterns)]
    assert hits, f"{label}: no sentence has all of {patterns}"
    good = [x for x in hits if bool(NEGATION.search(x)) is no]
    assert good, f"{label}: the sentence says the opposite: {hits}"


# ===========================================================================
# T1. The opening paragraph
# ===========================================================================

_DIRECT = re.compile(r"\bassign\w*\b[^.:]{0,40}\bdirect(ly)?\b|\bdirect(ly)?[ -]assign", re.I)


def _opening() -> list[str]:
    (text,) = [p for p in c22.reference().split("\n\n") if p.startswith("ARRI reads the role assignments")]
    return _sentences(text)


def test_t1_the_ranking_sentence_says_assigned_directly() -> None:
    (text,) = [x for x in _opening() if re.search(r"\branks the principals\b", x)]
    # Only the part that tells what the rank uses, before the list of the tiers.
    part = re.split(r"\bfirst the principals\b", text[text.index("ranks the principals"):])[0]
    assert re.search(r"\baccess\b", part) and _DIRECT.search(part), f"T1: {part}"
    assert not NEGATION.search(part), f"T1: {part}"


def test_t1_the_result_sentence_says_assigned_directly() -> None:
    (text,) = [x for x in _opening() if re.search(r"\branked list\b", x)]
    assert re.search(r"\bmost\b.*\baccess\b", text) and _DIRECT.search(text), f"T1: {text}"
    assert not NEGATION.search(text), f"T1: {text}"


# ===========================================================================
# T2 to T5. Known limits
# ===========================================================================


def _limits() -> list[str]:
    return _items(_section("Known limits", 3))


def test_t2_the_preview_read_was_tested_in_one_small_lab() -> None:
    item = _one(_limits(), "T2", re.escape(cs.PREVIEW))
    assert not re.search(r"not tested|never tested|untested", item, re.I), f"T2: {item}"
    _says(_sentences(item), "T2", r"\btested\b", r"\bone small lab\b")
    assert re.search(r"\bWhat is validated\b", item), f"T2: the item does not refer to 'What is validated': {item}"


def test_t2_the_item_keeps_its_other_facts() -> None:
    item = _one(_limits(), "T2", re.escape(cs.PREVIEW))
    assert "The tests use fake clients for this read." in item, f"T2: {item}"
    assert "a role that a condition limits can then rank too high" in item, f"T2: {item}"


def test_t3_the_portal_did_not_count_the_role() -> None:
    (text,) = [p for p in _section("Conditions in the ranking", 3).split("\n\n") if p.startswith("Microsoft also calls a role")]
    _says(
        _sentences(text), "T3", r"\blab\b", r"Privileged administrator roles", r"\bportal\b",
        r"Key Vault Data Access Administrator", r"\bcount", no=True,
    )


def test_t3_the_paragraph_keeps_its_other_facts() -> None:
    (text,) = [_plain(p) for p in _section("Conditions in the ranking", 3).split("\n\n") if p.startswith("Microsoft also calls a role")]
    assert "because only the actions of the role decide that" in text, f"T3: {text}"
    assert "ARRI puts the limited tier lower by its own choice." in text, f"T3: {text}"


_OTHER_TYPE = r"\b(devices?|foreign groups?)\b"


def test_t4_the_types_that_arri_looks_up() -> None:
    item = _one(_limits(), "T4", _OTHER_TYPE)
    sentences = _sentences(item)
    _says(sentences, "T4", r"\bonly\b", r"\busers\b", r"\bgroups\b", r"\bservice principals\b", r"\bmanaged identities\b", r"\bGraph\b")
    assert any(_has(x, (_OTHER_TYPE, r"could not check")) for x in sentences), f"T4: {item}"
    # The "not" of "Could not check" is not the negation of this fact.
    _says([re.sub(r"(?i)could not check", "", x) for x in sentences], "T4", r"\borphan", no=True)


def test_t4_an_agent_identity_is_not_a_type_that_arri_skips() -> None:
    """
    An agent identity is a service principal, so ARRI looks it up. The README
    does not need to name it. A sentence that names it must tell that fact.
    """
    parts = [x for doc in c22.both_docs().values() for x in re.split(r"\n\s*\n|\n(?=\s*(?:[-*|#]|\d+\.)\s?)", doc)]
    skipped = re.compile(rf"could not check|\bother types?\b|\bskip|{_OTHER_TYPE}", re.I)
    bad = [
        x
        for part in parts
        for x in _sentences(part)
        if re.search(r"\bagent[ -]identit", x, re.I)
        and (not re.search(r"\bservice principals?\b", x, re.I) or skipped.search(x) or NEGATION.search(x))
    ]
    assert not bad, f"T4: the README or docs/REFERENCE.md names an agent identity as a type that ARRI skips: {bad}"


def test_t5_a_role_with_no_definition() -> None:
    item = _one(_limits(), "T5", r"\bUNKNOWN_ROLE\b")
    sentences = _sentences(item)
    assert re.search(r"\bdefinition\b", item, re.I), f"T5: {item}"
    assert re.search(r"\btier other\b|\bother tier\b", item, re.I), f"T5: {item}"
    # The assignment has a text.
    assert "Not classified: review the actions" in item, f"T5: the item does not give the text of the assignment: {item}"
    assert re.search(r"\b(can|could|may)\b[^.]{0,30}\brank too low\b", item, re.I), f"T5: {item}"
    # CR-24 W7: ARRI now prints a notice. tests/test_v030_cr24_role_note.py reads its sentence.
    assert not re.search(r"\b(no|not|without)\b[^.]{0,40}\b(notice|warning)\b", item, re.I), f"T5: {item}"
    _says(sentences, "T5", r"\blab\b", r"\b(occur|happen|see|seen|show|find|found)", no=True)


# ===========================================================================
# T6. What is validated
# ===========================================================================


def _boxes(mark: str) -> list[str]:
    return [x[4:] for x in _items(_section("What is validated")) if x.startswith(f"[{mark}] ")]


def test_t6_the_two_lab_items_have_a_tick() -> None:
    rank = _one(_boxes("x"), "T6", r"\branking\b", r"\borphan list\b")
    cond = _one(_boxes("x"), "T6", r"\bconditions?\b", r"\bpreview\b")
    assert rank != cond, f"T6: the two lab items are one item: {rank}"
    for item in (rank, cond):
        assert re.search(r"\bone small lab\b", item, re.I) and DATE in item, f"T6: {item}"
    # CR-26 adds the Reader-only scan, and CR-32 adds the member count of a group:
    # 5 old items, 2 lab items, 1 Reader-only item and 1 member count item.
    assert len(_boxes("x")) == 9, f"T6: 9 items have a tick (5 old, 2 lab, 1 Reader-only, 1 member count), not {len(_boxes('x'))}"


def test_t6_the_two_lab_items_have_no_open_box() -> None:
    old = [x for x in _boxes(" ") if _has(x, (r"\branking\b", r"\borphan list\b")) or _has(x, (r"\bconditions\b", r"\bpreview\b"))]
    assert not old, f"T6: {old}"


def test_t6_the_new_open_items() -> None:
    boxes = _boxes(" ")
    for label, patterns in {
        "management-group and root inheritance": (r"\bmanagement[- ]groups?\b", r"\broot\b", r"\binherit", r"\blive\b"),
        "more than one subscription": (r"\b(more than one subscription|(several|multiple|two or more) subscriptions)\b", r"\blive\b"),
        # CR-26 moved "only the Reader role" to the ticked list. test_v030_cr26_reader_docs.py checks it (C2, C3).
        "the GUI and the PDF": (r"\bGUI\b", r"\bPDF\b", r"\brow by row\b|\beach row\b", r"\blive\b"),
    }.items():
        assert any(_has(x, patterns) for x in boxes), f"T6: no open item for {label}"


# ===========================================================================
# T7. The lab result
# ===========================================================================

LAB = f"Lab result ({DATE})"


def _lab() -> str:
    return _section(LAB, 3)


def _lab_sentences() -> list[str]:
    """The sentences outside the table."""
    text = "\n".join("" if x.lstrip().startswith("|") else x for x in _lab().splitlines())
    return [s for part in re.split(r"\n\s*\n|\n(?=- )", text) for s in _sentences(re.sub(r"^\s*- ", "", part))]


def test_t7_the_place_of_the_section() -> None:
    body = _section("What is validated")
    assert body.count(f"### {LAB}\n") == 1, f"T7: 'What is validated' has no subsection ### {LAB}"
    after = body.split(f"### {LAB}\n")[1]
    assert not re.search(r"(?m)^#|^- \[[ x]\]", after), "T7: the subsection is not at the end of 'What is validated'"


def test_t7_the_size_of_the_lab() -> None:
    text = " ".join(_lab_sentences())
    for label, pattern in {
        "one subscription": r"\b(one|1|a single) subscription\b",
        "a test tenant": r"\btest tenant\b",
        "18 role assignments": r"\b18 (role )?assignments\b",
        "16 principals": r"\b16 principals\b",
    }.items():
        assert re.search(pattern, text, re.I), f"T7: the lab result does not name {label}"


def test_t7_the_expected_results_came_before_the_scan() -> None:
    parts = _lab_sentences()
    _says(parts, "T7", r"\bexpected\b", r"\b(written|wrote|recorded)\b", r"\bbefore\b", r"\bscan\b")
    _says(parts, "T7", r"\bportal\b", r"\b(list|tab)\b", r"\b(written|recorded|saved)\b", r"\bbefore\b", r"\bscan\b")
    assert not re.search(r"\bafter the scan\b", " ".join(parts), re.I), "T7: after the scan"


def test_t7_all_matched() -> None:
    for count in (r"\b18\b.{0,20}\bassignments\b", r"\b16\b.{0,20}\bprincipals\b"):
        _says(_lab_sentences(), "T7", count, r"\b(all|each|every)\b", r"\bmatch")
    part = re.findall(r"\b(\d+) (?:out )?of (?:the )?(18|16)\b", " ".join(_lab_sentences()))
    assert all(some == total for some, total in part), f"T7: not all matched: {part}"


def test_t7_the_orphan_list() -> None:
    parts = _lab_sentences()
    _says([re.sub(r"(?i)\bno other\b|\bnot? any other\b", "other", x) for x in parts], "T7", r"\b(3|three)\b.{0,20}\bdeleted\b", r"\borphan list\b")
    assert any(re.search(r"\bno other\b|\bonly\b", x, re.I) and re.search(r"\borphan|\blist\b|\bdeleted\b", x, re.I) for x in parts), (
        "T7: the lab result does not say that no other principal was in the orphan list"
    )


def test_t7_the_limits_of_the_result() -> None:
    parts = _lab_sentences()
    known = (r"\bexpected\b", r"\b(wrote|written|made)\b", r"\bknowledge\b", r"\bcode\b")
    assert any(_has(x, known) for x in parts), "T7: the result does not say that the expected results were written with knowledge of the code"
    text = " ".join(parts)
    assert not re.search(r"\b(not|never|without)\b[^.]{0,15}\bknowledge\b[^.]{0,30}\bcode\b", text, re.I), "T7: the expected results were written with no knowledge of the code"
    assert re.search(r"\b(not|no)\b[^.]{0,20}\bindependent\b", text, re.I), "T7: the result does not say that it is not independent"
    _says(parts, "T7", r"\blab\b", r"\bcorrect\b", r"\b(each|every|all|any|other)\b[^.]{0,10}\btenants?\b", no=True)


def test_t7_the_code_changed_after_the_lab_scan() -> None:
    parts = _lab_sentences()
    # The facts are in one sentence. "cannot read" is part of the fact, so the test does not look for a negation here.
    merge = (r"\bafter\b", r"\bscan\b", r"\bseveral subscriptions\b", r"\bchanged\b")
    notice = (r"\bafter\b", r"\bscan\b", r"\bnotice\b", r"\brole definitions?\b", r"\bcannot read\b")
    assert any(_has(x, merge) for x in parts), "T7: the result does not say that the code for several subscriptions changed after the scan"
    assert any(_has(x, notice) for x in parts), "T7: the result does not say that the notice for unreadable role definitions came after the scan"
    _says(parts, "T7", r"\b18\b", r"\bassignments\b", r"\bscanned again\b", r"\bcode\b", no=True)


def test_t7_the_result_does_not_name_an_ai_agent() -> None:
    text = " ".join(_lab_sentences())
    assert not re.search(r"\bAI\b|\bagents?\b|\bClaude\b|\bLLM\b|\bmodel\b", text, re.I), "T7: the lab result names an AI agent"


# The rank, the number of principals, and the facts of each row.
ROWS = {
    1: (3, r"\bOwner\b", r"\bsubscription\b", r"\buser\b", r"\bgroup\b", r"\bdeleted user\b"),
    4: (1, r"\bOwner\b", r"\b(two|2) resource groups\b", r"\bmore scopes\b.*\bhigher\b"),
    5: (
        4, r"\b(two|2) custom roles\b", r"\bwrite role assignments\b", r"Role Based Access Control Administrator",
        r"\ball except\b", r"\blist\b", r"\bcustom role\b", r"\b(not|no)\b.{0,20}\b(lower|change)\b.{0,20}\brank\b",
    ),
    9: (1, r"\bContributor\b", r"\bsubscription\b", r"\btier\b.{0,30}\bbefore\b.{0,20}\bscope\b"),
    10: (2, r"\bContributor\b", r"\bresource group\b", r"\bdeleted group\b", r"\bdeleted managed identity\b"),
    12: (
        2, r"Role Based Access Control Administrator", r"\b(two|2) backup roles\b", r"Key Vault Data Access Administrator",
        r"\blimit", r"\bcondition\b",
    ),
    14: (
        1, r"\bReader\b", r"\bsubscription\b", r"Key Vault Secrets User", r"\bresource group\b",
        r"\bbest tier\b", r"\bnot\b.{0,20}\bwidest scope\b",
    ),
    15: (1, r"\bReader\b", r"\bresource group\b"),
    16: (1, r"\bReader\b", r"\b(one|a single) resource\b(?! group)", r"\bmanaged identity\b"),
}
_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4}


def _table() -> list[list[str]]:
    lines = [x.strip() for x in _lab().splitlines() if x.strip().startswith("|")]
    return [[_plain(c) for c in x.strip("|").split("|")] for x in lines]


def test_t7_the_table_has_one_row_for_each_rank() -> None:
    head, line, *rows = _table()
    assert [c.lower() for c in head] == ["rank", "access in the lab", "what it shows"], f"T7: {head}"
    assert all(re.fullmatch(r":?-+:?", c) for c in line), f"T7: {line}"
    assert all(len(r) == 3 for r in rows), f"T7: {rows}"
    ranks = [int(re.match(r"\d+", r[0]).group()) for r in rows if re.match(r"\d+", r[0])]
    assert ranks == list(ROWS) and len(rows) == len(ROWS), f"T7: the ranks are {ranks}"


@pytest.mark.parametrize("rank", list(ROWS))
def test_t7_the_row_of_a_rank(rank) -> None:
    count, *patterns = ROWS[rank]
    rows = [r for r in _table() if re.match(rf"{rank}\b", r[0])]
    assert len(rows) == 1, f"T7: rank {rank} has {len(rows)} rows"
    text = " | ".join(rows[0])
    missing = [p for p in patterns if not re.search(p, text, re.I)]
    assert not missing, f"T7: the row of rank {rank} does not have {missing}: {text}"
    said = re.findall(r"\b(\d+|one|two|three|four) principals?\b", text, re.I)
    numbers = [_WORDS.get(x.lower()) or int(x) for x in said]
    assert numbers == [count] or (count == 1 and not numbers), f"T7: rank {rank} has {count} principals, not {numbers}: {text}"


# ===========================================================================
# T8. No other claim and no other change
# ===========================================================================

_NOT_TESTED = re.compile(r"\bGUI\b|\bPDF\b|\bAI (step|model|text|insight)\b|\bPIM\b|\bmanagement[- ]groups?\b|\blarge tenants?\b", re.I)


def test_t8_no_claim_that_the_lab_tested_more() -> None:
    bad = []
    for part in [x for doc in c22.both_docs().values() for x in re.split(r"\n\s*\n|\n(?=\s*(?:[-*|#]|\d+\.)\s?)", doc)]:
        if part.lstrip().startswith("- [ ]"):
            continue
        for x in _sentences(part):
            if re.search(r"\blab\b", x, re.I) and _NOT_TESTED.search(x) and not NEGATION.search(x):
                bad.append(x)
    if f"### {LAB}\n" in c22.reference():
        bad += [x for x in _lab_sentences() if _NOT_TESTED.search(x) and not NEGATION.search(x)]
        bad += [" | ".join(r) for r in _table() if _NOT_TESTED.search(" ".join(r))]
    assert not bad, f"T8: the README or docs/REFERENCE.md claims a lab test of more: {bad}"


def test_t8_the_old_boxes_stay() -> None:
    done, todo = _boxes("x"), _boxes(" ")
    for text in (
        "The test suite passes on macOS.",
        "CI installs ARRI with pipx on a clean runner",
        "A live sign-in and two scans on macOS against a test tenant (2026-12-14).",
        "A local model run with Ollama on the demo tenant (2026-12-14).",
        "arri-mcp as its own process",
    ):
        assert sum(x.startswith(text) for x in done) == 1, f"T8: the item {text!r} with a tick"
    for text in (
        "Sign-in on Windows and on a Linux desktop",
        "A hosted AI endpoint on this version",
        "The API key store of the GUI on a real system",
        "The accuracy of the AI text",
        "A comparison of models",
        "Large tenants",
    ):
        assert sum(x.startswith(text) for x in todo) == 1, f"T8: the open item {text!r}"


def test_t8_the_headings_stay() -> None:
    text = re.sub(r"(?ms)^```.*?^```", "", c22.reference())
    heads = [x for x in re.findall(r"(?m)^#+ .*$", text) if LAB not in x]
    # CR-25: the text has a new title, and the License section stays in the README.
    # CR-31: the section about the access cleanup check is new.
    assert heads == [
        "# ARRI reference",
        "## Install",
        "## Quick start",
        "## Desktop GUI",
        "### Summarize with AI",
        "## What ARRI needs access to",
        "## What a scan prints",
        "## Access cleanup check",
        "### The five states",
        "### Two columns to read with the state",
        "### Access for the check",
        "### Limits of the check",
        "## AI model (optional)",
        "## MCP server",
        "## How ARRI ranks",
        "### Conditions in the ranking",
        "### Known limits",
        "### See an orphan in your lab",
        "## Breaking change in v0.3.0",
        "## Potential additions",
        "## What is validated",
    ], f"T8: {heads}"


def test_t8_the_readme_has_no_private_data() -> None:
    for name, text in c22.both_docs().items():
        guids = re.findall(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", text, re.I)
        bad = [g for g in guids if not g.startswith("00000000-0000-0000-0000-0000000000") and g.lower() not in js.builtin_roles()]
        assert not bad, f"{name}: {len(bad)} IDs are not placeholders"
        found = re.findall(r"/Users/|/home/|onmicrosoft\.com|[\w.+-]+@[\w-]+\.\w+", text)
        assert not found, f"{name}: private data: {found}"
