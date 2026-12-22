"""
Judge tests for CR-31: the terminal output of `arri cleanup` (rules F1 to F4,
F9, F10, and the terminal part of F8).

Each test runs the command on a simulated tenant. No test calls Azure or
Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- F1: a line break of the terminal in a text is permitted. The tests compare
  the texts with one space between the words.
- F1: the table has one line for each kind of item. The line starts with the
  kind and has five numbers, also 0. The order of the columns is free.
- F1: a part shows an item by its name (name or principal ID), its role and
  its scope text, in one or more lines.
- F2: an item with "could not confirm" that only the second scan has counts in
  X, not in U.
- F1, F2: the texts about a restore are in tests/test_v040_cr31_restorable.py.
- F9: the sign-in line of v0.3.0 is the line that starts with "Signed in as".
- F10: a name of the tenant is not a text of ARRI.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
import unicodedata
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
pid, flat = cx.pid, cx.flat
S1, S2, S3 = cx.S1, cx.S2, cx.S3
WORDS = re.compile(r"\b(unused|recommend\w*|should)\b", re.I)


def _s3_fails(live) -> None:
    live.azure.fail[S3] = ("assignments", cx.azure_error(403, "AuthorizationFailed"))


@pytest.fixture
def story(monkeypatch, tmp_path, capsys):
    """The fixed cleanup. The second scan could not read S3."""
    run = model.check(monkeypatch, tmp_path, capsys, *model.story(), change=_s3_fails)
    assert run.code == 0, f"A4: exit code {run.code}: {run.err}"
    return run


def test_the_story_has_each_state(story) -> None:
    rows = {(r["item"], r["principal_id"][-2:], (r["assignment_id"] or r["group_id"])[-2:]): r for r in story.rows()}
    want = {
        ("user", "11", ""): cx.GONE, ("Azure role", "11", "84"): cx.STILL, ("Azure role", "12", "81"): cx.HELD,
        ("Azure role", "13", "82"): cx.GONE, ("Entra role", "12", "86"): cx.GONE, ("group member", "14", "31"): cx.GONE,
        ("Azure role", "12", "85"): cx.UNSURE, ("app identity", "22", ""): cx.NEW, ("Azure role", "31", "80"): cx.STILL,
    }
    assert {k: rows[k]["state"] for k in want} == want
    assert rows[("Azure role", "13", "82")]["other_roles_held"] == f"{cx.CONTRIB} at subscription judge-sub-two"


# ===========================================================================
# F1. The order
# ===========================================================================


def _at(text: str, part: str, start: int = 0) -> int:
    at = text.find(part, start)
    assert at >= 0, f"F1: {part!r} is not in the output after position {start}:\n{text}"
    return at


def test_f1_the_order_of_the_output(story) -> None:
    text = flat(story.out)
    at = _at(text, "2026-12-20 09:00")
    _at(text, "judge-user"), _at(text, "UTC")
    second = story.scans()[0]["metadata"]
    _at(text, second["started_at"][:10])
    at = _at(text, cx.NOT_READ, at)
    at = _at(text, "HTTP 403 AuthorizationFailed", at)
    at = _at(text, "app identity", at)
    at = _at(text, "First scan: ", at)
    at = _at(text, "Only in the second scan: ", at)
    at = _at(text, "Of the 4 that are gone, ", at)
    # The four parts: each one by an item that is only there.
    at = _at(text, "Still held: Owner through the group judge-group-31 at subscription judge-sub-one", at)
    at = _at(text, cx.PRINCIPAL_GONE, at)
    at = _at(text, cx.SECOND_NOT_FULL + "HTTP 403 AuthorizationFailed", at)
    at = _at(text, "resource group rg-a in subscription judge-sub-two", at)
    for note in cx.FIXED_NOTES:
        at = _at(text, note, at)
    paths = [str(p) for p in story.files()]
    assert len(paths) == 2
    joined = story.out.replace("\n", "")
    ends = [_at(joined, p) for p in paths]
    assert min(ends) > _at(joined, cx.FIXED_NOTES[0][:40]), "F1: the paths come after the notes"
    assert text.endswith(cx.PROTECT), f"F9: the last line is {story.out.splitlines()[-1]!r}"


def test_f1_the_two_accounts(monkeypatch, tmp_path, capsys, story) -> None:
    assert cx.OTHER_ACCOUNT not in flat(story.out)
    run = model.check(monkeypatch, tmp_path / "b", capsys, *model.story(), credential=cx.Credential(username="judge-other"))
    text = flat(run.out)
    assert cx.OTHER_ACCOUNT in text and "judge-user" in text and "judge-other" in text


def test_f1_the_table(story) -> None:
    rows = story.rows()
    lines = story.out.splitlines()
    for item in cx.ITEMS:
        want = sorted(sum(r["item"] == item and r["state"] == s for r in rows) for s in cx.STATES)
        hits = [
            x for x in lines
            if x.strip(" |│").lower().startswith(item.lower())
            and sorted(int(n) for n in re.findall(r"(?<![\w-])\d+(?![\w-])", x)) == want
        ]
        assert len(hits) == 1, f"F1: no line of the table for {item} with the counts {want}"


@pytest.mark.parametrize("which", ["first", "second"])
def test_f1_each_list_that_is_not_complete(monkeypatch, tmp_path, capsys, which) -> None:
    first, now = model.story()

    def before(doc):
        if which == "first":
            for entry, reason in (
                (doc["lists"]["users"], "HTTP 501 judgeOne"), (doc["lists"]["azure_role_assignments"][S2], "HTTP 501 judgeTwo"),
                (doc["lists"]["group_members"][cx.G1], cx.NO_COUNT),
            ):
                entry.update(complete=False, reason=reason)

    def change(live):
        if which == "second":
            live.wire.on("/v1.0/users", cx.fail(501, "judgeOne"))
            live.azure.fail[S2] = ("assignments", cx.azure_error(501, "judgeTwo"))
            live.wire.on(f"/v1.0/groups/{cx.G1}/transitiveMembers/$count", cx.fail(501))

    run = model.check(monkeypatch, tmp_path, capsys, first, now, before=before, change=change)
    text = flat(run.out)
    head = text[_at(text, cx.NOT_READ) : _at(text, "First scan: ", _at(text, cx.NOT_READ))]
    for part in ("HTTP 501 judgeOne", "HTTP 501 judgeTwo", cx.NO_COUNT, "judge-sub-two", "judge-group-31"):
        assert part in head, f"F1: {part!r} is not in the list of the lists that are not complete: {head}"


def _many(monkeypatch, tmp_path, capsys, number: int):
    """Each part has `number` items."""
    first, now = model.story()
    bulk = [pid(f"{0x40 + i:02x}") for i in range(number)]
    for t in (first, now):
        for i, u in enumerate(bulk):
            t.users[u] = f"judge-bulk-{i:02d}"
            t.add("Azure role", u, cx.READER, cx.sub(S1), pid(f"{0xA0 + i:02x}"))
    for u in bulk:
        now.delete(u)

    def before(doc):
        rows = [(f"{0xC0 + i:02x}", cx.U2, "User", cx.OWNER, cx.rg(f"rg-held-{i:02d}"), [S1]) for i in range(number)]
        rows += [(f"{0xC0 + i:02x}", cx.U2, "User", cx.OWNER, cx.rg(f"rg-doubt-{i:02d}", S3), [S3]) for i in range(1, number)]
        # The story has one item in some parts already. One item stays: the
        # anchor assignment at S3 is in doubt too.
        doc["azure_role_assignments"] = [
            r for r in doc["azure_role_assignments"] if r["id"][-2:] not in ("81", "82", "84", "85")
        ]
        doc["entra_role_assignments"] = [r for r in doc["entra_role_assignments"] if r["id"][-2:] != "86"]
        doc["group_members"] = [r for r in doc["group_members"] if r["member_id"] != pid("14")]
        doc["users"] = [r for r in doc["users"] if r["id"] != cx.U1]
        model.extra(doc, rows)

    now.assignments = [a for a in now.assignments if a.id[-2:] != "84"]
    return model.check(monkeypatch, tmp_path, capsys, first, now, before=before, change=_s3_fails)


@pytest.mark.parametrize("number, more", [(20, 0), (23, 3)])
def test_f1_at_most_20_items_in_each_part(monkeypatch, tmp_path, capsys, number, more) -> None:
    run = _many(monkeypatch, tmp_path, capsys, number)
    rows = run.rows()
    count = {s: sum(r["state"] == s and r["item"] != "list" for r in rows) for s in cx.STATES}
    assert (count[cx.HELD], count[cx.UNSURE], count[cx.GONE]) == (number, number, number), f"judge: {count}"
    text = flat(run.out)
    assert text.count("more are in the CSV file.") == (4 if more else 0), "F1: the rest of each part"
    assert text.count(f"{more} more are in the CSV file.") == (4 if more else 0)
    assert len(set(re.findall(r"rg-held-\d\d", text))) == 20
    assert len(set(re.findall(r"rg-doubt-\d\d", text))) == 19, "F1, F7: the anchor comes first"
    # The deleted users are in two parts: the assignment that stays, and the user.
    assert len(re.findall(r"judge-bulk-\d\d(?!@)", text)) >= 40 and len(set(re.findall(r"judge-bulk-\d\d", text))) == 20


# ===========================================================================
# F2. The summary
# ===========================================================================


def _summary(rows) -> str:
    from arri.cleanup_compare import summary_lines

    lines = summary_lines(rows)
    assert isinstance(lines, list) and all(isinstance(x, str) for x in lines)
    return flat("\n".join(lines))


def test_f2_the_exact_sentences() -> None:
    """Two gone rows with an other role (one is "not known"), and one without."""
    b, a = cx.pair(lambda s: (s.azure("71", cx.U1, role=cx.READER), s.azure("73", cx.G1, "Group", cx.MONITOR),
                              s.group(cx.G1, complete=False, reason=cx.HIDDEN)))
    gone = b.azure("72", cx.U1), b.azure("74", cx.U2), b.azure("75", cx.U2, scope=cx.sub(S2))
    b.azure("76", cx.U1, role=cx.READER, scope=cx.rg())
    x = b.azure("77", cx.U3)
    a.user(cx.U3)
    a.entra("judge-new", cx.U3)
    b.broke("entra_role_assignments")
    r = cx.compare(b, a, cx.FakeLookup(a).set("Azure role", x, "unclear", "HTTP 403"))
    assert [r.azure(g).other_roles_held for g in gone] == [f"{cx.READER} at subscription judge-sub-one", cx.NOT_KNOWN, ""]
    s = r.states()
    assert (s[cx.GONE], s[cx.HELD], s[cx.NEW], s[cx.UNSURE]) == (3, 1, 1, 2), f"judge: {s}"
    still = s[cx.STILL]
    assert _summary(r.rows) == (
        f"First scan: {3 + 1 + still + 1} items. Gone: 3 (for 0 of these, a restore is possible or not known). "
        "Gone, but the same access is still held another way: 1. "
        f"Still there: {still}. Could not confirm: 1. "
        "Only in the second scan: 1 new, 1 could not be confirmed. "
        "Of the 3 that are gone, 2 have, or can have, another role in the same place."
    )


def test_f2_the_summary_is_in_the_output(story) -> None:
    rows = [r for r in story.rows() if r["item"] != "list"]
    n = {s: sum(r["state"] == s for r in rows) for s in cx.STATES}
    text = flat(story.out)
    total = len(rows) - n[cx.NEW]
    back = sum(r["state"] == cx.GONE and bool(r["restorable_until"]) for r in rows)
    assert (
        f"First scan: {total} items. Gone: {n[cx.GONE]} (for {back} of these, a restore is possible or not known). "
        f"Gone, but the same access is still held another way: {n[cx.HELD]}. "
        f"Still there: {n[cx.STILL]}. Could not confirm: {n[cx.UNSURE]}."
    ) in text, "F2: a list that ARRI did not read is not an item"
    assert "Only in the second scan: 1 new, 0 could not be confirmed." in text
    assert "Of the 4 that are gone, 1 have, or can have, another role in the same place." in text


# ===========================================================================
# F3. Scan
# ===========================================================================


def _scan(monkeypatch, tmp_path, capsys, live=None, **kwargs):
    live = live or model.Live(model.story()[0])
    return cx.run_cli(monkeypatch, tmp_path, capsys, ["cleanup", "scan"], wire=live.wire, azure=live.azure, subs=model.SUBS, **kwargs)


def test_f3_f9_the_output_of_a_scan(monkeypatch, tmp_path, capsys) -> None:
    run = _scan(monkeypatch, tmp_path, capsys)
    assert run.code == 0
    text = flat(run.out)
    assert cx.NOT_READ in text, "F3"
    (path,) = run.files()
    assert str(path) in run.out.replace("\n", ""), "A1: the path of the file"
    assert text.endswith(cx.PROTECT), "F9"


# ===========================================================================
# F8, F9, F10. Safe text
# ===========================================================================

ODD = "judge\x1b[31mred\nline\ttab\x07\x7f\x9b2J" + "".join(map(chr, cx.ODD_CHARS)) + "z"
SAFE = "judge?[31mred?line?tab???2J" + "?" * len(cx.ODD_CHARS) + "z"


def test_f8_no_control_character_in_the_terminal(monkeypatch, tmp_path, capsys) -> None:
    first, now = model.story()
    for t in (first, now):
        t.groups[cx.G1] = ODD + "-group"
        t.users.update({u: ODD + u[-2:] for u in t.users})

    def before(doc):
        for s, entry in doc["lists"]["azure_role_assignments"].items():
            entry["name"] = ODD + "-sub"

    run = model.check(monkeypatch, tmp_path, capsys, first, now, before=before, change=_s3_fails)
    assert run.code == 0
    bad = {c for c in run.all if c != "\n" and (unicodedata.category(c) == "Cc" or ord(c) in cx.ODD_CHARS)}
    assert not bad, f"F8: control characters in the terminal: {bad}"
    text = flat(run.out)
    for part in (SAFE + "11", SAFE + "-group", SAFE + "-sub"):
        assert part in text, f"F8: {part!r} is not in the output"
    assert SAFE + "11" in {r["name"] for r in run.rows()}, "F8: the CSV file has the same safe text"
    assert ODD + "12" in {u["name"] for u in run.scans()[0]["users"]}, "F9: the scan file keeps the real value"


@pytest.mark.parametrize("encoding", ["ascii", "cp1252"])
@pytest.mark.parametrize("command", ["check", "scan"])
def test_m9_f8_a_terminal_that_cannot_show_a_character(monkeypatch, tmp_path, capsys, command, encoding) -> None:
    """M9: print() stops with an error then. The name shows with "?", and the files keep it."""
    first, now = model.story()
    real, shown = "judge-\u4e2d\u6587-", "judge-??-"
    for t in (first, now):
        t.groups[cx.G1] = real + "group"
        t.users.update({u: real + u[-2:] for u in t.users})
    subs = tuple((s, real + s[-2:]) for s, _ in model.SUBS)

    def before(doc):
        for s, name in subs:
            doc["lists"]["azure_role_assignments"][s]["name"] = name

    if command == "check":
        run = model.check(monkeypatch, tmp_path, capsys, first, now, before=before, change=_s3_fails, encoding=encoding)
    else:
        live = model.Live(first)
        _s3_fails(live)
        run = cx.run_cli(monkeypatch, tmp_path, capsys, ["cleanup", "scan"], wire=live.wire, azure=live.azure, subs=subs,
                         encoding=encoding)
    assert run.code == 0 and run.err == "", f"F8: {run.code} {run.err!r}"
    text = flat(run.out)
    assert text.endswith(cx.PROTECT) and shown + "03" in text, f"F8: {text[-400:]}"
    assert real + "12" in {u["name"] for u in run.scans()[0]["users"]}
    if command == "check":
        assert shown + "group" in text and shown + "11" in text
        assert real + "11" in {r["name"] for r in run.rows()}, "F8: the CSV file is UTF-8, thus it keeps the name"


def test_f9_the_tenant_id_does_not_show(monkeypatch, tmp_path, capsys) -> None:
    """The root management group has the ID of the tenant."""
    first, now = model.story()
    found = [S1, S2, S3]
    rows = [("c0", cx.U3, "User", cx.OWNER, cx.mg(cx.TENANT.upper()), found), ("c1", cx.U3, "User", cx.READER, cx.mg(cx.TENANT), found)]
    run = model.check(monkeypatch, tmp_path, capsys, first, now, before=lambda doc: model.extra(doc, rows))
    lines = [x for x in run.all.splitlines() if not x.startswith("Signed in as")]
    assert cx.TENANT not in "\n".join(lines).lower(), "F9: the tenant ID is in the output"
    assert "management group <tenant-id>" in flat(run.out)
    assert cx.mg(cx.TENANT) in {r["scope"] for r in run.rows()}, "F9: the CSV file keeps the real value"
    assert run.scans()[0]["metadata"]["tenant_id"] == cx.TENANT


def test_f10_the_words_that_are_not_permitted(monkeypatch, tmp_path, capsys, story) -> None:
    texts = [story.all, story.csv_path().read_text(encoding="utf-8-sig")]
    texts.append(_scan(monkeypatch, tmp_path / "s", capsys).all)
    for argv in (["cleanup", "--help"], ["cleanup", "scan", "--help"], ["cleanup", "check", "--help"], ["cleanup", "check"]):
        texts.append(cx.run_cli(monkeypatch, tmp_path / "h", capsys, argv).all)
    for text in texts:
        assert not WORDS.findall(text), f"F10: {WORDS.findall(text)}"


def test_f10_the_words_in_the_code() -> None:
    """The texts of the paths that no test runs. A docstring is not an output."""
    for name in cx.NEW_MODULES:
        path = cx.SRC / f"{name}.py"
        assert path.is_file(), f"H: src/arri/{name}.py is not there"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docs = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and ast.get_docstring(node) is not None:
                docs.add(id(node.body[0].value))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
                assert not WORDS.search(node.value), f"F10: {name}.py line {node.lineno}: {node.value!r}"


# ===========================================================================
# B13. The control group never shows
# ===========================================================================


@pytest.mark.parametrize("answer", ["group", "403"])
def test_n1_b13_the_control_is_not_in_the_output(monkeypatch, tmp_path, capsys, answer) -> None:
    first, now = model.story()
    for t in (first, now):
        t.assignments = [a for a in t.assignments if a.principal not in t.groups]

    def change(live) -> None:
        if answer == "403":
            live.wire.on("/v1.0/groups", cx.fail(403, "judgeNoGroups"))

    run = model.check(monkeypatch, tmp_path, capsys, first, now, change=change)
    assert run.code == 0, run.err
    sample = run.scans()[0]["metadata"]["sample_group"]
    assert sample == (cx.A_GROUP if answer == "group" else "")
    text = run.all + run.csv_path().read_text(encoding="utf-8-sig")
    assert cx.A_GROUP not in text and "judgeNoGroups" not in text and "sample" not in text.lower(), "B13"
