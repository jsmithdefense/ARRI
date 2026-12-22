"""
Judge tests for CR-31: the CSV file (rules F5 to F8).

No test calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- F5: the name of a "list" row has the text "first scan" or "second scan". The
  exact name of the contract is only for a subscription.
- F5: entra_role_names is a list too. Its row has the state "could not
  confirm", as each "list" row.
- F8: only the six characters of the contract at the start get a "'". A
  character that shows as "?" and that is at the start gets no "'", but a tab
  and a carriage return get it.
"""

from __future__ import annotations

import builtins
import csv
import importlib.util
import io
import os
import re
import stat
import sys
from datetime import datetime, timedelta, timezone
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

pid, S1, S2, U1, U2, G1 = cx.pid, cx.S1, cx.S2, cx.U1, cx.U2, cx.G1
posix_only = pytest.mark.skipif(os.name == "nt", reason="Windows has no mode 600")


@pytest.fixture
def folder(monkeypatch, tmp_path) -> Path:
    monkeypatch.chdir(tmp_path)
    return cx.js.clean_env(monkeypatch, tmp_path)


def _write(b, a, rows=None) -> Path:
    from arri.cleanup_compare import write_csv

    rows = cx.compare(b, a).rows if rows is None else rows
    return Path(write_csv(rows, b.doc(), a.doc()))


def _case():
    b, a = cx.pair(lambda s: (s.user(U1, "judge-one"), s.azure("61", U1)))
    b.user(U2, "judge-two"), b.azure("62", U2, scope=cx.rg("rg-a"))
    b.group(G1, "judge-group", [U1]), b.azure("63", G1, "Group", cx.READER)
    return b, a


# ===========================================================================
# F5. The file
# ===========================================================================


def test_f5_the_name_and_the_format(folder) -> None:
    path = _write(*_case())
    assert path.parent == folder and re.fullmatch(r"cleanup_check_\d{8}_\d{6}(_\d+)?\.csv", path.name), path
    data = path.read_bytes()
    assert data.startswith(b"\xef\xbb\xbf") and not data[3:].startswith(b"\xef\xbb\xbf"), "F5: UTF-8 with one BOM"
    assert data.endswith(b"\r\n") and b"\r\r\n" not in data and data.count(b"\n") == data.count(b"\r\n"), "F5: CRLF"
    text = data.decode("utf-8-sig")
    assert text.split("\r\n")[0] == ",".join(cx.COLUMNS), "F5: the columns and their order"


def test_f5_one_row_for_each_item_with_its_values(folder) -> None:
    b, a = _case()
    rows = cx.compare(b, a).rows
    got = cx.read_csv(_write(b, a, rows))
    items = [r for r in got if r["item"] != "list"]
    assert [{c: getattr(r, c) for c in cx.COLUMNS} for r in rows] == items, "F5, F7: the rows and their order"
    assert {r["item"] for r in got} <= {*cx.ITEMS, "list"}, "F6"
    assert {r["state"] for r in got} <= set(cx.STATES)
    gone = [r for r in items if r["state"] == cx.GONE]
    assert gone and all(r["checked_at"] == cx.CHECKED for r in gone)


@posix_only
@pytest.mark.parametrize("umask", [0o000, 0o022])
def test_f5_mode_600_from_the_start(monkeypatch, folder, umask) -> None:
    from arri import engine

    seen, real = [], engine.private_opener

    def opener(path, flags):
        handle = real(path, flags)
        seen.append((Path(path).name, stat.S_IMODE(os.fstat(handle).st_mode)))
        return handle

    b, a = _case()
    rows = cx.compare(b, a).rows
    cx.new_modules()
    cx.set_everywhere(monkeypatch, "private_opener", opener)
    before = os.umask(umask)
    try:
        path = _write(b, a, rows)
    finally:
        os.umask(before)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert (path.name, 0o600) in seen, "F5: the file does not come from engine.private_opener"


@pytest.mark.parametrize("tails, want", [(("",), "_1"), (("", "_1"), "_2")], ids=["_1", "_2"])
def test_f5_a_name_that_exists_stays(folder, tails, want) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    old = []
    for zone in (None, timezone.utc):
        start = datetime.now(zone)
        for s in range(-1, 30):
            stamp = (start + timedelta(seconds=s)).strftime("%Y%m%d_%H%M%S")
            for tail in tails:
                old.append(folder / f"cleanup_check_{stamp}{tail}.csv")
                old[-1].write_text("judge: an old file", encoding="utf-8")
    path = _write(*_case())
    assert path not in old and path.stem.endswith(want), path.name
    assert all(p.read_text(encoding="utf-8") == "judge: an old file" for p in old)


def test_f5_a_failed_write_leaves_no_file(monkeypatch, folder) -> None:
    b, a = _case()
    rows = cx.compare(b, a).rows
    real = builtins.open

    def broken(file, mode="r", *args, **kwargs):
        handle = real(file, mode, *args, **kwargs)
        if "cleanup_check_" not in str(file) or mode == "r":
            return handle

        class Full:
            """The disk is full after the first characters."""

            def write(self, *a):
                raise OSError(28, "judge: no space left")

            def __getattr__(self, name):
                return getattr(handle, name)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                handle.close()

        handle.write("state" if "b" not in mode else b"state")
        return Full()

    monkeypatch.setattr(builtins, "open", broken)
    monkeypatch.setattr(io, "open", broken)
    with pytest.raises(OSError):
        _write(b, a, rows)
    assert not list(folder.iterdir()), "F5: a part of a file stays"


# ===========================================================================
# F5. The rows for the lists
# ===========================================================================


def test_f5_a_row_for_each_list_that_is_not_complete(folder) -> None:
    b, a = _case()
    b.broke(S1, "HTTP 403 judgeOne"), b.broke("users", "HTTP 403 judgeTwo")
    a.broke(S2, "HTTP 403 judgeThree"), a.broke("entra_role_names", "HTTP 403 judgeFour")
    b.groups[cx.A_GROUP].update(complete=False, reason=cx.HIDDEN)
    rows = cx.read_csv(_write(b, a))
    lists = [r for r in rows if r["item"] == "list"]
    assert rows[-len(lists):] == lists and len(lists) == 6, f"F5, F7: {len(lists)} list rows at the end"
    assert {r["state"] for r in lists} == {cx.UNSURE}
    notes = {r["note"]: r["name"] for r in lists}
    assert notes["HTTP 403 judgeOne"] == "Azure roles of subscription judge-sub-one, first scan"
    assert notes["HTTP 403 judgeThree"] == "Azure roles of subscription judge-sub-two, second scan"
    assert "first scan" in notes["HTTP 403 judgeTwo"] and "second scan" in notes["HTTP 403 judgeFour"]
    assert "judge-anchor-group" in notes[cx.HIDDEN] and "first scan" in notes[cx.HIDDEN]
    assert notes[cx.NOT_READ] == "Not read by ARRI", "F5: the row of the F3 line"


def test_f5_the_f3_row_is_always_there(folder) -> None:
    b, a = cx.pair()
    lists = [r for r in cx.read_csv(_write(b, a)) if r["item"] == "list"]
    assert [(r["state"], r["name"], r["note"]) for r in lists] == [(cx.UNSURE, "Not read by ARRI", cx.NOT_READ)]


def test_f5_a_list_that_two_scans_did_not_read_has_two_rows(folder) -> None:
    b, a = cx.pair()
    b.broke(S1, "HTTP 403 judgeOne"), a.broke(S1, "HTTP 403 judgeOne")
    names = [r["name"] for r in cx.read_csv(_write(b, a)) if r["item"] == "list"]
    assert sorted(names)[:2] == [f"Azure roles of subscription judge-sub-one, {w} scan" for w in ("first", "second")]


# ===========================================================================
# F8. Safe text
# ===========================================================================


@pytest.mark.parametrize("start", ["=", "+", "-", "@", "\t", "\r"])
def test_f8_a_value_that_a_spreadsheet_can_run(folder, start) -> None:
    value = start + 'HYPERLINK("https://judge.invalid","x")'

    def both(s):
        s.user(U1, value)
        s.group(G1, value, [(U1, "User", value)])
        s.azure("61", G1, "Group")
        s.entra(start + "judge", U1)

    b, a = cx.pair(both)
    a.broke(S1, start + "judge-reason")
    path = _write(b, a)
    rows = cx.read_csv(path)
    for r in rows:
        for column, text in r.items():
            assert text[:1] not in ("=", "+", "-", "@", "\t", "\r"), f"F8: {column} = {text!r}"
    # Version 5: the "'" comes first, and then a tab shows as "?".
    want = "'" + cx.safe(value)
    user = [r for r in rows if r["item"] == "user" and r["principal_id"] == U1][0]
    assert user["name"] == want and user["account"] == want + "@judge.invalid"
    member = [r for r in rows if r["item"] == "group member" and r["group_id"] == G1][0]
    assert (member["name"], member["group"]) == (want, want)
    ids = [r["assignment_id"] for r in rows if r["item"] == "Entra role" and r["principal_id"] == U1]
    assert ids == ["'" + cx.safe(start) + "judge"]


SHOW_AS_MARK = [0, 7, 0x0A, 0x1B, 0x1F, 0x7F, 0x80, 0x85, 0x9F, *cx.ODD_CHARS]


def test_m9_f8_a_character_that_shows_as_a_question_mark(folder) -> None:
    """M9: a control character, a line separator or a change of the direction makes a different picture of the row."""
    ids = [pid(f"{0x40 + i:02x}") for i in range(len(SHOW_AS_MARK))]
    b, a = cx.pair(lambda s: [s.user(u, f"{chr(c)}judge{chr(c)}x") for u, c in zip(ids, SHOW_AS_MARK)])
    got = {r["principal_id"]: r["name"] for r in cx.read_csv(_write(b, a)) if r["item"] == "user"}
    bad = [(f"U+{c:04X}", got[u]) for u, c in zip(ids, SHOW_AS_MARK) if got[u] != "?judge?x"]
    assert not bad, f"F8: {bad}"


def test_m9_f8_each_column_of_each_row(folder) -> None:
    """M9: also the names of the groups and of the subscriptions, the scopes, the notes and the rows of the lists."""
    odd = "judge\x1b[2J\n\u202ex"

    def both(s):
        s.user(U1, odd)
        s.group(G1, odd, [(U1, "User", odd)])
        s.azure("61", G1, "Group", scope=cx.rg(odd))
        s.entra(odd, U1, scope="/" + odd)
        s.subs[S1] = odd

    b, a = cx.pair(both)
    b.azure("62", U1, scope=cx.rg(odd))
    a.broke(S2, odd)
    rows = cx.read_csv(_write(b, a))
    text = "".join(value for r in rows for value in r.values())
    assert cx.safe(text) == text, f"F8: {sorted({hex(ord(c)) for c in text if cx.safe(c) != c})}"
    assert sum(cx.safe(odd) in "".join(r.values()) for r in rows) >= 6, "judge: a weak case"


def test_f8_other_values_do_not_change(folder) -> None:
    names = [
        "judge = one", 'judge "two", three', " =judge", "\u00e4\u4e2d-judge", "'judge", "judge\u00a0\u2027\u202f\u2065",
        "\U0001f600 judge",
    ]
    ids = [pid(f"4{i}") for i in range(len(names))]
    b, a = cx.pair(lambda s: [s.user(u, n) for u, n in zip(ids, names)])
    path = _write(b, a)
    got = {r["principal_id"]: r["name"] for r in cx.read_csv(path) if r["item"] == "user"}
    assert [got[u] for u in ids] == names
    with open(path, encoding="utf-8-sig", newline="") as handle:
        assert {len(r) for r in csv.reader(handle)} == {len(cx.COLUMNS)}
