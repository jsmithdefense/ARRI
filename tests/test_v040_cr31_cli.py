"""
Judge tests for CR-31: the command line (section A).

Each test runs `arri ...` in this process on a simulated tenant. No test calls
Azure or Microsoft Graph, and no test signs in.

How the judge reads the contract (judge choices, for the builder):
- A1: the question is the question of the v0.3.0 scan. An end of the input
  stops the command, as in v0.3.0.
- A2: the names of the subscriptions come from BEFORE.
- A4: a sign-in that ends during a scan or a lookup stops the command. The
  second scan file can stay. No CSV file is there.
- A4: the text of a sign-in error is the text of v0.3.0. It can have a message
  of the sign-in library.
- A4: a file that ARRI cannot write is an error with one line.
- M8: `arri` gives a traceback for some errors of the network during the
  sign-in. M8 asks for the same result as `arri`, and A4 for one line and no
  traceback. Until the lead decides, the two results are correct here.
- M8: an error of the network during a scan or a lookup can also be a list or
  an item that ARRI could not read.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace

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
pid, flat, S1, S2, S3 = cx.pid, cx.flat, cx.S1, cx.S2, cx.S3
# The requests of E4. A scan never sends them.
LOOKUP = re.compile(
    r"^/v1\.0/(users/|servicePrincipals/|directory/deletedItems/|roleManagement/directory/roleAssignments/)"
)


def scan(monkeypatch, tmp_path, capsys, live=None, **kwargs):
    live = live or model.Live(model.story()[0])
    run = cx.run_cli(
        monkeypatch, tmp_path, capsys, ["cleanup", "scan"], wire=live.wire, azure=live.azure,
        **{"subs": model.SUBS, **kwargs},
    )
    run.live = live
    return run


def check(monkeypatch, tmp_path, capsys, **kwargs):
    return model.check(monkeypatch, tmp_path, capsys, *model.story(), **kwargs)


# ===========================================================================
# A1. arri cleanup scan
# ===========================================================================


def test_a1_the_scan_command(monkeypatch, tmp_path, capsys) -> None:
    run = scan(monkeypatch, tmp_path, capsys)
    assert run.code == 0, run.err
    assert run.prompts == [cx.QUESTION], "A1: one question, the same as in v0.3.0"
    (path,) = run.files()
    assert path.name.startswith("cleanup_scan_") and str(path) in run.out
    (doc,) = run.scans()
    want = model.document(model.story()[0], doc["metadata"]["scan_id"])
    assert doc["metadata"]["scan_id"] == path.stem
    assert doc["lists"] == want["lists"]
    assert f"Signed in as judge-user (tenant {cx.TENANT})." in run.out
    assert not run.live.azure.gets() and not [p for p in run.live.wire.paths() if LOOKUP.match(p)], "A1: no lookup in a scan"


@pytest.mark.parametrize("answer, want", [("0", [S1, S2, S3]), ("", [S1, S2, S3]), ("2", [S2]), ("1,3", [S1, S3])])
def test_a1_the_subscriptions_of_the_answer(monkeypatch, tmp_path, capsys, answer, want) -> None:
    run = scan(monkeypatch, tmp_path, capsys, answer=answer)
    lists = run.scans()[0]["lists"]["azure_role_assignments"]
    assert sorted(lists) == want
    assert [lists[s]["name"] for s in want] == [cx.SUB_NAMES[s] for s in want]
    assert {s for s, *_ in run.live.azure.calls} == set(want), "A1: ARRI read a subscription that the user did not select"


def test_a1_no_answer(monkeypatch, tmp_path, capsys) -> None:
    run = scan(monkeypatch, tmp_path, capsys, answer=EOFError())
    assert run.code == 1 and run.error_line() and not run.files()


def test_a1_no_subscription(monkeypatch, tmp_path, capsys) -> None:
    run = scan(monkeypatch, tmp_path, capsys, subs=())
    assert run.code == 1 and "Traceback" not in run.all and not run.files() and not run.prompts


def test_a1_the_subscription_list_fails(monkeypatch, tmp_path, capsys) -> None:
    run = scan(monkeypatch, tmp_path, capsys, subs=cx.azure_error(403, "AuthorizationFailed"))
    assert run.code == 1 and run.error_line() and not run.files()


# ===========================================================================
# A2. arri cleanup check BEFORE
# ===========================================================================


def test_a2_the_check_command(monkeypatch, tmp_path, capsys) -> None:
    run = check(monkeypatch, tmp_path, capsys, subs=())
    assert run.code == 0, run.err
    assert run.prompts == [], "A2: no question"
    assert len(run.files()) == 2 and len(run.scans()) == 1
    after = run.scans()[0]
    now = model.document(model.story()[1], after["metadata"]["scan_id"])
    assert after["lists"] == now["lists"], "A2: the same lists, with the subscriptions of the first scan"
    rows = [r for r in run.rows() if r["item"] != "list"]
    want = model.expected(*model.story())
    got = {model.row_id(SimpleNamespace(**r)): r["state"] for r in rows}
    assert got == want and len(rows) == len(want)
    assert {r["first_scan"] for r in rows} == {cx.FIRST_ID}
    assert {r["second_scan"] for r in rows} == {after["metadata"]["scan_id"]}
    for path in run.files():
        assert str(path) in run.out
    assert json.loads(run.before_path.read_text(encoding="utf-8")) == run.before, "A2: ARRI changed the first scan file"


def test_a2_only_the_subscriptions_of_the_first_scan(monkeypatch, tmp_path, capsys) -> None:
    def before(doc):
        del doc["lists"]["azure_role_assignments"][S3]
        doc["azure_role_assignments"] = [r for r in doc["azure_role_assignments"] if r["found_in"] != [S3]]
        doc["lists"]["azure_role_assignments"][S1]["name"] = "judge-first-name"

    run = check(monkeypatch, tmp_path, capsys, before=before, subs=model.SUBS)
    lists = run.scans()[0]["lists"]["azure_role_assignments"]
    assert sorted(lists) == [S1, S2] and lists[S1]["name"] == "judge-first-name"
    assert S3 not in {s for s, *_ in run.live.azure.calls}


def test_a2_the_second_scan_file_is_there_before_the_first_lookup(monkeypatch, tmp_path, capsys) -> None:
    seen, order = [], []

    def files() -> list:
        folder = tmp_path / "reports"
        return [json.loads(p.read_text(encoding="utf-8")) for p in folder.glob("cleanup_scan_*.json")] if folder.is_dir() else []

    def graph(req) -> None:
        order.append("lookup" if LOOKUP.match(req.path) else "read")
        if order[-1] == "lookup":
            seen.append(files())

    def azure(op, arg) -> None:
        order.append("lookup" if op == "get" else "read")
        if op == "get":
            seen.append(files())

    def change(live) -> None:
        live.wire.hook, live.azure.hook = graph, azure

    run = check(monkeypatch, tmp_path, capsys, change=change)
    assert run.code == 0 and seen
    assert all(len(x) == 1 and x[0] == run.scans()[0] for x in seen), "A2: a lookup before the second scan file"
    first = order.index("lookup")
    assert order[:first].count("read") >= 10, "A2: a lookup before the end of the second scan"


# ===========================================================================
# A3, A5. The usage errors and the help
# ===========================================================================

USAGE = {
    "alone": ["cleanup"],
    "other": ["cleanup", "remove"],
    "no_file": ["cleanup", "check"],
    "two_files": ["cleanup", "check", "a.json", "b.json"],
    "demo_and_file": ["cleanup", "check", "--demo", "a.json"],
    "file_and_demo": ["cleanup", "check", "a.json", "--demo"],
    "old_demo_scan": ["--demo", "cleanup", "scan"],
    "old_demo_check": ["--demo", "cleanup", "check", "a.json"],
    "old_demo_twice": ["--demo", "cleanup", "check", "--demo"],
    "scan_demo": ["cleanup", "scan", "--demo"],
    "scan_file": ["cleanup", "scan", "a.json"],
    "compare": ["cleanup", "compare", "a.json", "b.json"],
}


@pytest.mark.parametrize("case", sorted(USAGE))
def test_a3_a5_usage_errors(monkeypatch, tmp_path, capsys, case) -> None:
    wire = cx.Wire()
    run = cx.run_cli(
        monkeypatch, tmp_path, capsys, USAGE[case], wire=wire, sign_in=AssertionError("judge: a sign-in after a usage error")
    )
    assert run.code == 2, f"A4: exit code {run.code} for arri {' '.join(USAGE[case])}"
    assert "usage" in run.err.lower() and "Traceback" not in run.err
    assert not wire.requests and not run.files() and not run.prompts


def test_a5_the_help(monkeypatch, tmp_path, capsys) -> None:
    run = cx.run_cli(monkeypatch, tmp_path, capsys, ["--help"])
    assert run.code == 0 and "{login,logout,gui,cleanup}" in run.out
    run = cx.run_cli(monkeypatch, tmp_path, capsys, ["cleanup", "--help"])
    assert run.code == 0 and re.search(r"\bscan\b", run.out) and re.search(r"\bcheck\b", run.out)
    run = cx.run_cli(monkeypatch, tmp_path, capsys, ["cleanup", "check", "--help"])
    assert run.code == 0 and "--demo" in run.out


# ===========================================================================
# A4. The exit codes
# ===========================================================================


def test_a4_a_list_that_fails_is_not_an_error(monkeypatch, tmp_path, capsys) -> None:
    def change(live) -> None:
        for path in ("/v1.0/users", "/v1.0/servicePrincipals", "/v1.0/roleManagement/directory/roleAssignments"):
            live.wire.on(path, cx.fail(403, "Authorization_RequestDenied"))
        for s in (S1, S2, S3):
            live.azure.fail[s] = ("assignments", cx.azure_error(403, "AuthorizationFailed"))

    run = check(monkeypatch, tmp_path, capsys, change=change)
    assert run.code == 0 and run.err == "", f"A4: {run.code} {run.err!r}"
    states = {r["state"] for r in run.rows()}
    assert cx.GONE not in states and cx.HELD not in states, "E3: a state 'gone' without one complete list"
    live = model.Live(model.story()[0])
    change(live)
    run = scan(monkeypatch, tmp_path / "s", capsys, live)
    assert run.code == 0 and len(run.files()) == 1


def _sign_in_errors() -> dict:
    from azure.core.exceptions import ClientAuthenticationError

    from arri.signin import SignInError

    return {"SignInError": SignInError("judge: the sign-in ended"), "Library": ClientAuthenticationError("judge: the sign-in ended")}


@pytest.mark.parametrize("kind", ["SignInError", "Library"])
@pytest.mark.parametrize("command", ["scan", "check"])
def test_a4_the_sign_in_fails(monkeypatch, tmp_path, capsys, command, kind) -> None:
    error = _sign_in_errors()[kind]
    run = (scan if command == "scan" else check)(monkeypatch, tmp_path, capsys, sign_in=error)
    assert run.code == 1 and "judge: the sign-in ended" in run.error_line()
    assert not run.live.wire.requests and not run.files()


@pytest.mark.parametrize("kind", ["SignInError", "Library"])
@pytest.mark.parametrize("after", [0, 1, 4])
@pytest.mark.parametrize("command", ["scan", "check"])
def test_a4_the_sign_in_ends_during_a_scan(monkeypatch, tmp_path, capsys, command, after, kind) -> None:
    """Not a list with an error: then each item is in doubt, and the user does not see why."""
    cred = cx.Credential(fail_after=after, error=_sign_in_errors()[kind])
    run = (scan if command == "scan" else check)(monkeypatch, tmp_path, capsys, credential=cred)
    assert run.code == 1 and "judge: the sign-in ended" in run.error_line(), f"A4: {run.code} {run.err!r}"
    assert not run.files(), f"A4: {run.files()}"


@pytest.mark.parametrize("kind", ["SignInError", "Library"])
@pytest.mark.parametrize("command", ["scan", "check"])
def test_a4_azure_refuses_the_sign_in_during_a_scan(monkeypatch, tmp_path, capsys, command, kind) -> None:
    live = model.Live(model.story()[0 if command == "scan" else 1])
    live.azure.fail[S2] = ("assignments", _sign_in_errors()[kind])
    if command == "scan":
        run = scan(monkeypatch, tmp_path, capsys, live)
    else:
        run = model.check(monkeypatch, tmp_path, capsys, model.story()[0], live)
    assert run.code == 1 and "judge: the sign-in ended" in run.error_line() and not run.files()


@pytest.mark.parametrize("kind", ["SignInError", "Library"])
@pytest.mark.parametrize("where", ["graph", "azure"])
def test_a4_the_sign_in_ends_during_a_lookup(monkeypatch, tmp_path, capsys, where, kind) -> None:
    error = _sign_in_errors()[kind]
    cred = cx.Credential()

    def graph(req) -> None:
        # The next request asks for a new token. That fails.
        cred.fail_after, cred.error = 0, error

    def change(live) -> None:
        if where == "azure":
            live.azure.get[cx.assignment_id(cx.rg("rg-a"), pid("81")).lower()] = error
        else:
            live.wire.hook = lambda req: graph(req) if LOOKUP.match(req.path) else None

    run = check(monkeypatch, tmp_path, capsys, change=change, credential=cred)
    assert run.code == 1 and "judge: the sign-in ended" in run.error_line(), f"A4: {run.code} {run.err!r}"
    assert not run.files("cleanup_check_"), "A4: a CSV file after a sign-in that ended"
    assert len(run.files("cleanup_scan_")) == 1, "A2: the second scan file is there"


@pytest.mark.parametrize("where", ["question", "scan_graph", "scan_azure", "lookup_graph", "lookup_azure", "wait"])
def test_a4_ctrl_c(monkeypatch, tmp_path, capsys, where) -> None:
    def stop(*args) -> None:
        raise KeyboardInterrupt

    live = model.Live(model.story()[1])
    if where == "question":
        run = scan(monkeypatch, tmp_path, capsys, live, answer=KeyboardInterrupt())
    else:
        if where == "scan_graph":
            live.wire.hook = lambda req: stop() if req.path.endswith("roleDefinitions") else None
        elif where == "scan_azure":
            live.azure.hook = lambda op, arg: stop() if op == "assignments" else None
        elif where == "lookup_graph":
            live.wire.hook = lambda req: stop() if LOOKUP.match(req.path) else None
        elif where == "lookup_azure":
            live.azure.hook = lambda op, arg: stop() if op == "get" else None
        else:
            live.wire.on("/v1.0/users", cx.fail(503))
            real = cx.install_wire

            def install(mp, wire):
                out = real(mp, wire)
                cx.set_everywhere(mp, "sleep", stop)
                mp.setattr("time.sleep", stop)
                return out

            monkeypatch.setattr(cx, "install_wire", install)
        run = model.check(monkeypatch, tmp_path, capsys, model.story()[0], live)
    assert run.code == 130, f"A4: exit code {run.code}"
    assert "Traceback" not in run.all and not run.files("cleanup_check_")
    assert len(run.files("cleanup_scan_")) == (1 if where.startswith("lookup") else 0)


@pytest.mark.parametrize("command", ["scan", "check"])
def test_a4_a_file_that_arri_cannot_write(monkeypatch, tmp_path, capsys, command) -> None:
    def full(path, flags):
        raise OSError(28, "judge: no space left")

    cx.new_modules()
    cx.set_everywhere(monkeypatch, "private_opener", full)
    run = (scan if command == "scan" else check)(monkeypatch, tmp_path, capsys)
    assert run.code == 1 and WRITE_ERROR in run.error_line() and not run.files()


# ===========================================================================
# M8. An error of the network is not an error of a file (A4)
# ===========================================================================

WRITE_ERROR = "ARRI could not write a file"


def _network_errors() -> dict:
    """requests gives an OSError. The Azure library gives an AzureError."""
    import requests
    from azure.core.exceptions import ServiceRequestError

    return {
        "requests": requests.exceptions.ConnectionError("judge: no network"),
        "socket": ConnectionResetError(54, "judge: no network"),
        "timeout": TimeoutError("judge: no network"),
        "library": ServiceRequestError("judge: no network"),
        **_sign_in_errors(),
    }


NETWORK = pytest.mark.parametrize("kind", ["requests", "socket", "timeout", "library"])
ERRORS = pytest.mark.parametrize("kind", ["requests", "socket", "timeout", "library", "SignInError", "Library"])


def _result(run, *args, **kwargs) -> tuple:
    """The exit code and the error text, or the type of the error that gives a traceback."""
    try:
        got = run(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001  (a traceback for the user)
        return ("traceback", type(exc).__name__)
    assert WRITE_ERROR not in got.all, f"M8: {got.err!r}"
    lines = [x for x in got.err.splitlines() if x.startswith("Error: ")]
    return (got.code, lines)


@ERRORS
@pytest.mark.parametrize("where", ["sign_in", "subs"])
@pytest.mark.parametrize("command", ["scan", "check"])
def test_m8_a4_the_same_result_as_the_command_arri(monkeypatch, tmp_path, capsys, command, where, kind) -> None:
    if (command, where) == ("check", "subs"):
        where = "sign_in"  # A2: check does not ask for the list of the subscriptions.
    kwargs = {where: _network_errors()[kind]}
    plain = _result(cx.run_cli, monkeypatch, tmp_path / "plain", capsys, [], **kwargs)
    got = _result(scan if command == "scan" else check, monkeypatch, tmp_path / "x", capsys, **kwargs)
    assert got[0] != 0, "M8: an error of the sign-in, and the exit code is 0"
    if plain[0] == "traceback":
        assert got == plain or (got[0] == 1 and len(got[1]) == 1), f"M8, A4: {got}"
    else:
        assert got == plain, f"M8: {got}, and `arri` gives {plain}"


@NETWORK
@pytest.mark.parametrize("where", ["scan", "check", "lookup"])
def test_m8_a4_an_error_of_the_network_later(monkeypatch, tmp_path, capsys, where, kind) -> None:
    """The sign-in library asks for a new token during a scan or a lookup."""
    cred = cx.Credential(fail_after=1, error=_network_errors()[kind])

    def later(live) -> None:
        cred.fail_after = None

        def stop(req) -> None:
            if LOOKUP.match(req.path):
                cred.fail_after = 0

        live.wire.hook = stop

    if where == "scan":
        got = _result(scan, monkeypatch, tmp_path, capsys, credential=cred)
    else:
        got = _result(check, monkeypatch, tmp_path, capsys, credential=cred, change=later if where == "lookup" else None)
    assert got[0] in ("traceback", 0, 1), got
    assert len(cred.token_requests) > 1, "judge: no request for a new token"


def test_a4_no_file_of_an_other_folder_changes(monkeypatch, tmp_path, capsys) -> None:
    """The two commands write only into the reports folder."""
    run = check(monkeypatch, tmp_path, capsys)
    assert run.code == 0 and len(run.files()) == 2
    others = {
        str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*") if p.is_file() and run.reports not in p.parents
    }
    assert others == {run.before_path.name}, f"D1, F5: other files: {others}"
    assert os.listdir(tmp_path / "work") == []
