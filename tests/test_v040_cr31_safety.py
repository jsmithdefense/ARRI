"""
Judge tests for CR-31: ARRI only reads (rules B12, C3, C5, C6), and nothing
goes to an other place.

The fakes record each request. A request to an other host, an other method, or
a path of the B12 list makes each test of CR-31 fail, not only the tests here.
No test calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- B12: the rule is on the decoded address. The text can be in a comment of the
  code.
- C6: the sign-in line of v0.3.0 can have the account and the tenant ID, never
  a token.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import random
import re
import sys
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
pid = cx.pid

ALLOWED = [
    re.compile(p)
    for p in (
        r"/v1\.0/(users|servicePrincipals)(/[^/]+)?",
        r"/v1\.0/roleManagement/directory/roleAssignments(/[^/]+)?",
        r"/v1\.0/roleManagement/directory/roleDefinitions",
        r"/v1\.0/groups(/[^/]+(/transitiveMembers(/\$count)?)?)?",
        r"/v1\.0/directory/deletedItems/[^/]+",
    )
]


def _only_reads(live) -> None:
    cx.check_wire(live.wire)
    assert live.wire.requests and not live.wire.unknown, f"section B: {live.wire.unknown}"
    for req in live.wire.requests:
        assert (req.method, req.host) == ("GET", "graph.microsoft.com")
        assert any(p.fullmatch(req.path) for p in ALLOWED), f"sections B, E4: {req.path}"
    assert not live.azure.violations
    assert {op for _, op, _ in live.azure.calls} <= {"client", "definitions", "assignments", "get"}


def test_the_fakes_find_a_request_that_is_not_permitted(monkeypatch) -> None:
    """The check of the judge must operate: it finds each request of the B12 list."""
    import urllib.request

    bad = [
        ("GET", "https://judge-other.invalid/v1.0/users"), ("POST", cx.GRAPH + "/v1.0/$batch"), ("PATCH", cx.GRAPH + "/v1.0/users/x"),
        ("GET", f"{cx.GRAPH}/v1.0/groups/{cx.G1}/members"), ("GET", f"{cx.GRAPH}/v1.0/groups/{cx.G1}/members/$count"),
        ("GET", f"{cx.GRAPH}/v1.0/groups/{cx.G1}/members?$top=1"), ("GET", cx.GRAPH + "/v1.0/groups/x?%24expand=members"),
        ("GET", cx.GRAPH + "/beta/users"), ("GET", cx.GRAPH + "/v1.0/directoryRoles"),
    ]
    for method, url in bad:
        wire = cx.Wire()
        cx.install_wire(monkeypatch, wire)
        req = urllib.request.Request(url, method=method, headers={"Authorization": "Bearer x"})
        with pytest.raises(Exception):
            urllib.request.urlopen(req)
        with pytest.raises(AssertionError):
            cx.check_wire(wire)


@pytest.mark.parametrize("seed", range(12))
def test_b12_each_request_of_the_commands_is_a_read(monkeypatch, tmp_path, capsys, seed) -> None:
    rng = random.Random(f"judge-safety-{seed}")
    first = model.build(rng)
    now = model.cleanup(rng, first)
    model.hide_groups(rng, first, now)
    live = model.Live(first)
    run = cx.run_cli(monkeypatch, tmp_path / "a", capsys, ["cleanup", "scan"], wire=live.wire, azure=live.azure, subs=model.SUBS)
    assert run.code == 0
    _only_reads(live)
    path = run.files()[0]
    live = model.Live(now)
    run = cx.run_cli(monkeypatch, tmp_path / "b", capsys, ["cleanup", "check", str(path)], wire=live.wire, azure=live.azure)
    assert run.code == 0
    _only_reads(live)


def test_c5_c6_no_token_and_no_message_in_the_output(monkeypatch, tmp_path, capsys) -> None:
    """Each list and each lookup fails with a message of Microsoft. The message holds an ID."""
    first, now = model.story()

    def change(live) -> None:
        answer = live.wire.handler

        def handler(req):
            if "transitiveMembers" in req.path or req.path.count("/") > 2 and "roleDefinitions" not in req.path:
                return cx.fail(403, cx.MESSAGE)
            return answer(req)

        live.wire.handler = handler
        live.azure.fail[cx.S1] = ("later", cx.azure_error(403, cx.MESSAGE))
        for name, scope in (("82", cx.rg("rg-a", cx.S2)), ("81", cx.rg("rg-a"))):
            live.azure.get[cx.assignment_id(scope, pid(name)).lower()] = cx.azure_error(403, cx.MESSAGE)

    cred = cx.Credential()
    run = model.check(monkeypatch, tmp_path, capsys, first, now, change=change, credential=cred)
    assert run.code == 0 and cred.tokens
    texts = {"stdout": run.out, "stderr": run.err, **{p.name: p.read_text(encoding="utf-8-sig") for p in run.files()}}
    assert len(texts) == 4
    for name, text in texts.items():
        for part in (cx.MARK, cx.SECRET_ID, cx.TOKEN_PART, "Bearer "):
            assert part not in text, f"C5, C6: {part!r} is in {name}"
    assert "HTTP 403" in run.out and len(run.live.azure.gets()) >= 1


def test_c6_a_sign_in_error_shows_no_token(monkeypatch, tmp_path, capsys) -> None:
    from arri.signin import SignInError

    cred = cx.Credential(fail_after=3, error=SignInError("judge: the sign-in ended"))
    run = model.check(monkeypatch, tmp_path, capsys, *model.story(), credential=cred)
    assert run.code == 1 and cx.TOKEN_PART not in run.all


def test_l3_no_model_module_and_no_write_call_in_the_new_code() -> None:
    """A static check of the paths that no test runs."""
    verbs = {"POST", "PUT", "PATCH", "DELETE"}
    writes = re.compile(r"^(create|create_by_id|delete|delete_by_id|begin_\w+|update|validate|validate_by_id)$")
    for name in cx.NEW_MODULES:
        path = cx.SRC / f"{name}.py"
        assert path.is_file(), f"H: src/arri/{name}.py is not there"
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert node.value.upper() not in verbs, f"{name}.py line {node.lineno}: {node.value}"
            names = [a.name for a in node.names] if isinstance(node, (ast.Import, ast.ImportFrom)) else []
            source = (getattr(node, "module", "") or "") if isinstance(node, ast.ImportFrom) else ""
            for item in names + [source]:
                assert not re.search(r"llm|openai|enrich|mcp|webview|requests|httpx|subprocess|socket", item, re.I), (
                    f"{name}.py line {node.lineno} imports {item}"
                )
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and writes.match(node.func.attr):
                owner = ast.unparse(node.func.value)
                assert "role_assignments" not in owner and "client" not in owner.lower(), f"{name}.py line {node.lineno}"


def test_b12_the_fields_of_the_scan_file_hold_no_more_than_the_contract(monkeypatch, tmp_path, capsys) -> None:
    """Microsoft gives more fields than ARRI asks for. They do not go into the file."""
    live = model.Live(model.story()[0])
    real = live._row
    live._row = lambda oid: {**real(oid), "mail": "judge-extra@judge.invalid", "mobilePhone": "judge-extra"}
    run = cx.run_cli(monkeypatch, tmp_path, capsys, ["cleanup", "scan"], wire=live.wire, azure=live.azure, subs=model.SUBS)
    text = json.dumps(run.scans()[0])
    assert "judge-extra" not in text, "D5: a field that the contract does not have"
