"""
Judge tests for v0.3.1, CR-32: the member count of a group includes the
service principals (rules G1 to G10).

No test calls Azure, Microsoft Graph or a model. A fake HTTPS wire
(judge_support.WireGraph) runs under the real urllib. Thus a test sees the
method, the host, the path and the headers of each request, and not the name
of a constant. The tests of a full scan use a fake Graph that holds one count
for beta and one other count for v1.0.

How the judge reads the contract (judge choices, for the builder):
- G1: the test compares the raw path. The "$" of "$count" is not quoted. The
  request has no query and no body.
- G2: v1.0 has a good answer in each test, and beta fails. A result that is
  not None, or one count request to v1.0, is a failure. A redirect from beta
  to v1.0 on the same host is also a failure of beta.
- G3: the three lookups stay on v1.0, also when the first ones give 404.
- G4: "not 200" includes 202 and 206 with a number in the body. In these
  tests beta and v1.0 give the same bad answer, because G2 has its own tests.
  A 200 answer with "0" is a known count: it stays 0.
- G5: the waits are those of CR-17 J21. The redirect rule is CR-17 J20.
- G6: the wire records each request, also if ARRI hides the error.
- G7: one bullet of "Known limits" holds the four facts. The patterns accept
  different words for the same fact.
- G8: the item is open ("- [ ]"), and no done item makes the same claim.
- G9: a sentence of the README about the count does not say that apps are
  missing from the count, or that the count is too low.
- G10: the same scan with a different count gives the same ranks, tiers and
  fields.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import re
import sys
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

_TESTS = Path(__file__).resolve().parent


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


js = _load("_arri_judge_cr17_support", _TESTS / "fixtures" / "cr17" / "judge_support.py")
cr16 = _load("_arri_judge_cr17_cr16_pages", _TESTS / "test_v020_cr16.py")

from arri import main as main_mod  # noqa: E402

pid = js.pid
P = pid("21")
S1 = pid("01")
U1 = pid("31")
G1 = pid("32")
SP1 = pid("33")

BETA = f"/beta/groups/{P}/members/$count"
V1 = f"/v1.0/groups/{P}/members/$count"
UNKNOWN_TEXT = "unknown direct members"
_NUMBER_TEXT = re.compile(r"\b\d+ direct members")

text = js.WireGraph.text
status = js.WireGraph.status


class _Wire(js.WireGraph):
    """A WireGraph. An answer can also be an exception: a network error."""

    def answer(self, host: str, path: str) -> tuple[int, dict, bytes]:
        item = super().answer(host, path)
        if isinstance(item, BaseException):
            raise item
        return item


def _both(*answers: Any) -> _Wire:
    """Beta and v1.0 give the same answers. The version is not the subject."""
    return _Wire().on(BETA, *answers).on(V1, *answers)


def _count(monkeypatch, wire, group: str = P, credential: Any = None):
    js.install_wire(monkeypatch, wire)
    sleep = js.install_sleep(monkeypatch)
    value = main_mod.get_group_member_count(credential or js.FakeCredential(), group)
    return value, sleep


def _count_requests(wire) -> list[dict[str, Any]]:
    return [r for r in wire.requests if r["path"].endswith("/members/$count")]


def _lower(headers: dict) -> dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def _paths(requests: list[dict[str, Any]]) -> list[str]:
    return [f"{r['method']} {r['host']}{r['path']}" for r in requests]


def _limited(retry_after: Any = None) -> tuple[int, dict, bytes]:
    return status(429, {} if retry_after is None else {"Retry-After": retry_after})


def _moved(code: int, location: str) -> tuple[int, dict, bytes]:
    return status(code, {"Location": location})


# Each item: the answers of the count request, in order. No item is a count.
_FAILURES = {
    "400": (status(400),),
    "401": (status(401),),
    "403": (status(403),),
    "404": (status(404),),
    "500": (status(500),),
    "503": (status(503),),
    "202-with-a-number": ((202, {"Content-Type": "text/plain"}, b"5"),),
    "206-with-a-number": ((206, {"Content-Type": "text/plain"}, b"5"),),
    "429-two-times": (_limited("1"), _limited("1"), text("5")),
    "body-word": (text("judge"),),
    "body-empty": (text(""),),
    "body-html": (text("<html>5</html>"),),
    "body-json": (js.WireGraph.json({"value": 5}),),
    "body-decimal": (text("5.5"),),
    "body-negative": (text("-1"),),
    "body-bytes": ((200, {"Content-Type": "text/plain"}, b"\xff\xfe\x00"),),
    "network-down": (urllib.error.URLError("judge: network is down"),),
    "network-reset": (ConnectionResetError("judge: connection reset"),),
    "network-closed": (http.client.RemoteDisconnected("judge: no answer"),),
    "network-timeout": (TimeoutError("judge: timed out"),),
}
_FAILURE_CASES = [pytest.param(answers, id=name) for name, answers in _FAILURES.items()]


# ===========================================================================
# G1. The count request goes to beta
# ===========================================================================


def test_g1_count_request_on_the_wire(monkeypatch) -> None:
    w = _Wire().on(BETA, text("7")).on(V1, text("3"))
    value, _ = _count(monkeypatch, w)
    assert len(w.requests) == 1, f"G1: one count needs one request, ARRI sent {_paths(w.requests)}"
    (req,) = w.requests
    assert req["method"] == "GET", f"G1: the method is {req['method']}"
    assert req["host"] == js.GRAPH_HOST, f"G1: the host is {req['host']}"
    assert req["url"] == BETA, f"G1: the request goes to {req['url']}, not to {BETA}"
    headers = _lower(req["headers"])
    assert headers.get("authorization") == "Bearer judge-graph-token", f"G1: no Graph token: {sorted(headers)}"
    assert headers.get("accept") == "text/plain", f"G1: Accept is {headers.get('accept')!r}"
    assert headers.get("consistencylevel") == "eventual", f"G1: ConsistencyLevel is {headers.get('consistencylevel')!r}"
    assert value == 7 and type(value) is int, f"G1: beta answered 7, the count is {value!r}"


def test_g1_the_group_id_is_quoted(monkeypatch) -> None:
    group = f"{P}/../{pid('22')}?a=b#c d"
    w = _Wire()
    _count(monkeypatch, w, group=group)
    assert len(w.requests) == 1, f"G1: ARRI sent {_paths(w.requests)}"
    want = f"/beta/groups/{urllib.parse.quote(group, safe='')}/members/$count"
    assert w.requests[0]["url"] == want, f"G1: the request goes to {w.requests[0]['url']}, not to {want}"


# ===========================================================================
# G2. No count request to v1.0
# ===========================================================================

_TO_V1 = [
    pytest.param((_moved(code, f"https://{js.GRAPH_HOST}{V1}"),), id=f"{code}-to-v1.0") for code in (301, 302, 307, 308)
]


@pytest.mark.parametrize("answers", _FAILURE_CASES + _TO_V1)
def test_g2_no_fallback_to_v1(monkeypatch, answers) -> None:
    w = _Wire().on(BETA, *answers).on(V1, text("9"))
    value, _ = _count(monkeypatch, w)
    old = [r for r in w.requests if r["path"].startswith("/v1.0/")]
    assert not old, f"G2: ARRI sent a count request to v1.0: {_paths(old)}"
    assert value is None, f"G2: beta failed, and the count is {value!r}, not None"
    assert w.to(js.GRAPH_HOST, BETA), f"G2: ARRI did not ask beta: {_paths(w.requests)}"


def test_g2_no_count_request_to_v1_in_a_scan(monkeypatch, tmp_path) -> None:
    graph = _graph(beta=("text", "4"), v1=("text", "1"))
    js.run_fake(monkeypatch, tmp_path, _tenant(), graph)
    versions = [r["version"] for r in graph.count_requests(G1)]
    assert versions == ["beta"], f"G2: the count requests of the scan go to {versions}, not one time to beta"
    (req,) = graph.count_requests(G1)
    want = f"https://graph.microsoft.com/beta/groups/{G1}/members/$count"
    assert req["url"] == want, f"G1: the count request of the scan goes to {req['url']}"


# ===========================================================================
# G3. The lookups of principals stay on v1.0
# ===========================================================================


@pytest.mark.parametrize(
    "ptype, kind",
    [("User", "users"), ("Group", "groups"), ("ServicePrincipal", "servicePrincipals"), ("ManagedIdentity", "servicePrincipals")],
)
def test_g3_lookup_uses_v1(monkeypatch, ptype, kind) -> None:
    good = js.WireGraph.json({"id": P, "displayName": "judge-v1"})
    other = js.WireGraph.json({"id": P, "displayName": "judge-beta"})
    w = _Wire().on(f"/v1.0/{kind}/{P}", good).on(f"/beta/{kind}/{P}", other)
    js.install_wire(monkeypatch, w)
    out = main_mod.resolve_principal(js.FakeCredential(), P, ptype)
    assert [r["path"] for r in w.requests] == [f"/v1.0/{kind}/{P}"], f"G3: the lookup of a {ptype} sent {_paths(w.requests)}"
    assert out["name"] == "judge-v1", f"G3: the lookup gave {out}"


def test_g3_the_three_lookups_use_v1(monkeypatch) -> None:
    w = _Wire()  # Each path gives 404.
    js.install_wire(monkeypatch, w)
    out = main_mod.resolve_principal(js.FakeCredential(), P, "Group")
    want = {f"/v1.0/{kind}/{P}" for kind in js.GRAPH_KINDS}
    assert {r["path"] for r in w.requests} == want, f"G3: the lookups sent {_paths(w.requests)}"
    assert out["resolution"] == "not_found", f"G3: three 404 answers gave {out}"


def test_g3_lookups_of_a_scan_use_v1(monkeypatch, tmp_path) -> None:
    graph = _graph(beta=("text", "4"), v1=("text", "4"))
    run = js.run_fake(monkeypatch, tmp_path, _tenant(), graph)
    versions = {urllib.parse.urlsplit(r["url"]).path.split("/")[1] for r in graph.object_requests()}
    assert versions == {"v1.0"}, f"G3: the lookups of the scan go to {versions}"
    names = {p["principal_id"]: p["display_name"] for p in run.result["principals"]}
    assert names == {U1: "judge-user", G1: "judge-group", SP1: "judge-app"}, f"G3: the names are {names}"


# ===========================================================================
# G4. A count that is not known is None, and the outputs say "unknown"
# ===========================================================================


@pytest.mark.parametrize("answers", _FAILURE_CASES)
def test_g4_a_failed_count_is_none(monkeypatch, answers) -> None:
    w = _both(*answers)
    value, _ = _count(monkeypatch, w)
    assert _count_requests(w), "G4: ARRI sent no count request"
    assert value is None, f"G4: the count is not known, and the result is {value!r}, not None"


def test_g4_no_graph_token_is_none(monkeypatch) -> None:
    w = _both(text("5"))
    value, _ = _count(monkeypatch, w, credential=js.NoTokenCredential())
    assert value is None, f"G4: no Graph token gave the count {value!r}"
    assert not w.requests, f"G4: ARRI sent a request without a token: {_paths(w.requests)}"


def test_g4_a_known_zero_stays_zero(monkeypatch) -> None:
    value, _ = _count(monkeypatch, _both(text("0")))
    assert value == 0 and type(value) is int, f"G4: the answer 0 is a known count, and the result is {value!r}"


class CountGraph(js.FakeGraph):
    """
    A FakeGraph with one count answer for beta and one for v1.0. The base
    class answers the lookups. It accepts a lookup only on v1.0 (G3).
    """

    _COUNT = re.compile(r"^/(v1\.0|beta)/groups/([^/]+)/members/\$count$")

    def __init__(self):
        super().__init__()
        self.by_version: dict[tuple[str, str], tuple] = {}

    def urlopen(self, url: Any, data: Any = None, timeout: Any = None, *args: Any, **kwargs: Any):
        full = url.full_url if hasattr(url, "full_url") else str(url)
        parsed = urllib.parse.urlsplit(full)
        found = self._COUNT.match(urllib.parse.unquote(parsed.path))
        if not found:
            return super().urlopen(url, data, timeout, *args, **kwargs)
        version, group = found.groups()
        self.requests.append({"kind": "groups", "id": group, "count": True, "version": version, "url": full, "headers": {}})
        return self._answer(full, self.by_version.get((version, group.lower()), ("http", 404)))


def _graph(beta: tuple, v1: tuple) -> CountGraph:
    g = CountGraph()
    g.user(U1, "judge-user").group(G1, "judge-group").sp(SP1, "judge-app")
    g.by_version[("beta", G1.lower())] = beta
    g.by_version[("v1.0", G1.lower())] = v1
    return g


def _tenant() -> js.FakeTenant:
    t = js.FakeTenant([(S1, "judge-sub-one")])
    t.add(U1, "User", "Owner", js.sub_scope(S1))
    t.add(G1, "Group", "Contributor", js.sub_scope(S1))
    t.add(SP1, "ServicePrincipal", "Reader", js.sub_scope(S1))
    return t


# The fake gives the same 429 for each request, thus also for the retry.
_SCAN_FAILURES = [("http", 400), ("http", 403), ("http", 429), ("http", 500), ("text", "judge"), ("urlerror",)]
_SCAN_IDS = ["-".join(map(str, a)) for a in _SCAN_FAILURES]


@pytest.mark.parametrize("answer", _SCAN_FAILURES, ids=_SCAN_IDS)
def test_g4_scan_result_and_report_hold_none(monkeypatch, tmp_path, answer) -> None:
    run = js.run_fake(monkeypatch, tmp_path, _tenant(), _graph(beta=answer, v1=answer))
    got = run.principal(G1)
    assert got["group_member_count"] is None, f"G4: the result has the count {got['group_member_count']!r}"
    assert run.rp(G1)["member_count"] is None, f"G4: the report has the count {run.rp(G1)['member_count']!r}"
    assert not _NUMBER_TEXT.search(json.dumps([run.result, run.report])), "G4: a text gives a number of direct members"


def test_g4_pdf_says_unknown(monkeypatch, tmp_path) -> None:
    bad = ("http", 403)
    run = js.run_fake(monkeypatch, tmp_path, _tenant(), _graph(beta=bad, v1=bad))
    shown = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert UNKNOWN_TEXT in shown, f"G4: the PDF does not say '{UNKNOWN_TEXT}'"
    assert not _NUMBER_TEXT.search(shown), f"G4: the PDF gives a number: {_NUMBER_TEXT.findall(shown)}"


def test_g4_cli_says_unknown(monkeypatch, tmp_path, capsys) -> None:
    bad = ("http", 403)
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, _tenant(), _graph(beta=bad, v1=bad))
    assert run.code in (0, None), f"judge: the CLI stopped with {run.code}: {run.err[-1500:]}"
    assert UNKNOWN_TEXT in run.out, f"G4: the CLI does not say '{UNKNOWN_TEXT}'"
    assert not _NUMBER_TEXT.search(run.out), f"G4: the CLI gives a number: {_NUMBER_TEXT.findall(run.out)}"


def test_g4_page_says_unknown(monkeypatch, tmp_path) -> None:
    # A copy of the fake page API. Its group has a count that is not known.
    source = cr16._FAKE_JS.read_text(encoding="utf-8")
    copy, n = re.subn(r'"group_member_count": 4\b', '"group_member_count": null', source)
    copy, m = re.subn(r"; group, 4 direct members", "", copy)
    assert n == 1 and m == 1, f"judge: the fake page API has {n} counts and {m} texts of a group, not 1 and 1"
    fake = tmp_path / "fake_api.js"
    fake.write_text(copy, encoding="utf-8")
    monkeypatch.setattr(cr16, "_FAKE_JS", fake)
    steps = cr16.TO_STEP5 + [cr16._snap("five"), {"do": "open_row", "index": 3}, cr16._settle(300), cr16._snap("detail")]
    out = cr16._run_page(tmp_path, "?fast=1", steps)
    cr16._no_timeouts(out)
    assert "demo-group" in out["snaps"]["five"]["rows"][3]["text"], "judge: row 3 of the page is not demo-group"
    shown = out["snaps"]["detail"]["page_text"]
    assert UNKNOWN_TEXT in shown, f"G4: the page does not say '{UNKNOWN_TEXT}'"
    assert not _NUMBER_TEXT.search(shown), f"G4: the page gives a number: {_NUMBER_TEXT.findall(shown)}"


# G1 and G2 in the outputs: the number of beta shows, not the number of v1.0.


def test_g1_scan_shows_the_count_of_beta(monkeypatch, tmp_path) -> None:
    run = js.run_fake(monkeypatch, tmp_path, _tenant(), _graph(beta=("text", "4"), v1=("text", "1")))
    got = run.principal(G1)
    assert got["group_member_count"] == 4, f"G1: beta gives 4, v1.0 gives 1, the result has {got['group_member_count']!r}"
    assert run.rp(G1)["member_count"] == 4, f"G1: the report has the count {run.rp(G1)['member_count']!r}"
    want = "Contributor at subscription scope; group, 4 direct members"
    assert got["access_summary"] == want, f"G10: the access summary is {got['access_summary']!r}"
    shown = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert set(_NUMBER_TEXT.findall(shown)) == {"4 direct members"}, f"G1: the PDF shows {_NUMBER_TEXT.findall(shown)}"


def test_g1_cli_shows_the_count_of_beta(monkeypatch, tmp_path, capsys) -> None:
    graph = _graph(beta=("text", "4"), v1=("text", "1"))
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, _tenant(), graph)
    assert run.code in (0, None), f"judge: the CLI stopped with {run.code}: {run.err[-1500:]}"
    assert set(_NUMBER_TEXT.findall(run.out)) == {"4 direct members"}, f"G1: the CLI shows {_NUMBER_TEXT.findall(run.out)}"


@pytest.mark.parametrize("answer", [("http", 403), ("http", 404), ("urlerror",)], ids=["403", "404", "network"])
def test_g2_scan_says_unknown_when_only_v1_answers(monkeypatch, tmp_path, answer) -> None:
    run = js.run_fake(monkeypatch, tmp_path, _tenant(), _graph(beta=answer, v1=("text", "0")))
    got = run.principal(G1)["group_member_count"]
    assert got is None, f"G2: beta failed, v1.0 gives 0, and the result has {got!r}, not None"
    shown = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert UNKNOWN_TEXT in shown, f"G4: the PDF does not say '{UNKNOWN_TEXT}'"
    assert not _NUMBER_TEXT.search(shown), f"G2: the PDF gives a number: {_NUMBER_TEXT.findall(shown)}"


# ===========================================================================
# G5. One retry after a 429, and no redirect
# ===========================================================================


@pytest.mark.parametrize("retry_after, wait", [("3", 3.0), ("120", 10.0), (None, 2.0)], ids=["3", "120", "absent"])
def test_g5_429_then_200_gives_the_count(monkeypatch, retry_after, wait) -> None:
    w = _both(_limited(retry_after), text("5"))
    value, sleep = _count(monkeypatch, w)
    assert value == 5, f"G5: 429 and then 5 gave {value!r}"
    assert len(w.requests) == 2, f"G5: ARRI sent {_paths(w.requests)}"
    first, second = w.requests
    for key in ("method", "host", "url"):
        assert first[key] == second[key], f"G5: the retry is a different request: {_paths(w.requests)}"
    assert _lower(first["headers"]) == _lower(second["headers"]), "G5: the retry has different headers"
    assert sleep.waits == [pytest.approx(wait)], f"G5: Retry-After {retry_after!r} gave the waits {sleep.waits}"


def test_g5_only_one_retry(monkeypatch) -> None:
    w = _both(_limited("1"), _limited("1"), text("5"))
    value, sleep = _count(monkeypatch, w)
    assert len(w.requests) == 2, f"G5: ARRI sent {len(w.requests)} requests for two 429 answers"
    assert len(sleep.waits) == 1, f"G5: the waits are {sleep.waits}"
    assert value is None, f"G4: two 429 answers gave {value!r}"


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_g5_no_redirect_to_a_second_host(monkeypatch, code) -> None:
    target = f"https://{js.OTHER_HOST}/judge-count"
    w = _both(_moved(code, target)).on("/judge-count", text("9"), host=js.OTHER_HOST)
    value, _ = _count(monkeypatch, w)
    assert not w.to(js.OTHER_HOST), f"G5: ARRI followed the {code} redirect to {js.OTHER_HOST}"
    hosts = {r["host"] for r in w.requests if "authorization" in _lower(r["headers"])}
    assert hosts == {js.GRAPH_HOST}, f"G5: the token went to {hosts}"
    assert value is None, f"G4: a {code} answer gave the count {value!r}"


# ===========================================================================
# G6. The host and the demo
# ===========================================================================


def test_g6_host_and_token_scope_stay(monkeypatch) -> None:
    w = _both(text("5"))
    cred = js.FakeCredential()
    _count(monkeypatch, w, credential=cred)
    assert {r["host"] for r in w.requests} == {"graph.microsoft.com"}, f"G6: the requests go to {_paths(w.requests)}"
    assert cred.token_requests == [("https://graph.microsoft.com/.default",)], f"G6: token scopes {cred.token_requests}"


def test_g6_demo_scan_sends_no_request(monkeypatch, tmp_path) -> None:
    w = _Wire()
    js.install_wire(monkeypatch, w)
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    counts = [p["group_member_count"] for p in run.result["principals"] if p["principal_type"] == "Group"]
    assert counts, "judge: the demo has no group"
    assert not w.requests, f"G6: the demo scan sent {_paths(w.requests)}"


def test_g6_demo_cli_sends_no_request(monkeypatch, tmp_path, capsys) -> None:
    w = _Wire()
    js.install_wire(monkeypatch, w)
    run = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    assert run.code in (0, None), f"judge: the CLI stopped with {run.code}: {run.err[-1500:]}"
    assert "direct members" in run.out, "judge: the demo shows no group"
    assert not w.requests, f"G6: the demo CLI sent {_paths(w.requests)}"


# ===========================================================================
# G7 and G8. docs/REFERENCE.md
# ===========================================================================

_COUNT_WORDS = re.compile(r"\b(counts?|counted|number)\b", re.I)
_MEMBER = re.compile(r"\bmembers?\b", re.I)
_APPS = re.compile(r"service principals?|managed identit(y|ies)", re.I)
_LEFT_OUT = re.compile(
    r"\b(leaves?|leaving|left) (\w+ ){0,3}out\b|\bomit|\bexclud|\bmiss(es|ing)?\b|\bskip|\bwithout\b"
    r"|\b(not|never|n't) (\w+ ){0,2}(include|contain|list|return|show|count|cover)",
    re.I,
)
_NOT_TESTED = re.compile(r"\buntested\b|\b(not|never|n't|no) (\w+ ){0,3}(test|check|verif|examin|proven|proved)", re.I)
# "the count comes from Microsoft Graph v1.0", with no "beta" between the words.
_COUNT_FROM_V1 = re.compile(
    r"\b(count|number)\b(?:(?!beta)[^.]){0,80}\b(from|with|uses?|of)\b(?:(?!beta)[^.]){0,60}\bv1\.0", re.I
)


def _flat(value: str) -> str:
    """One line. No link targets, no marks for bold or code."""
    value = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", value)
    return " ".join(re.sub(r"\*\*|`", "", value).replace("\u2019", "'").split())


def _sentences(value: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.!?:;])\s+", _flat(value)) if s]


def _section(heading: str) -> str:
    level = len(heading) - len(heading.lstrip("#"))
    pattern = rf"(?ms)^{re.escape(heading)}[ \t]*\n(.*?)(?=^#{{1,{level}}} |\Z)"
    found = re.search(pattern, js.REFERENCE.read_text(encoding="utf-8"))
    assert found, f"judge: docs/REFERENCE.md has no section {heading!r}"
    return found.group(1)


def _items(value: str, start: str) -> list[str]:
    """The list items that start with this mark. An item can have many lines."""
    out = []
    for block in re.split(r"(?m)^(?=- |#)", value):
        if block.startswith(start):
            out.append(_flat(block[len(start):]))
    return out


def _beta_bullet() -> str:
    bullets = _items(_section("### Known limits"), "- ")
    hits = [b for b in bullets if re.search(r"\bbeta\b", b, re.I) and _MEMBER.search(b) and _COUNT_WORDS.search(b)]
    assert len(hits) == 1, f"G7: 'Known limits' has {len(hits)} bullets about the member count and beta, not 1"
    return hits[0]


def test_g7_the_count_comes_from_beta() -> None:
    bullet = _beta_bullet()
    assert re.search(r"Microsoft Graph", bullet), f"G7: the bullet does not name Microsoft Graph: {bullet}"
    hits = [s for s in _sentences(bullet) if re.search(r"\bbeta\b", s, re.I) and _COUNT_WORDS.search(s)]
    assert hits, f"G7: no sentence says that the count comes from beta: {bullet}"


def test_g7_the_reason_is_v1() -> None:
    bullet = _beta_bullet()
    hits = [s for s in _sentences(bullet) if re.search(r"\bv?1\.0\b", s) and _LEFT_OUT.search(s) and _APPS.search(s)]
    assert hits, f"G7: no sentence says that v1.0 leaves out service principals: {bullet}"


def test_g7_microsoft_can_change_beta() -> None:
    bullet = _beta_bullet()
    change = re.compile(r"\b(can|at any time|without notice|subject to)\b.*\bchang|\bchang\w* .*(at any time|without notice)", re.I)
    assert any(change.search(s) for s in _sentences(bullet)), f"G7: the bullet does not say that beta can change: {bullet}"


def test_g7_the_count_has_no_live_test_with_a_service_principal() -> None:
    bullet = _beta_bullet()
    hits = [s for s in _sentences(bullet) if _NOT_TESTED.search(s) and re.search(r"\b(live|real)\b", s, re.I)]
    assert hits, f"G7: no sentence says that the count was not tested on a live group: {bullet}"
    assert any(_APPS.search(s) for s in hits), f"G7: the sentence does not name a service principal in the group: {hits}"


def test_g7_no_text_says_that_the_count_comes_from_v1() -> None:
    for path in (js.REFERENCE, js.README):
        value = _flat(path.read_text(encoding="utf-8"))
        found = [m.group(0) for m in _COUNT_FROM_V1.finditer(value) if _MEMBER.search(value[max(0, m.start() - 80) : m.end()])]
        assert not found, f"G7: {path.name} says that the count comes from v1.0: {found}"


def _about_the_count(item: str) -> bool:
    return bool(_MEMBER.search(item) and _COUNT_WORDS.search(item) and _APPS.search(item))


def test_g8_one_open_item_for_the_count() -> None:
    section = _section("## What is validated")
    todo = [i for i in _items(section, "- [ ] ") if _about_the_count(i)]
    assert len(todo) == 1, f"G8: {len(todo)} open items name the member count of a group with a service principal, not 1"
    assert re.search(r"\b(live|real)\b", todo[0], re.I), f"G8: the open item does not say live Azure: {todo[0]}"
    done = [i for i in _items(section, "- [x] ") if _about_the_count(i)]
    assert not done, f"G8: a done item makes the same claim: {done}"


# ===========================================================================
# G9. README.md
# ===========================================================================


def test_g9_readme_does_not_say_that_the_count_leaves_out_apps() -> None:
    too_low = re.compile(r"\btoo (low|small)\b|\bundercount|\bincomplete\b", re.I)
    bad = []
    for block in re.split(r"\n\s*\n|(?m:^)(?=[-*+#|] ?)", js.README.read_text(encoding="utf-8")):
        for s in _sentences(block):
            if not (_MEMBER.search(s) and _COUNT_WORDS.search(s)):
                continue
            # A sentence can give v1.0 as the reason for beta.
            about_apps = _APPS.search(s) or re.search(r"\bapps?\b|\bapplications?\b", s, re.I)
            if too_low.search(s) or (about_apps and _LEFT_OUT.search(s) and not re.search(r"\bv?1\.0\b", s)):
                bad.append(s)
    assert not bad, f"G9: README.md says that the member count is not complete: {bad}"


# ===========================================================================
# G10. No other change
# ===========================================================================


def test_g10_the_count_changes_no_rank_tier_or_field(monkeypatch, tmp_path) -> None:
    runs = []
    for name, answer in (("a", ("text", "0")), ("b", ("text", "500")), ("c", ("http", 403))):
        folder = tmp_path / name
        folder.mkdir()
        runs.append(js.run_fake(monkeypatch, folder, _tenant(), _graph(beta=answer, v1=answer)))
    for source, count_key in (("result", "group_member_count"), ("report", "member_count")):
        views = []
        for run in runs:
            items = getattr(run, source)["principals"]
            assert all(count_key in p for p in items), f"G10: the {source} has no field {count_key}"
            views.append([{k: v for k, v in p.items() if k not in (count_key, "access_summary")} for p in items])
        assert views[0] == views[1] == views[2], f"G10: the count changes a different field of the {source}"
