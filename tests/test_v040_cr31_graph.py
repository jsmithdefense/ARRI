"""
Judge tests for CR-31: how ARRI reads Microsoft Graph (section C, rule B12).

The tests call arri.graph_list on a fake wire below the real urllib.request.
No test calls Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- H: the path of read_list and read_object is the path of section B. It starts
  with /v1.0/ and it holds the query.
- C2: a next link that is there but that is not a text, or that is empty, is
  an address that ARRI does not trust. The list is not complete.
- C4: the waits are 2, 4 and 8 seconds with no header. A mix of answers with
  and without the header has no test. A date in the past gives no error and no
  wait below zero.
- C4: a body that stops too early is a network error or an answer that ARRI
  could not read. The two are correct. The list is not complete.
- C5: the error code of 60 characters shows. A code of 61 characters does not.
- C6: "for each request" means that each page asks the credential. A second try
  of the same request can use the same token.
- C8: the old tests of the v0.3.0 scan (CR-17 J20, J21) cover this rule.
"""

from __future__ import annotations

import importlib.util
import sys
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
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

PATH = "/v1.0/users?$select=id,displayName&$top=999"
OBJECT = f"/v1.0/users/{cx.U1}?$select=id"
NEXT = cx.GRAPH + "/v1.0/users?$select=id,displayName&$top=999&$skiptoken="
R1, R2, R3 = ({"id": cx.pid(x), "displayName": f"judge-{x}"} for x in ("11", "12", "13"))


@pytest.fixture
def net(monkeypatch):
    """The fake wire. After the test, each request must be a permitted request."""
    wire = cx.Wire()
    wire.waits = cx.install_wire(monkeypatch, wire).waits
    yield wire
    cx.check_wire(wire)


def read(credential=None, path=PATH, **kwargs):
    from arri.graph_list import read_list

    return read_list(credential or cx.Credential(), path, **kwargs)


def one(credential=None, path=OBJECT):
    from arri.graph_list import read_object

    return read_object(credential or cx.Credential(), path)


def ids(result) -> list:
    return [r["id"] for r in result.rows if isinstance(r, dict)]


# ===========================================================================
# C1, C2, C3. The pages
# ===========================================================================


def test_c1_one_page(net) -> None:
    net.on("/v1.0/users", cx.page([R1, R2]))
    got = read()
    assert (ids(got), got.complete, got.reason) == ([R1["id"], R2["id"]], True, "")
    (req,) = net.requests
    assert req.query == {"$select": "id,displayName", "$top": "999"}, f"C1: the query is {req.query}"
    assert net.waits == []


def test_c1_the_next_link_goes_out_as_given(net) -> None:
    """The text of the link has an encoding that ARRI must not change."""
    raw = "/v1.0/users?$select=id%2CdisplayName&$top=999&$skiptoken=RFNwd%2BAA%3D%3D.judge-%2F_~"
    net.on(PATH, cx.page([R1], cx.GRAPH + raw)).on(raw, cx.page([R2]))
    got = read()
    assert got.complete and ids(got) == [R1["id"], R2["id"]]
    assert net.requests[1].raw == raw, "C1: ARRI changed the next link"


def test_c1_an_empty_page_with_a_next_link_is_not_the_end(net) -> None:
    net.on(PATH, cx.page([R1], NEXT + "a")).on(NEXT + "a", cx.page([], NEXT + "b")).on(NEXT + "b", cx.page([R2]))
    got = read()
    assert got.complete and ids(got) == [R1["id"], R2["id"]], "C1: ARRI stopped at the empty page"


def test_c1_extra_headers_go_to_each_page(net) -> None:
    net.on(PATH, cx.page([R1], NEXT + "a")).on(NEXT + "a", cx.page([R2]))
    read(headers={"ConsistencyLevel": "eventual"})
    assert [r.headers.get("consistencylevel") for r in net.requests] == ["eventual", "eventual"]


BAD_PAGES = {
    "not_json": cx.text("<html>judge</html>"),
    "empty_body": cx.text(""),
    "a_list": cx.ok([R2]),
    "a_text": cx.ok("judge"),
    "null": cx.ok(None),
    "no_value": cx.ok({"@odata.context": "judge"}),
    "value_null": cx.ok({"value": None}),
    "value_object": cx.ok({"value": {"id": cx.pid("12")}}),
    "error_with_200": cx.ok({"error": {"code": "judge", "message": cx.MESSAGE}}),
    "not_utf8": ("reply", 200, {}, b'{"value": [{"id": "\xff\xfe"}]}'),
}


@pytest.mark.parametrize("where", ["first", "later"])
@pytest.mark.parametrize("bad", sorted(BAD_PAGES))
def test_c2_a_page_that_arri_cannot_read(net, bad, where) -> None:
    if where == "first":
        net.on(PATH, BAD_PAGES[bad])
    else:
        net.on(PATH, cx.page([R1], NEXT + "a")).on(NEXT + "a", BAD_PAGES[bad])
    got = read()
    assert got.complete is False, f"C2: the list with a bad page ({bad}) is complete"
    assert got.reason == cx.UNREADABLE, f"C5: {got.reason!r}"
    assert ids(got) == ([] if where == "first" else [R1["id"]]), "C2: ARRI keeps the rows that it has"


@pytest.mark.parametrize("code", [201, 202, 203, 206])
def test_c2_only_http_200_is_a_good_page(net, code) -> None:
    net.on(PATH, cx.page([R1], NEXT + "a")).on(NEXT + "a", cx.ok({"value": [R2]}, code))
    assert read().complete is False, f"C2: HTTP {code} counts as a full page"


@pytest.mark.parametrize("code", [400, 401, 403, 404, 410])
@pytest.mark.parametrize("where", ["first", "later"])
def test_c2_c5_an_http_error_is_final(net, code, where) -> None:
    """C5: no second try, and no new start of the list."""
    error = cx.fail(code, "Authorization_RequestDenied")
    if where == "first":
        net.on(PATH, error)
    else:
        net.on(PATH, cx.page([R1], NEXT + "a")).on(NEXT + "a", error)
    got = read()
    assert (got.complete, got.reason) == (False, f"HTTP {code} Authorization_RequestDenied")
    assert len(net.requests) == (1 if where == "first" else 2), "C5: ARRI sent a request again"
    assert net.waits == []


LINKS = {
    "other_host": "https://judge-other.invalid/v1.0/users?$skiptoken=a",
    "http": "http://graph.microsoft.com/v1.0/users?$skiptoken=a",
    "longer_host": "https://graph.microsoft.com.judge-other.invalid/v1.0/users",
    "user_part": "https://graph.microsoft.com@judge-other.invalid/v1.0/users",
    "port": "https://graph.microsoft.com:8443/v1.0/users",
    "beta": "https://graph.microsoft.com/beta/users?$skiptoken=a",
    "version": "https://graph.microsoft.com/v1.0x/users",
    "relative": "/v1.0/users?$skiptoken=a",
    "file": "file:///etc/hosts",
    "empty": "",
    "number": 5,
    "object": {"href": "judge"},
}


@pytest.mark.parametrize("link", sorted(LINKS))
def test_c3_a_next_link_to_an_other_place_gets_no_request(net, link) -> None:
    """The token must not go to a different host."""
    net.on(PATH, cx.page([R1], LINKS[link]))
    got = read()
    assert (got.complete, got.reason) == (False, cx.NOT_TRUSTED), f"C3: {link}: {got.complete} {got.reason!r}"
    assert ids(got) == [R1["id"]] and len(net.requests) == 1, "C3: ARRI sent a request to that address"


@pytest.mark.parametrize("back", ["a", "b"])
def test_c3_the_pages_repeat(net, back) -> None:
    net.on(PATH, cx.page([R1], NEXT + "a")).on(NEXT + "a", cx.page([R2], NEXT + "b"))
    net.on(NEXT + "b", cx.page([R3], NEXT + back))
    got = read()
    assert (got.complete, got.reason) == (False, cx.REPEATS)
    assert len(net.requests) == 3, "C3: ARRI read a page two times"


# ===========================================================================
# C4. The waits
# ===========================================================================

NO_ANSWER = {"timeout": cx.TIMEOUT, "timeout_early": cx.TIMEOUT_EARLY, "refused": cx.REFUSED, "reset": cx.RESET, "hang_up": cx.HANG_UP}


@pytest.mark.parametrize("code", [429, 500, 502, 503, 504])
def test_c4_a_status_that_can_go_away(net, code) -> None:
    net.on(PATH, *[cx.fail(code, "judgeBusy")] * 3, cx.page([R1]))
    got = read()
    assert got.complete and ids(got) == [R1["id"]], f"C4: HTTP {code} was final"
    assert net.waits == [2, 4, 8], f"C4: the waits are {net.waits}"


@pytest.mark.parametrize("code", [429, 500, 502, 503, 504])
def test_c4_at_most_three_more_tries(net, code) -> None:
    net.on(PATH, cx.page([R1], NEXT + "a")).on(NEXT + "a", cx.fail(code, "judgeBusy"))
    got = read()
    assert (got.complete, got.reason, ids(got)) == (False, f"HTTP {code} judgeBusy", [R1["id"]])
    assert len(net.requests) == 5, f"C4: {len(net.requests) - 1} requests for one page"


@pytest.mark.parametrize("kind", sorted(NO_ANSWER))
def test_c4_no_answer_at_all(net, kind) -> None:
    net.on(PATH, NO_ANSWER[kind], cx.page([R1]))
    assert read().complete, f"C4: {kind} was final"
    assert net.waits == [2]


@pytest.mark.parametrize("kind", sorted(NO_ANSWER))
def test_c4_c5_no_answer_after_the_last_try(net, kind) -> None:
    net.on(PATH, NO_ANSWER[kind])
    got = read()
    want = cx.TIME_OUT if kind.startswith("timeout") else cx.NETWORK
    assert (got.complete, got.reason, got.rows) == (False, want, [])
    assert len(net.requests) == 4 and net.waits == [2, 4, 8]


def test_c4_a_body_that_times_out(net) -> None:
    net.on(PATH, cx.page([R1], NEXT + "a")).on(NEXT + "a", cx.SLOW_BODY)
    got = read()
    assert (got.complete, got.reason) == (False, cx.TIME_OUT), f"C4: {got.reason!r}"


def test_c4_a_body_that_stops_too_early(net) -> None:
    net.on(PATH, cx.page([R1], NEXT + "a")).on(NEXT + "a", cx.CUT_BODY)
    got = read()
    assert got.complete is False, "C2: a page that is cut counts as a full page"
    assert got.reason in (cx.NETWORK, cx.UNREADABLE), f"C5: {got.reason!r}"


@pytest.mark.parametrize("value, wait", [("0", 0), ("1", 1), ("7", 7), ("60", 60)])
@pytest.mark.parametrize("code", [429, 503])
def test_c4_retry_after_in_seconds(net, code, value, wait) -> None:
    net.on(PATH, cx.fail(code, "judgeBusy", {"Retry-After": value}), cx.page([R1]))
    assert read().complete
    assert net.waits == [wait] or (wait == 0 and net.waits == []), f"C4: the waits are {net.waits}"


@pytest.mark.parametrize("value", ["abc", "", "-5", "nan", "inf", "2 minutes", "Mon, 99 Foo 2026 25:61:61 GMT"])
def test_c4_a_retry_after_that_arri_cannot_read(net, value) -> None:
    net.on(PATH, *[cx.fail(429, "judgeBusy", {"Retry-After": value})] * 3, cx.page([R1]))
    assert read().complete
    assert net.waits == [2, 4, 8], f"C4: Retry-After {value!r} gives the waits {net.waits}"


def test_c4_retry_after_as_a_date(net) -> None:
    when = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=40), usegmt=True)
    net.on(PATH, cx.fail(503, "judgeBusy", {"Retry-After": when}), cx.page([R1]))
    assert read().complete
    assert len(net.waits) == 1 and 30 <= net.waits[0] <= 41, f"C4: the waits are {net.waits}"


def test_c4_retry_after_as_a_date_in_the_past(net) -> None:
    when = format_datetime(datetime.now(timezone.utc) - timedelta(hours=1), usegmt=True)
    net.on(PATH, cx.fail(503, "judgeBusy", {"Retry-After": when}), cx.page([R1]))
    assert read().complete, "C4: a date in the past stops the list"
    assert all(0 <= w <= 2 for w in net.waits), f"C4: the waits are {net.waits}"


@pytest.mark.parametrize("value", ["61", "3600", "date"])
def test_c4_a_long_retry_after_gets_no_new_request(net, value) -> None:
    if value == "date":
        value = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=600), usegmt=True)
    net.on(PATH, cx.fail(429, "TooManyRequests", {"Retry-After": value}), cx.page([R1]))
    got = read()
    assert (got.complete, got.reason) == (False, "HTTP 429 TooManyRequests")
    assert len(net.requests) == 1 and net.waits == [], "C4: ARRI waited or sent the request again"


# ===========================================================================
# C5. The reasons
# ===========================================================================

CODES = {
    "dot_and_line": ("Request_Resource.NotFound2", "HTTP 403 Request_Resource.NotFound2"),
    "sixty": ("a" * 60, "HTTP 403 " + "a" * 60),
    "sixty_one": ("a" * 61, "HTTP 403"),
    "hyphen": (cx.pid("ab"), "HTTP 403"),
    "space": ("the object is not there", "HTTP 403"),
    "line_end": ("BadCode\n", "HTTP 403"),
    "empty": ("", "HTTP 403"),
    "null": (None, "HTTP 403"),
    "number": (7, "HTTP 403"),
    "list": (["a"], "HTTP 403"),
}


@pytest.mark.parametrize("name", sorted(CODES))
def test_c5_only_a_clean_error_code_shows(net, name) -> None:
    code, want = CODES[name]
    net.on(PATH, cx.fail(403, code))
    assert read().reason == want


@pytest.mark.parametrize("body", [b"", b"<html>judge</html>", b"[]", b'{"error": "judge"}', b'{"error": null}', b"\xff\xfe"],
                         ids=["empty", "html", "list", "text", "null", "bytes"])
def test_c5_an_error_without_a_code(net, body) -> None:
    net.on(PATH, ("reply", 403, {}, body))
    got = read()
    assert (got.complete, got.reason) == (False, "HTTP 403")


# ===========================================================================
# C6. The token and the redirects
# ===========================================================================


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
@pytest.mark.parametrize(
    "target", ["https://judge-other.invalid/v1.0/users", cx.GRAPH + "/v1.0/users?$skiptoken=z"], ids=["other_host", "same_host"]
)
def test_c6_no_redirect(net, code, target) -> None:
    net.on(PATH, ("reply", code, {"Location": target}, b"")).on(target, cx.page([R1]))
    got = read()
    assert got.complete is False and got.reason.startswith(f"HTTP {code}")
    assert len(net.requests) == 1, "C6: ARRI followed a redirect"


def test_c6_a_token_for_each_request(net) -> None:
    net.on(PATH, cx.page([R1], NEXT + "a")).on(NEXT + "a", cx.page([R2], NEXT + "b")).on(NEXT + "b", cx.page([R3]))
    cred = cx.Credential()
    assert read(cred).complete
    tokens = [r.token for r in net.requests]
    assert len(set(tokens)) == 3 and set(tokens) <= set(cred.tokens), "C6: ARRI kept a token for more than one request"
    assert set(cred.token_requests) == {("https://graph.microsoft.com/.default",)}


# ===========================================================================
# read_object
# ===========================================================================


def test_h_read_object_found(net) -> None:
    net.on(OBJECT, cx.ok({"id": cx.U1}))
    got = one()
    assert (got.status, got.body, got.reason) == (200, {"id": cx.U1}, "")
    assert net.requests[0].raw.startswith(f"/v1.0/users/{cx.U1}?")


def test_h_read_object_not_there_is_final(net) -> None:
    net.on(OBJECT, cx.fail(404, "Request_ResourceNotFound"))
    got = one()
    assert (got.status, got.reason) == (404, "HTTP 404 Request_ResourceNotFound")
    assert not got.body and len(net.requests) == 1


def test_c4_read_object_tries_again(net) -> None:
    net.on(OBJECT, cx.fail(503), cx.TIMEOUT, cx.RESET, cx.ok({"id": cx.U1}))
    assert one().status == 200 and net.waits == [2, 4, 8]


@pytest.mark.parametrize("answer, status, reason", [
    (cx.fail(429, "TooManyRequests"), 429, "HTTP 429 TooManyRequests"),
    (cx.TIMEOUT, None, cx.TIME_OUT),
    (cx.REFUSED, None, cx.NETWORK),
], ids=["http", "timeout", "network"])
def test_h_read_object_after_the_last_try(net, answer, status, reason) -> None:
    net.on(OBJECT, answer)
    got = one()
    assert (got.status, got.reason) == (status, reason) and len(net.requests) == 4


@pytest.mark.parametrize("bad", ["not_json", "a_list", "a_text", "null", "empty_body"])
def test_h_read_object_with_no_json_object(net, bad) -> None:
    net.on(OBJECT, BAD_PAGES[bad])
    got = one()
    assert not isinstance(got.body, dict) or not got.body
    assert got.reason == cx.UNREADABLE


def test_c6_read_object_no_redirect(net) -> None:
    net.on(OBJECT, ("reply", 302, {"Location": "https://judge-other.invalid/"}, b""))
    assert one().status == 302 and len(net.requests) == 1
