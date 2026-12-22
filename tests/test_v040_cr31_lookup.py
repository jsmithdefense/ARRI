"""
Judge tests for CR-31: the live lookup (rule E4, with B8 to B12, C4 to C6 for
its requests).

The tests call arri.cleanup_compare.LiveLookup on a fake Microsoft Graph and a
fake Azure client. Some tests use the real Azure client class on a fake
transport. No test calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- E4: the lookup of a group member reads the members again (B8, B9, B10). When
  the group read of B8 gives 404 at that time, "not_there" and "unclear" are
  correct.
- E4: the Azure client is for a subscription of the found_in of the row.
- E4: an Entra role assignment with a different case of its ID is a different
  item. The answer is then "unclear".
- E4: the text of an "unclear" Graph lookup is the reason of C5.
- A4: a sign-in that ends is not "unclear". The error goes to the caller.
- E4: checked_at is a UTC time in ISO 8601 with +00:00.
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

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

pid, S1, S2, U1, U2, APP1, G1, G2 = cx.pid, cx.S1, cx.S2, cx.U1, cx.U2, cx.APP1, cx.G1, cx.G2
ENTRA_ID = "judge+Id/with=odd?chars#1"
DELETED = "/v1.0/directory/deletedItems/"
GRAPH_KINDS = {
    "user": ({"id": U1, "name": "judge-one", "account": "x@judge.invalid", "enabled": True}, f"/v1.0/users/{U1}", {"$select": "id"}),
    "app identity": (
        {"id": APP1, "name": "judge-app", "app_id": pid("c1"), "identity_type": "Application", "enabled": True},
        f"/v1.0/servicePrincipals/{APP1}", {"$select": "id"},
    ),
    "group": ({"id": G1, "name": "judge-group"}, f"/v1.0/groups/{G1}", {"$select": "id"}),
    "Entra role": (
        {"id": ENTRA_ID, "principal_id": U1, "principal_type": "User", "role_id": pid("e1"), "role_name": cx.E_ADMIN, "scope": "/"},
        f"/v1.0/roleManagement/directory/roleAssignments/{ENTRA_ID}", {},
    ),
}
graph_kinds = pytest.mark.parametrize("kind", list(GRAPH_KINDS))
restore_kinds = pytest.mark.parametrize("kind", ["user", "app identity", "group"])


class Desk:
    def __init__(self, monkeypatch):
        self.wire, self.azure, self.credential = cx.Wire(), cx.FakeAzure(), cx.Credential()
        self.waits = cx.install_wire(monkeypatch, self.wire).waits
        self._lookup = None

    def look(self, kind: str, row: dict):
        from arri.cleanup_compare import LiveLookup

        self._lookup = self._lookup or LiveLookup(self.credential, client_factory=self.azure)
        got = self._lookup(kind, row)
        assert got.result in ("found", "not_there", "unclear"), got
        return got


@pytest.fixture
def desk(monkeypatch):
    out = Desk(monkeypatch)
    yield out
    cx.check_wire(out.wire)
    assert not out.azure.violations, out.azure.violations
    assert not out.wire.unknown, f"E4: the contract does not have these requests: {out.wire.unknown}"


# ===========================================================================
# E4. One item of Microsoft Graph
# ===========================================================================


@graph_kinds
def test_e4_found(desk, kind) -> None:
    row, path, query = GRAPH_KINDS[kind]
    desk.wire.on(path, cx.ok({"id": row["id"]}))
    got = desk.look(kind, row)
    assert (got.result, got.restorable_until) == ("found", "")
    (req,) = desk.wire.requests
    assert (req.path, req.query) == (path, query), f"E4: the request is {req.raw}"
    when = datetime.fromisoformat(got.checked_at)
    assert when.utcoffset() == timedelta(0) and abs(datetime.now(timezone.utc) - when) < timedelta(minutes=1)


def test_e4_the_id_has_percent_encoding(desk) -> None:
    """An ID with "/" or "?" must not make a different request."""
    row, path, _ = GRAPH_KINDS["Entra role"]
    desk.wire.on(path, cx.ok({"id": ENTRA_ID}))
    assert desk.look("Entra role", row).result == "found"
    tail = desk.wire.requests[0].raw.removeprefix("/v1.0/roleManagement/directory/roleAssignments/")
    assert not set(tail) & set("/?#+"), f"E4: the ID in the address is {tail!r}"


@graph_kinds
def test_e4_not_there(desk, kind) -> None:
    row, path, _ = GRAPH_KINDS[kind]
    desk.wire.on(path, cx.fail(404, "Request_ResourceNotFound")).on(DELETED + row["id"], cx.fail(404))
    got = desk.look(kind, row)
    assert (got.result, got.restorable_until) == ("not_there", "") and got.checked_at


UNCLEAR = {
    "bad_request": (cx.fail(400, "judgeBad"), "HTTP 400 judgeBad"),
    "unauthorized": (cx.fail(401, "InvalidAuthenticationToken"), "HTTP 401 InvalidAuthenticationToken"),
    "forbidden": (cx.fail(403, "Authorization_RequestDenied"), "HTTP 403 Authorization_RequestDenied"),
    "gone_410": (cx.fail(410, "judgeGone"), "HTTP 410 judgeGone"),
    "busy": (cx.fail(429, "TooManyRequests"), "HTTP 429 TooManyRequests"),
    "server": (cx.fail(503), "HTTP 503 judgeError"),
    "redirect": (("reply", 302, {"Location": "https://judge-other.invalid/"}, b""), "HTTP 302"),
    "timeout": (cx.TIMEOUT, cx.TIME_OUT),
    "network": (cx.REFUSED, cx.NETWORK),
    "not_json": (cx.text("<html>judge</html>"), cx.UNREADABLE),
    "a_list": (cx.ok([]), cx.UNREADABLE),
    "empty": (cx.text(""), cx.UNREADABLE),
}


@graph_kinds
@pytest.mark.parametrize("fault", sorted(UNCLEAR))
def test_e4_each_other_result_is_unclear(desk, kind, fault) -> None:
    """FALSE GONE: only HTTP 404 says that the item is not there."""
    row, path, _ = GRAPH_KINDS[kind]
    answer, reason = UNCLEAR[fault]
    desk.wire.on(path, answer)
    got = desk.look(kind, row)
    assert got.result == "unclear", f"E4: {fault} gives {got.result}"
    assert got.reason == reason, f"C5: {got.reason!r}"
    assert not [p for p in desk.wire.paths() if p.startswith(DELETED)], "E4: deleted items only after HTTP 404"


@graph_kinds
@pytest.mark.parametrize(
    "body", [{}, {"id": pid("ff")}, {"id": None}, {"error": {"code": "judge"}}], ids=["no_id", "other", "null", "error"]
)
def test_e4_an_answer_without_the_same_id_is_unclear(desk, kind, body) -> None:
    row, path, _ = GRAPH_KINDS[kind]
    desk.wire.on(path, cx.ok(body))
    got = desk.look(kind, row)
    assert got.result == "unclear" and got.reason, f"E4: {got}"


def test_e4_the_case_of_the_id_in_the_answer(desk) -> None:
    low, up = pid("af"), pid("af").upper()
    desk.wire.on(f"/v1.0/users/{low}", cx.ok({"id": up}))
    assert desk.look("user", {"id": low, "name": "judge"}).result == "found"
    desk.wire.on("/v1.0/roleManagement/directory/roleAssignments/judge-aB", cx.ok({"id": "judge-Ab"}))
    assert desk.look("Entra role", {**GRAPH_KINDS["Entra role"][0], "id": "judge-aB"}).result == "unclear", "E: its case counts"


@graph_kinds
def test_c4_a_lookup_gets_new_tries(desk, kind) -> None:
    row, path, _ = GRAPH_KINDS[kind]
    desk.wire.on(path, cx.fail(429), cx.fail(503), cx.TIMEOUT, cx.ok({"id": row["id"]}))
    assert desk.look(kind, row).result == "found" and desk.waits == [2, 4, 8]


@pytest.mark.parametrize("error", ["SignInError", "ClientAuthenticationError"])
def test_a4_a_sign_in_that_ends_is_not_unclear(desk, error) -> None:
    from azure.core.exceptions import ClientAuthenticationError

    from arri.signin import SignInError

    kind = {"SignInError": SignInError, "ClientAuthenticationError": ClientAuthenticationError}[error]
    desk.credential.fail_after, desk.credential.error = 0, kind("judge: the sign-in ended")
    with pytest.raises((SignInError, ClientAuthenticationError)):
        desk.look("user", GRAPH_KINDS["user"][0])
    row = _azure_row()
    desk.azure.get[row["id"].lower()] = kind("judge: the sign-in ended")
    with pytest.raises((SignInError, ClientAuthenticationError)):
        desk.look("Azure role", row)


# ===========================================================================
# E4. The deleted items
# ===========================================================================


@restore_kinds
@pytest.mark.parametrize("value, want", [
    ("2026-12-20T09:00:00Z", "2027-01-19"),
    ("2026-12-20T23:59:59.1234567Z", "2027-01-19"),
    ("2026-12-20T00:00:00+00:00", "2027-01-19"),
    ("2027-02-10T10:00:00Z", "2027-03-12"),
])
def test_e4_the_restore_date(desk, kind, value, want) -> None:
    row, path, _ = GRAPH_KINDS[kind]
    desk.wire.on(path, cx.fail(404)).on(DELETED + row["id"], cx.ok({"id": row["id"], "deletedDateTime": value}))
    got = desk.look(kind, row)
    assert (got.result, got.restorable_until) == ("not_there", want)
    assert desk.wire.to(DELETED + row["id"])[0].query == {}, "E4: the request has no query option"


@restore_kinds
@pytest.mark.parametrize("answer", [
    cx.fail(403, "Authorization_RequestDenied"), cx.fail(503), cx.TIMEOUT, cx.text("judge"), cx.ok({}),
    cx.ok({"deletedDateTime": None}), cx.ok({"deletedDateTime": ""}), cx.ok({"deletedDateTime": "judge"}), cx.ok({"deletedDateTime": 5}),
], ids=["forbidden", "busy", "timeout", "not_json", "no_date", "null", "empty", "not_a_date", "number"])
def test_e4_the_restore_date_is_not_known(desk, kind, answer) -> None:
    row, path, _ = GRAPH_KINDS[kind]
    desk.wire.on(path, cx.fail(404)).on(DELETED + row["id"], answer)
    got = desk.look(kind, row)
    assert (got.result, got.restorable_until) == ("not_there", cx.NOT_KNOWN)


def test_e4_a_managed_identity_has_no_restore(desk) -> None:
    row, path, _ = GRAPH_KINDS["app identity"]
    desk.wire.on(path, cx.fail(404))
    got = desk.look("app identity", {**row, "identity_type": "ManagedIdentity"})
    assert (got.result, got.restorable_until) == ("not_there", "")
    assert len(desk.wire.requests) == 1, "E4: no request for the deleted items of a managed identity"


# ===========================================================================
# E4. The Azure role assignments
# ===========================================================================


def _azure_row(scope: str = "", found_in=(S1,)) -> dict:
    scan = cx.Scan()
    scan.azure("61", U1, scope=scope or cx.rg("RG-Judge"), found_in=list(found_in))
    return scan.doc()["azure_role_assignments"][0]


def _answer(row: dict, **change) -> SimpleNamespace:
    """The answer of Azure for the assignment of the row. The case of an ID does not count. change: other values."""
    role = f"{cx.sub(S1)}/providers/Microsoft.Authorization/roleDefinitions/{row['role_id'].upper()}"
    return SimpleNamespace(
        **{"id": row["id"].upper(), "principal_id": row["principal_id"].upper(), "role_definition_id": role, **change}
    )


@pytest.mark.parametrize("scope, found", [("", (S1,)), (cx.rg("rg", S2), (S2,)), (cx.mg(), (S1, S2)), ("/", (S2,))])
def test_e4_azure_found(desk, scope, found) -> None:
    row = _azure_row(scope, found)
    desk.azure.get[row["id"].lower()] = _answer(row)
    got = desk.look("Azure role", row)
    assert got.result == "found" and got.checked_at
    assert desk.azure.gets() == [row["id"]], "E4: the ID goes out as given"
    assert {s for s, *_ in desk.azure.calls} <= set(found), f"E4: the client is for {desk.azure.calls}"
    assert not desk.wire.requests


def test_e4_azure_found_with_a_role_id_without_a_subscription(desk) -> None:
    row = _azure_row(cx.mg(), (S1, S2))
    role = f"/providers/Microsoft.Authorization/roleDefinitions/{row['role_id']}"
    desk.azure.get[row["id"].lower()] = _answer(row, role_definition_id=role)
    assert desk.look("Azure role", row).result == "found"


OTHER_ROLE = f"{cx.sub(S1)}/providers/Microsoft.Authorization/roleDefinitions/{cx.AZURE_ROLES[cx.READER]}"


@pytest.mark.parametrize("change", [{"principal_id": U2}, {"role_definition_id": OTHER_ROLE}], ids=["principal", "role"])
def test_m7_e4_azure_the_id_was_used_again(desk, change) -> None:
    """M7: the ID is there, and the assignment of the first scan is not."""
    row = _azure_row()
    desk.azure.get[row["id"].lower()] = _answer(row, **change)
    got = desk.look("Azure role", row)
    assert (got.result, got.restorable_until) == ("not_there", "") and got.checked_at


@pytest.mark.parametrize("value", [None, ""])
@pytest.mark.parametrize("part", ["principal_id", "role_definition_id"])
def test_m7_e4_azure_an_answer_without_a_principal_or_a_role(desk, part, value) -> None:
    """FALSE GONE: ARRI cannot tell if this is the same assignment."""
    row = _azure_row()
    desk.azure.get[row["id"].lower()] = _answer(row, **{part: value})
    got = desk.look("Azure role", row)
    assert got.result == "unclear" and got.reason


def test_e4_azure_not_there(desk) -> None:
    row = _azure_row()
    desk.azure.get[row["id"].lower()] = cx.azure_error(404, "RoleAssignmentNotFound")
    got = desk.look("Azure role", row)
    assert (got.result, got.restorable_until) == ("not_there", "")


@pytest.mark.parametrize("code", ["ResourceGroupNotFound", "ResourceNotFound", "ParentResourceNotFound"])
def test_e4_azure_404_for_the_resource(desk, code) -> None:
    """FALSE GONE: this 404 is not about the assignment."""
    row = _azure_row()
    desk.azure.get[row["id"].lower()] = cx.azure_error(404, code)
    got = desk.look("Azure role", row)
    assert (got.result, got.reason) == ("unclear", cx.NO_RESOURCE)


def _core(name: str) -> Exception:
    from azure.core import exceptions

    return getattr(exceptions, name)(cx.MESSAGE)


@pytest.mark.parametrize("make, reason", [
    (lambda: cx.azure_error(404, "SubscriptionNotFound"), "HTTP 404 SubscriptionNotFound"),
    (lambda: cx.azure_error(404, "InvalidResourceType"), "HTTP 404 InvalidResourceType"),
    (lambda: cx.azure_error(404, None), "HTTP 404"),
    (lambda: cx.azure_error(401, "InvalidAuthenticationTokenTenant"), "HTTP 401 InvalidAuthenticationTokenTenant"),
    (lambda: cx.azure_error(403, "AuthorizationFailed"), "HTTP 403 AuthorizationFailed"),
    (lambda: cx.azure_error(429, "TooManyRequests"), "HTTP 429 TooManyRequests"),
    (lambda: _core("ServiceRequestError"), "ServiceRequestError"),
    (lambda: _core("ServiceResponseTimeoutError"), "ServiceResponseTimeoutError"),
    (lambda: _core("DeserializationError"), "DeserializationError"),
    (lambda: _core("ResourceNotFoundError"), "ResourceNotFoundError"),
], ids=["subscription", "type", "no_code", "401", "403", "429", "network", "timeout", "unreadable", "no_answer"])
def test_e4_azure_each_other_error_is_unclear(desk, make, reason) -> None:
    """FALSE GONE: also HTTP 404 with a different code, or with no code."""
    row = _azure_row()
    desk.azure.get[row["id"].lower()] = make()
    got = desk.look("Azure role", row)
    assert got.result == "unclear", f"E4: {reason} gives {got.result}"
    assert got.reason == reason, f"B5, C5: {got.reason!r}"


@pytest.mark.parametrize("answer", ["none", "empty", "no_id", "other_id"])
def test_e4_azure_an_answer_without_the_same_id(desk, answer) -> None:
    """FALSE GONE: the SDK gives None for an empty answer (HTTP 204)."""
    row = _azure_row()
    desk.azure.get[row["id"].lower()] = {
        "none": None, "empty": SimpleNamespace(), "no_id": _answer(row, id=None),
        "other_id": _answer(row, id=cx.assignment_id(cx.sub(S1), pid("99"))),
    }[answer]
    got = desk.look("Azure role", row)
    assert got.result == "unclear" and got.reason


def test_e4_azure_a_client_that_does_not_start(desk) -> None:
    desk.azure.fail[S1] = ("client", _core("ServiceRequestError"))
    assert desk.look("Azure role", _azure_row()).result == "unclear"


def test_h_the_default_client(monkeypatch, desk) -> None:
    from arri.cleanup_compare import LiveLookup

    cx.set_everywhere(monkeypatch, "AuthorizationManagementClient", desk.azure)
    row = _azure_row()
    assert LiveLookup(desk.credential)("Azure role", row).result == "not_there"
    assert desk.azure.gets() == [row["id"]]


@pytest.mark.parametrize("code, error, want", [
    (200, None, "found"), (200, "other principal", "not_there"), (200, "no properties", "unclear"),
    (404, "RoleAssignmentNotFound", "not_there"), (404, "ResourceGroupNotFound", "unclear"), (404, None, "unclear"),
    (403, "AuthorizationFailed", "unclear"), (204, None, "unclear"),
])
def test_e4_azure_with_the_real_client_class(monkeypatch, code, error, want) -> None:
    """The error code comes from the JSON of Azure, through the real SDK."""
    import requests
    from azure.core.pipeline.transport import RequestsTransport
    from azure.mgmt.authorization import AuthorizationManagementClient
    from urllib3 import HTTPResponse

    from arri.cleanup_compare import LiveLookup

    cx.js.block_network(monkeypatch)
    row, sent = _azure_row(), []

    class Adapter(requests.adapters.BaseAdapter):
        def send(self, request, **kwargs):
            sent.append((request.method, request.url))
            role = f"{cx.sub(S1)}/providers/Microsoft.Authorization/roleDefinitions/{row['role_id']}"
            values = {"principalId": U2 if error == "other principal" else row["principal_id"], "roleDefinitionId": role}
            if code == 200:
                properties = {} if error == "no properties" else values
                body = json.dumps({"id": row["id"], "name": "x", "properties": properties}).encode()
            else:
                body = json.dumps({"error": {"code": error, "message": cx.MESSAGE}}).encode() if error else b""
            out = requests.Response()
            out.status_code, out.request, out.url = code, request, request.url
            out.headers.update({"Content-Type": "application/json"})
            out.raw = HTTPResponse(io.BytesIO(body), status=code, preload_content=False, headers=dict(out.headers))
            return out

        def close(self):
            pass

    def factory(credential, subscription_id):
        session = requests.Session()
        session.trust_env = False
        session.mount("https://", Adapter())
        return AuthorizationManagementClient(
            credential, subscription_id, transport=RequestsTransport(session=session, session_owner=False)
        )

    got = LiveLookup(cx.Credential(), client_factory=factory)("Azure role", row)
    assert got.result == want, f"E4: {got}"
    assert sent and all(m == "GET" and u.startswith("https://management.azure.com/subscriptions/") for m, u in sent)
    assert cx.MARK not in got.reason and cx.SECRET_ID not in got.reason


# ===========================================================================
# E4. The group members
# ===========================================================================

MEMBERS = f"/v1.0/groups/{G1}/transitiveMembers"


def _group(desk, members, count=None, info=None) -> None:
    desk.wire.on(f"/v1.0/groups/{G1}", info or cx.ok({"id": G1, "displayName": "judge-group", "visibility": None}))
    rows = [{"@odata.type": "#microsoft.graph.user", "id": m, "displayName": "judge"} for m in members]
    desk.wire.on(MEMBERS, cx.page(rows)).on(MEMBERS + "/$count", cx.text(str(len(rows) if count is None else count)))


def _member(who: str) -> dict:
    return {"group_id": G1, "member_id": who, "member_type": "User", "name": "judge"}


def test_e4_the_members_are_read_once_for_each_group(desk) -> None:
    _group(desk, [U1, pid("af").upper()])
    assert desk.look("group member", _member(U1)).result == "found"
    assert desk.look("group member", _member(pid("af"))).result == "found", "E: the case of an ID does not count"
    got = desk.look("group member", _member(U2))
    assert (got.result, got.restorable_until) == ("not_there", "") and got.checked_at
    assert len(desk.wire.to(MEMBERS)) == 1 and len(desk.wire.to(MEMBERS + "/$count")) == 1, "E4: once for each group"
    assert "consistencylevel" not in desk.wire.to(MEMBERS)[0].headers and desk.wire.to(MEMBERS)[0].query == {}


def test_e4_the_members_of_a_second_group(desk) -> None:
    _group(desk, [U1])
    other = f"/v1.0/groups/{G2}"
    desk.wire.on(other, cx.ok({"id": G2, "displayName": "judge-two"})).on(other + "/transitiveMembers", cx.page([]))
    desk.wire.on(other + "/transitiveMembers/$count", cx.text("0"))
    assert desk.look("group member", _member(U1)).result == "found"
    assert desk.look("group member", {**_member(U1), "group_id": G2}).result == "not_there"


@pytest.mark.parametrize("fault, reason", [
    ("hidden", cx.HIDDEN), ("fewer", cx.count_text(1, 2)), ("no_count", cx.NO_COUNT), ("nested_hidden", cx.NESTED_HIDDEN),
    ("nested_unread", cx.NESTED_UNREAD), ("forbidden", "HTTP 403 Authorization_RequestDenied"),
    ("group_forbidden", "HTTP 403 Authorization_RequestDenied"),
    ("repeat", cx.REPEATS), ("no_id", cx.NO_ID),
])
def test_e4_a_member_list_that_is_not_complete(desk, fault, reason) -> None:
    """FALSE GONE: this person is not in the list, but the list is not complete."""
    denied = cx.fail(403, "Authorization_RequestDenied")
    one = {"@odata.type": "#microsoft.graph.user", "id": U1, "displayName": "judge"}
    nested = {"@odata.type": "#microsoft.graph.group", "id": G2}
    _group(desk, [U1])
    wire = desk.wire
    if fault == "hidden":
        wire.on(f"/v1.0/groups/{G1}", cx.ok({"id": G1, "displayName": "judge", "visibility": "HiddenMembership"}))
    elif fault == "group_forbidden":
        wire.on(f"/v1.0/groups/{G1}", denied)
    elif fault == "fewer":
        wire.on(MEMBERS + "/$count", cx.text("2"))
    elif fault == "no_count":
        wire.on(MEMBERS + "/$count", denied)
    elif fault == "nested_hidden":
        wire.on(MEMBERS, cx.page([one, {**nested, "displayName": "judge", "visibility": "HiddenMembership"}]))
    elif fault == "nested_unread":
        wire.on(MEMBERS, cx.page([one, nested]))
    elif fault == "forbidden":
        wire.on(MEMBERS, denied)
    elif fault == "repeat":
        wire.on(MEMBERS, cx.page([one], cx.GRAPH + MEMBERS + "?$skiptoken=a"))
    else:
        wire.on(MEMBERS, cx.page([one, {"@odata.type": "#microsoft.graph.user"}]))
    got = desk.look("group member", _member(U2))
    assert (got.result, got.reason) == ("unclear", reason)


def test_e4_the_group_goes_away_at_that_time(desk) -> None:
    _group(desk, [], info=cx.fail(404, "Request_ResourceNotFound"))
    desk.wire.on(MEMBERS, cx.fail(404)).on(MEMBERS + "/$count", cx.fail(404)).on(DELETED + G1, cx.fail(404))
    assert desk.look("group member", _member(U1)).result in ("not_there", "unclear")


def test_c5_c6_no_message_and_no_token_in_an_answer(desk) -> None:
    for kind, (row, path, _) in GRAPH_KINDS.items():
        desk.wire.on(path, cx.fail(403, cx.MESSAGE))
        assert desk.look(kind, row).reason == "HTTP 403"
    row = _azure_row()
    desk.azure.get[row["id"].lower()] = cx.azure_error(403, cx.MESSAGE)
    assert desk.look("Azure role", row).reason == "HTTP 403"
