"""
Judge tests for CR-31: what a cleanup scan reads (section B, rules C7, D3 to
D5 for the document).

The tests call run_cleanup_scan on a fake Microsoft Graph and a fake Azure
client. No test calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- B8: the name of a group that ARRI could not read has no test.
- B8, B13: group_found is false for a ForeignGroup and for a group that ARRI
  could not read (the lead confirmed this).
- B10: the number of rows is the number after C7 (a row once for each key).
  A row that comes two times does not hide a missing member.
- B5: a sign-in that ends is not an error of one subscription (A4). The error
  goes to the caller, as in the v0.3.0 scan (CR-22 F4).
- B5: the rows that came before the error can be in the document or not.
- C7: a row that is not a JSON object is a row without an ID.
"""

from __future__ import annotations

import importlib.util
import json
import random
import sys
from datetime import datetime, timedelta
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
S1, S2 = cx.S1, cx.S2
U1, U2, G1, G2, APP1 = cx.U1, cx.U2, cx.G1, cx.G2, cx.APP1
ROLES_PATH = "/v1.0/roleManagement/directory/roleAssignments"


class Net:
    """One small tenant: a user, an app identity, a group with the user, and one assignment in each list."""

    def __init__(self, monkeypatch):
        t = model.Tenant(users={U1: "judge-one", U2: "judge-two"}, apps={APP1: "judge-app"}, groups={G1: "judge-group"})
        t.direct = [(G1, U1), (G1, APP1)]
        t.add("Azure role", G1, cx.OWNER, cx.sub(S1), pid("80"))
        t.add("Azure role", U1, cx.READER, cx.sub(S2), pid("81"))
        t.add("Entra role", U1, cx.E_ADMIN, "/", pid("82"))
        self.live = model.Live(t)
        self.t, self.wire, self.azure = t, self.live.wire, self.live.azure
        self.waits = cx.install_wire(monkeypatch, self.wire).waits
        self.credential = cx.Credential()

    def scan(self, subs=((S1, "judge-sub-one"), (S2, "judge-sub-two"))) -> dict:
        from arri.cleanup_scan import run_cleanup_scan

        self.live.sync()
        return run_cleanup_scan(
            [{"id": s, "name": n, "state": "Enabled"} for s, n in subs], self.credential, client_factory=self.azure
        )

    def group(self, doc: dict, gid: str = G1) -> dict:
        found = {k.lower(): v for k, v in doc["lists"]["group_members"].items()}
        assert gid in found, f"B8: no group_members entry for {gid}"
        return found[gid]


@pytest.fixture
def net(monkeypatch):
    out = Net(monkeypatch)
    yield out
    cx.check_wire(out.wire)
    assert not out.azure.violations, out.azure.violations
    assert not out.wire.unknown, f"the contract does not have these requests: {out.wire.unknown}"


def bad(status: dict, reason: str, where: str = "B") -> None:
    assert status["complete"] is False, f"{where}: the list is complete, and the reason is {reason!r}"
    assert status["reason"] == reason, f"{where}: {status['reason']!r}"


# ===========================================================================
# The requests (B1 to B4, B8 to B10, B12)
# ===========================================================================


def test_b_the_exact_requests(net) -> None:
    net.scan()
    sent: dict = {}
    for r in net.wire.requests:
        if "$skiptoken" not in r.query:
            sent.setdefault(r.path, []).append(r)
    want = {
        "/v1.0/users": {"$select": "id,displayName,userPrincipalName,accountEnabled", "$top": "999"},
        "/v1.0/servicePrincipals": {"$select": "id,displayName,appId,servicePrincipalType,accountEnabled"},
        ROLES_PATH: {},
        "/v1.0/roleManagement/directory/roleDefinitions": {"$select": "id,displayName"},
        f"/v1.0/groups/{G1}": {"$select": "id,displayName,visibility"},
        f"/v1.0/groups/{G1}/transitiveMembers": {},
        f"/v1.0/groups/{G1}/transitiveMembers/$count": {},
    }
    assert set(sent) == set(want), f"B: the requests are {sorted(sent)}"
    for path, query in want.items():
        assert len(sent[path]) == 1, f"B: {path} has {len(sent[path])} requests"
        assert sent[path][0].query == query, f"B: {path} has the query {sent[path][0].query}"
    levels = {p: r[0].headers.get("consistencylevel") for p, r in sent.items()}
    assert levels.pop(f"/v1.0/groups/{G1}/transitiveMembers/$count") == "eventual", "B10: no ConsistencyLevel"
    assert set(levels.values()) == {None}, f"B9: only the count has the header ConsistencyLevel: {levels}"


def test_b5_the_azure_calls(net) -> None:
    net.scan()
    assert {(s, op, arg) for s, op, arg in net.azure.calls if op != "client"} == {
        (s, op, cx.sub(s)) for s in (S1, S2) for op in ("definitions", "assignments")
    }


def test_b8_one_group_is_read_one_time(net) -> None:
    """One entry for each group, also with many roles."""
    net.t.add("Azure role", G1, cx.READER, cx.sub(S2), pid("83"))
    net.t.add("Entra role", G1, cx.E_ADMIN, "/", pid("84"))
    doc = net.scan()
    assert len([p for p in net.wire.paths() if p.endswith("transitiveMembers")]) == 1
    assert list(doc["lists"]["group_members"]) == [G1]


# ===========================================================================
# The document (D2 to D5)
# ===========================================================================


def test_d2_to_d5_the_document(net) -> None:
    t = net.t
    t.disabled = {U2}
    t.managed = {APP1}
    before = datetime.now().astimezone()
    doc = net.scan()
    assert set(doc) == {
        "metadata", "lists", "users", "app_identities", "entra_role_assignments", "azure_role_assignments", "group_members",
    }
    meta = doc["metadata"]
    assert set(meta) == {
        "kind", "scan_format", "scan_id", "started_at", "finished_at", "arri_version", "tenant_id", "account",
        "sample_group",
    }
    from arri import __version__

    assert (meta["kind"], meta["scan_format"], meta["arri_version"]) == ("arri_cleanup_scan", 1, __version__)
    assert (meta["tenant_id"], meta["account"]) == (cx.TENANT, "judge-user")
    assert meta["sample_group"] == "", "B13: a living group holds a role"
    times = [datetime.fromisoformat(meta[k]) for k in ("started_at", "finished_at")]
    assert all(meta[k].endswith("+00:00") for k in ("started_at", "finished_at")), meta
    assert before - timedelta(seconds=2) <= times[0] <= times[1] <= datetime.now().astimezone() + timedelta(seconds=2)
    assert set(doc["lists"]) == {
        "users", "app_identities", "entra_role_assignments", "entra_role_names", "azure_role_assignments", "group_members",
    }
    full = {"complete": True, "reason": ""}
    assert doc["lists"]["users"] == {**full, "count": 2}
    assert doc["lists"]["app_identities"] == {**full, "count": 1}
    assert doc["lists"]["entra_role_assignments"] == {**full, "count": 1}
    assert doc["lists"]["entra_role_names"] == {**full, "count": len(cx.ENTRA_ROLES)}
    assert doc["lists"]["azure_role_assignments"] == {
        S1: {**full, "count": 1, "name": "judge-sub-one"}, S2: {**full, "count": 1, "name": "judge-sub-two"},
    }
    assert doc["lists"]["group_members"] == {G1: {**full, "count": 2, "name": "judge-group", "group_found": True}}
    assert {r["id"]: r for r in doc["users"]} == {
        U1: {"id": U1, "name": "judge-one", "account": "judge-one@judge.invalid", "enabled": True},
        U2: {"id": U2, "name": "judge-two", "account": "judge-two@judge.invalid", "enabled": False},
    }
    assert doc["app_identities"] == [
        {"id": APP1, "name": "judge-app", "app_id": pid("c1"), "identity_type": "ManagedIdentity", "enabled": True}
    ]
    assert doc["entra_role_assignments"] == [
        {
            "id": "judge-Entra-82", "principal_id": U1, "principal_type": "User", "role_id": cx.ENTRA_ROLES[cx.E_ADMIN],
            "role_name": cx.E_ADMIN, "scope": "/",
        }
    ]
    azure = {r["id"]: r for r in doc["azure_role_assignments"]}
    aid = cx.assignment_id(cx.sub(S1), pid("80"))
    assert len(azure) == 2 and azure[aid] == {
        "id": aid, "principal_id": G1, "principal_type": "Group", "role_id": cx.AZURE_ROLES[cx.OWNER],
        "role_name": cx.OWNER, "scope": cx.sub(S1), "scope_type": "subscription", "found_in": [S1], "has_condition": False,
    }
    members = sorted(doc["group_members"], key=lambda r: r["member_id"])
    assert [set(m) for m in members] == [{"group_id", "member_id", "member_type", "name"}] * 2
    assert [(m["group_id"].lower(), m["member_id"], m["member_type"], m["name"]) for m in members] == [
        (G1, U1, "User", "judge-one"), (G1, APP1, "ServicePrincipal", "judge-app"),
    ]
    json.dumps(doc)


def test_b_d_the_scan_of_random_tenants(monkeypatch) -> None:
    """The document of the scan is the document that the judge makes from the truth."""
    from arri.cleanup_scan import run_cleanup_scan

    def shape(doc: dict) -> dict:
        def rows(key: str, *ident: str) -> dict:
            out = {tuple(r[i] for i in ident): r for r in doc[key]}
            assert len(out) == len(doc[key]), f"C7: a row of {key} comes two times"
            return out

        lists = json.loads(json.dumps(doc["lists"]))
        groups = lists.pop("group_members")
        for v in groups.values():
            if not v["group_found"]:
                v.update(name="")
        return {
            "sample": doc["metadata"]["sample_group"],
            "lists": lists, "groups": groups, "users": rows("users", "id"), "apps": rows("app_identities", "id"),
            "entra": rows("entra_role_assignments", "id"), "azure": rows("azure_role_assignments", "id"),
            "members": rows("group_members", "group_id", "member_id"),
        }

    samples = 0
    for seed in range(60):
        rng = random.Random(f"judge-scan-{seed}")
        t = model.cleanup(rng, model.build(rng))
        t.hidden = {g for g in t.groups if rng.random() < 0.15}
        if seed % 6 == 0:
            t.assignments = [a for a in t.assignments if a.principal not in t.groups]
        live = model.Live(t)
        with monkeypatch.context() as mp:
            cx.install_wire(mp, live.wire)
            doc = run_cleanup_scan([{"id": s, "name": n} for s, n in model.SUBS], cx.Credential(), client_factory=live.azure)
        got, want = shape(doc), shape(model.document(t, cx.FIRST_ID))
        for part in want:
            assert got[part] == want[part], f"seed {seed}: {part}"
        samples += bool(want["sample"])
    assert samples > 5, "judge: no case for B13"


def test_d5_a_member_type_that_arri_does_not_know(net) -> None:
    net.wire.on(f"/v1.0/groups/{G1}/transitiveMembers", cx.page([
        {"@odata.type": "#microsoft.graph.device", "id": pid("71"), "displayName": "judge-device"},
        {"@odata.type": "#microsoft.graph.orgContact", "id": pid("72"), "displayName": "judge-contact"},
        {"@odata.type": "#microsoft.graph.group", "id": G2, "displayName": "judge-inner", "visibility": None},
    ])).on(f"/v1.0/groups/{G1}/transitiveMembers/$count", cx.text("3"))
    doc = net.scan()
    assert {m["member_type"] for m in doc["group_members"]} == {"device", "orgContact", "Group"}
    assert net.group(doc)["complete"]


def test_d5_the_text_of_a_condition_is_not_in_the_document(net) -> None:
    aid = net.t.assignments[0].id
    net.live.sync()
    net.azure.rows[0]["condition"] = "judge-condition-text"
    net.live.sync = lambda: None
    doc = net.scan()
    assert {r["id"]: r["has_condition"] for r in doc["azure_role_assignments"]}[aid] is True
    assert "judge-condition-text" not in json.dumps(doc), "D5: the text of a condition is in the document"


# ===========================================================================
# B1 to B4. The Graph lists
# ===========================================================================

GRAPH_LISTS = {
    "users": "/v1.0/users", "app_identities": "/v1.0/servicePrincipals", "entra_role_assignments": ROLES_PATH,
}


@pytest.mark.parametrize("name", sorted(GRAPH_LISTS))
def test_b6_an_empty_list_is_not_complete(net, name) -> None:
    net.wire.on(GRAPH_LISTS[name], cx.page([]))
    bad(net.scan()["lists"][name], cx.EMPTY_LIST, "B6")


@pytest.mark.parametrize("name", sorted(GRAPH_LISTS) + ["entra_role_names"])
def test_b_c2_a_list_with_an_error(net, name) -> None:
    path = GRAPH_LISTS.get(name, "/v1.0/roleManagement/directory/roleDefinitions")
    net.wire.on(path, cx.fail(403, "Authorization_RequestDenied"))
    doc = net.scan()
    bad(doc["lists"][name], "HTTP 403 Authorization_RequestDenied")
    others = [k for k in (*GRAPH_LISTS, "entra_role_names") if k != name]
    assert all(doc["lists"][k]["complete"] for k in others), "B: the scan continues with the other lists"


@pytest.mark.parametrize("name", sorted(GRAPH_LISTS))
@pytest.mark.parametrize(
    "row", [{"displayName": "judge"}, {"id": ""}, {"id": None}, {"id": 5}, "judge", None],
    ids=["no_id", "empty", "null", "number", "text", "no_object"],
)
def test_c7_a_row_without_an_id(net, name, row) -> None:
    good = {"id": pid("61"), "displayName": "judge-good", "principalId": U1, "roleDefinitionId": pid("e1"), "directoryScopeId": "/"}
    net.wire.on(GRAPH_LISTS[name], cx.page([good, row]))
    doc = net.scan()
    bad(doc["lists"][name], cx.NO_ID, "C7")
    assert doc["lists"][name]["count"] == 1 == len(doc[name])


def test_c7_a_row_once_for_each_key(net) -> None:
    """The case of a user ID does not count. The case of an Entra assignment ID counts."""
    user = {"id": pid("a1"), "displayName": "judge-one", "userPrincipalName": "x@judge.invalid", "accountEnabled": True}
    net.wire.on("/v1.0/users", cx.page([user, {**user, "id": pid("a1").upper()}, user]))
    role = {"principalId": U1, "roleDefinitionId": pid("e1"), "directoryScopeId": "/"}
    net.wire.on(ROLES_PATH, cx.page([{**role, "id": "judge-Aa"}, {**role, "id": "judge-aA"}, {**role, "id": "judge-Aa"}]))
    doc = net.scan()
    assert len(doc["users"]) == 1 == doc["lists"]["users"]["count"]
    assert sorted(r["id"] for r in doc["entra_role_assignments"]) == ["judge-Aa", "judge-aA"], "C7: the case of the ID counts"
    assert doc["lists"]["users"]["complete"] and doc["lists"]["entra_role_assignments"]["complete"]


def test_b4_a_role_without_a_name_shows_its_id(net) -> None:
    net.wire.on("/v1.0/roleManagement/directory/roleDefinitions", cx.fail(403))
    doc = net.scan()
    row = cx.compare(doc, doc).entra("judge-Entra-82")
    assert row.role == cx.ENTRA_ROLES[cx.E_ADMIN], f"B4: the role shows as {row.role!r}"
    assert row.state == cx.STILL, "B4: this list has no effect on a state"


# ===========================================================================
# B5, B6. The Azure role assignments
# ===========================================================================


def test_b5_an_assignment_once_with_each_subscription(net) -> None:
    """A management group assignment comes from the two lists, and the case of its ID is not the same."""
    aid = net.azure.add("85", U1, scope=cx.mg(), subs=[S1])
    other = net.azure.add("86", U1, scope=cx.mg(), subs=[S2], aid=aid.upper())
    rows = net.azure.rows[-2:]
    net.live.sync()
    net.azure.rows += rows
    net.live.sync = lambda: None
    doc = net.scan(((S2, "judge-sub-two"), (S1, "judge-sub-one")))
    hits = [r for r in doc["azure_role_assignments"] if r["id"].lower() == aid.lower() == other.lower()]
    assert len(hits) == 1, f"B5: the assignment has {len(hits)} rows"
    assert hits[0]["found_in"] == [S1, S2], "B5: found_in has each subscription, sorted"
    assert [doc["lists"]["azure_role_assignments"][s]["count"] for s in (S1, S2)] == [2, 2]


AZURE_ERRORS = {
    "forbidden": (lambda: cx.azure_error(403, "AuthorizationFailed"), "HTTP 403 AuthorizationFailed"),
    "unauthorized": (lambda: cx.azure_error(401, "InvalidAuthenticationTokenTenant"), "HTTP 401 InvalidAuthenticationTokenTenant"),
    "no_code": (lambda: cx.azure_error(500, None), "HTTP 500"),
    "network": (lambda: _error("ServiceRequestError"), "ServiceRequestError"),
    "timeout": (lambda: _error("ServiceResponseTimeoutError"), "ServiceResponseTimeoutError"),
    "unreadable": (lambda: _error("DeserializationError"), "DeserializationError"),
}


def _error(name: str) -> Exception:
    from azure.core import exceptions

    return getattr(exceptions, name)(cx.MESSAGE)


@pytest.mark.parametrize("where", ["assignments", "later", "definitions", "client"])
@pytest.mark.parametrize("kind", sorted(AZURE_ERRORS))
def test_b5_an_error_of_one_subscription(net, kind, where) -> None:
    make, reason = AZURE_ERRORS[kind]
    net.azure.fail[S1] = (where, make())
    doc = net.scan()
    lists = doc["lists"]["azure_role_assignments"]
    bad(lists[S1], reason, "B5")
    assert lists[S1]["name"] == "judge-sub-one"
    assert lists[S2]["complete"] and lists[S2]["count"] == 1, "B5: the scan stopped at the first error"
    assert doc["lists"]["users"]["complete"]
    assert cx.MARK not in json.dumps(doc) and cx.SECRET_ID not in json.dumps(doc), "C5: a message of Microsoft shows"


@pytest.mark.parametrize("where", ["assignments", "definitions", "client"])
def test_b5_a4_a_sign_in_that_ends_is_not_an_error_of_one_subscription(net, where) -> None:
    from azure.core.exceptions import ClientAuthenticationError

    from arri.signin import SignInError

    for error in (SignInError("judge: the sign-in ended"), ClientAuthenticationError("judge: the sign-in ended")):
        net.azure.fail[S1] = (where, error)
        with pytest.raises((SignInError, ClientAuthenticationError)):
            net.scan()


def test_b6_a_subscription_with_no_row_is_not_complete(net) -> None:
    net.t.assignments = [a for a in net.t.assignments if a.scope != cx.sub(S2)]
    lists = net.scan()["lists"]["azure_role_assignments"]
    bad(lists[S2], cx.EMPTY_LIST, "B6")
    assert lists[S1]["complete"]


@pytest.mark.parametrize("empty", ["", None])
def test_c7_an_azure_assignment_without_an_id(net, empty) -> None:
    net.live.sync()
    net.azure.rows[0]["id"] = empty
    net.azure.add("87", U1)
    net.live.sync = lambda: None
    lists = net.scan()["lists"]["azure_role_assignments"]
    bad(lists[S1], cx.NO_ID, "C7")
    assert lists[S2]["complete"]


# ===========================================================================
# B7. The type of a role holder
# ===========================================================================


def _types(doc: dict) -> dict:
    return {r["principal_id"]: r["principal_type"] for r in doc["entra_role_assignments"] + doc["azure_role_assignments"]}


@pytest.mark.parametrize("kind", ["Entra role", "Azure role"])
def test_b7_the_type_comes_from_the_lists_and_the_group_read(net, kind) -> None:
    unknown = pid("6f")
    net.t.assignments = [a for a in net.t.assignments if a.principal != G1]
    net.t.add("Azure role", U1, cx.OWNER, cx.sub(S1), pid("88"))
    for i, who in enumerate((U2, APP1, G1, unknown)):
        role = cx.E_ADMIN if kind == "Entra role" else cx.READER
        net.t.add(kind, who, role, "/" if kind == "Entra role" else cx.sub(S1), pid(f"9{i}"), ptype=None)
    doc = net.scan()
    types = _types(doc)
    assert (types[U2], types[APP1], types[G1], types[unknown]) == ("User", "ServicePrincipal", "Group", "Unknown")
    assert net.group(doc)["complete"] and net.group(doc)["count"] == 2, "B8: the group of an assignment without a type"
    assert unknown in " ".join(net.wire.paths()), "B7: ARRI must ask for the group first"
    entries = doc["lists"]["group_members"]
    assert set(entries) == {G1, unknown}, "B7: an entry for each ID that ARRI reads as a group, and for no other ID"


@pytest.mark.parametrize("kind", ["Entra role", "Azure role"])
def test_m1_b7_a_404_gives_an_entry(net, kind) -> None:
    """M1: Microsoft can give 404 for a group that is there. Without the entry, nobody sees the doubt."""
    who = pid("6f")
    net.t.add(kind, who, cx.E_ADMIN if kind == "Entra role" else cx.READER, "/" if kind == "Entra role" else cx.sub(S1),
              pid("93"), ptype=None)
    doc = net.scan()
    assert _types(doc)[who] == "Unknown"
    entry = net.group(doc, who)
    assert (entry["group_found"], entry["complete"], entry["count"], entry["reason"]) == (False, True, 0, "")


@pytest.mark.parametrize("path", ["/v1.0/users", "/v1.0/servicePrincipals"])
def test_m2_b7_a_person_that_the_lists_do_not_show(net, path) -> None:
    """M2: after a failed list, ARRI reads the ID of a living person as a group. This gives 404."""
    who = U1 if path == "/v1.0/users" else APP1
    net.t.add("Entra role", APP1, cx.E_READER, "/", pid("93"))
    net.wire.on(path, cx.fail(403, "Authorization_RequestDenied"))
    doc = net.scan()
    assert {r["principal_type"] for r in doc["entra_role_assignments"] if r["principal_id"] == who} == {"Unknown"}
    entry = net.group(doc, who)
    assert (entry["group_found"], entry["complete"]) == (False, True)


@pytest.mark.parametrize("kind", ["Entra role", "Azure role"])
@pytest.mark.parametrize("answer, reason", [
    (cx.fail(403, "Authorization_RequestDenied"), "HTTP 403 Authorization_RequestDenied"),
    (cx.fail(503, "judgeBusy"), "HTTP 503 judgeBusy"),
    (cx.TIMEOUT, cx.TIME_OUT),
    (cx.text("<html>judge</html>"), cx.UNREADABLE),
], ids=["forbidden", "busy", "timeout", "unreadable"])
def test_b7_a_group_read_that_fails_keeps_an_entry(net, kind, answer, reason) -> None:
    """The holder can be a group. Without the entry, its members have a path that nobody sees."""
    net.t.assignments = [a for a in net.t.assignments if a.principal != G1]
    net.t.add("Azure role", U1, cx.OWNER, cx.sub(S1), pid("88"))
    role = cx.E_ADMIN if kind == "Entra role" else cx.READER
    net.t.add(kind, G1, role, "/" if kind == "Entra role" else cx.sub(S1), pid("89"), ptype=None)
    net.wire.on(f"/v1.0/groups/{G1}", answer)
    doc = net.scan()
    assert _types(doc)[G1] == "Unknown"
    bad(net.group(doc), reason, "B7")


def test_b7_the_type_that_azure_gives_stays(net) -> None:
    net.t.add("Azure role", pid("6e"), cx.READER, cx.sub(S1), pid("90"), ptype="Device")
    assert _types(net.scan())[pid("6e")] == "Device"
    assert not net.wire.to(f"/v1.0/groups/{pid('6e')}"), "B7: Azure gave the type, so no request is necessary"


# ===========================================================================
# B8 to B11. The groups
# ===========================================================================


def test_b8_a_group_that_is_not_there(net) -> None:
    net.t.delete(G1)
    entry = net.group(net.scan())
    assert (entry["group_found"], entry["complete"], entry["count"], entry["reason"]) == (False, True, 0, "")


@pytest.mark.parametrize("value", ["HiddenMembership", "hiddenmembership", "HIDDENMEMBERSHIP"])
def test_b8_a_group_with_hidden_members(net, value) -> None:
    net.wire.on(f"/v1.0/groups/{G1}", cx.ok({"id": G1, "displayName": "judge-group", "visibility": value}))
    bad(net.group(net.scan()), cx.HIDDEN, "B8")
    assert not [p for p in net.wire.paths() if "transitiveMembers" in p], "B8: ARRI read the hidden list"


@pytest.mark.parametrize("answer, reason", [
    (cx.fail(403, "Authorization_RequestDenied"), "HTTP 403 Authorization_RequestDenied"),
    (cx.REFUSED, cx.NETWORK),
    (cx.ok([]), cx.UNREADABLE),
], ids=["forbidden", "network", "unreadable"])
def test_b8_a_group_that_arri_cannot_read(net, answer, reason) -> None:
    net.wire.on(f"/v1.0/groups/{G1}", answer)
    bad(net.group(net.scan()), reason, "B8")


def test_b8_a_foreign_group_gets_no_request(net) -> None:
    net.t.add("Azure role", pid("39"), cx.READER, cx.sub(S1), pid("91"), ptype="ForeignGroup")
    bad(net.group(net.scan(), pid("39")), cx.FOREIGN, "B8")
    assert not [p for p in net.wire.paths() if pid("39") in p], "B8: a request for a foreign group"


def test_b9_a_nested_group_and_its_members(net) -> None:
    net.t.groups[G2] = "judge-inner"
    net.t.direct += [(G1, G2), (G2, U2)]
    doc = net.scan()
    assert net.group(doc)["complete"]
    assert {(m["member_id"], m["member_type"]) for m in doc["group_members"]} == {
        (U1, "User"), (APP1, "ServicePrincipal"), (G2, "Group"), (U2, "User"),
    }
    assert set(doc["lists"]["group_members"]) == {G1}, "B8: G2 holds no role, thus it has no entry"


def _nested(net, row: dict, count: int = 2) -> dict:
    user = {"@odata.type": "#microsoft.graph.user", "id": U1, "displayName": "judge-one"}
    net.wire.on(f"/v1.0/groups/{G1}/transitiveMembers", cx.page([user, {"@odata.type": "#microsoft.graph.group", "id": G2, **row}]))
    net.wire.on(f"/v1.0/groups/{G1}/transitiveMembers/$count", cx.text(str(count)))
    return net.group(net.scan())


@pytest.mark.parametrize("value", ["HiddenMembership", "hiddenmembership"])
def test_b9_a_nested_group_with_hidden_members(net, value) -> None:
    """The members of the nested group are not in the list, and the count can be equal."""
    bad(_nested(net, {"displayName": "judge-inner", "visibility": value}), cx.NESTED_HIDDEN, "B9")


@pytest.mark.parametrize("row", [{}, {"displayName": None}, {"displayName": ""}], ids=["absent", "null", "empty"])
def test_b9_a_nested_group_without_a_name(net, row) -> None:
    bad(_nested(net, row), cx.NESTED_UNREAD, "B9")


@pytest.mark.parametrize("value", [None, "Private", "Public"])
def test_b9_a_nested_group_that_arri_can_read(net, value) -> None:
    assert _nested(net, {"displayName": "judge-inner", "visibility": value})["complete"]


def test_b9_a_group_with_no_member_can_be_complete(net) -> None:
    net.t.direct = []
    entry = net.group(net.scan())
    assert (entry["complete"], entry["count"], entry["group_found"]) == (True, 0, True), "B6 is not for a group"


def test_b9_a_member_list_with_an_error(net) -> None:
    net.wire.on(f"/v1.0/groups/{G1}/transitiveMembers", cx.fail(403, "Authorization_RequestDenied"))
    bad(net.group(net.scan()), "HTTP 403 Authorization_RequestDenied", "B9")


def _count(net, answer) -> dict:
    net.wire.on(f"/v1.0/groups/{G1}/transitiveMembers/$count", answer)
    return net.group(net.scan())


def test_b10_fewer_rows_than_the_count(net) -> None:
    bad(_count(net, cx.text("3")), cx.count_text(2, 3), "B10")


@pytest.mark.parametrize("value", ["2", "1", "0", " 2\r\n"])
def test_b10_the_same_or_more_rows_than_the_count(net, value) -> None:
    assert _count(net, cx.text(value))["complete"], f"B10: the count {value!r}"


@pytest.mark.parametrize("answer", [
    cx.text(""), cx.text("many"), cx.text("-1"), cx.text("2.5"), cx.ok({"error": "judge"}), cx.ok(None),
    cx.fail(403, "Authorization_RequestDenied"), cx.fail(404), cx.fail(503), cx.TIMEOUT, cx.REFUSED, cx.CUT_BODY,
], ids=["empty", "text", "minus", "fraction", "object", "null", "403", "404", "503", "timeout", "network", "cut"])
def test_b10_no_usable_count(net, answer) -> None:
    bad(_count(net, answer), cx.NO_COUNT, "B10")


def test_b10_c4_the_count_gets_new_tries(net) -> None:
    path = f"/v1.0/groups/{G1}/transitiveMembers/$count"
    net.wire.on(path, cx.fail(429), cx.fail(503), cx.TIMEOUT, cx.text("2"))
    assert net.group(net.scan())["complete"] and len(net.wire.to(path)) == 4


def test_b10_c7_a_row_that_comes_two_times_does_not_hide_a_missing_member(net) -> None:
    """Three rows, but only two members. The count says three."""
    user = {"@odata.type": "#microsoft.graph.user", "id": pid("1a"), "displayName": "judge-one"}
    app = {"@odata.type": "#microsoft.graph.servicePrincipal", "id": APP1, "displayName": "judge-app"}
    net.wire.on(f"/v1.0/groups/{G1}/transitiveMembers", cx.page([user, app, {**user, "id": pid("1a").upper()}]))
    entry = _count(net, cx.text("3"))
    bad(entry, cx.count_text(2, 3), "B10")
    assert entry["count"] == 2


def test_b11_a_member_with_only_a_type_and_an_id(net) -> None:
    net.wire.on(f"/v1.0/groups/{G1}/transitiveMembers", cx.page([
        {"@odata.type": "#microsoft.graph.user", "id": U1, "displayName": None},
        {"@odata.type": "#microsoft.graph.servicePrincipal", "id": APP1},
    ]))
    doc = net.scan()
    assert net.group(doc)["complete"]
    assert {(m["member_id"], m["member_type"], m["name"]) for m in doc["group_members"]} == {
        (U1, "User", ""), (APP1, "ServicePrincipal", ""),
    }


def test_c7_a_member_without_an_id(net) -> None:
    net.wire.on(f"/v1.0/groups/{G1}/transitiveMembers", cx.page([
        {"@odata.type": "#microsoft.graph.user", "id": U1, "displayName": "judge-one"},
        {"@odata.type": "#microsoft.graph.user", "displayName": "judge-two"},
    ]))
    entry = _count(net, cx.text("1"))
    bad(entry, cx.NO_ID, "C7")


# ===========================================================================
# C5, C6. The document has no message and no token
# ===========================================================================


def test_c5_c6_no_message_and_no_token_in_the_document(net) -> None:
    for path in ("/v1.0/users", ROLES_PATH, f"/v1.0/groups/{G1}"):
        net.wire.on(path, cx.fail(403, cx.MESSAGE))
    net.azure.fail[S1] = ("later", cx.azure_error(403, cx.MESSAGE))
    text = json.dumps(net.scan())
    for part in (cx.MARK, cx.SECRET_ID, cx.TOKEN_PART, "Bearer"):
        assert part not in text, f"C5, C6: {part!r} is in the document"


# ===========================================================================
# B13. One group as a control (N1)
# ===========================================================================

GROUPS = "/v1.0/groups"


def _no_group_role(net, case: str = "no_group") -> None:
    """No living group holds a role. The tenant has two groups, thus Microsoft gives a next page."""
    net.t.groups[G2] = "judge-other-group"
    net.t.assignments = [a for a in net.t.assignments if a.principal != G1]
    net.t.add("Azure role", U1, cx.OWNER, cx.sub(S1), pid("88"))
    if case == "old_group":
        net.t.add("Azure role", pid("3e"), cx.READER, cx.sub(S1), pid("89"), ptype="Group")
    if case == "old_holder":
        net.t.add("Entra role", pid("3e"), cx.E_READER, "/", pid("89"))


@pytest.mark.parametrize("case", ["no_group", "old_group", "old_holder"])
def test_n1_b13_the_request(net, case) -> None:
    _no_group_role(net, case)
    doc = net.scan()
    sent = net.wire.to(GROUPS)
    assert len(sent) == 1, f"B13: {len(sent)} requests"
    assert sent[0].query == {"$select": "id", "$top": "1"}, f"B13: {sent[0].query}"
    assert "consistencylevel" not in sent[0].headers
    assert doc["metadata"]["sample_group"] == G1
    # It is no list, and ARRI does not read this group.
    assert set(doc["lists"]["group_members"]) == (set() if case == "no_group" else {pid("3e")})
    assert set(doc["lists"]) == {
        "users", "app_identities", "entra_role_assignments", "entra_role_names", "azure_role_assignments", "group_members",
    }
    assert not doc["group_members"] and not [p for p in net.wire.paths() if p.startswith(f"{GROUPS}/{G1}")]


@pytest.mark.parametrize("hidden", [False, True], ids=["readable", "hidden"])
def test_n1_b13_no_request_when_a_group_was_found(net, hidden) -> None:
    """Also with an old deleted group, and with a living group whose members are hidden."""
    net.t.add("Azure role", pid("3e"), cx.READER, cx.sub(S1), pid("89"), ptype="Group")
    net.t.hidden = {G1} if hidden else set()
    doc = net.scan()
    assert not net.wire.to(GROUPS) and doc["metadata"]["sample_group"] == ""


@pytest.mark.parametrize("case", ["403", "503", "unreadable", "foreign"])
def test_n1_b13_only_a_group_that_was_found_stops_the_request(net, case) -> None:
    """A group read that failed is no proof that this account can see groups. A foreign group is no proof also."""
    if case == "foreign":
        _no_group_role(net)
        net.t.add("Azure role", pid("39"), cx.READER, cx.sub(S1), pid("89"), ptype="ForeignGroup")
    else:
        net.t.groups = {G2: "judge-other-group", **net.t.groups}
        answer = cx.text("<html>judge</html>") if case == "unreadable" else cx.fail(int(case), "judgeError")
        net.wire.on(f"{GROUPS}/{G1}", answer)
    doc = net.scan()
    entry = net.group(doc, pid("39") if case == "foreign" else G1)
    assert (entry["complete"], entry["group_found"]) == (False, False), entry
    assert len(net.wire.to(GROUPS)) == 1, "B13: no request for the control"
    assert doc["metadata"]["sample_group"] == (G1 if case == "foreign" else G2)


@pytest.mark.parametrize("answer", [
    cx.fail(403, "Authorization_RequestDenied"), cx.fail(404, "Request_ResourceNotFound"), cx.fail(503, "judgeBusy"),
    cx.TIMEOUT, cx.REFUSED, cx.CUT_BODY, cx.text("<html>judge</html>"), cx.ok([]), cx.ok({}), cx.ok({"value": None}),
    cx.ok({"value": {"id": G1}}), cx.page([]), cx.page([None]), cx.page([{}]), cx.page([{"id": None}]), cx.page([{"id": ""}]),
    cx.page([{"id": 31}]),
], ids=["403", "404", "503", "timeout", "refused", "cut", "html", "list", "empty", "null", "object", "no_group", "null_row",
        "no_id", "null_id", "empty_id", "number_id"])
def test_n1_b13_no_usable_answer(net, answer) -> None:
    """The scan continues, and this is no problem of a list."""
    _no_group_role(net)
    net.wire.on(GROUPS, answer)
    doc = net.scan()
    assert doc["metadata"]["sample_group"] == ""
    lists = dict(doc["lists"])
    status = [*lists.pop("azure_role_assignments").values(), *lists.pop("group_members").values(), *lists.values()]
    assert status and all(x["complete"] for x in status), f"B13: {doc['lists']}"
    assert cx.MARK not in json.dumps(doc), "C5"


def test_n1_b13_a_next_page_gets_no_request(net) -> None:
    """Also when the first page is empty: "no group" is a correct answer then."""
    _no_group_role(net)
    net.wire.on(GROUPS, cx.page([], f"{cx.GRAPH}{GROUPS}?$select=id&$top=1&$skiptoken=1"))
    assert net.scan()["metadata"]["sample_group"] == "" and len(net.wire.to(GROUPS)) == 1


def test_n1_b13_c4_the_request_gets_new_tries(net) -> None:
    _no_group_role(net)
    net.wire.on(GROUPS, cx.fail(503, "judgeBusy"), cx.page([{"id": G2}]))
    assert net.scan()["metadata"]["sample_group"] == G2 and len(net.wire.to(GROUPS)) == 2
