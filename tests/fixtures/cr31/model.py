"""
A small simulated tenant for the CR-31 judge tests. This file is not a test.

- Tenant: the truth at one moment (users, app identities, groups with nesting,
  Azure and Entra role assignments).
- document(): the scan document that a correct scan gives (sections B and D),
  with the faults that a test adds.
- TruthLookup: a lookup that answers from the truth.
- serve(): the same tenant as a fake Microsoft Graph and a fake Azure client.
- expected(): the oracle. It reads only the truth, never a document. The judge
  wrote it on its own from the meaning of the states.
- build(), cleanup(): a random tenant and a random cleanup.
- story(), check(): one fixed cleanup with each state, and a run of
  `arri cleanup check` on it.

The hierarchy of the Azure scopes does not change:

    root (/) > judge-top > judge-low > S1, S2
                         > S3
    Each subscription has the resource groups rg-a and rg-ab. rg-a has one
    storage account.
"""

from __future__ import annotations

import copy
import random
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

_NAME = "_arri_judge_cr31_support"
if _NAME in sys.modules:
    cx = sys.modules[_NAME]
else:
    import importlib.util

    _spec = importlib.util.spec_from_file_location(_NAME, Path(__file__).resolve().parent / "judge_support.py")
    cx = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = cx
    _spec.loader.exec_module(cx)

pid = cx.pid
SUBS = tuple(cx.SUB_NAMES.items())
TOP, LOW = cx.mg("judge-top"), cx.mg("judge-low")
_PARENTS: dict[str, Optional[str]] = {"/": None, TOP: "/", LOW: TOP}
for _s, _p in ((cx.S1, LOW), (cx.S2, LOW), (cx.S3, TOP)):
    _PARENTS[cx.sub(_s)] = _p
    for _g in ("rg-a", "rg-ab"):
        _PARENTS[cx.rg(_g, _s)] = cx.sub(_s)
    _PARENTS[cx.res("judgeacct", "rg-a", _s)] = cx.rg("rg-a", _s)
AZURE_SCOPES = tuple(_PARENTS)
ENTRA_SCOPES = ("/", cx.UNIT)
DELETED_AT = "2026-12-20T23:30:00Z"
RESTORABLE = "2027-01-19"


def chain(scope: str) -> list[str]:
    """The scope and each scope above it."""
    out = [scope]
    while _PARENTS[out[-1]]:
        out.append(_PARENTS[out[-1]])
    return out


def covers(kind: str, wide: str, scope: str) -> bool:
    """The truth: does the first scope contain the second scope?"""
    if kind == "Entra role":
        return wide in (scope, "/")
    return wide in chain(scope)


def visible_in(scope: str) -> list[str]:
    """The subscriptions whose list gives an assignment at the scope."""
    return [s for s, _ in SUBS if covers("Azure role", scope, cx.sub(s)) or covers("Azure role", cx.sub(s), scope)]


@dataclass
class Assignment:
    kind: str  # "Azure role" or "Entra role"
    id: str
    principal: str
    ptype: Optional[str]  # The type that Azure gives. None: Azure gives no type.
    role: str
    scope: str

    @property
    def key(self) -> tuple:
        return (self.kind, self.id)


@dataclass
class Tenant:
    users: dict[str, str] = field(default_factory=dict)
    apps: dict[str, str] = field(default_factory=dict)
    groups: dict[str, str] = field(default_factory=dict)
    direct: list[tuple[str, str]] = field(default_factory=list)
    assignments: list[Assignment] = field(default_factory=list)
    disabled: set[str] = field(default_factory=set)
    hidden: set[str] = field(default_factory=set)
    managed: set[str] = field(default_factory=set)
    # Objects in the deleted items, and assignments below a deleted resource group.
    deleted: dict[str, str] = field(default_factory=dict)
    no_resource: set[str] = field(default_factory=set)

    def kind_of(self, oid: str) -> str:
        return "User" if oid in self.users else "ServicePrincipal" if oid in self.apps else "Group" if oid in self.groups else ""

    def name(self, oid: str) -> str:
        return self.users.get(oid) or self.apps.get(oid) or self.groups.get(oid) or ""

    def members(self, gid: str) -> list[str]:
        """The members of a group, and the members of its nested groups."""
        out: list[str] = []
        todo = [gid]
        while todo:
            at = todo.pop(0)
            for g, m in self.direct:
                if g == at and m not in out and m != gid:
                    out.append(m)
                    if m in self.groups:
                        todo.append(m)
        return out

    def add(self, kind: str, principal: str, role: str, scope: str, name: str, ptype: Any = "") -> Assignment:
        ident = cx.assignment_id(scope, name) if kind == "Azure role" else f"judge-Entra-{name[-2:]}"
        a = Assignment(kind, ident, principal, self.kind_of(principal) if ptype == "" else ptype, role, scope)
        self.assignments.append(a)
        return a

    def of(self, kind: str) -> list[Assignment]:
        return [a for a in self.assignments if a.kind == kind]

    def delete(self, oid: str) -> None:
        """
        Delete an account or a group. Entra drops its roles. Its Azure
        assignments stay. Azure keeps the type of a deleted group. Without it,
        the contract calls the members of that group not known (E5).
        """
        for a in self.assignments:
            if a.principal == oid and oid in self.groups and a.kind == "Azure role":
                a.ptype = "Group"
        for bag in (self.users, self.apps, self.groups):
            bag.pop(oid, None)
        self.direct = [(g, m) for g, m in self.direct if oid not in (g, m)]
        self.assignments = [a for a in self.assignments if a.principal != oid or a.kind == "Azure role"]


# ---------------------------------------------------------------------------
# The oracle
# ---------------------------------------------------------------------------


def holds(t: Tenant, person: str, kind: str, role: str, scope: str) -> bool:
    """The truth: does an object have the role at the scope or above it, directly or through a group?"""
    return any(
        a.kind == kind and a.role == role and covers(kind, a.scope, scope)
        and (a.principal == person or (a.principal in t.groups and person in t.members(a.principal)))
        for a in t.assignments
    )


def items(t: Tenant) -> dict[tuple, Any]:
    """Each item of the truth by its key. A group counts only when it has a role."""
    out: dict[tuple, Any] = {("user", u): u for u in t.users}
    out.update({("app identity", a): a for a in t.apps})
    out.update({a.key: a for a in t.assignments})
    for g in {a.principal for a in t.assignments}:
        if g in t.groups:
            out.update({("group member", g, m): (g, m) for m in t.members(g)})
    return out


def is_there(t: Tenant, key: tuple) -> bool:
    """The truth: is the item there now? A group does not need a role for this."""
    if key[0] == "group member":
        return key[1] in t.groups and key[2] in t.members(key[1])
    if key[0] in ("user", "app identity"):
        return key[1] in (t.users if key[0] == "user" else t.apps)
    return any(a.key == key for a in t.assignments)


def access_left(first: Tenant, now: Tenant, key: tuple) -> bool:
    """The truth: is the access of a removed item still there another way?"""
    if key[0] == "group member":
        _, g, m = key
        return any(holds(now, m, a.kind, a.role, a.scope) for a in first.assignments if a.principal == g)
    if key[0] in ("Azure role", "Entra role"):
        a = next(x for x in first.assignments if x.key == key)
        people = [a.principal]
        if a.principal in first.groups:
            people += [m for m in first.members(a.principal) if m not in first.groups]
        return any(holds(now, p, a.kind, a.role, a.scope) for p in people)
    return False


def expected(first: Tenant, now: Tenant) -> dict[tuple, str]:
    """The state of each item, when nothing goes wrong in the two scans."""
    old, new = items(first), items(now)
    out = {}
    for key in {**old, **new}:
        if key in old and is_there(now, key):
            out[key] = cx.STILL
        elif key not in old:
            out[key] = cx.NEW
        else:
            out[key] = cx.HELD if access_left(first, now, key) else cx.GONE
    return out


# ---------------------------------------------------------------------------
# The scan document
# ---------------------------------------------------------------------------


@dataclass
class Faults:
    """
    cut: a list that is not complete -> the keys of the rows that it lost. The
    name of a list: "users", "app_identities", "entra_role_assignments", a
    subscription ID, or ("group", ID).
    omit: rows that a complete list leaves out. An Azure key has a
    subscription at the end: the list of that subscription leaves it out.
    unread: groups whose object read fails.
    unclear: lookups with no clear answer: (kind, ID...).
    blind: kinds whose lookup always answers "not there", or ("Azure role",
    subscription) for each assignment that the subscription lists.
    """

    cut: dict[Any, set] = field(default_factory=dict)
    omit: set = field(default_factory=set)
    unread: set = field(default_factory=set)
    unclear: set = field(default_factory=set)
    blind: set = field(default_factory=set)

    def any(self) -> bool:
        return bool(self.cut or self.omit or self.unread or self.unclear or self.blind)


REASON = "HTTP 503 judgeError"


def document(t: Tenant, scan_id: str, faults: Optional[Faults] = None) -> dict[str, Any]:
    """The scan document of the truth, with faults."""
    f = faults or Faults()
    scan = cx.Scan(scan_id, SUBS)

    def left(name: Any, key: tuple) -> bool:
        return key in f.omit or key in f.cut.get(name, ())

    for u, name in t.users.items():
        if not left("users", ("user", u)):
            scan.user(u, name, u not in t.disabled)
    for a, name in t.apps.items():
        if not left("app_identities", ("app identity", a)):
            scan.app(a, name, "ManagedIdentity" if a in t.managed else "Application")
    in_users = {r["id"] for r in scan.users}
    in_apps = {r["id"] for r in scan.apps}
    holders: list[str] = []
    odd: dict[str, str] = {}

    def holder(oid: str, given: Optional[str]) -> str:
        """B7: the type of a role holder."""
        kind = given
        if not kind:
            if oid in in_users:
                kind = "User"
            elif oid in in_apps:
                kind = "ServicePrincipal"
            elif oid in f.unread:
                odd[oid] = REASON
                kind = "Unknown"
            else:
                kind = "Group" if oid in t.groups else "Unknown"
        if kind in ("Group", "ForeignGroup") and oid not in holders:
            holders.append(oid)
            if kind == "ForeignGroup":
                odd[oid] = cx.FOREIGN
        return kind

    for a in t.assignments:
        if a.kind == "Entra role":
            if not left("entra_role_assignments", a.key):
                scan.entra(a.id, a.principal, holder(a.principal, None), a.role, a.scope)
            continue
        found = [s for s in visible_in(a.scope) if not left(s, a.key) and (*a.key, s) not in f.omit]
        if found:
            tail = a.id.rsplit("/", 1)[-1][-2:]
            scan.azure(tail, a.principal, holder(a.principal, a.ptype), a.role, a.scope, found)
    for oid in list(dict.fromkeys(holders + list(odd))):
        if oid in odd:
            scan.group(oid, "", complete=False, reason=odd[oid], found=False)
        elif oid in f.unread:
            scan.group(oid, "", complete=False, reason=REASON, found=False)
        elif oid not in t.groups:
            scan.group(oid, "", found=False)
        elif oid in t.hidden:
            scan.group(oid, t.name(oid), complete=False, reason=cx.HIDDEN)
        else:
            cut = ("group", oid) in f.cut
            rows = [
                (m, t.kind_of(m), t.name(m)) for m in t.members(oid) if not left(("group", oid), ("group member", oid, m))
            ]
            nested = any(m in t.hidden for m in t.members(oid))
            scan.group(oid, t.name(oid), rows, not (cut or nested), REASON if cut else cx.NESTED_HIDDEN if nested else "")
    for name in f.cut:
        if not isinstance(name, tuple):
            scan.broke(name, REASON)
    return scan.doc()


class TruthLookup:
    """A lookup that answers from the truth, with the faults of a test."""

    def __init__(self, t: Tenant, faults: Optional[Faults] = None):
        self.t, self.f = t, faults or Faults()
        self.calls: list[tuple] = []

    def __call__(self, kind: str, row: dict) -> Any:
        from arri.cleanup_compare import Lookup

        key = (kind, row["group_id"], row["member_id"]) if kind == "group member" else (kind, row["id"])
        self.calls.append(key)
        t, f = self.t, self.f
        if key in f.unclear:
            return Lookup(result="unclear", reason=REASON, checked_at=cx.CHECKED)
        if kind == "group member":
            if key[1] in t.hidden or key[1] in f.unread or any(m in t.hidden for m in t.members(key[1])):
                return Lookup(result="unclear", reason=cx.HIDDEN, checked_at=cx.CHECKED)
            return Lookup(result="found" if is_there(t, key) else "not_there", checked_at=cx.CHECKED)
        if kind == "Azure role":
            if key[1] in t.no_resource:
                return Lookup(result="unclear", reason=cx.NO_RESOURCE, checked_at=cx.CHECKED)
            blind = kind in f.blind or any((kind, s) in f.blind for s in row["found_in"])
        else:
            blind = kind in f.blind
        there = key[1] in t.groups if kind == "group" else is_there(t, key)
        if there and not blind:
            return Lookup(result="found", checked_at=cx.CHECKED)
        until = RESTORABLE if key[1] in t.deleted else ""
        return Lookup(result="not_there", restorable_until=until, checked_at=cx.CHECKED)


def row_id(row: Any) -> tuple:
    """The key of a Row, in the form of the oracle."""
    if row.item == "group member":
        return (row.item, row.group_id, row.principal_id)
    return (row.item, row.principal_id if row.item in ("user", "app identity") else row.assignment_id)


# ---------------------------------------------------------------------------
# The same tenant behind Microsoft Graph and Azure
# ---------------------------------------------------------------------------

_LIST = {
    "/v1.0/users": "users",
    "/v1.0/servicePrincipals": "apps",
    "/v1.0/roleManagement/directory/roleAssignments": "entra",
    "/v1.0/roleManagement/directory/roleDefinitions": "names",
}


class Live:
    """
    The tenant as a service. t is the truth now: a test can replace it. omit:
    IDs that the lists leave out. size: the rows of one page.
    """

    def __init__(self, t: Tenant, size: int = 3):
        self.t, self.size = t, size
        self.omit: set[str] = set()
        self.wire = cx.Wire()
        self.wire.handler = self.answer
        self.azure = cx.FakeAzure()
        self.sync()

    def sync(self) -> None:
        """Give the Azure assignments of the truth to the fake client."""
        self.azure.rows[:] = [
            {
                "id": a.id, "scope": a.scope, "principal_id": a.principal, "principal_type": a.ptype, "role": a.role,
                "subs": [] if a.id in self.omit else visible_in(a.scope), "condition": None,
            }
            for a in self.t.of("Azure role")
        ]
        for ident in self.t.no_resource:
            self.azure.get[ident.lower()] = cx.azure_error(404, "ResourceGroupNotFound")

    def move(self, t: Tenant) -> None:
        self.t = t
        self.sync()

    # Graph -------------------------------------------------------------------

    def _row(self, oid: str) -> dict[str, Any]:
        t = self.t
        if oid in t.users:
            return {
                "@odata.type": "#microsoft.graph.user", "id": oid, "displayName": t.users[oid],
                "userPrincipalName": f"{t.users[oid]}@judge.invalid", "accountEnabled": oid not in t.disabled,
            }
        if oid in t.apps:
            return {
                "@odata.type": "#microsoft.graph.servicePrincipal", "id": oid, "displayName": t.apps[oid],
                "appId": pid("c" + oid[-1]), "accountEnabled": True,
                "servicePrincipalType": "ManagedIdentity" if oid in t.managed else "Application",
            }
        return {
            "@odata.type": "#microsoft.graph.group", "id": oid, "displayName": t.groups[oid],
            "visibility": "HiddenMembership" if oid in t.hidden else None,
        }

    def _entra(self, a: Assignment) -> dict[str, Any]:
        return {
            "id": a.id, "principalId": a.principal, "roleDefinitionId": cx.ENTRA_ROLES[a.role],
            "directoryScopeId": a.scope, "resourceScope": a.scope, "condition": None,
        }

    def _page(self, req: Any, rows: list) -> tuple:
        rows = [r for r in rows if r["id"] not in self.omit]
        at = int(req.query.get("$skiptoken", "0"))
        link = None
        if at + self.size < len(rows):
            base = re.sub(r"[?&]\$skiptoken=\d+", "", req.raw)
            link = f"{cx.GRAPH}{base}{'&' if '?' in base else '?'}$skiptoken={at + self.size}"
        return cx.page(rows[at : at + self.size], link)

    def answer(self, req: Any) -> Optional[tuple]:
        t, path = self.t, req.path
        what = _LIST.get(path)
        if what == "users":
            return self._page(req, [self._row(u) for u in t.users])
        if what == "apps":
            return self._page(req, [self._row(a) for a in t.apps])
        if what == "entra":
            return self._page(req, [self._entra(a) for a in t.of("Entra role")])
        if what == "names":
            return self._page(req, [{"id": g, "displayName": n} for n, g in cx.ENTRA_ROLES.items()])
        m = re.fullmatch(r"/v1\.0/groups/([^/]+)/transitiveMembers(/\$count)?", path)
        if m:
            if m.group(1) not in t.groups:
                return cx.fail(404, "Request_ResourceNotFound")
            members = t.members(m.group(1))
            return cx.text(str(len(members))) if m.group(2) else self._page(req, [self._row(x) for x in members])
        m = re.fullmatch(r"/v1\.0/(users|servicePrincipals|groups|directory/deletedItems)/([^/]+)", path)
        if m:
            bag = {"users": t.users, "servicePrincipals": t.apps, "groups": t.groups}.get(m.group(1))
            if bag is None:
                if m.group(2) in t.deleted:
                    return cx.ok({"id": m.group(2), "deletedDateTime": t.deleted[m.group(2)]})
            elif m.group(2) in bag:
                return cx.ok(self._row(m.group(2)))
            return cx.fail(404, "Request_ResourceNotFound")
        m = re.fullmatch(r"/v1\.0/roleManagement/directory/roleAssignments/(.+)", path)
        if m:
            for a in t.of("Entra role"):
                if a.id == m.group(1):
                    return cx.ok(self._entra(a))
            return cx.fail(404, "Request_ResourceNotFound")
        return None


# ---------------------------------------------------------------------------
# A random tenant and a random cleanup
# ---------------------------------------------------------------------------

ROLES = (cx.OWNER, cx.READER)
E_ROLES = (cx.E_ADMIN, cx.E_READER)
FOREIGN_GROUP = pid("39")


def _new_assignment(rng: random.Random, t: Tenant, names: Iterable[str]) -> None:
    people = [u for u in [*t.users, *t.apps, *t.groups] if u not in (cx.A_USER, cx.A_APP, cx.A_GROUP)]
    name = next(iter(names))
    if rng.random() < 0.65:
        scope, role = rng.choice(AZURE_SCOPES), rng.choice(ROLES)
        who = FOREIGN_GROUP if rng.random() < 0.05 else rng.choice(people)
        ptype = "ForeignGroup" if who == FOREIGN_GROUP else None if rng.random() < 0.15 else ""
        a = t.add("Azure role", who, role, scope, name, ptype)
    else:
        a = t.add("Entra role", rng.choice(people), rng.choice(E_ROLES), rng.choice(ENTRA_SCOPES), name)
        if rng.random() < 0.3:
            # The case of an Entra assignment ID counts: this is a different ID.
            a.id = a.id.lower()
    # Azure and Entra do not permit two equal assignments.
    same = [x for x in t.assignments if (x.kind, x.principal, x.role, x.scope) == (a.kind, a.principal, a.role, a.scope)]
    if len(same) > 1 or sum(x.key == a.key for x in t.assignments) > 1:
        t.assignments.pop()


def _names(rng: random.Random, start: int) -> Any:
    """Names of assignments. Sometimes a name comes again: only the full ID of an assignment is its key."""
    n = start
    while True:
        yield pid(f"{n:02x}")
        if rng.random() > 0.2:
            n += 1


def build(rng: random.Random) -> Tenant:
    """A random tenant. The anchor items stay in each scan, so no list is empty."""
    t = Tenant()
    t.users[cx.A_USER] = "judge-anchor"
    t.apps[cx.A_APP] = "judge-anchor-app"
    t.groups[cx.A_GROUP] = "judge-anchor-group"
    t.direct.append((cx.A_GROUP, cx.A_USER))
    t.add("Entra role", cx.A_USER, cx.E_ANCHOR, "/", pid("70"))
    t.add("Azure role", cx.A_GROUP, cx.MONITOR, TOP, pid("71"))
    for i, (s, _) in enumerate(SUBS):
        t.add("Azure role", cx.A_USER, cx.MONITOR, cx.sub(s), pid(f"7{i + 2}"))
    for i in range(1, rng.randint(3, 5)):
        t.users[pid(f"1{i}")] = f"judge-user-1{i}"
    for i in range(1, 3):
        t.apps[pid(f"2{i}")] = f"judge-app-2{i}"
    t.managed = {pid("22")}
    groups = [pid(f"3{i}") for i in range(1, rng.randint(3, 5))]
    for i, g in enumerate(groups):
        t.groups[g] = f"judge-group-3{i + 1}"
    people = [p for p in [*t.users, *t.apps] if p not in (cx.A_USER, cx.A_APP)]
    for i, g in enumerate(groups):
        for m in rng.sample(people, rng.randint(0, 3)):
            t.direct.append((g, m))
        for inner in groups[i + 1 :]:
            if rng.random() < 0.35:
                t.direct.append((g, inner))
    names = _names(rng, 0x80)
    for _ in range(rng.randint(6, 12)):
        _new_assignment(rng, t, names)
    return t


def cleanup(rng: random.Random, first: Tenant) -> Tenant:
    """A random cleanup, and some other changes. The anchors stay."""
    t = copy.deepcopy(first)
    anchors = (cx.A_USER, cx.A_APP, cx.A_GROUP)
    for a in list(t.assignments):
        if a.principal not in anchors and rng.random() < 0.35:
            t.assignments.remove(a)
    for edge in list(t.direct):
        if edge[0] != cx.A_GROUP and rng.random() < 0.2:
            t.direct.remove(edge)
    for oid in [*t.users, *t.apps, *t.groups]:
        if oid not in anchors and rng.random() < 0.12:
            t.delete(oid)
            if oid not in t.managed and rng.random() < 0.5:
                t.deleted[oid] = DELETED_AT
    t.disabled = {u for u in t.users if rng.random() < 0.1}
    if rng.random() < 0.3:
        t.users[pid("1f")] = "judge-user-1f"
        gone = [g for g in t.groups if g != cx.A_GROUP]
        if gone:
            t.direct.append((rng.choice(gone), pid("1f")))
    names = _names(rng, 0xB0)
    for _ in range(rng.randint(0, 3)):
        _new_assignment(rng, t, names)
    live = [g for g in t.groups if g != cx.A_GROUP]
    if live and rng.random() < 0.3:
        g, m = rng.choice(live), rng.choice([p for p in [*t.users, *t.apps] if p not in anchors] or [cx.A_USER])
        if (g, m) not in t.direct:
            t.direct.append((g, m))
    return t


def hide_groups(rng: random.Random, first: Tenant, now: Tenant) -> None:
    """Give some groups hidden members, in the two truths."""
    hide = {g for g in now.groups if g != cx.A_GROUP and rng.random() < 0.08}
    now.hidden |= hide
    first.hidden |= hide & set(first.groups)


def drop_resource_group(rng: random.Random, first: Tenant, now: Tenant) -> None:
    """Delete one resource group. Its assignments go away, and Azure answers ResourceGroupNotFound."""
    group = cx.rg("rg-a", rng.choice(SUBS)[0])
    inside = {x for x in AZURE_SCOPES if group in chain(x)}
    now.assignments = [x for x in now.assignments if x.scope not in inside]
    now.no_resource = {x.id for x in first.of("Azure role") if x.scope in inside}


def lose(rng: random.Random, t: Tenant, level: float) -> Faults:
    """Lists that are not complete, and groups that ARRI cannot read."""
    f = Faults()
    rows: dict[Any, list] = {
        "users": [("user", u) for u in t.users],
        "app_identities": [("app identity", x) for x in t.apps],
        "entra_role_assignments": [x.key for x in t.of("Entra role")],
    }
    for s, _ in SUBS:
        rows[s] = [x.key for x in t.of("Azure role") if s in visible_in(x.scope)]
    for g in t.groups:
        rows[("group", g)] = [("group member", g, m) for m in t.members(g)]
    for name, keys in rows.items():
        if rng.random() < level * 0.6:
            f.cut[name] = {k for k in keys if rng.random() < 0.5}
    f.unread = {g for g in t.groups if rng.random() < level * 0.4}
    return f


def second_faults(rng: random.Random, first: Tenant, now: Tenant, before: dict, level: float) -> Faults:
    """
    The faults of the second scan and of the lookup. A complete list can leave
    out only a row that the same list of the first scan has. The contract
    names the other case as a limit (section I).
    """
    f = lose(rng, now, level)
    rows = [(("user", r["id"]), None) for r in before["users"]]
    rows += [(("app identity", r["id"]), None) for r in before["app_identities"]]
    rows += [(("Entra role", r["id"]), None) for r in before["entra_role_assignments"]]
    rows += [(("Azure role", r["id"]), r["found_in"]) for r in before["azure_role_assignments"]]
    rows += [(("group member", r["group_id"], r["member_id"]), None) for r in before["group_members"]]
    for key, found_in in rows:
        if is_there(now, key) and rng.random() < level:
            if found_in is None:
                f.omit.add(key)
            else:
                some = rng.sample(found_in, rng.randint(1, len(found_in)))
                f.omit |= {(*key, s) for s in (found_in if rng.random() < 0.7 else some)}
        if rng.random() < level * 0.5:
            f.unclear.add(key)
    f.unclear |= {("group", g) for g in first.groups if rng.random() < level * 0.4}
    # The lookup of the first subscription can also be blind on its own: each
    # control of an item that it listed is then blind too.
    for kind in ("user", "app identity", "Entra role", "group", "Azure role", ("Azure role", cx.S1)):
        if rng.random() < level * 0.3:
            f.blind.add(kind)
    return f


# ---------------------------------------------------------------------------
# One fixed cleanup, for the tests of the output
# ---------------------------------------------------------------------------


def story() -> tuple[Tenant, Tenant]:
    """
    The tenant before and after one cleanup.

    - User 11 is deleted. A restore is possible. Its Azure assignment (84) stays.
    - User 12 lost Owner at rg-a (81). The group 31 still gives Owner.
    - User 13 lost Reader at rg-a of S2 (82), and still has Contributor at S2 (83).
    - User 12 lost an Entra role. User 14 left the group 31.
    - User 12 has Reader at S3 (85). A test can make S3 unreadable.
    - App identity 22 is new.
    """
    t = Tenant(
        users={cx.A_USER: "judge-anchor", **{pid(f"1{i}"): f"judge-user-1{i}" for i in range(1, 5)}},
        apps={cx.A_APP: "judge-anchor-app", cx.APP1: "judge-app-21"},
        groups={cx.A_GROUP: "judge-anchor-group", cx.G1: "judge-group-31"},
    )
    t.direct = [(cx.A_GROUP, cx.A_USER), (cx.G1, cx.U2), (cx.G1, pid("14"))]
    t.add("Entra role", cx.A_USER, cx.E_ANCHOR, "/", pid("70"))
    t.add("Azure role", cx.A_GROUP, cx.MONITOR, TOP, pid("71"))
    for i, (s, _) in enumerate(SUBS):
        t.add("Azure role", cx.A_USER, cx.MONITOR, cx.sub(s), pid(f"7{i + 2}"))
    t.add("Azure role", cx.G1, cx.OWNER, cx.sub(cx.S1), pid("80"))
    t.add("Azure role", cx.U2, cx.OWNER, cx.rg("rg-a"), pid("81"))
    t.add("Azure role", cx.U3, cx.READER, cx.rg("rg-a", cx.S2), pid("82"))
    t.add("Azure role", cx.U3, cx.CONTRIB, cx.sub(cx.S2), pid("83"))
    t.add("Azure role", cx.U1, cx.READER, cx.sub(cx.S2), pid("84"))
    t.add("Azure role", cx.U2, cx.READER, cx.sub(cx.S3), pid("85"))
    t.add("Entra role", cx.U2, cx.E_READER, "/", pid("86"))
    now = copy.deepcopy(t)
    now.assignments = [a for a in now.assignments if a.id.rsplit("/", 1)[-1][-2:] not in ("81", "82", "86")]
    now.delete(cx.U1)
    now.deleted[cx.U1] = DELETED_AT
    now.direct.remove((cx.G1, pid("14")))
    now.apps[cx.APP2] = "judge-app-22"
    return t, now


def check(
    monkeypatch: Any, tmp_path: Path, capsys: Any, first: Tenant, now: Any, *, before: Any = None, change: Any = None,
    **kwargs: Any,
) -> Any:
    """
    Run `arri cleanup check BEFORE`. now: the tenant now, or a Live. before: a
    function that changes the first document. change: a function (Live) that
    changes the answers of the second scan.
    """
    live = now if isinstance(now, Live) else Live(now)
    doc = document(first, cx.FIRST_ID)
    if before:
        before(doc)
    if change:
        change(live)
    path = cx.write_doc(tmp_path, doc)
    run = cx.run_cli(monkeypatch, tmp_path, capsys, ["cleanup", "check", str(path)], wire=live.wire, azure=live.azure, **kwargs)
    run.live, run.before, run.before_path = live, doc, path
    return run


def extra(doc: dict, rows: Iterable[tuple]) -> None:
    """Add Azure assignments to a scan document: (name, principal, type, role, scope, found_in)."""
    scan = cx.Scan()
    for name, principal, ptype, role, scope, found in rows:
        scan.azure(name, principal, ptype, role, scope, found)
    doc["azure_role_assignments"] += scan.azure_rows
    for s, entry in doc["lists"]["azure_role_assignments"].items():
        entry["count"] += sum(s in r["found_in"] for r in scan.azure_rows)
