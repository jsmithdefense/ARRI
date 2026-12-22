"""
Shared helpers for the CR-31 judge tests (the access cleanup check). This
file is not a test. The contract is version 7 of the CR-31 cleanup contract.

- the exact texts of the contract.
- Scan, pair(): a builder for scan documents (sections D2 to D5).
- FakeLookup, compare(): a run of compare_scans with a recorded lookup.
- Wire, install_wire(): a fake HTTPS wire below the real urllib.request. It
  records each request and each request that the contract does not permit.
- FakeAzure: a fake of the Azure authorization client class. It knows only the
  read calls of the contract.
- run_cli(): one `arri ...` command in this process, on the fakes.

Seams (judge choices, for the builder):
- Graph: the wire replaces http.client.HTTPSConnection. Thus each use of
  urllib.request reaches it, also with an own opener. The path that the tests
  give to read_list and read_object is the path of section B, thus it starts
  with /v1.0/.
- Waits: time.sleep, also a name `sleep` in an arri module.
- Azure: each arri module that holds the name AuthorizationManagementClient
  or enumerate_subscriptions gets the fake.
- Sign-in: arri.signin.status and arri.signin.get_credential.

IDs: only the form 00000000-0000-0000-0000-0000000000NN, and the IDs of
built-in Azure roles. Entra role IDs also have the placeholder form, because
the hygiene rule of the demo files knows only the Azure roles.
"""

from __future__ import annotations

import builtins
import copy
import csv
import http.client
import importlib
import importlib.util
import io
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Optional

_HERE = Path(__file__).resolve().parent
TESTS = _HERE.parent.parent
ROOT = TESTS.parent
SRC = ROOT / "src" / "arri"


def load(name: str, path: Path) -> Any:
    """Load a file as a module, one time."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


c22 = load("_arri_judge_cr22_support", _HERE.parent / "cr22" / "judge_support.py")
js = c22.js
pid = js.pid
S1, S2, S3 = pid("01"), pid("02"), pid("03")
TENANT = js.TENANT
SUBS = ((S1, "judge-sub-one"), (S2, "judge-sub-two"))
SUB_NAMES = {S1: "judge-sub-one", S2: "judge-sub-two", S3: "judge-sub-three"}

# ---------------------------------------------------------------------------
# The exact texts of the contract
# ---------------------------------------------------------------------------

GONE = "gone"
HELD = "gone, but the same access is still held another way"
STILL = "still there"
NEW = "new"
UNSURE = "could not confirm"
STATES = (GONE, HELD, STILL, NEW, UNSURE)
ITEMS = ("user", "app identity", "Azure role", "Entra role", "group member")
COLUMNS = (
    "state", "restorable_until", "other_roles_held", "item", "name", "account", "principal_type", "role",
    "scope_name", "scope", "group", "note", "principal_id", "group_id", "assignment_id", "first_scan",
    "second_scan", "checked_at",
)

EMPTY_LIST = "Microsoft gave an empty list."
HIDDEN = "The group has hidden members."
FOREIGN = "The group is in a different tenant."
NESTED_HIDDEN = "A nested group has hidden members."
NESTED_UNREAD = "A nested group could not be read."
NO_COUNT = "ARRI could not check the number of members."
NOT_TRUSTED = "The next page has an address that ARRI does not trust."
REPEATS = "The pages repeat."
NO_ID = "A row has no ID."
TIME_OUT = "time-out"
NETWORK = "network error"
UNREADABLE = "an answer that ARRI could not read"

DISABLED = "The account is disabled."
FIRST_NOT_FULL = "The first scan did not read the full list."
SECOND_NOT_FULL = "The second scan did not read the full list: "
FOUND_DIRECT = "The second scan did not list this item, but a direct check found it."
NOT_CHECKED = "ARRI could not check this item directly: "
NO_PROOF = "ARRI could not prove that this lookup works."
NO_RESOURCE = (
    "Azure says that the resource group or the resource is not there. It does not say that the assignment is gone."
)
GROUP_GONE = "The group is gone."
GROUP_NO_ROLE = "The group holds no role in the second scan."
ACCESS_UNKNOWN = "The item is gone. ARRI could not check if the same access is held another way: "
PIM = "ARRI does not read PIM eligible access. This can also be an activation that ended."
# E8: the first text of each pair is for an item that is not there. The second is for each other item.
RESTORE = "A restore of the deleted account or group can bring this back."
RESTORE_USABLE = "A restore of the deleted account or group can make this access usable again."
RESTORE_UNKNOWN = "ARRI could not check if a restore can bring this back."
USABLE_UNKNOWN = "ARRI could not check if a restore can make this access usable again."
PRINCIPAL_GONE = "The principal is gone, and this assignment stays."
NOT_KNOWN = "not known"
APP_AGAIN = "This app was deleted and made again with the same application ID."
# E5: the reasons that version 5 added.
NEW_HOLDER = "Microsoft did not find a role holder that is new in the second scan. It can be a new group."
NO_GROUP_PROOF = "Microsoft did not find a group, and ARRI could not prove that the group is gone."
OTHER_PARENT = "The same role is at a different management group, and ARRI cannot tell if it contains this one."
APP_NOT_CHECKED = "ARRI could not check if the app was made again."

NOT_READ = (
    "Not read: app permissions, app owners, last use, PIM eligible roles and group memberships, deny assignments, "
    "Azure Lighthouse access, and subscriptions that you did not select."
)
FIXED_NOTES = (
    '"The same access" means the same role at the same or a wider scope. ARRI does not compare the permissions of '
    "different roles.",
    '"Gone" means that the item was not active at the time of the check. It does not mean that it is permanently '
    "deleted, or that the person or app has no access.",
    "Microsoft can show or apply a change late. It documents up to 10 minutes for an Azure role, and up to one day in "
    "some cases, for example for a managed identity. An open sign-in can keep its access until its token ends.",
)
OTHER_ACCOUNT = "The two scans used different accounts. A different account can see different items."
PROTECT = "Protect these files. They have names and IDs."
DEMO_LINE = "DEMO MODE: ARRI compares two invented scans in the package. It makes no Azure call."
OTHER_TENANT = "This sign-in is for a different tenant than the first scan."
NO_TENANT = "ARRI cannot check that the two scans are from the same tenant."
QUESTION = "Select subscriptions to analyze (comma-separated numbers, or 0 for all): "


def count_text(read: int, counted: int) -> str:
    """B10."""
    return (
        f"ARRI read {read} members, and Microsoft counts {counted}. If you removed members a short time ago, "
        "run the check again later."
    )


def members_text(n: int, total: int) -> str:
    """E5: the members of a group P that have a path."""
    return f"{n} of {total} members of this group still have this role here."


def flat(text: Any) -> str:
    return " ".join(str(text).split())


# F8: the characters that change the direction of the text or the line.
ODD_CHARS = [0x2028, 0x2029, 0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)]


def safe(value: str) -> str:
    """F8: the text that the terminal and the CSV show."""
    return "".join("?" if ord(c) < 32 or 127 <= ord(c) < 160 or ord(c) in ODD_CHARS else c for c in value)


# ---------------------------------------------------------------------------
# Roles and scopes
# ---------------------------------------------------------------------------

OWNER, CONTRIB, READER, MONITOR = "Owner", "Contributor", "Reader", "Monitoring Reader"
AZURE_ROLES = {name: js.ROLE_GUIDS[name] for name in (OWNER, CONTRIB, READER, MONITOR)}
# Placeholder IDs with names of Entra roles.
E_ADMIN, E_READER, E_ANCHOR = "User Administrator", "Global Reader", "Directory Readers"
ENTRA_ROLES = {E_ADMIN: pid("e1"), E_READER: pid("e2"), E_ANCHOR: pid("e3")}
TENANT_SCOPE = "/"
UNIT = "/administrativeUnits/" + pid("e8")


def sub(s: str = S1) -> str:
    return js.sub_scope(s)


def rg(name: str = "rg-a", s: str = S1) -> str:
    return js.sub_scope(s, name)


def res(last: str = "judgeacct", group: str = "rg-a", s: str = S1) -> str:
    return js.sub_scope(s, group, "Microsoft.Storage/storageAccounts/" + last)


def mg(name: str = "judge-mg") -> str:
    return js.mg_scope(name)


def assignment_id(scope: str, name: str) -> str:
    base = "" if scope == "/" else scope.rstrip("/")
    return f"{base}/providers/Microsoft.Authorization/roleAssignments/{name}"


def scope_type(scope: str) -> str:
    low = scope.lower()
    if low == "/":
        return "root"
    if low.startswith("/providers/microsoft.management/managementgroups/"):
        return "management_group"
    if "/resourcegroups/" not in low:
        return "resource" if "/providers/" in low else "subscription"
    return "resource" if "/providers/" in low else "resource_group"


def sub_of(scope: str) -> Optional[str]:
    m = re.match(r"^/subscriptions/([^/]+)", scope, re.I)
    return m.group(1).lower() if m else None


# ---------------------------------------------------------------------------
# The scan documents
# ---------------------------------------------------------------------------

# The anchors. They are in both scans, so a control lookup has an item.
A_USER, A_APP, A_GROUP = pid("10"), pid("20"), pid("30")
U1, U2, U3 = pid("11"), pid("12"), pid("13")
APP1, APP2 = pid("21"), pid("22")
G1, G2, G3 = pid("31"), pid("32"), pid("33")
FIRST_ID, SECOND_ID = "cleanup_scan_20261220_090000", "cleanup_scan_20261221_100000"


def status(complete: bool = True, reason: str = "", count: int = 0, **more: Any) -> dict[str, Any]:
    return {"complete": complete, "reason": reason, "count": count, **more}


class Scan:
    """
    A scan document. Each method adds one row. doc() gives the document with
    correct counts. An incomplete list has the reason that a test gives.
    """

    def __init__(self, scan_id: str = FIRST_ID, subs: Iterable[tuple[str, str]] = SUBS, account: str = "judge-user"):
        day = scan_id[13:21]
        stamp = f"{day[:4]}-{day[4:6]}-{day[6:]}T{scan_id[22:24]}:{scan_id[24:26]}"
        self.meta = {
            "kind": "arri_cleanup_scan",
            "scan_format": 1,
            "scan_id": scan_id,
            "started_at": f"{stamp}:00+00:00",
            "finished_at": f"{stamp}:30+00:00",
            "arri_version": "0.3.0",
            "tenant_id": TENANT,
            "account": account,
            "sample_group": "",
        }
        self.subs = {s: name for s, name in subs}
        self.users: list[dict] = []
        self.apps: list[dict] = []
        self.entra_rows: list[dict] = []
        self.azure_rows: list[dict] = []
        self.members: list[dict] = []
        self.groups: dict[str, dict] = {}
        self.broken: dict[Any, str] = {}

    # Rows ------------------------------------------------------------------

    def user(self, uid: str, name: str = "", enabled: bool = True) -> str:
        name = name or f"judge-user-{uid[-2:]}"
        self.users.append({"id": uid, "name": name, "account": f"{name}@judge.invalid", "enabled": enabled})
        return uid

    def app(
        self, aid: str, name: str = "", kind: str = "Application", enabled: bool = True, app_id: Optional[str] = None,
    ) -> str:
        """app_id: the application ID. Without it, each app identity has its own."""
        name = name or f"judge-app-{aid[-2:]}"
        app_id = pid("c" + aid[-1].lower()) if app_id is None else app_id
        self.apps.append({"id": aid, "name": name, "app_id": app_id, "identity_type": kind, "enabled": enabled})
        return aid

    def entra(self, aid: str, principal: str, ptype: str = "User", role: str = E_ADMIN, scope: str = TENANT_SCOPE) -> str:
        self.entra_rows.append(
            {
                "id": aid, "principal_id": principal, "principal_type": ptype, "role_id": ENTRA_ROLES[role],
                "role_name": role, "scope": scope,
            }
        )
        return aid

    def azure(
        self, name: str, principal: str, ptype: str = "User", role: str = OWNER, scope: Optional[str] = None,
        found_in: Optional[Iterable[str]] = None, condition: bool = False, aid: Optional[str] = None,
    ) -> str:
        """Add an Azure role assignment. name: the last two hex digits of its name. Give its ID."""
        scope = scope or sub()
        found = sorted(found_in) if found_in else [sub_of(scope)]
        assert found[0], f"judge: give found_in for {scope}"
        aid = aid or assignment_id(scope, pid(name))
        self.azure_rows.append(
            {
                "id": aid, "principal_id": principal, "principal_type": ptype, "role_id": AZURE_ROLES[role],
                "role_name": role, "scope": scope, "scope_type": scope_type(scope), "found_in": found,
                "has_condition": condition,
            }
        )
        return aid

    def group(
        self, gid: str, name: str = "", members: Iterable[Any] = (), complete: bool = True, reason: str = "",
        found: bool = True,
    ) -> str:
        """Add a group_members entry. A member is an ID, or (ID, type), or (ID, type, name)."""
        self.groups[gid.lower()] = status(complete, reason, name=name or f"judge-group-{gid[-2:]}", group_found=found)
        for m in members:
            m = (m,) if isinstance(m, str) else tuple(m)
            mtype = m[1] if len(m) > 1 else "User"
            mname = m[2] if len(m) > 2 else f"judge-user-{m[0][-2:]}"
            self.members.append({"group_id": gid, "member_id": m[0], "member_type": mtype, "name": mname})
        return gid

    # Faults ----------------------------------------------------------------

    def broke(self, name: str, reason: str = "HTTP 503") -> "Scan":
        """Make one list not complete: a list name of D4, or a subscription ID."""
        self.broken[name] = reason
        return self

    def drop(self, kind: str, *ids: str) -> "Scan":
        """Take rows out. kind: users, apps, entra_rows, azure_rows, members (the member ID) or groups."""
        low = [i.lower() for i in ids]
        if kind == "groups":
            for gid in low:
                self.groups.pop(gid)
            self.members = [m for m in self.members if m["group_id"].lower() not in low]
            return self
        key = "member_id" if kind == "members" else "id"
        rows = getattr(self, kind)
        kept = [r for r in rows if r[key].lower() not in low]
        assert len(kept) < len(rows), f"judge: no row {ids} in {kind}"
        setattr(self, kind, kept)
        return self

    def sample(self, gid: str) -> "Scan":
        """B13: the group that Microsoft gave as a control. A scan has it only when it found no group of a role."""
        self.meta["sample_group"] = gid
        return self

    def drop_member(self, gid: str, mid: str) -> "Scan":
        kept = [m for m in self.members if (m["group_id"], m["member_id"]) != (gid, mid)]
        assert len(kept) == len(self.members) - 1
        self.members = kept
        return self

    # The document ------------------------------------------------------------

    def doc(self) -> dict[str, Any]:
        def one(name: str, rows: list) -> dict:
            return status(name not in self.broken, self.broken.get(name, ""), len(rows))

        lists = {
            "users": one("users", self.users),
            "app_identities": one("app_identities", self.apps),
            "entra_role_assignments": one("entra_role_assignments", self.entra_rows),
            "entra_role_names": status(
                "entra_role_names" not in self.broken, self.broken.get("entra_role_names", ""), len(ENTRA_ROLES)
            ),
            "azure_role_assignments": {
                s: status(
                    s not in self.broken, self.broken.get(s, ""),
                    sum(s in r["found_in"] for r in self.azure_rows), name=name,
                )
                for s, name in self.subs.items()
            },
            "group_members": {
                g: {**st, "count": sum(m["group_id"].lower() == g for m in self.members)} for g, st in self.groups.items()
            },
        }
        return copy.deepcopy(
            {
                "metadata": self.meta,
                "lists": lists,
                "users": self.users,
                "app_identities": self.apps,
                "entra_role_assignments": self.entra_rows,
                "azure_role_assignments": self.azure_rows,
                "group_members": self.members,
            }
        )


def anchor(scan: Scan) -> None:
    """Items that stay in both scans. Their roles are not the roles of the tests."""
    scan.user(A_USER, "judge-anchor")
    scan.app(A_APP, "judge-anchor-app")
    scan.group(A_GROUP, "judge-anchor-group", [(A_USER, "User", "judge-anchor")])
    scan.entra("judge-entra-anchor", A_APP, "ServicePrincipal", E_ANCHOR)
    for s in scan.subs:
        scan.azure("4" + s[-1], A_APP, "ServicePrincipal", MONITOR, sub(s))
        scan.azure("5" + s[-1], A_GROUP, "Group", MONITOR, sub(s))


def pair(both: Optional[Callable[[Scan], Any]] = None, **kwargs: Any) -> tuple[Scan, Scan]:
    """Give the first and the second scan. both() adds the same rows to the two scans."""
    out = []
    for scan_id in (FIRST_ID, SECOND_ID):
        scan = Scan(scan_id, **kwargs)
        anchor(scan)
        if both:
            both(scan)
        out.append(scan)
    return out[0], out[1]


# ---------------------------------------------------------------------------
# The compare
# ---------------------------------------------------------------------------

CHECKED = "2026-12-21T10:05:00+00:00"


def row_key(kind: str, row: dict) -> tuple:
    if kind == "group member":
        return (kind, row["group_id"].lower(), row["member_id"].lower())
    return (kind, row["id"] if kind == "Entra role" else row["id"].lower())


def azure_key(row: dict) -> tuple:
    """Version 5: the key of an Azure assignment."""
    return ("Azure role", *(row[k].lower() for k in ("id", "principal_id", "role_id")))


class FakeLookup:
    """
    The lookup of a test. It records each call.

    An item that is in the second scan is found. An other item is not there.
    For an Azure assignment, "the item" is its ID, its principal and its role.
    A group is found, but not when the second scan has group_found false for
    it. set() gives an other answer. blind(kind) makes each answer of one kind
    "not_there".
    """

    def __init__(self, after: Any = None):
        self.calls: list[tuple] = []
        self.rows: list[tuple[str, dict]] = []
        self.answers: dict[tuple, dict] = {}
        self.blind_kinds: set[str] = set()
        self.after: dict = {}
        if after is not None:
            self.use(after)

    def use(self, after: Any) -> "FakeLookup":
        self.after = after.doc() if isinstance(after, Scan) else after
        self.known = {row_key("user", r) for r in self.after["users"]}
        self.known |= {row_key("app identity", r) for r in self.after["app_identities"]}
        self.known |= {row_key("Entra role", r) for r in self.after["entra_role_assignments"]}
        self.known |= {azure_key(r) for r in self.after["azure_role_assignments"]}
        self.known |= {row_key("group member", r) for r in self.after["group_members"]}
        return self

    def set(self, kind: str, ident: Any, result: str, reason: str = "", restorable: str = "") -> "FakeLookup":
        """ident: an ID, or (group ID, member ID) for a group member."""
        if kind == "group member":
            key: tuple = (kind, ident[0].lower(), ident[1].lower())
        else:
            key = (kind, ident if kind == "Entra role" else ident.lower())
        self.answers[key] = {"result": result, "reason": reason, "restorable_until": restorable}
        return self

    def blind(self, *kinds: str) -> "FakeLookup":
        self.blind_kinds |= set(kinds)
        return self

    def __call__(self, kind: str, row: dict) -> Any:
        from arri.cleanup_compare import Lookup

        assert kind in ITEMS + ("group",), f"H: the lookup got the kind {kind!r}"
        key = row_key(kind, row)
        self.calls.append(key)
        self.rows.append((kind, dict(row)))
        if key in self.answers:
            return Lookup(checked_at=CHECKED, **self.answers[key])
        if kind in self.blind_kinds:
            return Lookup(result="not_there", checked_at=CHECKED)
        if kind == "group":
            entry = self.after["lists"]["group_members"].get(key[1])
            there = entry is None or entry["group_found"]
        else:
            there = (azure_key(row) if kind == "Azure role" else key) in self.known
        return Lookup(result="found" if there else "not_there", checked_at=CHECKED)

    def count(self, kind: str, ident: Any = None) -> int:
        """The number of calls of one kind, or for one item."""
        if ident is None:
            return sum(c[0] == kind for c in self.calls)
        want = (kind, ident[0].lower(), ident[1].lower()) if kind == "group member" else (
            kind, ident if kind == "Entra role" else ident.lower()
        )
        return self.calls.count(want)


@dataclass
class Result:
    rows: list
    lookup: Any

    def _one(self, item: str, **want: str) -> Any:
        hits = [
            r for r in self.rows
            if r.item == item
            and all(
                (getattr(r, k) == v) if (item, k) == ("Entra role", "assignment_id") else (getattr(r, k).lower() == v.lower())
                for k, v in want.items()
            )
        ]
        assert len(hits) == 1, f"{item} {want}: {len(hits)} rows"
        assert hits[0].state in STATES, f"E: the state {hits[0].state!r} is not in the contract"
        return hits[0]

    def user(self, uid: str) -> Any:
        return self._one("user", principal_id=uid)

    def app(self, aid: str) -> Any:
        return self._one("app identity", principal_id=aid)

    def azure(self, aid: str, **want: str) -> Any:
        """want: more columns, when two rows have the same assignment ID."""
        return self._one("Azure role", assignment_id=aid, **want)

    def entra(self, aid: str) -> Any:
        return self._one("Entra role", assignment_id=aid)

    def member(self, gid: str, mid: str) -> Any:
        return self._one("group member", group_id=gid, principal_id=mid)

    def states(self) -> dict[str, int]:
        return {s: sum(r.state == s for r in self.rows) for s in STATES}


def compare(before: Any, after: Any, lookup: Any = None) -> Result:
    """Run compare_scans on two documents (or Scan builders)."""
    from arri.cleanup_compare import compare_scans

    b = before.doc() if isinstance(before, Scan) else before
    a = after.doc() if isinstance(after, Scan) else after
    if lookup is None:
        lookup = FakeLookup()
    if isinstance(lookup, FakeLookup) and not lookup.after:
        lookup.use(a)
    return Result(list(compare_scans(b, a, lookup)), lookup)


def assert_not_gone(row: Any, why: str) -> None:
    """The worst error of the contract: a false gone."""
    assert row.state != GONE, f"FALSE GONE: {why}. Note: {row.note!r}"


# ---------------------------------------------------------------------------
# The wire below urllib.request
# ---------------------------------------------------------------------------

GRAPH = "https://graph.microsoft.com"
# The message of each Graph and Azure error. No output shows it.
MARK = "judge-message-of-microsoft"
SECRET_ID = pid("ab")
MESSAGE = f"{MARK}: the object {SECRET_ID} is not in the tenant"

_FORBIDDEN = (
    (re.compile(r"/groups/[^/]+/members(/|\?|$)", re.I), "/groups/{id}/members"),
    (re.compile(r"\$expand", re.I), "$expand"),
    (re.compile(r"\$batch", re.I), "$batch"),
    (re.compile(r"/beta(/|$)", re.I), "/beta/"),
    (re.compile(r"directoryRoles", re.I), "directoryRoles"),
)


@dataclass
class Request:
    method: str
    host: str
    raw: str  # The path and the query as they are on the wire.
    path: str  # The path, decoded.
    query: dict[str, str]
    headers: dict[str, str]

    @property
    def token(self) -> str:
        return self.headers.get("authorization", "").removeprefix("Bearer ")


def ok(obj: Any, code: int = 200) -> tuple:
    return ("reply", code, {"Content-Type": "application/json"}, json.dumps(obj).encode("utf-8"))


def page(rows: Any, link: Any = None) -> tuple:
    """One page of a list. link: the @odata.nextLink."""
    body: dict[str, Any] = {"@odata.context": "judge", "value": rows}
    if link is not None:
        body["@odata.nextLink"] = link
    return ok(body)


def text(value: str, code: int = 200) -> tuple:
    return ("reply", code, {"Content-Type": "text/plain"}, value.encode("utf-8"))


def fail(code: int, error: Any = "judgeError", headers: Optional[dict] = None) -> tuple:
    """An HTTP error. Its message holds the marker and an object ID."""
    body = json.dumps({"error": {"code": error, "message": MESSAGE, "innerError": {"request-id": SECRET_ID}}})
    return ("reply", code, dict(headers or {}), body.encode("utf-8"))


# Failures without a full HTTP answer. "early": in the send. "late": in the wait for the reply.
TIMEOUT = ("raise", "late", lambda: TimeoutError("judge: timed out"))
TIMEOUT_EARLY = ("raise", "early", lambda: TimeoutError("judge: timed out"))
REFUSED = ("raise", "early", lambda: ConnectionRefusedError(61, "judge: refused"))
RESET = ("raise", "late", lambda: ConnectionResetError(54, "judge: reset"))
HANG_UP = ("raise", "late", lambda: http.client.RemoteDisconnected("judge: no response"))
SLOW_BODY = ("body", TimeoutError)
CUT_BODY = ("cut",)


class _Sock:
    def __init__(self, handle: Any):
        self._handle = handle

    def makefile(self, *args: Any, **kwargs: Any) -> Any:
        return self._handle


class _SlowFile(io.BytesIO):
    """The headers come, and then the body gives a time-out."""

    def __init__(self, head: bytes, error: type):
        super().__init__(head)
        self._head, self._error = len(head), error

    def _check(self) -> None:
        if self.tell() >= self._head:
            raise self._error("judge: the body timed out")

    def read(self, *args: Any) -> bytes:
        self._check()
        return super().read(*args)

    def readinto(self, buffer: Any) -> int:
        self._check()
        return super().readinto(buffer)


class Wire:
    """
    A fake Microsoft Graph on the wire.

    on(target, *answers): target is a path (with or without the query). The
    last answer repeats. handler: a function (Request) -> answer or None, for
    each request without a route. A request without an answer gives HTTP 400,
    and unknown records it: thus a mistake in a test is never a 404.
    violations: each request that the contract does not permit (B12, C3, C6).
    """

    def __init__(self) -> None:
        self.routes: dict[str, list] = {}
        self.requests: list[Request] = []
        self.unknown: list[str] = []
        self.violations: list[str] = []
        self.handler: Optional[Callable[[Request], Any]] = None
        self.hook: Optional[Callable[[Request], None]] = None

    def on(self, target: str, *answers: tuple) -> "Wire":
        self.routes[target.removeprefix(GRAPH)] = list(answers)
        return self

    def take(self, req: Request) -> tuple:
        self.requests.append(req)
        # A list that has no end must not stop the test run.
        assert len(self.requests) < 3000, "judge: 3000 requests in one test. ARRI reads the same pages again and again"
        if req.host != "graph.microsoft.com":
            self.violations.append(f"a request to the host {req.host}")
        if req.method != "GET":
            self.violations.append(f"the method {req.method} for {req.raw}")
        seen = urllib.parse.unquote(req.raw)
        for pattern, name in _FORBIDDEN:
            if pattern.search(seen):
                self.violations.append(f"B12: {name} in {req.raw}")
        if not req.path.startswith("/v1.0/"):
            self.violations.append(f"the path {req.path} is not in v1.0")
        if not req.headers.get("authorization", "").startswith("Bearer "):
            self.violations.append(f"no token for {req.raw}")
        if self.hook:
            self.hook(req)
        for key in (req.raw, req.path):
            if key in self.routes:
                queue = self.routes[key]
                return queue.pop(0) if len(queue) > 1 else queue[0]
        answer = self.handler(req) if self.handler else None
        if answer is None:
            self.unknown.append(req.raw)
            return fail(400, "judgeNoRoute")
        return answer

    # Reads -------------------------------------------------------------------

    def to(self, path: str) -> list[Request]:
        """The requests to one decoded path."""
        return [r for r in self.requests if r.path == path]

    def paths(self) -> list[str]:
        return [r.path for r in self.requests]


def install_wire(monkeypatch: Any, wire: Wire) -> Any:
    """Put the wire below urllib. Block sockets. Replace time.sleep. Give the sleep recorder."""

    class Connection:
        debuglevel = 0
        default_port = 443
        _http_vsn = 11
        _http_vsn_str = "HTTP/1.1"

        def __init__(self, host: str, port: Any = None, timeout: Any = None, *args: Any, **kwargs: Any):
            self.host = str(host).split(":")[0]
            self.sock = None
            self._answer: Any = None

        def set_debuglevel(self, level: Any) -> None:
            pass

        def set_tunnel(self, *args: Any, **kwargs: Any) -> None:
            raise AssertionError("judge: a proxy tunnel")

        def request(self, method: str, url: str, body: Any = None, headers: Any = None, **kwargs: Any) -> None:
            parts = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
            low = {str(k).lower(): str(v) for k, v in dict(headers or {}).items()}
            self._answer = wire.take(Request(method, self.host, url, urllib.parse.unquote(parts.path), query, low))
            self._method = method
            if self._answer[:2] == ("raise", "early"):
                raise self._answer[2]()

        def getresponse(self) -> Any:
            answer = self._answer
            if answer[0] == "raise":
                raise answer[2]()
            code, extra, body = (200, {}, b'{"value": []}') if answer[0] != "reply" else answer[1:]
            lines = [f"HTTP/1.1 {code} judge"] + [f"{k}: {v}" for k, v in extra.items()]
            size = len(body) + (50 if answer[0] == "cut" else 0)
            if code not in (204, 304):
                lines.append(f"Content-Length: {size}")
            head = "\r\n".join(lines + ["Connection: close", "", ""]).encode("latin-1")
            handle = _SlowFile(head, answer[1]) if answer[0] == "body" else io.BytesIO(head + body)
            response = http.client.HTTPResponse(_Sock(handle), method=self._method)
            response.begin()
            return response

        def close(self) -> None:
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", Connection)
    monkeypatch.setattr(http.client, "HTTPConnection", Connection)
    # Each new opener reads the certificates of the system. The fake wire does
    # not use them, and the read is slow.
    monkeypatch.setattr(http.client, "_create_https_context", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(urllib.request, "getproxies", lambda: {})
    monkeypatch.setattr(urllib.request, "_opener", None)
    js.block_network(monkeypatch)
    new_modules()
    return js.install_sleep(monkeypatch)


def check_wire(wire: Wire) -> None:
    """B12, C3, C6, J20: each request is a permitted request."""
    assert not wire.violations, f"these requests are not permitted: {wire.violations[:5]}"


class Credential(js.FakeCredential):
    """A sign-in that gives a new token for each call. fail_after: the call that raises error."""

    def __init__(self, tenant: Any = TENANT, username: str = "judge-user", fail_after: Optional[int] = None, error: Any = None):
        super().__init__()
        self.tenant_id, self.username = tenant, username
        self.fail_after, self.error = fail_after, error
        self.tokens: list[str] = []

    def get_token(self, *scopes: str, **kwargs: Any) -> Any:
        self.token_requests.append(scopes)
        if self.fail_after is not None and len(self.token_requests) > self.fail_after:
            raise self.error
        self.tokens.append(f"judge-token-{len(self.tokens) + 1:04d}")
        return SimpleNamespace(token=self.tokens[-1], expires_on=4102444800)


TOKEN_PART = "judge-token-"

# ---------------------------------------------------------------------------
# The fake Azure client
# ---------------------------------------------------------------------------


def azure_error(code: int, error: Optional[str]) -> Exception:
    """The exception of the Azure SDK for one HTTP answer. Its message holds the marker."""
    from azure.core import exceptions as ex

    kinds = {401: ex.ClientAuthenticationError, 404: ex.ResourceNotFoundError}
    reply = c22._Reply(code, error)
    return kinds.get(code, ex.HttpResponseError)(message=MESSAGE, response=reply)


class FakeAzure:
    """
    A fake for AuthorizationManagementClient: the class itself is the factory.

    rows: the assignments, as dicts with id, scope, principal_id,
    principal_type, role (a name or a GUID), subs (who lists it), condition.
    fail: subscription ID -> (where, exception). where is "assignments",
    "later" (after the first row), "definitions" or "client".
    get: assignment ID in lower case -> an exception, None or an answer.
    """

    def __init__(self, rows: Optional[list] = None):
        self.rows: list[dict] = rows if rows is not None else []
        self.fail: dict[str, tuple[str, Exception]] = {}
        self.get: dict[str, Any] = {}
        self.hook: Optional[Callable[[str, str], None]] = None
        self.calls: list[tuple[str, str, str]] = []
        self.violations: list[str] = []

    def add(self, name: str, principal: str, ptype: Optional[str] = "User", role: str = OWNER, scope: Optional[str] = None,
            subs: Optional[list[str]] = None, condition: Optional[str] = None, aid: Optional[str] = None) -> str:
        scope = scope or sub()
        aid = assignment_id(scope, pid(name)) if aid is None else aid
        self.rows.append(
            {
                "id": aid, "scope": scope, "principal_id": principal, "principal_type": ptype, "role": role,
                "subs": subs or [sub_of(scope)], "condition": condition,
            }
        )
        return aid

    def _object(self, row: dict, s: str) -> SimpleNamespace:
        guid = AZURE_ROLES.get(row["role"], row["role"])
        return SimpleNamespace(
            id=row["id"], name=(row["id"] or "").rsplit("/", 1)[-1], scope=row["scope"], principal_id=row["principal_id"],
            principal_type=row["principal_type"], condition=row.get("condition"),
            condition_version="2.0" if row.get("condition") else None,
            role_definition_id=f"{sub(s)}/providers/Microsoft.Authorization/roleDefinitions/{guid.upper()}",
        )

    def __call__(self, credential: Any = None, subscription_id: str = "", *args: Any, **kwargs: Any) -> Any:
        fake, s = self, subscription_id.lower()
        where, error = self.fail.get(s, ("", None))
        self.calls.append((s, "client", ""))
        if where == "client":
            raise error

        def note(op: str, arg: str) -> None:
            fake.calls.append((s, op, arg))
            if fake.hook:
                fake.hook(op, arg)

        class Part:
            def __getattr__(self, name: str) -> Any:
                if name.startswith("__"):
                    raise AttributeError(name)
                fake.violations.append(f"the Azure call {name}")
                raise AssertionError(f"judge: the Azure call {name} is not permitted")

        class Definitions(Part):
            def list(self, scope: str, **kw: Any) -> Any:
                note("definitions", scope)
                if where == "definitions":
                    raise error
                return iter(
                    SimpleNamespace(
                        id=f"{sub(s)}/providers/Microsoft.Authorization/roleDefinitions/{guid}", name=guid, role_name=name,
                        permissions=[],
                    )
                    for name, guid in AZURE_ROLES.items()
                )

        class Assignments(Part):
            def list_for_scope(self, scope: str, **kw: Any) -> Any:
                note("assignments", scope)
                rows = [fake._object(r, s) for r in fake.rows if s in [x.lower() for x in r["subs"]]]
                if where == "assignments":
                    raise error

                def pages() -> Any:
                    yield from rows[:1] if where == "later" else rows
                    if where == "later":
                        raise error

                return pages()

            def get_by_id(self, role_assignment_id: str, *a: Any, **kw: Any) -> Any:
                note("get", role_assignment_id)
                low = role_assignment_id.lower()
                if low in fake.get:
                    answer = fake.get[low]
                    if isinstance(answer, BaseException):
                        raise answer
                    return answer
                for r in fake.rows:
                    if r["id"].lower() == low:
                        return fake._object(r, s)
                raise azure_error(404, "RoleAssignmentNotFound")

        return SimpleNamespace(role_definitions=Definitions(), role_assignments=Assignments(), close=lambda: None)

    def gets(self) -> list[str]:
        return [arg for _, op, arg in self.calls if op == "get"]


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------

NEW_MODULES = ("graph_list", "cleanup_scan", "cleanup_compare")


def new_modules() -> list[Any]:
    """Import the new modules, so that the seams reach them. Before the code exists, give []."""
    out = []
    for name in NEW_MODULES:
        try:
            out.append(importlib.import_module(f"arri.{name}"))
        except ModuleNotFoundError as exc:
            if exc.name != f"arri.{name}":
                raise
    return out


def set_everywhere(monkeypatch: Any, name: str, value: Any) -> None:
    """Replace a name in each arri module that holds it."""
    for key, mod in list(sys.modules.items()):
        if (key == "arri" or key.startswith("arri.")) and hasattr(mod, name) and not key.startswith("arri.demo"):
            monkeypatch.setattr(mod, name, value)


@dataclass
class Cli:
    code: int
    out: str
    err: str
    reports: Path
    prompts: list[str] = field(default_factory=list)

    @property
    def all(self) -> str:
        return self.out + self.err

    def files(self, prefix: str = "") -> list[Path]:
        return sorted(p for p in self.reports.rglob("*") if p.is_file() and p.name.startswith(prefix)) if self.reports.is_dir() else []

    def scans(self) -> list[dict]:
        return [json.loads(p.read_text(encoding="utf-8")) for p in self.files("cleanup_scan_")]

    def csv_path(self) -> Path:
        (path,) = self.files("cleanup_check_")
        return path

    def rows(self) -> list[dict]:
        return read_csv(self.csv_path())

    def error_line(self) -> str:
        """A4: one line on stderr and no traceback."""
        assert "Traceback" not in self.all, f"A4: a traceback shows: {self.err[-1500:]}"
        lines = [x for x in self.err.splitlines() if x.strip()]
        assert len(lines) == 1, f"A4: stderr has {len(lines)} lines: {self.err!r}"
        return lines[0]


def read_csv(path: Any) -> list[dict]:
    with open(path, encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def run_cli(
    monkeypatch: Any, tmp_path: Path, capsys: Any, argv: list[str], *, azure: Any = None, wire: Optional[Wire] = None,
    credential: Any = None, subs: Any = SUBS, answer: Any = "0", sign_in: Any = None, encoding: Optional[str] = None,
) -> Cli:
    """
    Run `arri ARGV` on the fakes. subs: the subscriptions that Azure lists, or
    an exception. answer: the text for the question about the subscriptions, or
    an exception. sign_in: an exception of get_credential. encoding: the text
    encoding of the terminal. An other character is then an error of print().
    A question that is not the question of the contract stops the test.
    """
    from arri import engine, main, signin

    reports = js.clean_env(monkeypatch, tmp_path)
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(work)
    wire = wire or Wire()
    azure = azure if azure is not None else FakeAzure()
    credential = credential or Credential()
    install_wire(monkeypatch, wire)
    prompts: list[str] = []

    def fake_input(prompt: str = "") -> str:
        prompts.append(str(prompt))
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def list_subscriptions(*args: Any, **kwargs: Any) -> Any:
        if isinstance(subs, BaseException):
            raise subs
        return [{"id": s, "name": n, "state": "Enabled"} for s, n in subs]

    def no_model(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("judge: the cleanup check called a model")

    def get_credential(*args: Any, **kwargs: Any) -> Any:
        if sign_in is not None:
            raise sign_in
        return credential

    who = {"signed_in": True, "username": credential.username, "tenant_id": credential.tenant_id, "signed_in_at": None}
    monkeypatch.setattr(signin, "status", lambda *a, **k: dict(who))
    monkeypatch.setattr(signin, "get_credential", get_credential)
    set_everywhere(monkeypatch, "enumerate_subscriptions", list_subscriptions)
    set_everywhere(monkeypatch, "AuthorizationManagementClient", azure)
    set_everywhere(monkeypatch, "complete_json_with_usage", no_model)
    monkeypatch.setattr(engine, "complete_json_with_usage", no_model)
    monkeypatch.setattr(builtins, "input", fake_input)
    monkeypatch.setattr(sys, "argv", ["arri", *argv])
    capsys.readouterr()
    code: Any = 0
    with monkeypatch.context() as mp:
        screen = io.TextIOWrapper(io.BytesIO(), encoding=encoding or "utf-8", errors="strict", newline="")
        if encoding:
            mp.setattr(sys, "stdout", screen)
        try:
            main.main()
        except SystemExit as exc:
            code = exc.code if exc.code is not None else 0
        out, err = capsys.readouterr()
        if encoding:
            sys.stdout.flush()
            out = screen.buffer.getvalue().decode(encoding)
    check_wire(wire)
    assert not getattr(azure, "violations", []), f"these Azure calls are not permitted: {azure.violations}"
    return Cli(code, out, err, reports, prompts)


def write_doc(tmp_path: Path, document: Any, name: str = "") -> Path:
    """Write a scan document to a file."""
    document = document.doc() if isinstance(document, Scan) else document
    path = tmp_path / (name or f"{document['metadata']['scan_id']}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def reference() -> str:
    return js.REFERENCE.read_text(encoding="utf-8")


def readme() -> str:
    return js.README.read_text(encoding="utf-8")
