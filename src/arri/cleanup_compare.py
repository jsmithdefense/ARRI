"""
The compare of the access cleanup check, and its output (CR-31, sections E and F).

compare_scans compares two scan documents and gives one row for each item.
The worst error is a false "gone". Thus an item is gone only when the second
scan read the full list, a direct check does not find the item, and the same
kind of check finds an item that must be there. This last check is not
necessary for an account or a group that Microsoft lists in the deleted items.
It is also not necessary for a group member: ARRI compares the member list with
the count of Microsoft. Each doubt gives "could not confirm" with the reason.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import astuple, dataclass, fields, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Optional
from urllib.parse import quote

from azure.core.exceptions import HttpResponseError
from azure.mgmt.authorization import AuthorizationManagementClient

from .cleanup_scan import AZURE_READ_ERRORS, azure_key, read_group, utc_now, write_new_file
from .demo import DEMO_DIR
from .graph_list import UNREADABLE, read_object
from .main import _azure_reason, is_sign_in_failure
from .models import UNKNOWN_ROLE
from .rbac_collector import definition_guid
from .scope_utils import management_group_name

GONE = "gone"
HELD = "gone, but the same access is still held another way"
STILL = "still there"
NEW = "new"
UNSURE = "could not confirm"
# The order of the rows (F7).
STATE_ORDER = (HELD, UNSURE, GONE, NEW, STILL)

FOUND, NOT_THERE, UNCLEAR = "found", "not_there", "unclear"
NOT_KNOWN = "not known"

USER, APP, AZURE, ENTRA, MEMBER = "user", "app identity", "Azure role", "Entra role", "group member"
# A kind of lookup only, not a kind of item.
GROUP = "group"
LIST = "list"
ROLES = (AZURE, ENTRA)
# Kind of item -> the part of the scan document.
_PARTS = {
    USER: "users",
    APP: "app_identities",
    AZURE: "azure_role_assignments",
    ENTRA: "entra_role_assignments",
    MEMBER: "group_members",
}

# The exact texts of sections E and F.
FIRST_NOT_FULL = "The first scan did not read the full list."
SECOND_NOT_FULL = "The second scan did not read the full list: "
FOUND_DIRECT = "The second scan did not list this item, but a direct check found it."
NO_DIRECT = "ARRI could not check this item directly: "
NO_CONTROL = "ARRI could not prove that this lookup works."
GROUP_GONE = "The group is gone."
GROUP_NO_ROLE = "The group holds no role in the second scan."
ACCESS_UNKNOWN = "The item is gone. ARRI could not check if the same access is held another way: "
NEW_HOLDER = "Microsoft did not find a role holder that is new in the second scan. It can be a new group."
GROUP_NOT_PROVED = "Microsoft did not find a group, and ARRI could not prove that the group is gone."
OTHER_MANAGEMENT_GROUP = (
    "The same role is at a different management group, and ARRI cannot tell if it contains this one."
)
APP_NOT_CHECKED = "ARRI could not check if the app was made again."
APP_AGAIN = "This app was deleted and made again with the same application ID."
NO_HOLDER = "The first scan does not know who held this role, or which role it was."
PIM = "ARRI does not read PIM eligible access. This can also be an activation that ended."
# The restore notes. The first two are for an item that is not there, the other
# two for each other item.
RESTORE = "A restore of the deleted account or group can bring this back."
RESTORE_UNKNOWN = "ARRI could not check if a restore can bring this back."
RESTORE_USABLE = "A restore of the deleted account or group can make this access usable again."
USABLE_UNKNOWN = "ARRI could not check if a restore can make this access usable again."
PRINCIPAL_GONE = "The principal is gone, and this assignment stays."
DISABLED = "The account is disabled."
NO_REASON = "The reason is not known."
AZURE_NO_RESOURCE = (
    "Azure says that the resource group or the resource is not there. It does not say that the assignment is gone."
)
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
PROTECT = "Protect these files. They have names and IDs."
OTHER_ACCOUNT = "The two scans used different accounts. A different account can see different items."

# Microsoft keeps a deleted account or group for 30 days (E4).
RESTORE_DAYS = 30
MAX_TEXTS = 3
MAX_ITEMS = 20


@dataclass
class Lookup:
    """
    The answer of one direct check. result is found, not_there or unclear.

    restorable_until is a date, "not known", or empty when no restore is
    possible. checked_at is the UTC time of the check.
    """

    result: str
    reason: str = ""
    restorable_until: str = ""
    checked_at: str = ""


@dataclass
class Row:
    """One row of the result. The fields are the columns of the CSV file, in their order (F5)."""

    state: str = ""
    restorable_until: str = ""
    other_roles_held: str = ""
    item: str = ""
    name: str = ""
    account: str = ""
    principal_type: str = ""
    role: str = ""
    scope_name: str = ""
    scope: str = ""
    group: str = ""
    note: str = ""
    principal_id: str = ""
    group_id: str = ""
    assignment_id: str = ""
    first_scan: str = ""
    second_scan: str = ""
    checked_at: str = ""


# ---------------------------------------------------------------------------
# The compare
# ---------------------------------------------------------------------------


def _key(kind: str, row: dict) -> Any:
    """Give the key of a row. Only the case of an Entra assignment ID counts."""
    if kind == AZURE:
        return azure_key(row)
    if kind == MEMBER:
        return row["group_id"].lower(), row["member_id"].lower()
    return row["id"] if kind == ENTRA else row["id"].lower()


def _scope(row: dict) -> str:
    """Give a scope in lower case, with no "/" at the end. The root scope is empty."""
    return row["scope"].strip().rstrip("/").lower()


def _contains(kind: str, wide: dict, narrow: dict) -> bool:
    """Tell if the scope of one assignment contains the scope of a different one (E5)."""
    x, y = _scope(wide), _scope(narrow)
    if x == y or wide["scope"].strip() == "/":
        return True
    if kind == ENTRA or not x or not y:
        return False
    if y.startswith(x + "/"):
        return True
    # A management group is no parent path. Azure gives its assignments in the
    # list of each subscription below it.
    return management_group_name(wide["scope"]) is not None and _subs(wide) >= _subs(narrow)


def _subs(row: dict) -> set[str]:
    return {s.lower() for s in row["found_in"]}


def _short(texts: Iterable[str]) -> str:
    """Join at most 3 texts, sorted, and tell how many more there are."""
    ordered = sorted(set(texts))
    more = [f"and {len(ordered) - MAX_TEXTS} more"] if len(ordered) > MAX_TEXTS else []
    return "; ".join(ordered[:MAX_TEXTS] + more)


class _Scan:
    """One scan document, with its rows by key."""

    def __init__(self, document: dict) -> None:
        self.lists = document["lists"]
        self.rows = {kind: {_key(kind, r): r for r in document[part]} for kind, part in _PARTS.items()}
        self.groups = {k.lower(): v for k, v in self.lists["group_members"].items()}
        self.subs = {k.lower(): v for k, v in self.lists["azure_role_assignments"].items()}
        self.holders = {r["principal_id"].lower() for k in ROLES for r in self.rows[k].values()}

    def gaps(self, kind: str, row: dict) -> list[str]:
        """
        Give one text for each list that this row needs: the reason why it is
        not complete, or an empty text.
        """
        if kind == AZURE:
            return [_gap(self.subs.get(s)) for s in sorted(_subs(row))]
        if kind == MEMBER:
            return [_gap(self.groups.get(row["group_id"].lower()))]
        return [_gap(self.lists[_PARTS[kind]])]

    def gap(self, kind: str, row: dict) -> str:
        return next(filter(None, self.gaps(kind, row)), "")


def _gap(status: Optional[dict]) -> str:
    """Give the reason why a list is not complete. A list that is not in the scan is not complete."""
    if status is None:
        return "The list is not in the scan."
    return "" if status["complete"] else status["reason"] or NO_REASON


class _Compare:
    """The state of one compare: the two scans, the answers of the lookups, and what is present."""

    def __init__(self, before: dict, after: dict, lookup: Callable[[str, dict], Lookup]) -> None:
        self.before, self.after, self.lookup = _Scan(before), _Scan(after), lookup
        self.scan_ids = before["metadata"]["scan_id"], after["metadata"]["scan_id"]
        self.sample_group = after["metadata"].get("sample_group")
        # Each lookup runs one time.
        self.answers: dict[tuple, Lookup] = {}
        # (kind, key) -> the result of part 1, for each item in BEFORE only.
        self.checks: dict[tuple, Lookup] = {}
        self.gated: set[tuple] = set()
        self.group_checks: dict[str, Lookup] = {}

        both = (self.after, self.before)
        holders = [r for s in both for k in ROLES for r in s.rows[k].values()]
        typed = {(r["principal_id"].lower(), r["principal_type"]) for r in holders}
        typed |= {(i, r["member_type"]) for s in both for (_, i), r in s.rows[MEMBER].items()}
        # What is a group (E5)? An ID never changes its type.
        self.sure_groups = {i for i, t in typed if t == "Group"}
        self.sure_groups |= {i for s in both for i, e in s.groups.items() if e["group_found"]}
        self.apps = {i for i, t in typed if t == "ServicePrincipal"} | {i for s in both for i in s.rows[APP]}
        # Another holder with an entry can be a group. A person is never a
        # group, also after a failed read. A ForeignGroup is only a holder:
        # ARRI cannot read its members.
        others = {i for i, t in typed if t in ("User", "ForeignGroup")} | {i for s in both for i in s.rows[USER]}
        self.groups = self.sure_groups | ({i for s in both for i in s.groups} - others - self.apps)
        # An ID with only the type Unknown can be an app (E5): the scan did not
        # read it in the list of the app identities.
        self.can_be_app = self.apps | ({i for i, t in typed if t == "Unknown"} - others - self.sure_groups)

        # An app that was deleted and made again has a new ID and the same
        # application ID (E5): old ID -> new ID.
        new_ids = {r["app_id"].lower(): i for i, r in self.after.rows[APP].items() if r["app_id"]}
        self.again = {
            i: new_ids[r["app_id"].lower()]
            for i, r in self.before.rows[APP].items()
            if i not in self.after.rows[APP] and r["app_id"].lower() in new_ids
        }

        # ID -> (name, account), for users, app identities, groups, then members.
        self.names: dict[str, tuple[str, str]] = {}
        for s in both:
            for i, r in s.rows[USER].items():
                self._name(i, r["name"], r["account"])
        for s in both:
            for i, r in s.rows[APP].items():
                self._name(i, r["name"])
        for s in both:
            for i, r in s.groups.items():
                self._name(i, r["name"])
        for s in both:
            for (_, i), r in s.rows[MEMBER].items():
                self._name(i, r["name"])

    def _name(self, ident: str, name: str, account: str = "") -> None:
        if name or account:
            self.names.setdefault(ident, (name, account))

    def group_name(self, group_id: str) -> str:
        return self.names.get(group_id.lower(), ("", ""))[0]

    # -- Part 1: is the item there? (E3, E4) --------------------------------

    def ask(self, kind: str, row: dict) -> Lookup:
        key = kind, _key(kind, row)
        if key not in self.answers:
            answer = self.lookup(kind, row)
            if answer.result not in (FOUND, NOT_THERE):
                answer = replace(answer, result=UNCLEAR, reason=answer.reason or NO_REASON)
            self.answers[key] = answer
        return self.answers[key]

    def controls(self, kind: str, row: dict) -> list[dict]:
        """Give the items of AFTER that the same kind of lookup must find (E3.3)."""
        if kind == GROUP:
            living = [{"id": g, "name": e["name"]} for g, e in self.after.groups.items() if e["group_found"]][:1]
            return living or ([{"id": self.sample_group, "name": ""}] if self.sample_group else [])
        rows = list(self.after.rows[kind].values())
        if kind != AZURE:
            return rows[:1]
        first = row["found_in"][0].lower()
        inside = [r for r in rows if (_scope(r) + "/").startswith(f"/subscriptions/{first}/")][:1]
        return inside + [r for r in rows if first in _subs(r) and r not in inside][:1]

    def direct(self, kind: str, row: dict) -> Lookup:
        """Do the lookup of an item. Believe "not there" only with a control."""
        answer = self.ask(kind, row)
        # An item in the deleted items is not there. This is a proof.
        if answer.result != NOT_THERE or answer.restorable_until not in ("", NOT_KNOWN):
            return answer
        if any(self.ask(kind, r).result == FOUND for r in self.controls(kind, row)):
            return answer
        return replace(answer, result=UNCLEAR, reason=NO_CONTROL, restorable_until="")

    def check_group(self, group_id: str) -> Lookup:
        """Look up a group, one time."""
        key = group_id.lower()
        if key not in self.group_checks:
            self.group_checks[key] = self.direct(GROUP, {"id": group_id, "name": self.group_name(group_id)})
        return self.group_checks[key]

    def check(self, kind: str, row: dict) -> Lookup:
        """Part 1 for an item in BEFORE only."""
        in_after = kind != MEMBER or row["group_id"].lower() in self.after.groups
        gap = self.after.gap(kind, row) if in_after else ""
        if gap:
            self.gated.add((kind, _key(kind, row)))
            return Lookup(UNCLEAR, gap)
        if kind != MEMBER:
            return self.direct(kind, row)
        group = self.check_group(row["group_id"])
        if group.result != FOUND:
            return replace(group, restorable_until="")
        # The number of members is the check of this list (B10). Thus it has
        # no control.
        return self.ask(kind, row)

    def check_all(self) -> None:
        """Do all the lookups, and only then tell what is present (E5)."""
        for kind in _PARTS:
            for key, row in self.before.rows[kind].items():
                if key not in self.after.rows[kind]:
                    self.checks[kind, key] = self.check(kind, row)
        # The groups whose restore date, absence or members a row needs (E5,
        # E8, E9).
        absent = [self.before.rows[kind][key] for (kind, key), a in self.checks.items() if a.result == NOT_THERE]
        idents = [r.get("member_id") or r.get("principal_id") or "" for r in absent]
        idents += [i for i, e in self.after.groups.items() if not e["group_found"] and i in self.before.holders]
        for ident in idents:
            if ident.lower() in self.groups:
                self.check_group(ident)

        found = {k for k, answer in self.checks.items() if answer.result == FOUND}
        self.present = {}
        for kind in ROLES:
            rows = {key: self.before.rows[kind][key] for k, key in found if k == kind}
            for key, row in self.after.rows[kind].items():
                old = self.before.rows[kind].get(key)
                if kind == AZURE and old:
                    row = {**row, "found_in": sorted({*row["found_in"], *old["found_in"]})}
                rows[key] = row
            self.present[kind] = rows
        self.members = set(self.after.rows[MEMBER]) | {key for k, key in found if k == MEMBER}

    # -- Part 2: is the same access still held? (E5, E6) --------------------

    def fitting(self, needs: list[tuple[str, dict]], same: bool) -> tuple[list, list, list]:
        """
        Give the assignments that fit one of the needs: the present ones as
        (key, row), and the unclear ones as (reason, row). The last list has
        the present ones at a management group that can fit: a subscription or
        a management group can move between the scans. Then found_in does not
        tell which management group contains the other one.

        same=True (E5): the same role at the same or a wider scope.
        same=False (E6): each role at a scope that contains the scope of the
        need, or that is inside it.
        """

        def near(kind: str, row: dict) -> list[dict]:
            return [n for k, n in needs if k == kind and (not same or row["role_id"].lower() == n["role_id"].lower())]

        def fits(kind: str, row: dict) -> bool:
            return any(
                _contains(kind, row, n) or (not same and _contains(kind, n, row)) for n in near(kind, row)
            )

        def can_contain(key: tuple, row: dict) -> bool:
            if management_group_name(row["scope"]) is None:
                return False
            groups = [n for n in near(AZURE, row) if management_group_name(n["scope"]) is not None]
            if key not in self.before.rows[AZURE]:
                return bool(groups)
            # With no move, one of two management groups that share a
            # subscription contains the other one. A narrower one is no doubt.
            return any(_subs(row) & _subs(n) and not _contains(AZURE, n, row) for n in groups)

        present = [((k, key), r) for k in ROLES for key, r in self.present[k].items() if fits(k, r)]
        can_fit = [
            ((AZURE, key), r)
            for key, r in self.present[AZURE].items()
            if not fits(AZURE, r) and can_contain(key, r)
        ]
        unclear = [
            (answer.reason, self.before.rows[kind][key])
            for (kind, key), answer in self.checks.items()
            if kind in ROLES and answer.result == UNCLEAR and fits(kind, self.before.rows[kind][key])
        ]
        return present, unclear, can_fit

    def members_gap(self, scan: _Scan, group: str) -> str:
        """Tell why the members of a group are not known in a scan. Give an empty text when they are known (E5)."""
        entry = scan.groups.get(group)
        gap = _gap(entry)
        if gap or entry["group_found"]:
            return gap
        # Microsoft gave 404. It can do that for a new group for some minutes.
        if group not in self.before.holders:
            return NEW_HOLDER
        return "" if self.check_group(group).result == NOT_THERE else GROUP_NOT_PROVED

    def app_gap(self, ident: str) -> str:
        """Tell if a missing app can be there again with a new ID that ARRI does not see (E5)."""
        if ident not in self.can_be_app or ident in self.after.rows[APP]:
            return ""
        gap = _gap(self.after.lists[_PARTS[APP]])
        if ident not in self.before.rows[APP]:
            gap = gap or _gap(self.before.lists[_PARTS[APP]])
        return APP_NOT_CHECKED if gap else ""

    def held(self, holder: str, fitting: tuple[list, list, list]) -> tuple[dict, str]:
        """
        Give the assignments that a person or object holds, directly or through
        a group, and the first doubt: a reason why ARRI can miss one.
        """
        present, unclear, can_fit = fitting
        ids = {holder, self.again.get(holder, holder)}
        paths, doubt = {}, ""
        for key, row in present:
            via = row["principal_id"].lower()
            if via in ids or (via in self.groups and any((via, i) in self.members for i in ids)):
                paths[key] = row
            elif via in self.groups:
                member = self.checks.get((MEMBER, (via, holder)))
                doubt = doubt or self.members_gap(self.after, via)
                doubt = doubt or (member.reason if member and member.result == UNCLEAR else "")
        for reason, row in unclear:
            via = row["principal_id"].lower()
            if not via or via in ids or via in self.groups:
                doubt = doubt or reason
        if can_fit:
            has_one, gap = self.held(holder, (can_fit, [], []))
            doubt = doubt or (OTHER_MANAGEMENT_GROUP if has_one else gap)
        return paths, doubt or self.app_gap(holder)

    def path(self, row: dict, holder: str) -> str:
        via = row["principal_id"].lower()
        direct = via in (holder, self.again.get(holder))
        way = "directly" if direct else f"through the group {self.group_name(via) or via}"
        condition = " (with a condition)" if row.get("has_condition") else ""
        return f"{self.role(row)} {way} at {self.scope_name(row)}{condition}"

    def access(self, kind: str, row: dict) -> tuple[str, list[str], str]:
        """
        Tell if the access of an item that is not there is held another way.
        Give (state, notes of E5, other_roles_held).
        """
        people: list[str] = []
        doubt = ""
        if kind == MEMBER:
            holder, group = row["member_id"].lower(), row["group_id"].lower()
            needs = [
                (k, self.present[k].get(key, r))
                for k in ROLES
                for key, r in self.before.rows[k].items()
                if r["principal_id"].lower() == group
            ]
            # A role that the first scan did not read is a role that nobody checks.
            old = [_gap(self.before.lists[_PARTS[ENTRA]]), *map(_gap, self.before.subs.values())]
            doubt = next(filter(None, old), "")
        else:
            holder, needs = row["principal_id"].lower(), [(kind, row)]
            doubt = "" if holder and row["role_id"] else NO_HOLDER
            # The first scan tells if the principal is a group.
            if holder in self.groups and (holder in self.before.groups or row["principal_type"] == "Group"):
                people = [
                    i for (g, i), r in self.before.rows[MEMBER].items() if g == holder and r["member_type"] != "Group"
                ]
                doubt = doubt or self.members_gap(self.before, holder)
        doubt = next(filter(None, (self.after.gap(k, r) for k, r in needs)), "") or doubt

        same, near = self.fitting(needs, same=True), self.fitting(needs, same=False)
        paths, unsure = self.held(holder, same)
        others, unsure_others = self.held(holder, near)
        others = {key: r for key, r in others.items() if key not in paths}
        with_path = with_others = 0
        for person in people:
            mine, more = self.held(person, same)
            near_mine, more_others = self.held(person, near)
            with_path += bool(mine)
            with_others += bool(near_mine.keys() - mine.keys())
            unsure, unsure_others = unsure or more, unsure_others or more_others

        notes = []
        if paths:
            notes.append("Still held: " + _short(self.path(r, holder) for r in paths.values()))
        if with_path:
            notes.append(f"{with_path} of {len(people)} members of this group still have this role here.")
        if not notes and (doubt or unsure):
            return UNSURE, [ACCESS_UNKNOWN + (doubt or unsure)], ""

        texts = [_short(f"{self.role(r)} at {self.scope_name(r)}" for r in others.values())] if others else []
        if with_others:
            texts.append(f"{with_others} of {len(people)} members have other roles here")
        other_roles = "; ".join(texts) or (NOT_KNOWN if doubt or unsure_others else "")
        return HELD if notes else GONE, notes, other_roles

    # -- The rows -----------------------------------------------------------

    def role(self, row: dict) -> str:
        return row["role_name"] if row["role_name"] not in ("", UNKNOWN_ROLE) else row["role_id"]

    def scope_name(self, row: dict) -> str:
        """Give the text for a scope (E10)."""
        scope = row["scope"].strip()
        if "found_in" not in row:
            return "the whole tenant" if scope == "/" else row["scope"]
        if scope == "/":
            return "root (/)"
        group = management_group_name(scope)
        if group:
            return f"management group {group}"
        parts = scope.strip("/").split("/")
        if len(parts) < 2 or parts[0].lower() != "subscriptions":
            return row["scope"]
        state = self.after.subs.get(parts[1].lower()) or self.before.subs.get(parts[1].lower()) or {}
        where = f"subscription {state.get('name') or parts[1]}"
        if len(parts) == 2:
            return where
        if len(parts) >= 4 and parts[2].lower() == "resourcegroups":
            if len(parts) == 4:
                return f"resource group {parts[3]} in {where}"
            return f"resource {parts[3]}/{parts[-1]} in {where}"
        return f"resource {parts[-1]} in {where}"

    def principal_check(self, ident: str) -> Optional[Lookup]:
        """
        Give the result of part 1 for a principal. A group lookup counts only
        for a group: it never finds a user or an app, and they can be there.
        """
        group = self.group_checks.get(ident) if ident in self.sure_groups else None
        return self.checks.get((USER, ident)) or self.checks.get((APP, ident)) or group

    def restorable(self, ident: str) -> str:
        """Give the last restore date of an account or a group, "not known", or an empty text (E8)."""
        if any(ident in self.after.rows[k] for k in (USER, APP)):
            return ""
        answer = self.principal_check(ident)
        if answer and answer.result != UNCLEAR:
            return answer.restorable_until if answer.result == NOT_THERE else ""
        known = any(ident in self.before.rows[k] for k in (USER, APP))
        if self.before.groups.get(ident, {}).get("group_found"):
            known = known or not self.after.groups.get(ident, {}).get("group_found")
        return NOT_KNOWN if known else ""

    def row(self, kind: str, key: Any) -> Row:
        """Give the row of one item, with its state."""
        old, new = self.before.rows[kind].get(key), self.after.rows[kind].get(key)
        item = new or old
        answer = self.checks.get((kind, key))
        ident = item[{MEMBER: "member_id", AZURE: "principal_id", ENTRA: "principal_id"}.get(kind, "id")]
        who = ident.lower()
        other_roles, notes = "", []
        absent = False
        if answer is None:
            state = STILL
            if old is None and not self.first_read(kind, item):
                state, notes = UNSURE, [FIRST_NOT_FULL]
            elif old is None:
                state = NEW
        elif answer.result == FOUND:
            state, notes = STILL, [FOUND_DIRECT]
            if kind == MEMBER and key[0] not in self.after.groups:
                notes.append(GROUP_NO_ROLE)
        elif answer.result == UNCLEAR:
            state = UNSURE
            notes = [(SECOND_NOT_FULL if (kind, key) in self.gated else NO_DIRECT) + answer.reason]
        else:
            absent, state = True, GONE
            if kind == MEMBER and self.group_checks[key[0]].result == NOT_THERE:
                notes.append(GROUP_GONE)
            if kind in (*ROLES, MEMBER):
                state, access_notes, other_roles = self.access(kind, item)
                notes += access_notes
            if who in self.again:
                notes.append(APP_AGAIN)
            if state == GONE and kind in (*ROLES, MEMBER):
                notes.append(PIM)

        if kind in (USER, APP):
            until = answer.restorable_until if absent else ""
        elif kind == AZURE and absent:
            # Azure keeps an assignment when its principal is deleted. Thus
            # this one was removed separately, and no restore brings it back.
            until = ""
        else:
            until = self.restorable(who) or (self.restorable(key[0]) if kind == MEMBER else "")
        if until == NOT_KNOWN:
            notes.append(RESTORE_UNKNOWN if absent else USABLE_UNKNOWN)
        elif until:
            notes.append(RESTORE if absent else RESTORE_USABLE)
        principal = self.principal_check(who)
        if kind in ROLES and state == STILL and principal and principal.result == NOT_THERE:
            notes.append(PRINCIPAL_GONE)
        if kind in (USER, APP) and new and new.get("enabled") is False:
            notes.append(DISABLED)

        name, account = self.names.get(who, ("", ""))
        is_role = kind in ROLES
        return Row(
            state=state,
            restorable_until=until,
            other_roles_held=other_roles,
            item=kind,
            name=name,
            account=account,
            principal_type={USER: "User", APP: "ServicePrincipal"}.get(kind)
            or item.get("member_type")
            or item.get("principal_type", ""),
            role=self.role(item) if is_role else "",
            scope_name=self.scope_name(item) if is_role else "",
            scope=item["scope"] if is_role else "",
            group=self.group_name(key[0]) if kind == MEMBER else "",
            note=" ".join(notes),
            principal_id=ident,
            group_id=item["group_id"] if kind == MEMBER else "",
            assignment_id=item["id"] if is_role else "",
            first_scan=self.scan_ids[0],
            second_scan=self.scan_ids[1],
            checked_at=answer.checked_at if answer else "",
        )

    def first_read(self, kind: str, row: dict) -> bool:
        """Tell if BEFORE read a list that shows a new item (E2)."""
        if kind == MEMBER and row["group_id"].lower() not in self.before.groups:
            return True
        # Azure: one subscription that lists the assignment is sufficient.
        return not all(self.before.gaps(kind, row))


def compare_scans(before: dict, after: dict, lookup: Callable[[str, dict], Lookup]) -> list[Row]:
    """
    Compare two scan documents. Give one row for each item, in the order of F7.

    lookup(kind, row) does one direct check. compare_scans sends no request.
    """
    work = _Compare(before, after, lookup)
    work.check_all()
    keys = {(kind, key): None for scan in (work.before, work.after) for kind in _PARTS for key in scan.rows[kind]}
    rows = [work.row(kind, key) for kind, key in keys]
    return sorted(
        rows,
        key=lambda r: (
            STATE_ORDER.index(r.state), r.item, r.name, r.scope, r.assignment_id, r.principal_id, r.group_id
        ),
    )


# ---------------------------------------------------------------------------
# The lookups (E4)
# ---------------------------------------------------------------------------

_GRAPH_PATHS = {
    USER: "/v1.0/users/{}?$select=id",
    APP: "/v1.0/servicePrincipals/{}?$select=id",
    GROUP: "/v1.0/groups/{}?$select=id",
    ENTRA: "/v1.0/roleManagement/directory/roleAssignments/{}",
}
_AZURE_GONE = "RoleAssignmentNotFound"
# The parent is not there. Azure did not look for the assignment.
_AZURE_NO_PARENT = ("ResourceGroupNotFound", "ResourceNotFound", "ParentResourceNotFound")


class LiveLookup:
    """Ask Microsoft about one item. Each request is a GET."""

    def __init__(self, credential: Any, client_factory: Any = None) -> None:
        self._credential = credential
        self._factory = client_factory
        self._clients: dict[str, Any] = {}
        self._members: dict[str, tuple] = {}

    def __call__(self, kind: str, row: dict) -> Lookup:
        if kind == AZURE:
            answer = self._azure(row)
        elif kind == MEMBER:
            answer = self._member(row)
        else:
            answer = self._graph(kind, row)
        answer.checked_at = utc_now()
        return answer

    def _graph(self, kind: str, row: dict) -> Lookup:
        ident = quote(row["id"], safe="")
        got = read_object(self._credential, _GRAPH_PATHS[kind].format(ident))
        if got.status == 404:
            # A customer cannot restore a managed identity.
            managed = str(row.get("identity_type") or "").lower() == "managedidentity"
            return Lookup(NOT_THERE, restorable_until="" if kind == ENTRA or managed else self._deleted(ident))
        if got.body is None:
            return Lookup(UNCLEAR, got.reason)
        given = got.body.get("id")
        same = given == row["id"] if kind == ENTRA else str(given).lower() == row["id"].lower()
        return Lookup(FOUND) if same else Lookup(UNCLEAR, UNREADABLE)

    def _deleted(self, ident: str) -> str:
        """Give the last day to restore a deleted object, "not known", or an empty text."""
        got = read_object(self._credential, f"/v1.0/directory/deletedItems/{ident}")
        if got.status == 404:
            return ""
        try:
            # A date is a proof that the object is not there. Thus the answer
            # must be for this object.
            if quote(str(got.body["id"]), safe="").lower() != ident.lower():
                return NOT_KNOWN
            when = datetime.fromisoformat(got.body["deletedDateTime"])
            when = when.astimezone(timezone.utc) if when.tzinfo else when
            return (when + timedelta(days=RESTORE_DAYS)).date().isoformat()
        except (KeyError, TypeError, ValueError, OverflowError):
            return NOT_KNOWN

    def _azure(self, row: dict) -> Lookup:
        sub = row["found_in"][0]
        try:
            if sub not in self._clients:
                self._clients[sub] = (self._factory or AuthorizationManagementClient)(self._credential, sub)
            got = self._clients[sub].role_assignments.get_by_id(row["id"])
        except AZURE_READ_ERRORS as exc:
            if is_sign_in_failure(exc):
                raise
            code = getattr(getattr(exc, "error", None), "code", None)
            if isinstance(exc, HttpResponseError) and exc.status_code == 404:
                if code == _AZURE_GONE:
                    return Lookup(NOT_THERE)
                if code in _AZURE_NO_PARENT:
                    return Lookup(UNCLEAR, AZURE_NO_RESOURCE)
            return Lookup(UNCLEAR, _azure_reason(exc))
        now = {
            "id": getattr(got, "id", None) or "",
            "principal_id": getattr(got, "principal_id", None) or "",
            "role_id": definition_guid(getattr(got, "role_definition_id", None) or ""),
        }
        if now["id"].lower() != row["id"].lower() or not all((*now.values(), *azure_key(row))):
            return Lookup(UNCLEAR, UNREADABLE)
        # With a different principal or role, the old assignment is not there.
        return Lookup(FOUND if azure_key(now) == azure_key(row) else NOT_THERE)

    def _member(self, row: dict) -> Lookup:
        group = row["group_id"].lower()
        if group not in self._members:
            state, rows = read_group(self._credential, row["group_id"])
            self._members[group] = state, {r["member_id"].lower() for r in rows}
        state, members = self._members[group]
        if row["member_id"].lower() in members:
            return Lookup(FOUND)
        if not state["group_found"]:
            # The group was there a moment ago. ARRI cannot explain this answer.
            return Lookup(UNCLEAR, state["reason"] or "HTTP 404")
        return Lookup(NOT_THERE) if state["complete"] else Lookup(UNCLEAR, state["reason"])


class DemoLookup:
    """Give the invented answers of demo/cleanup_lookup.json."""

    def __init__(self) -> None:
        self._answers = json.loads((DEMO_DIR / "cleanup_lookup.json").read_text(encoding="utf-8"))

    def __call__(self, kind: str, row: dict) -> Lookup:
        key = _key(kind, row)
        answer = self._answers.get(kind, {}).get(" ".join(key) if isinstance(key, tuple) else key)
        return Lookup(**answer) if answer else Lookup(UNCLEAR, "The demo has no answer for this item.")


# ---------------------------------------------------------------------------
# The output (F)
# ---------------------------------------------------------------------------


def summary_lines(rows: list[Row]) -> list[str]:
    """Give the summary (F2). It counts items, never lists."""
    items = [r for r in rows if r.item != LIST]
    count = {s: sum(r.state == s for r in items) for s in STATE_ORDER}
    second_only = sum(r.state == UNSURE and r.note.startswith(FIRST_NOT_FULL) for r in items)
    unsure = count[UNSURE] - second_only
    gone = [r for r in items if r.state == GONE]
    restorable = sum(bool(r.restorable_until) for r in gone)
    others = sum(bool(r.other_roles_held) for r in gone)
    total = len(gone) + count[HELD] + count[STILL] + unsure
    return [
        f"First scan: {total} items. Gone: {len(gone)} (for {restorable} of these, a restore is possible or not "
        f"known). Gone, but the same access is still held another way: {count[HELD]}. Still there: {count[STILL]}. "
        f"Could not confirm: {unsure}.",
        f"Only in the second scan: {count[NEW]} new, {second_only} could not be confirmed.",
        f"Of the {len(gone)} that are gone, {others} have, or can have, another role in the same place.",
    ]


def lists_not_read(document: dict, which: str) -> list[tuple[str, str]]:
    """Give (name, reason) for each list of a scan that is not complete."""
    lists = document["lists"]
    named = [
        ("Users", lists["users"]),
        ("App identities", lists["app_identities"]),
        ("Entra roles", lists["entra_role_assignments"]),
        ("Names of the Entra roles", lists["entra_role_names"]),
        *((f"Azure roles of subscription {v['name'] or k}", v) for k, v in lists["azure_role_assignments"].items()),
        *((f"Members of the group {v['name'] or k}", v) for k, v in lists["group_members"].items()),
    ]
    return [(f"{name}, {which} scan", _gap(status)) for name, status in named if _gap(status)]


def write_csv(rows: list[Row], before: dict, after: dict) -> str:
    """Write the CSV file (F5). Give its path."""
    scans = {"first_scan": before["metadata"]["scan_id"], "second_scan": after["metadata"]["scan_id"]}
    gaps = [
        *lists_not_read(before, "first"),
        *lists_not_read(after, "second"),
        ("Not read by ARRI", NOT_READ),
    ]
    out = io.StringIO(newline="")
    # The BOM tells a spreadsheet program that the file is UTF-8.
    out.write("\ufeff")
    writer = csv.writer(out)
    writer.writerow([f.name for f in fields(Row)])
    for row in [*rows, *(Row(state=UNSURE, item=LIST, name=n, note=r, **scans) for n, r in gaps)]:
        # A spreadsheet program can run a value that starts with one of these (F8).
        values = ["'" + v if v.startswith(("=", "+", "-", "@", "\t", "\r")) else v for v in astuple(row)]
        writer.writerow(map(safe_text, values))
    return write_new_file("cleanup_check", ".csv", lambda name: out.getvalue())


def _time(text: str) -> str:
    """Give a time of a scan as YYYY-MM-DD HH:MM UTC."""
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return text
    return f"{when.astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC" if when.tzinfo else text


def _item_text(row: Row) -> str:
    who = row.name or row.principal_id or "an account without an ID"
    if row.item in ROLES:
        return f"{row.item}: {who}, {row.role} at {row.scope_name}"
    if row.item == MEMBER:
        return f"{row.item}: {who} in the group {row.group or row.group_id}"
    return f"{row.item}: {who}" + (f" ({row.account})" if row.account else "")


# The heads of the table. The two long states have a short text here.
_HEADS = {GONE: "gone", HELD: "held another way", STILL: "still there", NEW: "new", UNSURE: "could not confirm"}


def report_lines(rows: list[Row], before: dict, after: dict) -> list[str]:
    """Give the terminal text of the check, without the paths of the files (F1)."""
    one, two = before["metadata"], after["metadata"]
    out = [f"The first scan:  {_time(one['started_at'])}, account {one['account'] or NOT_KNOWN}"]
    out.append(f"The second scan: {_time(two['started_at'])}, account {two['account'] or NOT_KNOWN}")
    out += ["", NOT_READ]
    gaps = [*lists_not_read(before, "first"), *lists_not_read(after, "second")]
    if gaps:
        out += ["", "ARRI did not read these lists completely:"]
        out += [f"- {name}: {reason}" for name, reason in gaps]

    out += ["", "  ".join([f"{'item':<12}", *_HEADS.values()])]
    for kind in _PARTS:
        cells = [f"{sum(r.item == kind and r.state == s for r in rows):>{len(h)}}" for s, h in _HEADS.items()]
        out.append("  ".join([f"{kind:<12}", *cells]))
    out += ["", *summary_lines(rows)]

    parts = (
        ("Gone, but the same access is still held another way:", [r for r in rows if r.state == HELD]),
        (
            "Still there, and the principal is gone:",
            [r for r in rows if r.state == STILL and PRINCIPAL_GONE in r.note],
        ),
        ("Could not confirm:", [r for r in rows if r.state == UNSURE]),
        ("Gone:", [r for r in rows if r.state == GONE]),
    )
    for title, items in parts:
        if not items:
            continue
        out += ["", title]
        for r in items[:MAX_ITEMS]:
            if r.state != GONE:
                out += [f"- {_item_text(r)}", f"  {r.note}"]
            elif not r.restorable_until:
                out.append(f"- {_item_text(r)}")
            elif r.restorable_until == NOT_KNOWN:
                out.append(f"- {_item_text(r)} (restore not known)")
            else:
                out.append(f"- {_item_text(r)} (can be restored until {r.restorable_until})")
        if len(items) > MAX_ITEMS:
            out.append(f"{len(items) - MAX_ITEMS} more are in the CSV file.")

    out += ["", *FIXED_NOTES]
    if one["account"].lower() != two["account"].lower():
        out.append(OTHER_ACCOUNT)
    return [safe_text(line) for line in out]


# Control characters, line and paragraph separators, characters that change the
# direction of the text, and surrogates (no file and no terminal can have one).
_NOT_SAFE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)


def safe_text(text: str) -> str:
    """Put "?" in place of each such character: a name must not change what the user sees (F8)."""
    return _NOT_SAFE.sub("?", text)
