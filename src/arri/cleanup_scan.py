"""
The scan of the access cleanup check, and its file (CR-31, sections B and D).

A scan reads the users, the app identities, the Entra and Azure role
assignments and the members of each group that holds a role. Each list has a
status: complete or not, with the reason. A list that is not complete never
stops the scan. cleanup_compare uses the status: an item is gone only when
the second scan read the full list.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Optional
from urllib.parse import quote

from azure.core.exceptions import AzureError
from azure.mgmt.authorization import AuthorizationManagementClient

from . import __version__, engine
from .graph_list import UNREADABLE, ListResult, read_count, read_list, read_object
from .main import _azure_reason, is_sign_in_failure
from .models import UNKNOWN_ROLE
from .rbac_collector import build_role_definition_lookup, collect_role_assignments, definition_guid

SCAN_KIND = "arri_cleanup_scan"
SCAN_FORMAT = 1

EMPTY_LIST = "Microsoft gave an empty list."
NO_ID = "A row has no ID."
HIDDEN_MEMBERS = "The group has hidden members."
FOREIGN_GROUP = "The group is in a different tenant."
NESTED_HIDDEN = "A nested group has hidden members."
NESTED_UNREAD = "A nested group could not be read."
NO_COUNT = "ARRI could not check the number of members."

# The errors of one Azure read: an error of Azure or of the network, or an
# answer that the SDK cannot read. For a page without its list, the SDK raises
# a TypeError.
AZURE_READ_ERRORS = (AzureError, ValueError, TypeError, AttributeError, LookupError, OSError)

USERS_PATH = "/v1.0/users?$select=id,displayName,userPrincipalName,accountEnabled&$top=999"
APPS_PATH = "/v1.0/servicePrincipals?$select=id,displayName,appId,servicePrincipalType,accountEnabled"
ENTRA_ROLES_PATH = "/v1.0/roleManagement/directory/roleAssignments"
SAMPLE_GROUP_PATH = "/v1.0/groups?$select=id&$top=1"
ENTRA_NAMES_PATH = "/v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName"

# collect_role_assignments gives this text for an assignment without a principal.
_NO_PRINCIPAL = "UNKNOWN_PRINCIPAL"
_GRAPH_TYPE = "#microsoft.graph."
_MEMBER_TYPES = {"user": "User", "group": "Group", "servicePrincipal": "ServicePrincipal"}


class CleanupScanError(RuntimeError):
    """ARRI cannot use a file as the first scan (D6). The text is for the user."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _status(reason: str, count: int, **more: Any) -> dict[str, Any]:
    return {"complete": not reason, "reason": reason, "count": count, **more}


def _filled(reason: str, count: int, **more: Any) -> dict[str, Any]:
    """
    Give the status of a list that always has a row (B6). The signed-in
    account itself has some access. Thus an empty list shows a problem.
    """
    return _status(reason or ("" if count else EMPTY_LIST), count, **more)


def _text(row: dict, key: str) -> str:
    value = row.get(key)
    return value if isinstance(value, str) else ""


def azure_key(row: dict) -> tuple[str, ...]:
    """
    Give the key of an Azure role assignment (E). Azure can use an ID again for
    a different principal or role. That is a different item.
    """
    return tuple(row[k].lower() for k in ("id", "principal_id", "role_id"))


def _unique(result: ListResult, fold: Callable[[str], str] = str.lower) -> tuple[dict[str, dict], str]:
    """
    Keep a row once for each ID (C7). Give (ID -> row, reason).

    A row without an ID makes the list not complete: ARRI cannot tell which
    item it is.
    """
    rows: dict[str, dict] = {}
    reason = result.reason
    for row in result.rows:
        ident = _text(row, "id") if isinstance(row, dict) else ""
        if ident:
            rows.setdefault(fold(ident), row)
        else:
            reason = reason or NO_ID
    return rows, reason


def read_group(credential: Any, group_id: str) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Read one group and all its members (B8 to B11). Give (status, member rows)."""
    path = f"/v1.0/groups/{quote(group_id, safe='')}"
    group = read_object(credential, path + "?$select=id,displayName,visibility")
    if group.status == 404:
        return _status("", 0, name="", group_found=False), []
    if group.body is None or _text(group.body, "id").lower() != group_id.lower():
        return _status(group.reason or UNREADABLE, 0, name="", group_found=False), []
    found = {"name": _text(group.body, "displayName"), "group_found": True}
    if _text(group.body, "visibility").lower() == "hiddenmembership":
        return _status(HIDDEN_MEMBERS, 0, **found), []

    rows, reason = _unique(read_list(credential, path + "/transitiveMembers"))
    members = []
    for row in rows.values():
        graph_type = _text(row, "@odata.type").removeprefix(_GRAPH_TYPE)
        member_type = _MEMBER_TYPES.get(graph_type, graph_type)
        name = _text(row, "displayName")
        members.append({"group_id": group_id, "member_id": row["id"], "member_type": member_type, "name": name})
        if not member_type:
            # The row can be a nested group with hidden members.
            reason = reason or UNREADABLE
        elif member_type == "Group" and _text(row, "visibility").lower() == "hiddenmembership":
            reason = reason or NESTED_HIDDEN
        elif member_type == "Group" and not name:
            reason = reason or NESTED_UNREAD
    if not reason:
        # Microsoft can leave out a member with no sign. The count shows it (B10).
        count = read_count(credential, path + "/transitiveMembers/$count")
        if count is None:
            reason = NO_COUNT
        elif len(members) < count:
            reason = (
                f"ARRI read {len(members)} members, and Microsoft counts {count}. If you removed members a short "
                "time ago, run the check again later."
            )
    return _status(reason, len(members), **found), members


def _read_subscription(factory: Any, credential: Any, subscription_id: str) -> tuple[list[Any], str]:
    """Read the Azure role assignments of one subscription (B5). Give (records, reason)."""
    try:
        authz = factory(credential, subscription_id)
        records = collect_role_assignments(
            authz, subscription_id, build_role_definition_lookup(authz, subscription_id)
        )
    except AZURE_READ_ERRORS as exc:
        if is_sign_in_failure(exc):
            # Not an error of one subscription: the sign-in ended (A4).
            raise
        return [], _azure_reason(exc)
    rows = [r for r in records if r.assignment_id]
    if len(rows) < len(records):
        return rows, NO_ID
    if any(r.principal_id == _NO_PRINCIPAL or not definition_guid(r.role_definition_id) for r in rows):
        # ARRI does not know who holds the role, or which role it is.
        return rows, UNREADABLE
    return rows, ""


def _read_azure_roles(
    factory: Any, credential: Any, subs: list[dict], report: Callable[[str], None]
) -> tuple[dict[str, dict], list[dict]]:
    """
    Read the Azure role assignments (B5). Give (subscription ID -> status, rows).

    Azure gives an assignment at a management group or at root in the list of
    each subscription below it. ARRI keeps it once, and found_in has each of
    these subscriptions.
    """
    states: dict[str, dict] = {}
    rows: dict[tuple, dict] = {}
    for n, sub in enumerate(subs, 1):
        report(f"Reading the Azure roles of subscription {n} of {len(subs)}")
        records, reason = _read_subscription(factory, credential, sub["id"])
        listed = set()
        for r in records:
            new = {
                "id": r.assignment_id,
                "principal_id": "" if r.principal_id == _NO_PRINCIPAL else r.principal_id,
                "principal_type": r.principal_type or "",
                "role_id": definition_guid(r.role_definition_id),
                "role_name": r.role_name,
                "scope": r.scope,
                "scope_type": r.scope_type,
                "found_in": [],
                # Never the text of a condition: it can hold a name or an ID.
                "has_condition": bool(r.condition),
            }
            key = azure_key(new)
            row = rows.setdefault(key, new)
            row["found_in"] = sorted({*row["found_in"], sub["id"]})
            if row["role_name"] == UNKNOWN_ROLE:
                # One subscription can know a role that another one does not.
                row["role_name"] = r.role_name
            listed.add(key)
        states[sub["id"]] = _filled(reason, len(listed), name=sub["name"] or "")
    return states, list(rows.values())


def _read_holders(
    credential: Any, holders: list[dict], users: dict, apps: dict, report: Callable[[str], None]
) -> tuple[dict[str, dict], list[dict]]:
    """
    Read each group that holds a role, one time (B7, B8). Give (group ID ->
    status, member rows). Set the principal_type of each row without a type.
    """
    groups: dict[str, dict] = {}
    members: list[dict] = []
    for n, row in enumerate(holders, 1):
        report(f"Reading the role holders ({n} of {len(holders)})")
        key, kind = row["principal_id"].lower(), row["principal_type"]
        if kind not in ("Group", "ForeignGroup", "", "Unknown"):
            continue
        if kind in ("", "Unknown") and (key in users or key in apps or not key):
            row["principal_type"] = "User" if key in users else "ServicePrincipal" if key in apps else "Unknown"
            continue
        if key not in groups and kind == "ForeignGroup":
            groups[key] = _status(FOREIGN_GROUP, 0, name="", group_found=False)
        elif key not in groups:
            # Also a holder that ARRI cannot find or read gets an entry: it can
            # be a group, and then its members have access that nobody sees.
            groups[key], rows = read_group(credential, row["principal_id"])
            members.extend(rows)
        if kind in ("", "Unknown"):
            row["principal_type"] = "Group" if groups[key]["group_found"] else "Unknown"
    return groups, members


def _read_sample_group(credential: Any, groups: dict[str, dict]) -> str:
    """
    Give the ID of one group when no living group holds a role (B13). The
    compare needs a group that is there, as the control of the group lookup.
    """
    if any(g["group_found"] for g in groups.values()):
        return ""
    # Only the first page: one group is sufficient.
    page = (read_object(credential, SAMPLE_GROUP_PATH).body or {}).get("value")
    row = page[0] if isinstance(page, list) and page else None
    return _text(row, "id") if isinstance(row, dict) else ""


def run_cleanup_scan(
    selected_subs: Iterable[dict],
    credential: Any,
    *,
    client_factory: Any = None,
    progress: Optional[Callable[[str], None]] = None,
) -> dict[str, Any]:
    """
    Read the lists of section B. Give the scan document of section D.

    selected_subs has a dict with id and name for each subscription.
    progress(message) gets one call before each step.
    """
    report = progress or (lambda message: None)
    started_at = utc_now()

    report("Reading the users")
    users, users_reason = _unique(read_list(credential, USERS_PATH))
    report("Reading the app identities")
    apps, apps_reason = _unique(read_list(credential, APPS_PATH))
    report("Reading the Entra roles")
    # The case of an Entra assignment ID counts.
    entra, entra_reason = _unique(read_list(credential, ENTRA_ROLES_PATH), fold=str)
    if not all(_text(r, k) for r in entra.values() for k in ("principalId", "roleDefinitionId", "directoryScopeId")):
        # ARRI does not know who holds the role, which role it is, or where.
        entra_reason = entra_reason or UNREADABLE
    names, names_reason = _unique(read_list(credential, ENTRA_NAMES_PATH))
    entra_rows = [
        {
            "id": r["id"],
            "principal_id": _text(r, "principalId"),
            "principal_type": "",
            "role_id": _text(r, "roleDefinitionId"),
            "role_name": _text(names.get(_text(r, "roleDefinitionId").lower(), {}), "displayName"),
            "scope": _text(r, "directoryScopeId"),
        }
        for r in entra.values()
    ]
    subs = list({s["id"].lower(): s for s in selected_subs}.values())
    azure_states, azure_rows = _read_azure_roles(
        client_factory or AuthorizationManagementClient, credential, subs, report
    )
    groups, members = _read_holders(credential, [*azure_rows, *entra_rows], users, apps, report)

    return {
        "metadata": {
            "kind": SCAN_KIND,
            "scan_format": SCAN_FORMAT,
            # write_scan sets it.
            "scan_id": "",
            "started_at": started_at,
            "finished_at": utc_now(),
            "arri_version": __version__,
            "tenant_id": getattr(credential, "tenant_id", None),
            "account": getattr(credential, "username", None) or "",
            "sample_group": _read_sample_group(credential, groups),
        },
        "lists": {
            "users": _filled(users_reason, len(users)),
            "app_identities": _filled(apps_reason, len(apps)),
            "entra_role_assignments": _filled(entra_reason, len(entra)),
            "entra_role_names": _status(names_reason, len(names)),
            "azure_role_assignments": azure_states,
            "group_members": groups,
        },
        "users": [
            {
                "id": r["id"],
                "name": _text(r, "displayName"),
                "account": _text(r, "userPrincipalName"),
                "enabled": r.get("accountEnabled"),
            }
            for r in users.values()
        ],
        "app_identities": [
            {
                "id": r["id"],
                "name": _text(r, "displayName"),
                "app_id": _text(r, "appId"),
                "identity_type": _text(r, "servicePrincipalType"),
                "enabled": r.get("accountEnabled"),
            }
            for r in apps.values()
        ],
        "entra_role_assignments": entra_rows,
        "azure_role_assignments": azure_rows,
        "group_members": members,
    }


# ---------------------------------------------------------------------------
# The files
# ---------------------------------------------------------------------------


def write_new_file(kind: str, end: str, content: Callable[[str], str]) -> str:
    """
    Write a new file in engine.reports_dir(). Give its path (D1, F5).

    The name is KIND_YYYYMMDD_HHMMSS, with _1, _2 when the name exists.
    content(name) gives the text. The file has mode 600 from the start. A
    failed write leaves no file.
    """
    folder = engine.reports_dir()
    folder.mkdir(parents=True, exist_ok=True)
    base = f"{kind}_{datetime.now():%Y%m%d_%H%M%S}"
    suffix = 0
    while True:
        name = f"{base}_{suffix}" if suffix else base
        path = folder / f"{name}{end}"
        text = content(name)
        try:
            # Mode "x" never writes over a file.
            handle = open(path, "x", encoding="utf-8", newline="", opener=engine.private_opener)
        except FileExistsError:
            suffix += 1
            continue
        try:
            with handle:
                handle.write(text)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return str(path)


def write_scan(document: dict[str, Any]) -> str:
    """Write the scan file. Give its path. Set metadata.scan_id to the file name without .json."""

    def content(name: str) -> str:
        document["metadata"]["scan_id"] = name
        return json.dumps(document, indent=2)

    return write_new_file("cleanup_scan", ".json", content)


# The keys of each row that must have a text. The compare reads them, and a row
# without one of them can give a wrong state.
_ROLE_KEYS = ("id", "principal_id", "principal_type", "role_id", "role_name", "scope")
_ROW_KEYS = {
    "users": ("id", "name", "account"),
    "app_identities": ("id", "name", "app_id", "identity_type"),
    "entra_role_assignments": _ROLE_KEYS,
    "azure_role_assignments": _ROLE_KEYS,
    "group_members": ("group_id", "member_id", "member_type", "name"),
}


def _is_status(value: Any, *keys: str) -> bool:
    return (
        isinstance(value, dict)
        and isinstance(value.get("complete"), bool)
        and all(isinstance(value.get(k), str) for k in ("reason", *keys))
    )


def _is_scan(document: Any) -> bool:
    """Tell if a document has each part that the compare reads."""
    lists, metadata = document.get("lists"), document["metadata"]
    if not isinstance(lists, dict) or not all(
        isinstance(metadata.get(k), str) for k in ("scan_id", "started_at", "account")
    ):
        return False
    single = ("users", "app_identities", "entra_role_assignments", "entra_role_names")
    if not all(_is_status(lists.get(k)) for k in single):
        return False
    subs, groups = lists.get("azure_role_assignments"), lists.get("group_members")
    if not isinstance(subs, dict) or not all(_is_status(s, "name") for s in subs.values()):
        return False
    if not isinstance(groups, dict) or not all(
        _is_status(g, "name") and isinstance(g.get("group_found"), bool) for g in groups.values()
    ):
        return False
    for part, keys in _ROW_KEYS.items():
        rows = document.get(part)
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            return False
        if not all(isinstance(r.get(k), str) for r in rows for k in keys):
            return False
    return all(
        isinstance(r.get("found_in"), list) and r["found_in"] and all(isinstance(s, str) for s in r["found_in"])
        for r in document["azure_role_assignments"]
    )


def load_scan(path: Any) -> dict[str, Any]:
    """Read a scan file. Refuse each other file with the text of D6."""
    if not os.path.isfile(path):
        raise CleanupScanError(f"{path} is not there.")
    refused = CleanupScanError(f"{path} is not an ARRI cleanup scan.")
    try:
        with open(path, "rb") as handle:
            document = json.loads(handle.read())
    except (OSError, ValueError):
        raise refused from None
    metadata = document.get("metadata") if isinstance(document, dict) else None
    if not isinstance(metadata, dict) or metadata.get("kind") != SCAN_KIND:
        raise refused
    scan_format = metadata.get("scan_format")
    if isinstance(scan_format, bool) or scan_format != SCAN_FORMAT:
        raise CleanupScanError(f"{path} was made by a different ARRI version. Run a new scan.")
    if not _is_scan(document):
        raise refused
    return document
