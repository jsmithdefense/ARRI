"""
How the access cleanup check reads Microsoft Graph (CR-31, section C).

read_list gives all rows of a list, read_object gives one object, and
read_count gives one number. Each request is a GET.

The cleanup check can report an item as gone when a list does not have it. Thus
a list that stopped early must never look full: "complete" is True only when
each page was good and the last page had no next link (C2). main._graph_send
has shorter waits, and it does not give the reason of a failure. The scan of
v0.3.0 uses it, and it does not change (C8).
"""

from __future__ import annotations

import contextlib
import http.client
import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Optional

from azure.core.exceptions import ClientAuthenticationError

from .main import GRAPH_SCOPE, GRAPH_TIMEOUT, _NoRedirectHandler

GRAPH_HOST = "https://graph.microsoft.com"
# The token goes only to an address that starts with this text (C3).
TRUSTED_START = GRAPH_HOST + "/v1.0/"
NEXT_LINK = "@odata.nextLink"

# These answers can go away: ARRI waits and sends the request again (C4).
RETRY_STATUS = (429, 500, 502, 503, 504)
RETRY_WAITS = (2, 4, 8)
RETRY_MAX_WAIT = 60

# The reasons of C3 and C5. The message of Microsoft never shows, because it
# can hold IDs.
TIME_OUT = "time-out"
NETWORK_ERROR = "network error"
UNREADABLE = "an answer that ARRI could not read"
NOT_TRUSTED = "The next page has an address that ARRI does not trust."
PAGES_REPEAT = "The pages repeat."


@dataclass
class ListResult:
    """The rows of a list. reason is empty when the list is complete."""

    rows: list = field(default_factory=list)
    complete: bool = False
    reason: str = ""


@dataclass
class ObjectResult:
    """
    The answer for one object. status is None without an HTTP answer. body is
    the JSON object of an HTTP 200, else None. reason is empty with a body.
    """

    status: Optional[int]
    body: Optional[dict]
    reason: str = ""


def _retry_wait(value: Any, default: float) -> float:
    """Give the wait in seconds from a Retry-After value: a number or an HTTP date (C4)."""
    text = str(value or "").strip()
    if text.isascii() and text.isdigit():
        return float(text)
    try:
        when = parsedate_to_datetime(text)
    except Exception:  # noqa: BLE001  (a value that ARRI cannot read gives the default)
        return default
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


def _http_reason(status: int, body: bytes) -> str:
    """Give "HTTP <status> <error code>". Only a clean code shows (C5)."""
    code = None
    with contextlib.suppress(ValueError, TypeError, KeyError):
        code = json.loads(body)["error"]["code"]
    if isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9_.]{1,60}", code):
        return f"HTTP {status} {code}"
    return f"HTTP {status}"


def _send_once(credential: Any, url: str, headers: dict) -> tuple[Optional[int], bytes, str, Any]:
    """
    Send one GET request. Give (status, body, reason, Retry-After value).

    A failure of the sign-in goes to the caller: it stops the command (A4).
    """
    try:
        token = credential.get_token(GRAPH_SCOPE).token
    except OSError as exc:
        # A network error of the sign-in library is not a failure of a list.
        # azure-identity itself gives this error and this text for it.
        raise ClientAuthenticationError(message=f"Authentication failed: {exc}") from exc
    try:
        req = urllib.request.Request(url, headers={**headers, "Authorization": f"Bearer {token}"})
        # The opener follows no redirect. Thus the token stays with this host (C6).
        with urllib.request.build_opener(_NoRedirectHandler).open(req, timeout=GRAPH_TIMEOUT) as resp:
            body = resp.read()
            return resp.status, body, "" if resp.status == 200 else f"HTTP {resp.status}", None
    except urllib.error.HTTPError as exc:
        body = b""
        with contextlib.suppress(OSError, http.client.HTTPException):
            body = exc.read()
        exc.close()
        return exc.code, b"", _http_reason(exc.code, body), exc.headers.get("Retry-After")
    except (OSError, http.client.HTTPException) as exc:
        cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        return None, b"", TIME_OUT if isinstance(cause, TimeoutError) else NETWORK_ERROR, None
    except ValueError:
        # For example a next link with a character that HTTP does not permit.
        return None, b"", UNREADABLE, None


def _send(credential: Any, url: str, headers: dict) -> tuple[Optional[int], bytes, str]:
    """Send one request, and at most 3 more times for a failure that can go away (C4)."""
    for default in (*RETRY_WAITS, None):
        status, body, reason, retry_after = _send_once(credential, url, headers)
        final = status not in RETRY_STATUS if status else reason == UNREADABLE
        if final or default is None:
            break
        wait = _retry_wait(retry_after, default)
        if wait > RETRY_MAX_WAIT:
            break
        time.sleep(wait)
    return status, body, reason


def _json_object(body: bytes) -> Optional[dict]:
    """Give the JSON object of a body, or None."""
    with contextlib.suppress(ValueError):
        data = json.loads(body)
        if isinstance(data, dict):
            return data
    return None


def read_object(credential: Any, path: str) -> ObjectResult:
    """Read one object. path starts with /v1.0/ and has the query."""
    status, body, reason = _send(credential, GRAPH_HOST + path, {"Accept": "application/json"})
    if reason:
        return ObjectResult(status, None, reason)
    data = _json_object(body)
    return ObjectResult(status, data, "" if data is not None else UNREADABLE)


def read_count(credential: Any, path: str) -> Optional[int]:
    """Read a $count path. Give None when there is no usable number (B10)."""
    _, body, reason = _send(credential, GRAPH_HOST + path, {"Accept": "text/plain", "ConsistencyLevel": "eventual"})
    text = "" if reason else body.decode("utf-8-sig", "replace").strip()
    return int(text) if re.fullmatch(r"[0-9]{1,18}", text) else None


def read_list(credential: Any, path: str, headers: Optional[dict] = None) -> ListResult:
    """
    Read a list, page after page. path starts with /v1.0/ and has the query.

    The rows that ARRI has stay in the result, also when the list is not
    complete. There is no new start of a list (C5).
    """
    out = ListResult()
    url = GRAPH_HOST + path
    used = set()
    while True:
        used.add(url)
        _, body, out.reason = _send(credential, url, {"Accept": "application/json", **(headers or {})})
        if out.reason:
            return out
        page = _json_object(body)
        if page is None or not isinstance(page.get("value"), list):
            out.reason = UNREADABLE
            return out
        out.rows.extend(page["value"])
        # A page with no rows and a next link is not the end (C1).
        if NEXT_LINK not in page:
            out.complete = True
            return out
        url = page[NEXT_LINK]
        if not isinstance(url, str) or not url.startswith(TRUSTED_START):
            out.reason = NOT_TRUSTED
            return out
        if url in used:
            out.reason = PAGES_REPEAT
            return out
