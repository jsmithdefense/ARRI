"""
Judge tests for the corrected statements of ARRI (v0.4.0).

- Section A: each text that a user or an MCP client sees, by its exact text, at
  the place where the reader gets it.
- Section B1: the comments in config/llm.json.
- Section C: the restore notes of the access cleanup check.
- Sections D1 and D2: the progress line of the cleanup check, and the error of a
  redirect answer.
- One search in src/arri, README.md and docs/ for the old wrong sentences.

Some texts of section A are in the tests that had the old text:
- A5 in the CLI, the report, the PDF and the MCP resource: cs.RANKING_TEXT in
  tests/test_v030_cr20_outputs.py and tests/test_v030_cr22_rank.py.
- A6: tests/test_stage3a_pin.py and tests/test_stage3a_fixes.py.
- A9, A10: the input schemas in tests/test_stage3a_mcp.py. A10 is also here.

No test calls Azure, Microsoft Graph or a real model. The server for the HTTP
errors is on 127.0.0.1.

How the judge reads the contract (judge choices, for the builder):
- The help output and the page can break a line at each space. Thus the tests
  compare the texts with one space between the words.
- A11 to A13: the parts that the contract does not name stay. Thus the tests
  compare the full descriptions.
- C: "not there" is the answer of the direct check. A row of a group member
  whose group is gone starts with "The group is gone." and not with "The item is
  gone.". The member is not there, thus the row has a text of the first line of
  the table.
- C: a removed Azure role never has a value in restorable_until. A user or an app
  has a value only when it is not there. A row with no value has no restore note.
- D1: ARRI prints the line only in a terminal. Thus the test runs the command as in
  a terminal.
- D2: the text is the last part of the error, for a redirect and for each other 3xx
  answer.
"""

from __future__ import annotations

import html
import importlib.util
import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
_SRC = _ROOT / "src" / "arri"


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


c22 = _load("_arri_judge_cr22_support", _TESTS / "fixtures" / "cr22" / "judge_support.py")
cx = _load("_arri_judge_cr31_support", _TESTS / "fixtures" / "cr31" / "judge_support.py")
model = _load("_arri_judge_cr31_model", _TESTS / "fixtures" / "cr31" / "model.py")
cr16 = _load("_arri_judge_cr16_page", _TESTS / "test_v020_cr16.py")
gui = _load("_arri_judge_cr17_gui_base", _TESTS / "test_v020_gui.py")
mt = _load("_arri_judge_stage3a_mcp", _TESTS / "test_stage3a_mcp.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).
iso = mt.iso  # The isolation fixture of the MCP tests, in demo mode.

cs, flat = c22.cs, c22.flat


# ===========================================================================
# A1 to A3, D1. The CLI
# ===========================================================================


def test_a1_the_note_about_a_late_change(monkeypatch, tmp_path, capsys) -> None:
    run = cx.run_cli(monkeypatch, tmp_path, capsys, ["cleanup", "check", "--demo"])
    assert run.code == 0, run.err
    assert cx.FIXED_NOTES[2] in flat(run.out)


HELP = {
    "A2": (
        ["cleanup", "check", "--help"],
        "Scan again after the cleanup, with the subscriptions of the first scan. ARRI compares the two scans and "
        "writes a CSV file. When the second scan read the full list, ARRI checks directly each item that is missing "
        "from it.",
    ),
    "A3": (
        ["--help"],
        "--quiet Do not print the role list, the principal list and the AI text. The report file has them.",
    ),
}


@pytest.mark.parametrize("item", sorted(HELP))
def test_a2_a3_the_help(monkeypatch, tmp_path, capsys, item) -> None:
    argv, want = HELP[item]
    run = cx.run_cli(monkeypatch, tmp_path, capsys, argv)
    assert run.code == 0 and want in flat(run.out), f"{item}: {flat(run.out)}"


def test_d1_the_progress_line_of_the_direct_checks(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    run = model.check(monkeypatch, tmp_path, capsys, *model.story())
    assert run.code == 0, run.err
    # Each step starts with a return to the start of the line. Spaces fill the line.
    steps = {step.rstrip() for step in run.out.split("\r")}
    assert {s for s in steps if s.startswith("Checking")} == {"Checking items that the second scan did not list"}


# ===========================================================================
# A4, A5. The classifications and the ranking text
# ===========================================================================

BUCKETS = {
    "read_only": c22.READ_ONLY_TEXT,
    "data_write": (
        "Can change, delete, send, receive or sign data through the data plane, not just resource metadata. ARRI also "
        "counts a data action here when it does not recognize it as a read. Relevant to data tampering, destruction "
        "and exfiltration."
    ),
    "data_read": (
        "Can read stored data through the data plane, but cannot change it there. The role can also have control "
        "plane writes. Relevant to data exfiltration."
    ),
}
ROLE_OF_BUCKET = {"read_only": cs.READER, "data_write": cs.BLOB_WRITER, "data_read": cs.BLOB_READER}


@pytest.mark.parametrize("bucket", sorted(BUCKETS))
def test_a4_the_mcp_client_gets_the_meaning(iso, bucket) -> None:
    items = cs.mcp(lambda c: c.read_resource("azure-rbac://taxonomy"))
    meaning = {c["name"]: c["description"] for c in json.loads(items[0].text)["classifications"]}
    assert meaning[bucket] == BUCKETS[bucket]
    role = mt.call_ok("azure_rbac_explain_role", {"role_name": ROLE_OF_BUCKET[bucket]})
    assert (role["classification"], role["summary"]) == (bucket, BUCKETS[bucket])


def test_a5_the_gui_gets_the_ranking_text(ctx) -> None:
    api = ctx.api(demo=True)
    gui._demo_scan(api)
    assert api.results()["ranking_basis"] == cs.RANKING_TEXT


def test_a5_the_fake_api_of_the_page_has_the_text_of_arri() -> None:
    from arri import risk_model

    fake = (_TESTS / "gui" / "fake_api.js").read_text(encoding="utf-8")
    assert json.dumps(risk_model.RANKING_BASIS_TEXT) in fake


# ===========================================================================
# A7 to A13. The texts of the MCP server
# ===========================================================================

# The classification note comes after each of these texts.
_NOTE_START = "Role classifications are a closed set of exactly"
INSTRUCTIONS_END = (
    "and the access_insight prompt gives the data to your own model. These tools never modify Azure. They read it and "
    "write local files. With dry_run=false, azure_rbac_enrich also sends names, IDs, roles and scope paths to the AI "
    "model endpoint."
)
ANALYZE_SUBSCRIPTION = (
    "Subscription to analyze. Without it, ARRI uses AZURE_SUBSCRIPTION_ID when the server has that variable. If not, "
    "ARRI analyzes all visible subscriptions with the state Enabled."
)
EXPLAIN_SUBSCRIPTION = (
    "Subscription to resolve the role definition against. Without it, ARRI uses AZURE_SUBSCRIPTION_ID when the server "
    "has that variable. If not, ARRI uses the first visible subscription with the state Enabled."
)
MOST_ACCESS = (
    "Return the principals with the most access across the subscriptions of this call, in rank order. The rank keys are "
    "the tier (change access, then full control, then change access that a condition limits, then other, then read "
    "only), then the breadth (the widest scope of that tier: root, management group, subscription, resource group, "
    "resource), then the spread (the number of scopes at that tier and breadth). Microsoft defines the privileged "
    "administrator roles and the scope hierarchy. ARRI bases the tiers change access and full control on those roles. "
    "The split into two tiers, their order, the limited tier, the read only tier and tier before scope are ARRI's "
    "choice. ARRI ranks by a condition only when the condition is a list of the roles that the holder can assign. ARRI "
    "ranks active role assignments that are assigned directly: it does not expand groups (it does not count group "
    "members), and it does not read PIM eligible assignments or deny assignments. Use this to answer 'who has too much "
    "access'. Each returned assignment carries a classification. Read-only."
)
TAXONOMY = (
    "The complete set of role capability classifications this server can return, each with its meaning and its access "
    "tier. Also the list of the tiers, and the Microsoft page that ARRI bases change_access and full_control on. The "
    "classification read_only gets the tier read_only only when each action of the role ends with /read and no action "
    "names a key, a secret or a token or has a wildcard (except */read and Microsoft.Authorization/*/read); else its "
    "tier is other. Use this to interpret any 'classification' or 'access_tier' field."
)
ENRICH = (
    "Add AI capability summaries and if-compromised analysis to the principals of a saved report (report_id from "
    "azure_rbac_analyze). This sends principal names, IDs, role names and scope paths to the configured AI model "
    "endpoint. Always call it first with dry_run=true (the default): that makes no model call and returns the endpoint, "
    "whether the data leaves the machine, the selected principals and the estimated cost. Show that result to the user, "
    "and call it with dry_run=false only after the user agrees. dry_run=false writes the results into the report file "
    "and returns them. It never changes Azure. The endpoint comes from LLM_BASE_URL, from the file that ARRI_LLM_CONFIG "
    "names, or from the AI model settings that the ARRI GUI saved. ARRI has no default endpoint. The server setting "
    "ARRI_MCP_MAX_PRINCIPALS can limit the number of principals in one call."
)


def _before_the_note(text: str) -> str:
    """Give the text before the classification note."""
    own, note, _ = flat(text).partition(_NOTE_START)
    assert note, f"the classification note is not in the text: {text}"
    return own.strip()


def test_a7_the_server_instructions(iso) -> None:
    async def instructions(client):
        return client.instructions

    assert _before_the_note(cs.mcp(instructions)).endswith(INSTRUCTIONS_END)


def test_a8_the_subscription_of_analyze(iso) -> None:
    schema = mt._schema(mt._tool("azure_rbac_analyze"))
    assert schema["properties"]["subscription_id"]["description"] == ANALYZE_SUBSCRIPTION


def test_a10_the_subscription_of_explain_role(iso) -> None:
    schema = mt._schema(mt._tool("azure_rbac_explain_role"))
    assert schema["properties"]["subscription_id"]["description"] == EXPLAIN_SUBSCRIPTION


def test_a11_the_description_of_most_access(iso) -> None:
    assert _before_the_note(mt._tool("azure_rbac_most_access").description) == MOST_ACCESS


def test_a12_the_description_of_the_taxonomy(iso) -> None:
    (resource,) = [r for r in cs.mcp(lambda c: c.list_resources()) if str(r.uri) == "azure-rbac://taxonomy"]
    assert flat(resource.description) == TAXONOMY


def test_a13_the_description_of_enrich(iso) -> None:
    assert flat(mt._tool("azure_rbac_enrich").description) == ENRICH


# ===========================================================================
# A14 to A16, D2. The error texts
# ===========================================================================

_THREE_PLACES = (
    "or set ARRI_LLM_CONFIG to a JSON file with base_url and model. When ARRI_LLM_CONFIG is not set, the AI model "
    "settings that the ARRI GUI saved also count. The packaged config/llm.json does not count here. For a local Ollama "
    "server, use LLM_BASE_URL=http://localhost:11434/v1."
)


def test_a14_no_model_in_the_mcp_server(iso) -> None:
    path, _ = mt._report(iso)
    text = mt.call_error("azure_rbac_enrich", {"report_id": path.stem})
    assert flat(text) == (
        "No AI model is configured for the MCP server. Set LLM_BASE_URL (and LLM_MODEL) in the environment of the MCP "
        f"server, {_THREE_PLACES}"
    )


def test_a14_no_model_in_the_model_run(iso, tmp_path, capsys) -> None:
    from arri import model_run

    with pytest.raises(SystemExit) as stop:
        model_run.main(["--out", str(tmp_path / "run.json")])
    assert stop.value.code == 2
    assert flat(capsys.readouterr().err) == (
        f"No AI model is configured for the model run. Set LLM_BASE_URL (and LLM_MODEL), {_THREE_PLACES}"
    )


def test_a15_an_at_sign_outside_the_host() -> None:
    from arri.llm_client import LLMError, resolve_config

    with pytest.raises(LLMError) as error:
        resolve_config({"model": "judge-model"}, {"LLM_BASE_URL": "http://judge.invalid/v1/a@b"})
    assert flat(error.value) == (
        "The endpoint URL (LLM_BASE_URL, or base_url in the AI model configuration) has an @ outside its host part. A "
        "password in the URL is not used and must be removed. ARRI sends only an API key: LLM_API_KEY or, in the GUI, "
        "the saved key. If a part of the path needs an @, write it as %40. This message does not show the URL, because "
        "it can hold a password."
    )


def _error_of_answer(iso, code: int, headers: dict[str, str]) -> tuple[str, str]:
    """Send one request to a server that answers with this code. Give the URL and the error text."""
    from arri.llm_client import LLMConfig, LLMError, complete_json

    class Answer(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:
            return

        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(code)
            for name, value in {"Content-Length": "0", **headers}.items():
                self.send_header(name, value)
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), Answer)
    server.port = server.server_address[1]
    iso.fake = server  # The isolation permits a request to this port only.
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.port}/v1"
    try:
        with pytest.raises(LLMError) as error:
            complete_json(LLMConfig(base_url=url, model="judge-model"), "judge", "{}")
    finally:
        server.shutdown()
        server.server_close()
    return url, flat(error.value)


@pytest.mark.parametrize("code", [401, 403])
def test_a16_the_endpoint_refuses_the_credential(iso, code) -> None:
    url, text = _error_of_answer(iso, code, {})
    assert text.startswith(
        f"{url} refused the credential ({code}). Examine LLM_API_KEY or, in the GUI, the saved key. Most local servers "
        "do not need a key."
    )


@pytest.mark.parametrize("code", [302, 307, 300])
def test_d2_the_endpoint_answers_with_a_redirect(iso, code) -> None:
    """The answer 300 has no new address. The other two are a redirect."""
    url, text = _error_of_answer(iso, code, {} if code == 300 else {"Location": "http://judge.invalid/v1"})
    assert text.startswith(url) and f"HTTP {code}" in text, text
    assert text.endswith(
        ". Set the final URL of the endpoint: LLM_BASE_URL, base_url in the file that ARRI_LLM_CONFIG names or, in the "
        "GUI, the AI model settings."
    ), f"D2: {text}"


# ===========================================================================
# A17, A18. The page
# ===========================================================================


def test_a17_the_hint_of_the_ai_model_settings(tmp_path) -> None:
    out = cr16._run_page(tmp_path, "?fast=1", cr16.TO_STEP3 + [cr16._snap("three")])
    cr16._no_timeouts(out)
    assert (
        "ARRI keeps the API key in the secret store of the operating system: the Keychain on macOS or libsecret on "
        "Linux. On Windows, ARRI keeps it in a file that DPAPI encrypts. ARRI sends the saved key only to the endpoint "
        "that was set when you saved it."
    ) in flat(out["snaps"]["three"]["page_text"])


def test_a18_the_box_ai_is_off(tmp_path) -> None:
    out = cr16._run_page(tmp_path, "?fast=1&model=none", cr16.TO_STEP5 + [cr16._snap("five")])
    cr16._no_timeouts(out)
    assert (
        "AI is off ARRI found no usable AI model endpoint, or no model name. Thus ARRI cannot summarize the "
        "principals. The scan results and the PDF do not need an AI model."
    ) in flat(out["snaps"]["five"]["page_text"])


# ===========================================================================
# B1. The comments in config/llm.json
# ===========================================================================

LLM_KEYS = {
    "_comment", "base_url", "model", "max_tokens", "temperature", "timeout_seconds", "_pricing_comment", "pricing",
    "_presets_comment", "presets",
}
PRESETS = {"openrouter", "ollama", "lm-studio", "llama-cpp", "vllm", "openai", "anthropic"}
LLM_COMMENT = (
    "These are the settings for AI enrichment. This file gives no endpoint and no model. Set LLM_BASE_URL and LLM_MODEL "
    "in the environment, or save the two values in the GUI. The CLI and the GUI also accept base_url and model here. The "
    "MCP server and the model run tool ignore a base_url in this file. Use any endpoint that accepts the "
    "OpenAI-compatible chat completions protocol.",
    "Do not put an API key in this file. Git controls this file. ARRI never reads a key from this file. The CLI and the "
    "MCP server read it only from LLM_API_KEY. The GUI can also use the key that it saved in the secret store.",
    # These sentences stay.
    "An environment variable replaces a value here: LLM_BASE_URL, LLM_MODEL.",
    "Refer to 'presets' below for example endpoints. Some of them are local servers. ARRI knows only the address. A "
    "server on a local address can send the data to a cloud provider.",
)
PRESETS_COMMENT = (
    "These are example endpoints. ARRI reads only the ollama entry: the GUI uses its base_url, and ARRI turns off "
    "thinking for that endpoint. To use a different endpoint, copy its base_url and a model to the fields above, or set "
    "the environment variables."
)


def test_b1_the_comments_of_the_packaged_file() -> None:
    data = json.loads((_SRC / "config" / "llm.json").read_text(encoding="utf-8"))
    assert set(data) == LLM_KEYS and set(data["presets"]) == PRESETS
    for name in ("_comment", "_pricing_comment", "_presets_comment"):
        assert all(isinstance(line, str) for line in data[name]), f"B1: {name}"
    comment = flat(" ".join(data["_comment"]))
    missing = [text for text in LLM_COMMENT if text not in comment]
    assert not missing, f"B1: these texts are not in _comment: {missing}"
    assert flat(" ".join(data["_presets_comment"])) == PRESETS_COMMENT


# ===========================================================================
# C. The restore notes of the access cleanup check
# ===========================================================================

DAY = "2027-01-19"
U1, U2, APP1, G1, G2, S1 = cx.U1, cx.U2, cx.APP1, cx.G1, cx.G2, cx.S1
USER, APP, AZURE, ENTRA, MEMBER = "user", "app identity", "Azure role", "Entra role", "group member"
# restorable_until -> the note of an item that is not there, and the note of each other item.
NOTES = {DAY: (cx.RESTORE, cx.RESTORE_USABLE), cx.NOT_KNOWN: (cx.RESTORE_UNKNOWN, cx.USABLE_UNKNOWN)}
values = pytest.mark.parametrize("value", list(NOTES), ids=["date", "not_known"])


def _col(row) -> tuple:
    return row.state, row.restorable_until, row.note


# Each case: (in the first scan, in the second scan, the list that is not complete, the answer of the direct check,
# the state, the notes before the restore note). U1 is a deleted account in each case.
THERE = {
    "still_there": (True, True, "", "", cx.STILL, ""),
    "found_directly": (True, False, "", "found", cx.STILL, cx.FOUND_DIRECT + " "),
    "new": (False, True, "", "", cx.NEW, ""),
    "no_clear_answer": (True, False, "", "unclear", cx.UNSURE, cx.NOT_CHECKED + "HTTP 403 "),
    "second_scan_not_full": (True, False, "second", "", cx.UNSURE, cx.SECOND_NOT_FULL + "HTTP 503 "),
    "first_scan_not_full": (False, True, "first", "", cx.UNSURE, cx.FIRST_NOT_FULL + " "),
}


def _run_there(kind: str, case: str, value: str):
    """Compare two scans with one item of U1, or with U1 itself. Give the row of the item."""
    in_first, in_second, broken, answer, _, _ = THERE[case]
    b, a = cx.pair()
    lookup = cx.FakeLookup()
    ident = {USER: U1, APP: APP1, MEMBER: (G1, U1)}.get(kind, "")
    if kind not in (USER, APP):
        b.user(U1)
        lookup.set(USER, U1, "not_there", restorable=value)
    for scan, there, name in ((b, in_first, "first"), (a, in_second, "second")):
        full = broken != name
        if kind == MEMBER:
            scan.group(G1, members=[U1] if there else [], complete=full, reason="" if full else "HTTP 503")
            continue
        if there and kind in (USER, APP):
            scan.user(U1) if kind == USER else scan.app(APP1)
        elif there:
            ident = scan.azure("61", U1) if kind == AZURE else scan.entra("judge-one", U1)
        if not full:
            scan.broke({USER: "users", APP: "app_identities", AZURE: S1, ENTRA: "entra_role_assignments"}[kind])
    if answer:
        lookup.set(kind, ident, answer, "HTTP 403" if answer == "unclear" else "")
    r = cx.compare(b, a, lookup)
    if kind == MEMBER:
        return r.member(G1, U1)
    return {USER: r.user, APP: r.app, AZURE: r.azure, ENTRA: r.entra}[kind](ident)


@values
@pytest.mark.parametrize("case", list(THERE))
@pytest.mark.parametrize("kind", [AZURE, ENTRA, MEMBER])
def test_c_an_item_that_is_there_or_not_checked(kind, case, value) -> None:
    *_, state, before = THERE[case]
    after = f" {cx.PRINCIPAL_GONE}" if state == cx.STILL and kind != MEMBER else ""
    assert _col(_run_there(kind, case, value)) == (state, value, before + NOTES[value][1] + after)


@pytest.mark.parametrize("case", list(THERE))
@pytest.mark.parametrize("kind", [USER, APP])
def test_c_an_account_that_is_there_or_not_checked(kind, case) -> None:
    *_, state, before = THERE[case]
    assert _col(_run_there(kind, case, "")) == (state, "", before.strip())


@values
@pytest.mark.parametrize("kind", [USER, APP])
def test_c_an_account_that_is_not_there(kind, value) -> None:
    b, a = cx.pair()
    who = b.user(U1) if kind == USER else b.app(APP1)
    r = cx.compare(b, a, cx.FakeLookup(a).set(kind, who, "not_there", restorable=value))
    assert _col(r.user(U1) if kind == USER else r.app(APP1)) == (cx.GONE, value, NOTES[value][0])


@values
@pytest.mark.parametrize("state", [cx.GONE, cx.HELD, cx.UNSURE])
@pytest.mark.parametrize("kind", [AZURE, ENTRA, MEMBER])
def test_c_an_access_that_is_not_there(kind, state, value) -> None:
    """
    U1 loses one role, or its place in the group G1. The role of G1 is the same
    role. In the second case, U1 also has the role directly. In the third case,
    G2 has the role too, and the second scan did not read the members of G2.
    """

    def role(scan, name: str, who: str, ptype: str = "User") -> str:
        return scan.entra(f"judge-{name}", who, ptype) if kind == ENTRA else scan.azure(name, who, ptype)

    b, a = cx.pair()
    b.user(U1)
    for scan in (b, a):
        if kind == MEMBER:
            role(scan, "61", G1, "Group")
            scan.group(G1, members=[U1, U2] if scan is b else [U2])
        if state == cx.HELD:
            role(scan, "62", U1)
        if state == cx.UNSURE:
            role(scan, "63", G2, "Group")
            scan.group(G2, complete=scan is b, reason="" if scan is b else "HTTP 503")
    if kind == ENTRA:
        ident = b.entra("judge-one", U1, scope=cx.UNIT)
    elif kind == AZURE:
        ident = b.azure("64", U1, scope=cx.rg("rg-a"))
    r = cx.compare(b, a, cx.FakeLookup(a).set(USER, U1, "not_there", restorable=value))
    row = r.member(G1, U1) if kind == MEMBER else (r.azure if kind == AZURE else r.entra)(ident)
    assert row.state == state, f"judge: {_col(row)}"
    if kind == AZURE:
        assert row.restorable_until == "" and "restore" not in row.note.lower(), f"C: {row.note!r}"
        return
    others = [text for pair in NOTES.values() for text in pair if text != NOTES[value][0]]
    assert row.restorable_until == value and row.note.endswith(NOTES[value][0]), f"C: {row.note!r}"
    assert not [text for text in others if text in row.note], f"C: {row.note!r}"


@values
@pytest.mark.parametrize("state", [cx.GONE, cx.UNSURE])
def test_c_a_member_of_a_group_that_is_gone(state, value) -> None:
    """The note starts with "The group is gone.", and the member is not there."""
    b, a = cx.pair()
    b.user(U1), b.group(G1, members=[U1])
    if state == cx.UNSURE:
        b.broke("entra_role_assignments")
    lookup = cx.FakeLookup(a).set("group", G1, "not_there").set(USER, U1, "not_there", restorable=value)
    row = cx.compare(b, a, lookup).member(G1, U1)
    middle = cx.PIM if state == cx.GONE else cx.ACCESS_UNKNOWN + "HTTP 503"
    assert _col(row) == (state, value, f"{cx.GROUP_GONE} {middle} {NOTES[value][0]}")


# ===========================================================================
# The old wrong sentences
# ===========================================================================

OLD_SENTENCES = {
    "A1": ["Microsoft can show a change some minutes late."],
    "A2": ["ARRI compares the two scans, checks directly each item that is not in the second scan"],
    "A3": ["Suppress AI enrichment output; only print progress lines"],
    "A4": [
        "Cannot change resources or access control.",
        "Can change or delete stored data through the data plane, not just resource metadata.",
        "Can read stored data through the data plane, but cannot change it.",
    ],
    "A5": [
        "Microsoft defines the first two tiers (privileged administrator roles)",
        "ARRI ranks standing access that is assigned directly",
    ],
    "A6": ["principal names, role names, and scope paths will be sent to this endpoint."],
    "A7": ["These tools never modify Azure; they only read it and write local report files."],
    "A8": ["Omit to analyze all visible subscriptions."],
    "A9": ["Omit for all visible subscriptions."],
    "A10": [
        "Subscription to resolve the role definition against. Defaults to the first visible subscription.",
        "If not, ARRI uses the first visible subscription.",
    ],
    "A11": [
        "with the most access across all accessible subscriptions",
        "Microsoft defines the tiers change access and full control",
    ],
    "A12": ["the Microsoft source of change_access and full_control."],
    "A13": [
        "This sends principal names, role names and scope paths to the configured AI model endpoint.",
        "The operator sets the endpoint with LLM_BASE_URL or ARRI_LLM_CONFIG;",
        "the packaged default endpoint is not used here.",
    ],
    "A15": ["ARRI sends only the key from LLM_API_KEY."],
    "A16": ["Examine LLM_API_KEY. Most local servers do not need a key."],
    "A17": ["the secret store of the operating system (the Keychain on macOS), not in a file."],
    "A18": ["No AI model endpoint is set. Thus ARRI cannot summarize the principals."],
    "B1": [
        "You must set them: LLM_BASE_URL and LLM_MODEL in the environment, or base_url and model here.",
        "The tool reads the key only from the environment. Set LLM_API_KEY in the environment.",
        "This block is only an example. The tool does not read it.",
    ],
    "B2": [
        "Almost all suppliers and all local model servers accept this protocol.",
        "ARRI sends only one credential, the API key from LLM_API_KEY.",
        "The tool reads the API key only from the environment.",
    ],
    "B2, B3": ["There is no special condition for one or the other."],
    "B3": ["The endpoint, the model and the credential come from config/llm.json and from the environment."],
    "B4": [
        "the server never builds an AuthorizationManagementClient",
        "the server instructions, the description of each tool, and the resource azure-rbac://taxonomy.",
        "The server puts this text in the instructions and in each tool description.",
        "in the file that ARRI_LLM_CONFIG names. The base_url in the packaged config/llm.json does not count.",
    ],
    "B5": ["in the file that ARRI_LLM_CONFIG names. The packaged config/llm.json does not count."],
    "B6": ["the same kind of check finds an item that must be there. Each doubt gives"],
    "B7": ["The cleanup check reports an item as gone when a list does not have it."],
    "B8": [
        "Microsoft defines change_access and full_control as privileged administrator roles",
        "The bucket of each tier that Microsoft defines.",
    ],
    "B9": [
        "Generate the analyst-editable RBAC role taxonomy",
        "This file is both generated and editable.",
        "Analysts can review and adjust classifications after generation.",
    ],
    "B10": ["A delete changes only the data in memory.", "A delete changes only this object."],
    "B11": ["The CLI and the MCP server use the full mode.", "ARRI does not keep the tenant after the job."],
    "B12": ["The question before a step back to Scan or an earlier step", "and the question before a step back."],
    "D1": ["Checking each item that the second scan did not list"],
    "D2": ["Set the final URL of the endpoint: LLM_BASE_URL, or base_url in the file that ARRI_LLM_CONFIG names."],
    "D3": ["4) Data plane write. The role can change or delete stored data."],
    "D4": [
        "The analyst taxonomy does not change the result.",
        "The file is an analyst decision, so the basis is tool_judgment.",
        "Load the analyst taxonomy file config/role_taxonomy.json.",
        "The analyst taxonomy does not change it.",
        "gets the bucket of the analyst taxonomy file, or custom_or_unknown.",
    ],
    "D5": [
        "AI is off: no usable AI model endpoint (CR-16 W5).",
        "false: no usable AI model endpoint (CR-16 W5).",
        "With no usable endpoint, step 5 says",
    ],
    "D6": ["The source of the tiers change access and full control (CR-17 R1)."],
    "D7": ["Three tools write local files only:", "None means all the subscriptions that you can see."],
}
_SENTENCES = [(item, text) for item, texts in OLD_SENTENCES.items() for text in texts]
_TEXT_FILES = {".py", ".js", ".html", ".css", ".json", ".md"}


def _squeeze(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _plain(text: str) -> str:
    """
    Join the pieces of each string and the lines of each comment. Then remove
    all white space. Thus the search finds a sentence also when it has line breaks.
    """
    # "piece " "piece", also over two lines, with + (JavaScript) or a comma (a JSON list).
    text = re.sub(r"""(["'`])\s*[+,]?\s*[rbfu]{0,2}["'`]""", "", html.unescape(text))
    # The marks at the start of a comment line or of a Markdown quote.
    text = re.sub(r"(?m)^\s*(?:#+|//+|/\*+|\*+/?|<!--|>)", "", text)
    return _squeeze(text)


def _searched_files() -> dict[str, str]:
    files = [p for p in _SRC.rglob("*") if p.suffix in _TEXT_FILES]
    files += [_ROOT / "README.md", *(_ROOT / "docs").rglob("*.md")]
    return {p.relative_to(_ROOT).as_posix(): _plain(p.read_text(encoding="utf-8")) for p in files}


@pytest.fixture(scope="module")
def searched() -> dict[str, str]:
    return _searched_files()


SPLIT = {
    "one_line": "x = 'ARRI reads the judge list, and it stops.'",
    "python_string": 'x = (\n    "ARRI reads the ju"\n    "dge list, "\n    f"and it "\n    \'stops.\'\n)',
    "python_comment": "    # ARRI reads the judge\n    # list, and it\n    # stops.",
    "docstring": '    """\n    ARRI reads the judge list,\n    and it stops.\n    """',
    "javascript_string": 'x = "ARRI reads the judge " +\n  "list, and " + "it stops.";',
    "javascript_comment": "    // ARRI reads the judge\n    // list, and it stops.\n    /* judge */",
    "block_comment": "/**\n * ARRI reads the judge list,\n * and it stops.\n */",
    "json_list": '["ARRI reads the judge list,",\n    "and it",\n    "stops."]',
    "html": "<!--\n  ARRI reads the judge\n  list, and&#32;it stops.\n-->",
    "markdown": "> ARRI reads the judge list, and\n> it stops.",
}


@pytest.mark.parametrize("form", list(SPLIT))
def test_the_search_finds_a_sentence_in_split_form(form) -> None:
    text = _plain(f"judge before\n{SPLIT[form]}\njudge after\n")
    assert _squeeze("ARRI reads the judge list, and it stops.") in text
    assert _squeeze("ARRI reads the judge list, and it goes on.") not in text


def test_the_search_reads_each_place(searched) -> None:
    names = {"README.md", "docs/REFERENCE.md", "src/arri/mcp_server.py", "src/arri/config/llm.json",
             "src/arri/demo/__init__.py", "src/arri/gui/api.py", "src/arri/gui/web/index.html", "src/arri/gui/web/app.js"}
    assert not names - set(searched)


@pytest.mark.parametrize("item, sentence", _SENTENCES, ids=[f"{i}-{n}" for n, (i, _) in enumerate(_SENTENCES)])
def test_an_old_wrong_sentence_does_not_come_back(searched, item, sentence) -> None:
    hits = [name for name, text in searched.items() if _squeeze(sentence) in text]
    assert not hits, f"{item}: {sentence!r} is in {hits}"
