"""
Judge tests for CR-31: the scan file (section D). Write, read and refuse.

No test calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- D1: the time in the file name is the local time or UTC.
- D1: write_scan puts the scan ID into the file. The document of the caller can
  get it also.
- D6: FILE in the text is the path as the user gave it, or its file name. The
  tests look for the file name and the rest of the text.
- D6: a file that has no scan_format is not a full scan document, or it is from
  a different version. ARRI refuses it with one of the two texts.
"""

from __future__ import annotations

import builtins
import importlib.util
import io
import json
import os
import re
import stat
import sys
from datetime import datetime, timedelta, timezone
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

posix_only = pytest.mark.skipif(os.name == "nt", reason="Windows has no mode 600")
NOT_THERE, NOT_A_SCAN = "is not there.", "is not an ARRI cleanup scan."
OTHER_VERSION = "was made by a different ARRI version. Run a new scan."


def _doc() -> dict:
    return cx.pair()[0].doc()


def _write(document) -> Path:
    from arri.cleanup_scan import write_scan

    return Path(write_scan(document))


def _load(path):
    from arri.cleanup_scan import load_scan

    return load_scan(path)


@pytest.fixture
def folder(monkeypatch, tmp_path) -> Path:
    monkeypatch.chdir(tmp_path)
    return cx.js.clean_env(monkeypatch, tmp_path)


# ===========================================================================
# D1, D2, D3. The write
# ===========================================================================


def test_d1_the_name_and_the_scan_id(folder) -> None:
    path = _write(_doc())
    assert path.parent == folder, f"D1: the file is in {path.parent}"
    assert re.fullmatch(r"cleanup_scan_\d{8}_\d{6}(_\d+)?\.json", path.name), path.name
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["metadata"]["scan_id"] == path.stem, "D3: scan_id is the file name without .json"
    want = _doc()
    want["metadata"]["scan_id"] = path.stem
    assert data == want, "D2: the file is not the document"
    assert _load(str(path)) == want, "D6: load_scan does not give the document back"


def _take_names(folder: Path, prefix: str, end: str, tails: tuple) -> dict:
    """Make the names of the next seconds, in local time and in UTC."""
    folder.mkdir(parents=True, exist_ok=True)
    out = {}
    for zone in (None, timezone.utc):
        start = datetime.now(zone)
        for s in range(-1, 30):
            stamp = (start + timedelta(seconds=s)).strftime("%Y%m%d_%H%M%S")
            for tail in tails:
                path = folder / f"{prefix}{stamp}{tail}{end}"
                path.write_text("judge: an old file", encoding="utf-8")
                out[path] = path.read_bytes()
    return out


@pytest.mark.parametrize("tails, want", [(("",), "_1"), (("", "_1"), "_2")], ids=["_1", "_2"])
def test_d1_a_name_that_exists_stays(folder, tails, want) -> None:
    old = _take_names(folder, "cleanup_scan_", ".json", tails)
    path = _write(_doc())
    assert path not in old and path.stem.endswith(want), f"D1: the new name is {path.name}"
    assert all(p.read_bytes() == data for p, data in old.items()), "D1: ARRI wrote over a file"
    assert json.loads(path.read_text(encoding="utf-8"))["metadata"]["scan_id"] == path.stem


@posix_only
@pytest.mark.parametrize("umask", [0o000, 0o022, 0o077])
def test_d1_mode_600_from_the_start(monkeypatch, folder, umask) -> None:
    """The judge looks at the mode at each open of the new file, before the first byte."""
    from arri import engine

    seen = []
    real = engine.private_opener

    def opener(path, flags):
        handle = real(path, flags)
        seen.append((Path(path).name, stat.S_IMODE(os.fstat(handle).st_mode)))
        return handle

    cx.new_modules()
    cx.set_everywhere(monkeypatch, "private_opener", opener)
    before = os.umask(umask)
    try:
        path = _write(_doc())
    finally:
        os.umask(before)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert (path.name, 0o600) in seen, "D1: the file does not come from engine.private_opener"


def test_d1_a_failed_write_leaves_no_file(folder) -> None:
    from arri.cleanup_scan import write_scan

    doc = _doc()
    doc["users"].append(object())
    with pytest.raises(Exception):
        write_scan(doc)
    assert not folder.exists() or not list(folder.iterdir()), "D1: a part of a file stays"


def test_d1_a_full_disk_leaves_no_file(monkeypatch, folder) -> None:
    real = builtins.open

    def broken(file, mode="r", *args, **kwargs):
        handle = real(file, mode, *args, **kwargs)
        if "cleanup_scan_" in str(file) and mode != "r":
            handle.write("{")
            handle.close()

            class Full:
                name = str(file)

                def write(self, *a):
                    raise OSError(28, "judge: no space left")

                def close(self):
                    pass

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return None

            return Full()
        return handle

    monkeypatch.setattr(builtins, "open", broken)
    monkeypatch.setattr(io, "open", broken)
    with pytest.raises(OSError):
        _write(_doc())
    assert not list(folder.iterdir()), "D1: a part of a file stays"


# ===========================================================================
# D6. The files that ARRI refuses
# ===========================================================================


def _refused(path, *ends: str) -> None:
    from arri.cleanup_scan import CleanupScanError

    assert issubclass(CleanupScanError, RuntimeError)
    with pytest.raises(CleanupScanError) as info:
        _load(str(path))
    text = str(info.value)
    assert "\n" not in text and Path(path).name in text, f"D6: {text!r}"
    assert any(text.endswith(end) for end in ends), f"D6: {text!r}"


def test_d6_no_file(tmp_path) -> None:
    _refused(tmp_path / "judge-absent.json", NOT_THERE)


def test_d6_a_folder(tmp_path) -> None:
    _refused(tmp_path, NOT_THERE, NOT_A_SCAN)


@pytest.mark.parametrize("data", [b"", b"judge", b"\xff\xfe\x00", b"[]", b"null", b'"judge"', b"{}", b'{"metadata": {'],
                         ids=["empty", "text", "bytes", "list", "null", "string", "object", "cut"])
def test_d6_not_json_or_not_a_document(tmp_path, data) -> None:
    path = tmp_path / "judge-bad.json"
    path.write_bytes(data)
    _refused(path, NOT_A_SCAN)


@pytest.mark.parametrize("key", ["lists", "users", "app_identities", "entra_role_assignments", "azure_role_assignments", "group_members"])
def test_d6_a_document_without_a_part(tmp_path, key) -> None:
    """A document without one list gives each item of that list as gone or new."""
    doc = _doc()
    del doc[key]
    _refused(cx.write_doc(tmp_path, doc), NOT_A_SCAN)


@pytest.mark.parametrize("key", [
    "users", "app_identities", "entra_role_assignments", "entra_role_names", "azure_role_assignments", "group_members",
])
def test_d6_a_document_without_the_status_of_a_list(tmp_path, key) -> None:
    doc = _doc()
    del doc["lists"][key]
    _refused(cx.write_doc(tmp_path, doc), NOT_A_SCAN)


@pytest.mark.parametrize("change", ["kind", "no_kind", "no_metadata", "metadata_list", "users_object", "report"])
def test_d6_an_other_document(tmp_path, change) -> None:
    doc = _doc()
    if change == "kind":
        doc["metadata"]["kind"] = "arri_report"
    elif change == "no_kind":
        del doc["metadata"]["kind"]
    elif change == "users_object":
        doc["users"] = {"id": cx.U1}
    elif change == "report":
        doc = {"metadata": {"report_id": "rbac_risk_20261201_100000", "report_format": 2}, "principals": []}
    path = tmp_path / "judge-other.json"
    if change in ("no_metadata", "metadata_list"):
        doc["metadata"] = [] if change == "metadata_list" else None
    path.write_text(json.dumps(doc), encoding="utf-8")
    _refused(path, NOT_A_SCAN)


@pytest.mark.parametrize("value", [0, 2, 99, "2"])
def test_d6_an_other_scan_format(tmp_path, value) -> None:
    doc = _doc()
    doc["metadata"]["scan_format"] = value
    _refused(cx.write_doc(tmp_path, doc), OTHER_VERSION)


def test_d6_no_scan_format(tmp_path) -> None:
    doc = _doc()
    del doc["metadata"]["scan_format"]
    _refused(cx.write_doc(tmp_path, doc), OTHER_VERSION, NOT_A_SCAN)


def test_d6_the_command_refuses_before_the_sign_in(monkeypatch, tmp_path, capsys) -> None:
    doc = _doc()
    doc["metadata"]["scan_format"] = 2
    bad = cx.write_doc(tmp_path, doc)
    other = tmp_path / "judge-other.json"
    other.write_text("{}", encoding="utf-8")
    absent = tmp_path / "judge-absent.json"
    for path, end in ((bad, OTHER_VERSION), (other, NOT_A_SCAN), (absent, NOT_THERE)):
        wire = cx.Wire()
        cred = cx.Credential()
        run = cx.run_cli(
            monkeypatch, tmp_path, capsys, ["cleanup", "check", str(path)], wire=wire, credential=cred,
            sign_in=AssertionError("judge: D6: a sign-in for a file that ARRI refuses"),
        )
        assert run.code == 1, f"D6: the exit code is {run.code}"
        line = run.error_line()
        assert line.endswith(end) and path.name in line, f"D6: {line!r}"
        assert "Signed in" not in run.out and not wire.requests and not run.files()


# ===========================================================================
# D7. The tenant
# ===========================================================================


def _check(monkeypatch, tmp_path, capsys, before_tenant, now_tenant):
    doc = _doc()
    doc["metadata"]["tenant_id"] = before_tenant
    wire, azure = cx.Wire(), cx.FakeAzure()
    run = cx.run_cli(
        monkeypatch, tmp_path, capsys, ["cleanup", "check", str(cx.write_doc(tmp_path, doc))], wire=wire, azure=azure,
        credential=cx.Credential(tenant=now_tenant),
    )
    return run, wire, azure


@pytest.mark.parametrize("before, now, text", [
    (cx.TENANT, cx.pid("f1"), cx.OTHER_TENANT),
    ("", cx.TENANT, cx.NO_TENANT),
    (None, cx.TENANT, cx.NO_TENANT),
    (cx.TENANT, "", cx.NO_TENANT),
    (cx.TENANT, None, cx.NO_TENANT),
    ("", "", cx.NO_TENANT),
    (None, None, cx.NO_TENANT),
], ids=["different", "first_empty", "first_null", "sign_in_empty", "sign_in_null", "both_empty", "both_null"])
def test_d7_the_tenant_must_be_the_same(monkeypatch, tmp_path, capsys, before, now, text) -> None:
    run, wire, azure = _check(monkeypatch, tmp_path, capsys, before, now)
    assert run.code == 1 and run.error_line().endswith(text), f"D7: {run.code} {run.err!r}"
    assert not wire.requests and not azure.calls, "D7: a read before the check of the tenant"
    assert not run.files(), f"D7: the command wrote {run.files()}"


def test_d7_the_case_of_the_tenant_id_does_not_count(monkeypatch, tmp_path, capsys) -> None:
    run, wire, _ = _check(monkeypatch, tmp_path, capsys, cx.TENANT.upper(), cx.TENANT)
    assert cx.OTHER_TENANT not in run.all and wire.requests, "D7: ARRI refuses the same tenant"
