"""Every papaia.audit/1 row a test leaves in a file is one papaia-audit takes.

The writers of the core build their rows by hand (lib/realm_sync.py AuditLog and the
writers next to it). A row with a value the schema does not know (a `result` of
"success", say) is refused at ingest as audit.invalid_submission and quarantined on the
host, where `doctor audit_outbox` warns. conftest.py runs `refused_rows` over the
temporary directory of every test, so each writer a test exercises is checked against
the same check papaia-audit applies (papaia_audit/core.py, SubmissionCheck).

The outboxes are checked (`<...>/outbox/<source>.jsonl`): their rows are the ones
delivered to papaia-audit. Many tests hand a writer a file of their own instead
(`tmp_path / "audit.jsonl"`); in every other `.jsonl` file the rows of an outbox writer
are checked too, known by their writer `<source>/<component>` (realm_sync.AuditLog and
the writers next to it). The host's audit journal `audit/papaia-ctl.jsonl` (images.py
AUDIT_LOG, writer `papaia-ctl` alone) stays on the host and is never delivered: its lines
are `papaia.host-journal/1`, and `journal_lines_off_format` holds every line a test leaves
in it to tools/schemas/host-journal.v1.schema.json.

A row of a current writer must also never have the shape of a row an earlier core wrote
(audit_outbox.LEGACY_ROWS): the delivery quarantines such a row without counting it toward
the circuit breaker, so a current writer in that shape would bypass the breaker.

A test that writes refused rows on purpose (the quarantine, a corrupt outbox) carries
the marker `refused_audit_rows`; one that leaves a journal line of an earlier core on
purpose carries `old_journal_lines`.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from functools import cache
from pathlib import Path
from typing import Any

from lib import audit_outbox

CORE = Path(__file__).resolve().parents[2] / "src" / "infra" / "audit" / "papaia_audit" / "core.py"
JOURNAL_SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "host-journal.v1.schema.json"
FORMAT = b'"papaia.audit/1"'
# Folders whose rows are kept apart because they were refused, or are a store's own form.
_SKIPPED_NAMES = ("quarantine",)
_MAX_FILE_BYTES = 8 * 1024 * 1024


@cache
def _core() -> Any:
    name = "papaia_audit_core"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, CORE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@cache
def _check() -> Any:
    return _core().SubmissionCheck()


def jsonl_files(root: Path) -> list[Path]:
    """The `.jsonl` files below `root`, for `refused_rows` and `journal_lines_off_format`."""
    return sorted(root.rglob("*.jsonl"))


def refused_rows(root: Path, files: list[Path] | None = None) -> list[str]:
    """`<file>:<line>: <code>` for each papaia.audit/1 submission in an outbox under
    `root` that papaia-audit would refuse. Rows of the stored form (with `hash`) are an
    export of the store, not a submission, and are left out, as are quarantine files.
    `files` is `jsonl_files(root)` when the caller listed them already."""
    core = _core()
    found: list[str] = []
    for path in jsonl_files(root) if files is None else files:
        in_outbox = path.parent.name == "outbox"
        if any(part in path.name for part in _SKIPPED_NAMES):
            continue
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        for number, line in enumerate(data.splitlines(), 1):
            if FORMAT not in line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict) or row.get("format") != "papaia.audit/1":
                continue
            if "hash" in row or not isinstance(row.get("writer"), str):
                continue
            if not in_outbox and "/" not in row["writer"]:
                continue
            source = row["writer"].split("/", 1)[0]
            try:
                _check().check(line, source)
            except core.Refused as refused:
                found.append(f"{path.relative_to(root)}:{number}: {refused.code} "
                             f"{_why(row)}")  # fmt: skip
            if audit_outbox.legacy_row(path.stem, line):
                found.append(f"{path.relative_to(root)}:{number}: has the shape of a legacy "
                             "row (audit_outbox.LEGACY_ROWS)")  # fmt: skip
    return found


def _why(row: dict) -> str:
    """The first schema error of a refused row, for the failure message."""
    errors = list(_check()._validator.iter_errors(row))
    if not errors:
        return "(limits or writer)"
    error = errors[0]
    where = "/".join(str(p) for p in error.absolute_path) or "row"
    return f"{where}: {error.message[:160]}"


@cache
def _journal_validator() -> Any:
    from jsonschema import Draft202012Validator

    schema = json.loads(JOURNAL_SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def journal_problems(row: object) -> list[str]:
    """Why `row` is not a line of the host's audit journal (papaia.host-journal/1), one
    entry per schema error; empty when it is one."""
    errors = sorted(_journal_validator().iter_errors(row), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(str(p) for p in e.absolute_path) or 'row'}: {e.message[:160]}"
            for e in errors]  # fmt: skip


def journal_lines_off_format(root: Path, files: list[Path] | None = None) -> list[str]:
    """`<file>:<line>: <why>` for each line of a host audit journal under `root`
    (`audit/papaia-ctl.jsonl`, images.AUDIT_LOG; not the outbox of the same name) that is
    not a papaia.host-journal/1 line. `files` as with `refused_rows`."""
    found: list[str] = []
    for path in jsonl_files(root) if files is None else files:
        if path.name != "papaia-ctl.jsonl" or path.parent.name != "audit":
            continue
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        for number, line in enumerate(data.splitlines(), 1):
            where = f"{path.relative_to(root)}:{number}"
            try:
                row = json.loads(line)
            except ValueError:
                found.append(f"{where}: not one JSON document")
                continue
            found.extend(f"{where}: {why}" for why in journal_problems(row)[:1])
    return found
