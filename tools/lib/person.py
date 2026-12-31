"""`papaia-ctl person export|erase`: information and erasure for a person whose account is
gone (OPS-08, OPS-03).

A person whose account is disabled or deleted cannot reach the personal area any more,
yet the modules still hold data under her `sub`. The operator therefore runs, for every
installed module, the reserved person actions the module declares under `actions:`
(contract generation 15), as `docker compose run --rm` of the declared service in the
module's own project. bash runs each step (`papaia-ctl person`), this module plans the
steps and checks every answer:

* `person-export` prints the person's data as one JSON object, the same answer the
  module gives its personal-area export (`data.export` of the personal-area contract
  v2). The run packs every answer into the archive format of the personal area
  (`index.json`, `<module>.json`, `<module>.schema.json`, `LIESMICH.txt`) and writes it
  to `state/person-export/<request>.zip.age`, encrypted with age to the one-time
  passphrase that only the confirming person saw (lib/person_request.py). The plain
  archive is built in memory; the module answers wait in the run folder (mode 0700)
  until it is written.
* `transfer-ownership` (with `--transfer-to`) hands the objects the person owns to
  another person before anything is erased; it prints `{"transferred", "halted"}`.
* `person-erase` deletes the person's data, writes the module's erasure journal through
  the module's journal writer and prints a receipt per category: `done` with the number
  deleted, or `kept` with the date until which a retention duty (`legal_obligation`) or
  a deletion lock (`legal_hold`) keeps it. The receipt names the journal entries; the
  core reads them at the backup target and checks that they name this person
  (`subject_ref` = HMAC of the installation key `erasure-hmac` over the `sub`).

Nothing runs without a request that a second person confirmed in the manager
(lib/person_request.py): `begin` takes the request id, moves the request to `running`
and uses it as the correlation id of every audit row; `finish` reports `done` or
`partial` back.

The module learns the person from `PAPAIA_PERSON_SUB`, the step from
`PAPAIA_PERSON_OPERATION`, the new owner from `PAPAIA_NEW_OWNER_SUB` and the run from
`PAPAIA_CORRELATION_ID`. The step runs inside the module's project with the module's own
rights: no client, role, token or network is created for it, and the right lasts as long
as the one-off container.

The core services without a module contract have paths of their own (lib/person_core.py):
the chat by `sub`, the model gateway's usage by `sub`, chat account or mail, the identity
provider's account and sessions through papaia-lifecycle (`svc-papaia-lifecycle`). An
erasure runs in a fixed order (security 1.14 no. 2): the account is disabled and its
sessions and consents end first, then transfers, modules, chat and gateway erase (the
chat account ids are written down before the chat deletes them, so that a later request
still knows them while the gateway has not erased, lib/person_chat_ids.py), the
journal entries `core-chat` and `model-gateway` are written, the person's own collection
of the search server is dropped (without a journal entry), and the account is deleted
last, only when every step before succeeded; otherwise it stays disabled and the request
is `partial`, so the `sub` stays assigned. Last, the reconciliation (governance GV-30 for
the core services) asks chat, gateway, search server and identity provider again for
anything that still names the person by `sub`, chat account or mail; every find makes the
run `partial`, and every core row without a path is named as not checked. A failed
deactivation erases nothing. The gateway's usage rows under the chat account id are not
reached (MN-17: the gateway's erase removes only the end-user record) and are named, with
their retention, as not included and in the proof as `not_erased`.

Every row of the records of processing (an `exposes` entry with `personal_data: true`)
is named in the result: included, or not included with the reason (a module without the
action, a core service or a part whose path is not part of this version). So is every
add-on that declares no personal data at all: it is not asked. When its manifest shows all
the same that it holds some (a person action, data in the personal area), the request is
`partial` and an erasure keeps the account, unless the request states that the data there was
erased by hand (`by_hand`). Such a statement is taken for an add-on that could not be asked
and for no other, and counts for the one request it was filed and confirmed with. Every module
call and every call of a core path is one `papaia.audit/1` row in the core's audit
outbox, with the person as `object_ref` and the host account as the acting identity,
never with content.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import stat
import tempfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

from . import (
    age,
    catalog,
    common,
    compat,
    core_journal,
    deployment,
    erasure_journal,
    exposes,
    halt,
    memory_profile,
    model_usage,
    topology,
)
from . import person_chat_ids as chat_ids
from . import person_core as pc
from . import person_request as pr
from . import realm_sync as rs

EXPORT = "person-export"
ERASE = "person-erase"
TRANSFER = "transfer-ownership"
ACTIONS = (EXPORT, ERASE, TRANSFER)
GENERATION = 15

ENV_SUB = "PAPAIA_PERSON_SUB"
ENV_NEW_OWNER = "PAPAIA_NEW_OWNER_SUB"
ENV_OPERATION = "PAPAIA_PERSON_OPERATION"
ENV_CORRELATION = "PAPAIA_CORRELATION_ID"

# The personal-area export limit (100 MiB); a larger answer is `truncated`.
MAX_EXPORT_BYTES = 100 * 1024 * 1024
MAX_RECEIPT_BYTES = 256 * 1024
MAX_SCHEMA_BYTES = 1024 * 1024
MAX_JOURNAL_BYTES = 64 * 1024 * 1024

WRITER = "papaia-ctl/person"
# No token is presented: the authorized party of the call is the core tool itself.
AZP = "papaia-ctl"
# The catalog id of the core's own step (the archive write).
CORE_CATALOG_ID = "core.person"
KEY_FILE = Path("security") / "erasure-hmac"
JOURNAL_FOLDER = "erasure-journal"
KEPT_REASONS = ("legal_obligation", "legal_hold")

# Core services that answer the person actions of the module contract: the same receipts,
# run with the core's compose files. The memory and the workplace each keep an erasure journal
# of their own: the memory with the lifecycle profile, the workplace from the version
# lib/core_journal.py names on. Without it, what is erased there is not applied again after a
# restore.
# profile -> (module, service that runs the actions, what it is called in a note)
CORE_ACTIONS: dict[str, tuple[str, str, str]] = {
    "work": ("papaia-work", "papaia-work-bff", "the workplace"),
    # The one-shot service, which reaches the database and no other network. The running
    # service holds no password that reads the memory of a person without her token.
    "memory": ("papaia-memory", "papaia-memory-schema", "the memory"),
}


# The memory was on once and is off now: its volume keeps what it held, and no service runs that
# could hand it out or erase it.
_MEMORY_OFF = (
    "the profile memory is off, and its volume memory-pgdata keeps what was stored while it was "
    "on: turn the profile on and run this again, unless that volume was removed"
)


def _not_journaled(profile: str) -> str:
    called = CORE_ACTIONS[profile][2]
    return (
        f"core:{profile}: the erasure is not written to an erasure journal, so restoring a "
        f"restore point taken before it brings the data of {called} back. After such a "
        f"restore, erase this person again; 'person verify-erasures' does not check {called}"
    )


# An add-on the catalog and the realm sync withhold (lib/provenance.py) stays part of every
# request: its action runs in its own Compose project and needs neither a client nor an
# audience, so it is asked like any other. An erasure ends `partial` all the same and leaves
# the account in place, since nothing but these files says what was deleted; an information
# request is `partial` where one cannot be asked. The reasons go into the archive of an
# information request; the files are named in the notes of the operator only.
_WITHHELD = "the add-on runs from files no release of the suite vouches for"
_WITHHELD_NO_ACTION = f"{_WITHHELD}, and it declares no way to answer this request"
_WITHHELD_UNDECLARED = (
    f"{_WITHHELD}, and it does not say which personal data it holds"
)
_WITHHELD_SAYS_NONE = (
    "the add-on says that it holds no personal data, but it runs from files no release of "
    "the suite vouches for"
)


class _Silent(tuple):
    """A row of `collect` for a withheld add-on that cannot be asked; `why` it is withheld
    and the `remedy` are for the operator only."""

    why: str
    remedy: str


def _silent(name: str, reason: str, why: str, remedy: str) -> _Silent:
    row = _Silent((name, "add-on", reason, reason, None))
    row.why, row.remedy = why, remedy
    return row


class _Undeclared(tuple):
    """A row of `collect` for an add-on that declares no stored personal data and is
    therefore not asked; `signs`: what in its manifest says that it holds some."""

    signs: str


def _signs(manifest: dict) -> str:
    """What says that an add-on holds personal data, whatever its `storage` states."""
    actions, settings = manifest.get("actions"), manifest.get("personal_settings")
    signs = [f"the action {a}" for a in ACTIONS if isinstance(actions, dict) and a in actions]
    if isinstance(settings, dict) and settings.get("data"):
        signs.append("data in the personal area")
    return " and ".join(signs)


def _undeclared(name: str, manifest: dict) -> _Undeclared:
    section = manifest.get("exposes") or []
    says_none = bool(section) and all(
        (e.get("storage") or {}).get("personal_data") is False for e in section
    )
    signs = _signs(manifest)
    reason = "the add-on declares " + (
        "that it stores no personal data" if says_none else "no stored data")
    if signs:
        reason += f", but it declares {signs}: what it holds of the person is missing here"
    elif not says_none:
        reason += ": whether it holds any of the person is not known"
    row = _Undeclared((name, "add-on", reason, reason, None))
    row.signs = signs
    return row


def undeclared_warning(manifest: dict) -> str | None:
    """What `addon install` says about an add-on that shows signs of personal data and
    declares none; None for any other."""
    signs = _signs(manifest)
    if not signs or any((e.get("storage") or {}).get("personal_data") is True
                        for e in manifest.get("exposes") or []):
        return None
    return (
        f"it declares {signs}, but no stored personal data (exposes[].storage): "
        "'papaia-ctl person export' and 'person erase' cannot ask it, and every such "
        "request ends partial (docs/person-requests.md)"
    )


def _undeclared_note(name: str, reason: str, action: str) -> str:
    if action == ERASE:
        return (
            f"{name} was not asked: {reason}. The request is not complete and the person's "
            f"account stays; erase the data in {name} by its own means, then file a new request "
            f"with --erased-by-hand={name}, or without it once an installed version declares "
            "its personal data"
        )
    return (
        f"{name} was not asked: {reason}. The request is not complete; answer for "
        f"{name} by its own means, and file a new request once a version of it is installed "
        "that declares its personal data"
    )


_BY_HAND = (
    "erased by hand, as the request states and its confirmation says; papaia-ctl did not check it"
)


def _by_hand_note(name: str) -> str:
    return (
        f"{name}: what was erased there by hand is in no erasure journal. After a restore of a "
        "point from before that, erase it there again; 'person verify-erasures' cannot check it"
    )


def check_by_hand(modules: list[Module], core: list[tuple], names: list[str]) -> None:
    """Refuse a statement `--erased-by-hand` for anything but an add-on that could not be
    asked although it shows signs of personal data. PersonError names the first other one."""
    if len(names) > pr.BY_HAND_MAX or len(set(names)) != len(names):
        raise PersonError(f"--erased-by-hand names each add-on once, at most {pr.BY_HAND_MAX}")
    rows = {row[0]: row for row in core if isinstance(row, (_Undeclared, _Silent))}
    asked = {m.name: m for m in modules if m.core is None}
    for name in names:
        row, module = rows.get(name), asked.get(name)
        if isinstance(row, _Undeclared) and row.signs:
            continue
        if isinstance(row, _Undeclared):
            why = "shows no sign of personal data, so no request waits for it"
        elif isinstance(row, _Silent) or (module is not None and module.withheld):
            why = ("is withheld from the platform; 'papaia-ctl doctor addon_files' says what to "
                   "do")
        elif module is not None:
            why = "declares its personal data; the request asks it or names what is missing"
        else:
            why = "is not an active add-on (name one add-on per option)"
        raise PersonError(f"--erased-by-hand={name}: {name} {why}")


def _withheld_note(name: str, reason: str, remedy: str, answered: bool, action: str) -> str:
    remedy = f"what to do ('papaia-ctl doctor addon_files' names it as well): {remedy}"
    if answered and action == ERASE:
        return (
            f"{name} is withheld from the platform: {reason}. It was asked to erase, but no "
            "release vouches for its answer: the request is not complete, and the person's "
            f"account stays; {remedy}, then file a new request"
        )
    if answered:
        return (
            f"{name} is withheld from the platform: {reason}. It was asked, and its answer is "
            f"that of these files; {remedy}, and check what it holds of the person"
        )
    return (
        f"{name} is withheld from the platform and could not be asked: {reason}. The request "
        f"is not complete; {remedy}, then file a new request"
    )


# Core services that hold personal data without a module contract, by compose profile:
# (profile, row name, entry, core path or None).
_NO_PATH = "core service: no path for one person in this version"
CORE_SERVICES = (
    ("librechat", "core:chat", "librechat", pc.CHAT),
    ("librechat", "core:chat", "librechat-files", None),
    ("librechat", "core:chat", "librechat-logs", None),
    ("litellm", "core:model-gateway", "litellm", pc.GATEWAY),
    ("litellm", "core:model-gateway", "litellm-usage", None),
    ("litellm", "core:model-gateway", "litellm-logs", None),
    ("agentgateway", "core:model-gateway", "agentgateway", pc.GATEWAY),
    ("agentgateway", "core:model-gateway", "agentgateway-logs", None),
    ("keycloak", "core:identity", "keycloak", pc.IDENTITY),
    ("lifecycle", "core:lifecycle", "papaia-lifecycle", None),
    ("audit", "core:audit", "papaia-audit", None),
    ("rag", "core:rag", "qdrant-personal", pc.KNOWLEDGE),
    ("rag", "core:rag", "qdrant-shared", None),
)
# (reason for export, reason for erase) of the rows without a core path.
_CORE_REASONS = {
    "librechat-files": (
        "the contents of uploaded files on the chat's file volume, the text sections of them "
        "in the database of its file search (librechat-vectordb) and its search index are not "
        "part of this version (the file records are)",
    ) * 2,
    # MN-17 (the proof of the core paths) measured that the gateway's erase removes only
    # the end-user record; no narrower erase path for these tables is countersigned yet.
    "litellm-usage": (
        "the per-request usage rows (LiteLLM_SpendLogs) and the daily usage sums "
        "(LiteLLM_DailyEndUserSpend) filed under the person's chat account id are not part of "
        "this version: no path for them is countersigned (MN-17); retention: as long as the "
        "gateway database, no retention period is set (counts and cost, never content)",
        "not erased: the gateway's erase removes only the end-user record; the per-request "
        "usage rows (LiteLLM_SpendLogs) and the daily usage sums (LiteLLM_DailyEndUserSpend) "
        "keep the person's chat account id until an erase path for them is countersigned "
        "(MN-17); retention: as long as the gateway database, no retention period is set "
        "(counts and cost, never content)",
    ),
    "agentgateway-logs": (
        "the second model gateway logs a request with the pseudonym of the person in its "
        "container log (never the id, never content); no path for one person; retention: "
        "the log rotates by size (5 x 10 MiB per container, no period) and goes with the "
        "container (GV-24)",
    ) * 2,
    "librechat-logs": (
        "the chat logs the sub, user name and mail at sign-in: in the container log and in "
        "its log files on the volume librechat-logs; no path for one person; retention: the "
        "container log rotates by size (5 x 10 MiB per container, no period) and goes with "
        "the container, the log files rotate by the chat's own settings (GV-24)",
    ) * 2,
    "litellm-logs": (
        "the gateway logs the chat account id of a request in its container log; no path "
        "for one person; retention: the log rotates by size (5 x 10 MiB per container, no "
        "period) and goes with the container (GV-24)",
    ) * 2,
    "papaia-lifecycle": (
        _NO_PATH,
        "kept: the tombstone stays as long as the erasure journal (security 1.14 no. 2b)",
    ),
    "papaia-audit": (_NO_PATH, "kept: the audit trail is evidence and is not erased"),
    # Shared collections belong to their source: the ingester writes them again from it.
    "qdrant-shared": (
        "documents in shared collections that name the person in acl_users or acl_groups "
        "are not exported: they belong to the source the ingester reads, not to the person; "
        "the grant names the person by user name",
        "not erased: documents in shared collections that name the person in acl_users "
        "come from a source the ingester reads and would be written again; they are "
        "named, not deleted, and the grant ends with the account",
    ),
}
# The erasure journal has no source for the search server yet (papaia-lifecycle knows
# identity, core-chat and model-gateway): a restore of Qdrant brings the collection back.
_KNOWLEDGE_NOT_JOURNALED = (
    "the person's own documents in the search server are erased without an entry in the "
    "erasure journal: a restore of a backup of Qdrant from before this erasure brings them "
    "back, and the erasure must then be run again (Fidonis/papaia#866)"
)
_USAGE_OFF = (
    "the profile agentgateway is off and its request log may still hold rows of the person "
    "under a pseudonym"
)
# (reason for export, reason for erase). An erasure notes the pseudonyms through the step of
# the model gateway, which there is with the profile litellm alone.
_USAGE_OFF_NOTED = (
    f"{_USAGE_OFF}: they are not exported; turn the profile on and file a new request",
    f"{_USAGE_OFF}: they are not erased now; the erasure notes the pseudonyms, and the rows "
    "are deleted once the profile is on again",
)
_USAGE_OFF_UNNOTED = (
    f"{_USAGE_OFF}: with the profile litellm off as well they are neither exported nor "
    "erased, and nothing is noted; turn both profiles on and file a new request",
) * 2
_USAGE_NO_CHAT_IDS = (
    "the profile librechat is off, so the chat account ids of the person are not known: rows "
    "of the request log of agentgateway under such an id, from a time the chat was on, are "
    "not part of this request unless an earlier erasure noted the id; they go with "
    "PAPAIA_MODEL_USAGE_RETENTION_DAYS"
)
_LITELLM_OFF = (
    "the profile litellm is off and the database of LiteLLM may still hold the person's "
    "end-user record and usage rows: they are not part of this request; turn the profile on "
    "and file a new request, unless that data was deleted"
)
_LITELLM_NO_CHAT_IDS = (
    "the profile librechat is off, so the chat account ids of the person are not known: "
    "records of LiteLLM under such an id, from a time the chat was on, are not part of this "
    "request unless an earlier erasure noted the id; turn the chat on and file a new request"
)
_LITELLM_OWED = (
    "an earlier erasure of this person has not finished in LiteLLM, and the profile litellm "
    "is off: the account is not deleted; turn the profile on and file a new request. If the "
    "database of LiteLLM was removed for good, delete the file named here first: "
)
_IDS_KEPT = (
    "the chat account ids and mail addresses of the person stay on this host, in no backup, "
    "until chat and model gateway have erased under them; file a new request once the "
    "failed step can run: "
)
_NO_LIFECYCLE = (
    "needs the lifecycle profile: the identity provider is reached as svc-papaia-lifecycle"
)
_NOT_DISABLED = (
    "the account was not disabled before the erasure (no lifecycle profile): the person "
    "could still sign in and add data while it ran, and data added after a module's step "
    "is not checked; disable the account in the identity provider and file a new request"
)
_REVOKE_FAILED = (
    "the account could not be disabled: nothing was erased and the account is not deleted; "
    "file a new request once the identity provider answers"
)
# The proof of the gateway's erase names what its erase does not reach (MN-17).
_USAGE_NOT_ERASED = {
    "module": pc.GATEWAY, "category": "usage_rows", "state": "not_erased",
    "reason": "the per-request usage rows (LiteLLM_SpendLogs) and the daily usage sums "
              "(LiteLLM_DailyEndUserSpend) keep the chat account id; no erase path for them "
              "is countersigned (MN-17)",
}
# The same for the request log of agentgateway without the chat: a count of 0 says nothing
# about rows under a chat account id then.
_CHAT_IDS_NOT_KNOWN = {
    "module": pc.GATEWAY, "category": "usage_rows_of_chat_ids", "state": "not_erased",
    "reason": _USAGE_NO_CHAT_IDS,
}
# Steps of the core paths in the queue of a run: [service, "core:<operation>"].
CORE_STEP = "core:"
RECONCILE = "core"
_CORE_JOURNAL_LOCAL = Path("state") / "erasure-journal"

_SUB_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@+-]{0,254}")
_ADDON_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_SERVICE_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
_ARG_RE = re.compile(r"[^\t\n\r\x00]{1,512}")
_CATALOG_RE = re.compile(r"[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)*")
_UUID4_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")

README = """\
Auskunft über gespeicherte Daten / Information about stored data

Dieses Archiv enthält die Daten, die die Module dieser Installation zu Ihrer Kennung
gespeichert haben, je Modul als JSON-Datei (<modul>.json) mit ihrem Schema
(<modul>.schema.json). index.json nennt je Modul den Stand:
  ok           vollständig enthalten
  truncated    größer als 100 MiB, nicht enthalten; bitte bei der Ansprechstelle für
               Datenschutz anfordern
  unavailable  das Modul hat nicht geantwortet; nicht enthalten
Unter not_connected stehen Teile, die nicht enthalten sind, mit dem Grund.
Fragen richten Sie an die Ansprechstelle für Datenschutz der Installation.

This archive holds the data the modules of this installation stored under your id, one
JSON file per module (<module>.json) with its schema (<module>.schema.json). index.json
names the state per module: ok (complete), truncated (larger than 100 MiB, not included;
ask the data protection contact), unavailable (the module did not answer; not included).
not_connected lists the parts that are not included, with the reason. Please address
questions to the data protection contact of the installation.
"""


class PersonError(ValueError):
    """Input, an installation or a declaration the command cannot act on; nothing ran."""


class _Invalid(ValueError):
    """A module answer outside the contract."""


@dataclass(frozen=True)
class Step:
    """One run of a reserved person action of one module."""

    addon: str
    path: Path
    action: str
    service: str
    args: tuple[str, ...]
    env: dict


@dataclass(frozen=True)
class Outcome:
    exit_code: int
    stdout: bytes


Runner = Callable[[Step], Outcome]


@dataclass(frozen=True)
class Row:
    """One row of the records of processing: included or not, with the reason."""

    module: str
    entry: str
    included: bool
    reason: str = ""


@dataclass
class Module:
    name: str
    path: Path
    actions: dict
    entries: list[str]
    categories: list[str]
    catalog_id: str
    title: str
    contract: int | None
    schema: str | None
    # The compose profile of a core service; None for an add-on.
    core: str | None = None
    # False while nothing applies its erasures again after a restore.
    journaled: bool = True
    # Why the catalog and the realm sync leave the add-on out (lib/provenance.py).
    withheld: str = ""
    remedy: str = ""


@dataclass
class Report:
    operation: str
    sub: str
    rows: list[Row]
    ok: bool = True
    modules: dict[str, str] = field(default_factory=dict)
    proof: list[dict] = field(default_factory=list)
    transfers: list[dict] = field(default_factory=list)
    archive: Path | None = None
    # The reconciliation after an erasure: what still names the person, by place.
    findings: list[dict] = field(default_factory=list)
    reconciled: bool = False
    # What the operator must know about the order of the erasure (security 1.14 no. 2).
    notes: list[str] = field(default_factory=list)
    # The add-ons the request states as erased by hand.
    by_hand: list[str] = field(default_factory=list)

    @property
    def state(self) -> str:
        return "done" if self.ok else "partial"


# ── input ────────────────────────────────────────────────────────────────────


def check_sub(value: object, flag: str = "--sub") -> str:
    """A subject id: 1 to 255 characters of letters, digits and `._:@+-`, starting with a
    letter or digit, so it is safe in an environment variable, a path and an audit row."""
    if not isinstance(value, str) or not _SUB_RE.fullmatch(value):
        raise PersonError(
            f"{flag} must be a sub: 1 to 255 of A-Z a-z 0-9 . _ : @ + -, starting with a "
            "letter or digit"
        )
    return value


# ── scope ────────────────────────────────────────────────────────────────────


def _module(name: str, path: Path, manifest: dict, personal: list[dict]) -> Module:
    try:
        actions = compat.addon_actions(manifest)
    except ValueError as exc:
        raise PersonError(f"add-on {name}: {exc}") from None
    for action in ACTIONS:
        spec = actions.get(action)
        if spec is None:
            continue
        if not _SERVICE_RE.fullmatch(spec["service"]):
            raise PersonError(f"add-on {name}: actions.{action}.service is not a service name")
        if len(spec["args"]) > 32 or not all(_ARG_RE.fullmatch(a) for a in spec["args"]):
            raise PersonError(f"add-on {name}: actions.{action}.args: at most 32 one-line args")
    categories: list[str] = []
    for entry in personal:
        for category in entry["storage"]["categories"]:
            if category["id"] not in categories:
                categories.append(category["id"])
    me = [e for e in manifest.get("exposes") or [] if e.get("kind") == "me"]
    catalog_id = (me or personal)[0]["id"]
    if not _CATALOG_RE.fullmatch(catalog_id):
        raise PersonError(f"add-on {name}: entry id {catalog_id!r} cannot name it in the audit")
    schema = next(
        (e["export"]["exit"]["schema"] for e in personal if "export" in e), None
    )
    title = personal[0]["title"]
    settings = manifest.get("personal_settings")
    contract = settings.get("api") if isinstance(settings, dict) else None
    return Module(
        name=name,
        path=path,
        actions=actions,
        entries=[e["id"] for e in personal],
        categories=categories,
        catalog_id=catalog_id,
        title=str(title.get("de") or title.get("en")),
        contract=contract if type(contract) is int else None,
        schema=schema,
    )


def _profile_module(config_dir: Path, repo_root: Path, profile: str,
                    lifecycle: bool) -> Module:
    """A core service of CORE_ACTIONS as a module. Read from the profile's exposes.yaml
    itself, not from the catalog: that leaves out the page entry while the workplace has no
    public https address, and with it most categories the workplace erases."""
    name, service, _ = CORE_ACTIONS[profile]
    source = f"core:{profile}"
    path = repo_root / rs.CORE_PROFILE_MODULES[profile][1] / "exposes.yaml"
    try:
        section = yaml.safe_load(path.read_text(encoding="utf-8"))["exposes"]
        exposes.check(section, source)
        personal = [e for e in section
                    if (e.get("storage") or {}).get("personal_data") is True]
    except (OSError, KeyError, TypeError, yaml.YAMLError, exposes.ExposesError) as exc:
        raise PersonError(f"{source}: {path}: {exc}") from None
    manifest = {
        "actions": {a: {"service": service, "args": [a]} for a in (EXPORT, ERASE)},
        "exposes": personal,
    }
    journaled = core_journal.journals(config_dir, name) or (
        lifecycle and profile in erasure_journal.CORE_MODULES)
    return replace(_module(name, repo_root, manifest, personal), core=profile,
                   journaled=journaled)


def collect(config_dir: Path, repo_root: Path) -> tuple[list[Module], list[tuple]]:
    """The add-ons with personal data, and the rows of the records of processing no module
    action can serve (core profiles, core services and add-ons that declare no personal
    data) as (row name, entry, reason for export, reason for erase, core path)."""
    try:
        sources = catalog.installation_sources(config_dir, repo_root, include_withheld=True)
    except catalog.CatalogError as exc:
        raise PersonError(str(exc)) from None
    paths = {
        str(entry.get("name")): deployment.resolve_addon_path(entry, repo_root)
        for entry in deployment.active_addons(deployment.load(config_dir) or {})
    }
    modules: list[Module] = []
    core: list[tuple] = []
    for source in sorted(sources, key=lambda s: s.provider):
        try:
            if source.section or not source.withheld:
                exposes.check(source.section, source.provider)
        except exposes.ExposesError as exc:
            raise PersonError(str(exc)) from None
        personal = [
            e for e in source.section if (e.get("storage") or {}).get("personal_data") is True
        ]
        if source.withheld and not personal:
            # Its declaration is all that says it holds none, and no release vouches for it.
            says_none = bool(source.section) and all(
                (e.get("storage") or {}).get("personal_data") is False for e in source.section
            )
            core.append(_silent(
                source.provider, _WITHHELD_SAYS_NONE if says_none else _WITHHELD_UNDECLARED,
                source.withheld, source.remedy,
            ))
            continue
        if not personal or source.provider in {
            f"core:{profile}" for profile in CORE_ACTIONS
        }:
            continue
        if source.provider.startswith("core:"):
            core += [(source.provider, e["id"], _NO_PATH, _NO_PATH, None) for e in personal]
            continue
        if not _ADDON_RE.fullmatch(source.provider):
            raise PersonError(f"add-on name {source.provider!r} is not valid")
        path = paths[source.provider]
        manifest, problem = deployment.load_addon_manifest(path)
        if manifest is None:
            raise PersonError(f"add-on {source.provider}: {problem}")
        modules.append(replace(_module(source.provider, path, manifest, personal),
                               withheld=source.withheld, remedy=source.remedy))
    named = {m.name for m in modules} | {row[0] for row in core}
    for name in sorted(set(paths) - named):
        manifest, problem = deployment.load_addon_manifest(paths[name])
        if manifest is None:
            raise PersonError(f"add-on {name}: {problem}")
        core.append(_undeclared(name, manifest))
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    modules += [_profile_module(config_dir, repo_root, p, "lifecycle" in profiles)
                for p in CORE_ACTIONS if p in profiles]
    # The request log stays on its volume while the profile is off, and nothing deletes
    # old rows then.
    usage_key = config_dir / model_usage.PSEUDONYM_KEY_FILE
    if usage_key.exists() and model_usage.PROFILE not in profiles:
        export_reason, erase_reason = (
            _USAGE_OFF_NOTED if "litellm" in profiles else _USAGE_OFF_UNNOTED)
        core.append(("core:model-gateway", "agentgateway", export_reason, erase_reason, None))
    if (usage_key.exists() and "librechat" not in profiles
            and model_usage.chat_ids_possible(config_dir)):
        core.append(("core:model-gateway", "agentgateway-chat-ids",
                     _USAGE_NO_CHAT_IDS, _USAGE_NO_CHAT_IDS, None))
    # LiteLLM's database outlives its profile as well.
    litellm_ran = (config_dir / model_usage.LITELLM_SEEN_FILE).exists()
    if litellm_ran and "litellm" not in profiles:
        core.append(("core:model-gateway", "litellm", _LITELLM_OFF, _LITELLM_OFF, None))
    if (litellm_ran or "litellm" in profiles) and "librechat" not in profiles:
        core.append(("core:model-gateway", "litellm-chat-ids",
                     _LITELLM_NO_CHAT_IDS, _LITELLM_NO_CHAT_IDS, None))
    was_on = (config_dir / memory_profile.SECRETS_DIR).exists()
    if was_on and memory_profile.PROFILE not in profiles:
        core.append(("core:memory", "papaia-memory", _MEMORY_OFF, _MEMORY_OFF, None))
    for profile, row, entry, path in CORE_SERVICES:
        if profile not in profiles:
            continue
        export_reason, erase_reason = _CORE_REASONS.get(entry, (None, None))
        if path == pc.IDENTITY and "lifecycle" not in profiles:
            export_reason = erase_reason = _NO_LIFECYCLE
        core.append((row, entry, export_reason, erase_reason,
                     path if export_reason is None else None))
    return modules, core


def _core_paths(core: list[tuple]) -> list[str]:
    """The core paths this installation has, in the order of security 1.14 no. 2."""
    return [p for p in pc.SERVICES if any(row[4] == p for row in core)]


def _withheld_addons(modules: list[Module], core: list[tuple], action: str
                     ) -> tuple[list[str], bool]:
    """(notes on the withheld add-ons, whether they leave the request complete). An erasure
    is not while one is withheld, answered or not; anything else is once each of them can be
    asked for `action`."""
    withheld = [m for m in modules if m.withheld]
    silent = [row for row in core if isinstance(row, _Silent)]
    notes = [_withheld_note(m.name, m.withheld, m.remedy, action in m.actions, action)
             for m in withheld]
    notes += [_withheld_note(row[0], row.why, row.remedy, False, action) for row in silent]
    if action == ERASE:
        return notes, not withheld and not silent
    return notes, not silent and all(action in m.actions for m in withheld)


def _rows(modules: list[Module], core: list[tuple], action: str) -> list[Row]:
    rows = []
    for module in modules:
        for entry in module.entries:
            if action in module.actions:
                rows.append(Row(module.name, entry, True))
            else:
                rows.append(Row(module.name, entry, False,
                                _WITHHELD_NO_ACTION if module.withheld
                                else f"the module declares no {action} action"))
    for name, entry, export_reason, erase_reason, _ in core:
        reason = erase_reason if action == ERASE else export_reason
        rows.append(Row(name, entry, reason is None, reason or ""))
    return rows


# ── audit ────────────────────────────────────────────────────────────────────


def _audit(config_dir: Path) -> rs.AuditLog:
    try:
        return rs.AuditLog(rs.audit_path(config_dir), rs.new_correlation_id(), writer=WRITER)
    except (OSError, rs.RealmSyncError) as exc:
        raise PersonError(f"the audit outbox cannot be written: {exc}") from None


def _record(log: rs.AuditLog, *, catalog_id: str, operation: str, effect: str, sub: str,
            error: str | None, detail: dict | None, event: str = "operation") -> None:
    log.append({
        "role": "caller",
        "sub": log.host_account,
        "identity_kind": "person",
        "service_account": None,
        "azp": AZP,
        "aud": None,
        "origin_azp": None,
        "origin_source": None,
        "origin_asserted_by": None,
        "context": None,
        "catalog_id": catalog_id,
        "operation": operation,
        "effect": effect,
        "object_ref": {"type": "person", "id": sub},
        "data_class": None,
        "result": "allowed" if error is None else "error",
        "error_code": error,
        "client_ip": None,
        "detail": detail or None,
        "event": event,
    })


def _step(module: Module, action: str, env: dict) -> Step:
    spec = module.actions[action]
    # A core service is named `core:<profile>`: bash runs it with the core's compose files.
    name = f"core:{module.core}" if module.core else module.name
    return Step(name, module.path, action, spec["service"], tuple(spec["args"]), env)


def _object(data: bytes, limit: int) -> dict:
    """One JSON object without duplicate keys, at most `limit` bytes."""
    if len(data) > limit:
        raise _Invalid("too_large")

    def unique(pairs: list) -> dict:
        found = dict(pairs)
        if len(found) != len(pairs):
            raise _Invalid("duplicate key")
        return found

    try:
        doc = json.loads(data, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise _Invalid("not JSON") from None
    if not isinstance(doc, dict):
        raise _Invalid("not an object")
    return doc


# ── export ───────────────────────────────────────────────────────────────────


def _export_part(outcome: Outcome) -> tuple[str, bytes | None, str | None]:
    """(status, the module's answer, audit error code)."""
    if outcome.exit_code != 0:
        return "unavailable", None, f"exit_{outcome.exit_code}"
    if len(outcome.stdout) > MAX_EXPORT_BYTES:
        return "truncated", None, "too_large"
    try:
        _object(outcome.stdout, MAX_EXPORT_BYTES)
    except _Invalid:
        return "unavailable", None, "invalid_export"
    return "ok", outcome.stdout, None


def _schema(module: Module) -> bytes | None:
    """The module's export schema when it is a JSON file inside the add-on checkout."""
    if not module.schema or module.schema.startswith("https://"):
        return None
    root = module.path.resolve()
    path = (root / module.schema).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return None
    data = path.read_bytes()[: MAX_SCHEMA_BYTES + 1]
    try:
        _object(data, MAX_SCHEMA_BYTES)
    except _Invalid:
        return None
    return data


def _archive(config_dir: Path, parts: list, rows: list[Row], now: datetime) -> bytes:
    stamp = now.astimezone(timezone.utc).timetuple()[:6]
    buffer = io.BytesIO()
    entries = []
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:

        def put(name: str, data: bytes) -> None:
            info = zipfile.ZipInfo(name, date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            archive.writestr(info, data)

        for module, status, data in parts:
            file = f"{module.name}.json" if data is not None else None
            if file:
                put(file, data)
            schema = _schema(module)
            if schema is not None:
                put(f"{module.name}.schema.json", schema)
            entries.append({
                "module": module.name,
                "title": module.title,
                "contract_version": module.contract,
                "status": status,
                "file": file,
                "schema": f"{module.name}.schema.json" if schema is not None else module.schema,
                "bytes": len(data) if data is not None else 0,
            })
        index = {
            "created_at": now.astimezone(timezone.utc).isoformat(timespec="seconds"),
            "installation": catalog.installation_name(config_dir),
            "modules": entries,
            "not_connected": [
                {"module": r.module, "entry": r.entry, "reason": r.reason}
                for r in rows if not r.included
            ],
        }
        put("index.json", json.dumps(index, indent=1, ensure_ascii=False).encode() + b"\n")
        put("LIESMICH.txt", README.encode())
    return buffer.getvalue()


def _write_encrypted(out: Path, data: bytes, key: pr.ArchiveKey) -> int:
    """Write the age file (to the passphrase behind `key`) next to `out`, then link it
    into place: an existing file is never replaced, and a half-written file never carries
    the name."""
    tmp = out.with_name(f".{out.name}.{os.getpid()}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as fh:
            encryptor = age.Encryptor(fh, scrypt=(key.salt, key.log_n, key.key))
            encryptor.write(data)
            encryptor.close()
            fh.flush()
            os.fsync(fh.fileno())
        os.link(tmp, out)
        return out.stat().st_size
    except FileExistsError:
        raise PersonError(f"{out} exists; the archive of this request was written") from None
    except OSError as exc:
        raise PersonError(f"{out} cannot be written: {exc.strerror}") from None
    finally:
        tmp.unlink(missing_ok=True)


# ── erase ────────────────────────────────────────────────────────────────────


def _lifecycle(repo_root: Path):
    # The erasure journal code of papaia-lifecycle, so the key is read by one rule.
    from . import model_gateway

    return model_gateway._lifecycle_module(repo_root)


def _journal_setup(config_dir: Path, repo_root: Path) -> tuple[bytes, Path]:
    key_file = config_dir / KEY_FILE
    if not key_file.is_file():
        raise PersonError(
            f"the erasure journal is not set up ({key_file} is missing; the lifecycle profile "
            "creates it). Nothing was erased"
        )
    lifecycle = _lifecycle(repo_root)
    try:
        key = lifecycle.read_erasure_key(key_file)
    except lifecycle.LifecycleError as exc:
        raise PersonError(f"erasure journal: {exc}") from None
    backup = common.parse_env_file(config_dir / ".env").get("PAPAIA_BACKUP_DIR", "")
    if not backup or not Path(backup).is_absolute():
        raise PersonError("the erasure journal needs an absolute PAPAIA_BACKUP_DIR")
    folder = Path(backup) / JOURNAL_FOLDER
    if not folder.is_dir():
        raise PersonError(
            f"the erasure journal {folder} is missing: the backup target is not mounted. "
            "Nothing was erased"
        )
    return key, folder


def _receipt(data: bytes, categories: list[str]) -> dict:
    doc = _object(data, MAX_RECEIPT_BYTES)
    if set(doc) != {"categories", "journal"}:
        raise _Invalid("fields")
    named = doc["categories"]
    if not isinstance(named, list) or not 0 < len(named) <= 100:
        raise _Invalid("categories")
    seen = []
    for item in named:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("id"), str)
            or item.get("state") not in ("done", "kept")
        ):
            raise _Invalid("category")
        if item["state"] == "done":
            if set(item) != {"id", "state", "deleted"}:
                raise _Invalid("category fields")
            if type(item["deleted"]) is not int or not 0 <= item["deleted"] <= 2**53:
                raise _Invalid("deleted")
        else:
            if set(item) != {"id", "state", "until", "reason"}:
                raise _Invalid("category fields")
            if item["reason"] not in KEPT_REASONS or not isinstance(item["until"], str):
                raise _Invalid("kept")
            if not _DATE_RE.fullmatch(item["until"]):
                raise _Invalid("until")
            try:
                date.fromisoformat(item["until"])
            except ValueError:
                raise _Invalid("until") from None
        seen.append(item["id"])
    if sorted(seen) != sorted(categories) or len(set(seen)) != len(seen):
        raise _Invalid("the categories are not the declared ones")
    journal = doc["journal"]
    if not isinstance(journal, list) or len(journal) > 1000:
        raise _Invalid("journal")
    for item in journal:
        if not isinstance(item, dict) or set(item) != {"id", "seq"}:
            raise _Invalid("journal entry")
        if not isinstance(item["id"], str) or not _UUID4_RE.fullmatch(item["id"]):
            raise _Invalid("journal id")
        if type(item["seq"]) is not int or not 0 < item["seq"] <= 2**53 - 1:
            raise _Invalid("journal seq")
    return doc


def _journal_entries(folder: Path, module: str) -> dict[str, dict]:
    """The entries of the module's journal at the backup target, by id. Raises _Invalid
    when the file cannot be read as a journal."""
    try:
        fd = os.open(folder / f"{module}.jsonl", os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {}
    except OSError:
        raise _Invalid("journal_unreadable") from None
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(MAX_JOURNAL_BYTES + 1)
    if len(data) > MAX_JOURNAL_BYTES:
        raise _Invalid("journal_unreadable")
    entries = {}
    # A last line without a line break is a write that never completed.
    for raw in data[: data.rfind(b"\n") + 1].splitlines():
        try:
            line = json.loads(raw)
        except (ValueError, RecursionError):
            raise _Invalid("journal_unreadable") from None
        if not isinstance(line, dict) or not isinstance(line.get("id"), str):
            raise _Invalid("journal_unreadable")
        entries[line["id"]] = line
    return entries


def _journal_state(folder: Path, module: str, receipt: dict, subject_ref: str) -> tuple:
    """(state, kind, highest seq, error) of the entries the receipt names: `at_target`,
    `pending` (named, not yet at the backup target: the module delivers it later) or
    `none`; error `journal_mismatch` when an entry names another module, kind or person."""
    named = receipt["journal"]
    if not named:
        return "none", None, None, None
    found = _journal_entries(folder, module)
    state, kind = "at_target", None
    for item in named:
        line = found.get(item["id"])
        if line is None:
            state = "pending"
            continue
        if (
            line.get("module") != module
            or line.get("kind") not in ("erase", "erase_subject")
            or not isinstance(line.get("subject_ref"), str)
            or not hmac.compare_digest(line["subject_ref"], subject_ref)
        ):
            return state, None, None, "journal_mismatch"
        kind = line["kind"]
    return state, kind, max(item["seq"] for item in named), None


def _transfer(module: Module, outcome: Outcome, log: rs.AuditLog, sub: str) -> dict | None:
    result, error = None, f"exit_{outcome.exit_code}"
    if outcome.exit_code == 0:
        try:
            doc = _object(outcome.stdout, MAX_RECEIPT_BYTES)
            if set(doc) != {"transferred", "halted"} or not all(
                type(doc[k]) is int and 0 <= doc[k] <= 2**53 for k in doc
            ):
                raise _Invalid("fields")
            result, error = {"module": module.name, **doc}, None
        except _Invalid:
            error = "invalid_receipt"
    _record(log, catalog_id=module.catalog_id, operation="person.transfer_ownership",
            effect="write", sub=sub, error=error, event="ownership_transferred",
            detail={"count": result["transferred"]} if result else None)
    return result


def _erase_module(module: Module, outcome: Outcome, log: rs.AuditLog, sub: str,
                  folder: Path, subject_ref: str) -> list[dict] | None:
    receipt, error = None, f"exit_{outcome.exit_code}" if outcome.exit_code else None
    state = kind = seq = None
    if error is None:
        try:
            receipt = _receipt(outcome.stdout, module.categories)
            state, kind, seq, error = _journal_state(folder, module.name, receipt, subject_ref)
        except _Invalid as exc:
            error = "journal_unreadable" if str(exc) == "journal_unreadable" else "invalid_receipt"
    deleted = sum(c.get("deleted", 0) for c in receipt["categories"]) if receipt else 0
    if error is None and deleted and state == "none":
        if module.journaled:
            error = "no_journal_entry"
        else:
            state = "off"
    detail: dict = {"count": deleted}
    if kind is not None:
        detail.update(kind=kind, seq=seq)
    _record(log, catalog_id=module.catalog_id, operation="person.erase", effect="delete",
            sub=sub, error=error, detail=detail)
    if error is not None:
        return None
    proof = []
    for item in receipt["categories"]:
        entry = {"module": module.name, "category": item["id"], "state": item["state"]}
        if item["state"] == "done":
            entry.update(deleted=item["deleted"], journal=state if item["deleted"] else "none")
        else:
            entry.update(until=item["until"], reason=item["reason"])
        proof.append(entry)
    return proof


# ── output ───────────────────────────────────────────────────────────────────


def render(report: Report) -> str:
    """The operator's summary: no content, only states, counts and reasons."""
    lines = [f"person {report.operation} {report.sub}: {report.state}"]
    for row in report.rows:
        if row.included:
            lines.append(f"  included      {row.module} ({row.entry})")
        else:
            lines.append(f"  not included  {row.module} ({row.entry}): {row.reason}")
    for item in report.transfers:
        lines.append(
            f"  transferred   {item['module']}: {item['transferred']} handed over, "
            f"{item['halted']} halted"
        )
    for name, state in sorted(report.modules.items()):
        if report.operation == "export" or state != "done":
            lines.append(f"  {name}: {state}")
    for item in report.proof:
        where = f"{item['module']}/{item['category']}"
        if item["state"] == "done":
            journal = {"at_target": "journal at the backup target",
                       "pending": "journal entry pending, not yet at the backup target",
                       "via_event": "journaled by papaia-lifecycle from the deletion event",
                       "none": "nothing to journal",
                       "off": "not journaled: a restore can bring it back"}[item["journal"]]
            lines.append(f"  erased        {where}: {item['deleted']} ({journal})")
        elif item["state"] == "kept":
            lines.append(f"  kept          {where}: until {item['until']} ({item['reason']})")
        elif item["state"] == "held":
            lines.append(f"  kept          {where}: disabled, not deleted (a step failed; the "
                         "sub stays assigned until a new request succeeds)")
        elif item["state"] == "not_erased":
            lines.append(f"  not erased    {where}: {item['reason']}")
        else:
            lines.append(f"  failed        {where}")
    for name in report.by_hand:
        lines.append(f"  by hand       {name}: {_BY_HAND}")
    if report.reconciled:
        for item in report.findings:
            count = "could not be checked" if item["count"] is None else item["count"]
            lines.append(f"  left          {item['place']}: {count}")
        # What is not included was not asked: named, never counted as clean.
        for row in report.rows:
            if not row.included:
                lines.append(f"  not checked   {row.module} ({row.entry})")
        if not report.findings:
            lines.append("  reconciliation: nothing of the person left in the places checked; "
                         "the places not checked are named above")
    for note in report.notes:
        lines.append(f"  note          {note}")
    return "\n".join(lines) + "\n"


# ── a run in steps ───────────────────────────────────────────────────────────
#
# `papaia-ctl person` runs the module steps from bash, as `addon run` and the restore steps
# do: `person-begin` checks the request and plans the steps, `person-next` takes in the
# answer of the step that ran and names the next one, `person-finish` writes the archive
# or the proof. Between the calls the run lives in a folder only the operator's account
# can open, which bash creates and removes: `state.json`, the answer of the step that ran
# (`step.out`) and the export answers (`part-<module>.json`) until the archive is written.

STATE = "state.json"
STEP_OUT = "step.out"
STATE_FORMAT = "papaia.person-run/1"
_OPERATIONS = {EXPORT: "export", ERASE: "erase", TRANSFER: "transfer"}
_STATE_FIELDS = {
    "format", "operation", "sub", "transfer_to", "request", "correlation_id",
    "queue", "pending", "ok", "modules", "proof", "transfers", "core",
}


def _work(work: Path | str) -> Path:
    path = Path(work)
    try:
        info = os.lstat(path)
    except OSError:
        raise PersonError(f"{path} is not the folder of a run") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PersonError(f"{path} must be a folder only this account can open (mode 0700)")
    return path


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _read_private(path: Path, limit: int) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as fh:
        return fh.read(limit + 1)


def _save(work: Path, state: dict) -> None:
    _write_private(work / STATE, json.dumps(state, sort_keys=True).encode())


def _load(work: Path) -> dict:
    data = _read_private(work / STATE, 4 * 1024 * 1024)
    try:
        state = json.loads(data) if data is not None else None
    except ValueError:
        state = None
    if not isinstance(state, dict) or set(state) != _STATE_FIELDS:
        raise PersonError(f"{work / STATE} is not the state of a run")
    if state["format"] != STATE_FORMAT:
        raise PersonError(f"{work / STATE} is not the state of a run")
    return state


def _log(config_dir: Path, state: dict) -> rs.AuditLog:
    try:
        return rs.AuditLog(rs.audit_path(config_dir), state["correlation_id"], writer=WRITER)
    except (OSError, rs.RealmSyncError) as exc:
        raise PersonError(f"the audit outbox cannot be written: {exc}") from None


def _profiles(config_dir: Path) -> list[str]:
    return common.cluster_profiles(common.parse_env_file(config_dir / ".env"))


def _single_host(config_dir: Path) -> None:
    try:
        topo = topology.load_config(config_dir)
    except topology.TopologyError as exc:
        raise PersonError(f"deployment.yaml: {exc}") from None
    if topo.distributed:
        raise PersonError(
            "person export and erase run on a single host installation; in a distributed "
            "installation run the module's person action on its node"
        )


def _gate_call(call: Callable, *args):
    try:
        return call(*args)
    except pr.RequestError as exc:
        raise PersonError(str(exc)) from None


def begin(config_dir: Path, repo_root: Path, work: Path | str, *, request: str,
          gate: pr.Gate) -> None:
    """Check the confirmed request and plan the steps, then mark the request `running`;
    no module step has run yet. Raises PersonError (the request is left as it was when
    a check before the start fails)."""
    work = _work(work)
    if (work / STATE).exists():
        raise PersonError(f"{work} already holds a run")
    config_dir, repo_root = Path(config_dir), Path(repo_root)
    request = _gate_call(pr.check_request_id, request)
    view = _gate_call(pr.get, gate, request)
    if view["state"] != "confirmed":
        label = pr.STATE_LABELS.get(view["state"], view["state"])
        raise PersonError(
            f"request {request} is {view['state']} ({label}); it runs once the person it "
            "names as confirming has confirmed it in the manager, within a day"
        )
    operation, sub = view["operation"], check_sub(view["person"])
    transfer_to = view.get("transfer_to")
    _single_host(config_dir)
    if operation == "export":
        pr.archive_dir(config_dir, create=True)
        out = pr.archive_path(config_dir, request)
        if out.exists() or out.is_symlink():
            raise PersonError(f"{out} exists; the archive of this request was written")
    elif operation == "erase":
        if transfer_to is not None:
            transfer_to = check_sub(transfer_to, "--transfer-to")
            if transfer_to == sub:
                raise PersonError("--transfer-to must name another person than --sub")
        _journal_setup(config_dir, repo_root)
    else:
        raise PersonError("the operation is export or erase")
    try:
        kept = chat_ids.load(config_dir, sub)
    except chat_ids.ChatIdsError as exc:
        raise PersonError(
            f"{exc}: it holds the chat account ids of an unfinished erasure of this person. "
            "Nothing ran. Check its owner and mode, or repair it; once it is removed, no "
            "request finds the gateway's records under those ids"
        ) from None
    modules, core = collect(config_dir, repo_root)
    by_hand = _gate_call(pr.by_hand, view)
    if by_hand:
        if operation != "erase":
            raise PersonError("only a request for erasure states what was erased by hand")
        # Again, after the check as it was filed: an add-on may declare its data by now.
        check_by_hand(modules, core, by_hand)
    paths = _core_paths(core)
    if operation == "export":
        queue = [[m.name, EXPORT] for m in modules if EXPORT in m.actions]
        queue += [[p, CORE_STEP + "export"] for p in paths]
    else:
        # Sessions and consents end first; the account goes last (security 1.14 no. 2).
        queue = [[pc.IDENTITY, CORE_STEP + "revoke"]] if pc.IDENTITY in paths else []
        queue += [[m.name, TRANSFER] for m in modules
                  if transfer_to is not None and TRANSFER in m.actions]
        queue += [[m.name, ERASE] for m in modules if ERASE in m.actions]
        queue += [[p, CORE_STEP + "erase"] for p in (pc.CHAT, pc.GATEWAY, pc.KNOWLEDGE)
                  if p in paths]
        unjournaled = [m.core for m in modules if ERASE in m.actions and not m.journaled]
        if pc.IDENTITY in paths:
            queue.append([pc.IDENTITY, CORE_STEP + "delete"])
        if paths:
            queue.append([RECONCILE, CORE_STEP + "check"])
    # A withheld add-on: the rest of the run goes on, the account of an erasure is held as
    # after a failed step.
    action = EXPORT if operation == "export" else ERASE
    notes, complete = _withheld_addons(modules, core, action)
    not_asked = [row for row in core if isinstance(row, _Undeclared) and row.signs
                 and row[0] not in by_hand]
    notes += [_by_hand_note(name) for name in by_hand]
    notes += [_undeclared_note(row[0], row[2], action) for row in not_asked]
    if operation == "erase":
        notes += [_not_journaled(profile) for profile in unjournaled]
    if operation == "erase" and pc.KNOWLEDGE in paths:
        notes.append(_KNOWLEDGE_NOT_JOURNALED)
    if operation == "erase" and any(row[1] == "keycloak" and row[4] is None for row in core):
        notes.append(_NOT_DISABLED)
    # What LiteLLM still has to erase cannot be erased while it is off: the run erases the
    # rest, holds the account and keeps the ids.
    owed = (operation == "erase" and kept is not None and kept.litellm
            and "litellm" not in _profiles(config_dir))
    if owed:
        notes.append(_LITELLM_OWED + chat_ids.relative(sub).as_posix())
    if by_hand:
        # The rows first: no account goes on a statement that is not in the audit trail.
        with _log(config_dir, {"correlation_id": request}) as log:
            _gate_call(pr.start, gate, request)
            for name in by_hand:
                _record(log, catalog_id=name if _CATALOG_RE.fullmatch(name) else CORE_CATALOG_ID,
                        operation="person.erased_by_hand", effect="write", sub=sub, error=None,
                        detail=None)
    else:
        _gate_call(pr.start, gate, request)
    _save(work, {
        "format": STATE_FORMAT,
        "operation": operation,
        "sub": sub,
        "transfer_to": transfer_to,
        "request": request,
        # The audit rows of every module call carry the request id.
        "correlation_id": request,
        "queue": queue,
        "pending": None,
        "ok": complete and not owed and not not_asked,
        "modules": {},
        "proof": [],
        "transfers": [],
        # What the core paths learned about the person (chat account ids, mail
        # addresses) for the gateway and the reconciliation, with what an unfinished
        # erasure left (lib/person_chat_ids.py).
        "core": {"paths": paths, "accounts": list(kept.accounts) if kept else [],
                 "mails": list(kept.mails) if kept else [], "findings": [],
                 "reconciled": False, "notes": notes, "by_hand": by_hand},
    })


def _take(config_dir: Path, repo_root: Path, work: Path, state: dict, module: Module,
          action: str, outcome: Outcome) -> None:
    """Take in the answer of one step: check it, audit it, keep what the result needs."""
    sub = state["sub"]
    with _log(config_dir, state) as log:
        if action == EXPORT:
            status, data, error = _export_part(outcome)
            _record(log, catalog_id=module.catalog_id, operation="person.export",
                    effect="read", sub=sub, error=error,
                    detail={"bytes": len(data)} if data is not None else None)
            state["modules"][module.name] = status
            state["ok"] = state["ok"] and status == "ok"
            if data is not None:
                _write_private(work / f"part-{module.name}.json", data)
        elif action == TRANSFER:
            result = _transfer(module, outcome, log, sub)
            if result is None:
                state["ok"] = False
                state["modules"][module.name] = "transfer_failed"
                # Nothing is erased while an object could not be handed over; the account
                # stays disabled (the deletion step finds the run failed and holds it).
                state["queue"] = [step for step in state["queue"] if step[1] not in (
                    ERASE, CORE_STEP + "erase", CORE_STEP + "check")]
            else:
                state["transfers"].append(result)
        else:
            key, folder = _journal_setup(config_dir, repo_root)
            subject_ref = hmac.new(key, sub.encode("utf-8"), hashlib.sha256).hexdigest()
            proof = _erase_module(module, outcome, log, sub, folder, subject_ref)
            if proof is None:
                state["ok"] = False
                state["modules"][module.name] = "failed"
                state["proof"] += [
                    {"module": module.name, "category": c, "state": "failed"}
                    for c in module.categories
                ]
            else:
                state["modules"][module.name] = "done"
                state["proof"] += proof


def _core_module(repo_root: Path, service: str) -> Module:
    """A core path as a part of the archive."""
    return Module(name=service, path=repo_root, actions={}, entries=[], categories=[],
                  catalog_id=pc.CATALOG_IDS[service], title=pc.TITLES[service],
                  contract=None, schema=None)


def _core_request(state: dict, service: str) -> dict:
    known = state["core"]
    if service == pc.CHAT:
        return {"sub": state["sub"], "mails": known["mails"], "accounts": known["accounts"]}
    if service == pc.GATEWAY:
        ids = [state["sub"], *known["accounts"], *known["mails"]]
        return {"ids": list(dict.fromkeys(ids))}
    return {"sub": state["sub"]}


def _core_call(core, state: dict, service: str, operation: str) -> tuple[dict | None, str | None]:
    """(answer, error code) of one core path; what it learned is kept for the next ones."""
    try:
        answer = pc.check_answer(service, operation,
                                 core.call(service, operation, _core_request(state, service)))
    except pc.CoreError as exc:
        return None, str(exc) or "backend_failed"
    known = state["core"]
    for name in ("accounts", "mails"):
        for value in answer.get(name, []):
            if value not in known[name]:
                known[name].append(value)
    return answer, None


def _recall(config_dir: Path, state: dict) -> str | None:
    """Take in what is written down for the person by now: another run may have written ids
    down since this one began, and deleted the accounts they came from. The error code when
    the file cannot be read."""
    try:
        kept = chat_ids.load(config_dir, state["sub"])
    except chat_ids.ChatIdsError:
        return "ids_not_kept"
    if kept is not None:
        known = state["core"]
        for name, values in (("accounts", kept.accounts), ("mails", kept.mails)):
            known[name] += [v for v in values if v not in known[name]]
    return None


def _keep_ids(config_dir: Path, state: dict) -> str | None:
    """Write down the ids the model gateway has to erase under; the error code when that
    is not possible."""
    known = state["core"]
    if pc.GATEWAY not in known["paths"] or not (known["accounts"] or known["mails"]):
        return None
    try:
        chat_ids.keep(config_dir, state["sub"], known["accounts"], known["mails"],
                      litellm="litellm" in _profiles(config_dir))
    except (OSError, chat_ids.ChatIdsError):
        return "ids_not_kept"
    return None


def _erase_chat(config_dir: Path, state: dict, core) -> tuple[dict | None, str | None]:
    """The chat's erasure. The account ids are looked up and written down first: the
    deletion takes the only place they come from, and the gateway may not answer, or the
    answer of the chat may be lost. Without both nothing is deleted."""
    _, error = _core_call(core, state, pc.CHAT, "lookup")
    error = error or _keep_ids(config_dir, state)
    if error is not None:
        return None, error
    answer, error = _core_call(core, state, pc.CHAT, "erase")
    # An account made between the two calls (without the lifecycle profile).
    return answer, error or _keep_ids(config_dir, state)


def _forget_ids(config_dir: Path, state: dict, checked: dict[str, dict]) -> None:
    """Remove the ids once chat and gateway have erased and the reconciliation, whose
    answers `checked` holds, finds nothing of the person in either."""
    paths = state["core"]["paths"]
    if pc.GATEWAY not in paths:
        return
    for service in (pc.CHAT, pc.GATEWAY):
        if service in paths and (
            state["modules"].get(service) != "done"
            or service not in checked
            or any(checked[service].values())
        ):
            return
    # What the gateway was asked to erase, not what is known by now.
    erased = state["core"].get("erased", {})
    try:
        chat_ids.forget(config_dir, state["sub"], accounts=erased.get("accounts", ()),
                        mails=erased.get("mails", ()),
                        # LiteLLM answered the check, so it is on and took part.
                        litellm="gateway_end_users" in checked[pc.GATEWAY])
    except (OSError, chat_ids.ChatIdsError):
        return  # the file stays, and the result names it


def _core_journal(config_dir: Path, repo_root: Path, service: str, sub: str,
                  request: str) -> tuple[str, int]:
    """The entry `erase_subject` of the core journal `core-chat` or `model-gateway`
    (written by the host, as lib/model_gateway.py writes `key_revoke`): (`at_target` or
    `pending`, seq). Raises PersonError when no journal can take it."""
    key, folder = _journal_setup(config_dir, repo_root)
    lifecycle = _lifecycle(repo_root)
    local = config_dir / _CORE_JOURNAL_LOCAL
    try:
        halt.ensure_dir(config_dir)
        journal = lifecycle.ErasureJournal(service, key=key, target_dir=folder, local_dir=local)
        entry = journal.record("erase_subject", object_ref=f"person_request:{request}",
                               sub=sub, reason="person_erase")
        at_target = entry["id"] in _journal_entries(folder, service)
    except (OSError, halt.HaltError, lifecycle.LifecycleError, _Invalid):
        raise PersonError(f"the erasure journal {service} cannot take the entry") from None
    return ("at_target" if at_target else "pending"), entry["seq"]


def _core_step(config_dir: Path, repo_root: Path, work: Path, state: dict, service: str,
               operation: str, core) -> None:
    """Run one step of a core path and take in its answer: audited, journaled, proven."""
    sub = state["sub"]
    with _log(config_dir, state) as log:
        if operation == "check":
            _reconcile(config_dir, log, state, core)
            return
        if operation == "delete" and not state["ok"]:
            # A step failed: the account stays disabled and the sub stays assigned.
            state["modules"][service] = "held"
            state["proof"].append({"module": service, "category": "account", "state": "held"})
            return
        catalog_id = pc.CATALOG_IDS[service]
        answer = None
        error = _recall(config_dir, state) if service in (pc.CHAT, pc.GATEWAY) else None
        if error is None and service == pc.CHAT and operation == "erase":
            answer, error = _erase_chat(config_dir, state, core)
        elif error is None:
            if service == pc.GATEWAY and operation == "erase":
                # What `_forget_ids` may take for erased.
                state["core"]["erased"] = {
                    name: list(state["core"][name]) for name in ("accounts", "mails")}
            answer, error = _core_call(core, state, service, operation)
        if operation == "export":
            data = None
            if answer is not None:
                part = {"service": service, "data": answer["data"]}
                kept = chat_ids.load(config_dir, sub) if service == pc.GATEWAY else None
                if kept is not None:
                    part["kept_for_an_unfinished_erasure"] = {
                        "chat_account_ids": list(kept.accounts), "mails": list(kept.mails),
                    }
                if "found" in answer:
                    part["found"] = answer["found"]
                if service == pc.CHAT:
                    part["not_exported"] = {
                        "collections": list(pc.CHAT_NOT_EXPORTED),
                        "reason": "sign-in material of the chat account, not data about you",
                    }
                data = json.dumps(part, ensure_ascii=False, sort_keys=True).encode("utf-8")
            status = "ok" if data is not None else "unavailable"
            if data is not None and len(data) > MAX_EXPORT_BYTES:
                status, data, error = "truncated", None, "too_large"
            _record(log, catalog_id=catalog_id, operation="person.export", effect="read",
                    sub=sub, error=error,
                    detail={"bytes": len(data)} if data is not None else None)
            state["modules"][service] = status
            state["ok"] = state["ok"] and status == "ok"
            if data is not None:
                _write_private(work / f"part-{service}.json", data)
            return
        counts = answer["counts"] if answer is not None else {}
        if operation in ("revoke", "delete"):
            _record(log, catalog_id=catalog_id, operation=f"person.identity_{operation}",
                    effect="write" if operation == "revoke" else "delete", sub=sub,
                    error=error, detail={"count": sum(counts.values())})
            if error is not None:
                state["ok"] = False
                state["modules"][service] = "failed"
                if operation == "revoke":
                    # The account may still be enabled: nothing is erased that the person
                    # could fill again, and the account is neither held nor deleted.
                    state["queue"] = [step for step in state["queue"] if step[1] not in (
                        TRANSFER, ERASE, CORE_STEP + "erase", CORE_STEP + "delete",
                        CORE_STEP + "check")]
                    state["proof"].append({"module": service, "category": "account",
                                           "state": "failed"})
                    state["core"]["notes"].append(_REVOKE_FAILED)
            elif operation == "revoke":
                state["modules"][service] = "disabled" if answer["found"] else "no account"
            else:
                state["modules"][service] = "done"
                state["proof"].append({
                    "module": service, "category": "account", "state": "done",
                    "deleted": counts.get("identity_accounts", 0), "journal": "via_event",
                })
            return
        journal = seq = None
        if error is None and service == pc.KNOWLEDGE:
            journal = "off"
        elif error is None:
            try:
                journal, seq = _core_journal(config_dir, repo_root, service, sub,
                                             state["request"])
            except PersonError:
                error = "journal_failed"
        if error is not None:
            _record(log, catalog_id=catalog_id, operation="person.erase", effect="delete",
                    sub=sub, error=error, detail=None)
            state["ok"] = False
            state["modules"][service] = "failed"
            state["proof"].append({"module": service, "category": "all", "state": "failed"})
            return
        # One row per collection or kind, with its count (security 1.14 no. 2a).
        for name, count in sorted(counts.items()):
            # `kind` and `seq` name a journal entry: a step without one carries neither.
            _record(log, catalog_id=catalog_id, operation="person.erase", effect="delete",
                    sub=sub, error=None,
                    detail={"objects": [name], "count": count}
                    | ({"kind": "erase_subject", "seq": seq} if seq is not None else {}))
            state["proof"].append({"module": service, "category": name, "state": "done",
                                   "deleted": count, "journal": journal})
        # Of LiteLLM, whose erase is narrower than the record it keeps.
        if service == pc.GATEWAY and "gateway_end_users" in counts:
            state["proof"].append(dict(_USAGE_NOT_ERASED))
        if (service == pc.GATEWAY and "gateway_usage_rows" in counts
                and "librechat" not in _profiles(config_dir)
                and not state["core"]["accounts"]
                and model_usage.chat_ids_possible(config_dir)):
            state["proof"].append(dict(_CHAT_IDS_NOT_KNOWN))
        state["modules"][service] = "done"


def _reconcile(config_dir: Path, log: rs.AuditLog, state: dict, core) -> None:
    """GV-30 for the core paths after an erasure: every place that still names the person
    by sub, chat account or mail is a find; a path that cannot be asked is one too."""
    known = state["core"]
    findings: list[dict] = []
    checked: dict[str, dict] = {}
    if _recall(config_dir, state) is not None:
        findings.append({"place": chat_ids.relative(state["sub"]).as_posix(), "count": None})
    for service in known["paths"]:
        answer, error = _core_call(core, state, service, "check")
        if error is not None:
            findings.append({"place": service, "count": None})
            continue
        checked[service] = answer["counts"]
        findings += [{"place": f"{service}/{name}", "count": count}
                     for name, count in sorted(answer["counts"].items()) if count]
    known["findings"], known["reconciled"] = findings, True
    _forget_ids(config_dir, state, checked)
    if findings:
        state["ok"] = False
    _record(log, catalog_id=CORE_CATALOG_ID, operation="person.reconcile", effect="read",
            sub=state["sub"], error=None, detail={"count": len(findings)})


def _refuse_core_step(config_dir: Path, repo_root: Path, state: dict, module: Module,
                      action: str) -> bool:
    """Whether the step of a core module does not run, because a step after a restore is due
    or its erasure journal cannot be used (lib/core_journal.py). Recorded as failed."""
    core = core_journal.module(module.name)
    found = None if core is None else core_journal.blocker(config_dir, repo_root, core)
    if found is None:
        return False
    code, why = found
    erasing = action == ERASE
    with _log(config_dir, state) as log:
        _record(log, catalog_id=module.catalog_id,
                operation="person.erase" if erasing else "person.export",
                effect="delete" if erasing else "read", sub=state["sub"], error=code,
                detail=None)
    state["ok"] = False
    state["modules"][module.name] = "failed"
    if erasing:
        state["proof"] += [{"module": module.name, "category": c, "state": "failed"}
                           for c in module.categories]
    state["core"]["notes"].append(f"core:{module.core}: not run: {why}")
    return True


def advance(config_dir: Path, repo_root: Path, work: Path | str,
            exit_code: int | None = None, *, core=None) -> Step | None:
    """Take in the answer of the step that ran (its exit code, its output in `step.out`)
    and return the next step, or None when every step ran. The steps of the core paths
    run here, through `core` (lib/person_core.py; DockerCore when not given)."""
    work = _work(work)
    config_dir, repo_root = Path(config_dir), Path(repo_root)
    state = _load(work)
    modules = {m.name: m for m in collect(config_dir, repo_root)[0]}

    def module(name: str) -> Module:
        if name not in modules:
            raise PersonError(f"add-on {name} no longer declares personal data or is gone")
        return modules[name]

    if state["pending"] is not None:
        if type(exit_code) is not int or not 0 <= exit_code <= 255:
            raise PersonError("the exit code (0 to 255) of the step that ran is missing")
        name, action = state["pending"]
        stdout = _read_private(work / STEP_OUT, MAX_EXPORT_BYTES) or b""
        (work / STEP_OUT).unlink(missing_ok=True)
        _take(config_dir, repo_root, work, state, module(name), action,
              Outcome(exit_code, stdout))
        state["pending"] = None
    elif exit_code is not None:
        raise PersonError("no step of this run is running")
    step = None
    while state["queue"]:
        name, action = state["queue"].pop(0)
        if action.startswith(CORE_STEP):
            if core is None:
                core = pc.DockerCore(config_dir, repo_root)
            _core_step(config_dir, repo_root, work, state, name, action[len(CORE_STEP):], core)
            _save(work, state)
            continue
        if module(name).core and _refuse_core_step(config_dir, repo_root, state,
                                                   module(name), action):
            _save(work, state)
            continue
        env = {ENV_SUB: state["sub"], ENV_OPERATION: _OPERATIONS[action],
               ENV_CORRELATION: state["correlation_id"]}
        if action == TRANSFER:
            env[ENV_NEW_OWNER] = state["transfer_to"]
        step = _step(module(name), action, env)
        state["pending"] = [name, action]
        break
    _save(work, state)
    return step


def finish(config_dir: Path, repo_root: Path, work: Path | str, *, gate: pr.Gate,
           now: datetime | None = None) -> Report:
    """The result of a run whose steps all ran: the archive written (export) or the proof
    (erase); the request is `done`, or `partial` when a module failed or the archive could
    not be written."""
    work = _work(work)
    config_dir, repo_root = Path(config_dir), Path(repo_root)
    state = _load(work)
    if state["pending"] is not None or state["queue"]:
        raise PersonError("the run still has steps to take")
    try:
        report = _result(config_dir, repo_root, work, state, gate,
                         now or datetime.now(timezone.utc))
    except PersonError:
        _gate_call(pr.finish, gate, state["request"], "partial")
        raise
    _gate_call(pr.finish, gate, state["request"], report.state)
    return report


def _result(config_dir: Path, repo_root: Path, work: Path, state: dict, gate: pr.Gate,
            now: datetime) -> Report:
    modules, core = collect(config_dir, repo_root)
    operation = state["operation"]
    report = Report(
        operation, state["sub"], _rows(modules, core, EXPORT if operation == "export" else ERASE),
        ok=state["ok"], modules=dict(state["modules"]), proof=list(state["proof"]),
        transfers=list(state["transfers"]), findings=list(state["core"]["findings"]),
        reconciled=state["core"]["reconciled"], notes=list(state["core"]["notes"]),
        by_hand=list(state["core"]["by_hand"]),
    )
    if state["core"]["accounts"]:
        # Known from an unfinished erasure although the chat is off.
        report.rows = [r for r in report.rows if r.entry != "agentgateway-chat-ids"]
    not_asked = [row[0] for row in core if isinstance(row, _Undeclared) and row.signs
                 and row[0] not in report.by_hand]
    if not_asked:
        with _log(config_dir, state) as log:
            for name in not_asked:
                _record(log, catalog_id=name if _CATALOG_RE.fullmatch(name) else CORE_CATALOG_ID,
                        operation=f"person.{operation}",
                        effect="read" if operation == "export" else "delete",
                        sub=state["sub"], error="not_asked", detail=None)
    ids_file = chat_ids.relative(state["sub"])
    if operation == "erase" and (config_dir / ids_file).exists():
        report.notes.append(_IDS_KEPT + ids_file.as_posix())
    if operation == "export":
        modules += [_core_module(repo_root, p) for p in state["core"]["paths"]]
        parts = [
            (m, state["modules"][m.name], _read_private(work / f"part-{m.name}.json",
                                                        MAX_EXPORT_BYTES))
            for m in modules if m.name in state["modules"]
        ]
        archive = _archive(config_dir, parts, report.rows, now)
        for m in modules:
            (work / f"part-{m.name}.json").unlink(missing_ok=True)
        key = _gate_call(pr.take_key, gate, state["request"])
        out = pr.archive_path(config_dir, state["request"])
        size = _write_encrypted(out, archive, key)
        pr.record_archive(config_dir, state["request"], now)
        report.archive = out
        with _log(config_dir, state) as log:
            _record(log, catalog_id=CORE_CATALOG_ID, operation="person.export_archive",
                    effect="write", sub=state["sub"], error=None, detail={"bytes": size})
    return report


def step_line(step: Step) -> str:
    """The step as bash runs it: the add-on, then the `docker compose run` arguments after
    `--rm -T` (`-e NAME=value` pairs, the service, its fixed arguments), tab-separated."""
    fields = [step.addon]
    for name, value in sorted(step.env.items()):
        fields += ["-e", f"{name}={value}"]
    fields += [step.service, *step.args]
    return "\t".join(fields)


def _drive(config_dir: Path, repo_root: Path, work: Path, runner: Runner, core=None) -> None:
    code = None
    while (step := advance(config_dir, repo_root, work, code, core=core)) is not None:
        outcome = runner(step)
        _write_private(work / STEP_OUT, outcome.stdout)
        code = outcome.exit_code


def run(config_dir: Path, repo_root: Path, *, request: str, gate: pr.Gate, runner: Runner,
        now: datetime | None = None, core=None) -> Report:
    """A whole confirmed request in one process, each step run by `runner`. An erasure
    runs the transfers first; a failed transfer stops before anything is erased, a failed
    erasure leaves the run `partial` and the other modules go ahead."""
    with tempfile.TemporaryDirectory(prefix="papaia-person-") as work:
        begin(config_dir, repo_root, work, request=request, gate=gate)
        _drive(config_dir, repo_root, Path(work), runner, core)
        return finish(config_dir, repo_root, work, gate=gate, now=now)
