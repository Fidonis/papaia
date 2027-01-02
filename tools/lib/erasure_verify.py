"""`papaia-ctl person verify-erasures [--json] [--since=TIME]`: whether what the erasure
journals record as gone is back (docs/person-requests.md, sicherheit §4.9).

A restore, a rollback or a returned VM snapshot brings back the state of its point in
time. The start gate replays the journal `identity` and every module applies its own;
this check is independent of both and only reads:

* The journals at the backup target (`$PAPAIA_BACKUP_DIR/erasure-journal/`) plus the
  entries only the mirror holds, merged as `erasure_mirror.union_into_target` would.
* Keycloak, through the admin path the admin steps use (`keycloak_admin_path`): an
  account the journal `identity` deleted (`account_delete`) that exists again, one it
  deactivated (`account_disable`) that is enabled, and a group it removed (`role_revoke`
  of `group:<id>`) the account holds again. Persons are matched by the journal's
  `subject_ref` (HMAC under `security/erasure-hmac`), never by name or mail address.
  Deletions are checked over the whole journal: a deleted account id never comes back on
  purpose. Deactivations and group removals can be reversed on purpose, so they are
  checked only from a point in time on (`--since`, or the restore point of the run).
  A reset of credentials and a role removal without a group cannot be compared.
* The search server (profile `rag`), once its journal `knowledge-base` has entries:
  personal documents, collections and grants of an erased person that applying the journal
  again would remove (lib/knowledge_journal.py), asked in the running server.
* Every active add-on that declares the reserved action `erasure-verify`: it runs as
  `docker compose run --rm -T` of the declared service with PAPAIA_ERASURE_SINCE (ISO
  8601 UTC, empty for the whole journal) and PAPAIA_CORRELATION_ID. Exit 0: nothing of an
  erased person is back; exit 1: data is back, stdout may carry {"returned": <count>};
  any other exit: not checked. An add-on with a journal and without the action is listed
  as not checked.

Exit 0: nothing found; 1: findings; 2: a part could not be checked (target unreadable,
Keycloak or an add-on check not reachable). Output, state file and the audit row name
counts and journal seqs only.

`restore`, `rollback` and `recover-snapshot` run the check once the stack is up, after
`post-restore` and once the start gate has replayed the journal in Keycloak. With findings
the run holds the start gate closed (`lifecycle.py startgate-hold`) until a clean run or
`--ack --reason=TEXT` lifts it; both are audit rows. It then looks at Keycloak again a few
times itself: an account the start gate erased meanwhile leaves no hold behind.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import common, core_journal, deployment, erasure_mirror, images, module_actions, startgate

FORMAT = "papaia.erasure-verify/1"
STEP_FORMAT = "papaia.erasure-verify-keycloak/1"
STATE_FILE = Path("state") / "erasure-verify.json"
# Accounts whose groups one admin step reads (a command line of ids).
GROUPS_PER_STEP = 200
PLAN_FILE = "plan.json"
ACTION = module_actions.CHECK_ACTION
KEYCLOAK_STEP = "erasure-verify-keycloak"
IDENTITY = "identity"
KEY_FILE = Path("security") / "erasure-hmac"
LIFECYCLE_PROFILE = "lifecycle"
ENV_SINCE = "PAPAIA_ERASURE_SINCE"
ENV_CORRELATION = "PAPAIA_CORRELATION_ID"
TRIGGERS = module_actions.TRIGGERS
CLEAN, FOUND, UNCHECKED = 0, 1, 2
# Exit codes of `erasure-verify-finish` after a restore, for the shell alone: the start gate
# is held, or it should be and is not. Not 1, which a Python that died ends with as well.
HELD, NOT_HELD = 4, 5
PAGE = 100
MAX_USERS = PAGE * 10_000
MAX_STEP_OUT = 4096
MAX_FINDINGS = 1_000_000
# How long a run after a restore waits for the start gate to finish comparing (its
# replay deletes what came back; checking before would find it).
GATE_WAIT_SECONDS = 300
# The start gate passed its comparison, or two administrators opened it without one.
GATE_DONE = ("open", "override")
# With findings in Keycloak the run looks again this often. The gate repeats a comparison
# every 60 s and may have started its replay only after the wait.
RECHECKS = 4
RECHECK_SECONDS = 30
# A state that lasted this long ends the wait early. `absent`: papaia-lifecycle has no
# container after the start, and nothing makes one. `unverified`: a second comparison (one
# every 60 s) could not use the journal at the backup target either; the gate stays closed.
STUCK_SECONDS = {"absent": 15, "unverified": 90}

_ID_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
_REF_RE = re.compile(r"[0-9a-f]{64}")
_GROUP_RE = re.compile(r"group:([A-Za-z0-9-]{1,64})")
_ADDON_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_POINT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
_REASON_RE = re.compile(r"[^\x00-\x1f\x7f-\x9f]{1,500}")
_POINT_FORMAT = "%Y-%m-%d_%H-%M-%S"


class VerifyError(Exception):
    """Something that keeps the check, or a part of it, from running: exit 2."""


class NotApplicable(Exception):
    """A run after a restore on an installation without the erasure journal (the
    lifecycle profile is off): nothing to check, exit 3, no output."""


# ── input ────────────────────────────────────────────────────────────────────


def parse_since(raw: str | None) -> datetime | None:
    """`--since`: an ISO 8601 date or time, or a restore point id; without a zone it is
    local time, as the restore point ids are."""
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str) or len(raw) > 64:
        raise VerifyError("--since must be an ISO 8601 date or time, or a restore point id")
    try:
        value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        try:
            value = datetime.strptime(raw, _POINT_FORMAT)
        except ValueError:
            raise VerifyError(
                "--since must be an ISO 8601 date or time (2026-12-01, 2026-12-01T08:00, "
                "2026-12-01T08:00:00Z) or a restore point id (2026-12-01_08-00-00)"
            ) from None
    if value.tzinfo is None:
        value = value.astimezone()
    return value.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def check_reason(value: object) -> str:
    if not isinstance(value, str) or not _REASON_RE.fullmatch(value):
        raise VerifyError("--reason must be 1 to 500 characters on one line")
    return value


# ── the journals ─────────────────────────────────────────────────────────────


def journal_folders(config_dir: Path) -> tuple[Path, Path | None, list[str]]:
    """(target, mirror or None, notes). VerifyError when the target cannot be read."""
    backup = common.parse_env_file(Path(config_dir) / ".env").get("PAPAIA_BACKUP_DIR", "")
    if not backup or common.is_placeholder(backup) or not Path(backup).is_absolute():
        raise VerifyError("no backup target is set (PAPAIA_BACKUP_DIR): no erasure journal")
    target = Path(backup) / erasure_mirror.JOURNAL_FOLDER
    if target.is_symlink() or not target.is_dir():
        raise VerifyError(
            f"the erasure journal {target} is not reachable: the backup target is not mounted"
        )
    notes: list[str] = []
    try:
        mirror = erasure_mirror.load_settings(Path(config_dir)).mirror
    except erasure_mirror.MirrorError as exc:
        raise VerifyError(str(exc)) from None
    if mirror is not None and (mirror.is_symlink() or not mirror.is_dir()):
        notes.append(f"the mirror {mirror} is not reachable; only the backup target was read")
        mirror = None
    return target, mirror, notes


def journal_modules(target: Path, mirror: Path | None) -> list[str]:
    try:
        return erasure_mirror._modules(*([target] if mirror is None else [target, mirror]))
    except (OSError, erasure_mirror.MirrorError) as exc:
        raise VerifyError(f"the erasure journal folder cannot be listed: {exc}") from None


def entries(module: str, target: Path, mirror: Path | None) -> list:
    """The entries of one journal: the target's, then those only the mirror holds (with
    the seq the union would give them)."""
    try:
        present = erasure_mirror._read(module, target, "backup target")
        if mirror is None:
            return present
        floor = erasure_mirror._floor(target, module, datetime.now(timezone.utc))
        extra = [
            e for e in erasure_mirror._read(module, mirror, "mirror")
            if floor is None or e.at >= floor
        ]
        return present + erasure_mirror._union(present, extra, module)
    except erasure_mirror.MirrorError as exc:
        raise VerifyError(str(exc)) from None


def _at(entry) -> datetime:
    return datetime.fromisoformat(str(entry.at).replace("Z", "+00:00"))


@dataclass
class Expect:
    """What Keycloak must show for one subject_ref: seqs of the entries that say so."""

    gone: int | None = None
    disabled: int | None = None
    groups: dict[str, int] = field(default_factory=dict)


def expectations(journal: list, since: datetime | None) -> tuple[dict[str, Expect], dict]:
    """{subject_ref: Expect} from the journal `identity`, and the counts of entries that
    cannot be compared."""
    expect: dict[str, Expect] = {}
    skipped = {"credential_reset": 0, "role_revoke": 0, "without_since": 0}
    for entry in sorted(journal, key=lambda e: e.seq):
        kind = str(entry.kind)
        if kind not in ("account_delete", "account_disable", "role_revoke", "credential_reset"):
            continue
        if since is not None and _at(entry) < since:
            continue
        if kind == "credential_reset":
            skipped["credential_reset"] += 1
            continue
        group = _GROUP_RE.fullmatch(entry.object_ref or "") if kind == "role_revoke" else None
        if kind == "role_revoke" and group is None:
            skipped["role_revoke"] += 1
            continue
        if kind != "account_delete" and since is None:
            skipped["without_since"] += 1
            continue
        ref = entry.subject_ref
        if not isinstance(ref, str) or not _REF_RE.fullmatch(ref):
            continue
        x = expect.setdefault(ref, Expect())
        if kind == "account_delete":
            x.gone = entry.seq
        elif kind == "account_disable":
            x.disabled = entry.seq
        else:
            x.groups[group[1]] = entry.seq
    return expect, skipped


# ── Keycloak ─────────────────────────────────────────────────────────────────
# The admin step runs where the admin API is reachable (on the host: a one-shot container
# as the installation's user). It gets no key and no file: it lists account ids with
# `enabled`, and the group ids of the accounts it is asked for. The references are made
# here, in this process, and the ids are never written anywhere.


def _uid(value: object) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise VerifyError("Keycloak answered with a malformed account id")
    return value


def keycloak_accounts(call: Callable) -> list[list]:
    """[[id, enabled], ...] of every account of the realm, page by page."""
    accounts: list[list] = []
    first = 0
    while True:
        batch = call("GET", f"/users?briefRepresentation=true&first={first}&max={PAGE}")
        if not isinstance(batch, list):
            raise VerifyError("the account list is not a list")
        for user in batch:
            uid = _uid(user.get("id") if isinstance(user, dict) else None)
            enabled = user.get("enabled")
            if not isinstance(enabled, bool):
                full = call("GET", f"/users/{uid}")
                enabled = full.get("enabled") if isinstance(full, dict) else None
            accounts.append([uid, enabled is not False])
        if len(batch) < PAGE:
            return accounts
        first += PAGE
        if first >= MAX_USERS:
            raise VerifyError(f"more than {MAX_USERS} accounts; stopped")


def keycloak_groups(call: Callable, uids: list[str]) -> dict[str, list[str]]:
    """{id: [group id, ...]} of the given accounts."""
    groups: dict[str, list[str]] = {}
    for uid in uids:
        held = call("GET", f"/users/{_uid(uid)}/groups?briefRepresentation=true")
        if not isinstance(held, list):
            raise VerifyError("the group list of an account is not a list")
        groups[uid] = sorted(
            g["id"] for g in held if isinstance(g, dict) and isinstance(g.get("id"), str)
        )
    return groups


def states_for(expect: dict[str, Expect], key: bytes, accounts: list,
               groups_of: Callable[[list[str]], dict]) -> dict:
    """{subject_ref: {exists, enabled, groups}} for the subjects of `expect`."""
    states: dict[str, dict] = {}
    wanted: dict[str, str] = {}
    for item in accounts:
        if not isinstance(item, list) or len(item) != 2 or not isinstance(item[1], bool):
            raise VerifyError("the Keycloak step gave a malformed account list")
        uid = _uid(item[0])
        ref = hmac.new(key, uid.encode("utf-8"), "sha256").hexdigest()
        if ref not in expect:
            continue
        states[ref] = {"exists": True, "enabled": item[1], "groups": []}
        if expect[ref].groups and expect[ref].gone is None:
            wanted[uid] = ref
    if wanted:
        held = groups_of(sorted(wanted))
        for uid, ref in wanted.items():
            ids = held.get(uid) if isinstance(held, dict) else None
            if not isinstance(ids, list):
                raise VerifyError("the Keycloak step gave no group list")
            states[ref]["groups"] = sorted(g for g in expect[ref].groups if g in ids)
    return states


def keycloak_states(call: Callable, key: bytes, expect: dict[str, Expect]) -> dict:
    """`states_for` against the Admin API `call` in this process."""
    return states_for(expect, key, keycloak_accounts(call),
                      lambda uids: keycloak_groups(call, uids))


def _admin_call(tree: dict, config_dir: Path):
    from . import keycloak_role_sync as kcs
    from . import realm_sync as rs

    keycloak = tree.get(kcs._KEYCLOAK_NODE, {})
    password = kcs._compose_value(keycloak.get("KC_ADMIN_PASSWORD", ""))
    if not password or kcs._unset(password):
        raise VerifyError(f"KC_ADMIN_PASSWORD is not set in {kcs._KEYCLOAK_NODE}/.env")
    base_url, ctx = kcs._admin_connection(tree.get("", {}), config_dir)
    kcs._wait_for_keycloak(base_url, ctx, timeout=60)
    return rs.MasterAdmin(base_url, ctx, password).call


def read_key(config_dir: Path, repo_root: Path) -> bytes:
    from . import person

    path = Path(config_dir) / KEY_FILE
    if not path.is_file():
        raise VerifyError(f"{path} is missing: the erasure journal is not set up")
    lifecycle = person._lifecycle(repo_root)
    try:
        return lifecycle.read_erasure_key(path)
    except lifecycle.LifecycleError as exc:
        raise VerifyError(f"{path}: {exc}") from None


def _guarded(step: Callable):
    try:
        return step()
    except VerifyError:
        raise
    except Exception as exc:  # noqa: BLE001 - every failure of the admin API is exit 2
        raise VerifyError(f"Keycloak cannot be asked: {exc.__class__.__name__}") from None


def keycloak_step(tree: dict, config_dir: Path, groups_for: str | None) -> dict:
    """The admin step (`lib.cli erasure-verify-keycloak`), here or in the one-shot
    container: every account id with `enabled`, or with `groups_for` (ids, comma-
    separated) the group ids of those accounts."""
    call = _guarded(lambda: _admin_call(tree, config_dir))
    if groups_for is None:
        return {"format": STEP_FORMAT, "accounts": _guarded(lambda: keycloak_accounts(call))}
    uids = [_uid(u) for u in groups_for.split(",") if u]
    if not uids or len(uids) > GROUPS_PER_STEP:
        raise VerifyError(f"--groups-for takes 1 to {GROUPS_PER_STEP} account ids")
    return {"format": STEP_FORMAT, "groups": _guarded(lambda: keycloak_groups(call, uids))}


def ask_keycloak(tree: dict, config_dir: Path, repo_root: Path, expect: dict[str, Expect],
                 *, runner=None) -> dict:
    """The Keycloak states for `expect`, through the one-shot container where the host
    cannot reach the admin API."""
    from . import keycloak_admin_path

    if not expect:
        return {}
    key = read_key(config_dir, repo_root)
    root = tree.get("", {})
    if not keycloak_admin_path.needs_oneshot(root):
        call = _guarded(lambda: _admin_call(tree, config_dir))
        return _guarded(lambda: keycloak_states(call, key, expect))

    def step(args: list[str]) -> dict:
        code, out, err = keycloak_admin_path.run_output(
            root, config_dir, repo_root, [KEYCLOAK_STEP, *args], runner=runner
        )
        if code != 0:
            last = (err.strip().splitlines() or ["no answer"])[-1]
            raise VerifyError(f"Keycloak cannot be asked: {last[:300]}")
        try:
            doc = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise VerifyError("the Keycloak step gave no answer") from None
        if not isinstance(doc, dict) or doc.get("format") != STEP_FORMAT:
            raise VerifyError("the Keycloak step gave no answer")
        return doc

    def groups_of(uids: list[str]) -> dict:
        held: dict = {}
        for at in range(0, len(uids), GROUPS_PER_STEP):
            part = uids[at:at + GROUPS_PER_STEP]
            held.update(step([f"--groups-for={','.join(part)}"]).get("groups") or {})
        return held

    accounts = step([]).get("accounts")
    if not isinstance(accounts, list):
        raise VerifyError("the Keycloak step gave no account list")
    return states_for(expect, key, accounts, groups_of)


def compare(expect: dict[str, Expect], states: dict) -> dict[str, list[int]]:
    """The seqs whose effect is gone again, by finding."""
    found: dict[str, list[int]] = {"account_back": [], "account_enabled": [], "group_back": []}
    for ref, x in expect.items():
        state = states.get(ref) or {}
        if not state.get("exists"):
            continue
        if x.gone is not None:
            found["account_back"].append(x.gone)
            continue
        if x.disabled is not None and state.get("enabled"):
            found["account_enabled"].append(x.disabled)
        for group in state.get("groups") or []:
            if group in x.groups:
                found["group_back"].append(x.groups[group])
    return {k: sorted(v) for k, v in found.items()}


# ── add-ons ──────────────────────────────────────────────────────────────────


def addon_checks(config_dir: Path, repo_root: Path, journals: list[str]) -> tuple[list, list]:
    """([(add-on, path, spec)] declaring the check, [add-on with a journal, without]."""
    with_check: list = []
    without: list[str] = []
    for entry in deployment.active_addons(deployment.load(config_dir) or {}):
        name = str(entry.get("name"))
        if not _ADDON_RE.fullmatch(name):
            continue
        path = deployment.resolve_addon_path(entry, repo_root)
        manifest, _problem = deployment.load_addon_manifest(path)
        spec = None
        if manifest is not None:
            try:
                from . import compat

                spec = compat.addon_actions(manifest).get(ACTION)
            except ValueError:
                spec = None
        if spec is not None:
            with_check.append((name, path, spec))
        elif name in journals:
            without.append(name)
    return with_check, without


def step_line(name: str, spec: dict, since: datetime | None, cid: str) -> str:
    fields = [name, "-e", f"{ENV_CORRELATION}={cid}", "-e", f"{ENV_SINCE}={_iso(since) or ''}"]
    return "\t".join([*fields, spec["service"], *spec["args"]])


def addon_result(work: Path, name: str) -> dict:
    """What the add-on's check said (bash wrote `<name>.rc` and `<name>.out`)."""
    try:
        code = int((work / f"{name}.rc").read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return {"state": "failed", "returned": None}
    if code == 0:
        return {"state": "clean", "returned": 0}
    if code != 1:
        return {"state": "failed", "returned": None}
    returned = 1
    try:
        data = (work / f"{name}.out").read_bytes()[:MAX_STEP_OUT]
        last = data.decode("utf-8").strip().splitlines()[-1]
        value = json.loads(last).get("returned")
        if type(value) is int and 0 < value <= MAX_FINDINGS:
            returned = value
    except (OSError, ValueError, IndexError, AttributeError, UnicodeDecodeError):
        pass
    return {"state": "findings", "returned": returned}


# ── state, audit, hold ───────────────────────────────────────────────────────


def load_state(config_dir: Path) -> dict | None:
    path = Path(config_dir) / STATE_FILE
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) and doc.get("format") == FORMAT else None


def _save_state(config_dir: Path, doc: dict) -> None:
    path = Path(config_dir) / STATE_FILE
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    common.atomic_write_private(path, json.dumps(doc, sort_keys=True, indent=2) + "\n")


def _audit(config_dir: Path, cid: str, event: str, effect: str, detail: dict,
           *, error: str | None = None) -> None:
    """One row of the host journal, built as every other writer builds it (`images._row`
    keeps the format and the field names in one place)."""
    row = images._row(event, event, {**detail, "confirmed_by": images.confirming_user()}, cid)
    row.update(effect=effect, result="error" if error else "allowed", error_code=error)
    images.append_audit(Path(config_dir), row)


def _project(config_dir: Path) -> str:
    root = common.parse_env_file(Path(config_dir) / ".env")
    return root.get("COMPOSE_PROJECT_NAME") or "papaia"


def set_hold(config_dir: Path, findings: int | None, cid: str, *, runner=None) -> bool | None:
    """Hold the start gate closed (`findings`) or lift the hold (None) through papaia-
    lifecycle; False when it does not run, refused or gave no answer (the change may be
    made all the same), None when its image is too old to know a hold."""
    run = runner or startgate.lifecycle_runner(_project(config_dir))
    args = (
        ["startgate-hold", "--clear"]
        if findings is None
        else ["startgate-hold", f"--findings={min(findings, MAX_FINDINGS)}",
              f"--correlation-id={cid}"]
    )
    try:
        done = run(args)
    except (OSError, subprocess.SubprocessError, startgate.StartgateError):
        return False
    if done.returncode == 2 and "invalid choice" in (done.stderr or ""):
        return None
    return done.returncode == 0


def gate_report(config_dir: Path, *, runner=None) -> dict:
    """The start gate in papaia-lifecycle's health report, {} without one, {"absent": True}
    when the service has no running container."""
    from . import doctor
    from . import status as probe

    project = _project(config_dir)

    def default(argv: list[str]) -> probe.CommandResult:
        return probe.run_command(argv, 30)

    run = runner or default
    try:
        found = run([
            "docker", "ps", "-q",
            "--filter", f"label=com.docker.compose.project={project}",
            "--filter", f"label=com.docker.compose.service={startgate.LIFECYCLE_SERVICE}",
        ])  # fmt: skip
        ids = found.stdout.split()
        if found.returncode == 0 and not ids:
            return {"absent": True}
        if found.returncode != 0 or len(ids) != 1:
            return {}
        done = run(["docker", "exec", ids[0], *doctor.LIFECYCLE_HEALTH_COMMAND])
        report = json.loads((done.stdout or "").strip().splitlines()[0])
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return {}
    gate = report.get("startgate") if isinstance(report, dict) else None
    return gate if isinstance(gate, dict) and isinstance(gate.get("status"), str) else {}


def _replayed(gate: dict) -> bool:
    """Whether the start gate is through with the accounts. A replay that failed for
    another part than `identity` is; everything else, no status included, is tried again by
    papaia-lifecycle every 60 s."""
    if gate.get("status") == "replay_failed":
        failed = gate.get("failed")
        return isinstance(failed, list) and bool(failed) and IDENTITY not in failed
    return gate.get("status") in GATE_DONE


def wait_for_gate(config_dir: Path, *, runner=None, sleep=time.sleep,
                  clock=time.monotonic) -> str | None:
    """Wait until the start gate has replayed the journal in Keycloak, at most
    GATE_WAIT_SECONDS and not longer than STUCK_SECONDS in a state waiting does not end;
    its status then, None without one."""
    since = start = clock()
    gate = gate_report(config_dir, runner=runner)
    state = _state(gate)
    while not _replayed(gate) and clock() - start < GATE_WAIT_SECONDS:
        if clock() - since >= STUCK_SECONDS.get(state, GATE_WAIT_SECONDS):
            break
        sleep(5)
        gate = gate_report(config_dir, runner=runner)
        if _state(gate) != state:
            state, since = _state(gate), clock()
    return gate.get("status")


def _state(gate: dict) -> str | None:
    return "absent" if gate.get("absent") else gate.get("status")


# ── the run ──────────────────────────────────────────────────────────────────


def plan(config_dir: Path, repo_root: Path, work: Path, *, since_raw: str | None,
         trigger: str | None, point: str | None) -> list[str]:
    """Record the run in `work` and return the add-on steps for bash, one line each."""
    if trigger is not None and trigger not in TRIGGERS:
        raise VerifyError(f"--trigger must be one of {', '.join(TRIGGERS)}")
    if point is not None and not _POINT_RE.fullmatch(point):
        raise VerifyError("--restore-point is not a restore point id")
    if trigger is not None:
        root = common.parse_env_file(Path(config_dir) / ".env")
        if LIFECYCLE_PROFILE not in common.cluster_profiles(root):
            raise NotApplicable(trigger)
    since = parse_since(since_raw)
    if since is None and point is not None:
        # The id of a restore point is the local time its backup began: entries from
        # then on may be missing from it.
        try:
            since = datetime.strptime(point, _POINT_FORMAT).astimezone().astimezone(
                timezone.utc
            )
        except ValueError:
            since = None
    if since is None and since_raw is None and trigger is None:
        # A manual run after a run that held the gate checks what that run checked.
        last = load_state(config_dir) or {}
        if last.get("hold") in ("set", "kept") and isinstance(last.get("since"), str):
            since = parse_since(last["since"])
    cid = images.correlation_id(os.environ.get(ENV_CORRELATION) or None)
    doc = {"since": _iso(since), "trigger": trigger, "restore_point": point,
           "correlation_id": cid, "addons": [], "without": [], "problems": []}
    lines: list[str] = []
    try:
        target, mirror, _notes = journal_folders(config_dir)
        journals = journal_modules(target, mirror)
    except VerifyError as exc:
        doc["problems"].append(str(exc))
        journals = []
    with_check, without = addon_checks(config_dir, repo_root, journals)
    for name, _path, spec in with_check:
        doc["addons"].append(name)
        lines.append(step_line(name, spec, since, cid))
    doc["without"] = without
    common.atomic_write_private(Path(work) / PLAN_FILE, json.dumps(doc, sort_keys=True))
    return lines


def _search_server(config_dir: Path, repo_root: Path, run: Callable | None,
                   notes: list[str], problems: list[str]) -> dict | None:
    """What of erased persons the search server holds again; None without erasures there."""
    core = core_journal.KNOWLEDGE
    if not core_journal.has_entries(config_dir, core):
        return None
    if not core_journal.profile_on(config_dir, core):
        notes.append("the search server is not checked while the profile rag is off")
        return None
    from . import knowledge_journal, person_core  # the first imports this module

    try:
        back = knowledge_journal.left_behind(
            config_dir, repo_root,
            run or person_core.DockerCore(config_dir, repo_root).in_search_server)
    except (knowledge_journal.KnowledgeJournalError, person_core.CoreError) as exc:
        problems.append(f"the search server could not be checked: {exc}")
        return {"state": "failed", "persons_back": None}
    return {"state": "checked", "persons_back": back}


def finish(config_dir: Path, repo_root: Path, work: Path, tree: dict, *,
           keycloak=None, hold_runner=None, gate_runner=None, search=None,
           sleep=time.sleep, clock=time.monotonic) -> dict:
    """Compare, record and (after a restore) hold or lift the gate; the result. After a
    restore, findings in Keycloak are looked at again: the hold is set with the first one,
    tried again with every look while it could not be set, and lifted only by a look that
    found nothing."""
    result = _look(config_dir, repo_root, work, tree, keycloak=keycloak,
                   gate_runner=gate_runner, search=search, sleep=sleep, clock=clock)
    _record(config_dir, result, hold_runner)
    if result["trigger"] is None:
        return result
    for _ in range(RECHECKS):
        not_held = result["hold"] == "failed"
        if not not_held and not any(
            result["identity"][k] for k in ("account_back", "account_enabled", "group_back")
        ):
            break
        sleep(RECHECK_SECONDS)
        again = _look(config_dir, repo_root, work, tree, keycloak=keycloak,
                      gate_runner=gate_runner, search=search, sleep=sleep, clock=clock,
                      wait=False)
        # A look that could not ask says nothing about what was found before.
        silent = ((result.get("search_server") or {}).get("persons_back")
                  and (again.get("search_server") or {}).get("state") == "failed")
        if again["identity"]["state"] == "checked" and not silent and (
            not_held or again["findings"] != result["findings"]
        ):
            result = again
        elif not not_held:
            continue
        _record(config_dir, result, hold_runner)
    return result


def _look(config_dir: Path, repo_root: Path, work: Path, tree: dict, *, keycloak, gate_runner,
          search, sleep, clock, wait: bool = True) -> dict:
    """One comparison of what was planned; it changes nothing."""
    try:
        doc = json.loads((Path(work) / PLAN_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise VerifyError("the run was not planned (erasure-verify-plan)") from None
    since = parse_since(doc["since"])
    trigger = doc["trigger"]
    cid = doc["correlation_id"]
    problems: list[str] = list(doc["problems"])
    notes: list[str] = []
    if "work" in common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env")):
        # The workplace declares no check of its own (lib/core_journal.py).
        if core_journal.journals(Path(config_dir), "papaia-work"):
            notes.append("the workplace is not checked: it has no check of its own. A "
                         "restore applies its erasure journal before it starts; a person "
                         "erased while it kept none is not in it, so erase that person "
                         "again after a restore of an older point")
        else:
            notes.append("the workplace is not checked: it keeps no erasure journal. After "
                         "a restore of its database, erase again who was erased since that "
                         "point")
    profiles = common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env"))
    if "memory" in profiles:
        notes.append(
            "the memory is not checked: papaia-memory applies its erasure journal itself "
            "before it starts, and does not start when that fails" if LIFECYCLE_PROFILE in profiles
            else "the memory is not checked: it keeps no erasure journal without the "
                 "lifecycle profile")
    identity: dict = {"state": "not_checked", "skipped": {}}
    found: dict[str, list[int]] = {"account_back": [], "account_enabled": [], "group_back": []}
    gate = None
    if trigger is not None:
        # Without a journal to compare with there is nothing to wait for.
        gate = (wait_for_gate(config_dir, runner=gate_runner, sleep=sleep, clock=clock)
                if wait and not problems
                else gate_report(config_dir, runner=gate_runner).get("status"))
        if gate not in GATE_DONE:
            notes.append(f"the start gate {f'is {gate}' if gate else 'gives no status'}; "
                         "what it still replays may show here")
    if not problems:
        try:
            target, mirror, more = journal_folders(config_dir)
            notes += more
            journal = entries(IDENTITY, target, mirror)
            expect, skipped = expectations(journal, since)
            identity["skipped"] = skipped
            root = tree.get("", {})
            if root.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak":
                identity["state"] = "external"
                notes.append("an external identity provider holds the accounts; "
                             "check the erased accounts there")
            elif expect:
                states = (keycloak or ask_keycloak)(tree, config_dir, repo_root, expect)
                found = compare(expect, states)
                identity["state"] = "checked"
            else:
                identity["state"] = "checked"
        except VerifyError as exc:
            problems.append(str(exc))
            identity["state"] = "failed"
    searched = _search_server(Path(config_dir), Path(repo_root), search, notes, problems)
    addons = {name: addon_result(Path(work), name) for name in doc["addons"]}
    for name in doc["without"]:
        addons[name] = {"state": "not_checked", "returned": None}
    failed_addons = sorted(n for n, r in addons.items() if r["state"] == "failed")
    if failed_addons:
        problems.append(f"the check of {', '.join(failed_addons)} did not answer")
    count = sum(len(v) for v in found.values()) + sum(
        r["returned"] or 0 for r in addons.values() if r["state"] == "findings"
    ) + ((searched or {}).get("persons_back") or 0)
    code = FOUND if count else (UNCHECKED if problems else CLEAN)
    return {
        "format": FORMAT,
        "correlation_id": cid,
        "at": _iso(datetime.now(timezone.utc)),
        "trigger": trigger,
        "restore_point": doc["restore_point"],
        "since": doc["since"],
        "exit_code": code,
        "result": ("findings", "clean", "not_checked")[(FOUND, CLEAN, UNCHECKED).index(code)],
        "findings": count,
        "identity": {**identity, **found},
        "addons": addons,
        **({"search_server": searched} if searched else {}),
        "start_gate": gate,
        "problems": problems,
        "notes": notes,
        "hold": "none",
    }


def _record(config_dir: Path, result: dict, hold_runner) -> None:
    """Hold or lift the gate for `result`, save it as the last run and write its audit row."""
    code, count, cid = result["exit_code"], result["findings"], result["correlation_id"]
    trigger, addons = result["trigger"], result["addons"]
    found, searched = result["identity"], result.get("search_server")
    previous = load_state(config_dir) or {}
    held = previous.get("hold") in ("set", "kept")
    # Not set as far as the run knew: its answer may have been lost after the hold was.
    failed = previous.get("hold") == "failed"
    if code == FOUND and (trigger is not None or failed):
        result["hold"] = "set" if set_hold(config_dir, count, cid, runner=hold_runner) else "failed"
    elif code == FOUND and held:
        result["hold"] = "kept"
    elif code == CLEAN and (held or failed):
        lifted = set_hold(config_dir, None, cid, runner=hold_runner)
        if lifted:
            result["hold"] = "lifted"
        elif held or lifted is not None:
            result["hold"] = "kept"
    elif held or failed:
        result["hold"] = "kept" if held else "failed"
    _save_state(config_dir, result)
    _audit(config_dir, cid, "erasure_verify", "check", {
        "trigger": trigger,
        "result": result["result"],
        "findings": count,
        "accounts_back": len(found["account_back"]),
        "accounts_enabled": len(found["account_enabled"]),
        "groups_back": len(found["group_back"]),
        **({"search_persons_back": searched["persons_back"]} if searched else {}),
        "addons_with_findings": sum(1 for r in addons.values() if r["state"] == "findings"),
        "addons_not_checked": sum(1 for r in addons.values() if r["state"] != "clean"
                                  and r["state"] != "findings"),
        "hold": result["hold"],
    }, error="not_checked" if code == UNCHECKED else None)


def acknowledge(config_dir: Path, reason: str, *, runner=None) -> int:
    """`--ack --reason=TEXT`: lift the hold of the last run; one audit row."""
    reason = check_reason(reason)
    last = load_state(config_dir)
    if last is None or last.get("hold") not in ("set", "kept", "failed"):
        print("Nothing to acknowledge: no run of person verify-erasures holds the start gate.")
        return 0
    cid = images.correlation_id(os.environ.get(ENV_CORRELATION) or None)
    lifted = set_hold(config_dir, None, cid, runner=runner)
    _audit(config_dir, cid, "erasure_verify_acknowledged", "write", {
        "reason": reason,
        "findings": last.get("findings"),
        "run": last.get("correlation_id"),
    }, error=None if lifted else "lifecycle_unavailable")
    if not lifted:
        print("ERROR: papaia-lifecycle does not run or refused; the hold stays. Start the "
              "stack, then acknowledge again.", file=sys.stderr)
        return 2
    _save_state(config_dir, {**last, "hold": "acknowledged", "acknowledged_by": cid})
    print("Acknowledged: the start gate is no longer held by person verify-erasures; it "
          "opens at its next lease (within 30 s) unless it is closed for another reason.")
    return 0


def render(result: dict) -> str:
    """The run for a person: counts and journal seqs, no account ids."""
    ident = result["identity"]
    lines = [f"Erasure check ({result['trigger'] or 'by hand'}"
             + (f", restore point {result['restore_point']}" if result["restore_point"] else "")
             + f", since {result['since'] or 'the start of the journal'}):"]
    if ident["state"] == "checked":
        lines.append(
            f"  Keycloak: {len(ident['account_back'])} erased account(s) back, "
            f"{len(ident['account_enabled'])} deactivated account(s) enabled, "
            f"{len(ident['group_back'])} removed group(s) back"
        )
        for key, label in (("account_back", "account_delete"),
                           ("account_enabled", "account_disable"),
                           ("group_back", "role_revoke")):
            if ident[key]:
                seqs = ", ".join(str(s) for s in ident[key][:20])
                more = " ..." if len(ident[key]) > 20 else ""
                lines.append(f"    journal identity, {label} seq {seqs}{more}")
    else:
        lines.append(f"  Keycloak: {ident['state'].replace('_', ' ')}")
    skipped = ident.get("skipped") or {}
    if skipped.get("without_since"):
        lines.append(f"  {skipped['without_since']} deactivation(s) or group removal(s) not "
                     "compared: pass --since=<restore point> to include them")
    if skipped.get("credential_reset") or skipped.get("role_revoke"):
        lines.append(f"  not comparable: {skipped.get('credential_reset', 0)} credential "
                     f"reset(s), {skipped.get('role_revoke', 0)} role removal(s) without group")
    searched = result.get("search_server")
    if searched and searched["state"] == "checked":
        lines.append(f"  search server: {searched['persons_back']} erased person(s) with "
                     "data back; 'papaia-ctl recover-snapshot' applies its erasure journal "
                     "again" if searched["persons_back"] else "  search server: nothing back")
    for name, add in sorted(result["addons"].items()):
        state = add["state"]
        text = {"clean": "nothing back", "not_checked": "not checked (no erasure-verify action)",
                "failed": "the check did not answer"}.get(state, f"{add['returned']} item(s) back")
        lines.append(f"  add-on {name}: {text}")
    for note in result["notes"]:
        lines.append(f"  note: {note}")
    for problem in result["problems"]:
        lines.append(f"  could not check: {problem}")
    code = result["exit_code"]
    if code == FOUND:
        lines.append(f"Findings: {result['findings']}. Data of erased persons is back.")
        lines.append("  Next: run 'papaia-ctl person verify-erasures' again: the start gate "
                     "replays the journal after a restore, and a clean run lifts the hold. "
                     "What is still back then: delete it in Keycloak or with the add-on and "
                     "run the check once more, or acknowledge with "
                     "'papaia-ctl person verify-erasures --ack --reason=<text>'.")
    elif code == UNCHECKED:
        lines.append("Not every part could be checked (see above); run it again once it is "
                     "reachable.")
    else:
        lines.append("Nothing of an erased person is back.")
    hold = {"set": "The start gate stays closed until then.",
            "kept": "The start gate stays closed (held by an earlier run).",
            "lifted": "The hold on the start gate is lifted.",
            "failed": "The start gate could not be held closed: papaia-lifecycle does not "
                      "run, gave no answer or is older than this papaia-ctl and does not know "
                      "the hold. Run 'papaia-ctl start', then this check again, which sets the "
                      "hold; until it does, keep users out ('papaia-ctl stop')."}
    if result["hold"] in hold:
        lines.append(hold[result["hold"]])
    return "\n".join(lines)


def doctor_line(config_dir: Path) -> tuple[str, str] | None:
    """(pass|warn|fail, text) of the last run for `doctor state_epoch`, None without one."""
    last = load_state(config_dir)
    if last is None:
        return None
    when = last.get("at") or "?"
    trigger = last.get("trigger") or "by hand"
    if last.get("hold") == "failed":
        return "fail", (
            f"person verify-erasures ({trigger}, {when}): data of erased persons was back and "
            "the start gate could not be held closed. Run 'papaia-ctl start', then the check "
            "again, which sets or lifts the hold (Handbuch §S-10)"
        )
    if last.get("hold") in ("set", "kept"):
        return "fail", (
            f"person verify-erasures ({trigger}, {when}) found {last.get('findings')} item(s) "
            "of erased persons back; the start gate is held closed. Run it again; erase again "
            "what is still back then, or acknowledge with --ack --reason (Handbuch §S-10)"
        )
    if last.get("exit_code") == FOUND:
        return "warn", (f"person verify-erasures ({trigger}, {when}) found "
                        f"{last.get('findings')} item(s) of erased persons back")
    if last.get("exit_code") == UNCHECKED:
        return "warn", f"person verify-erasures ({trigger}, {when}) could not check every part"
    return "pass", f"person verify-erasures ({trigger}, {when}): nothing back"
