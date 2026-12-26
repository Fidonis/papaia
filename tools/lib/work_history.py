"""`papaia-ctl work clear-history`: remove one person's conversations in the workplace.

The workplace deletes itself: its image has the commands `history-count` and `history-clear`
(`PAPAIA_PERSON_SUB`, `PAPAIA_HISTORY_BEFORE`), run here in the running container of
papaia-work-bff. Its database, files, erasure journal and audit rows stay its concern. The
profile `work` runs on the controller only (topology.CONTROLLER_ONLY), so the container is
always on the host of this command. Keycloak may be placed on another node; the controller does
not reach its admin API there, and the command says so.

The workplace knows a person by the account id of the identity provider, so this module asks
the bundled Keycloak for the account of the address first. That is an admin step
(`work-account-step`): where Keycloak publishes no port it runs in the one-shot container on
the stack network, and the address reaches it on standard input. An external identity provider
cannot be asked.

A clearing leaves one audit row with the counts, the account id as its object and neither the
address nor content.
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import urllib.parse
from collections.abc import Callable
from pathlib import Path

import yaml

from . import common, core_journal, envtree, keycloak_admin_path, status, topology
from . import keycloak_role_sync as kcs
from . import realm_sync as rs
from .librechat_history import (
    EXEC_TIMEOUT_SECONDS,
    ClearHistoryError,
    Runner,
    run_with_input,
    validate_before,
    validate_email,
)

SERVICE = "papaia-work-bff"
BINARY = "papaia-work-bff"
STEP = "work-account-step"
STEP_FORMAT = "papaia.work-account/1"
WRITER = "papaia-ctl/work"
CATALOG_ID = "core.work"
# The first workplace release with the two commands.
SINCE = "0.6.0"

# (key in the result, label) in the order the summary lists them.
KINDS: tuple[tuple[str, str], ...] = (
    ("conversations", "conversations"),
    ("messages", "messages"),
    ("files", "files"),
    ("tool_calls", "tool call records"),
)
_ACCOUNT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,254}")

Lookup = Callable[[Path, Path, str], str]


def _last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def find_container(config_dir: Path, runner: Runner) -> str:
    """Name of the running papaia-work-bff container of this installation."""
    result = runner(
        [
            "docker",
            "ps",
            "--filter",
            f"label=com.docker.compose.project={status.compose_project(config_dir)}",
            "--filter",
            f"label=com.docker.compose.service={SERVICE}",
            "--filter",
            "status=running",
            "--format",
            "{{.Names}}",
        ],
        "",
        status.DOCKER_TIMEOUT_SECONDS,
    )
    if result.returncode != 0:
        reason = _last_line(result.stderr) or f"exit status {result.returncode}"
        raise ClearHistoryError(f"Docker could not list the containers: {reason}")
    names = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if not names:
        raise ClearHistoryError(
            "The workplace is not running. Clearing a history goes through the workplace "
            "itself; start the stack with 'papaia-ctl start' and run the command again."
        )
    return names[0]


# --- the account of an address -----------------------------------------------------------------


def account_ids(call: Callable, email: str) -> list[str]:
    """The accounts of the realm whose address is `email`, compared without case."""
    query = urllib.parse.urlencode({"email": email, "exact": "true"})
    return [
        user["id"]
        for user in call("GET", f"/users?{query}") or []
        if str(user.get("email") or "").casefold() == email.casefold()
    ]


def step(tree: dict, config_dir: Path, request: dict) -> dict:
    """The admin step's answer to `{"email": ...}`."""
    keycloak = tree.get(kcs._KEYCLOAK_NODE, {})
    password = kcs._compose_value(keycloak.get("KC_ADMIN_PASSWORD", ""))
    if not password or kcs._unset(password):
        raise ClearHistoryError(f"KC_ADMIN_PASSWORD is not set in {kcs._KEYCLOAK_NODE}/.env")
    base_url, ctx = kcs._admin_connection(tree.get("", {}), config_dir)
    kcs._wait_for_keycloak(base_url, ctx, timeout=60)
    call = rs.MasterAdmin(base_url, ctx, password).call
    return {"format": STEP_FORMAT, "ok": True, "ids": account_ids(call, str(request["email"]))}


def cmd_step(repo_root: Path, config_dir: Path, text: str) -> str:
    """`work-account-step`: the request on standard input, the answer as one line."""
    try:
        request = json.loads(text)
        tree = envtree.load_config_dir_tree(config_dir, repo_root)
        answer = step(tree, config_dir, request)
    except (
        ClearHistoryError,
        rs.RealmSyncError,
        OSError,
        http.client.HTTPException,
        yaml.YAMLError,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        answer = {"format": STEP_FORMAT, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return json.dumps(answer)


def _refuse_remote_keycloak(config_dir: Path) -> None:
    try:
        topo = topology.load_config(config_dir)
    except (topology.TopologyError, yaml.YAMLError, AttributeError, TypeError, OSError) as exc:
        raise ClearHistoryError(f"deployment.yaml cannot be read: {exc}") from None
    if topo.distributed and topo.node_of("keycloak") != topo.controller:
        raise ClearHistoryError(
            f"Keycloak runs on node '{topo.node_of('keycloak')}'; the controller does not reach "
            "its admin API, so the account of an address cannot be looked up."
        )


def lookup_account(repo_root: Path, config_dir: Path, email: str) -> str:
    """The account id of the person with this address at the identity provider."""
    root = common.parse_env_file(config_dir / ".env")
    if (root.get("AUTH_PROVIDER") or "internal_keycloak") != "internal_keycloak":
        raise ClearHistoryError(
            "The installation uses an external identity provider, which this command cannot "
            "ask for the account of an address."
        )
    _refuse_remote_keycloak(config_dir)
    request = json.dumps({"email": email})
    if keycloak_admin_path.needs_oneshot(root):
        code, out, err = keycloak_admin_path.run_output(
            root, config_dir, repo_root, [STEP], stdin=request
        )
    else:
        code, out, err = 0, cmd_step(repo_root, config_dir, request), ""
    try:
        answer = json.loads(_last_line(out))
        if code != 0 or answer["format"] != STEP_FORMAT:
            raise ValueError(code)
        if not answer["ok"]:
            raise ClearHistoryError(f"Keycloak could not be asked: {answer['error']}")
        ids = list(answer["ids"])
    except (ValueError, KeyError, TypeError):
        reason = _last_line(err) or f"exit status {code}"
        raise ClearHistoryError(f"Keycloak could not be asked: {reason}") from None
    if not ids:
        raise ClearHistoryError(f"There is no account with the e-mail address '{email}'.")
    if len(ids) > 1:
        raise ClearHistoryError(
            f"{len(ids)} accounts have the e-mail address '{email}'; nothing was deleted."
        )
    if not _ACCOUNT_ID.fullmatch(str(ids[0])):
        raise ClearHistoryError("The identity provider gave an account id that cannot be used.")
    return str(ids[0])


# --- the workplace -----------------------------------------------------------------------------


def _run(
    container: str,
    command: str,
    env: dict[str, str],
    runner: Runner,
) -> dict:
    """One command of the workplace in its container; its result line."""
    argv = ["docker", "exec"]
    for name, value in env.items():
        argv += ["--env", f"{name}={value}"]
    argv += [container, BINARY, command]
    result = runner(argv, "", EXEC_TIMEOUT_SECONDS)
    reason = _last_line(result.stderr) or f"exit status {result.returncode}"
    if result.returncode == 2 and "usage:" in result.stderr:
        raise ClearHistoryError(
            f"This version of the workplace cannot clear a history; it needs {SINCE} or later."
        )
    # True after a refusal, which deleted nothing, as after a run that broke off.
    hint = (
        " Once the cause is fixed, run the command again; it goes on with what is left."
        if command == "history-clear"
        else ""
    )
    if result.returncode != 0:
        raise ClearHistoryError(f"The workplace did not finish: {reason}.{hint}")
    try:
        document = json.loads(_last_line(result.stdout))
        for key, _label in KINDS:
            int(document[key])
    except (ValueError, KeyError, TypeError):
        raise ClearHistoryError(f"The workplace gave no result: {reason}.{hint}") from None
    return document


def _audit_log(config_dir: Path, correlation: str) -> rs.AuditLog:
    return rs.AuditLog(rs.audit_path(config_dir), correlation, writer=WRITER)


def _record(log: rs.AuditLog, sub: str, document: dict) -> None:
    log.append(
        {
            "role": "caller",
            "sub": log.host_account,
            "identity_kind": "person",
            "service_account": None,
            "azp": "papaia-ctl",
            "aud": None,
            "origin_azp": None,
            "origin_source": None,
            "origin_asserted_by": None,
            "context": None,
            "catalog_id": CATALOG_ID,
            "operation": "work.clear_history",
            "effect": "delete",
            "object_ref": {"type": "person", "id": sub},
            "data_class": None,
            "result": "allowed",
            "error_code": None,
            "client_ip": None,
            "detail": {
                "count": int(document["conversations"]),
                "rows": sum(int(document[key]) for key, _ in KINDS if key != "conversations"),
            },
            "event": "operation",
        }
    )


def clear_history(
    repo_root: Path,
    config_dir: Path,
    email: str,
    *,
    before: str | None = None,
    dry_run: bool = False,
    runner: Runner | None = None,
    lookup: Lookup | None = None,
) -> dict:
    """Count (dry run) or remove the person's conversations. Returns the workplace's result with
    `email`; raises ClearHistoryError for an unknown address and every failure."""
    runner = runner or run_with_input
    lookup = lookup or lookup_account
    email = validate_email(email)
    if before is not None:
        before = validate_before(before)
    # Before the identity provider is asked: without the workplace there is nothing to do.
    container = find_container(config_dir, runner)
    sub = lookup(repo_root, config_dir, email)
    env = {"PAPAIA_PERSON_SUB": sub}
    if before is not None:
        env["PAPAIA_HISTORY_BEFORE"] = before
    if dry_run:
        return {**_run(container, "history-count", env, runner), "dry_run": True, "email": email}

    # Nothing is deleted that a restore could not delete again (lib/core_journal.py).
    held = core_journal.blocker(config_dir, repo_root, core_journal.WORKPLACE)
    if held is not None:
        raise ClearHistoryError(f"Nothing was deleted: {held[1]}")

    correlation = rs.new_correlation_id()
    env["PAPAIA_CORRELATION_ID"] = correlation
    # Checked first: nothing is deleted that could not be recorded. The outbox is not held
    # while the workplace deletes, which can take minutes and other runs write to it.
    try:
        with _audit_log(config_dir, correlation):
            pass
    except (OSError, rs.RealmSyncError) as exc:
        raise ClearHistoryError(f"The audit outbox cannot be written: {exc}") from None
    document = _run(container, "history-clear", env, runner)
    try:
        with _audit_log(config_dir, correlation) as log:
            _record(log, sub, document)
    except (OSError, rs.RealmSyncError) as exc:
        print(
            f"WARNING: the history is deleted, but the audit row could not be written: {exc}",
            file=sys.stderr,
        )
    return {**document, "dry_run": False, "email": email}


def format_result(document: dict, *, before: str | None = None) -> str:
    """The summary printed to the operator, in the form of `librechat clear-history`."""
    dry_run = bool(document.get("dry_run"))
    scope = f" last updated before {before}" if before else ""
    verb = "Would remove from" if dry_run else "Removed from"
    lines = [f"{verb} {document.get('email') or '?'}'s history{scope}:"]
    width = max(len(label) for _, label in KINDS)
    lines += [f"  {label:<{width}}  {int(document.get(key) or 0)}" for key, label in KINDS]
    skipped = int(document.get("skipped") or 0)
    if skipped:
        lines.append(
            f"  {skipped} conversation(s) in use (for example an answer being written) "
            f"{'would be' if dry_run else 'were'} kept; run the command again for them."
        )
    if dry_run:
        lines.append("Nothing was changed (dry run).")
    return "\n".join(lines)
