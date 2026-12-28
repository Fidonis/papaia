"""Jobs of the core start gate that cannot run in this installation (docs/lifecycle.md).

In a distributed installation papaia-replay may have no way to the chat or the model
gateway (lib/replay_access.py `unreachable_backends`). The gate then stays closed, and no
repeat changes that. After checking by hand, two persons with `papaia-admin` can open it:

- `papaia-ctl startgate open --unreplayed` lists the open jobs, says what to check and
  how, and names a code for exactly these jobs. It changes nothing.
- the same with `--checked=CODE --reason --requested-by --confirmed-by` opens the gate.
  Both persons are different, hold `papaia-admin`, are enabled and signed in within the
  last 300 s. papaia-lifecycle repeats the comparison once and takes over only the listed
  jobs that still fail; anything else keeps the gate closed.
- `doctor startgate` warns until `papaia-ctl startgate acknowledge --unreplayed` records
  that the checks were done.

The command runs on the controller, which knows the placement. What needs the identity
provider and `docker exec` runs on the node of papaia-lifecycle, through its node shell
(`startgate`).
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from . import common, replay_access, startgate, topology
from . import realm_sync as rs

# (collection, field naming the account) of the chat, as CHAT_OBJECTS of
# src/infra/replay/replay.py (a test keeps them alike).
CHAT_OBJECTS: tuple[tuple[str, str], ...] = (
    ("conversations", "user"),
    ("messages", "user"),
    ("files", "user"),
    ("presets", "user"),
    ("prompts", "author"),
    ("promptgroups", "author"),
    ("sharedlinks", "user"),
    ("conversationtags", "user"),
    ("toolcalls", "user"),
    ("memoryentries", "userId"),
    ("pluginauths", "userId"),
    ("keys", "userId"),
    ("balances", "user"),
    ("transactions", "user"),
    ("tokens", "userId"),
    ("sessions", "user"),
)
ACTIONS = ("list", "open", "settle", "acknowledge")
# How long the node waits for a comparison that takes longer than the call which recorded
# the request; with the wait for Keycloak before it, inside the controller's 600 s.
_FOLLOW_SECONDS = 420
_FOLLOW_STEP = 5
# Longer lists of revoked keys are cut in the output, with their number.
_SHOWN = 20
_REQUEST_LIMIT = 8192


def _container(project: str, service: str) -> str:
    return (
        f'"$(docker ps -q --filter label=com.docker.compose.project={project} '
        f'--filter label=com.docker.compose.service={service})"'
    )


def chat_erase_script(sub: str) -> str:
    """The mongosh expression that removes one person's chat data by hand, as papaia-replay
    does it. One line for `mongosh --eval`: mongosh reads piped input line by line. It holds
    no single quote; `sub` is an account id as the service sends it (letters, digits, `-`).
    Without a chat account it deletes nothing; the accounts go last, so a run that stops
    half-way finds them again."""
    startgate._check_sub(sub, "sub")
    pairs = json.dumps([list(pair) for pair in CHAT_OBJECTS], separators=(",", ":"))
    return (
        "(() => { "
        f'const u = db.users.find({{openidId: "{sub}"}}, {{_id: 1}}).toArray().map(d => d._id); '
        'if (!u.length) { print("no chat account"); return; } '
        "const a = u.flatMap(i => [i, i.toString()]); "
        'print("chat account ids: " + u.map(i => i.toString()).join(" ")); '
        f"{pairs}.forEach(([c, f]) => printjson([c, db.getCollection(c)"
        ".deleteMany({[f]: {$in: a}}).deletedCount])); "
        'printjson(["users", db.users.deleteMany({_id: {$in: u}}).deletedCount]); '
        "})()"
    )


def manual_checks(
    jobs: list[dict],
    *,
    node_of: Callable[[str], str],
    profiles: set[str],
    project: str,
    revoked_ids: list[str] | None,
    erasures: list[tuple[str, str]],
) -> list[str]:
    """What an operator checks before the gate is opened without `jobs`, as lines.
    `revoked_ids`: every key the controller's journal records as revoked, None when it
    cannot be read; `erasures`: (day, request id) of the person erasures the controller's
    journals name."""
    lines: list[str] = []
    step = 0
    mongo = (f"docker exec {_container(project, 'librechat-mongodb')} "
             "mongosh --quiet --norc LibreChat")  # fmt: skip
    if "librechat" in profiles:
        step += 1
        lines += [
            f"{step}. Ended chat sessions, on node '{node_of('librechat')}'. A restored chat "
            "database holds sessions that were ended. End all of them:",
            f"     {mongo} --eval 'db.sessions.deleteMany({{}})'",
            f"   Check: {mongo} --eval 'db.sessions.countDocuments()' answers 0.",
        ]
    if "litellm" in profiles:
        step += 1
        named = [job["key_id"] for job in jobs if job["kind"] == "key_revoke"]
        lines += [
            f"{step}. Revoked gateway keys, in LiteLLM on node '{node_of('litellm')}'. "
            "'papaia-ctl start' deletes again every key the controller's erasure journal "
            "records. Then confirm that no key with one of these ids exists, and delete "
            'what does (POST /key/delete {"keys": ["<id>"]} with the master key):',
        ]
        lines += [f"     {key} (open job)" for key in named]
        if revoked_ids is None:
            lines.append("     The controller's journal model-gateway cannot be read: repair "
                         "it first, it names the revoked keys.")
        else:
            rest = [key for key in revoked_ids if key not in named]
            lines += [f"     {key} (controller's journal)" for key in rest[-_SHOWN:]]
            if len(rest) > _SHOWN:
                lines.append(f"     and {len(rest) - _SHOWN} older ones in the journal "
                             "model-gateway")  # fmt: skip
            if not rest and not named:
                lines.append("     none: no journal names a revoked key")
    step += 1
    subs = sorted({job["sub"] for job in jobs if job["kind"] == "erase_subject"})
    if not subs and not erasures:
        lines.append(
            f"{step}. Erased persons: no open job and no journal of the controller names one."
        )
        return lines
    lines.append(f"{step}. Erased persons. Their data must not be back:")
    lines += [f"     person request {request} of {day} (controller's journals)"
              for day, request in erasures]  # fmt: skip
    for sub in subs:
        lines.append(f"   Account {sub}:")
        if "librechat" in profiles:
            lines += [
                f"   - chat, on node '{node_of('librechat')}', one line:",
                f"       {mongo} --eval '{chat_erase_script(sub)}'",
            ]
        if "litellm" in profiles:
            lines.append(
                f"   - LiteLLM, on node '{node_of('litellm')}': delete the customers of the "
                "account id and of the chat account ids the script prints "
                '(POST /customer/delete {"user_ids": [...]} with the master key)'
            )
        if "agentgateway" in profiles:
            lines.append(
                "   - request log of agentgateway: its rows carry a pseudonym; they go after "
                "PAPAIA_MODEL_USAGE_RETENTION_DAYS (docs/model-gateway.md)"
            )
    return lines


def _describe(jobs: list[dict], reach: dict[str, list[str]], node_of) -> list[str]:
    what = {
        "chat_sessions_reset": "end every stored chat session",
        "key_revoke": "delete a revoked gateway key",
        "erase_subject": "delete the data of an erased person",
    }
    counts: dict[str, int] = {}
    for job in jobs:
        counts[job["kind"]] = counts.get(job["kind"], 0) + 1
    return [
        f"  - {what[kind]} ({n} job(s); no way to "
        + ", ".join(f"{b} on node '{node_of(b)}'" for b in reach[kind])
        + ")"
        for kind, n in sorted(counts.items())
    ]


# ─────────────────────────────────────────────────────────────────────────
# on the node of papaia-lifecycle
# ─────────────────────────────────────────────────────────────────────────


def _service(run, args: list[str]) -> tuple[int, dict]:
    """(exit code, answer) of `lifecycle.py startgate-unreplayed`."""
    done = run(["startgate-unreplayed", *args])
    try:
        answer = json.loads(done.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        answer = {}
    return done.returncode, answer if isinstance(answer, dict) else {}


def listing(run) -> dict:
    """The open jobs as the running service names them; StartgateError when it cannot."""
    code, answer = _service(run, ["--action=list"])
    if code != 0 or not isinstance(answer.get("jobs"), list) or "status" not in answer:
        raise startgate.StartgateError(
            "papaia-lifecycle does not name the open jobs: it does not run, or it is of an "
            "older release ('papaia-ctl doctor startgate')"
        )
    return answer


def _follow(run, cid: object) -> int:
    """The exit code of a request the service had not finished: 0 applied, 3 refused or
    still closed, 4 still not known after _FOLLOW_SECONDS. The rows of the audit trail are
    written from this answer, so it is waited for."""
    deadline = time.monotonic() + _FOLLOW_SECONDS
    while isinstance(cid, str) and time.monotonic() < deadline:
        time.sleep(_FOLLOW_STEP)
        try:
            last = listing(run).get("last")
        except (startgate.StartgateError, OSError, subprocess.SubprocessError):
            continue
        if not isinstance(last, dict) or last.get("correlation_id") != cid:
            continue
        if last.get("outcome") != "running":
            return 0 if last.get("outcome") == "applied" else 3
    return 4


def _row(audit, kind: str, name: str, operation: str, result: str = "allowed",
         code: str | None = None, detail: dict | None = None) -> None:
    """One audit row of papaia-ctl. A person is the object of the row, so that it names
    the person within the fields papaia.audit/1 allows."""
    change = rs.Change(kind, name, operation, operation, "operation")
    audit.write(change, result, code, host=True, detail=detail)


def _job_name(job: dict) -> str:
    target = job["sub"] or job["key_id"]
    return f"{job['kind']}:{target}" if target else job["kind"]


def _check_persons(call, audit, persons: list[str], operation: str, now: int) -> int:
    """0 when every person may take part; else the row, the message and the exit code."""
    for sub in persons:
        problem = startgate._problem(call, sub, now, fresh=True)
        if problem is None:
            continue
        error = problem == "keycloak_error"
        _row(audit, "user", sub, operation, "error" if error else "denied", problem)
        if error:
            print("Keycloak not reachable: the check of the person failed", file=sys.stderr)
            return 1
        print(f"Refused ({problem}) for account {sub}; the gate stays closed. Both persons "
              "need papaia-admin, an enabled account and a sign-in of their own within the "
              "last 5 minutes.", file=sys.stderr)  # fmt: skip
        return 2
    return 0


def open_unreplayed(
    call,
    run,
    audit,
    *,
    reason: str,
    requested_by: str,
    confirmed_by: str,
    checked: str,
    kinds: list[str],
    now: int | None = None,
) -> int:
    """Check both persons in the realm, then hand the request to papaia-lifecycle.
    0 opened, 1 Keycloak failed or not finished yet, 2 refused."""
    startgate.check_reason(reason)
    startgate._check_sub(requested_by, "--requested-by")
    startgate._check_sub(confirmed_by, "--confirmed-by")
    now = int(time.time()) if now is None else now
    operation = "startgate_override"
    if requested_by == confirmed_by:
        # Always two, whatever the four-eyes setting says for other approvals.
        _row(audit, "user", requested_by, operation, "denied", "same_person")
        print("Refused: two different persons are needed. The gate stays closed.",
              file=sys.stderr)  # fmt: skip
        return 2
    found = listing(run)
    jobs = found["jobs"]
    if found["status"] in ("checking", "behind"):
        _row(audit, "user", requested_by, operation, "denied", "not_applicable")
        print("Refused: a comparison is running. Try again once it has ended "
              "('papaia-ctl doctor startgate'). The gate stays closed.",
              file=sys.stderr)  # fmt: skip
        return 2
    if not jobs or found.get("code") != checked or any(j["kind"] not in kinds for j in jobs):
        _row(audit, "user", requested_by, operation, "denied", "not_applicable")
        print("Refused: the open jobs are not the ones that were checked, one of them can "
              "run here, or papaia-lifecycle was restarted since. Run 'papaia-ctl startgate "
              "open --unreplayed' again. The gate stays closed.",
              file=sys.stderr)  # fmt: skip
        return 2
    refused = _check_persons(call, audit, [requested_by, confirmed_by], operation, now)
    if refused:
        return refused
    code, answer = _service(run, [
        "--action=open", f"--reason={reason}", f"--requested-by={requested_by}",
        f"--confirmed-by={confirmed_by}", f"--kinds={','.join(sorted(kinds))}",
        f"--checked={checked}",
    ])  # fmt: skip
    if code == 4:
        code = _follow(run, answer.get("correlation_id"))
    if code not in (0, 4):
        _row(audit, "user", requested_by, operation, "error", "lifecycle_refused")
        print("papaia-lifecycle did not open the gate ('papaia-ctl doctor startgate'): a job "
              "outside the checked ones failed, or the state changed.",
              file=sys.stderr)  # fmt: skip
        return 2
    result, error = ("allowed", None) if code == 0 else ("error", "pending")
    _row(audit, "user", requested_by, "startgate_override_requested_by", result, error)
    _row(audit, "user", confirmed_by, "startgate_override_confirmed_by", result, error)
    if code == 4:
        print(f"Recorded, but papaia-lifecycle has not finished yet (correlation id "
              f"{answer.get('correlation_id')}). Look with 'papaia-ctl doctor startgate'.",
              file=sys.stderr)  # fmt: skip
        return 1
    skipped = _taken_over(run, answer.get("correlation_id"), jobs)
    for job in skipped:
        _row(audit, "replay_job", _job_name(job), "startgate_override_not_replayed",
             "denied", "not_replayed")  # fmt: skip
    _row(audit, "startgate", "startgate.json", operation, detail={"count": len(skipped)})
    if not skipped:
        print("The gate is open. Every job ran at this comparison, so none was taken over.")
        return 0
    print(f"Opened without {len(skipped)} job(s). 'papaia-ctl doctor startgate' warns until "
          "'papaia-ctl startgate acknowledge --unreplayed --reason=TEXT --by=SUB'.")
    return 0


def _taken_over(run, cid: object, confirmed: list[dict]) -> list[dict]:
    """The jobs the service recorded as not replayed for the request `cid`: the confirmed
    ones without those that ran at its comparison. When the service cannot be asked, the
    confirmed ones."""
    try:
        waiting = listing(run).get("waiting")
        found = [r["jobs"] for r in waiting if r.get("correlation_id") == cid]
    except (startgate.StartgateError, OSError, subprocess.SubprocessError, KeyError,
            TypeError, AttributeError):  # fmt: skip
        return confirmed
    return found[0] if found else []


def settle(call, run, audit, *, reason: str, by: str, now: int | None = None) -> int:
    """An administrator records that the checks by hand were done."""
    startgate.check_reason(reason)
    startgate._check_sub(by, "--by")
    now = int(time.time()) if now is None else now
    operation = "startgate_override_settled"
    refused = _check_persons(call, audit, [by], operation, now)
    if refused:
        return refused
    code, answer = _service(run, ["--action=settle", f"--reason={reason}", f"--by={by}"])
    if code == 4:
        code = _follow(run, answer.get("correlation_id"))
    if code == 4:
        _row(audit, "user", by, operation, "error", "pending")
        print("Recorded, but papaia-lifecycle has not applied it yet; look with "
              "'papaia-ctl doctor startgate'.", file=sys.stderr)  # fmt: skip
        return 1
    if code != 0:
        _row(audit, "user", by, operation, "error", "lifecycle_refused")
        print("papaia-lifecycle did not settle it: nothing is open, the person was locked "
              "after an override, or the service does not run.", file=sys.stderr)  # fmt: skip
        return 2
    _row(audit, "user", by, operation)
    print("Settled; 'papaia-ctl doctor startgate' no longer names the jobs.")
    return 0


def on_node(tree: dict, config_dir: Path, request: object) -> int:
    """The part that runs on the node of papaia-lifecycle. `request`: {action, ...} as
    the controller sends it (lib/node_shell.py `startgate`)."""
    from . import keycloak_role_sync as kcs
    from . import service_accounts

    config_dir = Path(config_dir)
    root = tree.get("", {})
    project = root.get("COMPOSE_PROJECT_NAME") or "papaia"
    try:
        action = request.get("action") if isinstance(request, dict) else None
        if action not in ACTIONS:
            raise startgate.StartgateError("unknown action")
        # A node of a distributed installation holds its bundle's manifest; the controller's
        # own directory names the topology. Anything else is one host, where every backend
        # is in reach.
        if not (
            (config_dir / topology.NODE_MANIFEST).is_file()
            or topology.is_distributed(config_dir)
        ):
            raise startgate.StartgateError("this is not a node of a distributed installation")
        run = startgate.lifecycle_runner(project)
        if action == "list":
            print(json.dumps({**listing(run), "project": project}, sort_keys=True))
            return 0
        if action == "acknowledge":
            return startgate.main(
                tree, config_dir, reason=str(request.get("reason", "")),
                by=str(request.get("by", "")), action="acknowledge",
            )  # fmt: skip
        fields = {
            "open": ("reason", "requested_by", "confirmed_by", "checked"),
            "settle": ("reason", "by"),
        }[action]
        values = {name: str(request.get(name, "")) for name in fields}
        startgate.check_reason(values["reason"])
        if action == "open":
            kinds = request.get("kinds")
            if not isinstance(kinds, list) or not kinds or not all(
                k in replay_access.JOB_BACKENDS for k in kinds
            ):
                raise startgate.StartgateError("the job kinds that cannot run are missing")
            values["kinds"] = kinds
        base_url, ctx, admin_password, _ = service_accounts._connection(tree, config_dir)
    except (startgate.StartgateError, service_accounts.RotationError) as exc:
        print(f"Refused: {exc}", file=sys.stderr, flush=True)
        return 2
    try:
        kcs._wait_for_keycloak(base_url, ctx)
        call = rs.MasterAdmin(base_url, ctx, admin_password).call
        with rs.AuditLog(
            rs.audit_path(config_dir), rs.new_correlation_id(), writer=startgate.WRITER
        ) as audit:
            if action == "settle":
                return settle(call, run, audit, **values)
            return open_unreplayed(call, run, audit, **values)
    except startgate.StartgateError as exc:
        print(f"Refused: {exc}", file=sys.stderr, flush=True)
        return 2
    except (TimeoutError, OSError, rs.RealmSyncError) as exc:
        print(f"Keycloak not reachable: {type(exc).__name__}", file=sys.stderr, flush=True)
        return 1


def read_request(stream) -> object:
    """The request on stdin, bounded; None for anything that is not one JSON value."""
    raw = stream.read(_REQUEST_LIMIT + 1)
    if len(raw) > _REQUEST_LIMIT:
        return None
    try:
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


# ─────────────────────────────────────────────────────────────────────────
# on the controller
# ─────────────────────────────────────────────────────────────────────────


def _journals(config_dir: Path, repo_root: Path) -> tuple[list[str] | None, list]:
    """(revoked key ids or None, person erasures) of the controller's journals."""
    from . import erasure_journal, model_gateway

    try:
        revoked = model_gateway.revoked_key_ids(config_dir, repo_root)
    except (model_gateway.ModelGatewayError, OSError):
        revoked = None
    erasures: list = []
    folder = erasure_journal.journal_folder(config_dir)
    if folder is not None:
        erasures, unreadable = erasure_journal.person_erasures(folder)
        if unreadable:
            print(f"WARNING: the journal(s) {', '.join(unreadable)} at {folder} cannot be "
                  "read; they may name erased persons.", file=sys.stderr)  # fmt: skip
    return revoked, erasures


def main(
    config_dir: Path,
    repo_root: Path,
    *,
    action: str,
    reason: str = "",
    requested_by: str = "",
    confirmed_by: str = "",
    checked: str = "",
    by: str = "",
) -> int:
    """`papaia-ctl startgate open --unreplayed`, `acknowledge --unreplayed` and, in a
    distributed installation, `acknowledge`. 0 done, 1 Keycloak or the node failed, 2
    refused."""
    from . import cluster, executor

    config_dir, repo_root = Path(config_dir), Path(repo_root)
    root_env = common.parse_env_file(config_dir / ".env")
    profiles = common.cluster_profiles(root_env)
    try:
        topo = topology.load_config(config_dir)
        reach = replay_access.unreachable_backends(topo, profiles)
        if action in ("list", "open") and not reach:
            print("Refused: papaia-replay reaches every backend of this installation. A "
                  "failed replay is repeated every minute and opens the gate by itself once "
                  "the cause is fixed ('papaia-ctl doctor startgate').",
                  file=sys.stderr)  # fmt: skip
            return 2
        if not topo.distributed:
            print("Refused: nothing was taken over in this installation.", file=sys.stderr)
            return 2
        node = topo.node_of("lifecycle")
        remote = cluster.load(config_dir, repo_root).executor(node)
        payload: dict = {"action": action}
        if action == "open":
            payload.update(reason=reason, requested_by=requested_by, confirmed_by=confirmed_by,
                           checked=checked, kinds=sorted(reach))  # fmt: skip
        elif action in ("settle", "acknowledge"):
            payload.update(reason=reason, by=by)
        done = remote.run(
            ["startgate"], stdin=json.dumps(payload).encode(), capture=action == "list",
            timeout=600,
        )  # fmt: skip
    except (cluster.ClusterError, topology.TopologyError, executor.ExecutorError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 1
    if action != "list":
        return done.returncode if done.returncode in (0, 1, 2) else 1
    if done.stderr:
        sys.stderr.write(done.stderr)
    try:
        found = json.loads(done.stdout.strip().splitlines()[-1])
        jobs, status = found["jobs"], found["status"]
        project = str(found["project"])
    except (ValueError, IndexError, KeyError, TypeError):
        print(f"ERROR: node '{node}' did not name the open jobs.", file=sys.stderr)
        return 1
    for record in found.get("waiting") or []:
        print(f"Already opened without {len(record['jobs'])} job(s) by {record['requested_by']} "
              f"and {record['confirmed_by']}, not settled yet.")  # fmt: skip
    if not jobs:
        failed = ", ".join(found.get("failed") or []) or "nothing"
        print(f"Nothing to take over: the gate is '{status}' (failed: {failed}). Only failed "
              "jobs of chat or model gateway can be taken over, once everything else of the "
              "core is done. While a comparison is running, wait until it has ended and look "
              "again.")
        return 2
    runnable = sorted({job["kind"] for job in jobs if job["kind"] not in reach})
    if runnable:
        print(f"Nothing to take over: {', '.join(runnable)} can run in this installation. Fix "
              "its cause first ('papaia-ctl doctor'); the job is repeated every minute.")
        return 2
    if not found.get("code"):
        print("ERROR: papaia-lifecycle has no code for these jobs; restart it and look "
              "again.", file=sys.stderr)  # fmt: skip
        return 1
    revoked, erasures = _journals(config_dir, repo_root)
    print("The core start gate stays closed. These jobs of papaia-replay cannot run in this "
          "installation:")
    print("\n".join(_describe(jobs, reach, topo.node_of)))
    print("\nOpening the gate does not do them. Check by hand first:")
    print("\n".join(manual_checks(
        jobs, node_of=topo.node_of, profiles=profiles, project=project,
        revoked_ids=revoked, erasures=erasures,
    )))  # fmt: skip
    print(
        "\nThen two different persons with papaia-admin sign in at the proxy admin host and,\n"
        "within 5 minutes:\n"
        f"  papaia-ctl startgate open --unreplayed --checked={found['code']} --reason=TEXT \\\n"
        "    --requested-by=SUB --confirmed-by=SUB"
    )
    return 0
