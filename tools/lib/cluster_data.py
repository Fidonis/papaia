"""Backup, restore and upgrade migrations of a distributed installation.

**Backup.** One restore point holds the whole installation and lives on the controller, in
the same catalogue (`$PAPAIA_BACKUP_DIR/backup.yaml`) as on one host. Its artifacts:

* the controller's configuration directory (the full tree: every node's bundle, the CA
  keys, the SSH keys), archived on the controller;
* every named volume of every node, streamed from the node through its executor
  (`backup-stream volume NAME`; the node pauses the writers for the length of the archive);
* the state a remote node keeps in its own config directory (the proxy's database and
  certificates), and the data directories of add-ons placed on a node.

Each artifact carries the `node` it came from, and `--only=node:NAME` selects one node.
Archives are written straight into the restore point; nothing stays at the edge, and a
restore needs only the controller and the nodes it touches.

The result is not a snapshot of one moment across nodes. The nodes are archived one after
another, so Keycloak's database and LibreChat's can come from points a few minutes apart.
That is the same as restoring one of them on its own, and it is documented as such.

**Restore.** A whole restore stops every node, puts the controller's configuration back,
renders and hands every node its bundle again, writes back each node's data and starts the
installation. A scoped one (`--only`, `node:NAME` among the selectors) stops only the
services whose data it replaces, on their nodes, and starts them again: the other nodes are
not touched. Restore points of a single host are refused here, and the other way round.

**Upgrade migrations.** A migration that reshapes a service's data names the service
(`# papaia-migration: runs-with=librechat`) and runs on that service's node; the others run
on the controller. The ledger records where each one ran.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO

import yaml

from . import (
    addon_core_env,
    addon_forget,
    backup,
    backup_crypt,
    common,
    envtree,
    halt,
    host_restore,
    migrations,
    nodes,
    replay_access,
    restore_compare,
    topology,
)
from .cluster import Cluster, ClusterError, _say
from .topology import CATALOGUE

DISTRIBUTED_SELECTOR_KINDS = (*backup.SELECTOR_KINDS, "node")
NODESTATE = "nodestate"


# ─────────────────────────────────────────────────────────────────────────
# plan
# ─────────────────────────────────────────────────────────────────────────


def _node_manifest(cluster: Cluster, name: str) -> dict:
    import json

    path = topology.bundle_dir(cluster.config_dir, name) / topology.NODE_MANIFEST
    if not path.is_file():
        raise ClusterError(f"node '{name}' has no bundle; run 'papaia-ctl start' first")
    return json.loads(path.read_text(encoding="utf-8"))


def _service_of_profiles(profiles: list[str]) -> str:
    for profile in profiles:
        service = topology.service_of_profile(profile)
        if service:
            return service
    return ""


def _retained_volumes(cluster: Cluster, name: str, manifest: dict, project: str) -> list[str]:
    """The volumes of a switched-off model gateway the node holds."""
    if not manifest.get("retained_volumes"):
        return []
    from . import cluster as cluster_module

    answer, problem = cluster_module._node_json(cluster, name, "retained-volumes")
    if answer is None:
        raise ClusterError(f"node '{name}' does not name its volumes: {problem}")
    wanted = {f"{project}_{key}" for key in manifest["retained_volumes"]}
    if not wanted <= set(answer.get("known") or []):
        raise ClusterError(
            f"node '{name}' does not know the database of the switched-off model gateway"
            " yet, so a restore point would lack it. Run 'papaia-ctl start' first."
        )
    return [str(v) for v in answer.get("volumes") or []]


def build_plan(
    cluster: Cluster, backup_dir: Path, *, only: str | None = None, now: datetime | None = None
) -> backup.BackupPlan:
    from . import deployment

    project = (
        common.parse_env_file(cluster.config_dir / ".env").get("COMPOSE_PROJECT_NAME") or "papaia"
    )
    stamp = (now or datetime.now()).strftime(backup._ID_FORMAT)
    plan = backup.BackupPlan(
        snapshot=backup_dir / stamp,
        backup_id=stamp,
        core_project=project,
        config_dir=cluster.config_dir,
    )
    controller = cluster.topology.controller
    plan.artifacts.append(
        backup.Artifact(
            kind="configdir",
            archive=backup.CONFIG_ARCHIVE,
            source=str(cluster.config_dir),
            owner="core",
            project=project,
            node=controller,
        )
    )
    owners = backup.resolve_core_volume_owners(cluster.repo_root)
    deployed = deployment.load(cluster.config_dir)
    for name, node in cluster.topology.nodes.items():
        manifest = _node_manifest(cluster, name)
        profiles = set(manifest.get("profiles") or [])
        for key, owner in owners.items():
            if not profiles.intersection(owner.profiles):
                continue
            volume = f"{project}_{key}"
            plan.artifacts.append(
                backup.Artifact(
                    kind="volume",
                    archive=f"volumes/{volume}{backup.ARCHIVE_SUFFIX}",
                    source=volume,
                    owner="core",
                    project=project,
                    module=owner.modules[0] if owner.modules else "",
                    services=list(owner.services),
                    profiles=list(owner.profiles),
                    node=name,
                )
            )
        for volume in _retained_volumes(cluster, name, manifest, project):
            owner = owners.get(volume.removeprefix(f"{project}_"), backup.VolumeOwner())
            # No profiles: nothing is stopped or started for it, its services do not run.
            plan.artifacts.append(
                backup.Artifact(
                    kind="volume",
                    archive=f"volumes/{volume}{backup.ARCHIVE_SUFFIX}",
                    source=volume,
                    owner="core",
                    project=project,
                    module=owner.modules[0] if owner.modules else "",
                    node=name,
                )
            )
        if not node.is_local:
            for index, rel in enumerate(manifest.get("state_dirs") or []):
                if rel == halt.STATE_DIR:
                    # The platform halt: a restore point neither lifts nor sets it.
                    continue
                if rel == replay_access.SECRET_DIR.as_posix():
                    continue  # comes with every bundle (`_is_bundled`)
                mounting = [
                    s
                    for s in topology.services_of(cluster.repo_root, manifest.get("services") or [])
                    if rel in s.config_mounts()
                ]
                service_profiles = sorted({p for s in mounting for p in s.profiles} & profiles)
                plan.artifacts.append(
                    backup.Artifact(
                        kind=NODESTATE,
                        archive=f"nodes/{name}/state-{index}{backup.ARCHIVE_SUFFIX}",
                        source=str(index),
                        owner="core",
                        project=project,
                        module=_service_of_profiles(service_profiles),
                        services=[s.name for s in mounting],
                        profiles=service_profiles,
                        node=name,
                    )
                )
        for entry in deployment.active_addons(deployed):
            addon = str(entry.get("name") or "")
            if not addon or topology.addon_node(cluster.topology, entry) != name:
                continue
            path = deployment.resolve_addon_path(entry, cluster.repo_root)
            addon_project = deployment.addon_project(entry, cluster.repo_root)
            plan.addons.append(addon)
            keys = backup._top_level_volumes(path / "docker-compose.yml")
            excluded = backup.addon_volume_exclusions(path, keys)
            plan.excluded.extend(
                {"volume": f"{addon_project}_{key}", "reason": reason}
                for key, reason in excluded.items()
            )
            for key in [k for k in keys if k not in excluded]:
                volume = f"{addon_project}_{key}"
                plan.artifacts.append(
                    backup.Artifact(
                        kind="volume",
                        archive=f"volumes/{volume}{backup.ARCHIVE_SUFFIX}",
                        source=volume,
                        owner=f"addon:{addon}",
                        project=addon_project,
                        module=addon,
                        node=name,
                    )
                )
            env = addon_core_env.interpolation_env(
                common.parse_env_file(cluster.config_dir / ".env"),
                common.parse_env_file(cluster.config_dir / "addons" / addon / ".env"),
            )
            for index, _directory in enumerate(
                backup.addon_bind_dirs(path, env, cluster.config_dir)
            ):
                plan.artifacts.append(
                    backup.Artifact(
                        kind="binddir",
                        archive=f"binds/{name}--{addon}-{index}{backup.ARCHIVE_SUFFIX}",
                        source=f"{addon}:{index}",
                        owner=f"addon:{addon}",
                        project=addon_project,
                        module=addon,
                        node=name,
                    )
                )
    # Across the nodes as well: a source on any of them is archived before the audit store.
    plan.artifacts = backup.audit_store_last(plan.artifacts, project)
    if only:
        plan = _scope(plan, only)
    return plan


def _scope(plan: backup.BackupPlan, raw: str) -> backup.BackupPlan:
    parsed = backup.parse_selectors(raw, DISTRIBUTED_SELECTOR_KINDS)
    candidates = [a for a in plan.artifacts if a.kind != "configdir"]
    unmatched = [
        f"{kind}:{name}"
        for kind, name in parsed
        if not any(backup._matches(a, kind, name) for a in candidates)
    ]
    if unmatched:
        raise backup.SelectionError(
            f"Nothing in this installation matches {', '.join(unmatched)}: nothing to back up."
        )
    plan.artifacts = [
        a for a in candidates if any(backup._matches(a, kind, name) for kind, name in parsed)
    ]
    plan.addons = sorted(
        {a.owner.split(":", 1)[1] for a in plan.artifacts if a.owner.startswith("addon:")}
    )
    plan.scope = [f"{kind}:{name}" for kind, name in parsed]
    return plan


def _stream_args(artifact: backup.Artifact) -> list[str]:
    if artifact.kind == "volume":
        return ["volume", artifact.source]
    if artifact.kind == NODESTATE:
        return ["state", artifact.source]
    if artifact.kind == "binddir":
        addon, _, index = artifact.source.partition(":")
        return ["binddir", addon, index]
    raise ClusterError(f"cannot stream an artifact of kind {artifact.kind!r}")


# ─────────────────────────────────────────────────────────────────────────
# backup
# ─────────────────────────────────────────────────────────────────────────


def _archive_config_dir(cluster: Cluster, snapshot: Path, archive: str) -> bool:
    """The controller's configuration directory, through a throwaway container as on one
    host: files the services wrote belong to their users, not to this one. The key of the
    test stack's hosted model and the rollback keys (state/rollback/) are never archived;
    the stream is sealed to the recipients of the plan on its way into the snapshot."""
    from . import hosted_model

    recipients = [r.key for r in backup.read_plan(snapshot).recipients]

    def produce(writer) -> bool:
        done = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                # keep the clear archive out of the container's json-file log
                "--log-driver=none",
                "-v",
                f"{cluster.config_dir}:/src:ro",
                backup_image(),
                "tar",
                "czf",
                "-",
                f"--exclude=./{hosted_model.KEY_FILE}",
                "--exclude=./state/rollback",
                "-C",
                "/src",
                ".",
            ],
            stdout=writer,
            check=False,
        )
        return done.returncode == 0

    produced, digest, error = backup_crypt.seal_output(produce, snapshot / archive, recipients)
    if error is not None:
        print(f"WARNING: {error}", file=sys.stderr, flush=True)
    if not produced or digest is None:
        (snapshot / archive).unlink(missing_ok=True)
        return False
    backup_crypt.record_checksum(snapshot, archive, digest)
    return True


def backup_image() -> str:
    from . import node_shell

    return node_shell.BACKUP_IMAGE


def _log(backup_dir: Path, op: str, backup_id: str, result: str, details: str) -> None:
    line = (
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} {op:<7} id={backup_id}"
        f" result={result} {details}\n"
    )
    try:
        common.ensure_dir(backup_dir)
        with open(backup_dir / backup.LOG_NAME, "a", encoding="utf-8") as handle:
            handle.write(line)
    except OSError:
        pass


def run_backup(
    cluster: Cluster,
    backup_dir: Path,
    *,
    only: str | None = None,
    retention_days: int | None = None,
    keep: int | None = None,
) -> tuple[str, str]:
    """Take a restore point of the whole installation (or of `only`). Returns (id, result).

    Refused before anything is written without a recipient or a confirmed target (BE-14,
    RE-33); every archive is sealed to the recipients on its way in."""
    started = time.monotonic()
    plan = build_plan(cluster, backup_dir, only=only)
    plan.recipients = backup_crypt.require_recipients(cluster.config_dir)
    backup_crypt.check_target(cluster.config_dir, backup_dir)
    backup_crypt.check_free_space(backup_dir)
    recipients = [r.key for r in plan.recipients]
    common.ensure_dir(plan.snapshot / "volumes")
    backup.write_plan(plan)
    if plan.scope:
        _say(f"Scope: {', '.join(plan.scope)} (the configuration directory is not included)")
    results: dict[str, str] = {}
    for artifact in plan.artifacts:
        target = plan.snapshot / artifact.archive
        common.ensure_dir(target.parent)
        if artifact.kind == "configdir":
            _say(f"  config dir {artifact.source} ({artifact.node})")
            ok = _archive_config_dir(cluster, plan.snapshot, artifact.archive)
            results[artifact.archive] = "ok" if ok else "failed"
            continue
        _say(f"  {artifact.kind} {artifact.source} ({artifact.node}, {artifact.owner})")
        runs: list = []

        def produce(writer, artifact=artifact, runs=runs) -> bool:
            runs.append(
                cluster.executor(artifact.node).run(
                    ["backup-stream", *_stream_args(artifact)], stdout=writer, capture=True
                )
            )
            return runs[-1].returncode == 0

        produced, digest, error = backup_crypt.seal_output(produce, target, recipients)
        result = runs[-1]
        if produced and digest is not None:
            backup_crypt.record_checksum(plan.snapshot, artifact.archive, digest)
            results[artifact.archive] = "ok"
            continue
        target.unlink(missing_ok=True)
        if produced and error is not None:
            print(f"WARNING: failed: {artifact.archive} ({error})", file=sys.stderr, flush=True)
            results[artifact.archive] = "failed"
            continue
        from . import node_shell

        if result.returncode == node_shell.EXIT_MISSING:
            plan.skipped.append(f"{artifact.node}:{artifact.source}")
            results[artifact.archive] = "skipped"
            continue
        reason = (result.stderr or "").strip().splitlines()
        print(
            f"WARNING: failed: {artifact.archive} ({reason[-1] if reason else result.returncode})",
            file=sys.stderr,
            flush=True,
        )
        results[artifact.archive] = "failed"

    attempted = [a for a in plan.artifacts if results.get(a.archive) != "skipped"]
    failed = [a for a in attempted if results.get(a.archive) != "ok"]
    if not attempted or len(failed) == len(attempted):
        outcome = "failed"
    elif failed:
        outcome = "partial"
    else:
        outcome = "ok"
    manifest = backup.write_manifest(
        plan.snapshot,
        plan,
        results,
        papaia_version=envtree.resolve_platform_version(cluster.repo_root),
    )
    # What makes the point a distributed one: the nodes and the topology it was taken of.
    manifest["nodes"] = list(cluster.topology.nodes)
    manifest["topology"] = cluster.topology.to_dict()
    common.atomic_write(
        plan.snapshot / backup.MANIFEST_NAME,
        yaml.safe_dump(manifest, sort_keys=False, default_flow_style=False, allow_unicode=True),
    )
    entry = backup.record_backup(backup_dir, plan, manifest, outcome)
    index = backup.load_index(backup_dir)
    for item in index["backups"]:
        if item.get("id") == entry["id"]:
            item["nodes"] = list(cluster.topology.nodes)
    backup.save_index(backup_dir, index)
    backup_crypt.audit(
        cluster.config_dir, "backup", "backup_written",
        {"id": entry["id"], "result": outcome, "artifacts": entry["artifacts"],
         "recipients": [r.name for r in plan.recipients],
         "excluded": len(plan.excluded), "scope": plan.scope,
         "nodes": list(cluster.topology.nodes)},
        result="allowed" if outcome != "failed" else "error",
    )
    (plan.snapshot / backup.PLAN_NAME).unlink(missing_ok=True)
    for name in plan.skipped:
        print(f"WARNING: does not exist, skipped: {name}", file=sys.stderr, flush=True)
    _log(
        backup_dir,
        "backup",
        plan.backup_id,
        outcome,
        f"artifacts={len(attempted) - len(failed)}/{len(attempted)} size_mb={entry['size_mb']}"
        f" duration={int(time.monotonic() - started)}s nodes={','.join(cluster.topology.nodes)}"
        + (f" scope={','.join(plan.scope)}" if plan.scope else ""),
    )
    if keep is not None:
        for removed in backup.prune_keep(backup_dir, keep):
            _say(f"  removed restore point: {removed}")
            _log(backup_dir, "prune", removed, "ok", f"reason=retention keep={keep}")
            backup_crypt.audit(
                cluster.config_dir, "backup", "backup_deleted",
                {"id": removed, "reason": "retention", "keep": keep}, effect="delete",
            )
    if retention_days is not None:
        for removed in backup.prune(backup_dir, retention_days):
            _say(f"  removed restore point: {removed}")
            _log(backup_dir, "prune", removed, "ok", f"reason=retention days={retention_days}")
            backup_crypt.audit(
                cluster.config_dir, "backup", "backup_deleted",
                {"id": removed, "reason": "retention", "retention_days": retention_days},
                effect="delete",
            )
    return plan.backup_id, outcome


# ─────────────────────────────────────────────────────────────────────────
# restore
# ─────────────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def _opened(
    snapshot: Path, manifest: dict, archive: str, identities: list[str] | None,
) -> Iterator[tuple[BinaryIO, list[backup.BackupError]]]:
    """The tar.gz stream of one archive and what opening it failed with, complete once the
    block is left. An encrypted one is opened here, on the controller, into a pipe: no
    clear copy of it is written."""
    if not manifest.get("encryption"):
        with open(snapshot / archive, "rb") as stream:
            yield stream, []
        return
    with backup_crypt.open_input(snapshot, manifest, archive, identities or []) as opened:
        yield opened
    for error in opened[1]:
        print(f"WARNING: failed: {error}", file=sys.stderr, flush=True)


def _restore_config_dir(
    cluster: Cluster, snapshot: Path, manifest: dict, archive: str,
    identities: list[str] | None,
) -> bool:
    argv = [
        "docker",
        "run",
        "--rm",
        "-i",
        # keep the clear archive out of the container's json-file log
        "--log-driver=none",
        "-v",
        f"{cluster.config_dir}:/target",
        backup_image(),
        "sh",
        "-c",
        "rm -rf /target/..?* /target/.[!.]* /target/* 2>/dev/null; tar xzf - -C /target",
    ]

    with _opened(snapshot, manifest, archive, identities) as (stream, errors):
        done = subprocess.run(argv, stdin=stream, check=False)
    return done.returncode == 0 and not errors


def _is_bundled(artifact: backup.Artifact) -> bool:
    """A node folder that the bundle fills, not the node: papaia-replay's login files. A
    restore point of an earlier release holds it, and putting it back would empty it."""
    return artifact.kind == NODESTATE and artifact.services == [replay_access.SERVICE]


def resolve(
    cluster: Cluster, backup_dir: Path, restore_point: str | None, only: str | None,
    identities: list[str] | None = None,
):
    """(entry, snapshot dir, manifest, artifacts to restore). `identities` are the
    operator's keys; with an encrypted point they open every archive to restore, and none
    of them changed, or this raises."""
    entry, warnings = backup.resolve_restore_point(backup_dir, restore_point, whole_stack=not only)
    for warning in warnings:
        print(f"WARNING: {warning}", file=sys.stderr, flush=True)
    snapshot = backup.snapshot_path(backup_dir, entry)
    manifest = backup.read_manifest(snapshot)
    if "nodes" not in manifest:
        raise backup.ScopedRestorePointError(
            f"Restore point {entry.get('id')} was taken of a single host; this installation"
            " is distributed. Restore it into a single-host installation."
        )
    encrypted = backup_crypt.require_key(manifest, identities)
    artifacts = [a for a in backup.manifest_artifacts(manifest) if not _is_bundled(a)]
    if only:
        parsed = backup.parse_selectors(only, DISTRIBUTED_SELECTOR_KINDS)
        chosen = [
            a
            for a in artifacts
            if a.kind != "configdir" and any(backup._matches(a, k, n) for k, n in parsed)
        ]
        if not chosen:
            raise backup.SelectionError(
                f"Nothing in restore point {entry.get('id')} matches {only}."
            )
        if any(backup.SELF_PROFILE in a.profiles for a in chosen):
            raise backup.SelectionError(
                f"Refusing a selection that resolves to the {backup.SELF_PROFILE!r} profile."
            )
        artifacts = chosen
    else:
        backup.require_whole_stack(manifest)
    for warning in host_restore.check_erased_stay_erased(
            cluster.config_dir, backup_dir, manifest, artifacts, whole=not only):
        print(f"WARNING: {warning}", file=sys.stderr, flush=True)
    for artifact in artifacts:
        if artifact.kind == "volume":
            backup.validate_target(artifact, cluster.config_dir)
    if encrypted:
        backup_crypt.verify_archives(
            snapshot, manifest, [a.archive for a in artifacts], identities or [])
    return entry, snapshot, manifest, artifacts


def describe(artifacts: list[backup.Artifact], *, scoped: bool) -> list[str]:
    lines = []
    if not scoped:
        lines.append("the configuration directory of the controller")
    by_node: dict[str, list[str]] = {}
    for artifact in artifacts:
        if artifact.kind == "configdir":
            continue
        by_node.setdefault(artifact.node, []).append(
            artifact.source if artifact.kind == "volume" else f"{artifact.kind} {artifact.source}"
        )
    for node, items in by_node.items():
        lines.append(f"node {node}: {', '.join(items)}")
    return lines


def _affected(artifacts: list[backup.Artifact]) -> dict[str, tuple[list[str], list[str]]]:
    """node -> (catalogue services, add-ons) whose containers a scoped restore bounces."""
    found: dict[str, tuple[list[str], list[str]]] = {}
    for artifact in artifacts:
        services, addons = found.setdefault(artifact.node, ([], []))
        if artifact.owner.startswith("addon:"):
            name = artifact.owner.split(":", 1)[1]
            if name not in addons:
                addons.append(name)
            continue
        for profile in artifact.profiles:
            service = topology.service_of_profile(profile)
            if service and service not in services:
                services.append(service)
    return found


def _only_what_runs(cluster: Cluster, affected: dict[str, tuple[list[str], list[str]]]) -> None:
    """Drop the services a node does not run: a switched-off model gateway keeps its database
    there, and the node refuses to stop or start a service of no container."""
    for node, (services, _addons) in affected.items():
        running = _node_manifest(cluster, node).get("services") or []
        services[:] = [s for s in services if s in running]


def _put(
    cluster: Cluster, snapshot: Path, manifest: dict, artifact: backup.Artifact,
    identities: list[str] | None,
) -> bool:
    path = snapshot / artifact.archive
    if not path.is_file():
        print(
            f"WARNING: archive missing in the restore point: {artifact.archive}",
            file=sys.stderr,
            flush=True,
        )
        return False
    _say(f"  {artifact.kind} {artifact.source} on {artifact.node}")

    with _opened(snapshot, manifest, artifact.archive, identities) as (stream, errors):
        result = cluster.executor(artifact.node).run(
            ["restore-put", *_stream_args(artifact)], stdin=stream
        )
    return result.ok and not errors


def _lifecycle_node(cluster: Cluster) -> str | None:
    """The node papaia-lifecycle runs on; None without it."""
    return cluster.topology.node_of("lifecycle") if "lifecycle" in cluster.active else None


def _has_identity_database(artifacts: list[backup.Artifact]) -> bool:
    return any(a.kind == "volume" and a.source.endswith("_keycloak-postgresql")
               for a in artifacts)


def _closed_gate_note(cluster: Cluster) -> str | None:
    """Where a job of papaia-replay cannot run here: the restore ends with a closed start
    gate that two persons have to open, and they are found before it is confirmed."""
    reach = replay_access.unreachable_backends(cluster.topology, set(cluster.active))
    if not reach:
        return None
    lost = {backend for backends in reach.values() for backend in backends}
    what = " and ".join(
        label
        for backend, label in (
            ("librechat", "the chat database"),
            ("litellm", "LiteLLM"),
            ("agentgateway", "the request log of agentgateway"),
        )
        if backend in lost
    )
    # The chat sessions are reset after every such restore; the other jobs follow what the
    # journals hold. A revoked key is a job for LiteLLM only.
    if "chat_sessions_reset" in reach:
        when = ""
    elif "key_revoke" in reach:
        when = " if erasures or key revocations are recorded for it"
    else:
        when = " if erasures are recorded for it"
    return (
        f"The platform stays closed after this restore{when}: papaia-replay cannot reach"
        f" {what} in this installation (CORE-STARTGATE-REPLAY-FAILED). Only two different"
        " persons with papaia-admin, both signed in within the last 5 minutes, can then open"
        " it: 'papaia-ctl startgate open --unreplayed' on the controller (docs/lifecycle.md,"
        " 'Jobs that cannot run in this installation'). Make sure both are available before"
        " you confirm; an account the gate deactivates has to be enabled again first."
    )


def startgate_notes(cluster: Cluster, artifacts: list[backup.Artifact]) -> list[str]:
    """What an operator has to know before confirming a restore that replaces Keycloak's
    database: the core start gate acts on it before the platform opens."""
    name = _lifecycle_node(cluster)
    if name is None or not _has_identity_database(artifacts):
        return []
    from . import startgate_seed  # it imports papaia_kit, which a node does not have

    notes = [
        "Keycloak's database is replaced. Before the platform opens, the start gate applies"
        " again what was deleted since the restore point, and every change since the day"
        " before it was taken, and signs everyone out.",
        "Accounts whose password or directly assigned role changed since then are"
        " deactivated, administrators included. List the active accounts before you confirm."
        " How to activate them again: docs/de/wiederherstellung.md, 'Konten nach dem Rückweg"
        f" freigeben', on node '{name}' (the account admin of the realm master stays usable).",
    ]
    if (cluster.config_dir / startgate_seed.PLAN_FILE).is_file():
        notes.append(
            "The start gate has not been set back for an earlier restore yet. The earlier of the"
            " two times counts, so accounts changed since that one are deactivated too."
        )
    closed = _closed_gate_note(cluster)
    if closed:
        notes.append(closed)
    return notes


def _check_startgate_node(cluster: Cluster) -> None:
    """Before anything is touched: the node of papaia-lifecycle answers for the state that
    has to be set back with Keycloak's database, and for the journal that says what is due.
    A node on an older checkout answers for neither."""
    from . import node_shell, startgate_seed  # the latter imports papaia_kit

    name = _lifecycle_node(cluster)
    if name is None:
        return

    def refuse(reason: str) -> ClusterError:
        return ClusterError(
            f"node '{name}' cannot set the start gate back ({reason}); nothing was changed."
            " Bring its checkout to this release and start it first."
        )

    node = cluster.executor(name)
    found = node.run(["startgate-state", "get"], capture=True)
    if found.returncode not in (0, node_shell.EXIT_MISSING):
        raise refuse(found.stderr.strip())
    if not found.stdout:
        return
    journal = node.run(["startgate-state", "journal"], capture=True)
    if journal.returncode not in (0, node_shell.EXIT_MISSING):
        raise refuse(journal.stderr.strip())
    try:
        # The same step that follows the restore, without writing: it fails here, not after
        # the database is replaced.
        startgate_seed.apply_since(
            cluster.config_dir, cluster.repo_root, startgate_seed.since_plan("check", {}),
            found.stdout.encode("utf-8"), journal.stdout.encode("utf-8"))
    except startgate_seed.StateUnreadable:
        return  # said when the gate is set back; the service keeps the edge closed
    except startgate_seed.SeedError as exc:
        raise ClusterError(
            f"the start gate on node '{name}' cannot be set back: {exc}; nothing was changed."
        ) from None


def _mark_startgate(cluster: Cluster, restore_id: str, manifest: dict) -> None:
    """Before the first byte of Keycloak's database: record what the start gate has to apply
    again, so that a restore cut off from here on is made up by the next `start`."""
    from . import startgate_seed  # it imports papaia_kit, which a node does not have

    if _lifecycle_node(cluster) is None:
        return
    try:
        startgate_seed.keep_plan(
            cluster.config_dir, startgate_seed.since_plan(restore_id, manifest))
    except OSError as exc:
        raise ClusterError(
            f"what the start gate has to apply again cannot be recorded ({exc}); Keycloak's"
            " database was not replaced"
        ) from None


def _pending_startgate(cluster: Cluster) -> dict | None:
    """A set-back the start gate still has to make for an earlier restore. The file that
    records it is replaced with the configuration directory."""
    from . import startgate_seed  # it imports papaia_kit, which a node does not have

    try:
        return startgate_seed.read_plan(cluster.config_dir)
    except OSError as exc:
        raise ClusterError(
            f"the pending set-back of the start gate cannot be read ({exc}); the configuration"
            " directory was not replaced"
        ) from None


def _keep_startgate(cluster: Cluster, pending: dict, replaced: bool) -> None:
    """Record the pending set-back in the replaced configuration directory again. Without it
    the next start opens on the old state, so a failure ends the restore; after one that
    failed already, it is only said."""
    from . import startgate_seed

    try:
        startgate_seed.keep_plan(cluster.config_dir, pending)
    except OSError as exc:
        lost = (
            f"the pending set-back of the start gate cannot be recorded again ({exc}). Before"
            f" anything is started, create {cluster.config_dir / startgate_seed.PLAN_FILE}, with"
            " any content: the start gate then applies its whole journal"
        )
        if replaced:
            raise ClusterError(lost) from None
        _say(f"WARNING: {lost}")


def _mark_for_compare(
    config_dir: Path, artifacts: list[backup.Artifact], *, replaced: bool = False
) -> None:
    """Note for the next realm sync that it compares the add-on names (lib/restore_compare.py):
    the realm comes back from `artifacts`, or the configuration directory was `replaced`."""
    realm = any(
        a.kind == "volume" and a.source.endswith("_keycloak-postgresql") for a in artifacts
    )
    if not (realm or replaced):
        return
    try:
        restore_compare.mark(config_dir)
    except OSError as exc:
        _say(f"WARNING: the next realm sync will not compare the add-on names: {exc}")


class RestoredNotReady(ClusterError):
    """The data was written back, but the platform is not in order yet: the start after a
    whole restore failed, or a step after a scoped one. Names the restore point and what
    became of its archives."""

    def __init__(self, message: str, restore_id: str, outcome: str) -> None:
        super().__init__(message)
        self.restore_id = restore_id
        self.outcome = outcome


def _start_after_restore(cluster: Cluster) -> bool:
    """`start` of the restored installation; False when it did not complete, whatever kept
    it from it. The reason is on stderr."""
    from . import cluster as cluster_module

    try:
        return cluster_module.start(cluster, addons=True) == 0
    except (ClusterError, nodes.NodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return False


def run_restore(
    cluster: Cluster,
    backup_dir: Path,
    *,
    restore_point: str | None = None,
    only: str | None = None,
    no_restart: bool = False,
    identities: list[str] | None = None,
) -> tuple[str, str]:
    """Restore a point of the whole installation, or the selected part of it. Raises
    RestoredNotReady when the data is back but the platform is not in order."""
    from . import cluster as cluster_module

    started = time.monotonic()
    entry, snapshot, manifest, artifacts = resolve(
        cluster, backup_dir, restore_point, only, identities)
    restore_id = str(entry.get("id"))
    node_artifacts = [a for a in artifacts if a.kind != "configdir"]
    failed = 0
    keys_left: str | None = None
    chat_role = True
    started_again = True
    database = _has_identity_database(node_artifacts)
    if database:
        _check_startgate_node(cluster)

    if only:
        affected = _affected(node_artifacts)
        _only_what_runs(cluster, affected)
        gate = _lifecycle_node(cluster) if database else None
        if gate is not None:
            # It holds its state open: down for the change, and up again with the others.
            affected.setdefault(gate, ([], []))[0].append("lifecycle")
        if not no_restart:
            for node, (services, addons) in affected.items():
                for addon in addons:
                    cluster.executor(node).run(["compose-down", f"addon:{addon}"])
                if services:
                    _say(f"node {node}: removing {', '.join(services)}")
                    if cluster.executor(node).run(["compose-down", *services]).returncode != 0:
                        raise ClusterError(f"node '{node}': could not stop {', '.join(services)}")
        if database:
            _mark_startgate(cluster, restore_id, manifest)
        _mark_for_compare(cluster.config_dir, node_artifacts)
        for artifact in node_artifacts:
            if not _put(cluster, snapshot, manifest, artifact, identities):
                failed += 1
        # Before anything starts again; raises, and leaves the platform closed, on failure.
        cluster_module.set_startgate_back(cluster, stop_service=not no_restart)
        if not no_restart:
            for node, (services, addons) in affected.items():
                for addon in addons:
                    cluster.executor(node).run(["compose-up", f"addon:{addon}"])
                if services:
                    ordered = sorted(services, key=lambda s: CATALOGUE[s].start_group)
                    _say(f"node {node}: starting {', '.join(ordered)}")
                    cluster.executor(node).run(["compose-up", *ordered])
            if any(a.kind == "volume" and a.source.endswith("_litellm-postgresql")
                   for a in node_artifacts):
                # What `start` does: the database brought back the keys revoked since the
                # point, and no `start` follows that would delete them again.
                keys_left = cluster_module._model_keys(
                    cluster, list(cluster.topology.nodes), addons=True)
            if any("librechat" in services for services, _ in affected.values()):
                # What `start` does: the chat database brought back its users and roles as
                # they were at the point.
                chat_role = cluster_module._replay_chat_role(
                    cluster, list(cluster.topology.nodes))
    else:
        if not no_restart:
            _say("Stopping and removing the containers of every node...")
            cluster_module.stop(cluster, clean_up=True, addons=True)
        configdir = next((a for a in artifacts if a.kind == "configdir"), None)
        if configdir is not None:
            _say(f"  config dir {cluster.config_dir}")
            # Names uninstalled add-ons hold outlive the replacement (lib/addon_forget.py).
            held = addon_forget.held_before_restore(cluster.config_dir)
            # So does a set-back the start gate still owes an earlier restore.
            pending = _pending_startgate(cluster)
            replaced = False
            try:
                replaced = _restore_config_dir(
                    cluster, snapshot, manifest, configdir.archive, identities)
                if not replaced:
                    raise ClusterError("the configuration directory could not be restored")
            finally:
                # Also after a failure: the directory may be wiped already.
                try:
                    addon_forget.merge_after_restore(cluster.config_dir, held)
                except addon_forget.RESTORE_ERRORS as exc:
                    _say(f"WARNING: held add-on names are not merged: {exc}")
                if pending is not None:
                    _keep_startgate(cluster, pending, replaced)
            # What a gateway loaded is on the node, not in a restored record: a link file
            # that changed since the backup must still get a restart.
            nodes.forget_gateway_restarts(cluster.config_dir)
        # The restored tree decides from here on: its topology, its bundles.
        restored = cluster_module.load(cluster.config_dir, cluster.repo_root)
        from . import cli

        if cli._project_bundles(restored.config_dir, restored.repo_root) != 0:
            raise ClusterError("the restored configuration does not render")
        cluster_module.push(restored, list(restored.topology.nodes))
        if database:
            _mark_startgate(restored, restore_id, manifest)
        _mark_for_compare(restored.config_dir, node_artifacts, replaced=configdir is not None)
        for artifact in node_artifacts:
            if not _put(restored, snapshot, manifest, artifact, identities):
                failed += 1
        cluster_module.set_startgate_back(restored, stop_service=not no_restart)
        if not no_restart:
            started_again = _start_after_restore(restored)

    total = len(node_artifacts)
    outcome = "ok" if failed == 0 else ("failed" if failed == total else "partial")
    # `artifacts` says what was written back; a start that failed is no plain success.
    _log(
        backup_dir,
        "restore-scoped" if only else "restore",
        restore_id,
        "partial" if outcome == "ok" and not started_again else outcome,
        f"artifacts={total - failed}/{total} duration={int(time.monotonic() - started)}s"
        + ("" if started_again else " start=failed"),
    )
    if not started_again:
        raise RestoredNotReady(
            "the start after the restore did not complete (see above); fix the cause, then "
            "run 'papaia-ctl start'", restore_id, outcome,
        )
    if keys_left:
        raise RestoredNotReady(
            "the data is restored, but the model keys are not in order, and a key revoked "
            f"since the restore point may work until they are: {keys_left}",
            restore_id, outcome,
        )
    if not chat_role:
        raise RestoredNotReady(
            "the data is restored, but the chat role of papaia-replay is not set up; run "
            "'papaia-ctl start'", restore_id, outcome,
        )
    return restore_id, outcome


# ─────────────────────────────────────────────────────────────────────────
# upgrade migrations
# ─────────────────────────────────────────────────────────────────────────


def run_migrations(cluster: Cluster, from_version: str, to_version: str) -> int:
    """The migrations due for `from` -> `to`, each where its data lives. Stops at the first
    failure; the ones before it are recorded and are skipped by the next run."""
    found = migrations.discover(cluster.repo_root)
    applied = migrations.applied_ids(migrations.load_state(cluster.config_dir))
    due = migrations.pending(found, from_version, to_version, applied)
    if not due:
        _say("No migrations to run.")
        return 0
    problem = next((m.marker_problem for m in due if m.marker_problem), "")
    if problem:
        raise ClusterError(problem)
    _say(f"Running {len(due)} migration(s)...")
    for migration in due:
        service = migration.runs_with
        node = cluster.topology.node_of(service) if service in cluster.active else ""
        if service and service not in CATALOGUE:
            node = ""
        started = time.monotonic()
        if node and node != cluster.topology.controller:
            _say(f"  {migration.id} (on {node})")
            code = (
                cluster.executor(node)
                .run(["upgrade-step", "migrate", migration.id, from_version, to_version])
                .returncode
            )
        else:
            node = cluster.topology.controller
            _say(f"  {migration.id}")
            code = _run_local(cluster, migration, from_version, to_version)
        if code != 0:
            print(
                f"ERROR: migration {migration.id} failed on node '{node}' (exit {code}).",
                file=sys.stderr,
                flush=True,
            )
            return 3
        migrations.record(
            cluster.config_dir,
            migration,
            duration_s=int(time.monotonic() - started),
            node=node,
        )
    return 0


def _run_local(cluster: Cluster, migration: migrations.Migration, frm: str, to: str) -> int:
    env = dict(os.environ)
    env.update(
        PAPAIA_CONFIG_DIR=str(cluster.config_dir),
        PAPAIA_REPO_ROOT=str(cluster.repo_root),
        PAPAIA_FROM_VERSION=frm,
        PAPAIA_TO_VERSION=to,
        PAPAIA_MIGRATION_VERSION=migration.version,
        PYTHONPATH=str(cluster.repo_root / "tools"),
    )
    interpreter = ["bash"] if migration.kind == "sh" else [sys.executable]
    return subprocess.run(
        [*interpreter, str(migration.path)], cwd=str(cluster.repo_root), env=env, check=False
    ).returncode


def check_ready_for_upgrade(cluster: Cluster) -> int:
    """Every node answers before an upgrade begins: stopping the world needs all of it."""
    unreachable = []
    for name in cluster.topology.nodes:
        data = nodes.node_version(cluster.config_dir, cluster.repo_root, name)
        if not data.get("reachable"):
            unreachable.append(f"{name} ({data.get('reason')})")
    if unreachable:
        print(
            f"ERROR: every node has to answer before an upgrade; unreachable: "
            f"{', '.join(unreachable)}. Nothing was changed.",
            file=sys.stderr,
        )
        return 3
    return 0
