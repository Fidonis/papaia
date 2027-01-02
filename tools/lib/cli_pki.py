"""Subcommands of the platform PKI (tools/lib/pki.py, docs/pki.md)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import (
    common,
    config_owner,
    deployment,
    edge_pki,
    envtree,
    hosted_model,
    ingress,
    pki,
    service_files,
    status,
    topology,
)


def _issue_edge(config_dir: Path, repo_root: Path, force: bool) -> int:
    """The edge CA and the leaves of every proxy host papaia-ctl creates (ADR 0035), when
    the installation serves its host names with `tls: internal` behind the bundled proxy."""
    from . import npm_provision

    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    root = tree.get("", {})
    try:
        if not edge_pki.enabled(config_dir, root):
            return 0
        hosts = npm_provision.edge_hosts(tree, config_dir, repo_root)
        result = edge_pki.issue(
            config_dir, [edge_pki.Host(h) for h in hosts], edge_pki.domains(root), force=force
        )
    except ingress.IngressError as exc:
        # The interfaces cannot be read; no leaf is issued or removed until they can.
        print(f"WARNING: edge certificates not checked: {exc}", file=sys.stderr)
        return 0
    except (edge_pki.EdgePkiError, OSError) as exc:
        print(f"ERROR: edge CA: {exc}", file=sys.stderr)
        return 3
    if result.ca:
        print(f"  edge CA {result.ca}: {edge_pki.ca_paths(config_dir)[0]}", flush=True)
        print(
            "  Distribute this root certificate to the browsers and hosts that reach the"
            " installation's host names.",
            flush=True,
        )
    for verb, labels in (
        ("issued", result.issued),
        ("renewed", result.renewed),
        ("removed", result.removed),
    ):
        for label in labels:
            print(f"  {verb} edge certificate {label}", flush=True)
    for names in result.refused:
        print(
            f"WARNING: no edge certificate for {names}: outside the domains of the edge CA"
            f" ({', '.join(edge_pki.domains(root))})",
            file=sys.stderr,
        )
    if result.issued or result.renewed:
        print("  The proxy serves them after 'papaia-ctl npm-provision' (part of start).",
              flush=True)  # fmt: skip
    return 0


_CA_STEPS = {
    "staged": "  Step 1 of 2: every bundle now trusts the new CA next to the active one. Once the"
              " services have loaded it (`generation`, or a restart), 'papaia-ctl pki rotate-ca'"
              " makes it the active one; otherwise that happens on its own after"
              f" {pki.STAGE_DAYS} days.",
    "activated": "  Step 2 of 2: the new CA is active and every certificate was issued again;"
                 " the old CA stays trusted until its last certificate has ended.",
}


def _remote_services(config_dir: Path, labels: list[str]) -> dict[str, list[str]]:
    """In a distributed installation: node -> the services of `labels` placed on another
    node than the controller."""
    try:
        if not topology.is_distributed(config_dir):
            return {}
        topo = topology.load_config(config_dir)
        addons = {
            str(e.get("name") or ""): e
            for e in deployment.active_addons(deployment.load(config_dir))
        }
    except (topology.TopologyError, OSError, ValueError):
        return {}
    remote: dict[str, list[str]] = {}
    for label in labels:
        module, _, service = label.partition("/")
        entry = addons.get(module)
        node = topology.addon_node(topo, entry) if entry is not None else topo.node_of(service)
        if node != topo.controller:
            remote.setdefault(node, []).append(label)
    return remote


# What a run of the PKI writes besides the service directories, and `me_area` after it.
_WRITTEN = (
    "pki", "certs/trust", "certs/edge-ca.crt", "personal-settings", "infra/connect/key-trust",
)


def cmd_pki_issue(args: argparse.Namespace) -> int:
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    try:
        return _pki_issue(args, config_dir, repo_root)
    finally:
        _give_back(config_dir, repo_root)


def _give_back(config_dir: Path, repo_root: Path) -> None:
    """Run as root: what this run left root's goes back to the owner of the configuration
    directory (lib/config_owner.py); the files of a service that runs as root stay."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    try:
        keep = {
            pki.pki_dir(config_dir) / request.module / request.name
            for request in pki.collect(config_dir, repo_root)
            if request.uid == 0
        }
        config_owner.give_back(config_dir, _WRITTEN, keep=keep)
    except (pki.PkiError, OSError) as exc:
        print(f"WARNING: files of this run may still belong to root: {exc}", file=sys.stderr)


def _pki_issue(args: argparse.Namespace, config_dir: Path, repo_root: Path) -> int:
    try:
        imported = None
        if args.ca_cert or args.ca_key or args.ca_chain:
            if not (args.ca_cert and args.ca_key):
                raise pki.PkiError("--cert and --key go together; --chain needs both")
            imported = pki.check_import(
                Path(args.ca_cert), Path(args.ca_key),
                Path(args.ca_chain) if args.ca_chain else None,
            )  # fmt: skip
        requests = pki.collect(config_dir, repo_root)
        result = pki.issue(config_dir, requests, force=args.force,
                           rotate_ca=args.rotate_ca or imported is not None,
                           import_ca=imported)  # fmt: skip
    except (pki.PkiError, OSError) as exc:
        print(f"ERROR: platform PKI: {exc}", file=sys.stderr)
        return 3
    if result.ca:
        print(f"  platform CA {result.ca}", flush=True)
        if result.ca in _CA_STEPS:
            print(_CA_STEPS[result.ca], flush=True)
        if imported is not None:
            print(f"  The source files of the imported CA are no longer needed; remove"
                  f" {args.ca_key} from where it is.", flush=True)  # fmt: skip
    for verb, labels in (
        ("issued", result.issued),
        ("renewed", result.renewed),
        ("removed", result.removed),
        ("new CA bundle for", result.bundle_updated),
        ("handed to its service user:", result.handed_over),
    ):
        for label in labels:
            print(f"  {verb} {label}", flush=True)
    for warning in result.warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    if result.renewed or result.bundle_updated:
        print(
            "  Running services read the new files when their `generation` changes or at"
            " their next start.",
            flush=True,
        )
    changed = [*result.issued, *result.renewed, *result.bundle_updated]
    for node, labels in sorted(_remote_services(config_dir, changed).items()):
        print(
            f"WARNING: issued on the controller for services on node {node}: "
            f"{', '.join(labels)}. Restart them there once the files of "
            f"{pki.pki_dir(config_dir)} for them are in place on that node; this version "
            "does not carry them over.",
            file=sys.stderr,
        )
    if result.ca or changed or result.removed:
        _copy_module_cas(config_dir, repo_root)
    issued_edge = _issue_edge(config_dir, repo_root, args.force)
    _write_key_trust(config_dir)  # after the edge CA, whose bundle it holds
    return issued_edge


def _write_key_trust(config_dir: Path) -> None:
    """The CA file of the registry's client of its key service follows the bundle just
    written (lib/connect_keys.py); nothing while the key service is off."""
    from . import connect_keys

    if not connect_keys.enabled(config_dir):
        return
    try:
        connect_keys.write_trust(config_dir)
    except OSError as exc:
        print(f"WARNING: the registry's CA file for its key service was not written: {exc}",
              file=sys.stderr)  # fmt: skip


def _copy_module_cas(config_dir: Path, repo_root: Path) -> None:
    """The module CAs of Mein Bereich follow the certificates just issued (lib/me_area.py):
    the render before ran too early for an add-on whose certificate this run issued for the
    first time, and a renewal or a new CA changes `ca.crt`. Only after a run that changed
    something: otherwise the render of the same command saw the files as they are. Writes
    only what changed and nothing without the profile `me`. A failure leaves the
    certificates issued; the next render (`start`) copies them."""
    from . import me_area  # it imports realm_sync, which imports the render path

    try:
        me_area.render(config_dir, repo_root)
    except (me_area.rs.RealmSyncError, OSError) as exc:
        print(f"WARNING: Mein Bereich: the module CAs were not copied: {exc}. "
              "'papaia-ctl start' copies them.", file=sys.stderr)  # fmt: skip


def cmd_pki_status(args: argparse.Namespace) -> int:
    """Exit 1 when a certificate needs a look (pki.status) or nothing is issued yet."""
    report = pki.status(Path(args.config_dir))
    edge = edge_pki.status(Path(args.config_dir))
    report["certificates"] += edge
    report["attention"] += [
        row["certificate"] for row in edge if row["days_left"] < pki.LEAF_WARN_DAYS
    ]
    code = 1 if report["attention"] or not report["inventory"] else 0
    if args.json:
        print(json.dumps(report, indent=2))
        return code
    if not report["certificates"]:
        print("No certificates issued yet; 'papaia-ctl start' issues them.")
        return code
    width = max(len(row["certificate"]) for row in report["certificates"])
    for row in report["certificates"]:
        mark = "  <- needs a look" if row["certificate"] in report["attention"] else ""
        days = f"{row['days_left']:>5} days"
        print(f"{row['certificate']:<{width}}  {row['not_after']}  {days}{mark}")
    if report["attention"]:
        print(
            f"{len(report['attention'])} certificate(s) end soon: a leaf within"
            f" {pki.LEAF_WARN_DAYS} days or a CA within {pki.CA_WARN_DAYS} days. 'papaia-ctl pki"
            " renew' renews what is due; a CA needs 'papaia-ctl pki rotate-ca'.",
            file=sys.stderr,
        )
    return code


def _running_containers(config_dir: Path) -> list[str] | None:
    """The running containers of the installation's project; None when Docker can't say."""
    project = status.compose_project(config_dir)
    done = status.run_command(
        ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}"]
    )
    if done.returncode != 0:
        return None
    return [line for line in done.stdout.split() if line]


# The services that read the trust bundle at their start only (docs/pki.md "Company CA
# certificates"): Keycloak, and papaia-lifecycle for the status sync of a federation.
TRUST_READERS = ("keycloak", "papaia-lifecycle")


def _trust_readers(config_dir: Path) -> tuple[str, ...]:
    """TRUST_READERS, and the model gateways while an inference host is declared
    (lib/hosted_model.py)."""
    env = common.parse_env_file(config_dir / ".env")
    if not env.get(hosted_model.TRUSTED_VAR, "").strip():
        return TRUST_READERS
    profiles = common.cluster_profiles(env)
    second = [hosted_model.AGENTGATEWAY_SOURCE] if "agentgateway" in profiles else []
    return (*TRUST_READERS, hosted_model.SERVICE, *second)


def _running_trust_readers(config_dir: Path) -> list[str]:
    """The running containers of the installation that read the trust bundle at their
    start; [] when there are none or Docker can't say."""
    readers = _trust_readers(config_dir)
    project = status.compose_project(config_dir)
    done = status.run_command(
        ["docker", "ps", "--filter", f"label=com.docker.compose.project={project}",
         "--format", '{{.Names}}\t{{.Label "com.docker.compose.service"}}']
    )  # fmt: skip
    if done.returncode != 0:
        return []
    names = []
    for line in done.stdout.splitlines():
        name, _, service = line.partition("\t")
        if service.strip() in readers and name.strip():
            names.append(name.strip())
    return sorted(names)


def cmd_pki_purge(args: argparse.Namespace) -> int:
    """Deletes the issued files (and with --ca the CA) while the stack is stopped."""
    config_dir = Path(args.config_dir)
    running = _running_containers(config_dir)
    if running is None:
        print("ERROR: Docker cannot tell whether the stack runs; nothing was deleted.",
              file=sys.stderr)  # fmt: skip
        return 3
    if running:
        print(
            f"ERROR: {len(running)} container(s) of the installation run; stop the stack"
            " ('papaia-ctl stop') before 'pki purge'. Nothing was deleted.",
            file=sys.stderr,
        )
        return 3
    try:
        removed = pki.purge(config_dir, ca=args.ca)
    except (pki.PkiError, OSError) as exc:
        print(f"ERROR: platform PKI: {exc}", file=sys.stderr)
        return 3
    if not removed:
        print("  Nothing to delete.")
        return 0
    for label in removed:
        print(f"  deleted {label}", flush=True)
    print("  The next 'papaia-ctl start' issues the certificates again"
          + (" from a new CA." if args.ca else "."), flush=True)  # fmt: skip
    return 0


def cmd_pki_check_bundle(args: argparse.Namespace) -> int:
    try:
        count = len(pki.check_bundle(Path(args.file)))
    except pki.PkiError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    print(f"{count} CA certificate(s) can be used.")
    return 0


def cmd_pki_import_bundle(args: argparse.Namespace) -> int:
    try:
        count = pki.import_bundle(Path(args.config_dir), Path(args.file))
    except (pki.PkiError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    config_dir = Path(args.config_dir)
    print(f"  {count} company CA certificate(s) in {pki.trust_bundle_path(config_dir)}")
    print("  Keycloak and papaia-lifecycle read them at their next start.")
    if hosted_model.SERVICE in _trust_readers(config_dir):
        print("  So do the model gateways, for the declared inference hosts.")
    running = _running_trust_readers(config_dir)
    if running:
        print(f"  They are running now; restart them: docker restart {' '.join(running)}")
    return 0


def cmd_service_files_check(args: argparse.Namespace) -> int:
    """Exit 3 when a service that would start cannot read its certificates or audit client
    folder (lib/service_files.py); silent otherwise."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    profiles = None
    if args.profiles:
        profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    try:
        found = service_files.unreadable(config_dir, repo_root, profiles)
    except (pki.PkiError, service_files.audit.AuditError, OSError, ValueError) as exc:
        print(f"ERROR: the files of the services cannot be checked: {exc}", file=sys.stderr)
        return 3
    if not found:
        return 0
    command = f"sudo {repo_root / 'tools' / 'papaia-ctl'} pki renew --config-dir={config_dir}"
    print("ERROR: nothing was started: services cannot read their files, which still belong"
          " to another user:", file=sys.stderr)  # fmt: skip
    for line in found:
        print(f"  {line}", file=sys.stderr)
    print("Hand them over once, then start again:", file=sys.stderr)
    print(f"  {command}", file=sys.stderr)
    return 3


def add_parsers(sub) -> None:
    p = sub.add_parser("service-files-check")
    p.add_argument("--profiles", default=None)
    p.set_defaults(func=cmd_service_files_check)

    p = sub.add_parser("pki-issue")
    p.add_argument("--force", action="store_true")
    p.add_argument("--rotate-ca", action="store_true")
    p.add_argument("--ca-cert", default="")
    p.add_argument("--ca-key", default="")
    p.add_argument("--ca-chain", default="")
    p.set_defaults(func=cmd_pki_issue)

    p = sub.add_parser("pki-purge")
    p.add_argument("--ca", action="store_true")
    p.set_defaults(func=cmd_pki_purge)

    p = sub.add_parser("pki-status")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_pki_status)

    p = sub.add_parser("pki-check-bundle")
    p.add_argument("--file", required=True)
    p.set_defaults(func=cmd_pki_check_bundle)

    p = sub.add_parser("pki-import-bundle")
    p.add_argument("--file", required=True)
    p.set_defaults(func=cmd_pki_import_bundle)
