"""Addon command handlers for the papaia-ctl Python CLI.

One cmd_* per `papaia-ctl addon <sub>` bash subcommand, plus the
`active-addons` enumeration view the bash dispatcher loops over. Parser
wiring stays in cli.build_parser; this module only implements the handlers
and the shared compatibility-gate helpers.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import sys
from dataclasses import replace
from pathlib import Path

import yaml

from . import (
    addon_core_env,
    addon_data,
    addon_dropped_roles,
    addon_forget,
    addon_image_pins,
    addon_names,
    addon_owner,
    addon_upgrade,
    addons,
    agentgateway,
    audit,
    catalog,
    catalog_state,
    chat_optin,
    chat_servers,
    common,
    compat,
    components,
    deployment,
    egress,
    envtree,
    erasure_journal,
    events,
    exposes,
    gen_override,
    images,
    keycloak_admin_path,
    keycloak_role_sync,
    model_gateway,
    model_routes,
    module_actions,
    module_offer,
    npm_provision,
    pairing_approval,
    paperless_gate,
    people_members,
    person,
    pki,
    provenance,
    realm_sync,
    render_core,
    reporting,
    resolve,
    semver,
    service_account_keys,
    service_grants,
    suite,
    topology,
    uninstall_journal,
    work_presets,
)


def _sync_addon_clients(tree, config_dir: Path, repo_root: Path, names: set[str]) -> bool:
    """The managed Keycloak clients of `names`. On the host Keycloak publishes no port, so
    the step runs in the one-shot container on the stack network
    (lib/keycloak_admin_path.py); in a container or with direct ports it runs here."""
    root = tree.get("", {})
    if keycloak_admin_path.needs_oneshot(root):
        command = ["addon-clients-sync", f"--names={','.join(sorted(names))}"]
        return keycloak_admin_path.run(root, config_dir, repo_root, command) == 0
    return keycloak_role_sync.sync_addon_clients(tree, config_dir, repo_root, names)


def _report_compat_result(result: compat.CompatResult, *, fatal: bool, force: bool) -> None:
    """Print the non-OK part of one gate verdict to stderr."""
    if result.status == compat.STATUS_ERROR:
        print(f"ERROR: addon '{result.name}': {result.reason}", file=sys.stderr)
    elif result.status == compat.STATUS_INCOMPATIBLE:
        # An unmet `requires.addons` is about the other add-ons, not about this core.
        unmet = result.axis == compat.REQUIRES_AXIS
        if fatal:
            what = "has an unmet add-on requirement" if unmet else "is incompatible with this core"
            print(f"ERROR: addon '{result.name}' {what}: {result.reason}", file=sys.stderr)
        else:
            cause = "--force" if force else "warn mode"
            what = "has an unmet add-on requirement" if unmet else "is incompatible"
            print(
                f"WARNING: addon '{result.name}' {what} ({result.reason})"
                f" -- continuing due to {cause}",
                file=sys.stderr,
            )
    elif result.status == compat.STATUS_UNKNOWN:
        print(
            f"WARNING: addon '{result.name}': compatibility unknown ({result.reason})",
            file=sys.stderr,
        )
    for warning in result.warnings:
        print(f"WARNING: addon '{result.name}': {warning}", file=sys.stderr)


PLACEMENT_AXIS = "placement"

# The service of the Paperless add-on that checks the gate header in front of Paperless.
PAPERLESS_GATE_SERVICE = "paperless-gate"

# The writer of the audit row `addon uninstall` leaves.
WRITER = "papaia-ctl/addon"


def placement_result(
    name: str, manifest: dict, deployed: dict, repo_root: Path, node: str | None = None
) -> compat.CompatResult | None:
    """In a distributed installation: whether the add-on can run on its node (see
    topology.placement_problem). None on a single host and when it can."""
    try:
        topo = topology.load(deployed)
    except topology.TopologyError:
        return None
    if not topo.distributed:
        return None
    entry = next((a for a in deployed.get("addons") or [] if a.get("name") == name), {})
    where = node or topology.addon_node(topo, entry)
    profiles = (deployed.get("core") or {}).get("profiles") or []
    problem = topology.placement_problem(
        topo, repo_root, manifest, where, topology.active_services(profiles)
    )
    if problem is None:
        return None
    return compat.CompatResult(
        name, compat.STATUS_INCOMPATIBLE, axis=PLACEMENT_AXIS, requirement=where, reason=problem
    )


def _active_manifests(
    deployed: dict, repo_root: Path, *, exclude: str | None = None
) -> dict[str, dict]:
    """Name -> manifest of every active addon whose manifest loads."""
    manifests: dict[str, dict] = {}
    for addon in deployment.active_addons(deployed):
        name = addon.get("name")
        if not name or name == exclude:
            continue
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, repo_root)
        )
        if manifest is not None:
            manifests[name] = manifest
    return manifests


def active_addon_versions(
    deployed: dict, repo_root: Path, *, exclude: str | None = None
) -> dict[str, str | None]:
    """Name -> version of every active addon, read from its manifest (falling back
    to the version recorded in deployment.yaml). `exclude` leaves one addon out, so
    an addon never satisfies its own requirement."""
    versions: dict[str, str | None] = {}
    for addon in deployment.active_addons(deployed):
        name = addon.get("name")
        if not name or name == exclude:
            continue
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, repo_root)
        )
        version = (manifest or {}).get("version") or addon.get("version")
        versions[name] = str(version) if version is not None else None
    return versions


def _with_required_addons(
    result: compat.CompatResult, name: str, manifest: dict, deployed: dict, repo_root: Path
) -> compat.CompatResult:
    """Fold the `requires.addons` verdict, which also covers `networks.join_addons`,
    into a core verdict. A malformed field always wins; an unmet requirement
    replaces an OK or UNKNOWN verdict and is added to an INCOMPATIBLE one, so the
    operator sees every problem at once."""
    if result.status == compat.STATUS_ERROR:
        return result
    requires = manifest.get("requires")
    networks = manifest.get("networks")
    # join_addons is checked even without requires.addons: naming an add-on that is
    # not required is a manifest error, not something to skip.
    joins = isinstance(networks, dict) and networks.get("join_addons") is not None
    if not joins and (
        requires is None or (isinstance(requires, dict) and requires.get("addons") is None)
    ):
        # Nothing to check: leave the old path untouched, without loading other manifests.
        return result
    required = compat.evaluate_required_addons(
        name, manifest, active_addon_versions(deployed, repo_root, exclude=name)
    )
    return _fold(_fold(result, required), join_offer_result(name, manifest, deployed, repo_root))


def join_offer_result(
    name: str, manifest: dict, deployed: dict, repo_root: Path
) -> compat.CompatResult | None:
    """Whether every `networks.join_addons` entry with `network` (addon_api 17) names a
    network its target offers through an `exposes` entry (compat.check_join_offer).

    Checked against every registered target, active or not; a target that is not
    registered is the `requires.addons` check's business (an optional one is skipped with
    a warning there and at render). An `optional` entry (addon_api 22) is never refused
    here: a target that does not offer the network is left out at render with a note,
    and the services join nothing. None when nothing is to check; an ERROR on the
    `networks.join_addons` axis naming the entry otherwise, so neither --force nor warn
    mode lets a widened join through."""
    try:
        joins = [join for join in compat.join_entries(manifest) if join.network is not None]
    except ValueError as exc:
        return compat.CompatResult(name, compat.STATUS_ERROR, axis=compat.JOIN_AXIS,
                                   reason=str(exc))
    if not joins:
        return None
    registered = {
        addon.get("name"): addon
        for addon in deployed.get("addons") or []
        if addon.get("name") and addon.get("path")
    }
    for join in joins:
        entry = registered.get(join.addon)
        if entry is None or join.optional:
            continue
        target_path = deployment.resolve_addon_path(entry, repo_root)
        target_manifest, error = deployment.load_addon_manifest(target_path)
        if target_manifest is None:
            return compat.CompatResult(
                name, compat.STATUS_ERROR, axis=compat.JOIN_AXIS,
                reason=f"networks.join_addons[{join.index}]: {error}",
            )
        try:
            compat.check_join_offer(join, target_manifest, target_path)
        except ValueError as exc:
            return compat.CompatResult(name, compat.STATUS_ERROR, axis=compat.JOIN_AXIS,
                                       reason=str(exc))
    return None


def _fold(
    result: compat.CompatResult, other: compat.CompatResult | None
) -> compat.CompatResult:
    """Combine a core verdict with a verdict on the `requires` axis. An ERROR on
    either side wins, so an unmet requirement can never turn a malformed manifest
    into something --force lets through."""
    if other is None or result.status == compat.STATUS_ERROR:
        return result
    if other.status == compat.STATUS_ERROR:
        return other
    unmet = other.status == compat.STATUS_INCOMPATIBLE
    if unmet and result.status != compat.STATUS_INCOMPATIBLE:
        return compat.CompatResult(
            other.name,
            other.status,
            axis=other.axis,
            requirement=other.requirement,
            core_value=other.core_value,
            reason=other.reason,
            warnings=result.warnings + other.warnings,
        )
    if not unmet and not other.warnings:
        return result
    reason = result.reason
    if unmet:
        reason = "; ".join(r for r in (result.reason, other.reason) if r)
    return compat.CompatResult(
        result.name,
        result.status,
        axis=result.axis,
        requirement=result.requirement,
        core_value=result.core_value,
        reason=reason,
        warnings=result.warnings + other.warnings,
    )


def dependents_result(
    name: str, manifest: dict, deployed: dict, repo_root: Path
) -> compat.CompatResult | None:
    """Whether the version in `manifest` still meets what the other active addons
    require of `name` (`requires.addons` with a range), for `upgrade` and `rollback`
    of a required addon. None when nothing requires a range of it; INCOMPATIBLE on
    the `requires` axis naming each dependent the new version would break."""
    version = addon_upgrade.manifest_version(manifest)
    problems: list[str] = []
    warnings: list[str] = []
    for addon in deployment.active_addons(deployed):
        other = addon.get("name")
        if not other or other == name:
            continue
        other_manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, repo_root)
        )
        try:
            required = compat.required_addons(other_manifest or {})
        except ValueError:
            continue
        for required_name, version_range in required:
            if required_name != name or version_range is None:
                continue
            if version is None:
                warnings.append(
                    f"addon '{other}' requires '{name} {version_range}';"
                    " the new version states none, not checked"
                )
                continue
            try:
                ok = semver.satisfies(version, version_range)
            except ValueError:
                warnings.append(
                    f"addon '{other}' requires '{name} {version_range}';"
                    f" '{version}' not checked"
                )
                continue
            if not ok:
                problems.append(
                    f"addon '{other}' requires '{name} {version_range}', which {version}"
                    " does not satisfy"
                )
    if not problems and not warnings:
        return None
    return compat.CompatResult(
        name,
        compat.STATUS_INCOMPATIBLE if problems else compat.STATUS_OK,
        axis=compat.REQUIRES_AXIS,
        reason="; ".join(problems) if problems else None,
        warnings=tuple(warnings),
    )


def _person_policies(config_dir: Path) -> bool:
    """Whether the realm sync sets client policies here: not with an external identity
    provider, which it does not configure."""
    root = common.parse_env_file(config_dir / ".env")
    return root.get("AUTH_PROVIDER", "internal_keycloak") == "internal_keycloak"


def _evaluate_gate(
    name: str,
    manifest: dict,
    deployed: dict,
    repo_root: Path,
    *,
    force: bool,
    node: str | None = None,
    dependents: bool = False,
    addon_path: Path | None = None,
    person_policies: bool = True,
) -> tuple[compat.CompatResult, int]:
    """The verdict on one addon against this checkout's core, and what the gate
    policy makes of it: 0 (proceed) or 2 (abort).

    `dependents` also checks the new version against what other active addons require
    of it (`upgrade`, `rollback`), so changing a required addon cannot break them
    unnoticed; --force and warn mode let it through, as on the other axes.

    In a distributed installation the add-on must also be placeable on its node. That is
    no policy call: a network cannot span two Docker daemons, so neither --force nor warn
    mode lets an unplaceable add-on through."""
    core = compat.resolve_core_target(repo_root)
    profiles = (deployed.get("core") or {}).get("profiles")
    result = compat.evaluate_addon(
        name, manifest, core, active_profiles=profiles, addon_path=addon_path,
        person_policies=person_policies,
    )
    result = _with_required_addons(result, name, manifest, deployed, repo_root)
    if dependents:
        result = _fold(result, dependents_result(name, manifest, deployed, repo_root))
    mode = compat.resolve_mode(deployed)
    exit_code = compat.gate([result], mode=mode, force=force)
    if exit_code == 0 or result.status != compat.STATUS_ERROR:
        placement = placement_result(name, manifest, deployed, repo_root, node)
        if placement is not None:
            return placement, 2
    return result, exit_code


def _compat_gate_addon(
    name: str,
    manifest: dict,
    deployed: dict,
    repo_root: Path,
    *,
    force: bool,
    node: str | None = None,
    dependents: bool = False,
    addon_path: Path | None = None,
    person_policies: bool = True,
) -> int:
    """Evaluate one addon against this checkout's core and apply the gate
    policy. Returns 0 (proceed) or 2 (abort). Must run before any mutation,
    so a refused install/start leaves no trace."""
    result, exit_code = _evaluate_gate(
        name, manifest, deployed, repo_root, force=force, node=node, dependents=dependents,
        addon_path=addon_path, person_policies=person_policies,
    )
    _report_compat_result(result, fatal=bool(exit_code), force=force)
    return exit_code


def _conflicts_refuse(config_dir: Path, repo_root: Path, deployed: dict, name: str) -> bool:
    """Refuse two servers under one address, also where the installation has no catalog
    yet: the same catalog id, an audience another service serves, a service or container
    name the core or another add-on already uses (PLT-54). Not forcible."""
    try:
        found = catalog.conflicts(config_dir, repo_root, deployed, name)
    except catalog.CatalogError as exc:
        found = [str(exc)]
    if not found:
        return False
    print(f"ERROR: addon '{name}' conflicts with the installation:", file=sys.stderr)
    for conflict in found:
        print(f"  - {conflict}", file=sys.stderr)
    print("Nothing was installed or started; deployment.yaml is unchanged.", file=sys.stderr)
    root = common.parse_env_file(config_dir / ".env")
    if name in resolve.RAG_CONFLICTING_ADDONS and "rag" in common.cluster_profiles(root):
        print(
            "To use the add-on in place of the built-in search (profile rag), switch that off"
            " first: 'papaia-ctl setup --no-rag', then 'papaia-ctl start'. The volumes of the"
            " built-in search and the data in them stay; the add-on does not take them over.",
            file=sys.stderr,
        )
    return True


def _paperless_gate_missing(name: str, addon_path: Path) -> bool:
    """Paperless takes the person from a request header, so it is offered only with its
    gate in front of it: the add-on's compose file has the service `paperless-gate` in
    Paperless' network namespace. An add-on directory without a compose file starts no
    server (`addon start` refuses it) and passes. Not forcible."""
    if name != paperless_gate.ADDON:
        return False
    compose = addon_path / "docker-compose.yml"
    if not compose.is_file():
        return False
    try:
        doc = yaml.safe_load(compose.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        print(f"ERROR: addon '{name}': {compose} cannot be read: {exc}", file=sys.stderr)
        return True
    services = doc.get("services") if isinstance(doc, dict) else None
    gate = (services or {}).get(PAPERLESS_GATE_SERVICE) if isinstance(services, dict) else None
    if isinstance(gate, dict) and gate.get("network_mode") == (
        f"service:{paperless_gate.GATE_SERVICE}"
    ):
        return False
    print(
        f"ERROR: addon '{name}' brings no gate: its docker-compose.yml needs the service"
        f" '{PAPERLESS_GATE_SERVICE}' with network_mode 'service:{paperless_gate.GATE_SERVICE}'."
        " Install a version of the add-on that ships the gate.",
        file=sys.stderr,
    )
    return True


def _bom_withholds(name: str, repo_root: Path,
                   anchored: tuple[Path, str, str | None] | None = None) -> bool:
    """A module the signed bill of materials of this checkout does not offer is not
    put in place by another route either: Paperless only when the bill of materials
    lists its gate (lib/module_offer.py). Not forcible. `anchored` is (configuration
    directory, test trust anchor, correlation id) of `addon install
    --test-trust-anchor=FILE` on a pre-release core (ADR 0030, amendment 4)."""
    reason = module_offer.install_refusal(name, repo_root, *(anchored or ()))
    if reason is None:
        return False
    print(f"ERROR: addon '{name}' is not offered: {reason}.", file=sys.stderr)
    print("Nothing was changed; deployment.yaml is unchanged.", file=sys.stderr)
    return True


def _anchored(args: argparse.Namespace) -> tuple[Path, str, str | None] | None:
    """The test trust anchor `_gate_refuses` reads the bill of materials with, or None for
    the pinned release key. The option is checked where it is used: a release core refuses
    it (lib/prerelease_anchor.py)."""
    key_file = getattr(args, "test_trust_anchor", None)
    if key_file is None:
        return None
    return Path(args.config_dir), key_file, getattr(args, "correlation_id", None)


def _provenance_refuses(name: str, addon_path: Path, repo_root: Path,
                        config_dir: Path, correlation: str | None = None, *,
                        accepted: bool = False, withheld_ok: bool = False,
                        returning: bool = False, shown: dict[str, str] | None = None,
                        expected: str | None = None) -> bool:
    """A name of the suite only on the files of a release of the suite, or, for an add-on no
    verified bill of materials lists, on files the operator confirms (lib/provenance.py).
    `accepted`: `--accept-unlisted-images` was given; the files are shown, their digest goes
    into `shown` under the name, and `_confirm_files` confirms exactly these once the add-on
    is registered. `expected`: the digest an earlier step of the command showed; other files
    are refused. `withheld_ok` (a stage of `upgrade`): a
    version whose files are still to be confirmed goes in place withheld, unless `accepted`
    asks to confirm them now. `returning` (the way
    back an upgrade takes by itself): so does any version that was there before. An add-on
    the root `.env` lists as an unverified test add-on passes and leaves an audit row.
    Not forcible."""
    found = provenance.verdict(
        name, addon_path, repo_root, config_dir, provenance.root_env(config_dir)
    )
    if found.refused and (returning or (withheld_ok and found.unlisted and not accepted)):
        print(
            f"WARNING: addon '{name}' is withheld from the platform: {found.reason}. "
            "'papaia-ctl doctor addon_files' names what to do.",
            file=sys.stderr,
        )
        return False
    if found.refused and found.unlisted:
        digest = ""
        try:
            refusal = provenance.confirmation_refusal(name, addon_path, config_dir)
            digest = provenance.files_digest(name, addon_path, config_dir)
        except provenance.ProvenanceError as exc:
            refusal = str(exc)
        if refusal is None and accepted:
            if expected is not None and digest != expected:
                print(
                    f"ERROR: addon '{name}' is refused: its files in {addon_path} are not "
                    f"those shown before ({expected or 'none were'}; now {digest}). Look at "
                    "them and run the command again.",
                    file=sys.stderr,
                )
                print("Nothing was changed; deployment.yaml is unchanged.", file=sys.stderr)
                return True
            for line in _name_disclosure(name, addon_path, digest):
                print(line, file=sys.stderr)  # standard output may be a JSON document
            if shown is not None:
                shown[name] = digest
            return False
        print(f"ERROR: addon '{name}' is refused: {found.reason}.", file=sys.stderr)
        if refusal is not None:
            print(f"Its files cannot be confirmed: {refusal}.", file=sys.stderr)
        else:
            for line in _name_disclosure(name, addon_path, digest):
                print(line, file=sys.stderr)
            print(
                f"If you trust these files, repeat the command with {provenance.CONFIRM_FLAG}: "
                "exactly they are then confirmed for this name, and the decision is audited.",
                file=sys.stderr,
            )
        print("Nothing was changed; deployment.yaml is unchanged.", file=sys.stderr)
        return True
    if found.refused:
        print(f"ERROR: addon '{name}' is refused: {found.reason}.", file=sys.stderr)
        shipped = (
            "" if name not in provenance.suite_addons()
            else f"'{name}' is a name of the suite: install it from a release of the suite "
            "(the signed bill of materials of this core names its repository and commit). "
        )
        print(
            f"What to do: {provenance.remedy(found)}." if found.core_fault
            else f"{shipped}Install your own add-on under a name of its own.",
            file=sys.stderr,
        )
        print("Nothing was changed; deployment.yaml is unchanged.", file=sys.stderr)
        return True
    if found.test:
        print(
            f"WARNING: addon '{name}' is not verified against a release of the suite; "
            f"{provenance.TEST_KEY} lists it (test installation).",
            file=sys.stderr,
        )
        images.append_audit(
            config_dir,
            images._row(
                "addon-provenance",
                provenance.TEST_EVENT,
                {"addon": name, "key": provenance.TEST_KEY,
                 "operator": images.confirming_user()},
                correlation,
            ),
        )
    return False


def _name_disclosure(name: str, addon_path: Path, digest: str) -> list[str]:
    """What the add-on gets with its name once its files, those of `digest`, are confirmed."""
    manifest, _ = deployment.load_addon_manifest(addon_path)
    declared = sorted(addon_names.declared(name, manifest or {}), key=lambda d: (d[1], d[0]))
    lines = [f"Add-on {name} from {addon_path}: no bill of materials of the suite vouches for "
             f"these files ({digest}). With its name it gets:"]
    lines += [f"    {kind} {what}" for what, kind in declared]
    return lines if declared else [*lines, "    no role, service account or audience"]


def _operator_hosts_refuse(config_dir: Path, name: str, manifest: dict) -> bool:
    """Refuse a version whose frames do not take in the egress hosts the operator listed for
    the add-on (`egress.operator_hosts_refusal`): the render after the registration has
    moved would stop. For `addon install`, `addon upgrade` and `addon rollback`."""
    reason = egress.operator_hosts_refusal(config_dir, name, manifest)
    if reason is None:
        return False
    print(f"ERROR: addon '{name}' is refused: {reason}.", file=sys.stderr)
    print("Nothing was changed; deployment.yaml is unchanged.", file=sys.stderr)
    return True


def _declaration_refuses(
    name: str, addon_path: Path, manifest: dict, deployed: dict, repo_root: Path,
    config_dir: Path,
) -> bool:
    """Refuse a version the realm sync would leave out for what it declares: a service account
    with a role it may not hold, or an audience of another module
    (`realm_sync.declaration_refusal`). For `addon install` and `addon upgrade`, never the
    way back or `addon start`: an installed one keeps running. Not forcible."""
    register = realm_sync.reading_register(config_dir)
    reason = realm_sync.declaration_refusal(
        register, name, manifest, catalog.module_names(repo_root, deployed)
    )
    if reason is None:
        return False
    print(
        f"ERROR: addon '{name}' is refused: {reason}. {addon_path / 'papaia-app.yaml'} "
        "declares it.",
        file=sys.stderr,
    )
    print("Nothing was changed; deployment.yaml is unchanged.", file=sys.stderr)
    return True


def _confirm_files(
    args: argparse.Namespace, addon_path: Path, command: str, shown: str
) -> bool:
    """With `--accept-unlisted-images`, once the add-on is registered and before anything is
    rendered: confirm its files when no verified bill of materials lists it, as long as they
    are those of the digest `shown` at the check. False when that failed; the add-on is
    withheld then."""
    if not getattr(args, "accept_files", False):
        return True
    config_dir = Path(args.config_dir)
    try:
        found = provenance.verdict(
            args.name, addon_path, Path(args.repo_root), config_dir,
            provenance.root_env(config_dir),
        )
        if not (found.refused and found.unlisted):
            return True
        digest = provenance.confirm(
            args.name, addon_path, config_dir, command, getattr(args, "correlation_id", None),
            shown=shown,
        )
    except provenance.ProvenanceError as exc:
        print(
            f"ERROR: addon '{args.name}' is registered, but its files are not confirmed: "
            f"{exc}. It is withheld from the platform until they are: "
            f"{provenance.confirmation_command(args.name)}",
            file=sys.stderr,
        )
        return False
    print(f"Confirmed the files of add-on {args.name} ({digest}).")
    return True


def _gate_refuses(name: str, addon_path: Path, repo_root: Path,
                  anchored: tuple[Path, str, str | None] | None, config_dir: Path,
                  correlation: str | None = None, *, accepted: bool = False,
                  withheld_ok: bool = False, returning: bool = False,
                  shown: dict[str, str] | None = None, expected: str | None = None) -> bool:
    """The one check `addon install`, `addon upgrade` and `addon rollback` run on the
    version they would put in place: Paperless only with its gate in the add-on's
    compose file and, with a signed bill of materials in the checkout, in that bill too;
    a name of the suite only on the files of a release of the suite, or on confirmed ones
    (`_provenance_refuses`). Not forcible."""
    return (
        _paperless_gate_missing(name, addon_path)
        or _bom_withholds(name, repo_root, anchored)
        or _provenance_refuses(name, addon_path, repo_root, config_dir, correlation,
                               accepted=accepted, withheld_ok=withheld_ok,
                               returning=returning, shown=shown, expected=expected)
    )


def _widgets_refuse(name: str, addon_path: Path) -> bool:
    """Refuse a version that declares a widget no start page may offer. Only for a version
    that is put in place anew (`addon install` of a new directory, `addon upgrade`,
    `upgrade --addon-path`): one
    already registered keeps running and the catalog leaves the widget out. Not for
    `addon rollback`, which returns to a version an earlier release accepted. A manifest
    that cannot be read or whose section does not pass is left to the checks that say so."""
    manifest, _ = deployment.load_addon_manifest(addon_path)
    section = None if manifest is None else manifest.get("exposes")
    if section is None:
        return False
    try:
        exposes.check(section, name)
    except exposes.ExposesError:
        return False
    faults = exposes.widget_faults(section)
    for fault in faults.values():
        print(f"ERROR: addon '{name}': {fault}", file=sys.stderr)
    return bool(faults)


def _presets_refuse(
    config_dir: Path, repo_root: Path, deployed: dict, name: str, addon_path: Path,
    manifest: dict,
) -> bool:
    """Refuse a version whose workplace presets do not pass (lib/work_presets.py): their
    form, size, an id another preset has, a tool nothing declares. For `addon install`
    and `addon upgrade` alone, never `addon start` or `addon rollback`: a preset must not
    keep an installed add-on down. Not forcible."""
    faults, notes = work_presets.install_faults(
        config_dir, repo_root, name, addon_path, manifest, deployed
    )
    for fault in faults:
        print(f"ERROR: {fault}", file=sys.stderr)
    if not faults:
        for note in notes:
            print(f"NOTE: {note}", file=sys.stderr)
    return bool(faults)


def _data_refusal(
    name: str, current_path: Path, new_path: Path, config_dir: Path, repo_root: Path,
    command: str,
) -> tuple[list[addon_data.Folder], str | None]:
    """The data folders that registering `new_path` would leave behind in the directory of
    the installed version, and the refusal with the steps (lib/addon_data.py). Not
    forcible: the new version would start without the data, and whoever deletes the old
    directory later would delete it."""
    folders = addon_data.blocking(name, current_path, new_path, config_dir)
    if not folders:
        return [], None
    return folders, addon_data.refusal(
        name, folders, new_path, config_dir, repo_root,
        again=f"papaia-ctl {command} {name} --path={new_path}",
    )


def _catalog_refuses(config_dir: Path, repo_root: Path, deployed: dict, name: str) -> bool:
    """Check the catalog of the installation `deployed` describes before it is saved.
    A declaration can be valid on its own and still clash with the installation (an id
    another module declares, a UI surface whose public host is not set, an address
    service missing from compose); saved, it would make every later render fail until
    the add-on is removed. Not forcible for that reason.

    Two servers under one address are refused first (_conflicts_refuse)."""
    if _conflicts_refuse(config_dir, repo_root, deployed, name):
        return True
    try:
        catalog.check(config_dir, repo_root, deployed)
    except catalog.CatalogError as exc:
        print(f"ERROR: addon '{name}': platform catalog: {exc}", file=sys.stderr)
        print("deployment.yaml is unchanged.", file=sys.stderr)
        return True
    return False


def _project_refuses(config_dir: Path, repo_root: Path, entries: list[dict], name: str) -> bool:
    """Refuse an add-on whose Compose project is no valid project name, is the core's, or
    is the project of another registered add-on: `up` of one counts the other's containers
    as orphans, `addon upgrade` (`--remove-orphans`) removes them, and a backup of one
    takes the volumes of both. Two add-ons an earlier core installed from
    directories of one name (`deploy/papaia-addon` of the suite modules) share one."""
    entry = next(e for e in entries if e.get("name") == name)
    project = entry.get(deployment.PROJECT_KEY)
    if not deployment.is_project_name(project):
        print(
            f"ERROR: addon '{name}': its name cannot name its Compose project (a-z, 0-9, '-' "
            "and '_', starting with a letter or a digit).",
            file=sys.stderr,
        )
        return True
    core = common.parse_env_file(config_dir / ".env").get("COMPOSE_PROJECT_NAME") or "papaia"
    if project == core:
        print(f"ERROR: addon '{name}': its Compose project '{project}' is the core's.",
              file=sys.stderr)
        return True
    for other in entries:
        if other is entry or not other.get("name") or not other.get("path"):
            continue
        if deployment.addon_project(other, repo_root) == project:
            print(
                f"ERROR: addon '{name}' would share the Compose project '{project}' with "
                f"add-on '{other['name']}', which an earlier core started under the name of "
                "its directory. Uninstall that add-on and install it again: from this core "
                "on, each add-on runs under its own name.",
                file=sys.stderr,
            )
            return True
    return False


def _render_integration(config_dir: Path, repo_root: Path) -> None:
    """Re-render the core config and regenerate the addon overrides from
    deployment.yaml, as every addon verb that changes the registration does."""
    render_core.render(config_dir, repo_root)
    gen_override.generate_overrides(config_dir, repo_root)
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    auth_provider = tree.get("", {}).get("AUTH_PROVIDER", "internal_keycloak")
    gen_override.generate_addon_ssl_cert_overrides(config_dir, auth_provider, repo_root)
    gen_override.generate_addon_join_overrides(config_dir, repo_root)
    # A side that went away: its event secrets and rendered targets go (addon_api 23).
    events.render(config_dir, repo_root, operation="addon")


def _module_source(name: object, manifest: object) -> str | None:
    """The module source of an add-on: its own name, when that is a module source
    (audit.MODULE_SOURCES) and its manifest carries it."""
    if name in audit.MODULE_SOURCES and isinstance(manifest, dict) \
            and manifest.get("name") == name:
        return str(name)
    return None


def _served_audiences(doc: object) -> set[str]:
    exposes = doc.get("exposes") if isinstance(doc, dict) else None
    return {
        e["audience"] for e in exposes or []
        if isinstance(e, dict) and isinstance(e.get("audience"), str)
    }


def _source_manifests(
    config_dir: Path, repo_root: Path, *, without: str | None = None
) -> list[tuple[str, dict | None]]:
    """(name, manifest) of every active add-on but `without`; the manifest None where it
    cannot be read (a checkout that is missing, a file that is no mapping) or the entry
    names no add-on path."""
    found: list[tuple[str, dict | None]] = []
    for entry in deployment.active_addons(deployment.load(config_dir) or {}):
        name = entry.get("name")
        if name == without:
            continue
        if not isinstance(name, str) or not entry.get("path"):
            found.append((str(name), None))
            continue
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(entry, repo_root)
        )
        found.append((name, manifest if isinstance(manifest, dict) else None))
    return found


def _audience_servers(
    config_dir: Path, repo_root: Path, manifests: list[tuple[str, dict | None]]
) -> dict[str, set[str]]:
    """MCP source -> who serves its audience: the add-ons of `manifests` whose `exposes`
    declares it, and `core profile <name>` for an enabled core profile that does. The
    audience of an installed add-on is served by the add-on the installation register gives
    it, whatever its manifest says now, and by no other. An add-on with names of its own
    serves no platform audience the register does not give it by name."""
    servers: dict[str, set[str]] = {}
    register = realm_sync.reading_register(config_dir)
    installed = {
        row.name: row.owner for row in register.installed.values() if row.kind == "audience"
    }
    platform_sources = set(audit.AUDIENCE_SOURCES)
    own_names = register.installed_modules()
    for name, manifest in manifests:
        for audience in _served_audiences(manifest) & platform_sources:
            if name in own_names and realm_sync.audience_claim_refusal(
                register, name, audience, register.owners
            ):
                continue
            servers.setdefault(audience, set()).add(name)
        for audience, owner in installed.items():
            if owner == name:
                servers.setdefault(audience, set()).add(name)
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    for profile, directory in catalog.CORE_PROFILES.items():
        if profile not in profiles:
            continue
        try:
            doc = yaml.safe_load((repo_root / directory / "exposes.yaml").read_text("utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        for audience in _served_audiences(doc) & platform_sources:
            servers.setdefault(audience, set()).add(f"core profile {profile}")
    return servers


def addon_source_owners(
    config_dir: Path, repo_root: Path, *, without: str | None = None
) -> dict[str, str]:
    """Audit source -> the active add-on that delivers as it: a module add-on as the
    source of its own name, and the add-on whose `exposes` serves the audience of an MCP
    source (audit.audience_sources). An audience that two active add-ons serve, or that an
    enabled core profile serves (its own exposes.yaml), has no add-on owner: the catalog
    refuses the first, and the certificate never goes to a second server. A manifest that
    cannot be read adds nothing here; `addon start` refuses it itself. `without` names an
    add-on to leave out, as if it were taken out already."""
    manifests = _source_manifests(config_dir, repo_root, without=without)
    owners: dict[str, str] = {}
    for name, manifest in manifests:
        module = _module_source(name, manifest)
        if module:
            owners[module] = name
    servers = _audience_servers(config_dir, repo_root, manifests)
    for audience in audit.audience_sources(config_dir):
        served = servers.get(audience, set())
        if len(served) == 1 and not next(iter(served)).startswith("core profile "):
            owners[audience] = next(iter(served))
    return {source: owners[source] for source in audit.addon_sources(config_dir)
            if source in owners}


def _issuable_sources(config_dir: Path, repo_root: Path) -> dict[str, str]:
    """addon_source_owners as far as a certificate is issued or handed over. While the
    installation register cannot be used, an add-on whose manifest names an audience
    outside the platform register may have names of its own and gets none of a platform
    audience. Only here: who serves a source, and so what is revoked, stays as it is."""
    owners = addon_source_owners(config_dir, repo_root)
    register = realm_sync.reading_register(config_dir)
    if not register.degraded:
        return owners
    unknown = {
        name
        for name, manifest in _source_manifests(config_dir, repo_root)
        if _served_audiences(manifest) - register.audiences
    }
    return {
        source: owner
        for source, owner in owners.items()
        if owner not in unknown or source not in audit.AUDIENCE_SOURCES
    }


def audit_addon_sources(config_dir: Path, repo_root: Path) -> list[str]:
    """The add-on sources of the active add-ons (addon_source_owners) a certificate is
    issued for, in the order of audit.addon_sources."""
    return list(_issuable_sources(config_dir, repo_root))


def _ensure_audit_certificate(config_dir: Path, repo_root: Path, name: str) -> int:
    """Before the add-on's containers start: the audit client certificate of every source
    the add-on delivers as (addon_source_owners), in infra/audit/clients/<source>, when
    that folder holds no usable one. The folder exists before `up`, so Docker never
    creates it for root. Exit 2 with the cause when it cannot be issued; nothing for an
    add-on that is no source."""
    owned = [s for s, owner in _issuable_sources(config_dir, repo_root).items()
             if owner == name]  # fmt: skip
    if not owned:
        return 0
    try:
        if not (audit.audit_dir(config_dir) / "pki" / "ca.crt").is_file():
            audit.prepare(config_dir)  # an install before the first `start`
        result = audit.ensure_source_certificates(
            config_dir, [], known_profiles=(), addons=owned
        )
    except (audit.AuditError, OSError) as exc:
        print(f"ERROR: addon '{name}': audit certificate: {exc}", file=sys.stderr)
        return 2
    for entry in result.issued:
        print(f"  issued the audit certificate of {entry.source} ({entry.reason})", flush=True)
    for warning in result.warnings:
        print(f"WARNING: {warning}", file=sys.stderr, flush=True)
    return 0


def _revoke_sources(config_dir: Path, due: list[str], who: str) -> int:
    """Revoke the add-on sources `due` (audit.revoke_source_certificate), one audit row
    each. Exit 2 with the cause at the first that cannot be revoked; the rest stay for
    the next run."""
    if not due:
        return 0
    try:
        log = realm_sync.AuditLog(
            realm_sync.audit_path(config_dir), realm_sync.new_correlation_id(),
            writer=audit.CERT_WRITER,
        )
    except (realm_sync.RealmSyncError, OSError) as exc:
        print(f"ERROR: {who}: the audit outbox cannot be written: {exc}", file=sys.stderr)
        return 2
    with log:
        for source in due:
            change = realm_sync.Change("audit_source_certificate", source, "revoked",
                                       "revoke", effect="delete")  # fmt: skip
            try:
                print_ = audit.revoke_source_certificate(config_dir, source)
            except (audit.AuditError, OSError) as exc:
                log.write(change, "error", "file", host=True)
                print(f"ERROR: {who}: the audit certificate of {source} cannot be "
                      f"revoked: {exc}", file=sys.stderr)
                return 2
            if print_:
                change = realm_sync.Change("audit_source_certificate", f"{source}/{print_}",
                                           "revoked", "revoke", effect="delete")  # fmt: skip
            log.write(change, "allowed", host=True)
            print(f"  revoked the audit certificate of {source}", flush=True)
    return 0


def _revoke_audit_certificates(config_dir: Path, repo_root: Path, name: str) -> int:
    """Before `addon remove` or `addon uninstall` takes the add-on out of deployment.yaml:
    revoke the MCP sources (audit.audience_sources) it serves and no other active add-on
    would serve without it, with one audit row each. First, so a revocation that fails
    stops the command while the add-on is still registered, and running it again retries;
    `start` also revokes what no add-on serves (prune_audience_sources). Module sources
    keep their certificate, as before: the module's rows stay verifiable and a new
    install takes it over."""
    before = addon_source_owners(config_dir, repo_root)
    after = addon_source_owners(config_dir, repo_root, without=name)
    mcp = audit.audience_sources(config_dir)
    due = [s for s, owner in before.items()
           if owner == name and s in mcp and s not in after]  # fmt: skip
    return _revoke_sources(config_dir, due, f"addon '{name}'")


def prune_audience_sources(config_dir: Path, repo_root: Path) -> int:
    """The MCP sources that hold a certificate (listed in sources.json or with a client
    folder) while nothing serves their audience: revoked, one audit row each. The step of
    `start` that catches a revocation an earlier `addon remove` or `uninstall` could not
    make (or one from before this step existed).

    Only when that is certain: every active add-on's manifest was read and none of them,
    nor an enabled core profile, declares the audience. A manifest that cannot be read (a
    checkout that is missing) revokes nothing at all this time, and an audience that two
    servers declare is ambiguous, not unserved: its certificate stays."""
    manifests = _source_manifests(config_dir, repo_root)
    unread = [name for name, manifest in manifests if manifest is None]
    if unread:
        print(f"WARNING: audit source certificates: the manifest of the add-on "
              f"'{unread[0]}' cannot be read; no MCP source certificate is revoked until "
              "it can.", file=sys.stderr)  # fmt: skip
        return 0
    servers = _audience_servers(config_dir, repo_root, manifests)
    listed = set(audit.load_sources(config_dir))
    clients = audit.audit_dir(config_dir) / "clients"
    candidates = audit.audience_sources(config_dir)
    # Sources of add-ons whose names are gone again. While the installation register
    # cannot be used nobody knows which those are, and they keep their certificates.
    register = realm_sync.reading_register(config_dir)
    if register.layered and not register.degraded:
        folders = {p.name for p in clients.iterdir() if p.is_dir()} if clients.is_dir() else set()
        candidates += tuple(
            s for s in sorted(listed | folders)
            if s not in candidates and audit.former_addon_source(s)
        )
    due = [s for s in candidates
           if not servers.get(s) and (s in listed or (clients / s).is_dir())]  # fmt: skip
    return _revoke_sources(config_dir, due, "audit source certificates")


def _ensure_paperless_users(config_dir: Path, name: str, manifest: dict) -> int:
    """Before the containers of an add-on that serves mcp-paperless start: the directory
    of the Paperless gate's name list, which the gate mounts, with an empty list while the
    realm sync has written none (realm_sync.ensure_paperless_users). On the first `start`
    the add-ons come up before Keycloak is ready for the sync, and Docker refuses a bind
    mount whose source does not exist. The gate admits no name until the sync runs. One
    audit row when the list is written; exit 2 with the cause when it cannot be."""
    exposes = manifest.get("exposes") if isinstance(manifest, dict) else None
    serves = any(
        isinstance(e, dict) and e.get("audience") == realm_sync.PAPERLESS_AUDIENCE
        for e in exposes or []
    )
    if not serves or os.path.lexists(realm_sync.paperless_users_path(config_dir)):
        return 0  # an existing list (or what stands there) is the sync's to judge
    try:
        log = realm_sync.AuditLog(
            realm_sync.audit_path(config_dir), realm_sync.new_correlation_id()
        )
    except (realm_sync.RealmSyncError, OSError) as exc:
        print(f"ERROR: addon '{name}': the audit outbox cannot be written: {exc}",
              file=sys.stderr)
        return 2
    change = realm_sync.Change(
        "file", realm_sync.PAPERLESS_USERS_REF,
        "Paperless name list written (0 name(s)) until the realm sync",
        "paperless_users.write",
    )
    with log:
        try:
            written = realm_sync.ensure_paperless_users(config_dir)
        except (realm_sync.RealmSyncError, OSError) as exc:
            log.write(change, "error", "file", host=True)
            print(f"ERROR: addon '{name}': the name list of the Paperless gate: {exc}",
                  file=sys.stderr)
            return 2
        if written:
            log.write(change, "allowed", host=True)
            print(f"  {change.kind} {change.name}: {change.action}", flush=True)
    return 0


def _declared_service_accounts(config_dir: Path, name: str, manifest: dict) -> list[str]:
    """The ids in `exposes[].service_accounts[]` that the names register lets add-on `name`
    declare. Any other id is left to the realm sync, which refuses it: it never becomes a
    path here."""
    ids: list[object] = []
    for entry in manifest.get("exposes") or []:
        accounts = entry.get("service_accounts") if isinstance(entry, dict) else None
        if isinstance(accounts, list):
            ids += [a.get("id") for a in accounts if isinstance(a, dict)]
    if not ids:
        return []
    register = realm_sync.reading_register(config_dir)
    declared: list[str] = []
    for value in ids:
        try:
            account = service_account_keys.account_name(value)
        except ValueError:
            continue
        registered = register.service_accounts.get(account)
        if registered is not None and registered.declared_by(name) and account not in declared:
            declared.append(account)
    return declared


def _ensure_service_account_folders(config_dir: Path, name: str, manifest: dict) -> int:
    """Before the containers of an add-on with `service_accounts` start: the key folder of
    every declared account that does not exist yet, empty, as the key store makes it. A
    service may mount it, Docker refuses a bind mount whose source does not exist, and the
    realm sync, which puts the key in, runs only after the first `up`. An existing folder
    is left alone. One audit row per folder made; exit 2 with the cause when it cannot be."""
    keys = realm_sync.keystore(config_dir)
    missing = [
        account for account in _declared_service_accounts(config_dir, name, manifest)
        if not os.path.lexists(keys.folder(account))
    ]
    if not missing:
        return 0
    try:
        log = realm_sync.AuditLog(
            realm_sync.audit_path(config_dir), realm_sync.new_correlation_id()
        )
    except (realm_sync.RealmSyncError, OSError) as exc:
        print(f"ERROR: addon '{name}': the audit outbox cannot be written: {exc}",
              file=sys.stderr)
        return 2
    with log:
        for account in missing:
            change = realm_sync.Change(
                "file", f"security/service-accounts/{account}",
                "key folder made, empty until the realm sync", "service_account_folder.write",
            )
            try:
                made = keys.ensure_folder(account)
            except (service_account_keys.KeyFileError, OSError) as exc:
                log.write(change, "error", "file", host=True)
                print(f"ERROR: addon '{name}': the key folder of {account}: {exc}",
                      file=sys.stderr)
                return 2
            if made:
                log.write(change, "allowed", host=True)
                print(f"  {change.kind} {change.name}: {change.action}", flush=True)
    return 0


def cmd_addon_account_folders(args: argparse.Namespace) -> int:
    """The step of `addon upgrade` and `addon rollback` before they recreate the containers
    (`addon start` does it itself): a version that adds a service account mounts a key
    folder no sync has made yet."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    for entry in (deployment.load(config_dir) or {}).get("addons") or []:
        if entry.get("name") != args.name:
            continue
        manifest, error = deployment.load_addon_manifest(
            deployment.resolve_addon_path(entry, repo_root)
        )
        if manifest is None:
            print(f"ERROR: {error}", file=sys.stderr)
            return 2
        return _ensure_service_account_folders(config_dir, args.name, manifest)
    print(f"ERROR: addon '{args.name}' is not registered.", file=sys.stderr)
    return 2


def _interactive() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


def _with_names(args: argparse.Namespace, command) -> int:
    """Run `command(args, held)`: `held` keeps the lock of the add-on names until it returns.
    Refusals about names (ADR 0049) end here, before or instead of the change."""
    try:
        with contextlib.ExitStack() as held:
            return command(args, held)
    except addon_names.NamesError as exc:
        print(f"ERROR: addon '{args.name}': {exc}", file=sys.stderr)
        return 2
    except addon_names.Unconfirmed:
        return catalog_state.EXIT_CONFIRMATION_REQUIRED


@contextlib.contextmanager
def _names_undo(config_dir: Path, name: str, env_before):
    """Put the bundle `.env` back where the names step fails after it was changed."""
    try:
        yield
    except addon_names.NamesError:
        _put_bundle_env_back(config_dir, name, env_before)
        raise


def _precheck_grants(config_dir: Path, names: addon_names.Review) -> None:
    """Before the names are recorded: a request that cannot be recorded stops the command
    with the names as they were, so the next run asks again (ADR 0060)."""
    if not names.required:
        return
    try:
        service_grants.precheck_requests(
            config_dir, list(names.requests), person=pairing_approval.acting_person()
        )
    except (pairing_approval.PairingError, realm_sync.RealmSyncError, OSError) as exc:
        raise addon_names.NamesError(str(exc)) from None


def _grant_accounts(register: realm_sync.Register, module: str) -> set[str]:
    """Every service account `module` may declare, those of the platform register too: the
    grants of these are its own."""
    return {
        account for account, found in register.service_accounts.items()
        if found.declared_by(module)
    }


def _dropped_names(names: addon_names.Review) -> tuple[set[str], set[str]]:
    """The service accounts and audiences the version recorded before had and this one does
    not."""
    if names.records is None:
        return set(), set()
    module = names.offer.module
    rows = names.records.register.of(module)
    record = names.records.provenance.get(module)
    accounts = {r.name for r in rows if r.kind == "service-account"}
    audiences = {r.name for r in rows if r.kind == "audience"}
    if record is not None:
        accounts |= set(record.service_accounts)
        audiences |= set(record.audiences)
    return (
        accounts - {a["id"] for a in names.offer.accounts},
        audiences - {a["audience"] for a in names.offer.audiences},
    )


def _record_names_and_grants(
    config_dir: Path, repo_root: Path, names: addon_names.Review, confirmation: str | None,
    writer: addon_names.Writer, operation: str,
) -> list[dict]:
    """Record the names of the version and what follows for the service grants (ADR 0060):
    the requests the operator confirmed with the names in this run are recorded, and the
    grants of accounts and to audiences the version no longer declares are removed. A
    confirmation recorded before decides nothing again, and a grant the operator revoked is
    not recorded again by it. A grant of a write waits for a second host account while
    approvals.four_eyes is on. Where the grants cannot be changed, or the run is interrupted
    between the two writes, neither the names nor a part of the change stays, so the next run
    asks again. Returns what the step wrote to the grants (`service_grants.decide`, `forget`:
    `made`)."""
    module = names.offer.module
    accounts, audiences = _dropped_names(names)
    asks = confirmation is not None and names.required and bool(names.requests)
    if not (asks or accounts or audiences):
        writer.record(names.offer, confirmation, operation)
        return []
    errors = (pairing_approval.PairingError, realm_sync.RealmSyncError, OSError)
    names_before = addon_names.recorded(names.records, module)
    writer.record(names.offer, confirmation, operation)
    # What each writing call wrote, as it wrote it under the lock of the grants: the way back
    # takes back these rows and nothing else, and only where a row is still as it was left.
    made: list[dict] = []
    try:
        if asks:
            for line in service_grants.record_requests(
                config_dir, repo_root, list(names.requests),
                person=pairing_approval.acting_person(), made=made,
            ):
                print(line)
        if accounts or audiences:
            for text in service_grants.forget(
                config_dir, accounts, audiences, serving=module, keep_revoked=True, made=made
            ):
                print(f"service grant removed: {text}")
        return made
    except BaseException as exc:
        # An error or an interrupt between the two writes: the names go back and so does what
        # was written of the grants, so the next run asks again instead of finding the names
        # confirmed with no grant.
        try:
            if names_before is not None:
                writer.restore(module, names_before, operation)
            service_grants.undo(config_dir, made)
        except (addon_names.NamesError, *errors) as again:
            print(f"WARNING: addon '{module}': not all of it could be taken back: {again}",
                  file=sys.stderr)
        if isinstance(exc, errors):
            raise addon_names.NamesError(f"service grants cannot be recorded: {exc}") from None
        raise


def _undo_grants(config_dir: Path, name: str, made: list[dict] | None) -> None:
    """The way back of a failed upgrade takes back what its switch did to the service
    grants. Never stops the way back."""
    if not made:
        return
    try:
        for line in service_grants.undo(config_dir, made):
            print(line)
    except (pairing_approval.PairingError, realm_sync.RealmSyncError, OSError, KeyError,
            TypeError) as exc:
        print(f"WARNING: addon '{name}': its service grants cannot be put back: {exc}",
              file=sys.stderr)


def _names_refused(name: str, refusals) -> bool:
    for refusal in refusals:
        print(f"ERROR: addon '{name}': {refusal}", file=sys.stderr)
    return bool(refusals)


def cmd_addon_install(args: argparse.Namespace) -> int:
    return _with_names(args, _addon_install)


def _addon_install(args: argparse.Namespace, held: contextlib.ExitStack) -> int:
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    name = args.name

    deployed = deployment.load(config_dir)
    if not deployed:
        print("ERROR: deployment.yaml not found. Run 'papaia-ctl setup' first.", file=sys.stderr)
        return 2

    addon_entries: list[dict] = deployed.setdefault("addons", [])
    existing = next((a for a in addon_entries if a.get("name") == name), None)
    registered_at = (
        None if existing is None else deployment.resolve_addon_path(existing, repo_root)
    )

    if existing is None and not args.path:
        print(
            f"ERROR: --path is required when installing a new addon '{name}'.",
            file=sys.stderr,
        )
        return 2

    # Resolve path + manifest and run the compatibility gate before the
    # deployment entry is touched or anything is seeded to disk, so a
    # refused install leaves deployment.yaml and the config dir unchanged.
    if args.path:
        addon_path = Path(args.path).resolve()
    else:
        addon_path = deployment.resolve_addon_path(existing, repo_root)

    manifest, manifest_error = deployment.load_addon_manifest(addon_path)
    if manifest is None:
        print(f"ERROR: {manifest_error}", file=sys.stderr)
        return 2

    # The name is the manifest's `name`: the bundle, the clients, the audit certificate and
    # the realm sync all go by it, and `addon upgrade` refuses any other. A new entry is
    # refused before anything is written; an existing one keeps running and gets a warning.
    if manifest.get("name") != name:
        if existing is None:
            print(
                f"ERROR: the directory {addon_path} is the manifest of "
                f"'{manifest.get('name')}', not of '{name}'. Install it as "
                f"'{manifest.get('name')}'.",
                file=sys.stderr,
            )
            return 2
        print(
            f"WARNING: addon '{name}' is registered under a name other than its manifest's: "
            f"{addon_path} is the manifest of '{manifest.get('name')}'. Steps that go by the "
            f"manifest name (the audit client certificate, the realm sync, 'addon upgrade') "
            f"refuse or skip it. Remove it and install it as '{manifest.get('name')}'.",
            file=sys.stderr,
        )

    if existing is not None and args.path:
        # Registering another directory is an upgrade or a rollback by another route: the
        # data in the registered one stays there (`addon upgrade` refuses it as well).
        _, refusal = _data_refusal(
            name, deployment.resolve_addon_path(existing, repo_root), addon_path,
            config_dir, repo_root, "addon install",
        )
        if refusal:
            print(f"ERROR: {refusal}", file=sys.stderr)
            return 2

    shown: dict[str, str] = {}
    if _gate_refuses(name, addon_path, repo_root, _anchored(args), config_dir,
                     getattr(args, "correlation_id", None),
                     accepted=getattr(args, "accept_files", False), shown=shown):
        return 2
    if _declaration_refuses(name, addon_path, manifest, deployed, repo_root, config_dir):
        return 2
    if (existing is None or addon_path != registered_at.resolve()) and _widgets_refuse(
        name, addon_path
    ):
        return 2
    # Every install, also of a registered directory: another add-on may have taken an id
    # or gone since.
    if _presets_refuse(config_dir, repo_root, deployed, name, addon_path, manifest):
        return 2
    if _operator_hosts_refuse(config_dir, name, manifest):
        return 2

    node = getattr(args, "node", None)
    topo = topology.load(deployed)
    if node and not topo.distributed:
        print("ERROR: --node is for a distributed installation; this one runs on one host.",
              file=sys.stderr)
        return 2
    if topo.distributed and not node:
        node = (existing or {}).get("node") or topology.default_addon_node(
            topo,
            repo_root,
            manifest,
            topology.active_services((deployed.get("core") or {}).get("profiles") or []),
        )
    # Re-pointing an installed addon is an upgrade or a rollback by another route:
    # the new version must still meet what the other active addons require of it.
    if _compat_gate_addon(
        name,
        manifest,
        deployed,
        repo_root,
        force=args.force,
        node=node,
        dependents=existing is not None,
        addon_path=addon_path,
        person_policies=_person_policies(config_dir),
    ):
        return 2
    # Under the kritis security profile an add-on without a `pki:` request is refused
    # here, before anything is recorded; a malformed request under every profile.
    refusal = pki.addon_refusal(name, manifest, common.parse_env_file(config_dir / ".env"))
    if refusal:
        print(f"ERROR: {refusal}", file=sys.stderr)
        return 2
    try:
        addon_defaults = addons.resolve_addon_defaults(
            manifest, _active_manifests(deployed, repo_root, exclude=name), config_dir
        )
    except ValueError as exc:
        if not args.force:
            print(f"ERROR: addon '{name}': {exc}", file=sys.stderr)
            return 2
        print(f"WARNING: addon '{name}': {exc} -- continuing due to --force", file=sys.stderr)
        addon_defaults = {}

    # Registering another version of an installed add-on moves the images its `.env` names,
    # as `addon upgrade` does (lib/addon_image_pins.py).
    pins = _moved_image_pins(existing, addon_path, config_dir, repo_root)
    if existing:
        # The Compose project stays the one the add-on runs under: for an entry of an
        # earlier core the name of the directory it was registered at, kept from now on
        # whatever directory it is registered at.
        existing.setdefault(deployment.PROJECT_KEY, deployment.addon_project(existing, repo_root))
        if args.path:
            if deployment.resolve_addon_path(existing, repo_root).resolve() != addon_path:
                # Registering another directory starts over: the version `previous` records
                # was the one before an upgrade that this install does not continue.
                existing.pop("previous", None)
            existing["path"] = str(addon_path)
        if args.version:
            existing["version"] = args.version
        existing["active"] = True
        if node:
            existing["node"] = node
    else:
        # Installed, not yet started: the catalog lists it as stopped until `addon start`.
        # Its Compose project never is its directory's name, which module bundles share.
        entry: dict = {
            "name": name, "path": str(addon_path), "active": True, "state": catalog.STOPPED,
            deployment.PROJECT_KEY: deployment.new_addon_project(config_dir, name),
        }
        if args.version:
            entry["version"] = args.version
        if node:
            entry["node"] = node
        addon_entries.append(entry)

    # Before anything is seeded: a refused install leaves no bundle behind.
    if _project_refuses(config_dir, repo_root, addon_entries, name):
        return 2
    if _conflicts_refuse(config_dir, repo_root, deployed, name):
        return 2
    # What the add-on brings and where it comes from, before the first change (ADR 0049).
    names = addon_names.review(
        config_dir, repo_root, name, addon_path, manifest, current_path=registered_at
    )
    refusals = [*names.refusals, *names.export_refusals]
    if getattr(args, "dry_run", False):
        if getattr(args, "json", False):
            print(json.dumps({"names": addon_names.summary(names)}, indent=2))
        elif names.required:
            print(addon_names.describe(names))
        else:
            print(f"Addon {name} needs no confirmation of names.")
        return 2 if _names_refused(name, refusals) else 0
    if _names_refused(name, refusals):
        return 2
    confirmation = addon_names.confirm(
        names, getattr(args, "accept_names", None),
        command=f"papaia-ctl addon install {name} --path={addon_path}",
        interactive=_interactive(),
    )  # fmt: skip
    writer = held.enter_context(addon_names.writing(
        config_dir, required=names.offer.restricted or confirmation is not None,
        offer=names.offer,
    ))  # fmt: skip
    try:
        # Installed again: its realm clients and proxy hosts are kept from now on.
        uninstall_journal.forget(config_dir, name)
    except (uninstall_journal.JournalError, OSError) as exc:
        print(f"ERROR: addon '{name}': {exc}", file=sys.stderr)
        return 2
    env_before = _bundle_env_text(config_dir, name)
    if existing is None and entry[deployment.PROJECT_KEY] != name:
        # Before the settings: without it they stand for an add-on under its own name.
        deployment.record_project(config_dir, name, entry[deployment.PROJECT_KEY])
    addons.seed_addon_env(addon_path, config_dir, name)

    bundle_env_path = config_dir / "addons" / name / ".env"
    updates = addons.prompt_change_me_vars(bundle_env_path, manifest, config_dir, addon_defaults)
    if updates:
        env_vals = common.parse_env_file(bundle_env_path)
        env_vals.update(updates)
        common.write_env_file(bundle_env_path, env_vals)

    # After the bundle .env: a UI surface's public host may be set there.
    if _catalog_refuses(config_dir, repo_root, deployed, name):
        return 2
    addon_image_pins.apply(bundle_env_path, pins)
    _print_image_pins(pins)
    for pin in pins.kept:
        warning = addon_image_pins.kept_warning(
            pin, bundle_env_path, addon_upgrade.manifest_version(manifest))
        print(f"WARNING: {warning}", file=sys.stderr)
    undeclared = person.undeclared_warning(manifest)
    if undeclared is not None:
        print(f"WARNING: addon '{name}': {undeclared}", file=sys.stderr)
    with _names_undo(config_dir, name, env_before):
        if confirmation is not None or names.offer.restricted:
            addon_names.check_again(
                config_dir, repo_root, names, addon_path, current_path=registered_at
            )
        _precheck_grants(config_dir, names)
        _record_names_and_grants(
            config_dir, repo_root, names, confirmation, writer, "install"
        )
    deployment.save(config_dir, deployed)
    held.close()  # recorded and registered
    confirmed = _confirm_files(args, addon_path, "addon-install", shown.get(name, ""))
    _render_integration(config_dir, repo_root)
    if not confirmed:
        return 2
    # The add-on is registered; `addon start` tries again after a failure here.
    if _ensure_audit_certificate(config_dir, repo_root, name):
        return 2

    reporting.print_keycloak_checklist(
        name, manifest, addon_path, config_dir,
        generated=chat_servers.generated_audiences(config_dir, repo_root),
    )
    print(f"Addon installed: {name}")
    if components.parse(manifest):
        bundle_env = common.parse_env_file(bundle_env_path)
        described = components.describe(name, manifest, active=True, bundle_env=bundle_env)
        print(components.format_text([described]))
    return 0


def cmd_addon_open_values(args: argparse.Namespace) -> int:
    """Print, one per line, the keys of an add-on's `.env` that still hold CHANGE_ME and keep
    it from starting, for the end of `addon install`. A secret copied from Keycloak later
    (REPLACE_WITH_) is on the checklist the install prints and not named here."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    for entry in (deployment.load(config_dir) or {}).get("addons") or []:
        if entry.get("name") != args.name:
            continue
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(entry, repo_root)
        )
        bundle = common.parse_env_file(config_dir / "addons" / args.name / ".env")
        for key in addons.unset_placeholders(config_dir, args.name, manifest or {}):
            if bundle.get(key, "").startswith("CHANGE_ME"):
                print(key)
    return 0


def _refuse_placeholders(config_dir: Path, name: str, manifest: dict) -> bool:
    """Name the keys of add-on `name` that still hold CHANGE_ME or REPLACE_WITH_ once the
    start has filled what it fills itself, and say where to set them. True when there is
    one: the add-on is not started."""
    keys = addons.unset_placeholders(config_dir, name, manifest)
    if not keys:
        return False
    env_path = config_dir / "addons" / name / ".env"
    print(
        f"ERROR: addon '{name}' is not started: {len(keys)} key(s) of its .env still hold "
        "a placeholder:",
        file=sys.stderr,
    )
    bundle = common.parse_env_file(env_path)
    for key in keys:
        what = (
            "the secret of its Keycloak client, copied from Keycloak after the client import"
            if bundle.get(key, "").startswith("REPLACE_WITH_")
            else "a value to supply"
        )
        print(f"  {key}: {what}", file=sys.stderr)
    print(
        f"  Set them in {env_path} and run 'papaia-ctl addon start {name}'.",
        file=sys.stderr,
    )
    return True


def cmd_addon_start(args: argparse.Namespace) -> int:
    """Materialize .env into checkout and re-render. Docker compose up is done by bash."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    name = args.name

    deployed = deployment.load(config_dir)
    addon_entries: list[dict] = deployed.get("addons") or []
    entry = next((a for a in addon_entries if a.get("name") == name), None)
    if entry is None:
        print(f"ERROR: addon '{name}' is not registered.", file=sys.stderr)
        return 2
    if not entry.get("active"):
        print(
            f"ERROR: addon '{name}' is not active. Run 'papaia-ctl addon install {name}' first.",
            file=sys.stderr,
        )
        return 2

    addon_path = deployment.resolve_addon_path(entry, repo_root)

    # Re-check compatibility on every start: the core may have been
    # upgraded since the addon was installed.
    manifest, manifest_error = deployment.load_addon_manifest(addon_path)
    if manifest is None:
        print(f"ERROR: {manifest_error}", file=sys.stderr)
        return 2
    # The model needs first: a data class outside the kit scale is refused with its value
    # before anything is written (ADR 0031).
    try:
        model_gateway.module_need_classes(manifest)
    except model_gateway.ModelGatewayError as exc:
        print(f"ERROR: addon '{name}': model needs: {exc}", file=sys.stderr)
        return 2
    if _compat_gate_addon(
        name, manifest, deployed, repo_root, force=args.force, addon_path=addon_path,
        person_policies=_person_policies(config_dir),
    ):
        return 2
    # What was confirmed is what starts (ADR 0049).
    refusal = addon_names.start_refusal(config_dir, name, addon_path, manifest)
    if refusal:
        print(f"ERROR: {refusal}", file=sys.stderr)
        return 2
    # A lost erasure journal keeps this add-on down, and only this one (journal_missing).
    try:
        journal_problem = erasure_journal.addon_journal_problem(config_dir, repo_root, name)
    except erasure_journal.ErasureJournalError as exc:
        journal_problem = f"addon '{name}': {exc}"
    if journal_problem:
        print(f"ERROR: {journal_problem}", file=sys.stderr)
        return 2
    # `addon start` sets the state the catalog shows; `addon stop` sets it back. Checked
    # before anything is written: the installation may have changed since install (a
    # public host unset, another add-on declaring the same id).
    state_before = entry.get("state")
    entry["state"] = catalog.RUNNING
    if _catalog_refuses(config_dir, repo_root, deployed, name):
        return 2

    # Clients the add-on names under client_secrets. A secret that is still a placeholder
    # is generated before the .env is materialized, so the containers start with the value
    # the client gets. `start` creates the clients in its own keycloak-role-sync step after
    # `up` and passes --no-keycloak: on a cold start Keycloak is not up yet at this point.
    managed = keycloak_role_sync.managed_clients(manifest)
    if managed:
        keycloak_role_sync.fill_client_secrets(
            manifest, config_dir / "addons" / name / ".env", name
        )
    # A value only the operator can supply keeps the add-on down: started with CHANGE_ME
    # it restarts in a loop or runs with a placeholder for a key. `start` leaves it out
    # and starts the rest.
    if _refuse_placeholders(config_dir, name, manifest):
        return 2
    if managed:
        if not args.no_keycloak:
            tree = envtree.load_config_dir_tree(config_dir, repo_root)
            if not _sync_addon_clients(tree, config_dir, repo_root, {name}):
                elsewhere = topology.off_keycloak_node(deployed, name)
                if elsewhere:
                    # `keycloak-role-sync` runs on Keycloak's node with that node's bundle:
                    # it would not create the clients of this add-on either.
                    print(
                        f"WARNING: the Keycloak clients of '{name}' are not in place. "
                        + _by_hand_clients(config_dir, name, addon_path, manifest, elsewhere),
                        file=sys.stderr,
                    )
                else:
                    print(
                        f"WARNING: the Keycloak clients of '{name}' are not in place yet. "
                        "Run 'papaia-ctl keycloak-role-sync' once Keycloak is up.",
                        file=sys.stderr,
                    )
    if _ensure_model_key(config_dir, repo_root, name, manifest):
        return 2
    # An add-on without a model key of its own counts for agentgateway too, when it holds
    # the gateway's master key (lib/addon_master_key.py). A failure is named by refresh.
    agentgateway.refresh(config_dir, repo_root)
    # Before `up` (bash, after this command): the add-on's audit client certificate.
    if _ensure_audit_certificate(config_dir, repo_root, name):
        return 2
    if _ensure_paperless_users(config_dir, name, manifest):
        return 2
    if _ensure_service_account_folders(config_dir, name, manifest):
        return 2
    # Event signing secrets and the receiver's address (addon_api 23), into the bundle
    # before it is materialized, so the containers start with them.
    events.render(config_dir, repo_root, operation="addon-start", starting={name})
    addons.materialize_addon_env(config_dir, addon_path, name)
    if state_before != catalog.RUNNING:
        deployment.save(config_dir, deployed)
    render_core.render(config_dir, repo_root)
    gen_override.generate_overrides(config_dir, repo_root)
    # Brings the front network of a header-identity add-on along after an upgrade.
    gen_override.generate_addon_join_overrides(config_dir, repo_root)
    report_route_classes(config_dir, name, manifest)
    return 0


def _by_hand_clients(
    config_dir: Path, name: str, addon_path: Path, manifest: dict, elsewhere: tuple[str, str]
) -> str:
    """What to do for the managed Keycloak clients of an add-on that does not run on
    Keycloak's node (`topology.off_keycloak_node`), where neither `start` nor
    `keycloak-role-sync` creates them: import the client files, then enter the secrets
    Keycloak shows in the bundle `.env`. Names the files and keys, never a value."""
    node, keycloak = elsewhere
    entries = keycloak_role_sync.managed_clients(manifest)
    files = ", ".join(str(addon_path / c["path"]) for c in entries)
    keys = ", ".join(c["secret_env"] for c in entries)
    return (
        f"'{name}' runs on node '{node}', Keycloak on node '{keycloak}', and "
        "'papaia-ctl start' and 'papaia-ctl keycloak-role-sync' create the clients of "
        f"add-ons on Keycloak's node only. Import {files} in the Keycloak Admin UI (Clients "
        f"-> Import client), enter the client secrets (Clients -> <client> -> Credentials) "
        f"in {config_dir / 'addons' / name / '.env'} ({keys}) and run "
        f"'papaia-ctl addon start {name}' again."
    )


def route_class_findings(config_dir: Path, name: str, manifest: dict
                         ) -> tuple[list[dict], list[str], list[str]]:
    """The model needs of add-on `name` set against the classes of the routes in the route
    file (ADR 0031): needs above their route, aliases without a route, aliases without a
    declared class. Raises ModelGatewayError for a malformed need and ModelRoutesError
    for route data that cannot be read."""
    aliases = model_gateway.module_aliases(manifest)
    if not aliases:
        return [], [], []
    classes = model_gateway.module_need_classes(manifest)
    routes = model_routes.read_route_file(config_dir)
    return model_routes.above_route(classes, aliases, routes)


def report_route_classes(config_dir: Path, name: str, manifest: dict, *,
                         kind: str = "addon") -> None:
    """Warn about the model needs of a started module (an add-on, or a core module with
    kind="core module") that the gateway will judge above their route. The key is made all
    the same: the module may filter its content itself, and the gateway refuses each
    request above the route."""
    if not model_routes.gateway_on(config_dir):
        return
    who = f"{kind} '{name}'"
    try:
        above, missing, undeclared = route_class_findings(config_dir, name, manifest)
    except (model_gateway.ModelGatewayError, model_routes.ModelRoutesError) as exc:
        print(f"WARNING: {who}: the data classes of its model routes are unknown: "
              f"{exc}", file=sys.stderr)
        return
    for item in above:
        print(
            f"WARNING: {who}: its model need {item['alias']} declares max_class "
            f"{item['need_class']}, above the class of the route ({item['route_class']}); "
            f"the gateway refuses its requests above {item['route_class']} "
            "(docs/model-gateway.md)",
            file=sys.stderr,
        )
    for alias in missing:
        print(f"WARNING: {who}: its model need {alias} has no route in the gateway",
              file=sys.stderr)
    for alias in undeclared:
        print(
            f"WARNING: {who}: its model need {alias} declares no max_class; the "
            "gateway judges its requests without a class header as the highest class",
            file=sys.stderr,
        )


def report_core_route_classes(config_dir: Path, repo_root: Path) -> None:
    """The same warning for the core modules of a profile that is on (the workplace). A
    module that names a class per request is judged by the class its settings make a
    request name (model_gateway.core_module_judged), and the warning names the settings.
    A route below an optional need is no fault of the installation: it gets a note."""
    if not model_routes.gateway_on(config_dir):
        return
    for module in model_gateway.active_core_modules(config_dir):
        try:
            manifest = model_gateway.core_manifest_for(config_dir, Path(repo_root), module,
                                                       judged=True)
            aliases, classes, settings = model_gateway.core_module_judged(
                config_dir, repo_root, module
            )
        except model_gateway.ModelGatewayError as exc:
            print(f"WARNING: core module '{module}': its model needs are unknown: {exc}",
                  file=sys.stderr)
            continue
        if not settings:
            report_route_classes(config_dir, module, manifest, kind="core module")
            continue
        try:
            routes = model_routes.read_route_file(config_dir)
        except model_routes.ModelRoutesError as exc:
            print(f"WARNING: core module '{module}': the data classes of its model routes "
                  f"are unknown: {exc}", file=sys.stderr)
            continue
        above, missing, _undeclared = model_routes.above_route(classes, aliases, routes)
        named = ", ".join(f"{var}={value}" for var, value in sorted(settings.items()))
        env_file = Path(model_gateway.CORE_MODULES[module][2]) / ".env"
        for item in above:
            if item["alias"] == model_gateway.optional_alias(module):
                print(
                    f"NOTE: core module '{module}': files are searched by words only: the "
                    f"route of {item['alias']} ({item['route_class']}) is below the class their "
                    f"text would be sent with ({item['need_class']}, the higher of the classes "
                    "of files and of typed text), so no file is sent to it. Nothing has to be "
                    "done; give the route that class only for a model that may receive such "
                    "data (docs/model-gateway.md)",
                    file=sys.stderr,
                )
                continue
            print(
                f"WARNING: core module '{module}': its requests of {item['alias']} name up "
                f"to {item['need_class']} ({named} in {env_file}), above the class of the "
                f"route ({item['route_class']}); the gateway refuses them until the route "
                f"takes that class or the settings are lowered to {item['route_class']} "
                "(docs/model-gateway.md)",
                file=sys.stderr,
            )
        for alias in missing:
            print(f"WARNING: core module '{module}': its model need {alias} has no route in "
                  "the gateway", file=sys.stderr)


def _ensure_model_key(config_dir: Path, repo_root: Path, name: str, manifest: dict) -> int:
    """The module key of an add-on that declares model needs, in its bundle .env before
    the .env is materialized (docs/model-gateway.md). Returns 0, or 2 to stop the start.
    A LiteLLM that does not run yet is no reason to stop: `start` makes the key after `up`
    and starts the add-on again."""
    try:
        aliases = model_gateway.module_aliases(manifest)
        if not aliases and model_gateway._current_key(config_dir, name) is None:
            return 0
        need_classes = model_gateway.module_need_classes(manifest)
        admin = model_gateway.issuer_for(config_dir)
        outcome = model_gateway.ensure_module_key(
            config_dir, repo_root, name, aliases, admin,
            correlation=model_gateway.new_correlation(), need_classes=need_classes,
        )
    except model_gateway.ModelGatewayError as exc:
        print(f"ERROR: addon '{name}': model key: {exc}", file=sys.stderr)
        return 2
    if outcome == "unavailable":
        print(
            f"WARNING: LiteLLM does not answer; addon '{name}' starts without its model key. "
            "'papaia-ctl start' makes it once LiteLLM runs.",
            file=sys.stderr,
        )
    elif outcome != "unchanged":
        print(f"Model key of addon '{name}': {outcome}")
    if not agentgateway.refresh(config_dir, repo_root) and admin is None and outcome != "unchanged":
        # Nothing but agentgateway's configuration makes a key count.
        print(f"ERROR: addon '{name}': agentgateway does not have its model key as it is now",
              file=sys.stderr)
        return 2
    return 0


def _revoke_model_key(config_dir: Path, repo_root: Path, name: str, entry: dict) -> int:
    """Revoke the module key of an add-on being uninstalled. Returns 0, or 2 to stop."""
    manifest, _ = deployment.load_addon_manifest(deployment.resolve_addon_path(entry, repo_root))
    try:
        needs = bool(manifest) and bool(model_gateway.module_aliases(manifest))
    except model_gateway.ModelGatewayError:
        needs = True  # a key may have been made before the manifest changed
    if not needs and model_gateway._current_key(config_dir, name) is None:
        return 0
    try:
        admin = model_gateway.issuer_for(config_dir)
        outcome = model_gateway.revoke_module_key(
            config_dir,
            repo_root,
            name,
            admin,
            reason="addon_uninstall",
            correlation=model_gateway.new_correlation(),
        )
    except model_gateway.ModelGatewayError as exc:
        print(f"ERROR: addon '{name}': its model key cannot be revoked: {exc}", file=sys.stderr)
        return 2
    if outcome == "pending":
        print(
            f"WARNING: LiteLLM does not answer; the model key of '{name}' is journaled as "
            "revoked and is deleted at the next 'papaia-ctl start'.",
            file=sys.stderr,
        )
    elif outcome == "revoked":
        print(f"Model key of addon '{name}' revoked")
    if not agentgateway.refresh(config_dir, repo_root) and admin is None:
        print(f"ERROR: addon '{name}': agentgateway may still accept its model key; run "
              "'papaia-ctl start' once the cause above is fixed", file=sys.stderr)
        return 2
    return 0


def evaluate_active_addons(
    deployed: dict, repo_root: Path, core: compat.CoreTarget, *, config_dir: Path | None = None
) -> list[compat.CompatResult]:
    """Evaluate every active addon of `deployed` against `core`.

    Shared by `addon check` and `doctor`, so the two cannot disagree about what
    a verdict is. An addon whose manifest cannot be loaded is an ERROR result,
    not an exception."""
    profiles = (deployed.get("core") or {}).get("profiles")
    person_policies = config_dir is None or _person_policies(config_dir)
    results: list[compat.CompatResult] = []
    for addon in deployment.active_addons(deployed):
        name = addon.get("name", "?")
        addon_path = deployment.resolve_addon_path(addon, repo_root)
        manifest, manifest_error = deployment.load_addon_manifest(addon_path)
        if manifest is None:
            results.append(compat.CompatResult(name, compat.STATUS_ERROR, reason=manifest_error))
            continue
        result = compat.evaluate_addon(
            name, manifest, core, active_profiles=profiles, addon_path=addon_path,
            person_policies=person_policies,
        )
        result = _with_required_addons(result, name, manifest, deployed, repo_root)
        if result.status != compat.STATUS_ERROR:
            # A placement problem outranks a compatible verdict: it cannot be forced.
            result = placement_result(name, manifest, deployed, repo_root) or result
        results.append(result)
    return results


def _with_left_out_presets(
    results: list[compat.CompatResult], config_dir: Path, repo_root: Path
) -> list[compat.CompatResult]:
    """Name, per add-on, the workplace presets the render leaves out. A warning: the
    add-on runs without them."""
    _, faults = work_presets.collect(config_dir, repo_root)
    return [
        replace(
            result,
            warnings=(
                *result.warnings,
                *(f"preset left out: {f.message}" for f in faults if f.addon == result.name),
            ),
        )
        for result in results
    ]


def cmd_addon_check(args: argparse.Namespace) -> int:
    """Evaluate every active addon against a core and report the verdict
    before anything changes.

    The core defaults to this checkout. `--target-core=PATH` points at an
    update candidate (git worktree, unpacked tarball) and reads VERSION,
    ADDON_API, and the compose services from there -- a service rename in
    the target is detected before the switch. `--target-version` /
    `--target-addon-api` are manual fallbacks when no candidate checkout is
    at hand; each evaluates only the axis it actually knows about.

    When the core ships a suite matrix (compat/suite.yaml), every add-on the
    matrix names must have a version of the core's suite or the one before it."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)

    deployed = deployment.load(config_dir)
    if not deployed:
        print("ERROR: deployment.yaml not found. Run 'papaia-ctl setup' first.", file=sys.stderr)
        return 2

    core_label = "CORE"
    try:
        if args.target_core:
            target_root = Path(args.target_core)
            if not target_root.is_dir():
                print(f"ERROR: --target-core path not found: {target_root}", file=sys.stderr)
                return 2
            core = compat.resolve_core_target(target_root)
            core_label = "CORE(target)"
        elif args.target_version or args.target_addon_api is not None:
            window = None
            if args.target_addon_api is not None:
                # Without an explicit min the window is assumed closed at the
                # target generation -- pessimistic (may block, never passes a
                # break through).
                minimum = (
                    args.target_min_addon_api
                    if args.target_min_addon_api is not None
                    else args.target_addon_api
                )
                if minimum > args.target_addon_api:
                    print(
                        "ERROR: --target-min-addon-api must be <= --target-addon-api",
                        file=sys.stderr,
                    )
                    return 2
                window = (minimum, args.target_addon_api)
            core = compat.CoreTarget(platform_version=args.target_version, addon_api=window)
            core_label = "CORE(target)"
        else:
            core = compat.resolve_core_target(repo_root)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    results = evaluate_active_addons(deployed, repo_root, core, config_dir=config_dir)
    if core_label == "CORE":
        results = _with_left_out_presets(results, config_dir, repo_root)

    # The suite matrix of the core being judged: a candidate brings its own.
    try:
        matrix = suite.load_matrix(Path(args.target_core) if args.target_core else repo_root)
    except suite.SuiteError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if matrix is not None:
        versions = active_addon_versions(deployed, repo_root)
        results = [
            suite.evaluate_matrix(r, versions.get(r.name), matrix, core.platform_version)
            for r in results
        ]

    mode = compat.resolve_mode(deployed)
    exit_code = compat.gate(results, mode=mode, force=args.force)
    if any(r.axis == PLACEMENT_AXIS for r in results):
        # Not a policy call: no --force or warn mode makes a network span two nodes.
        exit_code = 2
    if args.json:
        # Emitted even on exit 2 so fleet tooling can read `reason`.
        print(compat.to_json(results))
    elif results:
        print(compat.format_table(results, core_label=core_label))
    else:
        print("No active addons.")
    if not args.json and exit_code == 0:
        degraded = [r for r in results if r.status == compat.STATUS_INCOMPATIBLE]
        if degraded:
            cause = "--force" if args.force else "warn mode"
            print(
                f"WARNING: incompatibilities degraded to warnings ({cause}).",
                file=sys.stderr,
            )
    return exit_code


def cmd_addon_components(args: argparse.Namespace) -> int:
    """List the software each registered addon bundles, with its version.

    Read-only. An addon's own `version` counts changes to the bundle; the
    `components` of its manifest say what runs inside it, and the addon's `.env`
    in the config bundle can pin another tag than the catalog's, which is shown
    as an override."""
    config_dir = Path(args.config_dir)
    deployed = deployment.load(config_dir)
    if not deployed:
        print("ERROR: deployment.yaml not found. Run 'papaia-ctl setup' first.", file=sys.stderr)
        return 2
    only = args.name
    if only is not None and not any(a.get("name") == only for a in deployed.get("addons") or []):
        print(f"ERROR: addon '{only}' is not registered.", file=sys.stderr)
        return 2
    found = components.collect(deployed, config_dir, Path(args.repo_root), only)
    if args.json:
        print(components.to_json(found))
    elif found:
        print(components.format_text(found))
    else:
        print("No addons registered.")
    return 0


def _compat_json(result: compat.CompatResult) -> dict:
    return {
        "status": result.status,
        "axis": result.axis,
        "requirement": result.requirement,
        "core_value": result.core_value,
        "reason": result.reason,
        "warnings": list(result.warnings),
    }


def _upgrade_candidate(args: argparse.Namespace) -> tuple[dict, addon_upgrade.Candidate] | None:
    """The deployment and the candidate version for `addon upgrade`, or None
    after printing why the request cannot be met. The digest of the files the gate showed is
    in `args.files_digest` afterwards, empty where it had none to show."""
    deployed = deployment.load(Path(args.config_dir))
    if not deployed:
        print("ERROR: deployment.yaml not found. Run 'papaia-ctl setup' first.", file=sys.stderr)
        return None
    try:
        candidate = addon_upgrade.prepare(
            deployed, Path(args.repo_root), args.name, Path(args.path)
        )
    except addon_upgrade.UpgradeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None
    shown: dict[str, str] = {}
    if _gate_refuses(args.name, candidate.new_path, Path(args.repo_root), _anchored(args),
                     Path(args.config_dir), getattr(args, "correlation_id", None),
                     accepted=getattr(args, "accept_files", False),
                     withheld_ok=getattr(args, "withheld_ok", False), shown=shown,
                     expected=getattr(args, "files_shown", None)):
        return None
    args.files_digest = shown.get(args.name, "")
    if _declaration_refuses(args.name, candidate.new_path, candidate.new_manifest, deployed,
                            Path(args.repo_root), Path(args.config_dir)):
        return None
    if _widgets_refuse(args.name, candidate.new_path):
        return None
    if _presets_refuse(
        Path(args.config_dir), Path(args.repo_root), deployed, args.name, candidate.new_path,
        candidate.new_manifest,
    ):
        return None
    if _operator_hosts_refuse(Path(args.config_dir), args.name, candidate.new_manifest):
        return None
    return deployed, candidate


def cmd_addon_upgrade_plan(args: argparse.Namespace) -> int:
    return _with_names(args, _addon_upgrade_plan)


def _upgrade_command(args: argparse.Namespace) -> str:
    return f"papaia-ctl addon upgrade {args.name} --path={args.path}"


def _addon_upgrade_plan(args: argparse.Namespace, held: contextlib.ExitStack) -> int:
    """Check an upgrade and print what it would change. Changes nothing.

    With `--answers-out` this is also the first half of a real upgrade: the
    values the plan needs come from `--answers-file` or, on a terminal, from a
    prompt, and are written (mode 0600) to that file for the apply step. Either
    way a request that cannot be met ends here with status 2, before anything
    on disk is touched."""
    if args.json and args.answers_out:
        print("ERROR: --json only goes with --dry-run.", file=sys.stderr)
        return 2
    found = _upgrade_candidate(args)
    if found is None:
        return 2
    deployed, candidate = found

    result, exit_code = _evaluate_gate(
        args.name,
        candidate.new_manifest,
        deployed,
        Path(args.repo_root),
        force=args.force,
        dependents=True,
        addon_path=candidate.new_path,
        person_policies=_person_policies(Path(args.config_dir)),
    )
    plan = addon_upgrade.build_plan(candidate, Path(args.config_dir))
    plan["compat"] = _compat_json(result)
    # The image check of the new version, which bash ran before this step (a dry run
    # only; the real run stops at a refusal before the plan is applied).
    images_status = getattr(args, "images", None)
    if images_status:
        plan["images"] = {"status": images_status}
    images_refused = images_status == addon_upgrade.IMAGES_REFUSED
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    folders, data_refusal = _data_refusal(
        args.name, candidate.current_path, candidate.new_path, config_dir, repo_root,
        "addon upgrade",
    )
    data_warnings = addon_data.warnings(
        args.name,
        candidate.entry,
        candidate.current_path,
        candidate.previous_path,
        config_dir,
        blocked=folders,
    )
    plan["data"] = {
        "blocking": [folder.to_json() for folder in folders],
        "message": data_refusal,
        "warnings": data_warnings,
    }
    names = addon_names.review(
        config_dir, repo_root, args.name, candidate.new_path, candidate.new_manifest,
        current_path=candidate.current_path,
    )  # fmt: skip
    plan["names"] = addon_names.summary(names)
    # Only where there are some, so a plan without them reads as before.
    if gone := addon_dropped_roles.plan_roles(
        config_dir, repo_root, args.name, candidate.new_manifest
    ):
        plan["roles_dropped"] = gone
    refusals = [*names.refusals, *names.export_refusals]
    plan["blocked"] = bool(exit_code) or images_refused or bool(folders) or bool(refusals)
    # Printed even when the gate refuses, so fleet tooling can read `reason`.
    print(json.dumps(plan, indent=2) if args.json else addon_upgrade.format_plan(plan))
    if names.required and not args.json and not args.answers_out:
        print(addon_names.describe(names))
    # A caller that merges stderr into stdout must get the document in one piece.
    sys.stdout.flush()
    _report_compat_result(result, fatal=bool(exit_code), force=args.force)
    for warning in [*data_warnings, *plan["image_pins"]["warnings"]]:
        print(f"WARNING: {warning}", file=sys.stderr)
    if data_refusal:
        print(f"ERROR: {data_refusal}", file=sys.stderr)
    _names_refused(args.name, refusals)
    if plan["blocked"]:
        return 2

    if args.answers_out:
        # Before the restore point and the first change; bash hands the hash to the apply.
        confirmation = addon_names.confirm(
            names, getattr(args, "accept_names", None), command=_upgrade_command(args),
            interactive=_interactive(),
        )  # fmt: skip
        if getattr(args, "names_out", None):
            Path(args.names_out).write_text(confirmation or "", encoding="utf-8")
        if getattr(args, "files_out", None):
            Path(args.files_out).write_text(args.files_digest, encoding="utf-8")
        try:
            given = addon_upgrade.read_answers(Path(args.answers_file)) if args.answers_file else {}
            answers = addon_upgrade.collect_answers(plan, given, interactive=sys.stdin.isatty())
        except addon_upgrade.UpgradeError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        addon_upgrade.write_answers(Path(args.answers_out), answers)
    return 0


def _print_upgrade_followups(
    plan: dict,
    new_manifest: dict,
    bundle_env_path: Path,
    *,
    clients_synced: bool,
    chat_on: bool = True,
    elsewhere: tuple[str, str] | None = None,
) -> None:
    """What the operator still has to do by hand after the new version is in place.
    `clients_synced` is False when the managed clients could not be created or aligned
    during the upgrade (Keycloak not reachable). `elsewhere` (topology.off_keycloak_node):
    the add-on runs on another node than Keycloak, where `keycloak-role-sync` does not
    reach its clients, so what it did not create is imported by hand. While the chat is
    off (`chat_on` False, addon_api 21) new mappers on its client are named for the day it
    is switched on."""
    steps: list[str] = []
    keycloak = plan["manifest"]["keycloak"]
    entries = keycloak_role_sync.managed_clients(new_manifest)
    managed = {c["path"] for c in entries}
    # Generated by the upgrade (fill_client_secrets), not copied from the Admin UI.
    generated = {c["secret_env"] for c in entries}
    by_hand = elsewhere is not None and not clients_synced
    if by_hand:
        # Created by no one: the manual import every other client has.
        managed, generated = set(), set()
    for client in keycloak["clients_added"]:
        # A client named under `client_secrets` is created by the sync.
        if client not in managed:
            steps.append(f"Import the Keycloak client {client} (Keycloak Admin UI -> Clients).")
    if entries and not clients_synced:
        if elsewhere:
            node, keycloak_node = elsewhere
            steps.append(
                f"The Keycloak clients {', '.join(sorted(c['path'] for c in entries))} are not "
                f"created for this add-on: it runs on node '{node}', Keycloak on node "
                f"'{keycloak_node}', and 'papaia-ctl start' and 'papaia-ctl "
                "keycloak-role-sync' reach the add-ons on Keycloak's node only. Import or "
                "adjust them in the Keycloak Admin UI."
            )
        else:
            steps.append(
                "Run 'papaia-ctl keycloak-role-sync' once Keycloak is up, so the Keycloak "
                f"clients {', '.join(sorted(managed))} are in place ('papaia-ctl start' does "
                "it too)."
            )
    for client, paths in keycloak["mappers_added"].items():
        if client == chat_servers.LIBRECHAT_CLIENT and not chat_on:
            steps.append(
                f"LibreChat is off: when it is switched on, add the protocol mappers"
                f" {', '.join(paths)} to the client '{client}'."
            )
            continue
        steps.append(f"Add the protocol mappers {', '.join(paths)} to the client '{client}'.")
    hints = new_manifest.get("env_replace_secrets") or {}
    for item in plan["env"]["new"]:
        if item["class"] == addon_upgrade.KEY_REPLACE_SECRET and item["key"] not in generated:
            hint = (hints.get(item["key"]) or {}).get("hint")
            suffix = f" ({hint})." if hint else "."
            steps.append(f"Set {item['key']} in {bundle_env_path}{suffix}")
    if by_hand:
        # An imported client has its own secret, whatever class its key has in the plan
        # (a generated value is not the one the client holds).
        listed = {
            item["key"] for item in plan["env"]["new"]
            if item["class"] == addon_upgrade.KEY_REPLACE_SECRET
        }
        for entry in entries:
            if entry["path"] in keycloak["clients_added"] and entry["secret_env"] not in listed:
                steps.append(
                    f"Enter the secret of the imported client {entry['path']} in "
                    f"{bundle_env_path} as {entry['secret_env']}."
                )
    # A note the new version adds (`install_notes`): what `addon install` would have listed
    # for it. A plan of an earlier shape has none.
    for note in plan["manifest"].get("install_notes_added") or []:
        steps.append(note.replace("\n", "\n    "))
    if steps:
        print("\nStill to do by hand for this version:")
        for step in steps:
            print(f"  - {step}")


def _bundle_env_text(config_dir: Path, name: str) -> str | None:
    path = config_dir / "addons" / name / ".env"
    return path.read_text(encoding="utf-8") if path.is_file() else None


def _moved_image_pins(
    entry: dict | None, new_path: Path, config_dir: Path, repo_root: Path
) -> addon_image_pins.Pins:
    """What registering `new_path` does to the images the `.env` of the add-on `entry`
    names; nothing for one that is not registered."""
    if entry is None:
        return addon_image_pins.Pins()
    return addon_image_pins.plan(
        deployment.resolve_addon_path(entry, repo_root), new_path,
        common.parse_env_file(config_dir / "addons" / entry["name"] / ".env"),
        addon_upgrade.previous_path(entry, repo_root),
    )


def _put_bundle_env_back(config_dir: Path, name: str, text: str | None) -> None:
    """After a refusal that leaves the registration as it was: the bundle `.env` as it was,
    too. With the image values of the other version the registered one would start that
    version's images."""
    if text is not None:
        common.write_env_text(config_dir / "addons" / name / ".env", text)


def _print_image_pins(pins: addon_image_pins.Pins) -> None:
    for line in addon_image_pins.describe(pins.changes):
        print(f"Image in the .env: {line}")


def cmd_addon_upgrade_apply(args: argparse.Namespace) -> int:
    """Move the registration to the new version. Docker is bash's part: it has
    taken the restore point before this and recreates the containers after."""
    return _with_names(args, _addon_upgrade_apply)


def _addon_upgrade_apply(args: argparse.Namespace, held: contextlib.ExitStack) -> int:
    found = _upgrade_candidate(args)
    if found is None:
        return 2
    deployed, candidate = found
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    name = args.name

    if _compat_gate_addon(
        name, candidate.new_manifest, deployed, repo_root, force=args.force, dependents=True,
        addon_path=candidate.new_path, person_policies=_person_policies(config_dir),
    ):
        return 2
    # Once more, as the gate: a restore point was taken in between.
    _, refusal = _data_refusal(
        name, candidate.current_path, candidate.new_path, config_dir, repo_root, "addon upgrade"
    )
    if refusal:
        print(f"ERROR: {refusal}", file=sys.stderr)
        return 2
    plan = addon_upgrade.build_plan(candidate, config_dir)
    try:
        given = addon_upgrade.read_answers(Path(args.answers_file)) if args.answers_file else {}
        answers = addon_upgrade.collect_answers(plan, given, interactive=False)
    except addon_upgrade.UpgradeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    # The names once more, as computed right before the switch.
    names = addon_names.review(
        config_dir, repo_root, name, candidate.new_path, candidate.new_manifest,
        current_path=candidate.current_path,
    )  # fmt: skip
    if _names_refused(name, [*names.refusals, *names.export_refusals]):
        return 2
    confirmation = addon_names.confirm(
        names, getattr(args, "accept_names", None), command=_upgrade_command(args),
        interactive=False,
    )  # fmt: skip
    writer = held.enter_context(addon_names.writing(
        config_dir, required=names.offer.restricted or confirmation is not None,
        offer=names.offer,
    ))  # fmt: skip
    kept = addon_names.snapshot(names.records, name)

    env_before = _bundle_env_text(config_dir, name)
    addon_upgrade.apply_upgrade(
        candidate, plan, answers, config_dir=config_dir, restore_point=args.restore_point
    )
    if _catalog_refuses(config_dir, repo_root, deployed, name):
        _put_bundle_env_back(config_dir, name, env_before)
        return 2
    previous = candidate.entry.get("previous")
    if isinstance(previous, dict) and not plan["in_place"] and kept is not None:
        # What an automatic way back puts in place again; a retry keeps the first one.
        previous["names"] = kept
    with _names_undo(config_dir, name, env_before):
        if confirmation is not None or names.offer.restricted:
            addon_names.check_again(
                config_dir, repo_root, names, candidate.new_path,
                current_path=candidate.current_path,
            )  # fmt: skip
        _precheck_grants(config_dir, names)
        made = _record_names_and_grants(
            config_dir, repo_root, names, confirmation, writer, "upgrade"
        )
    if made and isinstance(previous, dict) and not plan["in_place"]:
        # What an automatic way back takes back again; a retry keeps the first one.
        previous.setdefault("grants", made)
    deployment.save(config_dir, deployed)
    held.close()
    # The switch itself, before anything that may still fail after it: the configuration
    # now belongs to the new version, whatever happens to the containers.
    detail = {
        "addon": name,
        "from": plan["current"]["version"],
        "to": plan["candidate"]["version"],
        "outcome": "switched",
        "in_place": plan["in_place"],
    }
    if args.restore_point:
        detail["restore_point"] = args.restore_point
    _audit_addon_upgrade(config_dir, detail, getattr(args, "correlation_id", None))
    confirmed = _confirm_files(args, candidate.new_path, "addon-upgrade", args.files_digest)
    _render_integration(config_dir, repo_root)
    if not confirmed:
        return 2

    # Managed clients: their secrets were filled in by apply_upgrade before the .env was
    # materialized; the clients follow now, so a running add-on that bash recreates next
    # signs in with the same secret.
    clients_synced = True
    if keycloak_role_sync.managed_clients(candidate.new_manifest):
        tree = envtree.load_config_dir_tree(config_dir, repo_root)
        clients_synced = _sync_addon_clients(
            tree, config_dir, repo_root, {name}
        )
    _print_upgrade_followups(
        plan,
        candidate.new_manifest,
        config_dir / "addons" / name / ".env",
        clients_synced=clients_synced,
        chat_on=chat_servers.chat_on(common.parse_env_file(config_dir / ".env")),
        elsewhere=topology.off_keycloak_node(deployed, name),
    )
    print(
        f"Addon upgraded: {name} {plan['current']['version'] or 'unknown'}"
        f" -> {plan['candidate']['version'] or 'unknown'}"
    )
    return 0


def _audit_addon_upgrade(config_dir: Path, detail: dict, correlation: str | None) -> None:
    """One `addon_upgrade` row in the host's audit journal. A journal that cannot be
    written is reported and does not undo what was done."""
    result, error_code = addon_upgrade.OUTCOMES[detail["outcome"]]
    try:
        row = images._row("addon-upgrade", "addon_upgrade", detail, correlation)
        row["result"], row["error_code"] = result, error_code
        images.append_audit(config_dir, row)
    except (images.ImageError, OSError) as exc:
        print(f"WARNING: the audit row of the add-on upgrade was not written: {exc}",
              file=sys.stderr)


def cmd_addon_upgrade_record(args: argparse.Namespace) -> int:
    """Record the outcome of `addon upgrade` in the audit journal (event `addon_upgrade`):
    `images-refused` (stopped before anything changed), `completed` (which also ends the
    entry's pending state), `rolled-back` (the image check refused after the switch and the
    entry went back) or `recreate-failed`. Exit 2 when the add-on is not registered."""
    config_dir = Path(args.config_dir)
    deployed = deployment.load(config_dir)
    entry = next((a for a in (deployed or {}).get("addons") or []
                  if a.get("name") == args.name), None)
    if entry is None:
        print(f"ERROR: addon '{args.name}' is not registered.", file=sys.stderr)
        return 2
    new_manifest, _ = deployment.load_addon_manifest(Path(args.path))
    registered, _ = deployment.load_addon_manifest(
        deployment.resolve_addon_path(entry, Path(args.repo_root)))
    detail = addon_upgrade.audit_detail(
        entry, new_manifest, args.outcome,
        registered_version=addon_upgrade.manifest_version(registered or {}))
    _audit_addon_upgrade(config_dir, detail, args.correlation_id)
    if args.outcome == "completed" and entry.pop(addon_upgrade.PENDING_KEY, None) is not None:
        deployment.save(config_dir, deployed)
    return 0


def _rollback_target(args: argparse.Namespace) -> tuple[dict, dict, Path, dict] | None:
    """The deployment, the entry and what it would go back to, or None after
    printing why it cannot."""
    repo_root = Path(args.repo_root)
    deployed = deployment.load(Path(args.config_dir))
    if not deployed:
        print("ERROR: deployment.yaml not found. Run 'papaia-ctl setup' first.", file=sys.stderr)
        return None
    try:
        entry, target, manifest = addon_upgrade.rollback_target(deployed, repo_root, args.name)
    except addon_upgrade.UpgradeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None
    # An upgrade that failed goes back to the version it found, withheld or not.
    if _gate_refuses(args.name, target, repo_root, _anchored(args), Path(args.config_dir),
                     getattr(args, "correlation_id", None),
                     returning=getattr(args, "automatic", False)):
        return None
    if _compat_gate_addon(
        args.name, manifest, deployed, repo_root, force=args.force, dependents=True,
        addon_path=target, person_policies=_person_policies(Path(args.config_dir)),
    ):
        return None
    # An upgrade that failed goes back to the version its containers still run, whatever the
    # operator hosts file lists (_addon_rollback_apply then leaves the render out).
    if not getattr(args, "automatic", False) and _operator_hosts_refuse(
        Path(args.config_dir), args.name, manifest
    ):
        return None
    return deployed, entry, target, manifest


def _rollback_names(
    args: argparse.Namespace, entry: dict, target: Path, manifest: dict
) -> addon_names.Review:
    """What going back to `target` means for the names. Raises for a refusal; an export of
    the old version the sync would leave out does not close the way back."""
    repo_root = Path(args.repo_root)
    names = addon_names.review(
        Path(args.config_dir), repo_root, args.name, target, manifest,
        current_path=deployment.resolve_addon_path(entry, repo_root), way_back=True,
    )  # fmt: skip
    for refusal in names.export_refusals:
        print(f"WARNING: addon '{args.name}': {refusal}", file=sys.stderr)
    if names.refusals:
        raise addon_names.NamesError("; ".join(names.refusals))
    return names


def cmd_addon_way_back(args: argparse.Namespace) -> int:
    """After a failed recreate: 10, and why, where the names refuse `addon rollback` to the
    version before (ADR 0049); 0 otherwise, also when that cannot be told."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    try:
        entry, target, manifest = addon_upgrade.rollback_target(
            deployment.load(config_dir) or {}, repo_root, args.name
        )
        names = addon_names.review(
            config_dir, repo_root, args.name, target, manifest,
            current_path=deployment.resolve_addon_path(entry, repo_root), way_back=True,
        )  # fmt: skip
    except (addon_upgrade.UpgradeError, addon_names.NamesError):
        return 0
    for refusal in names.refusals:
        print(f"ERROR: addon '{args.name}': {refusal}", file=sys.stderr)
    return 10 if names.refusals else 0


def cmd_addon_rollback_plan(args: argparse.Namespace) -> int:
    """Check a rollback and print what bash needs to carry it out, one
    `KEY<TAB>value` line each. Changes nothing."""
    return _with_names(args, _addon_rollback_plan)


def _addon_rollback_plan(args: argparse.Namespace, held: contextlib.ExitStack) -> int:
    found = _rollback_target(args)
    if found is None:
        return 2
    _, entry, target, manifest = found
    current_path = deployment.resolve_addon_path(entry, Path(args.repo_root))
    current, _ = deployment.load_addon_manifest(current_path)
    # A way back must stay open while the newer version does not work, so this only warns.
    # The folders stay where they are; nothing is registered there afterwards.
    left = addon_data.left_behind(args.name, current_path, target, Path(args.config_dir))
    if left:
        print(f"WARNING: {addon_data.rollback_warning(args.name, left)}", file=sys.stderr)
    env_file = Path(args.config_dir) / "addons" / args.name / ".env"
    pins = addon_upgrade.rollback_image_pins(entry, current_path, target, Path(args.config_dir))
    for pin in pins.kept:
        print(f"WARNING: {addon_image_pins.kept_back_warning(pin, env_file)}", file=sys.stderr)
    confirmation = addon_names.confirm(
        _rollback_names(args, entry, target, manifest), getattr(args, "accept_names", None),
        command=f"papaia-ctl addon rollback {args.name}", interactive=_interactive(),
    )  # fmt: skip
    if confirmation:
        print(f"NAMES\t{confirmation}")
    print(f"FROM\t{addon_upgrade.manifest_version(current or {}) or entry.get('version', '')}")
    print(f"TO\t{addon_upgrade.manifest_version(manifest) or ''}")
    print(f"PATH\t{target}")
    print(f"RESTORE_POINT\t{entry['previous'].get('restore_point', '')}")
    return 0


def _record_way_back(
    config_dir: Path, repo_root: Path, name: str, target: Path, manifest: dict,
    kept: dict | None,
) -> None:
    """The record of the version an upgrade takes itself back to: what was confirmed of it
    before, or a new record of it where nothing was. Never stops the way back."""
    try:
        with addon_names.writing(config_dir, required=False) as writer:
            if kept is not None:
                writer.restore(name, kept, "rollback")
            else:
                o = addon_names.offer(config_dir, repo_root, name, target, manifest)
                writer.record(o, None, "rollback")
    except addon_names.NamesError as exc:
        print(f"WARNING: addon '{name}': {exc}", file=sys.stderr)


def cmd_addon_rollback_apply(args: argparse.Namespace) -> int:
    return _with_names(args, _addon_rollback_apply)


def _addon_rollback_apply(args: argparse.Namespace, held: contextlib.ExitStack) -> int:
    found = _rollback_target(args)
    if found is None:
        return 2
    deployed, entry, target, manifest = found
    config_dir = Path(args.config_dir)
    old_version = entry.get("version") or "unknown"

    repo_root = Path(args.repo_root)
    pins = addon_upgrade.rollback_image_pins(
        entry, deployment.resolve_addon_path(entry, repo_root), target, config_dir
    )
    # --automatic: the upgrade takes its own switch back to the version that was in place,
    # which asks for no new confirmation and puts back what was recorded of it.
    automatic = getattr(args, "automatic", False)
    kept = (entry.get("previous") or {}).get("names") if automatic else None
    made = (entry.get("previous") or {}).get("grants") if automatic else None
    names = confirmation = writer = None
    if not automatic:
        names = _rollback_names(args, entry, target, manifest)
        confirmation = addon_names.confirm(
            names, getattr(args, "accept_names", None),
            command=f"papaia-ctl addon rollback {args.name}", interactive=False,
        )  # fmt: skip
        writer = held.enter_context(addon_names.writing(
            config_dir, required=names.offer.restricted or confirmation is not None,
            offer=names.offer,
        ))  # fmt: skip

    env_before = _bundle_env_text(config_dir, args.name)
    registered_at = deployment.resolve_addon_path(entry, repo_root)
    addon_upgrade.apply_rollback(entry, target, manifest, config_dir=config_dir, pins=pins)
    if _catalog_refuses(config_dir, repo_root, deployed, args.name):
        _put_bundle_env_back(config_dir, args.name, env_before)
        return 2
    if names is not None:
        with _names_undo(config_dir, args.name, env_before):
            if confirmation is not None or names.offer.restricted:
                addon_names.check_again(
                    config_dir, repo_root, names, target, current_path=registered_at,
                    way_back=True,
                )  # fmt: skip
            _precheck_grants(config_dir, names)
            _record_names_and_grants(
                config_dir, repo_root, names, confirmation, writer, "rollback"
            )
    else:
        _record_way_back(config_dir, repo_root, args.name, target, manifest, kept)
        _undo_grants(config_dir, args.name, made)
    deployment.save(config_dir, deployed)
    # The way back of a failed upgrade to a version whose frames do not take a listed host:
    # the render would stop, so it is left to the start after the file is corrected. The way
    # back itself is done; failing here would report it as not done.
    unrendered = (
        egress.operator_hosts_refusal(config_dir, args.name, manifest) if automatic else None
    )
    if unrendered is None:
        _render_integration(config_dir, repo_root)
    else:
        print(f"WARNING: addon '{args.name}': {unrendered}.", file=sys.stderr)
        print("The configuration was not rendered again; correct the file, then run"
              " 'papaia-ctl start'.", file=sys.stderr)
    _print_image_pins(pins)
    print(f"Addon rolled back: {args.name} {old_version} -> {entry.get('version') or 'unknown'}")
    return 0


def _list_row(entry: dict, deployed: dict, config_dir: Path, repo_root: Path) -> dict:
    name = entry["name"]
    path = deployment.resolve_addon_path(entry, repo_root)
    manifest, error = deployment.load_addon_manifest(path)
    row: dict = {
        "name": name,
        "active": bool(entry.get("active")),
        "path": str(path),
        "version": addon_upgrade.manifest_version(manifest or {}) or entry.get("version"),
        "error": error,
        "components": [],
        "compat": None,
        "previous": None,
    }
    if manifest is not None:
        bundle_env = common.parse_env_file(config_dir / "addons" / name / ".env")
        row["components"] = components.describe(
            name, manifest, active=row["active"], bundle_env=bundle_env
        )["components"]
        core = compat.resolve_core_target(repo_root)
        profiles = (deployed.get("core") or {}).get("profiles")
        result = compat.evaluate_addon(
            name, manifest, core, active_profiles=profiles, addon_path=path,
            person_policies=_person_policies(config_dir),
        )
        # The same verdict `addon check` gives, `requires.addons` included.
        row["compat"] = _compat_json(
            _with_required_addons(result, name, manifest, deployed, repo_root)
        )
    previous = entry.get("previous")
    if isinstance(previous, dict) and previous.get("path"):
        previous_path = deployment.resolve_addon_path(previous, repo_root)
        row["previous"] = {
            "path": str(previous_path),
            "version": previous.get("version"),
            "restore_point": previous.get("restore_point"),
            "available": previous_path.is_dir(),
        }
    return row


def _format_addon_list(rows: list[dict]) -> str:
    table = [("NAME", "VERSION", "ACTIVE", "COMPAT", "PREVIOUS")]
    for row in rows:
        previous = row["previous"]
        table.append(
            (
                row["name"],
                str(row["version"] or "unknown"),
                "yes" if row["active"] else "no",
                (row["compat"] or {}).get("status") or compat.STATUS_ERROR,
                str(previous["version"] or previous["path"]) if previous else "-",
            )
        )
    widths = [max(len(line[i]) for line in table) for i in range(len(table[0]))]
    return "\n".join(
        "  ".join(cell.ljust(width) for cell, width in zip(line, widths, strict=True)).rstrip()
        for line in table
    )


def cmd_addon_list(args: argparse.Namespace) -> int:
    """Every registered addon: where it lives, which version, what it bundles,
    whether this core accepts it, and the version a rollback would go back to.

    Read-only. The verdict is the one `addon check` would give, also for an
    addon that is not active."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    deployed = deployment.load(config_dir)
    if not deployed:
        print("ERROR: deployment.yaml not found. Run 'papaia-ctl setup' first.", file=sys.stderr)
        return 2
    rows = [
        _list_row(entry, deployed, config_dir, repo_root)
        for entry in deployed.get("addons") or []
        if entry.get("name")
    ]
    if args.json:
        core = compat.resolve_core_target(repo_root)
        document = {
            "schema_version": addon_upgrade.SCHEMA_VERSION,
            "core": {
                "version": core.platform_version,
                "addon_api": list(core.addon_api) if core.addon_api else None,
            },
            "addons": rows,
        }
        print(json.dumps(document, indent=2))
    elif rows:
        print(_format_addon_list(rows))
    else:
        print("No addons registered.")
    return 0


def dependent_addons(
    name: str, deployed: dict, repo_root: Path, *, optional: bool = False
) -> list[str]:
    """The other active addons whose `requires.addons` names `name`: those that need it,
    or with `optional` those that use it optionally and run without it. A manifest that
    cannot be read or parsed counts as requiring nothing."""
    dependents: list[str] = []
    for addon in deployment.active_addons(deployed):
        other = addon.get("name")
        if not other or other == name:
            continue
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, repo_root)
        )
        try:
            required = compat.addon_requirements(manifest or {})
        except ValueError:
            continue
        if any(r.name == name and r.optional == optional for r in required):
            dependents.append(other)
    return dependents


def cmd_addon_action(args: argparse.Namespace) -> int:
    """Resolve `papaia-ctl addon run <addon> <action>` for bash: materialize the
    addon's .env and print the service and its fixed arguments, NUL-separated.
    Exit 2 for an addon that is not active or an undeclared action."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    deployed = deployment.load(config_dir) or {}
    entry = next(
        (a for a in deployed.get("addons") or [] if a.get("name") == args.name), None
    )
    if entry is None or not entry.get("active"):
        print(f"ERROR: addon '{args.name}' is not installed and active.", file=sys.stderr)
        return 2
    addon_path = deployment.resolve_addon_path(entry, repo_root)
    manifest, manifest_error = deployment.load_addon_manifest(addon_path)
    if manifest is None:
        print(f"ERROR: {manifest_error}", file=sys.stderr)
        return 2
    try:
        actions = compat.addon_actions(manifest)
    except ValueError as exc:
        print(f"ERROR: addon '{args.name}': {exc}", file=sys.stderr)
        return 2
    if module_actions.is_reserved(args.action):
        if args.action in module_actions.PERSON_ACTIONS:
            runner = "papaia-ctl person export|erase runs it for one person"
        elif args.action == module_actions.CHECK_ACTION:
            runner = "papaia-ctl person verify-erasures runs it"
        else:
            runner = "only restore runs it, before the add-on starts"
        print(
            f"ERROR: '{args.action}' of addon '{args.name}' is a reserved step: {runner}.",
            file=sys.stderr,
        )
        return 2
    action = actions.get(args.action)
    if action is None:
        declared = ", ".join(sorted(actions)) or "none"
        print(
            f"ERROR: addon '{args.name}' declares no action '{args.action}'."
            f" Declared: {declared}.",
            file=sys.stderr,
        )
        return 2
    addons.materialize_addon_env(config_dir, addon_path, args.name)
    sys.stdout.write("".join(f"{part}\0" for part in [action["service"], *action["args"]]))
    return 0


def cmd_addon_actions(args: argparse.Namespace) -> int:
    """List an addon's declared actions (`addon run <addon>` without an action),
    as text or, with --json, as [{name, service, description}]."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    deployed = deployment.load(config_dir) or {}
    entry = next(
        (a for a in deployed.get("addons") or [] if a.get("name") == args.name), None
    )
    if entry is None:
        print(f"ERROR: addon '{args.name}' is not registered.", file=sys.stderr)
        return 2
    manifest, manifest_error = deployment.load_addon_manifest(
        deployment.resolve_addon_path(entry, repo_root)
    )
    if manifest is None:
        print(f"ERROR: {manifest_error}", file=sys.stderr)
        return 2
    try:
        actions = compat.addon_actions(manifest)
    except ValueError as exc:
        print(f"ERROR: addon '{args.name}': {exc}", file=sys.stderr)
        return 2
    # The restore steps are not maintenance actions: neither a button nor `addon run`.
    actions = {n: a for n, a in actions.items() if not module_actions.is_reserved(n)}
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "name": n,
                        "service": a["service"],
                        "description": a["description"],
                        "destructive": a["destructive"],
                        "on_uninstall": a["on_uninstall"],
                    }
                    for n, a in sorted(actions.items())
                ]
            )
        )
    elif not actions:
        print(f"Addon '{args.name}' declares no actions.")
    else:
        for name, action in sorted(actions.items()):
            print(f"{name:<20} {action['description']}".rstrip())
    return 0


def cmd_addon_uninstall_action(args: argparse.Namespace) -> int:
    """Resolve the clean-up action `addon uninstall --clean-up` runs: materialize the
    addon's .env and print the action's name, service and fixed arguments,
    NUL-separated, or nothing when the addon declares none (`on_uninstall: true`).

    Unlike `addon-action` an inactive addon qualifies: `addon remove` keeps its
    registration and data, and the uninstall is the last chance to run the action.
    `addon remove` also dropped the addon's generated overrides, though, and the
    action needs them to reach the addons it wrote into (`networks.join_addons`)
    and, under external OIDC, to clear the CA variables. They are written again
    for this run, as for an active addon; `addon-uninstall` removes them with the
    addon. An addon whose manifest is gone has nothing left to run; that is a
    warning. Exit 2 for an unregistered addon or a malformed `actions` block."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    deployed = deployment.load(config_dir) or {}
    entry = next(
        (a for a in deployed.get("addons") or [] if a.get("name") == args.name), None
    )
    if entry is None:
        print(f"ERROR: addon '{args.name}' is not registered.", file=sys.stderr)
        return 2
    addon_path = deployment.resolve_addon_path(entry, repo_root)
    manifest, manifest_error = deployment.load_addon_manifest(addon_path)
    if manifest is None:
        print(
            f"WARNING: {manifest_error} -- no clean-up action of addon '{args.name}' can run.",
            file=sys.stderr,
        )
        return 0
    try:
        found = compat.uninstall_action(manifest)
    except ValueError as exc:
        print(f"ERROR: addon '{args.name}': {exc}", file=sys.stderr)
        return 2
    if found is None:
        return 0
    name, action = found
    addons.materialize_addon_env(config_dir, addon_path, args.name)
    if not entry.get("active"):
        tree = envtree.load_config_dir_tree(config_dir, repo_root)
        auth_provider = tree.get("", {}).get("AUTH_PROVIDER", "internal_keycloak")
        gen_override.generate_addon_ssl_cert_overrides(
            config_dir, auth_provider, repo_root, also_active={args.name}
        )
        gen_override.generate_addon_join_overrides(config_dir, repo_root, also_active={args.name})
    sys.stdout.write(
        "".join(f"{part}\0" for part in [name, action["service"], *action["args"]])
    )
    return 0


def cmd_addon_dependents(args: argparse.Namespace) -> int:
    """Refuse (exit 2) to take an addon away while another active addon requires it.
    Runs before `addon remove` and `addon uninstall` touch anything; --force
    proceeds with a warning."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    deployed = deployment.load(config_dir)
    if not deployed:
        return 0
    # An add-on that is uninstalled already is not taken away a second time: what is left of
    # it in the realm can always be removed. `addon-leftover` reports a broken state file.
    with contextlib.suppress(*addon_forget.STATE_ERRORS):
        if addon_forget.is_leftover(config_dir, args.name):
            return 0
    for other in dependent_addons(args.name, deployed, repo_root, optional=True):
        print(
            f"NOTICE: addon '{other}' uses '{args.name}' optionally; it keeps running"
            " without what it adds.",
            file=sys.stderr,
        )
    dependents = dependent_addons(args.name, deployed, repo_root)
    if not dependents:
        return 0
    listed = ", ".join(f"'{d}'" for d in dependents)
    if args.force:
        print(
            f"WARNING: addon '{args.name}' is required by {listed} -- continuing due to --force",
            file=sys.stderr,
        )
        return 0
    print(
        f"ERROR: addon '{args.name}' is required by {listed}."
        " Remove those first, or pass --force.",
        file=sys.stderr,
    )
    return 2


def cmd_addon_remove(args: argparse.Namespace) -> int:
    """Remove integration only: override gone, active=false, re-render. Bundle kept."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    name = args.name

    deployed = deployment.load(config_dir)
    if not deployed:
        print("ERROR: deployment.yaml not found. Run 'papaia-ctl setup' first.", file=sys.stderr)
        return 2

    addon_entries: list[dict] = deployed.get("addons") or []
    entry = next((a for a in addon_entries if a.get("name") == name), None)
    if entry is None:
        print(f"ERROR: addon '{name}' is not registered.", file=sys.stderr)
        return 2

    if _revoke_audit_certificates(config_dir, repo_root, name):
        return 2
    entry["active"] = False
    deployment.save(config_dir, deployed)

    override_file = config_dir / "overrides" / f"docker-compose.{name}.override.yml"
    override_file.unlink(missing_ok=True)

    _render_integration(config_dir, repo_root)
    # What agentgateway accepted for this add-on goes with it (lib/addon_master_key.py).
    agentgateway.refresh(config_dir, repo_root)

    print(f"Addon removed: {name}")
    return 0


def cmd_addon_uninstall(args: argparse.Namespace) -> int:
    """Remove integration + deployment entry. Docker down done by bash.

    The config bundle (`addons/<name>/`) stays unless `--purge-data`: the kept volumes were
    created with its generated secrets, and a later `addon install` keeps every value in it
    (`addons.seed_addon_env`). Only the module key leaves it, since it is revoked here;
    `addon start` makes a new one."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    name = args.name
    purge = bool(getattr(args, "purge_data", False))

    deployed = deployment.load(config_dir)
    if not deployed:
        print("ERROR: deployment.yaml not found. Run 'papaia-ctl setup' first.", file=sys.stderr)
        return 2

    addon_entries: list[dict] = deployed.get("addons") or []
    entry = next((a for a in addon_entries if a.get("name") == name), None)
    if entry is None:
        print(f"ERROR: addon '{name}' is not registered.", file=sys.stderr)
        return 2

    # The module key goes first, journaled before it is deleted; a journal that cannot
    # take the entry stops the uninstall while everything else is still in place. The
    # revocation also takes the key out of the bundle's .env, which may be kept below.
    if _revoke_model_key(config_dir, repo_root, name, entry):
        return 2
    # The MCP sources it serves, likewise before anything else goes (see the function).
    if _revoke_audit_certificates(config_dir, repo_root, name):
        return 2
    # What lives in the identity provider and the proxy goes at their next sync
    # (lib/uninstall_journal.py): recorded from the bundle with its public URL, before
    # --purge-data deletes it.
    manifest, _ = deployment.load_addon_manifest(deployment.resolve_addon_path(entry, repo_root))
    # Its opt-in for the chat goes with it, so it never applies to another add-on with
    # the same audience later (lib/chat_optin.py); the relay's list follows below.
    audiences = {
        e["audience"]
        for e in (manifest or {}).get("exposes") or []
        if isinstance(e, dict) and isinstance(e.get("audience"), str)
    }
    try:
        chat_optin.forget(config_dir, name, audiences)
    except (chat_optin.OptInError, realm_sync.RealmSyncError, OSError) as exc:
        print(f"ERROR: addon '{name}': its opt-in for the chat cannot be removed: {exc}. "
              "Nothing was uninstalled.", file=sys.stderr)
        return 2
    # Likewise the service grants of its accounts and to its audiences (lib/service_grants.py).
    try:
        register = realm_sync.reading_register(config_dir)
        # The grants of the accounts it may declare, and those to what it serves: the
        # manifest, and what is recorded where the manifest is gone.
        served = audiences | {
            row.name for row in register.installed_of(name) if row.kind == "audience"
        }
        for text in service_grants.forget(
            config_dir, _grant_accounts(register, name), served, {name}, serving=name
        ):
            print(f"service grant removed: {text}")
    except (pairing_approval.PairingError, realm_sync.RealmSyncError, OSError) as exc:
        print(f"ERROR: addon '{name}': its service grants cannot be removed: {exc}. "
              "Nothing was uninstalled.", file=sys.stderr)
        return 2
    # Likewise the confirmation that it may list persons (lib/people_members.py).
    try:
        people_members.forget(config_dir, name)
    except (people_members.MembersError, pairing_approval.PairingError,
            realm_sync.RealmSyncError, OSError) as exc:
        print(f"ERROR: addon '{name}': its confirmation to list persons cannot be removed: "
              f"{exc}. Nothing was uninstalled.", file=sys.stderr)
        return 2
    hostnames = npm_provision.uninstalled_hostnames(
        manifest or {},
        name,
        common.parse_env_file(config_dir / ".env"),
        common.parse_env_file(config_dir / "addons" / name / ".env"),
    )
    try:
        audit = realm_sync.AuditLog(
            realm_sync.audit_path(config_dir), realm_sync.new_correlation_id(), writer=WRITER
        )
    except (realm_sync.RealmSyncError, OSError) as exc:
        print(f"ERROR: addon '{name}': the audit outbox cannot be written: {exc}",
              file=sys.stderr)
        return 2
    with audit:
        # The name stays held for where the add-on came from, recorded before the realm is
        # cleaned up and the deployment entry goes (lib/addon_forget.py).
        try:
            addon_forget.hold(config_dir, repo_root, name, manifest, audit)
        except addon_forget.STATE_ERRORS as exc:
            print(f"ERROR: addon '{name}': its name cannot be held: {exc}. "
                  "Nothing was uninstalled.", file=sys.stderr)
            return 2
        try:
            uninstall_journal.record(config_dir, name, hostnames)
        except (uninstall_journal.JournalError, OSError) as exc:
            print(f"ERROR: addon '{name}': {exc}. Nothing was uninstalled.", file=sys.stderr)
            return 2
        audit.write(
            realm_sync.Change(
                "addon",
                name,
                "uninstalled, settings and data purged" if purge
                else "uninstalled, settings and data kept",
                "uninstall",
                effect="delete",
            ),
            "allowed",
            host=True,
        )

    # Read before the bundle goes; said at the end, after the data was really kept.
    kept_folders = [
        folder
        for folder in addon_data.kept_in_version(
            name, deployment.resolve_addon_path(entry, repo_root), config_dir
        )
        if folder.files
    ]

    override_file = config_dir / "overrides" / f"docker-compose.{name}.override.yml"
    override_file.unlink(missing_ok=True)

    # The deployment entry is gone after this command, so the generic
    # regeneration below can no longer see the addon — unlink its ssl-cert
    # override explicitly, mirroring the network override above.
    ssl_override_file = (
        config_dir / "overrides" / "addons" / f"docker-compose.{name}-ssl-cert.override.yml"
    )
    ssl_override_file.unlink(missing_ok=True)
    join_override_file = (
        config_dir / "overrides" / "addons" / f"docker-compose.{name}-join.override.yml"
    )
    join_override_file.unlink(missing_ok=True)
    egress.override_path(config_dir, name).unlink(missing_ok=True)

    if not purge:
        # The volumes are kept, and a later install needs their project: also its plain name,
        # because an add-on without `.env.example` leaves no other settings, and because an
        # operator may have changed it since it was recorded. Two add-ons of an earlier core
        # that share a project part here: each gets its own name.
        project = deployment.addon_project(entry, repo_root)
        shared = any(
            deployment.addon_project(other, repo_root) == project for other in addon_entries
            if other is not entry and other.get("name") and other.get("path"))
        deployment.record_project(config_dir, name, name if shared else project)

    deployed["addons"] = [a for a in addon_entries if a.get("name") != name]
    deployment.save(config_dir, deployed)

    # After the entry: a bundle that cannot be deleted never leaves a registered add-on
    # without its settings. What belongs to root is gone by now (lib/sh/addon.sh).
    bundle_dir = config_dir / "addons" / name
    bundle_left = None
    if purge and bundle_dir.is_dir():
        try:
            shutil.rmtree(bundle_dir)
        except OSError as exc:
            bundle_left = exc

    _render_integration(config_dir, repo_root)
    agentgateway.refresh(config_dir, repo_root)

    print(f"Addon uninstalled: {name}")
    if bundle_left is not None:
        print(f"WARNING: the settings of addon '{name}' could not be deleted completely: "
              f"{bundle_left}. Delete what is left with: sudo rm -r '{bundle_dir}'",
              file=sys.stderr)
    if kept_folders:
        print(f"WARNING: {addon_data.uninstall_warning(name, kept_folders)}", file=sys.stderr)
    return 0


def cmd_addon_networks(args: argparse.Namespace) -> int:
    """Print, one per line, every network of an active add-on that a core override joins
    and the add-on's own compose file creates: its app network, its front network, its
    isolated networks (addon_api 16), its audit network (addon_api 29), its egress
    network, the network of a paired core server (gen_override.PAIRED_SERVER_NETWORKS)
    and the ones a core event sender docks onto.

    `papaia-ctl start` chooses the core's overrides before the add-ons are up and counts
    these networks as present, so the core joins all of them in the same start and the
    image check covers those overrides; a network left out here would be joined only at
    the next start. Any `${PAPAIA_PROJECT:-...}` scoping in the manifest is resolved here
    against the rendered core .env, so the printed name matches the bridge the addon's
    own compose file creates. A declaration the compatibility check refuses is left out;
    the override generation names it.
    """
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    deployed = deployment.load(config_dir)
    docked = gen_override.core_event_dockings(config_dir, repo_root)
    for addon in deployment.active_addons(deployed):
        addon_path = deployment.resolve_addon_path(addon, repo_root)
        manifest, _ = deployment.load_addon_manifest(addon_path)
        if manifest is None:
            continue
        net = (manifest.get("networks") or {}).get("app_network")
        if net:
            print(gen_override.resolve_app_network(net, config_dir))
        name = str(addon.get("name") or "")
        for network in gen_override.paired_server_networks(name, config_dir, addon_path).values():
            print(network)
        for _, network in docked.get(name, ()):
            print(network)
        if gen_override.has_front_network(name, addon_path):
            print(gen_override.front_network_name(name, config_dir))
        for isolated in gen_override.isolated_network_names(manifest, config_dir, addon_path):
            print(isolated)
        audit_net = gen_override.audit_network_name(manifest, config_dir, addon_path)
        if audit_net is not None:
            print(audit_net)
        try:
            declaration = egress.addon_egress(manifest, config_dir, addon_path)
        except egress.EgressError:
            declaration = None
        if declaration is not None:
            print(declaration["network"])
    return 0


def cmd_active_addons(args: argparse.Namespace) -> int:
    """Print the name of each active addon (one per line).

    Exists so the bash dispatcher can enumerate addons without parsing
    deployment.yaml itself -- the script header's stated contract."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    deployed = deployment.load(config_dir)
    names = [str(a["name"]) for a in deployment.active_addons(deployed or {}) if a.get("name")]
    # Required add-ons first, optional ones included (Data before Studio), so `start`
    # and `upgrade` bring an add-on up after what it builds on.
    manifests = _active_manifests(deployed or {}, repo_root)
    for name in compat.dependency_order(names, manifests):
        print(name)
    return 0


def cmd_addon_catalog_path(args: argparse.Namespace) -> int:
    """The directory of an add-on in an attached catalog, for `addon install --catalog`."""
    try:
        print(addon_names.catalog_addon_path(Path(args.config_dir), args.catalog, args.name))
    except addon_names.NamesError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_addon_names_check(args: argparse.Namespace) -> int:
    """Whether what lies at an installed add-on may still be started, for a start that does
    not go through `addon start` (`restore`)."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    for entry in (deployment.load(config_dir) or {}).get("addons") or []:
        if entry.get("name") != args.name:
            continue
        refusal = addon_names.start_refusal(
            config_dir, args.name, deployment.resolve_addon_path(entry, repo_root)
        )
        if refusal:
            print(f"ERROR: {refusal}", file=sys.stderr)
            return 2
    return 0


def cmd_addon_names_stage(args: argparse.Namespace) -> int:
    """Stage 0 of `upgrade`: collect the confirmations the add-on stages need, before
    anything changes. Prints `ACCEPT<TAB>name=hash` for each; status 4 when one is missing."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    accepted = dict(item.partition("=")[::2] for item in args.accept_names or [])
    by_name = {
        a.get("name"): a for a in (deployment.load(config_dir) or {}).get("addons") or []
    }
    status = 0
    for item in args.addon_path or []:
        name, _, raw = item.partition("=")
        entry, path = by_name.get(name), Path(raw).resolve()
        if entry is None:
            continue  # the stage plan refuses it
        manifest, reason = deployment.load_addon_manifest(path)
        if manifest is None:
            print(f"ERROR: addon '{name}': {reason}", file=sys.stderr)
            return 2
        # `addon upgrade` would refuse it too, but only in its stage, after the core has
        # already moved to the target release.
        if _widgets_refuse(name, path):
            return 2
        try:
            names = addon_names.review(
                config_dir, repo_root, name, path, manifest,
                current_path=deployment.resolve_addon_path(entry, repo_root),
            )  # fmt: skip
            if _names_refused(name, [*names.refusals, *names.export_refusals]):
                return 2
            confirmation = addon_names.confirm(
                names, accepted.get(name), command="papaia-ctl upgrade",
                option=f"--accept-names={name}=", interactive=_interactive(),
            )  # fmt: skip
        except addon_names.NamesError as exc:
            print(f"ERROR: addon '{name}': {exc}", file=sys.stderr)
            return 2
        except addon_names.Unconfirmed:
            status = catalog_state.EXIT_CONFIRMATION_REQUIRED
            continue
        if confirmation:
            print(f"ACCEPT\t{name}={confirmation}")
    return status


def cmd_addon_path(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    name = args.name

    deployed = deployment.load(config_dir)
    addon_entries: list[dict] = deployed.get("addons") or []
    entry = next((a for a in addon_entries if a.get("name") == name), None)
    if entry is None:
        print(f"ERROR: addon '{name}' is not registered.", file=sys.stderr)
        return 2

    print(deployment.resolve_addon_path(entry, repo_root))
    return 0


_STAND_IN_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,31}\Z")


def cmd_addon_image_env(args: argparse.Namespace) -> int:
    """Write the add-on env the image check lists with to --out, mode 0600 (it may hold the
    add-on's secrets). `--for=install`: the bundle .env completed with the keys of the
    checkout's .env.example, each value set later replaced by --stand-in, and for an
    installed add-on the images its .env names moved to the version at --path, as the
    upgrade or the install will leave them (lib/addon_image_pins.py). `--for=start`:
    the env `up` uses, a key the core fills after `up` and that is still empty replaced by
    --stand-in."""
    if not _STAND_IN_RE.match(args.stand_in):
        print("ERROR: --stand-in must be a short lowercase word", file=sys.stderr)
        return 2
    addon_path = Path(args.path).resolve()
    if not (addon_path / "docker-compose.yml").is_file():
        print(f"ERROR: {addon_path}/docker-compose.yml not found", file=sys.stderr)
        return 2
    config_dir = Path(args.config_dir)
    stand_in = f"papaia-listing-{args.stand_in}"
    if getattr(args, "purpose", "install") == "start":
        text = addons.start_listing_env(addon_path, config_dir, args.name, stand_in)
    else:
        deployed = deployment.load(config_dir) or {}
        entry = next((a for a in deployed.get("addons") or [] if a.get("name") == args.name), None)
        pins = _moved_image_pins(entry, addon_path, config_dir, Path(args.repo_root))
        text = addons.image_listing_env(
            addon_path, config_dir, args.name, stand_in, image_values=pins.values()
        )
    common.atomic_write_private(Path(args.out), text)
    return 0


def cmd_addon_project(args: argparse.Namespace) -> int:
    """Print the Compose project of an add-on (deployment.addon_project); for an add-on
    that is not registered yet the one `addon install` will record. With --check=own, and
    with --check=install for an add-on not registered yet, exit 4 when the project belongs
    to another installation on this host (lib/addon_owner.py)."""
    config_dir = Path(args.config_dir)
    registered = deployment.addon_project_of(config_dir, Path(args.repo_root), args.name)
    project = registered or deployment.new_addon_project(config_dir, args.name)
    if not deployment.is_project_name(project):
        print(f"ERROR: addon '{args.name}' has no usable Compose project name.", file=sys.stderr)
        return 2
    check = getattr(args, "check", None)
    if check == "own" or (check == "install" and registered is None):
        problem = addon_owner.refusal(
            config_dir, args.name, project, install=check == "install"
        )
        if problem:
            print(f"ERROR: {problem}", file=sys.stderr)
            return 4
    print(project)
    return 0


def cmd_addon_late_joins(args: argparse.Namespace) -> int:
    """Print the services of an add-on, one per line, whose running containers lack a network
    another add-on offers and that exists by now (gen_override.late_joins): `start` and
    `restore` recreate exactly those."""
    config_dir = Path(args.config_dir)
    project = deployment.addon_project_of(config_dir, Path(args.repo_root), args.name)
    if project is None:
        return 0
    joins = gen_override.late_joins(config_dir, args.name, project)
    for service in sorted({join["service"] for join in joins}):
        print(service)
    return 0


def cmd_addon_override_files(args: argparse.Namespace) -> int:
    """Print the overrides/addons/ compose files that belong to one addon,
    one absolute path per line (deployment.addon_override_files): starting
    "qdrant" must not sweep in the overrides of "qdrant-ingest" and hand
    docker compose a service with no image."""
    config_dir = Path(args.config_dir)
    if getattr(args, "usable", False):
        paths = gen_override.usable_addon_override_files(config_dir, args.name)
    else:
        paths = deployment.addon_override_files(config_dir, args.name)
    for path in paths:
        print(path)
    return 0


def cmd_addon_image_mirror(args: argparse.Namespace) -> int:
    """With PAPAIA_IMAGE_MIRROR in the root .env: write the override that pulls the images
    of the add-on at --path through the mirror to --out (gen_override.
    addon_image_mirror_override), the last compose file of the call. Without a mirror, or
    with no image to pull, --out stays as it is and nothing is printed: no override."""
    config_dir = Path(args.config_dir)
    compose_file = Path(args.path) / "docker-compose.yml"
    try:
        mirror = images.validate_mirror(
            common.parse_env_file(config_dir / ".env").get(images.MIRROR_VAR, "").strip()
        )
        gen_override.write_addon_image_mirror_override(
            compose_file,
            deployment.addon_override_files(config_dir, args.name),
            mirror,
            Path(args.out),
        )
    except images.ImageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (OSError, yaml.YAMLError) as exc:
        print(f"ERROR: addon '{args.name}': the image mirror override cannot be written: {exc}",
              file=sys.stderr)
        return 2
    return 0


def cmd_addon_core_env(args: argparse.Namespace) -> int:
    """Write the env file of the keys an add-on's environment takes from the core to --out
    (lib/addon_core_env.py), with the values of the root .env at --root-env. Compose gets it
    after the add-on's own .env, so the add-on's file can neither shadow nor blank them."""
    addon_core_env.write(Path(args.root_env), Path(args.out))
    return 0


def cmd_addon_state(args: argparse.Namespace) -> int:
    """Record the state `addon stop` (or `stop --addons`, with `all`) left an add-on in
    and render the catalog: a stopped add-on stays listed with `state: stopped`."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    if args.state not in catalog.STATES:
        print(f"ERROR: state must be one of {', '.join(catalog.STATES)}.", file=sys.stderr)
        return 2
    deployed = deployment.load(config_dir)
    if args.all:
        targets = deployment.active_addons(deployed)
    else:
        targets = [a for a in deployed.get("addons") or [] if a.get("name") == args.name]
        if not targets:
            print(f"ERROR: addon '{args.name}' is not registered.", file=sys.stderr)
            return 2
    changed = False
    for entry in targets:
        if entry.get("state") != args.state:
            entry["state"] = args.state
            changed = True
    if changed:
        deployment.save(config_dir, deployed)
    try:
        catalog.render(config_dir, repo_root)
    except catalog.CatalogError as exc:
        print(f"ERROR: platform catalog: {exc}", file=sys.stderr)
        return 3
    # A stopped add-on leaves the chat relay's list at once (lib/chat_optin.py).
    try:
        chat_optin.render_list(config_dir, repo_root)
    except (chat_optin.OptInError, OSError) as exc:
        print(f"ERROR: chat relay list: {exc}", file=sys.stderr)
        return 3
    return 0
