"""Python entry point invoked by the `tools/papaia-ctl` bash dispatcher.

Bash owns interactive prompting (per the issue's stated split: "bash
handles arg-parsing, interactive prompts and docker compose calls; Python
handles all YAML / JSON / env / secret manipulation"). The flow is:

  1. bash calls `defaults` to learn sticky/derived values for its prompts.
  2. bash prompts the user (or reads flags / sticky values straight through
     in --non-interactive mode) and resolves every value itself.
  3. bash calls `setup` with the fully-resolved flags; this module never
     blocks on stdin -- it raises SetupError (exit code 3) if something
     required is still missing.

Invoked as `python3 -m lib.cli <subcommand> ...` with `tools/` on
PYTHONPATH (the bash dispatcher sets this up). Addon command handlers live
in cli_addon.py; this module keeps the parser, the dispatch, and the core
setup/render commands.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

import yaml

from . import (
    access_report,
    addon_data,
    addon_dropped_roles,
    addon_forget,
    addon_names,
    addon_owner,
    audit,
    backup,
    backup_crypt,
    breakglass,
    catalog,
    chat_optin,
    class_ceiling,
    cli_addon,
    cli_catalog,
    cli_changes,
    cli_connect_keys,
    cli_node,
    cli_overlay,
    cli_pki,
    cli_setup_round,
    cluster,
    cluster_data,
    common,
    compat,
    connect_keys,
    core_journal,
    ctl_runtime,
    defaults,
    delegation_lifetime,
    deployment,
    direct_ports,
    doctor,
    edge_pki,
    envtree,
    erasure_journal,
    erasure_targetless,
    events,
    external_proxy,
    federation,
    gateway_address,
    gen_override,
    gpu_detect,
    halt,
    host_restore,
    images,
    ingress,
    keycloak_admin_path,
    keycloak_role_sync,
    librechat_history,
    localai_native,
    migrations,
    model_names,
    model_routes,
    model_usage,
    module_actions,
    module_offer,
    modules,
    nodes,
    npm_provision,
    pairing_approval,
    paperless_gate,
    paperless_gate_services,
    people_members,
    person,
    person_request,
    pki,
    post_restore,
    prerelease_anchor,
    privacy_pack,
    provenance,
    proxies,
    purge_volumes,
    rag_models,
    realm_sync,
    recover_snapshot,
    render_core,
    reporting,
    resolve,
    restore_compare,
    rollback_key,
    rollback_scope,
    secrets,
    service_accounts,
    settings,
    setup_answers,
    stack_network,
    status,
    subnet_pool,
    suite,
    support,
    topology,
    upgrade,
    upgrade_fetch,
    upgrade_stages,
    work_history,
    work_presets,
)


def _apply_voice_gpu_override(config_dir: Path, repo_root: Path, tree: dict) -> None:
    """Write or remove the voice TTS accelerator override for this tree.

    The variant only materializes while the voice profile is active: a host that never
    runs the TTS engine must not carry a stray accelerator override (an empty variant
    removes the file)."""
    root = tree.get("", {})
    # Stripped like render_core parses the same value, so a hand-edited
    # profile list with spaces cannot activate the fragments while this
    # helper deletes the override.
    active = "voice" in {p.strip() for p in root.get("COMPOSE_PROFILES", "").split(",")}
    gen_override.generate_voice_gpu_override(
        config_dir, repo_root, root.get("VOICE_TTS_IMAGE_VARIANT", "") if active else "",
        mirror=_image_mirror(tree),
    )


def _image_mirror(tree: dict) -> str:
    """PAPAIA_IMAGE_MIRROR of the tree, validated (images.ImageError otherwise)."""
    return images.validate_mirror(tree.get("", {}).get(images.MIRROR_VAR, "").strip())


def _apply_image_overrides(config_dir: Path, repo_root: Path, tree: dict) -> str | None:
    """The accelerator overrides and then the mirror override; the error text of an
    invalid mirror setting, else None."""
    try:
        mirror = _image_mirror(tree)
    except images.ImageError as exc:
        return str(exc)
    gen_override.generate_localai_gpu_override(
        config_dir, repo_root, tree.get("", {}).get("LOCALAI_IMAGE_VARIANT", ""), mirror=mirror
    )
    _apply_voice_gpu_override(config_dir, repo_root, tree)
    gen_override.generate_image_mirror_override(config_dir, repo_root, mirror)
    return None


def cmd_defaults(args: argparse.Namespace) -> int:
    """Print sticky/derived values as shell-safe KEY=VALUE lines, one per
    line, so the bash dispatcher can read them without a JSON parser."""
    out = defaults.compute_defaults(Path(args.config_dir), Path(args.repo_root))
    for key, value in out.items():
        print(f"{key}={value}")
    return 0


def cmd_derive_auth_host(args: argparse.Namespace) -> int:
    """Print the Keycloak URL setup derives for an app host, for the interactive prompt."""
    print(resolve.derive_auth_host_default(args.app_host, args.keycloak_ext_port))
    return 0


def cmd_derive_edge_url(args: argparse.Namespace) -> int:
    """Print the URL a fresh setup derives for a core interface on the local edge, or
    nothing when the edge scheme does not apply; for the interactive prompt."""
    tree = envtree.load_config_dir_tree(Path(args.config_dir), Path(args.repo_root))
    project = "papaia" if args.env_name == "papaia" else f"papaia-{args.env_name}"
    try:
        url = resolve.edge_url_default(
            args.label,
            args.app_host,
            project,
            tree.get("", {}),
            provider=args.provider or None,
            allow_direct=args.allow_direct == "1",
        )
    except resolve.NoEdgeDomain as exc:
        # The prompt keeps its port pre-fill; `setup` refuses the address afterwards
        # with the same message, unless INGRESS_DOMAIN is set by then.
        print(f"WARNING: {exc}", file=sys.stderr)
        url = None
    except resolve.SetupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(url or "")
    return 0


def cmd_localai_variants(args: argparse.Namespace) -> int:
    """Print the detected LocalAI image variants as shell-safe KEY=VALUE lines.

    Kept out of `defaults` on purpose: this probe forks nvidia-smi and docker,
    while `defaults` runs on every single papaia-ctl setup invocation. The
    wizard calls it only when it is about to ask the question."""
    for key, value in gpu_detect.detection_vars(gpu_detect.detect()).items():
        print(f"{key}={value}")
    return 0


# A setup request that does not fit the installation (a topology for an existing one, a
# placement that cannot work). Distinct from argparse's 2, so that bash can tell a refusal
# (exit 2, nothing changed) from a failed run (exit 3) without changing the latter.
SETUP_REFUSED = 4


def _requested_topology(
    args: argparse.Namespace, config_dir: Path
) -> topology.Topology | int | None:
    """The topology a distributed `setup` writes, None when there is nothing to write, or
    an exit code. Decided before anything is written: a refused request changes nothing.

    Only a new installation becomes distributed. One that has completed a setup before
    keeps its shape, whatever the flags say: moving a running installation's services to
    other machines is not something setup does."""
    asked = any(
        (args.topology, args.node, args.place, args.preset, args.controller, args.link_port,
         args.topology_file)
    )
    if not asked:
        return None
    root = common.parse_env_file(config_dir / ".env")
    existing = bool(root.get("PAPAIA_VERSION"))
    try:
        current = topology.load_config(config_dir)
    except topology.TopologyError as exc:
        print(f"ERROR: deployment.yaml: {exc}", file=sys.stderr)
        return SETUP_REFUSED
    if args.topology == topology.SINGLE:
        if args.node or args.place or args.preset or args.controller or args.link_port or (
            args.topology_file
        ):
            print(
                "ERROR: --topology=single takes no nodes, placement or topology file.",
                file=sys.stderr,
            )
            return SETUP_REFUSED
        if current.distributed:
            print(
                "ERROR: this installation is distributed; setup does not turn it back into"
                " a single host.",
                file=sys.stderr,
            )
            return SETUP_REFUSED
        return None
    try:
        if args.topology_file:
            requested = topology.from_file(Path(args.topology_file))
        else:
            requested = topology.from_flags(
                node_specs=args.node or [],
                places=args.place or [],
                preset=args.preset,
                controller=args.controller,
                link_port=args.link_port,
            )
    except topology.TopologyError as exc:
        print(f"ERROR: topology: {exc}", file=sys.stderr)
        return SETUP_REFUSED
    if existing and not current.distributed:
        print(
            "ERROR: --topology=distributed is for new installations, and"
            f" {config_dir} already holds one that runs on one host. Set the distributed"
            " installation up in a new config directory (--config-dir=PATH) and move the"
            " data over with 'papaia-ctl backup' and 'restore --only=...'. Nothing was"
            " changed.",
            file=sys.stderr,
        )
        return SETUP_REFUSED
    if existing and current.distributed:
        if requested.to_dict() != current.to_dict():
            print(
                "ERROR: setup does not change the topology of an existing installation."
                " Add or remove machines with 'papaia-ctl node add|remove'; moving a"
                " service with its data to another node is not supported. Nothing was"
                " changed.",
                file=sys.stderr,
            )
            return SETUP_REFUSED
        return None
    return requested


_POOL_DISTRIBUTED = (
    "--subnet-pool is for an installation on one host; a distributed installation keeps"
    " the address pools of each node's Docker daemon. Nothing was changed."
)


def _subnet_pool_request(
    args: argparse.Namespace,
    config_dir: Path,
    repo_root: Path,
    requested_topology: topology.Topology | None,
) -> dict[str, str] | int | None:
    """The PAPAIA_SUBNET_POOL / PAPAIA_SUBNET_BLOCK values a `setup` stores, None when it
    changes neither, or SETUP_REFUSED. Checked before anything is written: the values,
    the size of the pool for the networks the installation has now, and the networks of
    the host that do not belong to the installation (when Docker answers; `start` checks
    again)."""
    pool_arg, block_arg = args.subnet_pool, args.subnet_block
    if args.no_subnet_pool:
        if pool_arg is not None or block_arg is not None:
            print("ERROR: --no-subnet-pool cannot stand beside --subnet-pool or"
                  " --subnet-block. Nothing was changed.", file=sys.stderr)
            return SETUP_REFUSED
        return {subnet_pool.POOL_KEY: "", subnet_pool.BLOCK_KEY: ""}
    if pool_arg is None and block_arg is None:
        return None
    stored = common.parse_env_file(config_dir / ".env")
    if requested_topology is not None or topology.is_distributed(config_dir):
        print(f"ERROR: {_POOL_DISTRIBUTED}", file=sys.stderr)
        return SETUP_REFUSED
    try:
        if block_arg is not None:
            block = subnet_pool.parse_block(block_arg)
        elif stored.get(subnet_pool.BLOCK_KEY, "").strip():
            block = subnet_pool.parse_block(stored[subnet_pool.BLOCK_KEY])
        else:
            block = subnet_pool.DEFAULT_BLOCK
        raw = pool_arg if pool_arg is not None else stored.get(subnet_pool.POOL_KEY, "").strip()
        if not raw:
            raise subnet_pool.SubnetPoolError("--subnet-block needs --subnet-pool=CIDR")
        pool = subnet_pool.parse_pool(raw, block)
        subnet_pool.plan(config_dir, repo_root, pool, block, stored)
    except subnet_pool.SubnetPoolError as exc:
        print(f"ERROR: {exc}. Nothing was changed.", file=sys.stderr)
        return SETUP_REFUSED
    networks = subnet_pool.host_networks()
    if networks is None:
        print(f"WARNING: Docker did not list its networks; {subnet_pool.POOL_KEY} {pool} is"
              " checked against them at 'papaia-ctl start'.", file=sys.stderr)
    else:
        env = dict(stored)
        if not env.get("COMPOSE_PROJECT_NAME"):
            env["COMPOSE_PROJECT_NAME"] = "papaia" if args.env == "papaia" else (
                f"papaia-{args.env}"
            )
        projects = subnet_pool.installation_projects(config_dir, repo_root, env)
        _, foreign = subnet_pool.review(
            pool, networks, projects, subnet_pool.exempt(config_dir, repo_root, env)
        )
        if foreign:
            for net in foreign:
                print(f"ERROR: {subnet_pool.foreign_message(pool, net)}", file=sys.stderr)
            print("Nothing was changed.", file=sys.stderr)
            return SETUP_REFUSED
    values = {subnet_pool.POOL_KEY: str(pool)}
    if block_arg is not None:
        values[subnet_pool.BLOCK_KEY] = str(block)
    return values


def _report_networks_to_move(config_dir: Path, repo_root: Path) -> None:
    """After a change of the pool or the block size: the networks of the installation that
    exist with their old ranges, and the steps that move them."""
    env = common.parse_env_file(config_dir / ".env")
    networks = subnet_pool.host_networks()
    if not networks:
        return
    projects = subnet_pool.installation_projects(config_dir, repo_root, env)
    kept = subnet_pool.exempt(config_dir, repo_root, env)
    ours = [n["name"] for n in networks if n["project"] in projects and n["name"] not in kept]
    if not ours:
        return
    print(
        f"WARNING: the address range changed; these networks of the installation keep their"
        f" old ranges until they are created again: {', '.join(sorted(ours))}. Run"
        " 'papaia-ctl stop --clean-up --addons' (containers and networks go, volumes stay),"
        " then 'papaia-ctl start'.",
        file=sys.stderr,
    )


def cmd_subnet_pool_check(args: argparse.Namespace) -> int:
    """`start`, before the first container: the networks of the host against
    PAPAIA_SUBNET_POOL (lib/subnet_pool.py). Exit 2 with the reasons, 0 otherwise."""
    problems = subnet_pool.start_problems(Path(args.config_dir), Path(args.repo_root))
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
    return 2 if problems else 0


# What agentgateway does not have, printed when an installation is switched to it.
_SWITCH_NOTE = (
    "Switching to agentgateway. LiteLLM keeps running beside it until "
    "'setup --enable-litellm=false', and '--model-gateway=litellm' switches back. "
    "agentgateway does not read what LiteLLM keeps in its database: models added in its "
    "Admin UI and keys made there ('papaia-ctl model-gateway migrate-report --write' takes "
    "them over where it can), teams, users, budgets and the usage history. It has no "
    "budgets, and its UI changes no model."
)
_SWITCH_NOTE_DISTRIBUTED = (
    "Switching to agentgateway. A distributed installation does not run the two gateways "
    "side by side: the next 'start' removes LiteLLM's containers and keeps its database "
    "and keys, and '--model-gateway=litellm' switches back. Run 'papaia-ctl model-gateway "
    "migrate-report' before that 'start'. agentgateway does not read what LiteLLM keeps "
    "in its database: models added in its Admin UI, keys made there, teams, users, "
    "budgets and the usage history. It has no budgets, and its UI changes no model."
)


def _chosen_at_upgrade(args: argparse.Namespace, stored: dict[str, str]) -> bool:
    """Whether agentgateway was just chosen by the answer of an upgrade, which the installed
    release writes to the root .env before this one runs. Every setup since a gateway can be
    chosen also writes the name LiteLLM takes beside it: without that name, no setup of this
    kind has seen the choice."""
    return (not args.model_gateway
            and stored.get(gateway_address.SETTING) == gateway_address.AGENTGATEWAY
            and not stored.get(gateway_address.ALIAS_KEY))


def _gateway_obstacles(config_dir: Path, repo_root: Path, wanted: dict[str, str],
                       *, moving: bool) -> tuple[list[str], list[str]]:
    """(why agentgateway cannot serve the installation `wanted` describes, the model routes
    it leaves out). Read only."""
    from . import agentgateway

    problems: list[str] = []
    left_out: list[str] = []
    exits: list[str] = []
    try:
        lost, left_out = agentgateway.switch_check(config_dir, repo_root)
        exits = agentgateway.way_out_networks(config_dir, repo_root)
    except agentgateway.AgentGatewayError as exc:
        lost = []
        problems.append(f"the move to agentgateway cannot be checked: {exc}")
    if lost:
        problems.append(
            f"agentgateway would not serve {', '.join(lost)}, which LiteLLM serves now. "
            "Declare the model in $PAPAIA_CONFIG_DIR/overlay/ai/model-gateway/models.yaml, "
            "in place of its entry in overlay/ai/litellm/config.yaml, run 'papaia-ctl start' "
            "and switch again (docs/model-gateway.md)")
    try:
        found = subnet_pool.settings(wanted)
        if found:
            subnet_pool.plan(config_dir, repo_root, *found, wanted, extra=exits)
    except subnet_pool.SubnetPoolError as exc:
        problems.append(str(exc))
    if moving and gateway_address.forwards_unconfirmed(wanted):
        problems.append(
            "your own reverse proxy may still forward to the gateway inside the installation, "
            "where such a call can be taken as one from inside. Remove every forward to port "
            "4000 of litellm, model-gateway or agentgateway, for example "
            f"{gateway_address.FORWARDS} (docs/model-gateway.md), and confirm it with "
            f"{gateway_address.FORWARDS_FLAG} (the forward for the public address of "
            "agentgateway stays)")
    return problems, left_out


def _stays_with_litellm(problems: list[str]) -> None:
    print("WARNING: THE MODEL GATEWAY WAS NOT SWITCHED. LiteLLM keeps serving.",
          file=sys.stderr)
    for problem in problems:
        print(f"WARNING:   {problem}", file=sys.stderr)
    print("WARNING: Once that is settled: papaia-ctl setup --model-gateway=agentgateway "
          f"(with a reverse proxy of your own also {gateway_address.FORWARDS_FLAG})",
          file=sys.stderr)


def _write_setup(tree: dict, *, config_dir: Path, repo_root: Path, env_name: str | None,
                 setup_args: resolve.SetupArgs, stored_before: dict[str, str],
                 requested_topology: topology.Topology | None, auth_provider: str) -> int:
    """Write the configuration `tree` describes and render it. 0, or the exit status of a
    setup that failed."""
    # The first writes. The root .env goes last: until it is there, the next setup is still
    # a first one and derives every URL again. The relay's password follows the revision
    # that announces it, so a run cut short in between raises the revision once more
    # instead of hiding the change from Compose.
    envtree.init(config_dir, repo_root, env_name=env_name, env_files=False)
    envtree.persist_tree(
        tree,
        config_dir,
        repo_root,
        before_root=lambda: resolve.store_smtp_password(setup_args),
    )
    # Also when this run switches LiteLLM off: its database stays (lib/person.py).
    model_usage.note_litellm(config_dir, {
        *stored_before.get("COMPOSE_PROFILES", "").split(","),
        *tree.get("", {}).get("COMPOSE_PROFILES", "").split(","),
    })
    # The platform version follows the render below: a render the release refuses (an
    # overlay setting it no longer accepts) leaves the version the configuration is at, so
    # `upgrade --version=<target>` can be run again once the cause is fixed.
    deployment.sync_manifest(config_dir, tree, repo_root, stamp_version=False)
    if requested_topology is not None:
        manifest = deployment.load(config_dir)
        manifest["topology"] = requested_topology.to_dict()
        deployment.save(config_dir, manifest)

    render_core.render(config_dir, repo_root)
    deployment.stamp_platform_version(config_dir, repo_root)
    gen_override.generate_overrides(config_dir, repo_root)
    # Ports of the core services only with direct port access; removed otherwise.
    direct_ports.write(config_dir, common.parse_env_file(config_dir / ".env"))
    gen_override.generate_ssl_cert_override(config_dir, auth_provider)
    gen_override.generate_addon_ssl_cert_overrides(config_dir, auth_provider, repo_root)
    gen_override.generate_addon_join_overrides(config_dir, repo_root)
    image_problem = _apply_image_overrides(config_dir, repo_root, tree)
    if image_problem:
        print(f"ERROR: {image_problem}", file=sys.stderr)
        return 3
    runtime_problem = _localai_runtime_override(config_dir)
    if runtime_problem:
        print(f"ERROR: {runtime_problem}", file=sys.stderr)
        return 3
    return 0


def cmd_setup(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root)
    config_dir = Path(args.config_dir)

    if (args.subnet_pool is not None or args.subnet_block is not None) and (
        args.topology == topology.DISTRIBUTED
    ):
        print(f"ERROR: {_POOL_DISTRIBUTED}", file=sys.stderr)
        return SETUP_REFUSED
    requested_topology = _requested_topology(args, config_dir)
    if isinstance(requested_topology, int):
        return requested_topology
    pool_request = _subnet_pool_request(args, config_dir, repo_root, requested_topology)
    if isinstance(pool_request, int):
        return pool_request
    stored_before = common.parse_env_file(config_dir / ".env")

    # The native LocalAI lives below the workspace. Checked first: it needs only the
    # requested or stored runtime, the stored PAPAIA_WORKSPACE_DIR and the checkout name.
    stored_root = common.parse_env_file(config_dir / ".env")
    wanted_runtime = args.localai_runtime or localai_native.runtime(stored_root)
    if wanted_runtime == localai_native.NATIVE:
        workspace = envtree.stamp_workspace_dir({"": dict(stored_root)}, repo_root)
        try:
            localai_native.localai_home(workspace[""])
        except localai_native.InstallError as exc:
            print(f"ERROR: LOCALAI_RUNTIME=native: {exc}. Nothing was changed.", file=sys.stderr)
            return 3
    # The record of the question round of a fresh installation (lib/setup_answers.py),
    # checked again before anything is written.
    round_record = None
    if args.answers_record:
        try:
            round_record = setup_answers.load_record(Path(args.answers_record))
            round_values = cli_setup_round.setup_overrides(round_record, args)
        except setup_answers.AnswerError as exc:
            print(f"ERROR: {exc}. Nothing was changed.", file=sys.stderr)
            return 3
    # The mail relay sends every mail under this name (PLT-78); read before anything
    # is written, so a broken brand overlay leaves the configuration as it was.
    try:
        installation_name = catalog.installation_name(config_dir)
    except catalog.CatalogError as exc:
        print(f"ERROR: platform catalog: {exc}. Nothing was changed.", file=sys.stderr)
        return 3

    # Nothing is written before the whole configuration is resolved and checked, so a
    # refused setup has nothing to take back.
    tree, set_up = envtree.load_setup_tree(
        config_dir, repo_root, auth_provider=args.auth_provider
    )
    fresh_init = not set_up
    runtime_before = localai_native.runtime(tree.get("", {})) if not fresh_init else ""
    native_before = not fresh_init and _native_wanted(tree.get("", {}))
    rag_was_enabled = "rag" in tree.get("", {}).get("COMPOSE_PROFILES", "").split(",")
    key_service_was_on = connect_keys.PROFILE in common.cluster_profiles(tree.get("", {}))
    smtp_was_enabled = "smtp" in tree.get("", {}).get("COMPOSE_PROFILES", "").split(",")
    # Taken out of the environment so nothing started later inherits it. An empty
    # value means "keep the stored password" (--smtp-no-auth drops it).
    smtp_password = os.environ.pop("PAPAIA_SMTP_PASSWORD", "") or None
    setup_args = resolve.SetupArgs(
        installation_name=installation_name,
        config_dir=config_dir,
        env_name=args.env,
        host_ip=args.host_ip,
        app_host=args.app_host,
        auth_host=args.auth_host,
        librechat_host=args.librechat_host,
        litellm_host=args.litellm_host,
        model_gateway=args.model_gateway or None,
        enable_litellm=common.tristate(args.enable_litellm),
        gateway_forwards_removed=args.gateway_forwards_removed,
        distributed=(requested_topology.distributed if requested_topology is not None
                     else topology.is_distributed(config_dir)),
        localai_host=args.localai_host,
        manager_host=args.manager_host,
        qdrant_host=args.qdrant_host,
        npm_admin_host=args.npm_admin_host,
        auth_provider=args.auth_provider,
        oidc_issuer=args.oidc_issuer,
        reverse_proxy_provider=args.reverse_proxy_provider or None,
        external_reverse_proxy=common.tristate(args.external_reverse_proxy),
        enable_librechat=common.tristate(args.enable_librechat),
        enable_web_search=common.tristate(args.enable_web_search),
        enable_local_ai=common.tristate(args.enable_local_ai),
        localai_variant=args.localai_variant or None,
        localai_runtime=args.localai_runtime or None,
        enable_manager=common.tristate(args.enable_manager),
        enable_rag=common.tristate(args.enable_rag),
        enable_rag_docling=common.tristate(args.enable_rag_docling),
        enable_voice=common.tristate(args.enable_voice),
        enable_knowledge_map=common.tristate(args.enable_knowledge_map),
        enable_memory=common.tristate(args.enable_memory),
        enable_sandbox=common.tristate(args.enable_sandbox),
        enable_me=common.tristate(args.enable_me),
        me_account_url=args.me_account_url,
        enable_connect=common.tristate(args.enable_connect),
        enable_connect_key_service=common.tristate(args.enable_connect_key_service),
        voice_variant=args.voice_variant or None,
        enable_smtp=common.tristate(args.enable_smtp),
        smtp_host=args.smtp_host,
        smtp_port=args.smtp_port,
        smtp_security=args.smtp_security,
        smtp_user=args.smtp_user,
        smtp_no_auth=args.smtp_no_auth,
        smtp_from=args.smtp_from,
        smtp_from_name=args.smtp_from_name,
        smtp_password=smtp_password,
        reranker_model=args.reranker_model or None,
        allow_direct_port_access=args.allow_direct_port_access,
        non_interactive=True,
        force=args.force,
        fresh_init=fresh_init,
    )
    if round_record is not None:
        for name, value in round_values.items():
            setattr(setup_args, name, value)

    effective_auth_provider = args.auth_provider or tree.get("", {}).get(
        "AUTH_PROVIDER", "internal_keycloak"
    )

    seed = envtree.load_seed_tree(repo_root)
    # Named before migrate_env_keys drops them: settings of the knowledge map that its
    # server no longer reads (papaia-knowledge-map 0.3.0).
    km_warnings = resolve.dropped_knowledge_map_settings(tree)
    try:
        # Runs first: write_env_file appends any tree key missing from the
        # shipped template under a "generated by papaia-ctl" banner, so a
        # renamed or dropped key would otherwise be re-emitted on every run.
        tree = resolve.migrate_env_keys(tree)
        tree = secrets.generate_missing_secrets(
            tree, seed, force=args.force, auth_provider=effective_auth_provider
        )
        tree = resolve.resolve_multi_env(tree, setup_args)
        tree = resolve.resolve_hostnames(tree, setup_args)
        tree = resolve.resolve_reverse_proxy(tree, setup_args)
        tree = resolve.migrate_web_search_profiles(tree)
        tree = resolve.resolve_librechat(tree, setup_args)
        tree = resolve.resolve_web_search(tree, setup_args)
        tree = resolve.resolve_local_ai(tree, setup_args)
        tree = resolve.resolve_localai_variant(tree, setup_args)
        tree = resolve.resolve_localai_runtime(tree, setup_args)
        tree = resolve.resolve_default_model(tree, setup_args)
        tree = resolve.resolve_manager(tree, setup_args)
        tree = resolve.resolve_rag_hosts(tree, setup_args)
        tree = resolve.resolve_rag(tree, setup_args)
        tree = resolve.resolve_rag_docling(tree, setup_args)
        tree = resolve.resolve_voice(tree, setup_args)
        tree = resolve.resolve_voice_variant(tree, setup_args)
        tree = resolve.resolve_knowledge_map(tree, setup_args)
        tree = resolve.resolve_memory(tree, setup_args)
        tree = resolve.resolve_sandbox(tree, setup_args)
        tree = resolve.resolve_connect(tree, setup_args)
        tree = resolve.resolve_connect_key_service(tree, setup_args)
        tree = resolve.resolve_smtp(tree, setup_args)
        tree = resolve.resolve_reranker_model(tree, setup_args)
        tree = resolve.resolve_core_profiles(tree)
        if pool_request is not None:
            tree.setdefault("", {}).update(pool_request)
        if round_record is not None:
            tree.setdefault("", {}).update(setup_answers.root_env(round_record["answers"]))
        # After every module is switched: which gateway serves them.
        tree = resolve.resolve_model_gateway(tree, setup_args)
        # After the profiles, the relay and the addresses.
        tree = resolve.resolve_me(tree, setup_args)
        tree = resolve.resolve_work(tree)
        # Needs the workplace and the chat decided.
        tree = resolve.derive_web_search_profiles(tree)
        me_warnings = resolve.resolve_me_account(tree, setup_args)
        # Last: it follows the profiles, the relay and the address resolved above.
        tree = resolve.resolve_me_mail(tree, setup_args)
    except resolve.SetupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    # The key service is switched on only for a registry that has not run with key files,
    # and off only where no store would be stranded; both are read from Docker.
    key_service_now = connect_keys.PROFILE in common.cluster_profiles(tree.get("", {}))
    if key_service_now != key_service_was_on:
        project = tree.get("", {}).get("COMPOSE_PROJECT_NAME") or "papaia"
        try:
            if key_service_now:
                connect_keys.refuse_existing_data(project)
            else:
                connect_keys.refuse_switch_off(project)
        except connect_keys.KeyServiceError as exc:
            print(f"ERROR: {exc}. Nothing was changed.", file=sys.stderr)
            return 3
    for warning in km_warnings + resolve.knowledge_map_problems(tree) + me_warnings:
        print(f"WARNING: {warning}", file=sys.stderr)

    if requested_topology is not None:
        # Checked against the resolved values before any of them is written, so a rejected
        # topology leaves a configuration that a corrected setup run can still complete.
        env = dict(tree.get("", {}))
        env.setdefault("DOMAIN_SERVER", tree.get("ai/librechat", {}).get("DOMAIN_SERVER", ""))
        profiles = [p for p in env.get("COMPOSE_PROFILES", "").split(",") if p]
        findings = topology.validate(
            requested_topology, active_profiles=profiles, env=env, repo_root=repo_root
        )
        _print_findings(findings)
        if not findings.ok:
            return SETUP_REFUSED
    else:
        # A repeated setup of a distributed installation: the new values against the
        # placement it has, before anything is written.
        existing = _load_topology(config_dir)
        if existing is None:
            return 3
        if existing.distributed:
            env = dict(tree.get("", {}))
            env.setdefault("DOMAIN_SERVER", tree.get("ai/librechat", {}).get("DOMAIN_SERVER", ""))
            profiles = [p for p in env.get("COMPOSE_PROFILES", "").split(",") if p]
            findings = topology.validate(
                existing, active_profiles=profiles, env=env, repo_root=repo_root
            )
            _print_findings(findings)
            if not findings.ok:
                return SETUP_REFUSED

    # Before anything is written: direct port access is refused while a service with
    # header identity, me-web or a module with delegation is installed (RE-21).
    refused = direct_ports.refusals(tree.get("", {}), config_dir, repo_root)
    if refused:
        for message in refused:
            print(f"ERROR: {message}", file=sys.stderr)
        return SETUP_REFUSED

    # A move to agentgateway: whether it can be made is checked before anything is written.
    # A choice an upgrade has already stored is taken back instead of refused: the stack is
    # stopped by now and has to come up.
    on_agentgateway = tree.get("", {}).get(gateway_address.SETTING) == gateway_address.AGENTGATEWAY
    from_upgrade = on_agentgateway and _chosen_at_upgrade(args, stored_before)
    moving = from_upgrade or (
        on_agentgateway and not fresh_init
        and stored_before.get(gateway_address.SETTING) != gateway_address.AGENTGATEWAY)
    had_profile = not from_upgrade and gateway_address.AGENTGATEWAY in common.cluster_profiles(
        stored_before)
    stayed: list[str] = []
    if moving or (on_agentgateway and fresh_init):
        problems, left_out = _gateway_obstacles(config_dir, repo_root, tree.get("", {}),
                                                moving=moving)
        for warning in left_out:
            print(f"WARNING: agentgateway: {warning}", file=sys.stderr)
        if problems and from_upgrade:
            stayed = problems
            _stays_with_litellm(stayed)
            tree = resolve.keep_litellm(tree, drop_agentgateway=not had_profile)
            moving = False
        elif problems:
            for problem in problems:
                print(f"ERROR: {problem}.", file=sys.stderr)
            if fresh_init:
                print("ERROR: --model-gateway=litellm sets the installation up with LiteLLM.",
                      file=sys.stderr)
            print("ERROR: Nothing has been changed.", file=sys.stderr)
            return SETUP_REFUSED
        elif moving:
            print(_SWITCH_NOTE_DISTRIBUTED if setup_args.distributed else _SWITCH_NOTE)

    tree = envtree.stamp_platform_version(tree, repo_root)
    tree = envtree.stamp_config_dir(tree, config_dir)
    tree = envtree.stamp_workspace_dir(tree, repo_root)
    workspace_warning = envtree.workspace_dir_warning(tree, repo_root)
    if workspace_warning:
        print(f"WARNING: {workspace_warning}", file=sys.stderr)
    # After stamp_workspace_dir: the derived default is <workspace>/backup.
    backup_override = args.backup_dir
    if round_record is not None and not backup_override:
        backup_override = round_record["answers"]["backup_target"]
    # A root .env an earlier setup wrote (PAPAIA_VERSION) keeps its backup target whatever
    # path it names; only a first setup derives the default.
    tree = envtree.stamp_backup_dir(
        tree, override=backup_override, configured=bool(stored_before.get("PAPAIA_VERSION"))
    )
    tree = envtree.stamp_docker_gid(tree)
    tree = envtree.stamp_host_uid_gid(tree)
    write = functools.partial(
        _write_setup, config_dir=config_dir, repo_root=repo_root, env_name=args.env,
        setup_args=setup_args, stored_before=stored_before,
        requested_topology=requested_topology, auth_provider=effective_auth_provider)
    if moving:
        # A render that fails for any other reason must not leave the installation on a
        # gateway it has no configuration for.
        try:
            failure = "the configuration could not be written" if write(tree) else ""
        except Exception as exc:  # named below, and the run repeated with LiteLLM
            failure = str(exc)
        if failure:
            stayed = [failure]
            _stays_with_litellm(stayed)
            tree = resolve.keep_litellm(tree, drop_agentgateway=not had_profile)
            written = write(tree)
            if written or not from_upgrade:
                return written or SETUP_REFUSED
    else:
        written = write(tree)
        if written:
            return written
    _warn_protected_localai_home(config_dir)
    if pool_request is not None and any(
        (stored_before.get(key) or "") != value for key, value in pool_request.items()
    ):
        _report_networks_to_move(config_dir, repo_root)
    stored_root = common.parse_env_file(config_dir / ".env")
    if not _native_wanted(stored_root):
        # After a switch back to the container a job left from the native runtime would
        # hold the port until the next `stop` (quiet when there is none).
        _retire_native_job(stored_root, was_native=native_before)
    if localai_native.runtime(tree.get("", {})) == localai_native.NATIVE and (
        runtime_before != localai_native.NATIVE
    ):
        seeded = localai_native.seed_models(config_dir, repo_root)
        if seeded is not None:
            print(f"Seeded the LocalAI model list for the native runtime: {seeded}")
            # The render above ran before the list existed.
            render_core.render(config_dir, repo_root)

    try:
        # Before the bundles: the proxy's node gets the secret directory with them.
        paperless_gate.prepare(config_dir)
    except paperless_gate.GateError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3

    if round_record is not None:
        try:
            cli_setup_round.finish_setup(config_dir, repo_root, round_record)
        except (setup_answers.AnswerError, federation.FederationError,
                settings.SettingsError, catalog.CatalogError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 3
    envtree.write_run_summary(config_dir, tree, fresh_init=fresh_init, force=args.force)
    if _project_bundles(config_dir, repo_root) != 0:
        return 3
    if effective_auth_provider == "external_oidc":
        # Fidonis/papaia#448: no realm sync runs against an external provider, so setup
        # writes the `azp` allow-list of prefs itself, as start and the add-on commands do.
        stored = envtree.load_config_dir_tree(config_dir, repo_root)
        if realm_sync.sync_external_allowlist(stored, config_dir, repo_root, check=False):
            return 3
    if stayed:
        # Again, after everything this run printed.
        _stays_with_litellm(stayed)
    print(
        "Setup complete. Run 'papaia-ctl start' to bring up the stack."
        f" PAPAIA_CONFIG_DIR={config_dir}"
    )
    reporting.print_model_location(config_dir, repo_root)
    # Only for the switch-on: confirming an already enabled RAG system needs no reminder.
    if setup_args.enable_rag and not rag_was_enabled:
        reporting.print_rag_next_steps(config_dir, tree)
    if setup_args.enable_knowledge_map:
        from . import agentgateway  # local: as elsewhere in this module

        if finding := agentgateway.map_finding(config_dir, repo_root):
            print(f"To do: {finding}.")
    if setup_args.enable_smtp and not smtp_was_enabled:
        reporting.print_smtp_next_steps(tree)
    if effective_auth_provider == "external_oidc":
        reporting.print_external_oidc_checklist(config_dir, tree, repo_root)
    return 0


def cmd_sync_env(args: argparse.Namespace) -> int:
    added = envtree.sync_new_env_keys(Path(args.config_dir), Path(args.repo_root))
    for rel_dir, keys in added.items():
        target = f"{rel_dir}/.env" if rel_dir else ".env"
        print(f"Added {len(keys)} new variable(s) to {target}: {', '.join(keys)}")
    return 0


def cmd_materialize(args: argparse.Namespace) -> int:
    envtree.materialize_core_env(Path(args.config_dir), Path(args.repo_root))
    return 0


def _localai_runtime_override(config_dir: Path) -> str | None:
    """Write or remove the runtime override; the reason when `native` cannot be set up."""
    root = common.parse_env_file(config_dir / ".env")
    runtime = localai_native.runtime(root)
    problem = None
    home = None
    if runtime == localai_native.NATIVE:
        try:
            home = localai_native.localai_home(root)
        except localai_native.InstallError as exc:
            problem = f"LOCALAI_RUNTIME=native: {exc}"
    gen_override.generate_localai_runtime_override(config_dir, runtime, home)
    return problem


def _warn_protected_localai_home(config_dir: Path) -> None:
    """The native LocalAI runs as a launchd job, which macOS may deny access to the folders
    it guards. Only a warning: whether access is denied depends on the Mac's settings."""
    root = common.parse_env_file(config_dir / ".env")
    if localai_native.runtime(root) != localai_native.NATIVE:
        return
    try:
        home = localai_native.localai_home(root)
    except localai_native.InstallError:
        return
    folder = localai_native.protected_folder(home)
    if folder is not None:
        print(
            f"WARNING: the native LocalAI keeps its files in {home}, below {folder}. macOS"
            " may deny its launchd job access to ~/Documents, ~/Desktop and ~/Downloads; a"
            " workspace outside these folders avoids that.",
            file=sys.stderr,
        )
    # The start script also reads the key from $PAPAIA_CONFIG_DIR/ai/localai/.env.
    folder = localai_native.protected_folder(config_dir.resolve())
    if folder is not None:
        print(
            f"WARNING: the configuration directory {config_dir} lies below {folder}. The"
            " launchd job of the native LocalAI reads its key from there, and macOS may deny"
            " it access to ~/Documents, ~/Desktop and ~/Downloads; a --config-dir outside"
            " these folders avoids that.",
            file=sys.stderr,
        )


def cmd_localai_native_install(args: argparse.Namespace) -> int:
    """The `start` step of the native LocalAI runtime. KEY=VALUE lines on stdout for the
    shell (LOCALAI_NATIVE = off | skipped | installed | unchanged), messages on stderr."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    root = common.parse_env_file(config_dir / ".env")
    if not _native_wanted(root):
        # Before `docker compose up`: a job left from the native runtime would keep the
        # port the container publishes.
        _retire_native_job(root)
        print("LOCALAI_NATIVE=off")
        return 0
    supported, why = localai_native.host_supported()
    if not supported:
        print(
            f"WARNING: native LocalAI skipped: {why}. 'papaia-ctl setup"
            " --localai-runtime=container' runs LocalAI in its container here.",
            file=sys.stderr,
        )
        print("LOCALAI_NATIVE=skipped")
        return 0
    try:
        result = localai_native.install_for(config_dir, repo_root, announce=_announce_install)
    except localai_native.InstallError as exc:
        print(f"ERROR: native LocalAI: {exc}", file=sys.stderr)
        return 1
    print(f"LOCALAI_NATIVE={'installed' if result.changed else 'unchanged'}")
    print(f"LOCALAI_NATIVE_VERSION={result.version}")
    print(f"LOCALAI_NATIVE_REPLACED={result.replaced or ''}")
    print(f"LOCALAI_NATIVE_SCRIPT={result.script}")
    # A running job has to be restarted to pick up a new binary, start script or key, also
    # when an earlier `start` ended before it got to the restart.
    print(f"LOCALAI_NATIVE_RESTART={1 if result.restart else 0}")
    return 0


def _announce_install(version: str) -> None:
    # stderr: stdout carries the KEY=VALUE lines the shell reads. The download is about
    # 200 MB and `start` would otherwise look stuck while it runs.
    print(f"Installing LocalAI {version} for the Apple GPU...", file=sys.stderr, flush=True)


def _native_wanted(root: dict[str, str]) -> bool:
    """Whether this installation runs the native LocalAI: the runtime and the profile."""
    return localai_native.runtime(root) == localai_native.NATIVE and "localai" in (
        common.cluster_profiles(root)
    )


def _without_native(root: dict[str, str]) -> str:
    """Why the native LocalAI is no longer wanted, for the messages about its job."""
    if "localai" not in common.cluster_profiles(root):
        return "LocalAI is switched off"
    return "LocalAI runs in its container now"


def _retire_native_job(root: dict[str, str], *, was_native: bool = False) -> bool:
    """Unload and disable a launchd job the native LocalAI no longer needs, and remove its
    plist, so it neither keeps LOCALAI_EXT_PORT nor comes back at the next login. For
    `start` and `setup` after the runtime went back to the container (or LocalAI was
    switched off); `stop` handles the same case through localai-native-stop. Messages on
    stderr, so the KEY=VALUE output of the install step stays clean. False when a job is
    left behind.

    `was_native`: this run is the one that ended the native runtime (`setup`). Inside a
    container (papaia-manager) the plist below the Mac user's home is out of sight, so
    whether a job is left cannot be told there; the switch itself is what warns."""
    reason = _without_native(root)
    try:
        label = localai_native.label_for(root)
    except localai_native.LaunchdError:
        return True
    plist = localai_native.plist_path(label)
    if not plist.is_file():
        if was_native and common.in_container():
            print(
                f"WARNING: {reason}, but the launchd job of the native LocalAI on the Mac"
                " cannot be removed from inside a container and may still hold port"
                f" {localai_native.port(root)}. Run 'papaia-ctl stop' on the Mac;"
                " 'papaia-ctl doctor' there reports a job that is still loaded.",
                file=sys.stderr,
            )
            return False
        return True
    available, why = localai_native.launchd_host()
    if not available:
        print(
            f"WARNING: {reason}, but the launchd job of the native LocalAI ({plist}) is still"
            f" installed and cannot be removed here: {why}. Run 'papaia-ctl stop' on the Mac.",
            file=sys.stderr,
        )
        return False
    try:
        localai_native.stop_job(label)
    except localai_native.LaunchdError as exc:
        print(
            f"WARNING: native LocalAI: {exc}. Its job may still hold port"
            f" {localai_native.port(root)}; run 'papaia-ctl stop' and check with"
            " 'papaia-ctl doctor'.",
            file=sys.stderr,
        )
        return False
    plist.unlink(missing_ok=True)
    print(f"Removed the launchd job of the native LocalAI ({label}): {reason}.", file=sys.stderr)
    return True


def _native_job(config_dir: Path) -> tuple[dict[str, str], Path, str] | None:
    """(root env, home, label) of the native LocalAI, or None when it has no home."""
    root = common.parse_env_file(config_dir / ".env")
    try:
        return root, localai_native.localai_home(root), localai_native.label_for(root)
    except (localai_native.InstallError, localai_native.LaunchdError) as exc:
        print(f"WARNING: native LocalAI: {exc}", file=sys.stderr)
        return None


def cmd_localai_native_start(args: argparse.Namespace) -> int:
    """The `start` step after `docker compose up`: load (or restart) the launchd job and
    wait for /readyz. A timeout warns with the log path; exit 1 when launchctl fails."""
    config_dir = Path(args.config_dir)
    root = common.parse_env_file(config_dir / ".env")
    if not _native_wanted(root):
        _retire_native_job(root)
        return 0
    supported, why = localai_native.host_supported()
    if not supported:
        print(f"WARNING: native LocalAI not started: {why}", file=sys.stderr)
        return 0
    job = _native_job(config_dir)
    if job is None:
        return 1
    root, home, label = job
    if not localai_native.script_path(home).is_file():
        print(
            "ERROR: native LocalAI: the start script is missing; run 'papaia-ctl start' again",
            file=sys.stderr,
        )
        return 1
    try:
        # A job of this installation that runs holds the port legitimately; with none, a
        # listener on the port is somebody else's and the job would only restart in a loop
        # on "address already in use" while `start` waits for a download.
        current = localai_native.state(label)
        conflict = localai_native.port_conflict(
            root, own_pid=current.pid if current.running else None
        )
        if conflict:
            print(
                f"ERROR: native LocalAI not started: {conflict}. The launchd job was not loaded.",
                file=sys.stderr,
            )
            return 1
        result = localai_native.start_job(
            home, label, localai_native.plist_path(label), restart=args.restart
        )
    except localai_native.LaunchdError as exc:
        print(f"ERROR: native LocalAI: {exc}", file=sys.stderr)
        return 1
    words = {
        "loaded": "LocalAI starts through launchd",
        "restarted": "LocalAI restarts through launchd",
        "started": "LocalAI starts through launchd",
        "running": "LocalAI runs through launchd",
    }
    print(f"{words[result.action]} ({label}); log: {result.log}")
    url = localai_native.probe_url(root, inside_container=False)
    timeout = args.wait if args.wait is not None else localai_native.READY_TIMEOUT_SECONDS
    if localai_native.wait_ready(url, timeout):
        print(f"LocalAI answers on {url}")
        return 0
    print(_not_ready_message(url, timeout, home, label, result.log), file=sys.stderr)
    return 0


def _not_ready_message(url: str, timeout: float, home: Path, label: str, log: Path) -> str:
    """What to tell the operator when /readyz stayed silent: the last lines of the job's log,
    which show a refused bind or a failing download, instead of a guess. The first start's
    backend download is named only while no backend is on disk."""
    tail = localai_native.log_tail(home)
    lines = [f"WARNING: LocalAI does not answer on {url} after {timeout:g} s."]
    if tail:
        lines.append(f"Last lines of {log}:")
        lines.extend(f"    {line}" for line in tail)
    else:
        lines.append(f"The log {log} is empty or missing.")
    if not localai_native.backend_downloaded(home):
        lines.append(
            "No backend is installed yet: the first start downloads the Metal backend, which"
            " needs internet access and can take a while."
        )
    lines.append(
        f"The job keeps retrying in the background; state: launchctl print"
        f" {localai_native.service_target(label)}"
    )
    return "\n".join(lines)


def _launchd_or_skip(root: dict[str, str], verb: str) -> bool:
    """Whether a stop or uninstall can reach launchd; says why not for the native runtime."""
    available, why = localai_native.launchd_host()
    if not available:
        if localai_native.runtime(root) == localai_native.NATIVE:
            print(f"WARNING: native LocalAI not {verb}: {why}", file=sys.stderr)
        return False
    return True


def cmd_localai_native_stop(args: argparse.Namespace) -> int:
    """Unload and disable the launchd job (before the Compose part of `stop`). With
    --purge-models also delete the models and backends. Quiet when there is no job."""
    config_dir = Path(args.config_dir)
    root = common.parse_env_file(config_dir / ".env")
    try:
        label = localai_native.label_for(root)
    except localai_native.LaunchdError as exc:
        print(f"WARNING: native LocalAI: {exc}", file=sys.stderr)
        return 0
    plist = localai_native.plist_path(label)
    native = localai_native.runtime(root) == localai_native.NATIVE
    if not native and not plist.is_file():
        return 0
    status_code = 0
    if _launchd_or_skip(root, "stopped"):
        try:
            if localai_native.stop_job(label):
                print(f"Stopped the native LocalAI ({label})")
        except localai_native.LaunchdError as exc:
            print(f"ERROR: native LocalAI: {exc}", file=sys.stderr)
            status_code = 1
    if args.purge_models and native:
        job = _native_job(config_dir)
        if job is not None:
            for path in localai_native.purge_data(job[1]):
                print(f"Deleted {path}")
    return status_code


def cmd_localai_native_state(args: argparse.Namespace) -> int:
    """KEY=VALUE lines: the launchd job of this installation. Exit 3 off a Mac."""
    root = common.parse_env_file(Path(args.config_dir) / ".env")
    available, why = localai_native.launchd_host()
    if not available:
        print(f"ERROR: {why}", file=sys.stderr)
        return 3
    try:
        label = localai_native.label_for(root)
        job = localai_native.state(label)
    except localai_native.LaunchdError as exc:
        print(f"ERROR: native LocalAI: {exc}", file=sys.stderr)
        return 1
    print(f"LABEL={label}")
    print(f"PLIST={localai_native.plist_path(label)}")
    print(f"LOADED={'yes' if job.loaded else 'no'}")
    print(f"STATE={job.state or ''}")
    print(f"PID={job.pid or ''}")
    print(f"LAST_EXIT={job.last_exit or ''}")
    return 0


def cmd_localai_native_uninstall(args: argparse.Namespace) -> int:
    """Stop the job and remove the plist, the script and the binary; with --purge also the
    models, backends, logs and the directory (`uninstall --clean-up`)."""
    config_dir = Path(args.config_dir)
    root = common.parse_env_file(config_dir / ".env")
    try:
        label = localai_native.label_for(root)
    except localai_native.LaunchdError as exc:
        print(f"WARNING: native LocalAI: {exc}", file=sys.stderr)
        return 0
    plist = localai_native.plist_path(label)
    try:
        home = localai_native.localai_home(root)
    except localai_native.InstallError:
        home = None
    if localai_native.runtime(root) != localai_native.NATIVE and not plist.is_file():
        if home is None or not home.is_dir():
            return 0
    if not _launchd_or_skip(root, "removed"):
        return 0
    try:
        if home is None:
            # No home to clean up; the job and its plist still go.
            localai_native.stop_job(label)
            plist.unlink(missing_ok=True)
            return 0
        removed = localai_native.uninstall(home, label, plist, purge=args.purge)
    except localai_native.LaunchdError as exc:
        print(f"ERROR: native LocalAI: {exc}", file=sys.stderr)
        return 1
    for path in removed:
        print(f"Removed {path}")
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    # Here and not in render_core.render: `start` stops on it, an add-on removal that takes
    # a named model with it does not.
    render_core.check_extra_models(config_dir, repo_root)
    render_core.render(config_dir, repo_root)
    gen_override.generate_overrides(config_dir, repo_root)
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    auth_provider = tree.get("", {}).get("AUTH_PROVIDER", "internal_keycloak")
    gen_override.generate_ssl_cert_override(config_dir, auth_provider)
    gen_override.generate_addon_ssl_cert_overrides(config_dir, auth_provider, repo_root)
    gen_override.generate_addon_join_overrides(config_dir, repo_root)
    # The core's own erasure journal, of the workplace (lib/core_journal.py). Written here
    # only: `start` renders with this command and then prepares what the override needs
    # before the core's `up`; no other command may change how the workplace runs.
    try:
        core_journal.generate_override(config_dir, repo_root)
    except core_journal.CoreJournalError as exc:
        raise render_core.RenderError(str(exc)) from None
    # Event signing secrets between add-ons (addon_api 23): provisioned before `up`.
    events.render(config_dir, repo_root, operation="start")
    # Also regenerated here, not just in cmd_setup: `papaia-ctl start` renders
    # before bringing the stack up, so a stale override would otherwise survive
    # an upgrade, a variant change and a change of the image mirror.
    image_problem = _apply_image_overrides(config_dir, repo_root, tree)
    if image_problem:
        print(f"ERROR: {image_problem}", file=sys.stderr)
        return 3
    runtime_problem = _localai_runtime_override(config_dir)
    if runtime_problem:
        print(f"WARNING: {runtime_problem}", file=sys.stderr)
    if _project_bundles(config_dir, repo_root) != 0:
        return 3
    if not args.push_follows:
        from . import agentgateway  # local: as elsewhere in this module

        agentgateway.hand_over_after_render(config_dir, repo_root)
    print("Rendered.")
    return 0


def cmd_catalog_render(args: argparse.Namespace) -> int:
    """`papaia-ctl catalog render`: write platform/services.json from the declarations
    of the installed add-ons and the active core profiles (groups.json is written by
    `realm sync`, which reads the groups from the identity provider) and
    platform/presets.json from the workplace presets (lib/work_presets.py), and
    platform/model-names.json with the models behind the aliases (lib/model_names.py)."""
    config_dir = Path(args.config_dir)
    try:
        written = catalog.render(config_dir, Path(args.repo_root))
        model_names.render(config_dir)
        left_out = work_presets.render(config_dir, Path(args.repo_root))
    except catalog.CatalogError as exc:
        print(f"ERROR: platform catalog: {exc}", file=sys.stderr)
        return 3
    # `papaia-ctl catalog render` is how the operator applies a preset of their own, so
    # one that was left out fails that command; a render on behalf of another command
    # (`delegations lifetime`) only warns.
    if args.require_presets and any(fault.operator for fault in left_out):
        print(
            f"ERROR: a preset of {work_presets.OPERATOR_DIR} was left out (see above).",
            file=sys.stderr,
        )
        return 3
    path = config_dir / catalog.CATALOG_DIR / catalog.SERVICES_FILE
    reason = catalog.skip_reason(config_dir, Path(args.repo_root))
    if reason is not None:
        print(f"ERROR: no platform catalog: {reason}.", file=sys.stderr)
        return 3
    print(f"Platform catalog {'written' if written else 'unchanged'}: {path}")
    return 0


def cmd_model_migrate_report(args: argparse.Namespace) -> int:
    """`papaia-ctl model-gateway migrate-report`: what LiteLLM holds in its database and
    agentgateway does not read, on stdout (lib/model_migration.py). Changes nothing without
    --write, which puts what can be taken over into the operator's model and key files."""
    from . import model_file, model_gateway, model_migration, model_routes

    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    if args.declare_servers and not args.write:
        print("ERROR: --declare-servers goes with --write", file=sys.stderr)
        return 2
    try:
        admin = model_gateway.connect(config_dir)
        if args.write:
            for line in model_migration.write(config_dir, repo_root, admin,
                                              declare=args.declare_servers):
                print(line)
        else:
            print(model_migration.report(config_dir, admin, repo_root), end="")
    except (model_gateway.ModelGatewayError, model_routes.ModelRoutesError,
            model_file.ModelFileError) as exc:
        print(f"ERROR: model gateway: {exc}", file=sys.stderr)
        return 1
    return 0


MODEL_GATEWAY_STAYS = 10


def _ask_yes_no(question: str, default: bool) -> bool:
    print(f"{question} [{'Y/n' if default else 'y/N'}] ", end="", file=sys.stderr, flush=True)
    reply = sys.stdin.readline().strip().lower()
    return default if not reply else reply in ("y", "yes", "j", "ja")


def cmd_model_gateway_move(args: argparse.Namespace) -> int:
    """The last step of `upgrade` (ADR 0057): the `setup` options that move the installation
    to agentgateway on stdout, one a line; exit 10 when it stays. Questions and reasons go to
    stderr."""
    from . import model_gateway, model_migration

    config_dir = Path(args.config_dir)
    options = model_migration.move(
        config_dir, Path(args.repo_root), args.from_version,
        lambda: model_gateway.connect(config_dir),
        ask=_ask_yes_no if args.ask else None,
        say=lambda line: print(line, file=sys.stderr))
    if options is None:
        return MODEL_GATEWAY_STAYS
    for option in options:
        print(option)
    return 0


def cmd_model_config(args: argparse.Namespace) -> int:
    """`model-config-*`: the operator's models for papaia-manager (lib/model_config.py). One
    JSON document on stdout; exit 3 when a change is refused and nothing was written."""
    from . import model_config

    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    # Popped, so that nothing this command starts sees the key.
    key = os.environ.pop(model_config.KEY_ENV, None) or None
    action = args.command.removeprefix("model-config-")
    try:
        if action == "show":
            answer = model_config.show(config_dir, repo_root)
        elif action == "check":
            request = model_config.load_request(Path(args.request))
            answer = model_config.check(config_dir, repo_root, request, key)
        elif action == "apply":
            request = model_config.load_request(Path(args.request))
            answer = model_config.apply(config_dir, repo_root, request, args.person, key)
        elif action == "approve":
            answer = model_config.approve(config_dir, repo_root, args.id, args.person)
        elif action == "reject":
            answer = model_config.reject(config_dir, args.id, args.person)
        else:
            answer = model_config.revert(config_dir, args.id, args.person)
    except model_config.UsageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except model_config.Refused as exc:
        print(json.dumps(model_config.result("refused", errors=exc.errors), ensure_ascii=False))
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(answer, ensure_ascii=False))
    return 0


def cmd_rag_egress(args: argparse.Namespace) -> int:
    """`papaia-ctl rag egress`: the allow list of the RAG ingester at papaia-egress follows
    its job catalog again (lib/rag_network.py). The proxy reads the new list within
    seconds; nothing is restarted. Run it after a source was added or changed in
    papaia-manager; `start` does the same."""
    from . import egress, rag_network

    config_dir = Path(args.config_dir)
    try:
        egress.render(config_dir, Path(args.repo_root))
        allow, blocked = rag_network.catalog_targets(config_dir)
    except (egress.EgressError, rag_network.RagNetworkError) as exc:
        print(f"ERROR: egress: {exc}", file=sys.stderr)
        return 3
    hosts = ", ".join(f"{a['host']}:{'/'.join(map(str, a['ports']))}" for a in allow)
    print(f"RAG ingester may reach: {hosts or 'nothing'}")
    for reason in blocked:
        print(f"WARNING: {reason}", file=sys.stderr)
    return 0


def cmd_settings_show(args: argparse.Namespace) -> int:
    """`papaia-ctl settings show`: contact point, brand and four-eyes rule in effect."""
    try:
        shown = settings.show(Path(args.config_dir), Path(args.repo_root))
    except settings.SettingsError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(shown, indent=2, ensure_ascii=False) if args.json
          else settings.format_table(shown))
    return 0


def _settings_change(args: argparse.Namespace, change) -> int:
    """Exit 0 done or unchanged, 1 refused (audited), 2 invalid, 3 stored but the catalog
    could not be rendered."""
    try:
        outcome = change()
    except settings.RefusedError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except settings.SettingsError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except catalog.CatalogError as exc:
        print(f"ERROR: setting stored, but the platform catalog was not rendered: {exc}",
              file=sys.stderr)
        return 3
    if not outcome.changed:
        print(f"{args.key} unchanged.")
    elif outcome.at_start and args.key == settings.CURRENCY_KEY:
        print(f"{args.key} stored; the gateway's price list carries it after the next "
              "'papaia-ctl start'.")
    elif outcome.at_start:
        print(f"{args.key} stored; new chats start with it after the next 'papaia-ctl start'.")
    elif outcome.at_once:
        print(f"{args.key} stored; it counts from the next request on.")
    elif outcome.catalog_written is None:
        print(f"{args.key} stored; no platform catalog yet "
              f"({catalog.skip_reason(Path(args.config_dir), Path(args.repo_root))}).")
    if outcome.note:
        print(f"NOTE: {outcome.note}")
    return 0


def cmd_settings_set(args: argparse.Namespace) -> int:
    def change():
        outcome = settings.set_value(
            Path(args.config_dir), Path(args.repo_root), args.key, args.value
        )
        if outcome.changed and outcome.catalog_written is not None:
            shown = "the new logo" if args.key == settings.LOGO_KEY else args.value
            print(f"{args.key} set to {shown}; platform catalog rendered.")
        return outcome

    return _settings_change(args, change)


def cmd_settings_unset(args: argparse.Namespace) -> int:
    def change():
        outcome = settings.unset(Path(args.config_dir), Path(args.repo_root), args.key)
        if outcome.changed and outcome.catalog_written is not None:
            print(f"{args.key} removed; platform catalog rendered.")
        return outcome

    return _settings_change(args, change)


def _person_sweep(config_dir: Path) -> None:
    """Archives older than 14 days go at the start of every `person` command."""
    for request_id in person_request.sweep(config_dir):
        print(f"archive of request {request_id} deleted (older than "
              f"{person_request.ARCHIVE_DAYS} days)", file=sys.stderr)


def cmd_person_request(args: argparse.Namespace) -> int:
    """`papaia-ctl person export|erase --requested-by --confirmed-by`: file the request in
    papaia-audit and print its id; nothing runs. 2 when refused."""
    config_dir = Path(args.config_dir)
    try:
        _person_sweep(config_dir)
        sub = person.check_sub(args.sub)
        requested_by = person.check_sub(args.requested_by, "--requested-by")
        confirmed_by = person.check_sub(args.confirmed_by, "--confirmed-by")
        transfer_to = None
        if args.transfer_to is not None:
            transfer_to = person.check_sub(args.transfer_to, "--transfer-to")
        view = person_request.create(
            person_request.service_gate(config_dir), operation=args.operation, sub=sub,
            requested_by=requested_by, confirmed_by=confirmed_by, transfer_to=transfer_to,
        )
    except (person.PersonError, person_request.RequestError) as exc:
        print(f"ERROR: person {args.operation}: {exc}", file=sys.stderr)
        return 2
    print(person_request.render_request(view), end="")
    print(
        f"Nothing ran. {confirmed_by} confirms the request in the manager after signing "
        f"in again; then run: papaia-ctl person run {view['id']}"
    )
    return 0


def cmd_person_status(args: argparse.Namespace) -> int:
    """`papaia-ctl person status <request>`: the state of a request. 2 when refused."""
    config_dir = Path(args.config_dir)
    try:
        _person_sweep(config_dir)
        view = person_request.get(person_request.service_gate(config_dir), args.request)
        archive = None
        if view["operation"] == "export":
            path = person_request.archive_path(config_dir, view["id"])
            archive = path if path.exists() else None
    except person_request.RequestError as exc:
        print(f"ERROR: person status: {exc}", file=sys.stderr)
        return 2
    print(person_request.render_request(view), end="")
    if archive is not None:
        print(f"  archive       {archive} (hand it over, then: papaia-ctl person handover "
              f"{view['id']})")
    return 0


def cmd_person_find(args: argparse.Namespace) -> int:
    """`papaia-ctl person find --name=…|--email=…`: also deactivated and deleted accounts;
    sub, state and last sign-in, never content. 2 when refused."""
    config_dir = Path(args.config_dir)
    try:
        _person_sweep(config_dir)
        persons = person_request.find(config_dir, Path(args.repo_root), name=args.name,
                                      email=args.email)
    except person_request.RequestError as exc:
        print(f"ERROR: person find: {exc}", file=sys.stderr)
        return 2
    print(person_request.render_find(persons), end="")
    return 0


def cmd_person_handover(args: argparse.Namespace) -> int:
    """`papaia-ctl person handover <request>`: the archive was handed over and goes now."""
    try:
        gone = person_request.handover(Path(args.config_dir), args.request)
    except person_request.RequestError as exc:
        print(f"ERROR: person handover: {exc}", file=sys.stderr)
        return 2
    print(f"archive of request {args.request} deleted" if gone
          else f"no archive of request {args.request} (already deleted)")
    return 0


def cmd_person_sweep(args: argparse.Namespace) -> int:
    """`papaia-ctl person sweep`: delete every archive older than 14 days."""
    try:
        gone = person_request.sweep(Path(args.config_dir))
    except person_request.RequestError as exc:
        print(f"ERROR: person sweep: {exc}", file=sys.stderr)
        return 2
    print(f"{len(gone)} archive(s) older than {person_request.ARCHIVE_DAYS} days deleted")
    return 0


def cmd_person_begin(args: argparse.Namespace) -> int:
    """`papaia-ctl person run <request>`, first call: check the confirmed request, plan
    the module steps in the run folder --work and mark the request running. 2 when
    refused; nothing has run then."""
    config_dir = Path(args.config_dir)
    try:
        _person_sweep(config_dir)
        person.begin(
            config_dir, Path(args.repo_root), args.work, request=args.request,
            gate=person_request.service_gate(config_dir),
        )
    except (person.PersonError, person_request.RequestError) as exc:
        print(f"ERROR: person run: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_person_next(args: argparse.Namespace) -> int:
    """Take in the step that ran (--exit-code, its output in the run folder) and print the
    next one as a tab-separated line, or nothing when every step ran."""
    try:
        step = person.advance(Path(args.config_dir), Path(args.repo_root), args.work,
                              args.exit_code)
    except person.PersonError as exc:
        print(f"ERROR: person: {exc}", file=sys.stderr)
        return 2
    if step is not None:
        print(person.step_line(step))
    return 0


def cmd_person_finish(args: argparse.Namespace) -> int:
    """The result of the run: the archive written (export) or the proof (erase). 0 every
    module done, 1 a module missing or failed (named in the output), 2 refused."""
    config_dir = Path(args.config_dir)
    try:
        report = person.finish(config_dir, Path(args.repo_root), args.work,
                               gate=person_request.service_gate(config_dir))
    except person.PersonError as exc:
        print(f"ERROR: person: {exc}", file=sys.stderr)
        return 2
    print(person.render(report), end="")
    if report.archive is not None:
        print(f"Archive written to {report.archive} (age, to the passphrase the confirming "
              "person saw). Hand it over, then: papaia-ctl person handover "
              f"{report.archive.name.removesuffix(person_request.ARCHIVE_SUFFIX)}")
    return 0 if report.ok else 1


def cmd_privacy_pack(args: argparse.Namespace) -> int:
    """`papaia-ctl privacy-pack`: the data protection package from the declarations.
    Exit 0 done or up to date, 1 `--check` found problems, 2 bad options, 3 the
    declarations or the installation cannot be read."""
    repo_root = Path(args.repo_root)
    if args.installation:
        if args.check:
            print("ERROR: --check checks the package of the repository, not --installation.",
                  file=sys.stderr)
            return 2
        if not args.out or args.backup_retention is None:
            print("ERROR: --installation needs --out=FILE and --backup-retention=DAYS.",
                  file=sys.stderr)
            return 2
        settings = privacy_pack.Installation(
            args.backup_retention, args.offsite, args.offsite_retention
        )
        try:
            settings.validate()
            privacy_pack.write_installation(
                repo_root, Path(args.config_dir), settings, Path(args.out), args.format or "html"
            )
        except privacy_pack.PrivacyPackError as exc:
            print(f"ERROR: privacy-pack: {exc}", file=sys.stderr)
            return 3
        print(f"Data protection package of this installation written: {args.out}")
        return 0
    if args.format or args.backup_retention is not None or args.offsite or args.offsite_retention:
        print("ERROR: --format, --backup-retention and --offsite* need --installation.",
              file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else repo_root / privacy_pack.REPO_OUT
    try:
        pack = privacy_pack.collect(repo_root)
        for warning in pack.warnings:
            print(f"WARNING: {warning}", file=sys.stderr)
        if args.check:
            problems = privacy_pack.check(pack, out)
            for problem in problems:
                print(f"fail: {problem}", file=sys.stderr)
            if problems:
                return 1
            print(f"Data protection package up to date: {out}")
            return 0
        written = privacy_pack.write(pack, out)
    except privacy_pack.PrivacyPackError as exc:
        print(f"ERROR: privacy-pack: {exc}", file=sys.stderr)
        return 3
    for name in written:
        print(f"  written: {name}")
    print(f"Data protection package {'written' if written else 'unchanged'}: {out}")
    return 0


# ─────────────────────────────────────────────────────────────────────────
# topology
#
# A single-node installation has no topology block and none of this prints or writes
# anything for it.
# ─────────────────────────────────────────────────────────────────────────


def _print_findings(findings: topology.Findings) -> None:
    for warning in findings.warnings:
        print(f"WARNING: topology: {warning}", file=sys.stderr)
    for error in findings.errors:
        print(f"ERROR: topology: {error}", file=sys.stderr)


def _load_topology(config_dir: Path) -> topology.Topology | None:
    try:
        return topology.load_config(config_dir)
    except topology.TopologyError as exc:
        print(f"ERROR: deployment.yaml: {exc}", file=sys.stderr)
        return None


def _project_bundles(config_dir: Path, repo_root: Path) -> int:
    """In distributed mode, validate the topology and write the node bundles. 0 when there
    is nothing to do or it worked, 3 when the topology is broken."""
    topo = _load_topology(config_dir)
    if topo is None:
        return 3
    if not topo.distributed:
        return 0
    findings = topology.validate_config(config_dir, repo_root, topo)
    _print_findings(findings)
    if not findings.ok:
        return 3
    try:
        bundles = topology.project(config_dir, repo_root, topo)
    except topology.TopologyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    for bundle in bundles:
        services = ", ".join(bundle.services) or "no services"
        print(f"Node bundle for '{bundle.node}' ({services}): {bundle.path}")
    return 0


def cmd_topology_mode(args: argparse.Namespace) -> int:
    topo = _load_topology(Path(args.config_dir))
    if topo is None:
        return 3
    print(topo.mode)
    return 0


def cmd_topology_show(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    topo = _load_topology(config_dir)
    if topo is None:
        return 3
    env = topology.validation_env(config_dir, Path(args.repo_root))
    profiles = [p for p in env.get("COMPOSE_PROFILES", "").split(",") if p]
    served = _proxy_assignments(config_dir, Path(args.repo_root), topo)
    if args.json:
        active = topology.active_services(profiles)
        document = topo.to_dict()
        document["services"] = {
            service: (
                list(topo.nodes_of(service)) if len(topo.nodes_of(service)) > 1
                else topo.node_of(service)
            )
            for service in active
        }
        if served:
            document["proxies"] = list(topo.proxy_nodes)
            document["served_by"] = [a.as_dict() for a in served]
        print(json.dumps(document, indent=2))
    else:
        print(topology.format_table(topo, profiles))
        if served:
            print("\nPublic host names and the proxy that serves each:")
            print(proxies.format_table(served))
    return 0


def _proxy_assignments(
    config_dir: Path, repo_root: Path, topo: topology.Topology
) -> list[proxies.Assignment]:
    """Which proxy serves which host name, with more than one proxy; empty otherwise or
    when it cannot be decided (`topology validate` names why)."""
    if not topo.distributed or not topo.multi_proxy:
        return []
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    try:
        return proxies.assignments(config_dir, repo_root, topo, tree)
    except proxies.ProxyError:
        return []


def cmd_topology_validate(args: argparse.Namespace) -> int:
    """Exit 0 when the topology is usable (warnings allowed), 2 when it is not."""
    config_dir = Path(args.config_dir)
    topo = _load_topology(config_dir)
    if topo is None:
        return 2
    findings = topology.validate_config(config_dir, Path(args.repo_root), topo)
    _print_findings(findings)
    if findings.ok:
        print("Topology is valid." if topo.distributed else "Topology: single (one host).")
        served = _proxy_assignments(config_dir, Path(args.repo_root), topo)
        if served:
            print("Public host names and the proxy that serves each:")
            print(proxies.format_table(served))
    return 0 if findings.ok else 2


def cmd_topology_node_of(args: argparse.Namespace) -> int:
    topo = _load_topology(Path(args.config_dir))
    if topo is None:
        return 3
    if not topo.distributed:
        print("")
        return 0
    env = topology.validation_env(Path(args.config_dir), Path(args.repo_root))
    profiles = [p for p in env.get("COMPOSE_PROFILES", "").split(",") if p]
    active = topology.active_services(profiles)
    if args.service == "nginx" and topology.PROXY_PROFILE not in profiles:
        # oauth2-proxy also runs in front of an external proxy; there is no Nginx Proxy
        # Manager to provision then.
        active = [s for s in active if s != "nginx"]
    # Empty for a service the installation does not run (external OIDC, an external proxy).
    # One line per node: the proxy may run on several.
    print("\n".join(topo.nodes_of(args.service)) if args.service in active else "")
    return 0


def cmd_topology_project(args: argparse.Namespace) -> int:
    return _project_bundles(Path(args.config_dir), Path(args.repo_root))


def cmd_suite_verify(args: argparse.Namespace) -> int:
    """Verify a suite bill of materials: signature against a trusted release key,
    then structure, counts, scope and suite. Read-only; exit 0 when it can be
    trusted, else 2.

    Without --key or --fingerprint the release key pinned in this checkout
    (compat/release-key.pub) is the anchor; the key inside the file is never
    trusted on its own. Without --suite an older file signed with the same key
    also passes; the command warns and reports `suite_bound: false`.

    With --test-trust-anchor=FILE (pre-release cores only, lib/prerelease_anchor.py) the
    key in FILE is the anchor for a bill of materials of scope `test`, bound to the suite
    of the core unless --suite names another; the use is audited."""
    # Callers that build the arguments themselves may leave out the anchor's two.
    if getattr(args, "test_trust_anchor", None) is not None:
        return _suite_verify_test_anchor(args)
    if args.scope is None:
        args.scope = "delivery"
    if not args.bom:
        print("ERROR: --bom=FILE is required.", file=sys.stderr)
        return 2
    signature = Path(args.signature or f"{args.bom}.sig")
    key_path = Path(args.key) if args.key else None
    if key_path is None and args.fingerprint is None:
        pinned = Path(args.repo_root) / suite.RELEASE_KEY_PATH
        if not pinned.is_file():
            print(
                f"ERROR: no trust anchor: {suite.RELEASE_KEY_PATH} is not in this checkout; "
                "pass --key=FILE or --fingerprint=sha256:HEX.",
                file=sys.stderr,
            )
            return 2
        key_path = pinned
    try:
        doc = suite.verify_bom(
            Path(args.bom),
            signature,
            key_path=key_path,
            fingerprint=args.fingerprint,
            require_scope=args.scope,
            expected_suite=args.suite,
        )
    except suite.SuiteError as exc:
        print(f"ERROR: {args.bom}: {exc}", file=sys.stderr)
        return 2
    summary = {
        "verified": True,
        "suite": doc["suite"],
        "suite_bound": args.suite is not None,
        "scope": doc["scope"],
        "fingerprint": doc["signing_key"]["fingerprint"],
        "contract_generation": doc["contract_generation"],
        "repos": [
            {"name": r["name"], "role": r["role"], "version": r["version"], "commit": r["commit"]}
            for r in doc["repos"]
        ],
        "totals": doc["totals"],
    }
    return _print_suite(args, doc, summary)


def _suite_verify_test_anchor(args: argparse.Namespace) -> int:
    try:
        anchor = prerelease_anchor.open_anchor(Path(args.repo_root), args.test_trust_anchor)
    except prerelease_anchor.AnchorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.key is not None or args.fingerprint is not None:
        print("ERROR: --test-trust-anchor is the anchor; it takes no --key or --fingerprint",
              file=sys.stderr)
        return 2
    if args.scope not in (None, prerelease_anchor.SCOPE):
        print("ERROR: --test-trust-anchor checks scope 'test' only", file=sys.stderr)
        return 2
    if not args.bom:
        print("ERROR: --bom=FILE is required.", file=sys.stderr)
        return 2
    try:
        doc = prerelease_anchor.verified_bom(
            Path(args.repo_root), Path(args.config_dir), anchor, "suite-verify",
            args.correlation_id, bom_path=Path(args.bom),
            signature_path=Path(args.signature) if args.signature else None,
            expected_suite=args.suite,
        )
    except (prerelease_anchor.AnchorError, suite.SuiteError) as exc:
        print(f"ERROR: {args.bom}: {exc}", file=sys.stderr)
        return 2
    args.suite = doc["suite"]
    summary = {
        "verified": True,
        "suite": doc["suite"],
        "suite_bound": True,
        "scope": doc["scope"],
        "fingerprint": doc["signing_key"]["fingerprint"],
        "contract_generation": doc["contract_generation"],
        "repos": [
            {"name": r["name"], "role": r["role"], "version": r["version"], "commit": r["commit"]}
            for r in doc["repos"]
        ],
        "totals": doc["totals"],
    }
    return _print_suite(args, doc, summary)


def _print_suite(args: argparse.Namespace, doc: dict, summary: dict) -> int:
    if args.suite is None:
        print(
            f"WARNING: suite not bound: an older bill of materials signed with the same key "
            f"also passes; pass --suite={doc['suite']} to refuse any other suite.",
            file=sys.stderr,
        )
    if args.json:
        print(json.dumps(summary))
        return 0
    print(f"Suite {doc['suite']} ({doc['scope']}): signature OK, key {summary['fingerprint']}")
    for repo in summary["repos"]:
        print(f"  {repo['name']:<24} {repo['role']:<9} {repo['version']:<12} {repo['commit']}")
    print(f"  containers: {doc['totals']['containers']}, images: {doc['totals']['images']}")
    return 0


_INSECURE_BANNER = """\
==========================================================================
 INSECURE: --insecure-images is set for this '{command}' only.
 {count} image(s) are started although they are not verified against the
 signed bill of materials: neither digest nor signature is checked. This is
 recorded in the audit journal. The next command checks again.
=========================================================================="""


_IMAGE_COMMANDS = ("start", "upgrade", "addon-install", "addon-start", "addon-upgrade",
                   "addon-rollback", "restore")


def _read_image_lines(path: str) -> list[str]:
    raw = suite._read_limited(Path(path), 64 * 1024, "image list")
    return [line.strip() for line in raw.decode("utf-8", "replace").splitlines()
            if line.strip()]


def _image_groups(
    args: argparse.Namespace, repo_root: Path, config_dir: Path
) -> list[tuple[str | None, list[str]]]:
    """Every image to check, by owner: (None, the core's: the pins of the tree with
    --from-checkout, the images the installation runs from the tree with --as-installed,
    the lines of --images-file, and on the host admin path the runner of the Keycloak
    admin steps) and (name, the add-on's) for each --addon-images=NAME=FILE. Without
    duplicates inside a group. Raises ValueError or images.ImageError on a bad source.

    The runner is checked with every command: `start`, `upgrade` and `restore` run the
    admin steps in it, the add-on commands their clients step (docs/adr/0033)."""
    env = common.parse_env_file(config_dir / ".env")
    core: list[str] = []
    if args.from_checkout:
        # Every pin of the tree: all profiles and accelerator variants.
        core += [ref for _, ref in images.compose_image_refs(repo_root)]
    if args.as_installed:
        # What this installation runs from the tree: its profiles and variants.
        core += gen_override.installation_images(repo_root, env)
    if args.images_file is not None:
        core += _read_image_lines(args.images_file)
    try:
        core += keycloak_admin_path.installed_images(repo_root, env)
    except keycloak_admin_path.AdminPathError as exc:
        raise images.ImageError(f"runner of the Keycloak admin steps: {exc}") from exc
    groups: list[tuple[str | None, list[str]]] = []
    if core:
        groups.append((None, list(dict.fromkeys(core))))
    seen: set[str] = set()
    for spec in args.addon_images or []:
        name, sep, path = spec.partition("=")
        if not sep or not path or not images.ADDON_NAME_RE.match(name) or name in seen:
            raise images.ImageError("--addon-images: NAME=FILE with a valid add-on name, "
                                    "once per add-on, expected")
        seen.add(name)
        groups.append((name, list(dict.fromkeys(_read_image_lines(path)))))
    return groups


def _print_refusal(problems: list[images.Problem], total: int) -> None:
    print(f"ERROR: {len(problems)} of {total} image(s) may not be started:", file=sys.stderr)
    for problem in problems:
        print(f"  {problem.ref}: {problem.reason}", file=sys.stderr)
    if any(problem.transient for problem in problems):
        print("The registry could not be asked (no connection, a rate limit or a server "
              "error). Try again later; on Docker Hub, 'docker login' raises the limit.",
              file=sys.stderr)


def _write_pending(path: Path, refs: list[str]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, ("\n".join(refs) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def _accept_unlisted_specs(values: list[str] | None) -> dict[str, tuple[Path, Path]]:
    """`--accept-unlisted=NAME=PENDING_FILE=ADDON_PATH` of `image-verify` for an upgrade:
    per add-on named with `upgrade --accept-unlisted-images=NAME`, the file its images
    are handed to and the directory it runs from. Raises ImageError on a malformed value."""
    specs: dict[str, tuple[Path, Path]] = {}
    for value in values or []:
        name, _, rest = value.partition("=")
        pending, _, addon_path = rest.partition("=")
        if not images.ADDON_NAME_RE.match(name) or not pending or not addon_path:
            raise images.ImageError("--accept-unlisted: NAME=PENDING_FILE=ADDON_PATH expected")
        specs[name] = (Path(pending), Path(addon_path))
    return specs


def _upgrade_unlisted(problems: list[images.Problem], owners: list[str | None],
                      mirror: str, specs: dict[str, tuple[Path, Path]]) -> int:
    """upgrade with add-on images from repositories the target's bill of materials does
    not list at all, each of an add-on named with --accept-unlisted-images: shown as
    `addon install` shows them and handed to each add-on's pending file. Nothing is
    accepted here: upgrade.sh records the acceptance with `image-accept` once stage 0 has
    passed and R0 is taken, so a refused run or a rollback leaves nothing accepted."""
    by_addon: dict[str, list[str]] = {}
    for problem, owner in zip(problems, owners, strict=True):
        assert owner is not None
        ref = problem.ref.removeprefix(mirror) if mirror else problem.ref
        by_addon.setdefault(owner, []).append(ref)
    for name, refs in by_addon.items():
        pending, addon_path = specs[name]
        manifest, error = deployment.load_addon_manifest(addon_path)
        if manifest is None or not isinstance(manifest, dict):
            print(f"ERROR: {error or 'add-on manifest is not a mapping'}", file=sys.stderr)
            return 2
        print(f"Add-on {name} has image(s) whose repositories the bill of materials of the "
              "target does not list:")
        for line in images.addon_disclosure(name, addon_path, manifest, refs):
            print(line)
        _write_pending(pending, refs)
        print(f"{len(refs)} image(s) of add-on {name} are accepted for it once stage 0 has "
              f"passed (--accept-unlisted-images={name}).")
    return 0


def _unlisted_hint(problems: list[images.Problem], owners: list[str | None]) -> None:
    """At an upgrade: name the add-ons whose refused images are all from repositories the
    target does not list, which --accept-unlisted-images=NAME could accept."""
    refused: dict[str, bool] = {}
    for problem, owner in zip(problems, owners, strict=True):
        if owner is None:
            continue
        refused[owner] = refused.get(owner, True) and problem.unlisted
    for name in sorted(n for n, all_unlisted in refused.items() if all_unlisted):
        print(f"Add-on {name} is not part of the target's delivery. If you trust it, re-run "
              f"'papaia-ctl upgrade' with --accept-unlisted-images={name}: exactly the digests "
              "it runs now, and with --addon-path those of its new version, are then accepted "
              "for it, and the decision is audited.",
              file=sys.stderr)


def _addon_unlisted(args: argparse.Namespace, problems: list[images.Problem],
                    mirror: str) -> int:
    """addon install with images from repositories the bill of materials does not list:
    shown with what the add-on would bring and refused, or, with
    --accept-unlisted-images, handed to --pending-file. Nothing is accepted here:
    addon.sh records the acceptance with `image-accept` once the add-on is
    registered, so a failed install leaves nothing accepted. At `addon upgrade` it is the
    same, with the new version's directory: recorded once the add-on is switched to it,
    in addition to what the version before was accepted with. Exit code."""
    addon_path = Path(args.addon_path or ".")
    manifest, error = deployment.load_addon_manifest(addon_path)
    if manifest is None or not isinstance(manifest, dict):
        print(f"ERROR: {error or 'add-on manifest is not a mapping'}", file=sys.stderr)
        return 2
    # Recorded under the name the bill of materials would list, not the mirror's.
    refs = [problem.ref.removeprefix(mirror) if mirror else problem.ref
            for problem in problems]
    if not args.accept_unlisted_images:
        print(f"ERROR: add-on {args.addon} uses image(s) outside the signed bill of "
              "materials:", file=sys.stderr)
        for line in images.addon_disclosure(args.addon, addon_path, manifest, refs):
            print(line, file=sys.stderr)
        print("Nothing was installed. If you trust this add-on, re-run 'papaia-ctl addon "
              "install' with --accept-unlisted-images; exactly these digests are then "
              "accepted for this add-on and the decision is audited.", file=sys.stderr)
        return 2
    for line in images.addon_disclosure(args.addon, addon_path, manifest, refs):
        print(line)
    _write_pending(Path(args.pending_file), refs)
    when = ("switched to the new version" if args.command == "addon-upgrade"
            else "registered")
    print(f"{len(refs)} image(s) of add-on {args.addon} outside the bill of materials are "
          f"accepted once the add-on is {when}.")
    return 0


def cmd_image_verify(args: argparse.Namespace) -> int:
    """Check the images compose is about to start: listed with the same digest in the
    signed bill of materials of this core, and signed with its key. Exit 0 when all
    may start, 2 otherwise. `--insecure-images` skips the check for this one call,
    with a banner and one audit row; nothing of it is stored.

    The core's images come from --from-checkout (every pin of the tree: a distributed
    installation), --as-installed (the images the installation of --config-dir runs from
    the tree: stage 0 of an upgrade on one host) and --images-file (what Compose lists),
    each add-on's from its own --addon-images=NAME=FILE: an image accepted outside the bill
    of materials passes only for the add-on it was accepted for (images.load_accepted).

    `--anchor-fingerprint` is the release key of the installed core when this tree is
    the target of an upgrade (images.load_trusted_bom). At `addon install`, images from
    repositories the bill of materials does not list at all are shown with what the
    add-on brings and refused, unless `--accept-unlisted-images` hands exactly those
    digests to `--pending-file` for `image-accept`.

    `--test-trust-anchor=FILE` (pre-release cores only, lib/prerelease_anchor.py) checks
    against a bill of materials of scope `test` signed with the key in FILE instead; it is
    refused on a release core before anything else is read, takes neither
    `--insecure-images` nor `--anchor-fingerprint`, and every use is audited."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    test_anchor = None
    if args.test_trust_anchor is not None:
        try:
            test_anchor = prerelease_anchor.open_anchor(repo_root, args.test_trust_anchor)
        except prerelease_anchor.AnchorError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if args.insecure_images or args.anchor_fingerprint is not None:
            print("ERROR: --test-trust-anchor takes neither --insecure-images nor "
                  "--anchor-fingerprint", file=sys.stderr)
            return 2
    if (args.images_file is None and not args.from_checkout and not args.as_installed
            and not args.addon_images):
        print("ERROR: pass --images-file, --from-checkout, --as-installed or --addon-images",
              file=sys.stderr)
        return 2
    if args.from_checkout and args.as_installed:
        print("ERROR: --from-checkout checks every pin of the tree, --as-installed what the "
              "installation runs; pass one of them", file=sys.stderr)
        return 2
    # `addon upgrade --accept-unlisted-images` names its add-on and the new version's
    # directory like `addon install` does; any other check of an add-on takes neither.
    names_addon = (args.command == "addon-install"
                   or (args.command == "addon-upgrade" and args.accept_unlisted_images))
    if names_addon != bool(args.addon and args.addon_path):
        print("ERROR: --addon and --addon-path go with --command=addon-install, and with "
              "--command=addon-upgrade and --accept-unlisted-images, and only there",
              file=sys.stderr)
        return 2
    if args.accept_unlisted_images and args.command not in ("addon-install", "addon-upgrade"):
        print("ERROR: --accept-unlisted-images is for addon install and addon upgrade",
              file=sys.stderr)
        return 2
    if args.accept_unlisted_images != bool(args.pending_file):
        print("ERROR: --accept-unlisted-images and --pending-file go together",
              file=sys.stderr)
        return 2
    if args.addon and not images.ADDON_NAME_RE.match(args.addon):
        print("ERROR: invalid add-on name", file=sys.stderr)
        return 2
    try:
        correlation = images.correlation_id(args.correlation_id)
        groups = _image_groups(args, repo_root, config_dir)
        accept_specs = _accept_unlisted_specs(getattr(args, "accept_unlisted", None))
    except images.ImageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (suite.SuiteError, OSError, yaml.YAMLError) as exc:
        print(f"ERROR: image list not readable: {exc}", file=sys.stderr)
        return 2
    if accept_specs and (args.command != "upgrade" or args.insecure_images):
        print("ERROR: --accept-unlisted is for the image check of an upgrade, without "
              "--insecure-images", file=sys.stderr)
        return 2
    total = sum(len(refs) for _, refs in groups)
    if total > images.MAX_IMAGES:
        print(f"ERROR: more than {images.MAX_IMAGES} images to check", file=sys.stderr)
        return 2

    if args.insecure_images:
        print(_INSECURE_BANNER.format(command=args.command, count=total), file=sys.stderr)
        row = images.append_audit(config_dir, images.audit_row(args.command, total, correlation))
        print(f"Audit: {row} (correlation id {correlation})", file=sys.stderr)
        return 0

    problems: list[images.Problem] = []
    owners: list[str | None] = []
    try:
        mirror, signatures = images.settings(common.parse_env_file(config_dir / ".env"),
                                             repo_root)
        if test_anchor is not None:
            bom = prerelease_anchor.verified_bom(
                repo_root, config_dir, test_anchor, args.command, correlation)
        else:
            bom = images.load_trusted_bom(repo_root, anchor=args.anchor_fingerprint)
        cache = images.SignatureCache(config_dir / images.CACHE_PATH)
        registry = images.Registry()
        for owner, refs in groups:
            # The core may use no acceptance; an add-on only its own.
            accepted = images.load_accepted(config_dir, owner) if owner else frozenset()
            found = images.verify_images(
                images.mirrored(refs, mirror), bom, registry=registry, mirror=mirror,
                signatures=signatures, cache=cache, accepted=accepted,
            )
            problems += found
            owners += [owner] * len(found)
        cache.save()
    except (images.ImageError, prerelease_anchor.AnchorError) as exc:
        print(f"ERROR: image check: {exc}", file=sys.stderr)
        if test_anchor is None:
            print(f"Nothing was started. To start anyway for this one command, re-run "
                  f"'{_retry_hint(args.command)}' with --insecure-images.", file=sys.stderr)
        else:
            print("Nothing was started.", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ERROR: image check: {exc}", file=sys.stderr)
        return 2
    if (args.command in ("addon-install", "addon-upgrade") and args.addon and problems
            and all(p.unlisted for p in problems)
            and all(owner == args.addon for owner in owners)):
        return _addon_unlisted(args, problems, mirror)
    if (accept_specs and problems
            and all(p.unlisted and owner in accept_specs
                    for p, owner in zip(problems, owners, strict=True))):
        return _upgrade_unlisted(problems, owners, mirror, accept_specs)
    if problems:
        _print_refusal(problems, total)
        if args.command == "upgrade":
            _unlisted_hint(problems, owners)
        elif args.command == "addon-upgrade" and all(p.unlisted for p in problems):
            print("The new version brings images whose repositories the bill of materials does "
                  "not list. If you trust it, re-run 'papaia-ctl addon upgrade' with "
                  "--accept-unlisted-images: exactly these digests are then accepted for this "
                  "add-on and the decision is audited.", file=sys.stderr)
        print(f"Nothing was started. To start anyway for this one command, re-run "
              f"'{_retry_hint(args.command)}' with --insecure-images.", file=sys.stderr)
        return 2
    candidate = " (candidate)" if images.is_candidate(images.core_version(repo_root)) else ""
    print(f"{total} image(s) verified against the bill of materials of suite "
          f"{bom['suite']}{candidate} (digest and signature).")
    return 0


def _retry_hint(command: str) -> str:
    """The papaia-ctl command an operator re-runs for an image check of `command`."""
    return "papaia-ctl " + {
        "addon-install": "addon install", "addon-start": "addon start",
        "addon-upgrade": "addon upgrade", "addon-rollback": "addon rollback",
    }.get(command, command)


def cmd_installation_images(args: argparse.Namespace) -> int:
    """The images the installation of --config-dir runs from this core tree, one per line,
    as a bill of materials lists them (without the mirror): the services of the Compose
    project its profiles enable, the accelerator images of its variants and, on the host
    admin path, the runner of the Keycloak admin steps (docs/adr/0033). Exit 2 when the
    tree cannot be read."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    env = common.parse_env_file(config_dir / ".env")
    try:
        found = gen_override.installation_images(repo_root, env)
        found += keycloak_admin_path.installed_images(repo_root, env)
    except (keycloak_admin_path.AdminPathError, OSError, yaml.YAMLError) as exc:
        print(f"ERROR: installation images: {exc}", file=sys.stderr)
        return 2
    for ref in dict.fromkeys(found):
        print(ref)
    return 0


def cmd_image_accept(args: argparse.Namespace) -> int:
    """Record the add-on images `addon install` showed and the operator accepted, once
    the add-on is registered (`--pending-file`), with one audit row; or, with
    `--forget`, drop what was accepted for an add-on that is uninstalled. The pending
    images are checked again against the bill of materials: only pinned images from
    repositories it does not list are recorded."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    if not images.ADDON_NAME_RE.match(args.addon):
        print("ERROR: invalid add-on name", file=sys.stderr)
        return 2
    if args.forget == bool(args.pending_file):
        print("ERROR: pass --pending-file or --forget", file=sys.stderr)
        return 2
    try:
        correlation = images.correlation_id(args.correlation_id)
        if args.forget:
            if provenance.forget(args.addon, config_dir, "addon-uninstall", correlation):
                print(f"Dropped the confirmation of the files of add-on {args.addon}.")
            dropped = images.forget_accepted(config_dir, args.addon)
            if dropped:
                row = images.append_audit(
                    config_dir, images.forget_row(args.addon, dropped, correlation))
                print(f"Dropped {len(dropped)} accepted image(s) of add-on {args.addon}. "
                      f"Audit: {row}")
            return 0
        refs = _read_image_lines(args.pending_file)
        for ref in refs:
            images.parse_ref(ref)
        command = getattr(args, "command", "addon-install")
        # An upgrade (of the core or of one add-on) adds to what was accepted before.
        upgrade = command in ("upgrade", "addon-upgrade")
        test_anchor_file = getattr(args, "test_trust_anchor", None)
        if test_anchor_file is not None:
            # A pre-release core, this one command: the bill of materials of scope `test`
            # under the key of the anchor, as the image check before it read it.
            if getattr(args, "anchor_fingerprint", None) is not None:
                print("ERROR: --test-trust-anchor takes no --anchor-fingerprint",
                      file=sys.stderr)
                return 2
            anchor = prerelease_anchor.open_anchor(repo_root, test_anchor_file)
            bom = prerelease_anchor.verified_bom(
                repo_root, config_dir, anchor, command, correlation)
        else:
            # At an upgrade this tree is the target, vouched for by the installed release key.
            bom = images.load_trusted_bom(repo_root,
                                          anchor=getattr(args, "anchor_fingerprint", None))
        images.accept_images(config_dir, args.addon, refs, bom, keep=upgrade)
    except (images.ImageError, suite.SuiteError, prerelease_anchor.AnchorError,
            provenance.ProvenanceError, OSError) as exc:
        print(f"ERROR: image accept: {exc}", file=sys.stderr)
        return 2
    if upgrade:
        target = getattr(args, "target_version", None)
        row = images.append_audit(config_dir, images.acceptance_row(
            args.addon, refs, correlation, command=command, target=target))
    else:
        row = images.append_audit(config_dir,
                                  images.acceptance_row(args.addon, refs, correlation))
    print(f"Accepted {len(refs)} image(s) of add-on {args.addon} outside the bill of "
          f"materials. Audit: {row}")
    return 0


def cmd_image_trust_anchor(args: argparse.Namespace) -> int:
    """Print the fingerprint of the release key pinned in this checkout; exit 2
    without one. `upgrade` carries it into the check of the target."""
    try:
        print(images.anchor_fingerprint(Path(args.repo_root)))
    except images.ImageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_new_correlation_id(args: argparse.Namespace) -> int:
    """Print a new correlation id for the audit rows of one operator action."""
    print(images.correlation_id(None))
    return 0


def cmd_render_preview(args: argparse.Namespace) -> int:
    """Print the effective result of a draft overlay for one render target, as JSON.

    Read-only: the draft is read from `--overlay-file`, merged onto the same layers `render`
    uses, and nothing is written. Exit 0 whenever a document was printed -- a draft that does
    not parse is an answer (`"ok": false`), not a failure of the command. Exit 2 is a usage
    error: an unreadable draft file, or a target that is not a file of the render list."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    target = args.target
    if target not in render_core.BASE_RENDER_TARGETS or (repo_root / "src" / target).is_dir():
        print(f"ERROR: {target} is not a file target of the render", file=sys.stderr)
        return 2
    try:
        draft = Path(args.overlay_file).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"ERROR: cannot read {args.overlay_file}: {exc}", file=sys.stderr)
        return 2
    try:
        result = {"ok": True, **render_core.preview(config_dir, repo_root, target, draft)}
    except render_core.RenderError as exc:
        result = {"ok": False, "error": str(exc), "line": exc.line, "column": exc.column}
    print(json.dumps(result))
    return 0


def cmd_module_info(args: argparse.Namespace) -> int:
    """Print what switching an optional module off could delete, as JSON. Read-only."""
    try:
        document = modules.info(Path(args.config_dir), Path(args.repo_root), args.module)
    except modules.ModuleError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(document))
    return 0


def _refuse_data_elsewhere(config_dir: Path, repo_root: Path, module) -> None:
    """A model gateway of a distributed installation can keep its database on another node,
    where this command, which works on this host's Docker, would find nothing to delete."""
    service = {"litellm": topology.LITELLM_SERVICE,
               "agentgateway": topology.AGENTGATEWAY_SERVICE}.get(module.name)
    if service is None or not topology.is_distributed(config_dir):
        return
    try:
        topo = topology.load_config(config_dir)
    except topology.TopologyError as exc:
        raise modules.ModuleError(f"deployment.yaml: {exc}") from None
    node = topo.node_of(service)
    if topo.nodes[node].is_local:
        return
    project = common.parse_env_file(config_dir / ".env").get("COMPOSE_PROJECT_NAME") or "papaia"
    volumes = " ".join(f"{project}_{key}" for key in modules.volume_keys(repo_root, module))
    raise modules.ModuleError(
        f"{module.name} keeps its data on node '{node}', where this command cannot delete it;"
        f" nothing was changed. Delete it there with 'docker volume rm {volumes}'"
    )


def cmd_module_purge(args: argparse.Namespace) -> int:
    """Delete the data (volumes), reset the settings and/or delete the operator files of a
    module that is switched off.

    All three are separate options. The settings of a module whose data depends on them (the
    RAG system) are only deleted together with the data. Operator files go only when
    `--operator-files` asks for them. Exit 3 when the request is refused or a step fails, with
    an `ERROR:` line."""
    if not (args.data or args.config or args.operator_files):
        print(
            "ERROR: name what to delete: --data, --config, --operator-files or a combination",
            file=sys.stderr,
        )
        return 2
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    try:
        module = modules.spec(args.module)
        if args.config and module.settings_need_data and not args.data:
            raise modules.ModuleError(
                f"the settings of {module.name} can only be deleted together with its data"
                " (--data): its stored credentials and grants depend on them"
            )
        if args.operator_files and not module.operator_files:
            # Checked before anything is deleted, so a refused request changes nothing.
            raise modules.ModuleError(f"{module.name} keeps no operator files")
        if args.data:
            _refuse_data_elsewhere(config_dir, repo_root, module)
        removed = modules.purge_data(config_dir, repo_root, args.module) if args.data else []
        touched = modules.reset_config(config_dir, repo_root, args.module) if args.config else []
        operator = (
            modules.purge_operator_files(config_dir, args.module) if args.operator_files else []
        )
    except modules.ModuleError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    for name in removed:
        # A native LocalAI keeps its data in directories, named by absolute path.
        print(f"removed {'directory' if name.startswith('/') else 'volume'} {name}")
    for item in touched:
        print(f"reset {item}")
    for item in operator:
        print(f"removed file {item}")
    return 0


def cmd_override_external_nets(args: argparse.Namespace) -> int:
    """Print the external network names declared in one override file
    (one per line). Used by the bash dispatcher to skip overrides whose
    addon networks don't exist yet."""
    for net in gen_override.external_networks(Path(args.file)):
        print(net)
    return 0


def cmd_override_services(args: argparse.Namespace) -> int:
    """Print the core services one add-on override attaches (one per line), for
    `addon start` to recreate the running ones."""
    for service in gen_override.attached_services(Path(args.file)):
        print(service)
    return 0


def cmd_addon_core_joins(args: argparse.Namespace) -> int:
    """Write the core override of every active add-on again, with the services of the
    confirmed pairings, and print the core services named in one before or after (one per
    line), for the realm sync's commands to bring the running ones onto their networks."""
    try:
        services = gen_override.refresh_addon_joins(
            Path(args.config_dir), Path(args.repo_root)
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    for service in services:
        print(service)
    return 0


def cmd_me_module_ca_due(args: argparse.Namespace) -> int:
    """Exit 0 when a `me-web` that started at --started-at (`State.StartedAt` of `docker
    inspect`) has to start again to trust the module CAs as they are now, 1 when not, 2
    when the time cannot be read (lib/me_area.py)."""
    from . import me_area  # it imports realm_sync, which imports the render path

    due = me_area.reload_due(Path(args.config_dir), args.started_at)
    if due is None:
        print(f"ERROR: not a start time of a container: {args.started_at!r}", file=sys.stderr)
        return 2
    return 0 if due else 1


def cmd_npm_provision(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    # The profiles of a partial `start` (--profiles=LIST); without them, every profile of
    # the installation counts.
    started = (
        {p.strip() for p in args.profiles.split(",") if p.strip()} if args.profiles else None
    )
    if not npm_provision.provision_npm_hosts(tree, config_dir, repo_root, started):
        return 1
    return 0


def cmd_module_tls_release(args: argparse.Namespace) -> int:
    """Write the override of the platform certificates again and print `released` when it is
    not needed any more (gen_override.generate_module_tls_override)."""
    try:
        path = gen_override.generate_module_tls_override(Path(args.config_dir))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if path is None:
        print("released")
    return 0


def cmd_proxy_list(args: argparse.Namespace) -> int:
    """Host name -> internal target for every interface (lib/ingress.py): what an
    external proxy forwards, what the bundled proxy serves."""
    config_dir = Path(args.config_dir)
    tree = envtree.load_config_dir_tree(config_dir, Path(args.repo_root))
    provider = tree.get("", {}).get("REVERSE_PROXY_PROVIDER") or "internal_nginx"
    if args.if_external and provider != "external_proxy":
        return 0
    try:
        found = ingress.routes(tree, config_dir, Path(args.repo_root))
    except ingress.IngressError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    from . import sign_in

    main, note = sign_in.entry_and_note(tree, found)
    if note:
        print(f"NOTE: {note}", file=sys.stderr)
    entry = (main.hostname, main.target) if main is not None else None
    if args.json:
        print(ingress.to_json(provider, found, entry))
    else:
        if args.if_external:
            print("Forwards to set up at the external proxy (papaia-ctl proxy list):")
        print(ingress.format_table(provider, found, entry), end="")
        if args.if_external:
            print(external_proxy.proxy_list_note())
    return 0


def cmd_events_list(args: argparse.Namespace) -> int:
    """`papaia-ctl events list`: the event deliveries between add-ons and their signing
    secrets (lib/events.py), read only, never a secret value. With --check, exit 1 when a
    secret is missing, invalid or used by no delivery."""
    doc = events.listing(Path(args.config_dir), Path(args.repo_root))
    if args.json:
        print(json.dumps(doc, indent=2, sort_keys=True))
    else:
        print(events.format_listing(doc))
    if args.check and doc["problems"]:
        for problem in doc["problems"]:
            print(f"WARNING: {problem}", file=sys.stderr)
        return 1
    return 0


def cmd_events_rotate(args: argparse.Namespace) -> int:
    """`papaia-ctl events rotate`: replace the signing secret of one delivery; the
    consumer accepts the old one until the overlap window ends (lib/events.py)."""
    try:
        delivery, not_after = events.rotate(
            Path(args.config_dir), Path(args.repo_root), args.entry, args.consumer,
            overlap_hours=args.overlap_hours, correlation=args.correlation_id,
        )
    except events.EventsError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(
        f"Rotated the secret of {delivery.entry} -> {delivery.consumer}; the old one is"
        f" accepted until {not_after.strftime('%Y-%m-%dT%H:%M:%SZ')}."
    )
    print(
        f"Start the receiver first, then the sender: 'papaia-ctl addon start"
        f" {delivery.consumer}', then 'papaia-ctl addon start {delivery.provider}'."
    )
    return 0


def cmd_secrets_rotate(args: argparse.Namespace) -> int:
    """Replace one stored secret: the proxy's gate secret (lib/paperless_gate.py) or the
    key sealing the connection registry's credentials (lib/connect_profile.py)."""
    from . import connect_profile

    config_dir = Path(args.config_dir)
    targets = (*paperless_gate.ROTATE_TARGETS, *connect_profile.ROTATE_TARGETS)
    if args.target not in targets:
        print(
            f"ERROR: unknown secret '{args.target}'; this command rotates: {', '.join(targets)}",
            file=sys.stderr,
        )
        return 2
    if args.target in connect_profile.ROTATE_TARGETS:
        try:
            summary = connect_profile.rotate_credentials(
                config_dir, correlation=args.correlation_id
            )
        except (connect_profile.ConnectError, images.ImageError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        print(f"Rotated the secret {args.target}: {summary}")
        return 0
    try:
        paperless_gate.rotate(config_dir, args.target, correlation=args.correlation_id)
    except paperless_gate.GateError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except images.ImageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"Rotated the secret {args.target}.")
    root = common.parse_env_file(config_dir / ".env")
    project = root.get("COMPOSE_PROJECT_NAME") or "papaia"
    if paperless_gate.reload_proxy(project):
        print("The proxy uses the new secret.")
    else:
        print("The proxy does not run here; it uses the new secret when it starts.")
    print(
        "The Paperless gate reads it when the add-on starts again:"
        " papaia-ctl addon start paperless"
    )
    return 0


def cmd_model_keys_sync(args: argparse.Namespace) -> int:
    """After `up`: delete the module keys revoked while LiteLLM was down and give every
    active module the key its model needs call for (docs/model-gateway.md). Prints one
    `MODEL_KEY_CHANGED=<add-on>` line per add-on whose key changed, for `start` to start
    them again. Exit 1 when LiteLLM cannot be reached or the key of an add-on could not be
    checked (the other add-ons are still served); nothing to do without a model gateway.
    Without LiteLLM, agentgateway's configuration is the only place a key counts: exit 1
    as well when it cannot be written."""
    from . import agentgateway, model_gateway, model_routes

    config_dir = Path(args.config_dir)
    if not model_routes.gateway_on(config_dir):
        return 0
    own = model_routes.issues_own_keys(config_dir)
    written = True
    try:
        admin = None
        if not own:
            admin = model_gateway.connect(config_dir)
            model_gateway.wait_ready(admin, timeout=args.timeout)
        changed, failed = model_gateway.sync(
            config_dir, Path(args.repo_root), admin, correlation=model_gateway.new_correlation()
        )
    except model_gateway.ModelGatewayError as exc:
        print(f"ERROR: module keys: {exc}", file=sys.stderr)
        return 1
    finally:
        # agentgateway takes the same keys, also after a sync that stopped half way.
        written = agentgateway.refresh(config_dir, Path(args.repo_root))
    # The same warning as at `addon start`, for the workplace: its key is judged by the
    # classes it declares, so a route below them refuses every request.
    cli_addon.report_core_route_classes(config_dir, Path(args.repo_root))
    for name in changed:
        services = model_gateway.core_services(name)
        if services:
            # A core module: its services are started again by `start`, not as an add-on.
            print(f"MODEL_KEY_CHANGED_CORE={' '.join(services)}")
        elif name not in model_gateway.KEY_FILES:  # such a key counts without a new start
            print(f"MODEL_KEY_CHANGED={name}")
    for name in failed:
        print(f"ERROR: module keys: addon '{name}': its model key could not be checked "
              "(see the log above)", file=sys.stderr)
    return 1 if failed or (own and not written) else 0


def cmd_replay_chat_sync(args: argparse.Namespace) -> int:
    """After `up`: the fixed role papaia-replay-chat and its login in the running chat
    database (docs/replay.md). Exit 1 when the database refused it; nothing to do while
    the profile lifecycle or librechat is off or the database runs on another host."""
    from . import replay_access

    try:
        state = replay_access.sync_chat_role(Path(args.config_dir))
    except replay_access.ReplayAccessError as exc:
        print(f"ERROR: papaia-replay: {exc}", file=sys.stderr)
        return 1
    if state == "absent":
        print("WARN: papaia-replay: the chat database does not run on this host; its role "
              "was not checked", file=sys.stderr)
    return 0


def cmd_join_stack_network(args: argparse.Namespace) -> int:
    """Attach the container papaia-ctl runs in to the stack's network (a no-op on the
    host). A failure is a warning: the provisioning steps then report what they skip."""
    tree = envtree.load_config_dir_tree(Path(args.config_dir), Path(args.repo_root))
    network = tree.get("", {}).get("DOCKER_NETWORK") or stack_network.DEFAULT_NETWORK
    done, message = stack_network.join(network)
    if not done:
        print(f"WARNING: cannot join {network}: {message}", file=sys.stderr, flush=True)
    elif message:
        print(message, flush=True)
    return 0 if done else 1


def cmd_keycloak_role_sync(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    if not keycloak_role_sync.sync_roles(tree, config_dir, repo_root):
        return 1
    # The realm sync of declared clients, roles and exchange scopes follows on every start.
    return 0 if realm_sync.sync(tree, config_dir, repo_root) == 0 else 1


def cmd_realm_sync(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    return realm_sync.sync(tree, config_dir, repo_root, check=args.check)


def cmd_realm_keys_apply(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    return realm_sync.apply_keys(tree, config_dir, repo_root, args.module)


def _running_containers(project: str, service: str | None = None) -> list[str] | None:
    """The running containers of a compose project (one service of it), None when Docker
    cannot be asked: then nothing may be assumed stopped."""
    argv = ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}",
            "--filter", "status=running"]  # fmt: skip
    if service:
        argv += ["--filter", f"label=com.docker.compose.service={service}"]
    done = status.run_command(argv)
    return done.stdout.split() if done.returncode == 0 else None


def _running_on_nodes(config_dir: Path, repo_root: Path, module: str,
                     addon_project: str,
                     core: tuple[str, tuple[str, ...]] | None = None) -> str | None:
    """In a distributed installation: why accept-loss may not go ahead, None when
    papaia-lifecycle and the add-on are stopped on the nodes the topology places them on.
    A node that cannot be asked counts as running. `core`: (profile, services) when the
    module is a core service of the controller."""
    try:
        cl = cluster.load(config_dir, repo_root)
    except cluster.ClusterError as exc:
        return f"the topology cannot be read ({exc}); nothing was changed."
    addon_node = cl.topology.controller
    for entry in deployment.active_addons(deployment.load(config_dir)):
        if entry.get("name") == module:
            addon_node = topology.addon_node(cl.topology, entry)
    own = (f"add-on '{module}'", addon_node,
           lambda m: m.get("kind") == "addon" and (m.get("name") == module
                                                   or m.get("compose_project") == addon_project),
           None, f"papaia-ctl addon stop {module}")  # fmt: skip
    if core is not None:
        profile, services = core
        own = (f"'{module}'", cl.topology.controller, lambda m: m.get("kind") == "core",
               set(services), f"papaia-ctl stop --profiles={profile}")
    checks = (
        ("papaia-lifecycle", cl.topology.node_of("lifecycle"),
         lambda m: m.get("kind") == "core", {"papaia-lifecycle"},
         "papaia-ctl stop --profiles=lifecycle"),
        own,
    )  # fmt: skip
    reports: dict[str, dict | None] = {}
    for what, node, is_module, services, stop in checks:
        if node not in reports:
            reports[node], _reason = cluster._node_json(cl, node, "status")
        report = reports[node]
        if report is None:
            return (f"node '{node}' cannot be asked whether {what} runs. Stop it there "
                    f"('{stop}'), make the node reachable, then run accept-loss again; "
                    "nothing was changed.")  # fmt: skip
        for item in report.get("modules") or []:
            if not isinstance(item, dict) or not is_module(item):
                continue
            for container in item.get("containers") or []:
                if (services is None or container.get("service") in services) and \
                        container.get("state") in ("running", "restarting"):
                    return (f"{what} is running on node '{node}'. Stop it first ('{stop}'), "
                            "then run accept-loss again; nothing was changed.")
    return None


def _loss_warning(folder: Path, module: str, recorded: int) -> list[str]:
    """What accepting the loss means, said before anything is done, with the person
    erasures the core journaled (lib/erasure_journal.py person_erasures)."""
    lines = [
        f"WARNING: {recorded} erasure entr{'y' if recorded == 1 else 'ies'} of '{module}' "
        f"{'is' if recorded == 1 else 'are'} lost; persons erased in them may reappear in "
        f"{module} and will not be erased again; re-run those erasures.",
    ]
    erasures, unreadable = erasure_journal.person_erasures(folder)
    if erasures:
        lines.append("Person erasures the core journaled (papaia-ctl person status "
                     "<request> names the person; those after the restored backup are the "
                     "ones to re-run):")  # fmt: skip
        lines += [f"  {day}  {request}" for day, request in erasures]
    else:
        lines.append("The core journals name no person erasure; find them in the audit "
                     "trail (operation person.erase).")  # fmt: skip
    if unreadable:
        lines.append(f"Not read: the core journal(s) {', '.join(unreadable)}; the list may be "
                     "incomplete.")  # fmt: skip
    return lines


def _confirm_not_applied(config_dir: Path, module: str, records: list[dict],
                         confirmed: bool) -> int:
    """The operator repeated the deletions a restore without an erasure journal could not
    apply, or accepts that they are back: one audit row, then `doctor` stops warning."""
    for record in records:
        print(f"WARNING: {erasure_targetless.describe(module, record)}.")
    if not confirmed:
        print(f"{erasure_targetless.advice(module, [r['reason'] for r in records])}.")
        print("ERROR: accept-loss needs --confirm; nothing was changed (docs/lifecycle.md).",
              file=sys.stderr)
        return 2
    try:
        with realm_sync.AuditLog(realm_sync.audit_path(config_dir),
                                 realm_sync.new_correlation_id(),
                                 writer="papaia-ctl/erasure-journal") as log:
            log.write(
                realm_sync.Change("erasure_journal", module, "loss accepted", "accept_loss"),
                "allowed", host=True, detail={"count": len(records)},
            )
        erasure_targetless.confirm(config_dir, module)
    except (realm_sync.RealmSyncError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}; doctor still warns.", file=sys.stderr)
        return 1
    print(f"Confirmed for '{module}': doctor no longer warns about these deletions.")
    return 0


def cmd_erasure_journal_accept_loss(args: argparse.Namespace) -> int:
    """The operator accepts that an add-on's lost erasure journal is not coming back
    (journal_missing with neither mirror nor local copy); without such a loss, confirms
    the deletions a restore could not apply (_confirm_not_applied). Fail-closed: only with
    --confirm, with papaia-lifecycle and the add-on stopped, and with the audit row written
    first; then the empty journal is created. `epoch` stays papaia-lifecycle's. What it
    means is said first: persons erased in the lost entries may reappear and the start
    gate will not erase them again."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    module = args.module
    try:
        folder, recorded = erasure_journal.loss_to_accept(config_dir, module)
    except erasure_journal.ErasureJournalError as exc:
        try:
            not_applied = erasure_targetless.load(config_dir).get(module)
        except ValueError as damaged:
            print(f"ERROR: {damaged}", file=sys.stderr)
            return 2
        if not_applied:
            return _confirm_not_applied(config_dir, module, not_applied, args.confirm)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    for line in _loss_warning(folder, module, recorded):
        print(line)
    try:
        other_cases = erasure_targetless.load(config_dir).get(module, [])
    except ValueError:
        other_cases = []
    for record in other_cases:
        print(f"Another case is open for '{module}' and is confirmed on its own: "
              f"{erasure_targetless.describe(module, record)}.")
    if not args.confirm:
        print("ERROR: accept-loss needs --confirm; nothing was changed (docs/lifecycle.md).",
              file=sys.stderr)  # fmt: skip
        return 2
    project = status.compose_project(config_dir)
    addon_project = deployment.addon_project_of(config_dir, repo_root, module) or module
    # A core service with a journal of its own runs in the core project: the workplace
    # (lib/core_journal.py) and those that apply theirs (erasure_journal.CORE_MODULES).
    workplace = core_journal.module(module)
    core = (workplace.profile, (workplace.backend,)) if workplace else next(
        ((profile, services) for profile, (name, services)
         in erasure_journal.CORE_MODULES.items() if name == module), None)
    # papaia-lifecycle and the add-on may run on other nodes: those are asked.
    local: tuple = ()
    if not topology.is_distributed(config_dir):
        if core is None:
            own = (f"add-on '{module}'", _running_containers(addon_project),
                   f"papaia-ctl addon stop {module}")
        else:
            found = [_running_containers(project, service) for service in core[1]]
            own = (f"the {workplace.title}" if workplace else f"'{module}'",
                   None if None in found else [c for ids in found for c in ids],
                   f"papaia-ctl stop --profiles={core[0]}")
        local = (("papaia-lifecycle", _running_containers(project, "papaia-lifecycle"),
                  "papaia-ctl stop --profiles=lifecycle"), own)
    if not local:
        refused = _running_on_nodes(config_dir, repo_root, module, addon_project, core)
        if refused is not None:
            print(f"ERROR: {refused}", file=sys.stderr)
            return 2
    for what, running, stop in local:
        if running is None:
            print(f"ERROR: Docker cannot be asked whether {what} runs; nothing was changed.",
                  file=sys.stderr)  # fmt: skip
            return 2
        if running:
            print(f"ERROR: {what} is running. Stop it first ('{stop}'), then run accept-loss "
                  "again; nothing was changed.", file=sys.stderr)  # fmt: skip
            return 2
    # The decision is recorded before anything changes; without the row nothing changes.
    try:
        with realm_sync.AuditLog(realm_sync.audit_path(config_dir),
                                 realm_sync.new_correlation_id(),
                                 writer="papaia-ctl/erasure-journal") as log:  # fmt: skip
            log.write(
                realm_sync.Change("erasure_journal", module, "loss accepted", "accept_loss"),
                "allowed", host=True, detail={"count": recorded},
            )  # fmt: skip
    except (realm_sync.RealmSyncError, OSError) as exc:
        print(f"ERROR: the audit row could not be written ({exc}); nothing was changed.",
              file=sys.stderr)  # fmt: skip
        return 2
    try:
        erasure_journal.accept_loss(config_dir, module)
    except (erasure_journal.ErasureJournalError, OSError) as exc:
        print(f"ERROR: the decision is recorded, the empty journal not created: {exc}",
              file=sys.stderr)  # fmt: skip
        return 1
    if workplace:
        again = f"the {workplace.title} ('papaia-ctl start')"
    else:
        again = f"{'the add-on' if core is None else 'the service'} again ('{module}' opens)"
    print(f"The loss of {recorded} journal entr{'y' if recorded == 1 else 'ies'} of "
          f"'{module}' is recorded and an empty journal created. Start papaia-lifecycle and "
          f"{again}, then re-run the erasures above that came after the restored backup "
          "(docs/lifecycle.md).")  # fmt: skip
    if other_cases:
        print(f"This did not confirm the other case of '{module}' above: run accept-loss "
              "again for it once its deletions are repeated.")
    return 0


def cmd_post_restore(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    tree = envtree.load_config_dir_tree(config_dir, Path(args.repo_root))
    return post_restore.main(tree, config_dir, args.since)


def cmd_erasure_verify_plan(args: argparse.Namespace) -> int:
    """The add-on checks of `person verify-erasures`, one tab-separated line each."""
    from . import erasure_verify as ev

    try:
        lines = ev.plan(
            Path(args.config_dir), Path(args.repo_root), Path(args.work),
            since_raw=args.since, trigger=args.trigger, point=args.restore_point,
        )  # fmt: skip
    except ev.NotApplicable:
        return 3
    except ev.VerifyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    return 0


def cmd_erasure_verify_finish(args: argparse.Namespace) -> int:
    """Compare, record, hold or lift the start gate; exit 0 clean, 1 findings, 2 not
    every part checked. After a restore 4 while the gate is held, 5 when it could not be."""
    from . import erasure_verify as ev

    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    try:
        tree = envtree.load_config_dir_tree(config_dir, repo_root)
        result = ev.finish(config_dir, repo_root, Path(args.work), tree)
    except ev.VerifyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True) if args.json else ev.render(result))
    if result["trigger"] is not None and result["hold"] in ("set", "kept", "failed"):
        return ev.NOT_HELD if result["hold"] == "failed" else ev.HELD
    return int(result["exit_code"])


def cmd_erasure_verify_ack(args: argparse.Namespace) -> int:
    from . import erasure_verify as ev

    try:
        return ev.acknowledge(Path(args.config_dir), args.reason)
    except ev.VerifyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def cmd_erasure_verify_keycloak(args: argparse.Namespace) -> int:
    """The Keycloak step of `person verify-erasures` (an admin step: in the one-shot
    container on the host). One JSON line: account ids with `enabled`, or the groups of
    the accounts `--groups-for` names. It reads no key; papaia-ctl matches the ids."""
    from . import erasure_verify as ev

    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    try:
        tree = envtree.load_config_dir_tree(config_dir, repo_root)
        doc = ev.keycloak_step(tree, config_dir, args.groups_for)
    except ev.VerifyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(doc, sort_keys=True))
    return 0


def cmd_halt(args: argparse.Namespace) -> int:
    """The platform halt (lib/halt.py); reads no configuration but the folder itself, so it
    works while every service, Keycloak included, is down."""
    return halt.main(Path(args.config_dir), args.action, args.reason, as_json=args.json)


def cmd_checks(args: argparse.Namespace) -> int:
    """Operator alerting (lib/checks.py): run the checks that are due, list them, or keep
    the timer of the host that runs them."""
    from . import checks

    return checks.main(
        Path(args.config_dir),
        Path(args.repo_root),
        args.action,
        as_json=args.json,
        mail=not args.no_mail,
        every_check=args.all,
    )


def cmd_delegation_lifetime(args: argparse.Namespace) -> int:
    """The delegation lifetime of the installation (lib/delegation_lifetime.py): shown
    without values, set with them. Reads the root .env and the settings file only, so it
    works while Keycloak is down; realm sync and catalog render apply a change."""
    return delegation_lifetime.main(
        Path(args.config_dir),
        args.idle_days,
        args.max_days,
        show=args.show,
        as_json=args.json,
    )


def cmd_service_account_list(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    tree = envtree.load_config_dir_tree(config_dir, Path(args.repo_root))
    return service_accounts.list_accounts(tree, config_dir, as_json=args.json)


def cmd_report_permissions(args: argparse.Namespace) -> int:
    """`papaia-ctl report permissions`: papaia-audit builds the report (as its read-only
    report account) and this prints it unchanged; no master admin, no realm read here.
    0 printed, 3 refused by papaia-audit, 1 papaia-audit unavailable or the report not
    buildable, 2 invalid input."""
    try:
        token = access_report.read_token(args.token_file)
        return access_report.run(
            args.by,
            args.format,
            token,
            access_report.service_gate(Path(args.config_dir)),
            sys.stdout,
        )
    except access_report.AuditUnavailable as exc:
        print(f"papaia-audit unavailable: {exc}", file=sys.stderr, flush=True)
        return 1
    except access_report.ReportError as exc:
        print(f"Report refused: {exc}", file=sys.stderr, flush=True)
        return 2


def cmd_report_confirm(args: argparse.Namespace) -> int:
    """`papaia-ctl report confirm`: one recertification through papaia-audit. 0 confirmed,
    3 refused by papaia-audit, 1 papaia-audit unavailable, 2 invalid input."""
    try:
        token = access_report.read_token(args.token_file)
        gate = access_report.service_gate(Path(args.config_dir))
        return access_report.confirm(args.key, args.digest, token, gate, sys.stdout)
    except access_report.AuditUnavailable as exc:
        print(f"papaia-audit unavailable: {exc}", file=sys.stderr, flush=True)
        return 1
    except access_report.ReportError as exc:
        print(f"Confirmation refused: {exc}", file=sys.stderr, flush=True)
        return 2


def cmd_breakglass(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    tree = envtree.load_config_dir_tree(config_dir, Path(args.repo_root))
    return breakglass.main(
        args.action, tree, config_dir, address=args.address,
        test_password_file=args.test_password_file, repo_root=Path(args.repo_root),
    )


def cmd_breakglass_step(args: argparse.Namespace) -> int:
    """The step of `breakglass create|rotate|status` that runs in the one-shot container
    (lib/breakglass.py `_run_in_container`). The password of `create` and `rotate` is read
    from standard input, one line; a terminal on standard input is refused."""
    config_dir = Path(args.config_dir)
    password = None
    if args.action != "status":
        if sys.stdin is None or sys.stdin.isatty():
            print("Refused: the password is read from a pipe, not a terminal", file=sys.stderr)
            return 2
        password = sys.stdin.readline().strip()
    tree = envtree.load_config_dir_tree(config_dir, Path(args.repo_root))
    return breakglass.run_step(
        args.action, tree, config_dir, address=args.address,
        correlation=args.correlation_id, password=password,
    )


def cmd_keycloak_console(args: argparse.Namespace) -> int:
    from . import idp_console

    config_dir = Path(args.config_dir)
    tree = envtree.load_config_dir_tree(config_dir, Path(args.repo_root))
    return idp_console.main(
        args.action, tree, config_dir, minutes=args.minutes, reason=args.reason,
        requested_by=args.requested_by,
    )  # fmt: skip


def cmd_startgate_open(args: argparse.Namespace) -> int:
    from . import startgate

    config_dir = Path(args.config_dir)
    tree = envtree.load_config_dir_tree(config_dir, Path(args.repo_root))
    return startgate.main(
        tree, config_dir, reason=args.reason, requested_by=args.requested_by,
        confirmed_by=args.confirmed_by,
    )  # fmt: skip


def cmd_startgate_acknowledge(args: argparse.Namespace) -> int:
    from . import startgate

    config_dir = Path(args.config_dir)
    tree = envtree.load_config_dir_tree(config_dir, Path(args.repo_root))
    return startgate.main(tree, config_dir, reason=args.reason, by=args.by, action="acknowledge")


def cmd_startgate_unreplayed(args: argparse.Namespace) -> int:
    from . import startgate_unreplayed

    return startgate_unreplayed.main(
        Path(args.config_dir), Path(args.repo_root), action=args.action, reason=args.reason,
        requested_by=args.requested_by, confirmed_by=args.confirmed_by, checked=args.checked,
        by=args.by,
    )  # fmt: skip


def cmd_startgate_node(args: argparse.Namespace) -> int:
    """The node's part of `startgate-unreplayed`, the request as JSON on stdin."""
    from . import startgate_unreplayed

    config_dir = Path(args.config_dir)
    tree = envtree.load_config_dir_tree(config_dir, Path(args.repo_root))
    request = startgate_unreplayed.read_request(sys.stdin.buffer)
    return startgate_unreplayed.on_node(tree, config_dir, request)


def cmd_service_account_rotate(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    tree = envtree.load_config_dir_tree(config_dir, Path(args.repo_root))
    return service_accounts.rotate(tree, config_dir, args.id, grace=args.grace)


# ─────────────────────────────────────────────────────────────────────────
# backup / restore
#
# Output is TSV so the bash dispatcher can consume it with `read` and without
# a JSON parser -- same contract as override-external-nets above.
# ─────────────────────────────────────────────────────────────────────────


def _fail(exc: Exception) -> int:
    print(f"ERROR: {exc}", file=sys.stderr)
    return 3


def _resolve_backup_dir(config_dir: Path, override: str | None) -> Path:
    """--backup-dir wins; otherwise PAPAIA_BACKUP_DIR from the config bundle's
    root .env, which setup stamps as <PAPAIA_WORKSPACE_DIR>/backup."""
    if override:
        return Path(override).expanduser()
    value = common.parse_env_file(config_dir / ".env").get("PAPAIA_BACKUP_DIR", "")
    if not value or common.is_placeholder(value):
        raise backup.BackupError(
            "PAPAIA_BACKUP_DIR is not set in the root .env. Pass --backup-dir=PATH,"
            " or re-run 'papaia-ctl setup --backup-dir=PATH'."
        )
    return Path(value).expanduser()


_RELEASE_VERSION = re.compile(r"^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-[0-9A-Za-z.-]{1,64})?$")


def cmd_ctl_runtime_prune(args: argparse.Namespace) -> int:
    """`upgrade --finalize`: remove the runtime environments of papaia-ctl that neither
    `current` nor a restore point needs, the host's and those of a container. A restore
    point needs the environment of the runtime.lock of its release (tag
    v<papaia_version>), which `rollback` goes back to."""
    repo_root = Path(args.repo_root)
    keep: set[str] = set()
    try:
        backup_dir = _resolve_backup_dir(Path(args.config_dir), None)
        versions = {str(entry.get("papaia_version") or "")
                    for entry in backup.load_index(backup_dir)["backups"]}
    except backup.BackupError as exc:
        print(f"WARNING: {exc}; only the current runtime environment is kept.",
              file=sys.stderr)
        versions = set()
    for version in sorted(v for v in versions if _RELEASE_VERSION.match(v)):
        lock = git_show(repo_root, f"v{version}:tools/{ctl_runtime.LOCK_NAME}")
        if lock is not None:
            keep.add(hashlib.sha256(lock).hexdigest())
        elif git_show(repo_root, f"v{version}:") is None:
            # The tag is not in this checkout (a shallow clone, tags not fetched): which
            # environment that restore point needs is unknown, so none is removed.
            print(f"WARNING: the release tag v{version} of a restore point is not in "
                  f"{repo_root} (git fetch --tags); no runtime environment of papaia-ctl "
                  "was removed.", file=sys.stderr)
            return 0
    for folder in (ctl_runtime.RUNTIME_NAME, ctl_runtime.CONTAINER_RUNTIME_NAME):
        for name in ctl_runtime.prune(str(repo_root / "tools" / folder), keep):
            print(f"Runtime environment {folder}/{name[:12]} removed; no restore point "
                  "needs it.")
    return 0


def git_show(repo_root: Path, spec: str) -> bytes | None:
    """`git show <rev>:<path>` of the checkout, or None when the release has no such file.
    `<rev>:` (the root tree) tells a missing tag from a release without the file."""
    done = subprocess.run(
        ["git", "-C", str(repo_root), "show", spec], capture_output=True, check=False,
        timeout=60,
    )
    return done.stdout if done.returncode == 0 else None


def cmd_backup_dir(args: argparse.Namespace) -> int:
    try:
        print(_resolve_backup_dir(Path(args.config_dir), args.backup_dir))
    except backup.BackupError as exc:
        return _fail(exc)
    return 0


def cmd_backup_plan(args: argparse.Namespace) -> int:
    from . import startgate_seed  # it imports papaia_kit, which a node does not have

    config_dir = Path(args.config_dir)
    try:
        backup_dir = _resolve_backup_dir(config_dir, args.backup_dir)
        existing = backup.parse_existing_volumes(
            Path(args.existing_volumes) if args.existing_volumes else None
        )
        plan = backup.build_plan(
            config_dir, Path(args.repo_root), backup_dir, existing=existing
        )
        if args.only:
            plan = backup.scope_plan(plan, args.only)
        left_out = backup.parse_exclusions(args.exclude_volume)
        if left_out:
            plan = backup.exclude_volumes(plan, left_out)
        # Before anything is written: no recipient, no confirmed target or no room means
        # no snapshot directory at all (BE-14, RE-33).
        plan.recipients = backup_crypt.require_recipients(config_dir)
        if args.rollback_key:
            # R0 of an upgrade: also encrypted to the run's rollback key (BE-11, RE-11).
            if args.only:
                raise backup.BackupError("--rollback-key is for a whole restore point only")
            extra = rollback_key.recipient(config_dir, args.rollback_key)
            if any(r.name == extra.name or r.key == extra.key for r in plan.recipients):
                raise backup.BackupError(
                    f"The rollback key collides with recipient {extra.name!r}"
                )
            plan.recipients = [*plan.recipients, extra]
        backup_crypt.check_target(config_dir, backup_dir)
        backup_crypt.check_free_space(backup_dir)
        space_notes = backup.space_warnings(
            plan,
            backup.read_volume_sizes(Path(args.volume_sizes) if args.volume_sizes else None),
            shutil.disk_usage(backup_dir).free,
        )
        plan.journal = startgate_seed.mark(config_dir, Path(args.repo_root), backup_dir)
        common.ensure_dir(plan.snapshot / "volumes")
        common.ensure_dir(plan.snapshot / "binds")
        backup.write_plan(plan)
    except rollback_key.RollbackKeyError as exc:
        return _fail(exc)
    except backup.SelectionError as exc:
        # Before anything is written: a selection that cannot be met leaves no
        # snapshot directory behind, let alone an archive.
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except backup.BackupError as exc:
        return _fail(exc)
    for name in plan.skipped:
        print(f"WARNING: declared volume does not exist, skipping: {name}", file=sys.stderr)
    workspace = common.parse_env_file(config_dir / ".env").get("PAPAIA_WORKSPACE_DIR", "")
    for addon, paths in backup.missing_by_addon(plan.missing_dirs).items():
        print(f"WARNING: {addon_data.missing_warning(addon, paths, workspace)}", file=sys.stderr)
    for entry in plan.excluded:
        if entry["reason"] == backup.OPERATOR_EXCLUSION:
            print(
                f"WARNING: volume {entry['volume']} is {backup.OPERATOR_EXCLUSION}: it is not "
                "part of this restore point, and a restore does not bring its data back "
                "(restore --restart-clean and a rollback delete the volume).",
                file=sys.stderr,
            )
    for note in space_notes:
        print(f"WARNING: {note}", file=sys.stderr)
    _sweep_rollback_keys(config_dir, keep=args.rollback_key)
    if len(plan.recipients) == 1:
        print(
            "WARNING: only one backup recipient; a lost key makes every point unreadable."
            " Add a second one (emergency key).",
            file=sys.stderr,
        )
    print(f"SNAPSHOT\t{plan.snapshot}")
    if plan.scope:
        print(f"SCOPE\t{','.join(plan.scope)}")
    for artifact in plan.artifacts:
        print(f"{artifact.kind}\t{artifact.archive}\t{artifact.source}\t{artifact.owner}")
    return 0


def _sweep_rollback_keys(config_dir: Path, keep: str | None = None) -> None:
    """Remove rollback keys whose time is over (lib/rollback_key.py). A problem here is
    reported and never stops the command that asked for it; `doctor rollback_window`
    fails for a key that stays past its window."""
    try:
        state = upgrade_stages.load_state(config_dir)
        for upgrade_id in rollback_key.sweep(config_dir, state, keep=keep):
            print(f"Rollback key of upgrade {upgrade_id} deleted: its time is over.",
                  file=sys.stderr)
    except (rollback_key.RollbackKeyError, upgrade_stages.StageError, OSError) as exc:
        print(f"WARNING: rollback keys not checked: {exc}", file=sys.stderr)


def cmd_rollback_key(args: argparse.Namespace) -> int:
    """The rollback key of an upgrade run (lib/rollback_key.py).

    create    a new key pair; prints the upgrade id it belongs to
    identity  the private key of a run, to standard output only when that is no terminal
    discard   remove a key made for a run that never began
    sweep     remove keys whose time is over
    purge     remove every key (recover-snapshot: they came back with a snapshot)"""
    config_dir = Path(args.config_dir)
    try:
        if args.action == "create":
            rollback_key.window_hours(config_dir)
            upgrade_id, _public = rollback_key.create(config_dir)
            print(upgrade_id)
        elif args.action == "identity":
            if sys.stdout.isatty():
                raise rollback_key.RollbackKeyError(
                    "The rollback key is never written to a terminal"
                )
            print(rollback_key.identity(config_dir, args.upgrade_id or ""))
        elif args.action == "discard":
            rollback_key.discard_unbegun(
                config_dir, rollback_key.check_id(args.upgrade_id),
                upgrade_stages.load_state(config_dir),
            )
        elif args.action == "sweep":
            _sweep_rollback_keys(config_dir)
        elif args.action == "purge":
            if args.reason != "recover-snapshot":
                raise rollback_key.RollbackKeyError("purge is for recover-snapshot only")
            print(rollback_key.purge(config_dir, args.reason))
    except (rollback_key.RollbackKeyError, upgrade_stages.StageError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_backup_finish(args: argparse.Namespace) -> int:
    from . import startgate_seed  # it imports papaia_kit, which a node does not have

    snapshot = Path(args.snapshot)
    try:
        backup_dir = _resolve_backup_dir(Path(args.config_dir), args.backup_dir)
        plan = backup.read_plan(snapshot)
        manifest = backup.write_manifest(
            snapshot,
            plan,
            backup.read_results(snapshot),
            papaia_version=envtree.resolve_platform_version(Path(args.repo_root)),
            sign_journal=functools.partial(
                startgate_seed.sign, Path(args.config_dir), Path(args.repo_root)),
        )
        # Unencrypted, next to the archives: the release to check out on a new host (RE-88).
        host_restore.write_release(
            snapshot, plan.backup_id, Path(args.repo_root), Path(args.config_dir)
        )
        entry = backup.record_backup(backup_dir, plan, manifest, args.result)
        _update_latest(backup_dir)
        backup_crypt.audit(
            Path(args.config_dir), "backup", "backup_written",
            {"id": entry["id"], "result": args.result, "artifacts": entry["artifacts"],
             "recipients": [r.name for r in plan.recipients],
             "excluded": len(plan.excluded), "scope": plan.scope},
            result="allowed" if args.result != "failed" else "error",
        )
    except backup.BackupError as exc:
        return _fail(exc)
    # Intermediate state; the manifest supersedes it. results.tsv stays as the
    # audit trail of which archives failed.
    (snapshot / backup.PLAN_NAME).unlink(missing_ok=True)
    print(f"ID\t{entry['id']}")
    print(f"SIZE_MB\t{entry['size_mb']}")
    print(f"ARTIFACTS\t{entry['artifacts']}")
    for missing in plan.missing_dirs:
        print(f"MISSING_DIR\t{missing['path']} ({missing['addon']})")
    return 0


def _update_latest(backup_dir: Path) -> None:
    """Move `<target>/latest` after the catalogue changed. A failure is reported: the
    restore points themselves are fine, and `restore --restore-point=latest` reads the
    catalogue, not the directory."""
    try:
        host_restore.update_latest(backup_dir)
    except (backup.BackupError, OSError) as exc:
        print(f"WARNING: {backup_dir}/{host_restore.LATEST_DIR} not updated: {exc}",
              file=sys.stderr)


def cmd_backup_prune(args: argparse.Namespace) -> int:
    if (args.retention_period_days is None) == (args.keep is None):
        print("ERROR: backup-prune needs --retention-period-days or --keep", file=sys.stderr)
        return 2
    try:
        backup_dir = _resolve_backup_dir(Path(args.config_dir), args.backup_dir)
        if args.keep is not None:
            removed = backup.prune_keep(backup_dir, args.keep)
        else:
            removed = backup.prune(backup_dir, args.retention_period_days)
        for backup_id in removed:
            backup_crypt.audit(
                Path(args.config_dir), "backup-prune", "backup_deleted",
                {"id": backup_id, "reason": "retention"}, effect="delete",
            )
        if removed:
            _update_latest(backup_dir)
    except backup.BackupError as exc:
        return _fail(exc)
    for backup_id in removed:
        print(backup_id)
    return 0


def cmd_backup_seal(args: argparse.Namespace) -> int:
    """Encrypt the tar.gz stream on standard input to <snapshot>/<archive>."""
    snapshot = Path(args.snapshot)
    try:
        plan = backup.read_plan(snapshot)
        if args.archive not in {a.archive for a in plan.artifacts}:
            raise backup.BackupError(f"{args.archive!r} is not an archive of this plan")
        if not plan.recipients:
            raise backup.BackupError("The plan names no recipient; nothing is written")
        digest = backup_crypt.seal(
            sys.stdin.buffer, snapshot / args.archive, [r.key for r in plan.recipients]
        )
        backup_crypt.record_checksum(snapshot, args.archive, digest)
    except backup.BackupError as exc:
        return _fail(exc)
    return 0


def cmd_backup_recipients(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    try:
        if args.action == "add":
            backup_crypt.add_recipient(config_dir, args.name or "", args.key or "")
            print(f"Recipient {args.name} added; it applies from the next backup on.")
        elif args.action == "remove":
            removed = backup_crypt.remove_recipient(config_dir, args.name or "")
            print(f"Recipient {removed.name} removed; the next backup is no longer readable "
                  "with its key.")
            try:
                backup_dir = _resolve_backup_dir(config_dir, args.backup_dir)
                points = backup_crypt.points_for_key(backup_dir, removed.key)
            except backup.BackupError:
                points = []
            if points:
                newest, taken = points[-1]
                print(f"Restore points taken up to {taken or 'an unknown date'} stay readable "
                      f"with it until retention or backup-delete removes them (the newest is "
                      f"{newest}, taken {taken or 'at an unknown date'}): "
                      f"{', '.join(point for point, _ in points)}")
        recipients = backup_crypt.load_recipients(config_dir)
    except backup.BackupError as exc:
        return _fail(exc)
    if args.action == "list":
        if not recipients:
            print("No backup recipient is configured.")
        for recipient in recipients:
            print(f"{recipient.name}\t{recipient.key}")
    return 0


def cmd_backup_keygen(args: argparse.Namespace) -> int:
    """Two key pairs (default names betrieb and notfall, for operations and emergencies):
    shown once on the terminal, never stored.

    Only the public keys are kept, and only after the operator typed back the last eight
    characters of the first private key, which proves it was written down."""
    config_dir = Path(args.config_dir)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("ERROR: keys are shown only on a terminal, never into a log or a pipe."
              " Run the command interactively.", file=sys.stderr)
        return 2
    try:
        names = [n.strip() for n in args.names.split(",") if n.strip()]
        if len(names) != 2 or len(set(names)) != 2:
            raise backup.BackupError("--names needs two different names")
        current = backup_crypt.load_recipients(config_dir)
        pairs = [(name, *backup_crypt.generate_pair()) for name in names]
        backup_crypt.parse_recipients(
            backup_crypt.format_recipients(
                [*current, *(backup.Recipient(n, r) for n, _i, r in pairs)]
            )
        )
    except backup.BackupError as exc:
        return _fail(exc)
    print("Two backup keys. Write each private key down or print it and keep the two")
    print("apart (operations at hand, emergency in a safe). They are shown only now and")
    print("are not stored anywhere by papaia-ctl.\n")
    for name, identity, recipient in pairs:
        print(f"  {name}")
        print(f"    private key: {identity}")
        print(f"    public key:  {recipient}\n")
    first_name, first_identity, _ = pairs[0]
    for _attempt in range(3):
        answer = input(f"Last eight characters of the private key '{first_name}': ").strip()
        if answer.upper() == first_identity[-8:]:
            break
        print("That does not match; check the copy.")
    else:
        print("ERROR: not confirmed; no recipient was stored.", file=sys.stderr)
        return 3
    print("\033[2J\033[H", end="")  # clear the screen the keys were shown on
    try:
        for name, _identity, recipient in pairs:
            backup_crypt.add_recipient(config_dir, name, recipient)
    except backup.BackupError as exc:
        return _fail(exc)
    print(f"Recipients {', '.join(names)} stored. Check the emergency key now:")
    print("  papaia-ctl backup key-check --identity=-   (paste the key, then Ctrl-D)")
    return 0


def cmd_backup_target(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    try:
        backup_dir = _resolve_backup_dir(config_dir, args.backup_dir)
        if args.action == "init":
            installation = backup_crypt.init_target(config_dir, backup_dir)
            print(f"{backup_dir} is the backup target of installation {installation}.")
        else:
            installation = backup_crypt.check_target(config_dir, backup_dir)
            print(f"{backup_dir} is this installation's backup target ({installation}).")
    except backup.BackupError as exc:
        return _fail(exc)
    return 0


def cmd_backup_key_check(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    try:
        backup_dir = _resolve_backup_dir(config_dir, args.backup_dir)
        identities = backup_crypt.read_identities(args.identity)
        point, names = backup_crypt.key_check(
            config_dir, backup_dir, identities, args.restore_point
        )
        # A write: the check updates the record of checked keys (KEY_CHECK_FILE).
        backup_crypt.audit(config_dir, "backup-key-check", "backup_key_checked",
                           {"id": point, "recipients": names})
    except backup.BackupError as exc:
        return _fail(exc)
    print(f"Key opens restore point {point} as recipient {', '.join(names) or '(unnamed)'}.")
    return 0


def cmd_backup_list(args: argparse.Namespace) -> int:
    try:
        backup_dir = _resolve_backup_dir(Path(args.config_dir), args.backup_dir)
        index = backup.load_index(backup_dir)
    except backup.BackupError as exc:
        return _fail(exc)
    backups = index.get("backups") or []
    if not backups:
        print(f"No restore points recorded in {backup_dir}.")
        return 0
    print(f"Restore points in {backup_dir}:")
    print(f"  {'ID':<21} {'CREATED (UTC)':<21} {'SIZE (MB)':>10}  {'RESULT':<8} SCOPE")
    for entry in sorted(backups, key=lambda b: str(b.get("created_at", ""))):
        print(
            f"  {str(entry.get('id', '')):<21}"
            f" {str(entry.get('created_at', '')):<21}"
            f" {str(entry.get('size_mb', '')):>10}"
            f"  {str(entry.get('result', '')):<8}"
            f" {', '.join(backup.entry_scope(entry)) or 'all'}"
        )
    return 0


def cmd_backup_delete(args: argparse.Namespace) -> int:
    # --restore-point is repeatable, and each value may itself be a
    # comma-separated list -- bash passes one flag per id, an operator may do
    # either.
    ids: list[str] = []
    for chunk in args.restore_point or []:
        ids.extend(part.strip() for part in chunk.split(",") if part.strip())
    try:
        backup_dir = _resolve_backup_dir(Path(args.config_dir), args.backup_dir)
        removed = backup.delete_backups(backup_dir, ids)
        _update_latest(backup_dir)
    except backup.BackupError as exc:
        return _fail(exc)
    for backup_id in removed:
        print(backup_id)
    return 0


def _check_release(entry: dict, release: dict | None, args: argparse.Namespace) -> list[str]:
    """Compare the point's release with the checkout. A whole restore replaces the
    configuration the checkout renders from and stops on another release
    (CheckoutMismatchError); a scoped one only warns. Returns the warnings."""
    point = entry.get("id")
    if release is None:
        return [f"Restore point {point} has no {host_restore.RELEASE_NAME} file (taken before"
                " it existed); the checkout is not compared with its release."]
    if not args.only:
        host_restore.check_checkout(release, Path(args.repo_root))
        return []
    current = host_restore.core_tag(Path(args.repo_root))
    if release["tag"] != current:
        return [f"Restore point {point} was taken with papaia {release['tag']}; this"
                f" checkout is {current}."]
    return []


def cmd_restore_unheld(args: argparse.Namespace) -> int:
    """`name<TAB>Compose project` of each add-on registered here that the restore point does
    not hold (lib/rollback_scope.py)."""
    config_dir = Path(args.config_dir)
    try:
        backup_dir = _resolve_backup_dir(config_dir, args.backup_dir)
        entry, _warnings = backup.resolve_restore_point(backup_dir, args.restore_point)
        manifest = backup.read_manifest(backup.snapshot_path(backup_dir, entry))
        found = rollback_scope.unheld(config_dir, Path(args.repo_root), manifest)
    except (backup.BackupError, rollback_scope.ScopeError, ValueError, OSError) as exc:
        return _fail(exc)
    for name, project in found:
        print(f"{name}\t{project}")
    return 0


def cmd_restore_resolve(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    try:
        backup_dir = _resolve_backup_dir(config_dir, args.backup_dir)
        entry, warnings = backup.resolve_restore_point(
            backup_dir, args.restore_point, whole_stack=not args.only
        )
        snapshot = backup.snapshot_path(backup_dir, entry)
        if not snapshot.is_dir():
            raise backup.BackupError(
                f"Restore point {entry.get('id')} is catalogued but its directory is"
                f" gone: {snapshot}"
            )
        manifest = backup.read_manifest(snapshot)
        if not args.only:
            backup.require_whole_stack(manifest)
            warnings.extend(backup.operator_exclusion_notes(manifest, entry.get("id")))
        # The release and the installation of the point, before the key is asked for and
        # before anything is touched (BE-18a, RE-88).
        # `restore` asks for the comparison; the key checks of `rollback` and `addon
        # rollback` run before the version is moved back and do not.
        release = host_restore.point_release(snapshot)
        host_restore.check_point_target(backup_dir, release, required=args.host_loss)
        if args.check_release or args.host_loss:
            warnings.extend(_check_release(entry, release, args))
        selection = backup.resolve_selection(manifest, args.only) if args.only else None
        restored = (selection.artifacts if selection is not None
                    else backup.manifest_artifacts(manifest))
        # Before the confirmation and before anything is touched. In a distributed installation
        # the volumes are on the nodes, which this host's Docker does not see.
        if not topology.is_distributed(config_dir):
            problem = addon_owner.restore_refusal(
                config_dir, Path(args.repo_root), restored, whole=not args.only)
            if problem:
                print(f"ERROR: {problem}", file=sys.stderr)
                return 2
        host_restore.check_request_log_can_be_erased(
            config_dir, Path(args.repo_root), restored, whole=not args.only)
        warnings.extend(host_restore.check_erased_stay_erased(
            config_dir, backup_dir, manifest, restored, whole=not args.only,
        ))
        if selection is not None and args.check_release:
            warnings.extend(backup.moved_dir_notes(
                selection.artifacts, config_dir, Path(args.repo_root)))
        identities = backup_crypt.read_identities(args.identity) if args.identity else None
        encrypted = backup_crypt.require_key(manifest, identities)
        if encrypted:
            chosen = selection.artifacts if selection is not None else (
                backup.manifest_artifacts(manifest)
            )
            # Before the stack is touched: the key opens every archive and none changed.
            backup_crypt.verify_archives(
                snapshot, manifest, [a.archive for a in chosen], identities or []
            )
    except (backup.ScopedRestorePointError, backup.EncryptedRestorePointError,
            host_restore.CheckoutMismatchError, host_restore.ErasedDataError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except backup.BackupError as exc:
        return _fail(exc)
    for warning in warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    print(f"SNAPSHOT\t{snapshot}")
    print(f"ID\t{entry.get('id')}")
    if encrypted:
        print("ENCRYPTED\t1")
    if selection is not None:
        # The teardown scope travels as its own line kinds rather than as extra
        # columns: bash reads artifact rows with `read -r kind archive target
        # owner`, which would fold a fifth column into $owner. Resolving it here
        # also keeps the compose parsing on the Python side of the split.
        print(f"PROFILES\t{','.join(selection.profiles)}")
        print(f"ADDONS\t{','.join(selection.addons)}")
        artifacts = selection.artifacts
    else:
        artifacts = backup.manifest_artifacts(manifest)
    for artifact in artifacts:
        try:
            backup.validate_target(artifact, config_dir)
        except backup.BackupError as exc:
            return _fail(exc)
        target = artifact.source
        if artifact.kind == "configdir":
            # Restore into the config dir the stack reads from *now*, not the
            # one recorded at backup time -- the snapshot may be replayed onto
            # a host that keeps its bundle somewhere else.
            target = str(config_dir)
        print(f"{artifact.kind}\t{artifact.archive}\t{target}\t{artifact.owner}")
    return 0


def cmd_erasure_probe(args: argparse.Namespace) -> int:
    """After a restore has started the modules again: every object journaled for deletion
    since the point must be gone (lib/host_restore.py). One `PROBE` line per module, then
    `RESULT`; exit 0 when it passes, 1 when it fails, 3 when it cannot run."""
    config_dir = Path(args.config_dir)
    try:
        backup_dir = _resolve_backup_dir(config_dir, args.backup_dir)
        entry, _warnings = backup.resolve_restore_point(backup_dir, args.restore_point)
        manifest = backup.read_manifest(backup.snapshot_path(backup_dir, entry))
        correlation_id = module_actions.env_correlation()
        # The index entry stands in for a manifest that names no creation time.
        manifest["created_at"] = manifest.get("created_at") or entry.get("created_at")
        result = host_restore.erasure_probe(
            config_dir, Path(args.repo_root), backup_dir,
            restore_point=str(entry.get("id")),
            manifest=manifest,
            correlation_id=correlation_id,
            addons=_addon_list(args.addons),
        )
        host_restore.record_probe(config_dir, str(entry.get("id")), result, correlation_id)
    except (backup.BackupError, images.ImageError, OSError) as exc:
        return _fail(exc)
    for m in result.modules:
        print(f"PROBE\t{m.module}\t{m.result}\t{m.journaled}\t{m.reason}")
    print(f"RESULT\t{'pass' if result.passed else 'fail'}")
    return 0 if result.passed else 1


def _refuse_terminal(what: str) -> bool:
    if sys.stdout.isatty():
        print(f"ERROR: {what} is written into a pipe only, never onto a terminal.",
              file=sys.stderr)
        return True
    return False


def cmd_backup_identities(args: argparse.Namespace) -> int:
    """The age identities of --identity=FILE|-, one per line, for the restore in bash to
    hand to each archive it opens; read once, so a passphrase is asked for once. The key
    stays in memory: it is never written to a file or onto a terminal."""
    if _refuse_terminal("A backup key"):
        return 2
    try:
        identities = backup_crypt.read_identities(args.identity)
    except backup.BackupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write("".join(f"{i}\n" for i in identities))
    return 0


def cmd_restore_open(args: argparse.Namespace) -> int:
    """Decrypt one archive of a restore point to standard output, for `restore` to unpack.
    Exit 1 when the key does not open it or the file differs from the manifest."""
    if _refuse_terminal("An archive"):
        return 2
    snapshot = Path(args.snapshot)
    try:
        identities = backup_crypt.read_identities(args.identity)
        manifest = backup.read_manifest(snapshot)
        backup_crypt.open_archive(snapshot, manifest, args.archive, identities,
                                  sys.stdout.buffer)
        sys.stdout.buffer.flush()
    except backup.BackupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        print(f"ERROR: {args.archive}: the unpacking side stopped reading", file=sys.stderr)
        return 1
    return 0


def _addon_list(raw: str | None) -> list[str] | None:
    if raw is None:
        return None
    return [part for part in raw.split(",") if part]


def cmd_module_actions_mark(args: argparse.Namespace) -> int:
    """After a restore wrote something: record the reserved actions due before each add-on
    of the restore starts (lib/module_actions.py), and those of the core modules with an
    erasure journal of their own (lib/core_journal.py): all of them, or in a scoped restore
    those whose database volume is among --restored-volumes. Prints
    `<name>\t<actions>\t<kind>` per entry."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    addons = _addon_list(args.addons)
    try:
        names = [m.name for m in core_journal.MODULES] if addons is None else \
            core_journal.by_restored_volumes(_addon_list(args.restored_volumes) or [])
        core = [name for name in names
                if core_journal.restore_due(config_dir, repo_root, core_journal.module(name))]
        marked = module_actions.mark(
            config_dir, repo_root,
            addons=addons, trigger=args.trigger,
            restore_point=args.restore_point,
            correlation_id=module_actions.env_correlation(),
            core=core,
        )
    except (module_actions.ModuleActionError, images.ImageError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    for name, actions in marked.items():
        kind = "add-on" if core_journal.module(name) is None else "core module"
        print(f"{name}\t{','.join(actions)}\t{kind}")
    return 0


def cmd_core_journal_plan(args: argparse.Namespace) -> int:
    """What `start` does for the core modules with an erasure journal before the core comes
    up (lib/core_journal.py `plan`)."""
    try:
        lines = core_journal.plan(Path(args.config_dir), Path(args.repo_root),
                                  _addon_list(args.profiles))
    except (erasure_journal.ErasureJournalError, images.ImageError, OSError,
            ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    for line in lines:
        print(line)
    return 0


def cmd_core_journal_blocked_services(args: argparse.Namespace) -> int:
    """The core services only `start` may create again (a step is due, or the journal
    cannot be used), one line."""
    print(" ".join(core_journal.blocked_services(Path(args.config_dir), Path(args.repo_root))))
    return 0


def cmd_core_journal_images(args: argparse.Namespace) -> int:
    """The images of the one-shot services of the core journals, one per line."""
    for image in core_journal.one_shot_images(Path(args.config_dir)):
        print(image)
    return 0


def cmd_core_journal_restore_services(args: argparse.Namespace) -> int:
    """What a restore stops before it writes `--volume`, one line (lib/core_journal.py);
    nothing for every other volume."""
    print(" ".join(core_journal.restore_services(
        Path(args.config_dir), Path(args.repo_root), args.volume)))
    return 0


def cmd_knowledge_journal(args: argparse.Namespace) -> int:
    """The steps of `start` that apply the erasure journal of the search server
    (lib/knowledge_journal.py): `script` prints what runs in its container, `begin` the
    first request (nothing with an empty journal), `match` the second request from the
    first answer, `row` the `erasure_replayed` line from the second one. Answers and
    requests pass on standard input and output: they name persons. Exit 3 on any failure."""
    # Here, not at the top: it needs papaia_kit, which a node does not have.
    from . import knowledge_journal

    config_dir = Path(args.config_dir)
    try:
        if args.step == "script":
            print(knowledge_journal.SCRIPT)
        elif args.step == "begin":
            request = knowledge_journal.holders_request(config_dir)
            if request is not None:
                print(json.dumps(request))
        elif args.step == "match":
            found = knowledge_journal.answer(sys.stdin.read())
            print(json.dumps(knowledge_journal.matched(config_dir, Path(args.repo_root), found)))
        else:
            print(knowledge_journal.replayed_row(sys.stdin.read(), args.cid or ""))
    except knowledge_journal.KnowledgeJournalError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    return 0


def cmd_core_journal_unsupported(args: argparse.Namespace) -> int:
    """Exit 0 when the pinned papaia-work of this checkout keeps no erasure journal."""
    return int(core_journal.supported(Path(args.repo_root), core_journal.WORKPLACE))


def cmd_core_journal_replays(args: argparse.Namespace) -> int:
    """Exit 0 when a restore that writes the database of the core module --module leaves
    its erasure journal to be applied, 1 when nothing applies it."""
    due = core_journal.restore_due(Path(args.config_dir), Path(args.repo_root),
                                   core_journal.module(args.module))  # fmt: skip
    return 0 if due else 1


def cmd_core_journal_restore_mark(args: argparse.Namespace) -> int:
    """Before a restore writes the database volume of a core module: record its replay due
    (lib/core_journal.py). Exit 3 when it cannot be recorded."""
    try:
        core_journal.mark_before_restore(
            Path(args.config_dir), Path(args.repo_root), args.volume, trigger=args.trigger,
            restore_point=args.restore_point,
            correlation_id=module_actions.env_correlation())
    except (module_actions.ModuleActionError, images.ImageError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    return 0


def cmd_core_journal_rollback_check(args: argparse.Namespace) -> int:
    """What a rollback loses of the core journals; standard input holds the target
    release's compose fragment of the workplace."""
    for line in core_journal.rollback_warnings(
            Path(args.config_dir), sys.stdin.read(), replays=args.replays == 1):
        print(line)
    return 0


def cmd_module_actions_pending(args: argparse.Namespace) -> int:
    """What is due before add-on --name starts: `TRIGGER\t<trigger>\t<cid>`, then one
    `ACTION\t<action>\t<service>\t<arg>...` line per action; nothing when nothing is due.
    Exit 3 when the pending file or the manifest cannot be read: the add-on stays down.

    `TARGET\tnone` comes before the actions when no journal of the add-on was ever at the
    backup target (lib/erasure_targetless.py); exit 4 when there is, or may be, one that
    is not read now."""
    config_dir = Path(args.config_dir)
    target = None
    try:
        trigger, cid, steps = module_actions.pending(config_dir, Path(args.repo_root), args.name)
        if any(action == "erasure-replay" for action, _service, _arguments in steps):
            target = erasure_targetless.find_target(config_dir, args.name)
    except module_actions.ModuleActionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    except erasure_targetless.TargetRefused as exc:
        print(f"ERROR: {erasure_targetless.refusal(config_dir, args.name, exc)}.",
              file=sys.stderr)
        return 4
    if steps:
        print(f"TRIGGER\t{trigger}\t{cid}")
        if target == erasure_targetless.NONE:
            print(f"TARGET\t{target}")
        for action, service, arguments in steps:
            print("\t".join(["ACTION", action, service, *arguments]))
    return 0


def cmd_module_actions_done(args: argparse.Namespace) -> int:
    """Record one run; after a successful `erasure-replay` print `COUNT\t<summary>`.

    With --target=none (lib/erasure_targetless.py) `WARN\t<text>` lines follow when
    deletions may be back, and `SETTLED` when the add-on starts although the step failed.
    Exit 4: exit code 0 without the proof; the step stays due."""
    config_dir = Path(args.config_dir)
    lost = None
    try:
        without = None
        replay = args.action == "erasure-replay"
        if args.target == erasure_targetless.NONE and replay:
            without = module_actions.replay_knows_no_target(
                config_dir, Path(args.repo_root), args.name)
        due = module_actions.load(config_dir)
        counts = module_actions.done(config_dir, args.name, args.action, args.exit_code,
                                     args.output, without_target=without)
        # Without a target a step can end in a loss with any exit code; with the journal at
        # the target only a run that ended well (its row said `journal_behind`) can.
        if due is not None and replay and (without is not None or args.exit_code == 0):
            lost = erasure_targetless.of_run(config_dir, due["correlation_id"]).get(args.name)
    except module_actions.ReplayUnproven as exc:
        print(f"ERROR: {exc}.", file=sys.stderr)
        return 4
    except (module_actions.ModuleActionError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    if args.action == "erasure-replay" and args.exit_code == 0:
        print(f"COUNT\t{module_actions.summary(counts)}")
    if lost is not None:
        print(f"WARN\t{erasure_targetless.describe(args.name, lost)}.")
        print(f"WARN\t{erasure_targetless.advice(args.name, [lost['reason']])}.")
        print("SETTLED")
    return 0


def _journal_volumes(
    config_dir: Path, repo_root: Path, name: str, path: Path
) -> erasure_targetless.Volumes | None:
    """The volumes of the add-on `name` when it names the copy of its erasure journal."""
    manifest, _problem = deployment.load_addon_manifest(path)
    service = None
    if manifest is not None:
        try:
            action = compat.addon_actions(manifest).get("erasure-replay")
        except ValueError:
            pass  # which service it names is unknown, as with no manifest at all
        else:
            if action is None:
                return None
            service = action["service"]
    project = deployment.addon_project_of(config_dir, repo_root, name) or name
    return erasure_targetless.journal_volumes(path, service, project)


def cmd_erasure_volumes(args: argparse.Namespace) -> int:
    """What `restore --restart-clean` does with the volumes of the add-on --name: nothing
    printed for one that names no copy of its erasure journal (all of them are deleted);
    else `PROJECT`, `KEEP key volume` and one `DROP key volume` per other volume, or `ALL`
    when the named one cannot be told apart. With --unnamed, the active add-ons that keep
    no copy, one per line."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    if args.unnamed:
        for entry in deployment.active_addons(deployment.load(config_dir) or {}):
            name = str(entry.get("name"))
            plan = _journal_volumes(
                config_dir, repo_root, name, deployment.resolve_addon_path(entry, repo_root))
            if plan is None or plan.keep is None:
                print(name)
        return 0
    if args.name is None or args.path is None:
        print("ERROR: erasure-volumes needs --name and --path, or --unnamed", file=sys.stderr)
        return 2
    plan = _journal_volumes(config_dir, repo_root, args.name, Path(args.path))
    if plan is None:
        return 0
    if plan.problem is not None or plan.keep is None:
        print(f"WARNING: add-on {args.name}: {plan.problem}", file=sys.stderr)
        print("ALL")
        return 0
    project = deployment.addon_project_of(config_dir, repo_root, args.name) or args.name
    print(f"PROJECT\t{project}")
    print("\t".join(("KEEP", *plan.keep)))
    for volume in plan.drop:
        print("\t".join(("DROP", *volume)))
    return 0


def cmd_purge_volumes(args: argparse.Namespace) -> int:
    """What becomes of the volumes on standard input (`project label<TAB>name` per line) when
    the data of --name, or of the core, is deleted (lib/purge_volumes.py): one
    `DROP|KEEP|LEFT|NOTE|SKIP<TAB>name<TAB>reason` per line. Exit 3 when nobody can tell."""
    profiles = None if args.profiles is None else {p for p in args.profiles.split(",") if p}
    try:
        found = purge_volumes.plan(Path(args.config_dir), Path(args.repo_root), sys.stdin.read(),
                                   addon=args.name, profiles=profiles)
    except purge_volumes.PurgeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    for row in found:
        print("\t".join(row))
    return 0


def cmd_volume_labels(args: argparse.Namespace) -> int:
    """The labels a restore creates the volume --volume with, one `key=value` per line;
    nothing when its project and key are not known (lib/purge_volumes.py)."""
    try:
        found = purge_volumes.labels(Path(args.config_dir), Path(args.repo_root), args.volume)
    except purge_volumes.PurgeError:
        return 0
    for key, value in found.items():
        print(f"{key}={value}")
    return 0


def cmd_erasure_journal_kept(args: argparse.Namespace) -> int:
    """`yes`, or `no` when this installation never had an erasure journal folder."""
    print("yes" if erasure_targetless.ever_kept(Path(args.config_dir)) else "no")
    return 0


def cmd_erasure_not_applied(args: argparse.Namespace) -> int:
    """How many add-ons of this run (PAPAIA_CORRELATION_ID) started although deletions may
    be back (lib/erasure_targetless.py)."""
    try:
        print(len(erasure_targetless.of_run(Path(args.config_dir),
                                            module_actions.env_correlation())))
    except (images.ImageError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    return 0


def _journal_target(config_dir: Path, override: str | None) -> Path:
    return _resolve_backup_dir(config_dir, override) / erasure_journal.JOURNAL_FOLDER


def cmd_erasure_mirror(args: argparse.Namespace) -> int:
    """The erasure journal mirror (lib/erasure_mirror.py).

    show       `MIRROR\t<path|none>` and `OFFSITE_RETENTION_DAYS\t<n>`
    configure  set --erasure-mirror (none removes it) and/or --offsite-retention
    union      before a replay: `NONE` without a mirror, else `ADDED\t<module>\t<n>`;
               with --dry-run the same lines, nothing written
    sync       after a backup: copy to the mirror, then its retention run;
               `NONE`, or `COPIED`/`REMOVED\t<module>\t<n>` lines
    Exit 3 when a place cannot be read or written (the message names it)."""
    # Imported here: it needs papaia-kit, and the hooks of lib.node_shell run lib.cli on a
    # node, which has PyYAML only.
    from . import erasure_mirror

    config_dir = Path(args.config_dir)
    try:
        if args.action == "configure":
            if args.erasure_mirror is None and args.offsite_retention is None:
                raise erasure_mirror.MirrorError(
                    "give --erasure-mirror=PATH|none and/or --offsite-retention=DAYS"
                )
            erasure_mirror.configure(config_dir, mirror=args.erasure_mirror,
                                     offsite=args.offsite_retention)
        settings = erasure_mirror.load_settings(config_dir)
        if args.action in ("show", "configure"):
            print(f"MIRROR\t{settings.mirror or 'none'}")
            print(f"OFFSITE_RETENTION_DAYS\t{settings.offsite_days}")
            return 0
        if settings.mirror is None:
            print(f"NONE\t{erasure_mirror.HANDBOOK_SENTENCE}")
            return 0
        target = _journal_target(config_dir, args.backup_dir)
        if args.action == "union":
            for module, added in erasure_mirror.union_into_target(
                config_dir, target, settings.mirror, dry_run=args.dry_run
            ).items():
                print(f"ADDED\t{module}\t{added}")
            return 0
        for module, added in erasure_mirror.sync_to_mirror(
            config_dir, target, settings.mirror
        ).items():
            print(f"COPIED\t{module}\t{added}")
        points = [
            backup._parse_ts(str(entry.get("created_at") or ""))
            for entry in backup.load_index(target.parent).get("backups") or []
        ]
        known = [p for p in points if p is not None]
        for module, removed in erasure_mirror.retain_mirror(
            config_dir, settings.mirror, oldest_point=min(known) if known else None,
            offsite_days=settings.offsite_days,
        ).items():
            print(f"REMOVED\t{module}\t{removed}")
    except (erasure_mirror.MirrorError, backup.BackupError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    return 0


def cmd_state_epoch_confirm(args: argparse.Namespace) -> int:
    """Record the generation of `epoch` at the target (lib/erasure_mirror.py); prints it,
    or nothing when the target has no epoch yet."""
    from . import erasure_mirror  # needs papaia-kit, see cmd_erasure_mirror

    config_dir = Path(args.config_dir)
    try:
        generation = erasure_mirror.confirm_generation(
            config_dir, _journal_target(config_dir, args.backup_dir), by=args.by,
            replay_of=args.replay_of,
        )
    except (erasure_mirror.MirrorError, backup.BackupError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    if generation is not None:
        print(generation)
    return 0


def cmd_startgate_seed(args: argparse.Namespace) -> int:
    """The start gate's state for a restore into an empty volume (lib/startgate_seed.py):
    `VOLUME` with the name, nothing without the lifecycle profile. With --output also
    `SEED`, the entries still due, those the point holds and the state's generation; exit 4
    with the reason when the state cannot be prepared."""
    from . import startgate_seed  # it imports papaia_kit, which a node does not have

    config_dir = Path(args.config_dir)
    try:
        volume = startgate_seed.volume_name(config_dir)
        if volume is None:
            return 0
        print(f"VOLUME\t{volume}")
        if args.output is None:
            return 0
        seed = startgate_seed.prepare(
            config_dir, Path(args.repo_root),
            _resolve_backup_dir(config_dir, args.backup_dir), args.restore_point,
        )
        startgate_seed.write(seed, Path(args.output))
        startgate_seed.record(
            config_dir, args.restore_point, seed, module_actions.env_correlation())
    except startgate_seed.SeedError as exc:
        print(f"WARNING: {exc}", file=sys.stderr)
        return 4
    except (backup.BackupError, images.ImageError, OSError) as exc:
        return _fail(exc)
    print(f"SEED\t{seed.due}\t{seed.contained}\t{seed.generation}")
    return 0


def cmd_startgate_rewind(args: argparse.Namespace) -> int:
    """The start gate taken back after a restore replaced Keycloak's database under its state
    (lib/startgate_seed.py): `--mark` records that the whole journal is due, `--plan` narrows
    that to what the restore point does not hold, neither prints anything else than `VOLUME`
    with the name of the service's volume. Without either, `VOLUME` while a plan is pending.
    With --state and --output the archive for the volume and `DONE`, the entries due, the
    last one that stays applied and the state's generation; exit 4 with the reason when the
    state cannot be read, 3 when the plan could not be applied to a state that reads."""
    from . import startgate_seed  # it imports papaia_kit, which a node does not have

    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    try:
        volume = startgate_seed.volume_name(config_dir)
        if volume is None:
            return 0
        if args.mark or args.plan:
            if args.restore_point is None:
                print("ERROR: --mark and --plan need --restore-point", file=sys.stderr)
                return 2
            backup_dir = _resolve_backup_dir(config_dir, args.backup_dir)
            if args.mark:
                plan = startgate_seed.strict_plan(repo_root, backup_dir, args.restore_point)
            else:
                plan, reason = startgate_seed.plan_rewind(
                    config_dir, repo_root, backup_dir, args.restore_point)
                if reason is not None:
                    print(f"WARNING: {reason}", file=sys.stderr)
                    print(f"STRICT\t{reason}")
            startgate_seed.write_plan(config_dir, plan)
            print(f"VOLUME\t{volume}")
            return 0
        plan = startgate_seed.read_plan(config_dir)
        if plan is None:
            return 0
        if args.state is None:
            print(f"VOLUME\t{volume}")
            return 0
        rewind = startgate_seed.apply_rewind(
            config_dir, repo_root, plan, Path(args.state).read_bytes())
        startgate_seed.write(rewind, Path(args.output))
        startgate_seed.record_rewind(config_dir, plan, rewind, module_actions.env_correlation())
    except startgate_seed.StateUnreadable as exc:
        print(f"WARNING: {exc}", file=sys.stderr)
        return 4
    except startgate_seed.SeedError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    except (backup.BackupError, images.ImageError, OSError) as exc:
        return _fail(exc)
    print(f"DONE\t{rewind.due}\t{rewind.seq}\t{rewind.generation}")
    return 0


def cmd_recover_snapshot_record(args: argparse.Namespace) -> int:
    """The audit row of one recover-snapshot; prints one line per add-on."""
    try:
        lines = recover_snapshot.record(
            Path(args.config_dir), result=args.result, rollback_keys=args.rollback_keys,
            mirror_added=args.mirror_added, duration_s=args.duration,
            correlation_id=module_actions.env_correlation(),
        )
    except (recover_snapshot.RecoverError, images.ImageError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    for line in lines:
        print(line)
    return 0


def cmd_module_actions_state(args: argparse.Namespace) -> int:
    print(module_actions.state(Path(args.config_dir), args.marked))
    return 0


def cmd_restore_record(args: argparse.Namespace) -> int:
    try:
        module_actions.record_restore(
            Path(args.config_dir), restore_point=args.restore_point,
            operation=args.operation, result=args.result, duration_s=args.duration,
            post_restore=args.post_restore, module_actions_state=args.module_actions,
            artifacts=args.artifacts, encrypted=args.encrypted,
            correlation_id=module_actions.env_correlation(),
        )
    except (module_actions.ModuleActionError, images.ImageError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    return 0


def cmd_restore_selectors(args: argparse.Namespace) -> int:
    """What a restore point offers a picker: SELECTOR<TAB>KIND<TAB>ARCHIVES<TAB>VOLUMES.

    Prints nothing for a v1 snapshot, which is the honest answer -- it carries
    no grouping, so it is restorable only as a whole."""
    config_dir = Path(args.config_dir)
    try:
        backup_dir = _resolve_backup_dir(config_dir, args.backup_dir)
        entry, _warnings = backup.resolve_restore_point(backup_dir, args.restore_point)
        manifest = backup.read_manifest(backup.snapshot_path(backup_dir, entry))
    except backup.BackupError as exc:
        return _fail(exc)
    for item in backup.selectors(manifest):
        print(
            f"{item['selector']}\t{item['kind']}\t{len(item['archives'])}"
            f"\t{','.join(item['volumes'])}\t{','.join(item['profiles'])}"
        )
    return 0


# ─────────────────────────────────────────────────────────────────────────
# upgrade
#
# The bash side owns every git call; these three commands own the version
# arithmetic and the migration ledger. Output is TSV for the same reason the
# backup commands use it -- `read` consumes it without a JSON parser.
# ─────────────────────────────────────────────────────────────────────────


def cmd_upgrade_fetch(args: argparse.Namespace) -> int:
    """Fetch the release tags (lib/upgrade_fetch.py). Exit 1 when that failed, with the
    reason on standard output: the caller goes on with the tags of the checkout."""
    reason = upgrade_fetch.fetch_tags(Path(args.repo_root))
    if reason is None:
        return 0
    print(reason)
    return 1


def cmd_upgrade_resolve(args: argparse.Namespace) -> int:
    """Decide the target release from the tag list bash collected.

    STATUS is `up-to-date` when there is nothing to do (exit 0, the caller
    stops there) and `ok` otherwise. A downgrade is a refusal, not a status."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    try:
        tags = Path(args.tags_file).read_text(encoding="utf-8").splitlines()
        versions = upgrade.parse_tags(tags)
        current = upgrade.resolve_current_version(config_dir, repo_root)
        target = upgrade.select_target(versions, args.version)
        status = upgrade.resolve_status(current, target, explicit=args.version is not None)
    except (upgrade.UpgradeError, OSError) as exc:
        return _fail(exc)
    print(f"CURRENT\t{current}")
    print(f"TARGET\t{target}")
    print(f"TAG\t{upgrade.tag_for(target)}")
    print(f"STATUS\t{status}")
    return 0


def cmd_upgrade_plan(args: argparse.Namespace) -> int:
    """List the migrations due for `--from` -> `--to`, in execution order.

    Reads them from --repo-root, which after the checkout is the *target*
    release's tree -- the only tree that carries the intermediate steps of a
    multi-release jump."""
    config_dir = Path(args.config_dir)
    try:
        found = migrations.discover(Path(args.repo_root))
        applied = migrations.applied_ids(migrations.load_state(config_dir))
        due = migrations.pending(found, args.from_version, args.to_version, applied)
    except ValueError as exc:
        return _fail(exc)
    if args.check_markers:
        problems = [m.marker_problem for m in due if m.marker_problem]
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        if problems:
            return 3
    for migration in due:
        # as_posix(): the consumer is bash, which under Git Bash cannot resolve
        # the backslash form a WindowsPath would render.
        print(
            f"MIGRATION\t{migration.id}\t{migration.version}"
            f"\t{migration.path.as_posix()}\t{migration.kind}"
        )
    return 0


def _due_module_step_warnings(config_dir: Path) -> list[str]:
    """One warning per add-on with a step due in `module-actions.pending` (left by `restore`,
    `rollback` or `recover-snapshot`): such an add-on does not start until the step ran,
    and the final start of the upgrade runs the step again. An add-on whose version does
    not know the trigger fails it and stays down; `start` then ends with status 4 and the
    upgrade goes on without it. The way out is named before anything is stopped."""
    try:
        due = module_actions.load(config_dir)
    except module_actions.ModuleActionError as exc:
        return [
            f"the steps still due for add-ons cannot be read ({exc}); no add-on with a step "
            "due starts until the file is repaired or removed"
        ]
    if due is None:
        return []
    return [
        f"add-on {name} has a step due before it starts ({', '.join(actions)}, trigger "
        f"{due['trigger']}). Settle it first with 'papaia-ctl addon start {name}', or "
        f"upgrade {name} to a version that knows the trigger {due['trigger']}; otherwise "
        f"{name} stays down after the upgrade"
        if core_journal.module(name) is None else
        f"the {core_journal.module(name).title} has a step due before it starts "
        f"({', '.join(actions)}, trigger {due['trigger']}). Settle it first with "
        "'papaia-ctl start'; otherwise it stays down after the upgrade"
        for name, actions in sorted(due["modules"].items())
    ]


def _extra_model_findings(config_dir: Path, litellm_text: str | None) -> list[str]:
    """One finding for each further model of a core module that the target release's gateway
    configuration, `litellm_text` (None when its render was refused, a finding of its own),
    does not offer."""
    from . import model_gateway

    if litellm_text is None or not model_routes.gateway_on(config_dir):
        return []
    try:
        problems = model_gateway.extra_model_problems(config_dir, yaml.safe_load(litellm_text))
    except (yaml.YAMLError, model_routes.ModelRoutesError):
        return []
    return [f"the target release would not start: {problem}" for problem in problems]


def _provenance_findings(
    config_dir: Path, repo_root: Path, steps: list[dict] | None = None,
    accepted: frozenset[str] = frozenset(),
    shown: dict[str, tuple[Path, str]] | None = None,
) -> list[str]:
    """The installed add-ons the target core would withhold: a name of the suite on files
    no release of the target's suite (or the suite before it) ships and the operator did not
    confirm (lib/provenance.py); and those its realm sync would leave out for what they
    declare (`realm_sync.declaration_refusal`). `steps`: the stage plan; an add-on it moves
    is judged by its new checkout, one it blocks is stopped anyway. `accepted`: the add-ons of
    `--accept-unlisted-images`, whose files this run confirms once R0 is taken; the path and
    digest of these files go into `shown`."""
    planned = _planned_steps(steps)
    try:
        deployed = deployment.load(config_dir)
        env = common.parse_env_file(config_dir / ".env")
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return [f"the installed add-ons cannot be read: {exc}"]
    register_path = addon_names.register_path(repo_root)
    try:
        register = realm_sync.load_register(register_path, config_dir=config_dir)
    except realm_sync.RealmSyncError:  # addon_names.preflight_findings names the fault
        register = realm_sync.load_register(register_path)
    modules = catalog.module_names(repo_root, deployed)
    findings = []
    for entry in deployment.active_addons(deployed or {}):
        name = entry.get("name")
        step = planned.get(str(name)) or {}
        if not isinstance(name, str) or step.get("action") == "block":
            continue
        path = _planned_path(entry, step, repo_root)
        found = provenance.verdict(name, path, repo_root, config_dir, env)
        if not found.refused or name in accepted:
            manifest, _ = deployment.load_addon_manifest(path)
            refusal = (
                None if addon_names.unverified(config_dir, name, path) is not None
                else realm_sync.declaration_refusal(register, name, manifest or {}, modules)
            )
            if refusal:
                findings.append(
                    f"add-on {name}: the target core would leave it out of the realm sync "
                    f"({refusal}); upgrade it to a version that does not declare this, or "
                    "uninstall it"
                )
        if not found.refused:
            continue
        remedy = (
            f"upgrade {name} to a release of the suite first"
            if name in provenance.suite_addons() and not found.core_fault
            else provenance.remedy(found)
        )
        if found.unlisted:
            if name in accepted:
                digest = ""
                try:
                    refusal = provenance.confirmation_refusal(name, path, config_dir)
                    digest = provenance.files_digest(name, path, config_dir)
                except provenance.ProvenanceError as exc:
                    refusal = str(exc)
                if refusal:
                    findings.append(f"add-on {name}: its files cannot be confirmed: {refusal}")
                elif shown is not None:
                    shown[name] = (path, digest)
                continue
            remedy = (
                f"if you trust {path}, confirm its files with "
                f"{provenance.CONFIRM_FLAG}={name}"
            )
        findings.append(
            f"add-on {name}: the target core would leave it out ({found.reason}); {remedy}"
        )
    return findings


def _planned_path(entry: dict, step: dict, repo_root: Path) -> Path:
    """Where the add-on runs from after its stage `step`."""
    moved = step.get("path") if step.get("action") == "upgrade" else None
    return Path(moved) if moved else deployment.resolve_addon_path(entry, repo_root)


def _planned_steps(steps: list[dict] | None) -> dict[str, dict]:
    """Add-on -> its stage of the plan; the core and finish stages name none."""
    return {str(s["addon"]): s for s in steps or [] if s.get("addon")}


def cmd_addon_files_confirm(args: argparse.Namespace) -> int:
    """`upgrade --accept-unlisted-images=NAME`: confirm the files NAME runs from after the
    upgrade, judged by the target (lib/provenance.py), as long as they are those the preflight
    showed (`--files-shown`). Nothing to do for an add-on a bill of materials lists."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    try:
        entry = next(
            (e for e in deployment.active_addons(deployment.load(config_dir) or {})
             if e.get("name") == args.name), None,
        )
        if entry is None:
            raise provenance.ProvenanceError(f"{args.name} is not an active add-on")
        steps = json.loads(Path(args.steps_file).read_text(encoding="utf-8"))
        shown = json.loads(Path(args.files_shown).read_text(encoding="utf-8"))
        step = _planned_steps(steps).get(args.name) or {}
        if step.get("action") == "block":
            return 0
        path = _planned_path(entry, step, repo_root).resolve()
        found = provenance.verdict(
            args.name, path, repo_root, config_dir, provenance.root_env(config_dir)
        )
        if not (found.refused and found.unlisted):
            return 0
        digest = provenance.confirm(
            args.name, path, config_dir, "upgrade",
            images.correlation_id(args.correlation_id or None),
            shown=shown.get(args.name, ""),
        )
    except (provenance.ProvenanceError, images.ImageError, OSError, ValueError) as exc:
        print(f"ERROR: add-on {args.name}: {exc}", file=sys.stderr)
        return 2
    print(f"Confirmed the files of add-on {args.name} in {path} ({digest}).")
    return 0


def upgrade_preflight_findings(
    config_dir: Path,
    repo_root: Path,
    *,
    kept_restore_point: bool,
    migrations_due: bool,
    external_proxy_checked: bool = False,
    steps: list[dict] | None = None,
    accepted: frozenset[str] = frozenset(),
    shown: dict[str, tuple[Path, str]] | None = None,
) -> tuple[list[str], list[str]]:
    """What stage 1 and the render of stage 2 would refuse, as (findings, warnings).

    `repo_root` is the target's tree. The render is a dry one of every file target with
    the overlays as they are now; with migrations due a refusal is only a warning, since a
    migration may change the overlay first. Stage 1 writes R0 unless a retry keeps it: it
    needs a backup recipient, a confirmed backup target and room for twice the last point.
    An `external_proxy` installation that crosses the 1.10 removal of the core ports stops
    here unless the operator acknowledged it (lib/external_proxy.py). A RAG collection
    whose embedding model the upgrade would leave without an embedding route of the gateway
    stops it too; one that had none before is a warning (lib/rag_models.py). So does a
    further model of a core module that the target's gateway configuration does not offer,
    and an add-on with a name of the suite the target would withhold. `steps`: the stage plan
    of this run (upgrade_stages.plan_modules); `accepted` and `shown`: see
    `_provenance_findings`."""
    findings: list[str] = []
    warnings: list[str] = []
    try:
        root_env = common.parse_env_file(config_dir / ".env")
        reason = external_proxy.upgrade_finding(
            root_env,
            upgrade.resolve_current_version(config_dir, repo_root),
            envtree.resolve_platform_version(repo_root),
            acknowledged=external_proxy_checked,
        )
    except (OSError, ValueError):
        reason = None
    if reason:
        findings.append(reason)
    warnings.extend(_due_module_step_warnings(config_dir))
    findings.extend(_provenance_findings(config_dir, repo_root, steps, accepted, shown))
    try:
        layers = render_core._active_layers(config_dir)
    except (render_core.RenderError, OSError, ValueError) as exc:
        findings.append(f"the active profiles cannot be read: {exc}")
        layers = None
    litellm_text: str | None = None
    if layers is not None:
        for rel_path in render_core.BASE_RENDER_TARGETS:
            if not (repo_root / "src" / rel_path).is_file():
                continue
            try:
                text = render_core._effective_text(rel_path, repo_root, config_dir, layers)
            except (render_core.RenderError, OSError, ValueError) as exc:
                message = (
                    f"the configuration {rel_path} of the target release would be refused: "
                    f"{exc}"
                )
                (warnings if migrations_due else findings).append(message)
                continue
            if rel_path == model_routes.LITELLM_CONFIG:
                litellm_text = text
    # The RAG collections whose embedding model the target's module keys would not hold
    # (Fidonis/papaia#915), split into those the upgrade would break and those that had no
    # route before. A finding is, like a refused render, only a warning while migrations are
    # due: a migration may change the overlay before the render. This runs from the release
    # after the one that brings the check: the preflight is the installed code.
    rag_findings, rag_warnings = rag_models.upgrade_findings(config_dir, litellm_text)
    (warnings if migrations_due else findings).extend(rag_findings)
    warnings.extend(rag_warnings)
    # The further models the operator names for a core module (Fidonis/papaia#926): the
    # `start` of stage 2 refuses one the gateway configuration lacks, with the stack stopped.
    (warnings if migrations_due else findings).extend(
        _extra_model_findings(config_dir, litellm_text)
    )
    if not kept_restore_point:
        try:
            backup_crypt.require_recipients(config_dir)
        except backup.BackupError as exc:
            findings.append(str(exc))
        try:
            backup_dir = _resolve_backup_dir(config_dir, None)
            backup_crypt.check_target(config_dir, backup_dir)
            backup_crypt.check_free_space(backup_dir)
        except backup.BackupError as exc:
            findings.append(str(exc))
    # Names installed add-ons hold that the target registers or reserves (ADR 0049).
    name_findings, name_warnings = addon_names.preflight_findings(config_dir, repo_root)
    # What the target's erasure journal of the workplace needs from root (Fidonis/papaia#1015);
    # like the checks above, this is the installed code reading the target tree.
    held = core_journal.upgrade_warning(config_dir, repo_root)
    if held:
        warnings.append(held)
    findings.extend(name_findings)
    warnings.extend(name_warnings)
    return findings, warnings


def cmd_upgrade_preflight(args: argparse.Namespace) -> int:
    """Stage 0 of `upgrade`, last check: every finding at once, before anything is backed
    up, stopped or moved. Exit 3 with findings, 0 otherwise (warnings are printed)."""
    steps = None
    if getattr(args, "steps_file", None):
        try:
            steps = json.loads(Path(args.steps_file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return _fail(exc)
    shown: dict[str, tuple[Path, str]] = {}
    findings, warnings = upgrade_preflight_findings(
        Path(args.config_dir),
        Path(args.repo_root),
        kept_restore_point=args.kept_restore_point,
        migrations_due=args.migrations_due,
        external_proxy_checked=args.external_proxy_checked,
        steps=steps,
        accepted=frozenset(getattr(args, "accept_files", None) or []),
        shown=shown,
    )
    for name, (path, digest) in sorted(shown.items()):
        for line in cli_addon._name_disclosure(name, path, digest):
            print(line)
    if getattr(args, "files_out", None):
        try:
            Path(args.files_out).write_text(
                json.dumps({name: digest for name, (_, digest) in shown.items()}),
                encoding="utf-8",
            )
        except OSError as exc:
            return _fail(exc)
    for warning in warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    for finding in findings:
        print(f"ERROR: {finding}", file=sys.stderr)
    return 3 if findings else 0


def cmd_upgrade_record(args: argparse.Namespace) -> int:
    """Append one successfully applied migration to the ledger."""
    config_dir = Path(args.config_dir)
    try:
        found = {m.id: m for m in migrations.discover(Path(args.repo_root))}
        migration = found.get(args.migration_id)
        if migration is None:
            raise ValueError(f"Unknown migration: {args.migration_id}")
        migrations.record(config_dir, migration, duration_s=args.duration)
    except ValueError as exc:
        return _fail(exc)
    return 0


def _stage_requires(deployed: dict, repo_root: Path) -> dict[str, list[str]]:
    """`requires.addons` names of every active add-on; a malformed manifest is a refusal."""
    requires: dict[str, list[str]] = {}
    for addon in deployment.active_addons(deployed):
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, repo_root)
        )
        try:
            names = [n for n, _ in compat.required_addons(manifest or {})]
        except ValueError as exc:
            raise upgrade_stages.StageError(f"{addon.get('name')}: {exc}") from None
        requires[str(addon.get("name"))] = names
    return requires


def cmd_upgrade_stage(args: argparse.Namespace) -> int:
    """The staged upgrade's state, plan, write lock and key check (lib/upgrade_stages.py).

    Exit 2 is a refusal before any change; the message is on stderr."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    us = upgrade_stages
    try:
        if args.action == "plan":
            deployed = deployment.load(config_dir)
            versions = cli_addon.active_addon_versions(deployed, repo_root)
            requires = _stage_requires(deployed, repo_root)
            stages = us.select_stages(args.stage, None, requires)
            raw = Path(args.check_file).read_text(encoding="utf-8")
            # An add-on check that crashed leaves nothing behind; that is no "all kept".
            results = json.loads(raw) if raw.strip() else None
            if not isinstance(results, list):
                raise us.StageError("the add-on check gave no result list")
            matrix = suite.load_matrix(Path(args.target_core))
            paths = us.parse_addon_paths(args.addon_path or [], set(versions))
            steps, warnings = us.plan_modules(
                results, versions, matrix, upgrade.normalize_version(args.target), paths,
                args.force,
            )
            for warning in warnings:
                print(f"WARN: {warning}", file=sys.stderr)
            for line in us.describe(steps, stages):
                print(line)
            if args.out:
                common.atomic_write(Path(args.out), json.dumps(steps))
        elif args.action == "identity-check":
            if not args.identity:
                raise us.StageError(
                    f"{us.NO_KEY_MESSAGE} Pass the backup key of a recipient with "
                    "--identity=FILE, or --identity=- to read it from standard input."
                )
            names = us.check_identity(
                config_dir, backup_crypt.read_identities(args.identity)
            )
            print(f"Backup key of {', '.join(names) or 'a recipient'} confirmed.")
        elif args.action == "restore-point":
            point = us.restore_point_for(config_dir, upgrade.normalize_version(args.target))
            if point:
                print(point)
        elif args.action == "kept-key":
            target = upgrade.normalize_version(args.target)
            kept = us.kept_run_has_key(config_dir, target)
            point = us.restore_point_for(config_dir, target) or ""
            print(f"ROLLBACK_KEY\t{int(kept)}")
            print(f"R0_PLAIN\t{int(us.restore_point_is_plain(config_dir, point))}")
        elif args.action == "begin":
            steps = json.loads(Path(args.steps_file).read_text(encoding="utf-8"))
            us.begin(config_dir, source=args.from_version, target=args.to_version,
                     restore_point=args.restore_point, steps=steps,
                     upgrade_id=args.upgrade_id)
        elif args.action == "block":
            for name in us.block_addons(config_dir):
                print(name)
        elif args.action == "record":
            us.record(config_dir, args.stage, args.result, args.seconds)
        elif args.action == "resume-check":
            state = us.load_state(config_dir)
            if state is None or state["finished"] is not None or state["abandoned"] is not None:
                raise us.StageError("No upgrade is in progress; nothing to resume.")
            # A core stage that did not complete after the checkout moved is run again by
            # `upgrade --resume` (CORE_DUE 1); before the move there is nothing to run
            # again, and the first phase has to be repeated.
            core_due = state["stages"]["core"]["status"] != "ok"
            checkout = envtree.resolve_platform_version(repo_root)
            if checkout != state["to"]:
                hint = (
                    f" The core stage has not completed: run 'papaia-ctl upgrade "
                    f"--version={state['to']}' again."
                    if core_due else ""
                )
                raise us.StageError(
                    f"The checkout is at {checkout}, the upgrade in progress goes to "
                    f"{state['to']}.{hint}"
                )
            print(f"FROM\t{state['from']}")
            print(f"TO\t{state['to']}")
            print(f"RESTORE_POINT\t{state['restore_point']}")
            print(f"ROLLBACK_KEY\t{int(rollback_key.exists(config_dir, state['id']))}")
            plain = us.restore_point_is_plain(config_dir, state["restore_point"])
            print(f"R0_PLAIN\t{int(plain)}")
            print(f"CORE_DUE\t{int(core_due)}")
        elif args.action == "moved":
            # The add-ons a stage upgrades: of the plan in --steps-file (stage 0), else of
            # the run in progress, those whose stage has not completed.
            if args.steps_file:
                steps = json.loads(Path(args.steps_file).read_text(encoding="utf-8"))
                state = None
            else:
                state = us.load_state(config_dir)
                running = state is not None and state["finished"] is None \
                    and state["abandoned"] is None
                steps = state["steps"] if running else []
            for name, path in us.moved_addons(steps, state):
                print(f"MOVED\t{name}\t{path}")
        elif args.action == "steps":
            deployed = deployment.load(config_dir)
            state, stages = us.steps_to_run(
                config_dir, args.stage, _stage_requires(deployed, repo_root)
            )
            if "core" in stages:
                raise us.StageError(
                    "The core stage is still due; run 'papaia-ctl upgrade --resume'."
                )
            by_stage = {s["stage"]: s for s in state["steps"] if s["stage"] != "finish"}
            for stage in stages:
                step = by_stage.get(stage) or {"addon": "-", "action": "-", "path": "-"}
                print(f"STAGE\t{stage}\t{step['addon']}\t{step['action']}\t"
                      f"{step['path'] or '-'}")
        elif args.action == "finish":
            state = us.finish(config_dir)
            for line in us.report(state):
                print(line)
            if rollback_key.exists(config_dir, state["id"]):
                # The upgrade has finished; a window broken during the run only changes
                # what is said about the key, never the result of the stage.
                try:
                    end = rollback_key.deadline(state, rollback_key.window_hours(config_dir))
                except rollback_key.RollbackKeyError as exc:
                    print(f"WARNING: {exc}. The rollback key of this upgrade stays until "
                          "the window is fixed or 'papaia-ctl upgrade --finalize -y' deletes "
                          "it; 'papaia-ctl doctor rollback_window' reports it.",
                          file=sys.stderr)
                else:
                    print(
                        "The rollback key of this upgrade stays until "
                        f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(end))}: until "
                        "then 'papaia-ctl rollback' goes back to the restore point without "
                        "the operator key. 'papaia-ctl upgrade --finalize -y' deletes it "
                        "earlier."
                    )
        elif args.action == "finalize":
            removed = us.finalize(config_dir)
            if removed:
                print(f"Rollback key(s) deleted: {', '.join(removed)}. Going back now needs "
                      "the operator key (--identity).")
            else:
                print("There is no rollback key left on this host.")
        elif args.action == "rollback-plan":
            plan = us.rollback_plan(config_dir, args.restore_point)
            print(f"ID\t{plan['id']}")
            print(f"FROM\t{plan['from']}")
            print(f"TO\t{plan['to']}")
            print(f"RESTORE_POINT\t{plan['restore_point']}")
            print(f"FINISHED\t{plan['finished'] if plan['finished'] is not None else '-'}")
            if plan["finished"] is not None:
                # For the operator, in the time zone of the host.
                local = time.localtime(plan["finished"])
                print(f"FINISHED_AT\t{time.strftime('%Y-%m-%d %H:%M %Z', local)}")
            print(f"ROLLBACK_KEY\t{int(plan['key'])}")
        elif args.action in ("rollback-scope", "rollback-env", "rollback-volumes",
                             "rollback-addon-volumes", "rollback-journals"):
            backup_dir = _resolve_backup_dir(config_dir, None)
            entry, _warnings = backup.resolve_restore_point(backup_dir, args.restore_point)
            manifest = backup.read_manifest(backup.snapshot_path(backup_dir, entry))
            if args.action == "rollback-env":
                core = rollback_scope.core_project(config_dir, manifest)
                if rollback_scope.repair_checkout_env(config_dir, repo_root, core):
                    print("src/.env was missing or incomplete; it was written again from "
                          "the configuration.")
            elif args.action == "rollback-journals":
                if git_show(repo_root, f"{args.from_commit}:") is None:
                    # Not the same as a release without a probe, which has the commit.
                    raise backup.BackupError(
                        f"the checkout does not have the commit {args.from_commit} of the "
                        "release to go back to")
                for module, count in host_restore.failing_after_rollback(
                        backup_dir, manifest,
                        lambda name: git_show(repo_root, f"{args.from_commit}:{name}")):
                    print(f"JOURNAL\t{module}\t{count}")
            elif args.action == "rollback-volumes":
                volumes = rollback_scope.new_volumes(
                    sys.stdin.read(), rollback_scope.core_project(config_dir, manifest),
                    manifest, repo_root, rollback_scope.declared_volumes(
                        lambda name: git_show(repo_root, f"{args.from_commit}:{name}")))
                for kind, names in (("DROP", volumes.drop), ("KEEP", volumes.keep)):
                    for name in names:
                        print(f"{kind}\t{name}")
            elif args.action == "rollback-addon-volumes":
                paths = {
                    str(entry.get("name")): deployment.resolve_addon_path(entry, repo_root)
                    for entry in deployment.active_addons(deployment.load(config_dir) or {})}
                for row in rollback_scope.addon_volumes(
                        config_dir, repo_root, manifest, sys.stdin.read(),
                        lambda name: _journal_volumes(config_dir, repo_root, name, paths[name])):
                    # The label last: the shell joins empty fields between two tabs.
                    print("\t".join((row.kind, row.addon, row.name, row.detail)))
            else:
                found = rollback_scope.scope(config_dir, repo_root, manifest)
                print(f"CORE\tcore\t{found.core}\t1")
                for addon in found.addons:
                    print(f"ADDON\t{addon.name}\t{addon.project}\t{int(addon.held)}")
                for name, project in found.removed:
                    print(f"REMOVED\t{name}\t{project}\t-")
        elif args.action == "rollback-done":
            bundle = upgrade.resolve_current_version(config_dir, repo_root)
            checkout = envtree.resolve_platform_version(repo_root)
            state = us.rollback_done(config_dir, upgrade_id=args.upgrade_id or "",
                                     bundle_version=bundle, checkout_version=checkout)
            print(f"Upgrade to {state['to']} rolled back; the installation is at "
                  f"{state['from']} again (restore point {state['restore_point']}).")
        elif args.action == "release-lock":
            bundle = upgrade.resolve_current_version(config_dir, repo_root)
            checkout = envtree.resolve_platform_version(repo_root)
            state = us.release_lock(config_dir, bundle_version=bundle, checkout_version=checkout)
            print(f"Write lock of the upgrade to {state['to']} released.")
        else:
            raise us.StageError(f"unknown action {args.action!r}")
    except (us.StageError, backup_crypt.BackupError, suite.SuiteError, upgrade.UpgradeError,
            rollback_key.RollbackKeyError, rollback_scope.ScopeError, backup.BackupError,
            ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


# ─────────────────────────────────────────────────────────────────────────
# status and doctor
#
# Read-only. With --json the only thing written to stdout is the JSON document;
# a caller (the papaia-manager, a health gate) parses it as is.
# ─────────────────────────────────────────────────────────────────────────


def _csv(values: list[str] | None) -> list[str]:
    """--flag may be repeated and each value may itself be comma-separated."""
    items: list[str] = []
    for chunk in values or []:
        items.extend(part.strip() for part in chunk.split(",") if part.strip())
    return items


def cmd_status(args: argparse.Namespace) -> int:
    """Declared state next to live state. Exit 0 whenever a report was
    produced -- an unreachable Docker socket is part of the report
    (`docker.reachable`), not a failure of this command."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    if topology.is_distributed(config_dir):
        try:
            report = cluster.collect_status(
                cluster.load(config_dir, repo_root),
                profiles=_csv(args.profiles) or None,
                include_addons=args.addons,
            )
        except cluster.ClusterError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2) if args.json else cluster.format_status(report))
        return 0
    try:
        report = status.collect(
            config_dir,
            repo_root,
            profiles=_csv(args.profiles) or None,
            include_addons=args.addons,
        )
    except status.StatusError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(status.to_json(report) if args.json else status.format_table(report))
    return 0


def cmd_librechat_clear_history(args: argparse.Namespace) -> int:
    """Count (`--dry-run`) or remove one user's LibreChat history. Exit 2 for an
    address or date that is not one, 1 on every other failure, also when some files
    could not be removed from storage."""
    try:
        librechat_history.validate_email(args.email)
        if args.before is not None:
            librechat_history.validate_before(args.before)
    except librechat_history.ClearHistoryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        result = librechat_history.clear_history(
            Path(args.repo_root),
            Path(args.config_dir),
            args.email,
            before=args.before,
            dry_run=args.dry_run,
        )
    except librechat_history.ClearHistoryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(librechat_history.format_result(result, before=args.before))
    return 1 if result.get("files_failed") else 0


def cmd_work_clear_history(args: argparse.Namespace) -> int:
    """Count (`--dry-run`) or remove one person's conversations in the workplace. Exit 2 for
    an address or date that is not one, 1 on every other failure."""
    try:
        librechat_history.validate_email(args.email)
        if args.before is not None:
            librechat_history.validate_before(args.before)
    except librechat_history.ClearHistoryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        result = work_history.clear_history(
            Path(args.repo_root),
            Path(args.config_dir),
            args.email,
            before=args.before,
            dry_run=args.dry_run,
        )
    except librechat_history.ClearHistoryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(work_history.format_result(result, before=args.before))
    return 0


def cmd_work_account_step(args: argparse.Namespace) -> int:
    """`work-account-step`: the request on standard input, the answer as the last line."""
    print(work_history.cmd_step(Path(args.repo_root), Path(args.config_dir), sys.stdin.read()))
    return 0


def cmd_audit_prepare(args: argparse.Namespace) -> int:
    """Create the missing keys, certificates and passwords of papaia-audit."""
    try:
        audit.prepare(Path(args.config_dir))
        audit.ensure_heads_folder(Path(args.config_dir))
    except (audit.AuditError, OSError) as exc:
        print(f"ERROR: audit store: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_audit_source_certs(args: argparse.Namespace) -> int:
    """Issue the missing or unusable client certificates of the audit sources of the
    enabled core profiles (`--profiles`, else the installation's) and of the active
    add-ons that are audit sources (cli_addon.addon_source_owners: a module by its name,
    an MCP server by the audience it serves), after revoking the MCP sources no active
    add-on serves (cli_addon.prune_audience_sources). Silent with nothing to do; exit 2
    with the source and the cause when one cannot be issued or revoked.

    A profile given with `--profiles` that no core compose file declares is refused. One
    of the installation's `.env` (misspelt, or dropped by a later release; Compose ignores
    it) is named with the way out and left out, so it does not stop `start`."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    try:
        known = audit.declared_profiles(audit.core_compose_files(repo_root))
    except (audit.AuditError, OSError) as exc:
        print(f"ERROR: audit source certificates: {exc}", file=sys.stderr)
        return 2
    if args.profiles is not None:
        profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
        unknown = [p for p in profiles if p not in known]
        if unknown:
            print(f"ERROR: audit source certificates: '{unknown[0]}' in --profiles is not a "
                  "profile of the core.", file=sys.stderr)  # fmt: skip
            return 2
    else:
        env_file = config_dir / ".env"
        profiles = []
        for profile in sorted(common.cluster_profiles(common.parse_env_file(env_file))):
            if profile in known:
                profiles.append(profile)
            else:
                print(f"WARNING: '{profile}' in the profiles of {env_file} is not a profile of "
                      "the core and is left out here; remove it or run setup again.",
                      file=sys.stderr)  # fmt: skip
    # An MCP source no active add-on serves any more loses its certificate first.
    try:
        if cli_addon.prune_audience_sources(config_dir, repo_root):
            return 2
    except (audit.AuditError, OSError, ValueError) as exc:
        print(f"ERROR: audit source certificates: {exc}", file=sys.stderr)
        return 2
    try:
        result = audit.ensure_source_certificates(
            config_dir, profiles, known_profiles=known,
            addons=cli_addon.audit_addon_sources(config_dir, repo_root),
        )
    except (audit.AuditError, OSError) as exc:
        print(f"ERROR: audit source certificates: {exc}", file=sys.stderr)
        return 2
    finally:
        audit.give_back(config_dir)
    for entry in result.issued:
        if entry.reason == "wrong_owner":
            uid = audit.source_reader(config_dir, entry.source)
            print(f"  handed the audit certificate of {entry.source} to uid {uid} "
                  f"({entry.reason})", flush=True)  # fmt: skip
        else:
            print(f"  issued the audit certificate of {entry.source} ({entry.reason})",
                  flush=True)  # fmt: skip
    for warning in result.warnings:
        print(f"WARNING: {warning}", file=sys.stderr, flush=True)
    return 0


def cmd_audit_cert(args: argparse.Namespace) -> int:
    """Issue a client certificate for one audit source. Exit 2 for an unknown source."""
    if args.source not in audit.SOURCES:
        installed = audit.installed_audience_sources(Path(args.config_dir))
        if args.source not in installed:
            known = ", ".join(audit.SOURCES + installed)
            print(
                f"ERROR: '{args.source}' is not an audit source. Known: {known}.",
                file=sys.stderr,
            )
            return 2
    try:
        out_dir = audit.issue_source_certificate(Path(args.config_dir), args.source)
    except (audit.AuditError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Client certificate for {args.source} written to {out_dir}.")
    print("It replaces the previous certificate of this source, which no longer works.")
    return 0


TOKEN_KEYS_FETCH = "audit-token-keys-fetch"
_TOKEN_KEYS_MAX_OUTPUT = 1024 * 1024


def _fetch_token_keys_here(config_dir: Path, root: dict) -> tuple[object, object]:
    base_url, ctx = keycloak_role_sync._admin_connection(root, config_dir)
    return audit.fetch_token_keys(base_url, ctx)


_REALM_PATH = "/realms/papaia"


def _public_ssl_context(config_dir: Path) -> ssl.SSLContext:
    """TLS to a public address of the installation, as a browser of the house trusts it: the
    system's store and the installation's own anchors, which are the platform CA, the edge CA
    (lib/edge_pki.py) and the trust bundle with an imported company CA (lib/pki.py)."""
    context = ssl.create_default_context()
    for path in (
        config_dir / "certs" / "local-ca.crt",
        edge_pki.ca_paths(config_dir)[0],
        pki.trust_bundle_path(config_dir),
    ):
        if path.is_file() and path.stat().st_size:
            context.load_verify_locations(cafile=str(path))
    return context


def _fetch_token_keys_from_issuer(config_dir: Path, root: dict) -> tuple[object, object]:
    """The same documents from the realm's public address (OIDC_ISSUER): discovery and key
    set need no account. For a distributed installation, whose controller (where
    papaia-audit runs) does not reach Keycloak's admin port on another node. The edge
    serves that address, so its certificate need not come from the CA of Keycloak's own."""
    issuer = root.get("OIDC_ISSUER", "").strip().rstrip("/")
    parts = urllib.parse.urlsplit(issuer)
    if parts.scheme != "https" or not parts.netloc or not issuer.endswith(_REALM_PATH):
        raise audit.AuditError(f"OIDC_ISSUER is no https address of the realm: {issuer!r}")
    base_url = issuer[: -len(_REALM_PATH)]
    return audit.fetch_token_keys(base_url, _public_ssl_context(config_dir))


def _fetch_token_keys(config_dir: Path, repo_root: Path, root: dict) -> tuple[object, object]:
    """The realm's discovery document and key set. On a host where Keycloak publishes no
    port they are fetched in the one-shot container, which prints them and writes nothing:
    it runs under the installation's UID, which cannot write papaia-audit's folder when
    papaia-ctl runs as root. The file is written here, by the caller."""
    env = common.parse_env_file(config_dir / ".env")
    if not keycloak_admin_path.needs_oneshot(env):
        return _fetch_token_keys_here(config_dir, root)
    code, out, err = keycloak_admin_path.run_output(env, config_dir, repo_root,
                                                    [TOKEN_KEYS_FETCH])  # fmt: skip
    if code != 0:
        last = (err.strip().splitlines() or [f"exit status {code}"])[-1]
        raise audit.AuditError(f"the one-shot container could not fetch them: {last}")
    # The documents are the last line the step printed; anything before it is not read.
    lines = [line for line in out.splitlines() if line.strip()]
    try:
        doc = json.loads(lines[-1]) if lines and len(out) <= _TOKEN_KEYS_MAX_OUTPUT else None
    except ValueError:
        doc = None
    if not isinstance(doc, dict) or set(doc) != {"discovery", "jwks"}:
        raise audit.AuditError("the one-shot container answered with no key document")
    return doc["discovery"], doc["jwks"]


def cmd_audit_token_keys_fetch(args: argparse.Namespace) -> int:
    """The realm's discovery document and key set as one JSON document on stdout, nothing
    written: the part of `audit token-keys` that runs where Keycloak is reachable."""
    config_dir = Path(args.config_dir)
    root = envtree.load_config_dir_tree(config_dir, Path(args.repo_root)).get("", {})
    try:
        discovery, jwks = _fetch_token_keys_here(config_dir, root)
    except audit.AuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(json.dumps({"discovery": discovery, "jwks": jwks}) + "\n")
    return 0


def _token_keys_distributed(config_dir: Path, node: str | None) -> tuple[bool, bool]:
    """(distributed, due) for `audit token-keys --when-audit` after a `start`: in a
    distributed installation the keys are due when the start took in the node of
    papaia-audit (the controller) or of Keycloak; `node` is the one `start --node` named,
    None for every node."""
    topo = topology.load_config(config_dir)
    if not topo.distributed:
        return False, True
    if not node:
        return True, True
    return True, node in {topo.node_of("audit"), topo.node_of("keycloak")}


def cmd_audit_token_keys(args: argparse.Namespace) -> int:
    """Fetch the realm's signing keys for the read API of papaia-audit and write them to
    service/token-keys.json. With --when-audit (every `start`) nothing happens unless the
    audit profile and the bundled Keycloak are on; an unchanged key set leaves the file
    alone. Without the file the read API refuses every token (503).

    In a distributed installation papaia-audit runs on the controller, which does not
    reach Keycloak's admin port on another node: there `start` (--when-audit) fetches the
    keys from the realm's public address, as --from-issuer does, when it started the
    controller or Keycloak's node (--node)."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    root = envtree.load_config_dir_tree(config_dir, repo_root).get("", {})
    bundled = root.get("AUTH_PROVIDER", "internal_keycloak") == "internal_keycloak"
    if args.when_audit and (not bundled or audit.PROFILE not in status.active_profiles(config_dir)):
        return 0
    if not bundled:
        print("ERROR: audit token-keys needs the bundled Keycloak (AUTH_PROVIDER).",
              file=sys.stderr)
        return 2
    from_issuer = args.from_issuer
    if args.when_audit:
        try:
            distributed, due = _token_keys_distributed(config_dir, args.node)
        except topology.TopologyError as exc:
            print(f"ERROR: deployment.yaml: {exc}", file=sys.stderr)
            return 1
        if not due:
            return 0
        from_issuer = from_issuer or distributed
    try:
        if from_issuer:
            discovery, jwks = _fetch_token_keys_from_issuer(config_dir, root)
        else:
            discovery, jwks = _fetch_token_keys(config_dir, repo_root, root)
        path = audit.write_token_keys(config_dir, discovery, jwks)
    except (audit.AuditError, OSError) as exc:
        print(f"ERROR: the signing keys of the realm for papaia-audit: {exc}", file=sys.stderr)
        return 1
    if not args.when_audit:
        print(f"Signing keys of the realm written to {path}; papaia-audit reads them at once.")
    return 0


def cmd_agentgateway_ui_keys(args: argparse.Namespace) -> int:
    """Fetch the realm's signing keys for the sign-in of agentgateway's administration UI
    and write its configuration again (every `start`, after the realm is in order). Nothing
    happens without the profile or the bundled Keycloak.

    In a distributed installation the keys come from the realm's public address and the
    gateway's node gets the new files, when `start` took in the controller or that node
    (--node)."""
    from . import agentgateway, agentgateway_access

    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    if not agentgateway.enabled(config_dir):
        return 0
    root = envtree.load_config_dir_tree(config_dir, repo_root).get("", {})
    if root.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak":
        return 0
    distributed = topology.is_distributed(config_dir)
    try:
        if distributed and args.node:
            topo = topology.load_config(config_dir)
            gateway = topo.node_of(topology.AGENTGATEWAY_SERVICE)
            if args.node not in (topo.controller, gateway):
                return 0
        if distributed:
            _, jwks = _fetch_token_keys_from_issuer(config_dir, root)
        else:
            _, jwks = _fetch_token_keys(config_dir, repo_root, root)
        agentgateway_access.write_keys(config_dir, jwks)
        if not distributed:
            agentgateway.render(config_dir, repo_root)
        elif not agentgateway.refresh(config_dir, repo_root):
            return 1  # refresh named what is left to do
    except (audit.AuditError, agentgateway.AgentGatewayError, topology.TopologyError,
            OSError) as exc:
        print(f"ERROR: the signing keys of the realm for agentgateway: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_audit_run(args: argparse.Namespace) -> int:
    """`verify`, `heads` or `retention` inside the running papaia-audit; its exit status
    passes through."""
    against = Path(args.against) if getattr(args, "against", None) else None
    try:
        argv, stdin = audit.service_command(
            args.audit_command,
            source=getattr(args, "source", None),
            against=against,
            as_json=getattr(args, "json", False),
        )
        return audit.run_in_service(Path(args.config_dir), argv, stdin)
    except audit.AuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def cmd_audit_quarantine(args: argparse.Namespace) -> int:
    """The rows papaia-audit refused, per source (lib/audit_outbox.py): source_seq,
    refusal code, SHA-256 and time of each entry, never the row itself. With --archive
    the entries whose marker papaia-audit took move to audit/quarantine/, with one audit
    row, and `doctor audit_outbox` stops warning about them. With --resume (one --source)
    the circuit breaker of that source is reset, with one audit row: the operator has
    looked at the entries, and the delivery quarantines the next refused rows at once."""
    from . import audit_outbox

    config_dir = Path(args.config_dir)
    if args.resume:
        if args.source not in audit_outbox.SOURCES:
            print("ERROR: --resume takes the source it resumes: --source="
                  f"{'|'.join(audit_outbox.SOURCES)}.", file=sys.stderr)  # fmt: skip
            return 2
        # The audit row first: one that cannot be written leaves no resume line. A resume
        # line that cannot be written after it is recorded by a second row, as an error.
        change = realm_sync.Change("audit_quarantine", args.source, "circuit breaker reset",
                                   "resume")  # fmt: skip
        try:
            with audit_outbox.owned_folder(config_dir) as (folder, owner):
                log = realm_sync.AuditLog(realm_sync.audit_path(config_dir),
                                          realm_sync.new_correlation_id(),
                                          writer=audit_outbox.WRITER, folder=folder,
                                          owner=owner)  # fmt: skip
                with log:
                    log.write(change, "allowed", host=True)
                    try:
                        audit_outbox.resume(config_dir, args.source,
                                            correlation_id=log.correlation_id,
                                            audit_seq=log.last_seq, folder=folder,
                                            owner=owner)  # fmt: skip
                    except (audit_outbox.OutboxError, OSError):
                        log.write(change, "error", "file", host=True)
                        raise
        except (audit_outbox.OutboxError, realm_sync.RealmSyncError, OSError) as exc:
            print(f"ERROR: the circuit breaker of {args.source} was not reset: {exc}",
                  file=sys.stderr)  # fmt: skip
            return 2
        print(f"{args.source}: the circuit breaker is reset; the next rows papaia-audit "
              "refuses are quarantined at the next attempt.")  # fmt: skip
        return 0
    sources = [args.source] if args.source else list(audit_outbox.SOURCES)
    for source in sources:
        if source not in audit_outbox.SOURCES:
            print(f"ERROR: '{source}' has no outbox here. Known: "
                  f"{', '.join(audit_outbox.SOURCES)}.", file=sys.stderr)  # fmt: skip
            return 2
    try:
        for source in sources:
            found = audit_outbox.quarantined(config_dir, source)
            print(f"{source}: {len(found)} rows in quarantine")
            for entry in found:
                print(f"  source_seq {entry.get('source_seq')}  {entry.get('reason')}  "
                      f"sha256:{entry.get('sha256')}  {entry.get('time')}")  # fmt: skip
            if not args.archive or not audit_outbox.archivable(config_dir, source):
                if args.archive and found:
                    print(f"  kept {len(found)} entries whose row still waits in the outbox")
                continue
            # Run as root in another account's configuration directory, the archive and its
            # row are made as by --resume (owned_folder, lib/config_owner.py).
            with audit_outbox.owned_folder(config_dir) as (folder, owner):
                log = realm_sync.AuditLog(realm_sync.audit_path(config_dir),
                                          realm_sync.new_correlation_id(),
                                          writer=audit_outbox.WRITER, folder=folder,
                                          owner=owner)  # fmt: skip
                with log:
                    target, moved, kept = audit_outbox.archive(
                        config_dir, source, folder=folder, owner=owner
                    )
                    if target is not None:
                        log.write(realm_sync.Change("audit_quarantine", source,
                                                    f"{moved} entries archived", "archive"),
                                  "allowed", host=True)  # fmt: skip
            if target is not None:
                print(f"  archived {moved} entries to {target}")
            if kept:
                print(f"  kept {kept} entries whose row still waits in the outbox")
    except (audit_outbox.OutboxError, realm_sync.RealmSyncError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_audit_deliver(args: argparse.Namespace) -> int:
    """Deliver papaia-ctl's audit outbox to papaia-audit (lib/audit_delivery.py). In a
    distributed installation the rows that wait in the outbox of another node are taken
    over first and released on the node once papaia-audit acknowledged them
    (lib/audit_nodes.py). With --wait=SECONDS a papaia-audit that is still starting is
    asked again (after `up`). --quiet: say nothing and exit 0 whatever happened (`start`).
    Exit 1 when rows wait."""
    from . import audit_delivery, audit_nodes

    config_dir = Path(args.config_dir)
    if not audit_delivery.enabled(config_dir):
        if not args.quiet:
            print("papaia-ctl delivers no audit rows here: the audit profile is off or the "
                  "certificate of the source papaia-ctl is missing ('papaia-ctl start' "
                  "issues it). The rows wait in the outbox.")  # fmt: skip
        return 0
    try:
        found = cluster.load(config_dir, Path(args.repo_root))
    except cluster.ClusterError:
        found = None  # one host: the outbox of this host is the only one
    reports: list = []
    if found is None:
        result = audit_delivery.deliver(config_dir, wait=max(0.0, args.wait))
    else:
        result, reports = audit_nodes.deliver_all(found, wait=max(0.0, args.wait))
    if args.quiet:
        return 0
    print(f"papaia-ctl: {result.acknowledged} audit rows delivered"
          + (f", {result.quarantined} quarantined" if result.quarantined else ""))
    for report in reports:
        print(report.text(), file=sys.stderr if report.error else sys.stdout)
    if result.error:
        print(f"ERROR: rows wait in the outbox: {result.error}", file=sys.stderr)
        return 1
    return 1 if any(report.error for report in reports) else 0


def cmd_audit_siem_skip(args: argparse.Namespace) -> int:
    """`audit siem skip`: release undelivered events of one source, with a reason."""
    try:
        argv, stdin = audit.siem_skip_command(args.source, args.until, args.reason, args.target)
        return audit.run_in_service(Path(args.config_dir), argv, stdin)
    except audit.AuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def cmd_audit_continue(args: argparse.Namespace) -> int:
    """`audit continue`: store the rows of a source whose numbering started over, or with
    `--accept-gap` of one whose earlier rows are missing."""
    from . import realm_sync

    try:
        argv, stdin = audit.continue_command(
            args.source, args.at, args.reason, account=realm_sync._host_account(),
            accept_gap=args.accept_gap)
        return audit.run_in_service(Path(args.config_dir), argv, stdin)
    except audit.AuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def cmd_audit_idmap(args: argparse.Namespace) -> int:
    """`audit idmap`: one person, one direction, with a confirmed person filter. The token
    of the auditor comes from PAPAIA_AUDIT_TOKEN, never from the command line."""
    try:
        argv, stdin = audit.idmap_command(
            args.ticket, os.environ.get("PAPAIA_AUDIT_TOKEN", "").strip(),
            pseud=args.pseud, tid=args.tid, oid=args.oid,
        )
        return audit.run_in_service(Path(args.config_dir), argv, stdin)
    except audit.AuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def cmd_doctor(args: argparse.Namespace) -> int:
    """Preflight and diagnostics. Exit 2 if any check failed, else 0; `warn`
    and `skip` never fail the run. Works before `setup`."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    skip = _csv(args.skip)
    only = list(dict.fromkeys(args.checks or []))
    try:
        if only:
            # `doctor lifecycle`: the named checks only; the others do not run.
            doctor.parse_skip(only)
            skip = [n for n in (*doctor.CHECK_NAMES, *doctor.DISTRIBUTED_CHECK_NAMES,
                                *doctor.OPTIONAL_CHECK_NAMES)
                    if n not in only or n in (skip or [])]
        if topology.is_distributed(config_dir):
            report = cluster.run_doctor(cluster.load(config_dir, repo_root), skip=skip)
        else:
            report = doctor.run_checks(config_dir, repo_root, skip=skip)
        if only:
            report.checks = [c for c in report.checks if c.name in only]
    except cluster.ClusterError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except doctor.DoctorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(doctor.to_json(report) if args.json else doctor.format_table(report))
    return report.exit_code


def cmd_logs(args: argparse.Namespace) -> int:
    """`papaia-ctl logs <module|service>`: every container of it, merged in time order,
    with the correlation id per line. 0 shown, 2 refused input or nothing found."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    try:
        target = support.check_target(args.target)
        since = support.check_since(args.since)
        lines = support.check_lines(args.lines)
        report = status.collect(config_dir, repo_root, include_addons=True)
        found = support.resolve(report, target)
    except (support.SupportError, status.StatusError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.follow:
        return support.follow(found, since=since)
    for line in support.format_entries(
        support.collect(status.run_command, found, since=since, lines=lines)
    ):
        print(line)
    return 0


def cmd_support_bundle(args: argparse.Namespace) -> int:
    """`papaia-ctl support-bundle`: one archive for a support case, masked and scanned.
    0 written, 1 a secret survived the masking (nothing written), 2 refused input."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    try:
        lines = support.check_lines(args.lines)
        path, correlation_id = support.bundle(config_dir, repo_root, out=args.out, lines=lines)
    except support.LeakError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except support.SupportError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (realm_sync.RealmSyncError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"Support bundle written: {path} (correlation id {correlation_id})")
    return 0


def cmd_metrics(args: argparse.Namespace) -> int:
    """`papaia-ctl metrics [--out=FILE.prom]`: the platform's measurements in the
    Prometheus text format, on stdout or atomically into a textfile collector's file."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    now = support.now_utc()
    try:
        report = doctor.run_checks(config_dir, repo_root, now=now)
        text = support.metrics(report, config_dir, now)
        if args.out:
            support.write_metrics(args.out, text)
        else:
            sys.stdout.write(text)
    except (support.SupportError, doctor.DoctorError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


# ─────────────────────────────────────────────────────────────────────────
# distributed lifecycle
# ─────────────────────────────────────────────────────────────────────────


def _cluster(args: argparse.Namespace) -> cluster.Cluster | None:
    try:
        return cluster.load(Path(args.config_dir), Path(args.repo_root))
    except cluster.ClusterError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None


def cmd_cluster_start(args: argparse.Namespace) -> int:
    found = _cluster(args)
    if found is None:
        return 2
    try:
        code = cluster.start(
            found, node=args.node, profiles=_csv(args.profiles) or None, addons=args.addons
        )
        # As `model-keys-sync` on one host: the workplace's key is judged by the classes
        # it declares, so a route below them refuses every request.
        cli_addon.report_core_route_classes(found.config_dir, found.repo_root)
        return code
    except (cluster.ClusterError, nodes.NodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3


def cmd_cluster_stop(args: argparse.Namespace) -> int:
    found = _cluster(args)
    if found is None:
        return 2
    try:
        return cluster.stop(
            found,
            node=args.node,
            profiles=_csv(args.profiles) or None,
            clean_up=args.clean_up,
            addons=args.addons,
        )
    except cluster.ClusterError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def cmd_cluster_addon(args: argparse.Namespace) -> int:
    found = _cluster(args)
    if found is None:
        return 2
    try:
        if args.verb == "up" and _project_bundles(found.config_dir, found.repo_root) != 0:
            return 3
        return cluster.addon_action(found, args.name, args.verb)
    except (cluster.ClusterError, nodes.NodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def cmd_cluster_lock(args: argparse.Namespace) -> int:
    """--check (the default): exit 2 with the reason while the installation is locked.
    --set / --clear: taken and released by a distributed upgrade."""
    found = _cluster(args)
    if found is None:
        return 2
    if args.set:
        cluster.set_lock(
            found,
            from_version=args.from_version or "?",
            to_version=args.to_version or "?",
            restore_point=args.restore_point or "",
        )
        return 0
    if args.clear:
        cluster.clear_lock(found)
        return 0
    reason = cluster.skew(found)
    if reason:
        print(f"ERROR: locked: {reason}", file=sys.stderr)
        return 2
    return 0


def cmd_cluster_backup(args: argparse.Namespace) -> int:
    """Back up every node into one restore point on the controller. Prints ID and RESULT
    lines (TSV) for bash; exit 2 for a selection that matches nothing, 3 on failure."""
    found = _cluster(args)
    if found is None:
        return 2
    try:
        backup_dir = _resolve_backup_dir(found.config_dir, args.backup_dir)
        backup_id, outcome = cluster_data.run_backup(
            found, backup_dir, only=args.only, retention_days=args.retention_period_days,
            keep=args.keep,
        )
    except backup.SelectionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (backup.BackupError, cluster.ClusterError) as exc:
        return _fail(exc)
    print(f"ID\t{backup_id}")
    print(f"RESULT\t{outcome}")
    return 3 if outcome == "failed" else 0


def cmd_cluster_restore(args: argparse.Namespace) -> int:
    """Restore a point of a distributed installation. With --plan: print what it would
    overwrite (ID and WILL lines) and what follows from it (NOTE lines) and change
    nothing."""
    found = _cluster(args)
    if found is None:
        return 2
    try:
        backup_dir = _resolve_backup_dir(found.config_dir, args.backup_dir)
        identities = backup_crypt.read_identities(args.identity) if args.identity else None
        if args.plan:
            entry, _snapshot, _manifest, artifacts = cluster_data.resolve(
                found, backup_dir, args.restore_point, args.only, identities
            )
            print(f"ID\t{entry.get('id')}")
            for line in cluster_data.describe(artifacts, scoped=bool(args.only)):
                print(f"WILL\t{line}")
            for note in cluster_data.startgate_notes(found, artifacts):
                print(f"NOTE\t{note}")
            return 0
        restore_id, outcome = cluster_data.run_restore(
            found,
            backup_dir,
            restore_point=args.restore_point,
            only=args.only,
            no_restart=args.no_restart,
            identities=identities,
        )
    except (
        backup.ScopedRestorePointError, backup.EncryptedRestorePointError, backup.SelectionError,
        host_restore.ErasedDataError,
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except cluster_data.RestoredNotReady as exc:
        # The archives are back: the shell says so, and that this is not the whole result.
        print(f"ID\t{exc.restore_id}")
        print(f"RESULT\t{exc.outcome}")
        return _fail(exc)
    except (backup.BackupError, cluster.ClusterError, nodes.NodeError) as exc:
        return _fail(exc)
    print(f"ID\t{restore_id}")
    print(f"RESULT\t{outcome}")
    return 3 if outcome == "failed" else 0


def cmd_cluster_upgrade_check(args: argparse.Namespace) -> int:
    found = _cluster(args)
    if found is None:
        return 2
    return cluster_data.check_ready_for_upgrade(found)


def cmd_cluster_migrate(args: argparse.Namespace) -> int:
    found = _cluster(args)
    if found is None:
        return 2
    try:
        cluster.push(found, list(found.topology.nodes))
        return cluster_data.run_migrations(found, args.from_version, args.to_version)
    except (cluster.ClusterError, ValueError) as exc:
        return _fail(exc)


def cmd_cluster_preflight(args: argparse.Namespace) -> int:
    found = _cluster(args)
    if found is None:
        return 2
    return cluster.preflight(found)


def build_parser() -> argparse.ArgumentParser:
    # Options before the command are written in full: argparse compares every word of the
    # call with them, also those of the command, and `--addon=NAME` of a command counts as
    # short for `--addon-test-anchor` otherwise (Python 3.12.3 refuses it as ambiguous).
    parser = argparse.ArgumentParser(prog="papaia-ctl-py", allow_abbrev=False)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--config-dir", required=True)
    # `--test-trust-anchor` of the papaia-ctl command this call belongs to (py_cli): where
    # the add-ons of the suite come from is judged with it (lib/provenance.py, ADR 0030).
    parser.add_argument(provenance.ANCHOR_OPTION, dest="addon_test_anchor", default=None)
    parser.add_argument(
        provenance.ANCHOR_CORRELATION_OPTION, dest="addon_test_anchor_correlation",
        default=None,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sync_env = sub.add_parser("sync-env")
    p_sync_env.set_defaults(func=cmd_sync_env)

    p_materialize = sub.add_parser("materialize-core")
    p_materialize.set_defaults(func=cmd_materialize)

    p_defaults = sub.add_parser("defaults")
    p_defaults.set_defaults(func=cmd_defaults)

    p_derive_auth = sub.add_parser("derive-auth-host")
    p_derive_auth.add_argument("app_host")
    p_derive_auth.add_argument("keycloak_ext_port")
    p_derive_auth.set_defaults(func=cmd_derive_auth_host)

    p_derive_edge = sub.add_parser("derive-edge-url")
    p_derive_edge.add_argument("label", choices=sorted(resolve.EDGE_LABELS))
    p_derive_edge.add_argument("app_host")
    p_derive_edge.add_argument("env_name")
    p_derive_edge.add_argument("provider", nargs="?", default="")
    p_derive_edge.add_argument("allow_direct", nargs="?", default="0")
    p_derive_edge.set_defaults(func=cmd_derive_edge_url)

    p_localai_variants = sub.add_parser("localai-variants")
    p_localai_variants.set_defaults(func=cmd_localai_variants)

    p_native_install = sub.add_parser("localai-native-install")
    p_native_install.set_defaults(func=cmd_localai_native_install)

    p_native_start = sub.add_parser("localai-native-start")
    p_native_start.add_argument("--restart", action="store_true")
    # Seconds to wait for /readyz; the default is READY_TIMEOUT_SECONDS.
    p_native_start.add_argument("--wait", type=float, default=None)
    p_native_start.set_defaults(func=cmd_localai_native_start)

    p_native_stop = sub.add_parser("localai-native-stop")
    p_native_stop.add_argument("--purge-models", action="store_true")
    p_native_stop.set_defaults(func=cmd_localai_native_stop)

    p_native_state = sub.add_parser("localai-native-state")
    p_native_state.set_defaults(func=cmd_localai_native_state)

    p_native_uninstall = sub.add_parser("localai-native-uninstall")
    p_native_uninstall.add_argument("--purge", action="store_true")
    p_native_uninstall.set_defaults(func=cmd_localai_native_uninstall)

    p_setup = sub.add_parser("setup")
    p_setup.add_argument("--env", default="papaia")
    p_setup.add_argument("--host-ip")
    p_setup.add_argument("--app-host")
    p_setup.add_argument("--auth-host")
    p_setup.add_argument("--librechat-host")
    p_setup.add_argument("--litellm-host")
    p_setup.add_argument(
        "--model-gateway", choices=list(gateway_address.GATEWAYS), default=None,
        help="the gateway that serves the modules (default: agentgateway on a new "
             "installation, else as it is)")
    p_setup.add_argument("--enable-litellm", choices=["true", "false"], default=None)
    p_setup.add_argument(
        gateway_address.FORWARDS_FLAG, action="store_true",
        help="with an own reverse proxy: no forward of it to the gateway inside the "
             "installation is left (docs/model-gateway.md)")
    p_setup.add_argument("--localai-host")
    p_setup.add_argument("--manager-host")
    p_setup.add_argument("--qdrant-host")
    p_setup.add_argument("--npm-admin-host")
    p_setup.add_argument(
        "--auth-provider", choices=["internal_keycloak", "external_oidc"], default=None
    )
    p_setup.add_argument("--oidc-issuer")
    p_setup.add_argument(
        "--reverse-proxy-provider",
        choices=["internal_nginx", "external_proxy", "no_proxy"],
        default=None,
    )
    p_setup.add_argument("--external-reverse-proxy", choices=["true", "false"], default=None)
    # Omitted: on in a first setup's default profiles, sticky afterwards
    # (resolve.resolve_librechat).
    p_setup.add_argument("--enable-librechat", choices=["true", "false"], default=None)
    p_setup.add_argument("--enable-web-search", choices=["true", "false"], default=None)
    p_setup.add_argument("--enable-local-ai", choices=["true", "false"], default=None)
    p_setup.add_argument("--localai-variant", choices=list(gpu_detect.VARIANTS), default=None)
    p_setup.add_argument("--localai-runtime", choices=list(localai_native.RUNTIMES), default=None)
    p_setup.add_argument("--enable-manager", choices=["true", "false"], default=None)
    p_setup.add_argument("--enable-rag", choices=["true", "false"], default=None)
    p_setup.add_argument("--enable-rag-docling", choices=["true", "false"], default=None)
    p_setup.add_argument("--enable-voice", choices=["true", "false"], default=None)
    p_setup.add_argument("--voice-variant", choices=["cpu", "nvidia", "hipblas"], default=None)
    p_setup.add_argument("--enable-knowledge-map", choices=["true", "false"], default=None)
    p_setup.add_argument("--enable-memory", choices=["true", "false"], default=None)
    p_setup.add_argument("--enable-sandbox", choices=["true", "false"], default=None)
    # Omitted: on for a first setup, sticky afterwards (resolve.resolve_me).
    p_setup.add_argument("--enable-me", choices=["true", "false"], default=None)
    p_setup.add_argument("--me-account-url", default=None)
    p_setup.add_argument("--enable-connect", choices=["true", "false"], default=None)
    p_setup.add_argument("--enable-connect-key-service", choices=["true", "false"], default=None)
    p_setup.add_argument("--enable-smtp", choices=["true", "false"], default=None)
    p_setup.add_argument("--smtp-host", default=None)
    p_setup.add_argument("--smtp-port", default=None)
    p_setup.add_argument("--smtp-security", choices=["starttls", "tls", "none"], default=None)
    p_setup.add_argument("--smtp-user", default=None)
    p_setup.add_argument("--smtp-no-auth", action="store_true")
    p_setup.add_argument("--smtp-from", default=None)
    p_setup.add_argument("--smtp-from-name", default=None)
    p_setup.add_argument("--reranker-model", default=None)
    p_setup.add_argument("--backup-dir", default=None)
    p_setup.add_argument("--allow-direct-port-access", action="store_true")
    p_setup.add_argument("--force", action="store_true")
    p_setup.add_argument("--topology", choices=list(topology.MODES), default=None)
    p_setup.add_argument("--node", action="append", default=None)
    p_setup.add_argument("--place", action="append", default=None)
    p_setup.add_argument("--preset", choices=sorted(topology.PRESETS), default=None)
    p_setup.add_argument("--controller", default=None)
    p_setup.add_argument("--link-port", type=int, default=None)
    p_setup.add_argument("--topology-file", default=None)
    p_setup.add_argument("--answers-record", default=None)
    p_setup.add_argument("--subnet-pool", default=None)
    p_setup.add_argument("--subnet-block", default=None)
    p_setup.add_argument("--no-subnet-pool", action="store_true")
    p_setup.set_defaults(func=cmd_setup)

    p_render = sub.add_parser("render")
    # Set by the commands that hand the nodes their bundles right after.
    p_render.add_argument("--push-follows", action="store_true")
    p_render.set_defaults(func=cmd_render)

    p_pool_check = sub.add_parser("subnet-pool-check")
    p_pool_check.set_defaults(func=cmd_subnet_pool_check)

    p_topology_mode = sub.add_parser("topology-mode")
    p_topology_mode.set_defaults(func=cmd_topology_mode)

    p_topology_show = sub.add_parser("topology-show")
    p_topology_show.add_argument("--json", action="store_true")
    p_topology_show.set_defaults(func=cmd_topology_show)

    p_topology_validate = sub.add_parser("topology-validate")
    p_topology_validate.set_defaults(func=cmd_topology_validate)

    p_topology_project = sub.add_parser("topology-project")
    p_topology_project.set_defaults(func=cmd_topology_project)

    cli_node.add_parsers(sub)
    cli_overlay.add_parsers(sub)
    pairing_approval.add_parsers(sub)
    paperless_gate_services.add_parsers(sub)
    class_ceiling.add_parsers(sub)
    cli_catalog.add_parsers(sub)
    chat_optin.add_parsers(sub)
    people_members.add_parsers(sub)
    prerelease_anchor.add_parsers(sub)
    module_offer.add_parsers(sub)
    cli_pki.add_parsers(sub)
    cli_connect_keys.add_parsers(sub)
    cli_setup_round.add_parsers(sub)

    p_cluster_start = sub.add_parser("cluster-start")
    p_cluster_start.add_argument("--node", default=None)
    p_cluster_start.add_argument("--profiles", action="append", default=None)
    p_cluster_start.add_argument("--addons", action="store_true")
    p_cluster_start.set_defaults(func=cmd_cluster_start)

    p_cluster_stop = sub.add_parser("cluster-stop")
    p_cluster_stop.add_argument("--node", default=None)
    p_cluster_stop.add_argument("--profiles", action="append", default=None)
    p_cluster_stop.add_argument("--clean-up", action="store_true")
    p_cluster_stop.add_argument("--addons", action="store_true")
    p_cluster_stop.set_defaults(func=cmd_cluster_stop)

    p_cluster_addon = sub.add_parser("cluster-addon")
    p_cluster_addon.add_argument("--name", required=True)
    p_cluster_addon.add_argument("--verb", required=True, choices=["up", "stop", "down"])
    p_cluster_addon.set_defaults(func=cmd_cluster_addon)

    p_cluster_backup = sub.add_parser("cluster-backup")
    p_cluster_backup.add_argument("--backup-dir", default=None)
    p_cluster_backup.add_argument("--only", default=None)
    p_cluster_backup.add_argument("--retention-period-days", type=int, default=None)
    p_cluster_backup.add_argument("--keep", type=int, default=None)
    p_cluster_backup.set_defaults(func=cmd_cluster_backup)

    p_cluster_restore = sub.add_parser("cluster-restore")
    p_cluster_restore.add_argument("--backup-dir", default=None)
    p_cluster_restore.add_argument("--restore-point", default=None)
    p_cluster_restore.add_argument("--only", default=None)
    p_cluster_restore.add_argument("--no-restart", action="store_true")
    p_cluster_restore.add_argument("--plan", action="store_true")
    p_cluster_restore.add_argument("--identity", default=None)
    p_cluster_restore.set_defaults(func=cmd_cluster_restore)

    p_cluster_upgrade_check = sub.add_parser("cluster-upgrade-check")
    p_cluster_upgrade_check.set_defaults(func=cmd_cluster_upgrade_check)

    p_cluster_migrate = sub.add_parser("cluster-migrate")
    p_cluster_migrate.add_argument("--from", dest="from_version", required=True)
    p_cluster_migrate.add_argument("--to", dest="to_version", required=True)
    p_cluster_migrate.set_defaults(func=cmd_cluster_migrate)

    p_cluster_lock = sub.add_parser("cluster-lock")
    p_cluster_lock.add_argument("--set", action="store_true")
    p_cluster_lock.add_argument("--clear", action="store_true")
    p_cluster_lock.add_argument("--from", dest="from_version", default=None)
    p_cluster_lock.add_argument("--to", dest="to_version", default=None)
    p_cluster_lock.add_argument("--restore-point", default=None)
    p_cluster_lock.set_defaults(func=cmd_cluster_lock)

    p_topology_node_of = sub.add_parser("topology-node-of")
    p_topology_node_of.add_argument("--service", required=True, choices=sorted(topology.CATALOGUE))
    p_topology_node_of.set_defaults(func=cmd_topology_node_of)

    p_cluster_preflight = sub.add_parser("cluster-preflight")
    p_cluster_preflight.set_defaults(func=cmd_cluster_preflight)

    p_module_info = sub.add_parser("module-info")
    p_module_info.add_argument("--module", required=True, choices=sorted(modules.MODULES))
    p_module_info.set_defaults(func=cmd_module_info)

    p_module_purge = sub.add_parser("module-purge")
    p_module_purge.add_argument("--module", required=True, choices=sorted(modules.MODULES))
    p_module_purge.add_argument("--data", action="store_true")
    p_module_purge.add_argument("--config", action="store_true")
    p_module_purge.add_argument("--operator-files", action="store_true")
    p_module_purge.set_defaults(func=cmd_module_purge)

    p_preview = sub.add_parser("render-preview")
    p_preview.add_argument("--target", required=True)
    p_preview.add_argument("--overlay-file", required=True)
    p_preview.set_defaults(func=cmd_render_preview)

    p_addon_install = sub.add_parser("addon-install")
    p_addon_install.add_argument("--name", required=True)
    p_addon_install.add_argument("--path", default=None)
    p_addon_install.add_argument("--version", default=None)
    p_addon_install.add_argument("--force", action="store_true")
    p_addon_install.add_argument("--node", default=None)
    # The offer check of a pre-release core with a test trust anchor (ADR 0030, amendment 4).
    p_addon_install.add_argument("--test-trust-anchor", dest="test_trust_anchor",
                                 default=None)
    p_addon_install.add_argument("--correlation-id", default=None)
    # The hash of the confirmation of source and names (ADR 0049); --json goes with --dry-run.
    p_addon_install.add_argument("--accept-names", default=None)
    # `--accept-unlisted-images`: it confirms the files as well (lib/provenance.py).
    p_addon_install.add_argument("--accept-files", action="store_true")
    p_addon_install.add_argument("--dry-run", action="store_true")
    p_addon_install.add_argument("--json", action="store_true")
    p_addon_install.set_defaults(func=cli_addon.cmd_addon_install)

    p_catalog_path = sub.add_parser("addon-catalog-path")
    p_catalog_path.add_argument("--name", required=True)
    p_catalog_path.add_argument("--catalog", required=True)
    p_catalog_path.set_defaults(func=cli_addon.cmd_addon_catalog_path)

    p_names_check = sub.add_parser("addon-names-check")
    p_names_check.add_argument("--name", required=True)
    p_names_check.set_defaults(func=cli_addon.cmd_addon_names_check)

    p_open_values = sub.add_parser("addon-open-values")
    p_open_values.add_argument("--name", required=True)
    p_open_values.set_defaults(func=cli_addon.cmd_addon_open_values)

    p_account_folders = sub.add_parser("addon-account-folders")
    p_account_folders.add_argument("--name", required=True)
    p_account_folders.set_defaults(func=cli_addon.cmd_addon_account_folders)

    p_names_stage = sub.add_parser("addon-names-stage")
    p_names_stage.add_argument("--addon-path", action="append", default=None)
    p_names_stage.add_argument("--accept-names", action="append", default=None)
    p_names_stage.set_defaults(func=cli_addon.cmd_addon_names_stage)

    p_addon_start = sub.add_parser("addon-start")
    p_addon_start.add_argument("--name", required=True)
    p_addon_start.add_argument("--force", action="store_true")
    # `start` creates the Keycloak clients after `up`; this only fills in their secrets.
    p_addon_start.add_argument("--no-keycloak", action="store_true")
    p_addon_start.set_defaults(func=cli_addon.cmd_addon_start)

    p_addon_check = sub.add_parser("addon-check")
    p_addon_check.add_argument("--target-core", default=None)
    p_addon_check.add_argument("--target-version", default=None)
    p_addon_check.add_argument("--target-addon-api", type=int, default=None)
    p_addon_check.add_argument("--target-min-addon-api", type=int, default=None)
    p_addon_check.add_argument("--json", action="store_true")
    p_addon_check.add_argument("--force", action="store_true")
    p_addon_check.set_defaults(func=cli_addon.cmd_addon_check)

    p_suite_verify = sub.add_parser("suite-verify")
    p_suite_verify.add_argument("--bom", default=None)
    p_suite_verify.add_argument("--signature", default=None)
    p_suite_verify.add_argument("--key", default=None)
    p_suite_verify.add_argument("--fingerprint", default=None)
    p_suite_verify.add_argument("--suite", default=None)
    p_suite_verify.add_argument("--scope", choices=suite.SCOPES, default=None)
    p_suite_verify.add_argument("--json", action="store_true")
    p_suite_verify.add_argument("--test-trust-anchor", default=None)
    p_suite_verify.add_argument("--correlation-id", default=None)
    p_suite_verify.set_defaults(func=cmd_suite_verify)

    p_image_verify = sub.add_parser("image-verify")
    p_image_verify.add_argument("--images-file", default=None)
    p_image_verify.add_argument("--from-checkout", action="store_true")
    p_image_verify.add_argument("--as-installed", action="store_true")
    p_image_verify.add_argument("--command", choices=_IMAGE_COMMANDS, required=True)
    p_image_verify.add_argument("--insecure-images", action="store_true")
    p_image_verify.add_argument("--anchor-fingerprint", default=None)
    p_image_verify.add_argument("--correlation-id", default=None)
    p_image_verify.add_argument("--addon", default=None)
    p_image_verify.add_argument("--addon-path", default=None)
    p_image_verify.add_argument("--accept-unlisted-images", action="store_true")
    p_image_verify.add_argument("--pending-file", default=None)
    p_image_verify.add_argument("--addon-images", action="append", default=None)
    p_image_verify.add_argument("--test-trust-anchor", default=None)
    # upgrade --accept-unlisted-images=NAME: NAME=PENDING_FILE=ADDON_PATH per add-on.
    p_image_verify.add_argument("--accept-unlisted", action="append", default=None)
    p_image_verify.set_defaults(func=cmd_image_verify)

    p_installation_images = sub.add_parser("installation-images")
    p_installation_images.set_defaults(func=cmd_installation_images)

    p_image_accept = sub.add_parser("image-accept")
    p_image_accept.add_argument("--addon", required=True)
    p_image_accept.add_argument("--pending-file", default=None)
    p_image_accept.add_argument("--forget", action="store_true")
    p_image_accept.add_argument("--correlation-id", default=None)
    # upgrade: added to what the add-on was accepted with, checked against this tree
    # (the target) under the installed release key, audited with the target version.
    p_image_accept.add_argument("--test-trust-anchor", default=None)
    p_image_accept.add_argument("--command",
                                choices=("addon-install", "upgrade", "addon-upgrade"),
                                default="addon-install")
    p_image_accept.add_argument("--target-version", default=None)
    p_image_accept.add_argument("--anchor-fingerprint", default=None)
    p_image_accept.set_defaults(func=cmd_image_accept)

    p_image_anchor = sub.add_parser("image-trust-anchor")
    p_image_anchor.set_defaults(func=cmd_image_trust_anchor)

    p_correlation = sub.add_parser("new-correlation-id")
    p_correlation.set_defaults(func=cmd_new_correlation_id)

    p_addon_components = sub.add_parser("addon-components")
    p_addon_components.add_argument("--name", default=None)
    p_addon_components.add_argument("--json", action="store_true")
    p_addon_components.set_defaults(func=cli_addon.cmd_addon_components)

    p_addon_upgrade_plan = sub.add_parser("addon-upgrade-plan")
    p_addon_upgrade_plan.add_argument("--name", required=True)
    p_addon_upgrade_plan.add_argument("--path", required=True)
    p_addon_upgrade_plan.add_argument("--force", action="store_true")
    p_addon_upgrade_plan.add_argument("--json", action="store_true")
    p_addon_upgrade_plan.add_argument("--answers-file", default=None)
    p_addon_upgrade_plan.add_argument("--answers-out", default=None)
    # The result of the image check of the new version that bash ran for a dry run.
    p_addon_upgrade_plan.add_argument("--images", default=None,
                                      choices=("verified", "refused", "not-checked"))
    # The offer check of a pre-release core with a test trust anchor (ADR 0030).
    p_addon_upgrade_plan.add_argument("--test-trust-anchor", dest="test_trust_anchor",
                                      default=None)
    p_addon_upgrade_plan.add_argument("--correlation-id", default=None)
    p_addon_upgrade_plan.add_argument("--accept-names", default=None)
    # Where the confirmed hash goes, for the apply step.
    p_addon_upgrade_plan.add_argument("--names-out", default=None)
    p_addon_upgrade_plan.add_argument("--accept-files", action="store_true")
    # Where the digest of the shown files is written, for --files-shown of the apply step.
    p_addon_upgrade_plan.add_argument("--files-out", default=None)
    p_addon_upgrade_plan.add_argument("--withheld-ok", action="store_true")
    p_addon_upgrade_plan.set_defaults(func=cli_addon.cmd_addon_upgrade_plan)

    p_addon_upgrade_apply = sub.add_parser("addon-upgrade-apply")
    p_addon_upgrade_apply.add_argument("--name", required=True)
    p_addon_upgrade_apply.add_argument("--path", required=True)
    p_addon_upgrade_apply.add_argument("--force", action="store_true")
    p_addon_upgrade_apply.add_argument("--answers-file", default=None)
    p_addon_upgrade_apply.add_argument("--restore-point", default=None)
    p_addon_upgrade_apply.add_argument("--correlation-id", default=None)
    # The offer check of a pre-release core with a test trust anchor (ADR 0030).
    p_addon_upgrade_apply.add_argument("--test-trust-anchor", dest="test_trust_anchor",
                                       default=None)
    p_addon_upgrade_apply.add_argument("--accept-names", default=None)
    p_addon_upgrade_apply.add_argument("--accept-files", action="store_true")
    p_addon_upgrade_apply.add_argument("--files-shown", default=None)
    p_addon_upgrade_apply.add_argument("--withheld-ok", action="store_true")
    p_addon_upgrade_apply.set_defaults(func=cli_addon.cmd_addon_upgrade_apply)

    p_addon_upgrade_record = sub.add_parser("addon-upgrade-record")
    p_addon_upgrade_record.add_argument("--name", required=True)
    p_addon_upgrade_record.add_argument("--path", required=True)
    p_addon_upgrade_record.add_argument(
        "--outcome", required=True,
        choices=("images-refused", "completed", "rolled-back", "recreate-failed"))
    p_addon_upgrade_record.add_argument("--correlation-id", default=None)
    p_addon_upgrade_record.set_defaults(func=cli_addon.cmd_addon_upgrade_record)

    p_addon_way_back = sub.add_parser("addon-way-back")
    p_addon_way_back.add_argument("--name", required=True)
    p_addon_way_back.set_defaults(func=cli_addon.cmd_addon_way_back)

    p_addon_rollback_plan = sub.add_parser("addon-rollback-plan")
    p_addon_rollback_plan.add_argument("--name", required=True)
    p_addon_rollback_plan.add_argument("--force", action="store_true")
    # The offer check of a pre-release core with a test trust anchor (ADR 0030).
    p_addon_rollback_plan.add_argument("--test-trust-anchor", dest="test_trust_anchor",
                                       default=None)
    p_addon_rollback_plan.add_argument("--correlation-id", default=None)
    p_addon_rollback_plan.add_argument("--accept-names", default=None)
    p_addon_rollback_plan.set_defaults(func=cli_addon.cmd_addon_rollback_plan)

    p_addon_rollback_apply = sub.add_parser("addon-rollback-apply")
    p_addon_rollback_apply.add_argument("--name", required=True)
    p_addon_rollback_apply.add_argument("--force", action="store_true")
    # The offer check of a pre-release core with a test trust anchor (ADR 0030).
    p_addon_rollback_apply.add_argument("--test-trust-anchor", dest="test_trust_anchor",
                                        default=None)
    p_addon_rollback_apply.add_argument("--correlation-id", default=None)
    p_addon_rollback_apply.add_argument("--accept-names", default=None)
    # An upgrade taking its own switch back (bash, after a refused image check).
    p_addon_rollback_apply.add_argument("--automatic", action="store_true")
    p_addon_rollback_apply.set_defaults(func=cli_addon.cmd_addon_rollback_apply)

    p_addon_list = sub.add_parser("addon-list")
    p_addon_list.add_argument("--json", action="store_true")
    p_addon_list.set_defaults(func=cli_addon.cmd_addon_list)

    p_addon_action = sub.add_parser("addon-action")
    p_addon_action.add_argument("--name", required=True)
    p_addon_action.add_argument("--action", required=True)
    p_addon_action.set_defaults(func=cli_addon.cmd_addon_action)

    p_addon_actions = sub.add_parser("addon-actions")
    p_addon_actions.add_argument("--name", required=True)
    p_addon_actions.add_argument("--json", action="store_true")
    p_addon_actions.set_defaults(func=cli_addon.cmd_addon_actions)

    p_addon_uninstall_action = sub.add_parser("addon-uninstall-action")
    p_addon_uninstall_action.add_argument("--name", required=True)
    p_addon_uninstall_action.set_defaults(func=cli_addon.cmd_addon_uninstall_action)

    p_addon_dependents = sub.add_parser("addon-dependents")
    p_addon_dependents.add_argument("--name", required=True)
    p_addon_dependents.add_argument("--force", action="store_true")
    p_addon_dependents.set_defaults(func=cli_addon.cmd_addon_dependents)

    p_addon_state = sub.add_parser("addon-state")
    p_addon_state.add_argument("--name", default=None)
    p_addon_state.add_argument("--all", action="store_true")
    p_addon_state.add_argument("--state", required=True)
    p_addon_state.set_defaults(func=cli_addon.cmd_addon_state)

    p_catalog_render = sub.add_parser("catalog-render")
    p_catalog_render.add_argument("--require-presets", action="store_true")
    p_catalog_render.set_defaults(func=cmd_catalog_render)

    p_model_show = sub.add_parser("model-config-show")
    p_model_show.set_defaults(func=cmd_model_config)

    for action in ("check", "apply"):
        p_model_change = sub.add_parser(f"model-config-{action}")
        p_model_change.add_argument("--request", required=True)
        p_model_change.set_defaults(func=cmd_model_config)
        if action == "apply":
            p_model_change.add_argument("--requested-by", dest="person", required=True)

    for action, flag in (("approve", "--approved-by"), ("reject", "--rejected-by"),
                         ("revert", "--requested-by")):
        p_model_change = sub.add_parser(f"model-config-{action}")
        p_model_change.add_argument("--id", required=True)
        p_model_change.add_argument(flag, dest="person", required=True)
        p_model_change.set_defaults(func=cmd_model_config)

    p_rag_egress = sub.add_parser("rag-egress")
    p_rag_egress.set_defaults(func=cmd_rag_egress)

    p_settings_show = sub.add_parser("settings-show")
    p_settings_show.add_argument("--json", action="store_true")
    p_settings_show.set_defaults(func=cmd_settings_show)

    p_settings_set = sub.add_parser("settings-set")
    p_settings_set.add_argument("--key", required=True)
    p_settings_set.add_argument("--value", required=True)
    p_settings_set.set_defaults(func=cmd_settings_set)

    p_settings_unset = sub.add_parser("settings-unset")
    p_settings_unset.add_argument("--key", required=True)
    p_settings_unset.set_defaults(func=cmd_settings_unset)

    p_privacy = sub.add_parser("privacy-pack")
    p_privacy.add_argument("--lang", choices=["de"], default="de")
    p_privacy.add_argument("--out", default=None)
    p_privacy.add_argument("--check", action="store_true")
    p_privacy.add_argument("--installation", action="store_true")
    p_privacy.add_argument("--format", choices=list(privacy_pack.FORMATS), default=None)
    p_privacy.add_argument("--backup-retention", type=int, default=None)
    p_privacy.add_argument("--offsite", default=None)
    p_privacy.add_argument("--offsite-retention", type=int, default=None)
    p_privacy.set_defaults(func=cmd_privacy_pack)

    p_person_request = sub.add_parser("person-request")
    p_person_request.add_argument("--operation", required=True, choices=("export", "erase"))
    p_person_request.add_argument("--sub", required=True)
    p_person_request.add_argument("--requested-by", required=True)
    p_person_request.add_argument("--confirmed-by", required=True)
    p_person_request.add_argument("--transfer-to", default=None)
    p_person_request.set_defaults(func=cmd_person_request)

    p_person_status = sub.add_parser("person-status")
    p_person_status.add_argument("--request", required=True)
    p_person_status.set_defaults(func=cmd_person_status)

    p_person_find = sub.add_parser("person-find")
    p_person_find.add_argument("--name", default=None)
    p_person_find.add_argument("--email", default=None)
    p_person_find.set_defaults(func=cmd_person_find)

    p_person_handover = sub.add_parser("person-handover")
    p_person_handover.add_argument("--request", required=True)
    p_person_handover.set_defaults(func=cmd_person_handover)

    p_person_sweep = sub.add_parser("person-sweep")
    p_person_sweep.set_defaults(func=cmd_person_sweep)

    p_person_begin = sub.add_parser("person-begin")
    p_person_begin.add_argument("--work", required=True)
    p_person_begin.add_argument("--request", required=True)
    p_person_begin.set_defaults(func=cmd_person_begin)

    p_person_next = sub.add_parser("person-next")
    p_person_next.add_argument("--work", required=True)
    p_person_next.add_argument("--exit-code", type=int, default=None)
    p_person_next.set_defaults(func=cmd_person_next)

    p_person_finish = sub.add_parser("person-finish")
    p_person_finish.add_argument("--work", required=True)
    p_person_finish.set_defaults(func=cmd_person_finish)

    p_addon_remove = sub.add_parser("addon-remove")
    p_addon_remove.add_argument("--name", required=True)
    p_addon_remove.set_defaults(func=cli_addon.cmd_addon_remove)

    p_addon_uninstall = sub.add_parser("addon-uninstall")
    p_addon_uninstall.add_argument("--name", required=True)
    p_addon_uninstall.add_argument("--purge-data", action="store_true")
    p_addon_uninstall.set_defaults(func=cli_addon.cmd_addon_uninstall)

    # What uninstall and `addon forget` do about the names of an add-on (lib/addon_forget.py).
    p_addon_leftover = sub.add_parser("addon-leftover")
    p_addon_leftover.add_argument("--name", required=True)
    p_addon_leftover.set_defaults(func=addon_forget.cmd_leftover)

    p_roles_review = sub.add_parser("addon-roles-review")
    p_roles_review.add_argument("--name", required=True)
    p_roles_review.add_argument("--plan-file", required=True)
    p_roles_review.set_defaults(func=addon_forget.cmd_review)

    p_roles_settle = sub.add_parser("addon-roles-settle")
    p_roles_settle.add_argument("--name", required=True)
    p_roles_settle.add_argument("--plan-file", required=True)
    p_roles_settle.add_argument("--delete-roles", action="store_true")
    p_roles_settle.set_defaults(func=addon_forget.cmd_settle)

    p_addon_forget = sub.add_parser("addon-forget")
    p_addon_forget.add_argument("--name", required=True)
    p_addon_forget.add_argument("--apply", action="store_true")
    p_addon_forget.set_defaults(func=addon_forget.cmd_forget)

    # The realm roles an upgrade or rollback drops (lib/addon_dropped_roles.py).
    p_dropped_review = sub.add_parser("addon-dropped-roles-review")
    p_dropped_review.add_argument("--name", required=True)
    p_dropped_review.add_argument("--path", required=True)
    p_dropped_review.add_argument("--plan-file", required=True)
    p_dropped_review.add_argument("--delete-roles", action="store_true")
    p_dropped_review.set_defaults(func=addon_dropped_roles.cmd_review)

    p_dropped_settle = sub.add_parser("addon-dropped-roles-settle")
    p_dropped_settle.add_argument("--name", required=True)
    p_dropped_settle.add_argument("--plan-file", required=True)
    p_dropped_settle.add_argument("--delete-roles", action="store_true")
    p_dropped_settle.set_defaults(func=addon_dropped_roles.cmd_settle)

    # The first realm sync after a restore compares the names (lib/restore_compare.py).
    p_restore_mark = sub.add_parser("restore-compare-mark")
    p_restore_mark.set_defaults(func=restore_compare.cmd_mark)

    # A restore keeps the held names across the replacement of the configuration directory.
    p_names_stash = sub.add_parser("names-restore-stash")
    p_names_stash.set_defaults(func=addon_forget.cmd_restore_stash)
    p_names_merge = sub.add_parser("names-restore-merge")
    p_names_merge.set_defaults(func=addon_forget.cmd_restore_merge)

    # The admin step of the two above; its request comes on standard input.
    p_roles_step = sub.add_parser(addon_forget.STEP)
    p_roles_step.set_defaults(func=addon_forget.cmd_step)

    p_addon_networks = sub.add_parser("addon-networks")
    p_addon_networks.set_defaults(func=cli_addon.cmd_addon_networks)

    p_model_keys = sub.add_parser("model-keys-sync")
    p_model_keys.add_argument("--timeout", type=int, default=120)
    p_model_keys.set_defaults(func=cmd_model_keys_sync)

    p_migrate_report = sub.add_parser("model-migrate-report")
    p_migrate_report.add_argument("--write", action="store_true")
    p_migrate_report.add_argument("--declare-servers", action="store_true")
    p_migrate_report.set_defaults(func=cmd_model_migrate_report)

    p_gateway_move = sub.add_parser("model-gateway-move")
    p_gateway_move.add_argument("--from", dest="from_version", required=True)
    p_gateway_move.add_argument("--ask", action="store_true")
    p_gateway_move.set_defaults(func=cmd_model_gateway_move)

    p_replay_chat = sub.add_parser("replay-chat-sync")
    p_replay_chat.set_defaults(func=cmd_replay_chat_sync)

    p_active_addons = sub.add_parser("active-addons")
    p_active_addons.set_defaults(func=cli_addon.cmd_active_addons)

    p_proxy_list = sub.add_parser("proxy-list")
    p_proxy_list.add_argument("--json", action="store_true")
    # The end of `setup`: print the list only for an external proxy.
    p_proxy_list.add_argument("--if-external", action="store_true")
    p_proxy_list.set_defaults(func=cmd_proxy_list)

    p_npm = sub.add_parser("npm-provision")
    p_npm.add_argument("--profiles", default="")
    p_npm.set_defaults(func=cmd_npm_provision)

    p_tls_release = sub.add_parser("module-tls-release")
    p_tls_release.set_defaults(func=cmd_module_tls_release)

    p_secrets_rotate = sub.add_parser("secrets-rotate")
    p_secrets_rotate.add_argument("--target", required=True)
    p_secrets_rotate.add_argument("--correlation-id", default=None)
    p_secrets_rotate.set_defaults(func=cmd_secrets_rotate)

    p_events_list = sub.add_parser("events-list")
    p_events_list.add_argument("--json", action="store_true")
    p_events_list.add_argument("--check", action="store_true")
    p_events_list.set_defaults(func=cmd_events_list)

    p_events_rotate = sub.add_parser("events-rotate")
    p_events_rotate.add_argument("--entry", required=True)
    p_events_rotate.add_argument("--consumer", required=True)
    p_events_rotate.add_argument("--overlap-hours", type=int,
                                 default=events.DEFAULT_OVERLAP_HOURS)
    p_events_rotate.add_argument("--correlation-id", default=None)
    p_events_rotate.set_defaults(func=cmd_events_rotate)

    p_join_net = sub.add_parser("join-stack-network")
    p_join_net.set_defaults(func=cmd_join_stack_network)

    p_kc_role_sync = sub.add_parser("keycloak-role-sync")
    p_kc_role_sync.set_defaults(func=cmd_keycloak_role_sync)

    p_realm_sync = sub.add_parser("realm-sync")
    p_realm_sync.add_argument("--check", action="store_true")
    p_realm_sync.set_defaults(func=cmd_realm_sync)

    p_realm_keys = sub.add_parser("realm-keys-apply")
    p_realm_keys.add_argument("--module", required=True)
    p_realm_keys.set_defaults(func=cmd_realm_keys_apply)

    p_addon_clients = sub.add_parser("addon-clients-sync")
    p_addon_clients.add_argument("--names", required=True)
    p_addon_clients.add_argument(
        "--wait", type=int, default=keycloak_role_sync.ADDON_CLIENTS_WAIT_SECONDS
    )
    p_addon_clients.set_defaults(func=cmd_addon_clients_sync)

    p_accept_loss = sub.add_parser("erasure-journal-accept-loss")
    p_accept_loss.add_argument("--module", required=True)
    p_accept_loss.add_argument("--confirm", action="store_true")
    p_accept_loss.set_defaults(func=cmd_erasure_journal_accept_loss)

    p_post_restore = sub.add_parser("post-restore")
    p_post_restore.add_argument("--since", default=None)
    p_post_restore.set_defaults(func=cmd_post_restore)

    # `papaia-ctl person verify-erasures` (lib/erasure_verify.py): plan the add-on
    # checks, run by bash, then compare and record.
    p_ev_plan = sub.add_parser("erasure-verify-plan")
    p_ev_plan.add_argument("--work", required=True)
    p_ev_plan.add_argument("--since", default=None)
    p_ev_plan.add_argument("--trigger", default=None)
    p_ev_plan.add_argument("--restore-point", default=None)
    p_ev_plan.set_defaults(func=cmd_erasure_verify_plan)
    p_ev_finish = sub.add_parser("erasure-verify-finish")
    p_ev_finish.add_argument("--work", required=True)
    p_ev_finish.add_argument("--json", action="store_true")
    p_ev_finish.set_defaults(func=cmd_erasure_verify_finish)
    p_ev_ack = sub.add_parser("erasure-verify-ack")
    p_ev_ack.add_argument("--reason", required=True)
    p_ev_ack.set_defaults(func=cmd_erasure_verify_ack)
    p_ev_kc = sub.add_parser("erasure-verify-keycloak")
    p_ev_kc.add_argument("--groups-for", default=None)
    p_ev_kc.set_defaults(func=cmd_erasure_verify_keycloak)

    p_halt = sub.add_parser("halt")
    p_halt.add_argument("--action", required=True, choices=("set", "clear", "status"))
    p_halt.add_argument("--reason", default=None)
    p_halt.add_argument("--json", action="store_true")
    p_halt.set_defaults(func=cmd_halt)

    p_checks = sub.add_parser("checks")
    p_checks.add_argument(
        "--action",
        required=True,
        choices=(
            "run", "list", "timer-enable", "timer-disable", "timer-status", "offer", "uninstall",
        ),
    )
    p_checks.add_argument("--json", action="store_true")
    p_checks.add_argument("--no-mail", action="store_true")
    p_checks.add_argument("--all", action="store_true")
    p_checks.set_defaults(func=cmd_checks)

    p_lifetime = sub.add_parser("delegation-lifetime")
    p_lifetime.add_argument("--idle-days", default=None)
    p_lifetime.add_argument("--max-days", default=None)
    p_lifetime.add_argument("--show", action="store_true")
    p_lifetime.add_argument("--json", action="store_true")
    p_lifetime.set_defaults(func=cmd_delegation_lifetime)

    p_sa_list = sub.add_parser("service-account-list")
    p_sa_list.add_argument("--json", action="store_true")
    p_sa_list.set_defaults(func=cmd_service_account_list)

    p_report = sub.add_parser("report-permissions")
    p_report.add_argument("--by", choices=access_report.KINDS, required=True)
    p_report.add_argument("--format", choices=access_report.FORMATS, default="json")
    p_report.add_argument("--token-file", required=True)
    p_report.set_defaults(func=cmd_report_permissions)

    p_report_confirm = sub.add_parser("report-confirm")
    p_report_confirm.add_argument("--key", required=True)
    p_report_confirm.add_argument("--digest", required=True)
    p_report_confirm.add_argument("--token-file", required=True)
    p_report_confirm.set_defaults(func=cmd_report_confirm)

    p_breakglass = sub.add_parser("breakglass")
    p_breakglass.add_argument("--action", choices=("create", "rotate", "status"), required=True)
    p_breakglass.add_argument("--address", default=None)
    p_breakglass.add_argument("--test-password-file", default=None)
    p_breakglass.set_defaults(func=cmd_breakglass)

    # What the one-shot container runs for `breakglass` (lib/keycloak_admin_path.py).
    p_breakglass_step = sub.add_parser("breakglass-step")
    p_breakglass_step.add_argument(
        "--action", choices=("create", "rotate", "status"), required=True
    )
    p_breakglass_step.add_argument("--address", default=None)
    p_breakglass_step.add_argument("--correlation-id", default=None)
    p_breakglass_step.set_defaults(func=cmd_breakglass_step)

    p_kc_console = sub.add_parser("keycloak-console")
    p_kc_console.add_argument("--action", choices=("open", "close", "status"), required=True)
    p_kc_console.add_argument("--minutes", type=int, default=None)
    p_kc_console.add_argument("--reason", default=None)
    p_kc_console.add_argument("--requested-by", default=None)
    p_kc_console.set_defaults(func=cmd_keycloak_console)

    p_startgate = sub.add_parser("startgate-open")
    p_startgate.add_argument("--reason", required=True)
    p_startgate.add_argument("--requested-by", required=True)
    p_startgate.add_argument("--confirmed-by", required=True)
    p_startgate.set_defaults(func=cmd_startgate_open)

    p_startgate_ack = sub.add_parser("startgate-acknowledge")
    p_startgate_ack.add_argument("--reason", required=True)
    p_startgate_ack.add_argument("--by", required=True)
    p_startgate_ack.set_defaults(func=cmd_startgate_acknowledge)

    p_startgate_un = sub.add_parser("startgate-unreplayed")
    p_startgate_un.add_argument(
        "--action", required=True, choices=("list", "open", "settle", "acknowledge")
    )
    for flag in ("--reason", "--requested-by", "--confirmed-by", "--checked", "--by"):
        p_startgate_un.add_argument(flag, default="")
    p_startgate_un.set_defaults(func=cmd_startgate_unreplayed)

    sub.add_parser("startgate-node").set_defaults(func=cmd_startgate_node)

    p_sa_rotate = sub.add_parser("service-account-rotate")
    p_sa_rotate.add_argument("--id", required=True)
    p_sa_rotate.add_argument("--grace", type=int, default=30)
    p_sa_rotate.set_defaults(func=cmd_service_account_rotate)

    p_override_nets = sub.add_parser("override-external-nets")
    p_override_nets.add_argument("--file", required=True)
    p_override_nets.set_defaults(func=cmd_override_external_nets)

    p_override_services = sub.add_parser("override-services")
    p_override_services.add_argument("--file", required=True)
    p_override_services.set_defaults(func=cmd_override_services)

    p_addon_core_joins = sub.add_parser("addon-core-joins")
    p_addon_core_joins.set_defaults(func=cmd_addon_core_joins)

    p_me_module_ca_due = sub.add_parser("me-module-ca-due")
    p_me_module_ca_due.add_argument("--started-at", required=True)
    p_me_module_ca_due.set_defaults(func=cmd_me_module_ca_due)

    p_addon_path = sub.add_parser("addon-path")
    p_addon_path.add_argument("--name", required=True)
    p_addon_path.set_defaults(func=cli_addon.cmd_addon_path)

    # The add-on env `addon install` lists the images with (lib/addons.py).
    p_addon_image_env = sub.add_parser("addon-image-env")
    p_addon_image_env.add_argument("--name", required=True)
    p_addon_image_env.add_argument("--path", required=True)
    p_addon_image_env.add_argument("--stand-in", required=True)
    p_addon_image_env.add_argument("--out", required=True)
    # install: before the add-on is registered; start: the env `up` uses, with the keys the
    # core fills after `up` (the module key) given the stand-in while they are empty.
    p_addon_image_env.add_argument("--for", dest="purpose", choices=("install", "start"),
                                   default="install")
    p_addon_image_env.set_defaults(func=cli_addon.cmd_addon_image_env)

    p_erasure_volumes = sub.add_parser("erasure-volumes")
    p_erasure_volumes.add_argument("--name", default=None)
    p_erasure_volumes.add_argument("--path", default=None)
    p_erasure_volumes.add_argument("--unnamed", action="store_true")
    p_erasure_volumes.set_defaults(func=cmd_erasure_volumes)

    p_purge_volumes = sub.add_parser("purge-volumes")
    p_purge_volumes.add_argument("--name", default=None)
    p_purge_volumes.add_argument("--profiles", default=None)
    p_purge_volumes.set_defaults(func=cmd_purge_volumes)

    p_volume_labels = sub.add_parser("volume-labels")
    p_volume_labels.add_argument("--volume", required=True)
    p_volume_labels.set_defaults(func=cmd_volume_labels)

    p_addon_project = sub.add_parser("addon-project")
    p_addon_project.add_argument("--name", required=True)
    p_addon_project.add_argument("--check", choices=("own", "install"))
    p_addon_project.set_defaults(func=cli_addon.cmd_addon_project)

    p_late_joins = sub.add_parser("addon-late-joins")
    p_late_joins.add_argument("--name", required=True)
    p_late_joins.set_defaults(func=cli_addon.cmd_addon_late_joins)

    p_addon_override_files = sub.add_parser("addon-override-files")
    p_addon_override_files.add_argument("--name", required=True)
    # For a verb that starts containers: leave out the join of a network an add-on offers
    # while that network does not exist (addon_api 17), with a warning.
    p_addon_override_files.add_argument("--usable", action="store_true")
    p_addon_override_files.set_defaults(func=cli_addon.cmd_addon_override_files)

    # The override that pulls an add-on's images through PAPAIA_IMAGE_MIRROR, the last
    # compose file of every call for the add-on; --out stays untouched without a mirror.
    p_addon_image_mirror = sub.add_parser("addon-image-mirror")
    p_addon_image_mirror.add_argument("--name", required=True)
    p_addon_image_mirror.add_argument("--path", required=True)
    p_addon_image_mirror.add_argument("--out", required=True)
    p_addon_image_mirror.set_defaults(func=cli_addon.cmd_addon_image_mirror)

    # The env file of the keys the core owns, passed last to an add-on's compose.
    p_addon_core_env = sub.add_parser("addon-core-env")
    p_addon_core_env.add_argument("--root-env", required=True)
    p_addon_core_env.add_argument("--out", required=True)
    p_addon_core_env.set_defaults(func=cli_addon.cmd_addon_core_env)

    p_ctl_runtime_prune = sub.add_parser("ctl-runtime-prune")
    p_ctl_runtime_prune.set_defaults(func=cmd_ctl_runtime_prune)

    p_backup_dir = sub.add_parser("backup-dir")
    p_backup_dir.add_argument("--backup-dir", default=None)
    p_backup_dir.set_defaults(func=cmd_backup_dir)

    p_backup_plan = sub.add_parser("backup-plan")
    p_backup_plan.add_argument("--backup-dir", default=None)
    p_backup_plan.add_argument("--existing-volumes", default=None)
    p_backup_plan.add_argument("--only", default=None)
    p_backup_plan.add_argument("--rollback-key", default=None)
    p_backup_plan.add_argument("--exclude-volume", default=None)
    p_backup_plan.add_argument("--volume-sizes", default=None)
    p_backup_plan.set_defaults(func=cmd_backup_plan)

    p_rollback_key = sub.add_parser("rollback-key")
    p_rollback_key.add_argument(
        "action", choices=["create", "identity", "discard", "sweep", "purge"]
    )
    p_rollback_key.add_argument("--upgrade-id", default=None)
    p_rollback_key.add_argument("--reason", default=None)
    p_rollback_key.set_defaults(func=cmd_rollback_key)

    p_backup_finish = sub.add_parser("backup-finish")
    p_backup_finish.add_argument("--backup-dir", default=None)
    p_backup_finish.add_argument("--snapshot", required=True)
    p_backup_finish.add_argument("--result", choices=["ok", "partial", "failed"], default="ok")
    p_backup_finish.set_defaults(func=cmd_backup_finish)

    p_backup_prune = sub.add_parser("backup-prune")
    p_backup_prune.add_argument("--backup-dir", default=None)
    p_backup_prune.add_argument("--retention-period-days", type=int, default=None)
    p_backup_prune.add_argument("--keep", type=int, default=None)
    p_backup_prune.set_defaults(func=cmd_backup_prune)

    p_backup_seal = sub.add_parser("backup-seal")
    p_backup_seal.add_argument("--snapshot", required=True)
    p_backup_seal.add_argument("--archive", required=True)
    p_backup_seal.set_defaults(func=cmd_backup_seal)

    p_backup_recipients = sub.add_parser("backup-recipients")
    p_backup_recipients.add_argument("action", choices=["list", "add", "remove"])
    p_backup_recipients.add_argument("--name", default=None)
    p_backup_recipients.add_argument("--key", default=None)
    p_backup_recipients.add_argument("--backup-dir", default=None)
    p_backup_recipients.set_defaults(func=cmd_backup_recipients)

    p_backup_keygen = sub.add_parser("backup-keygen")
    p_backup_keygen.add_argument("--names", default="betrieb,notfall")
    p_backup_keygen.set_defaults(func=cmd_backup_keygen)

    p_backup_target = sub.add_parser("backup-target")
    p_backup_target.add_argument("action", choices=["init", "check"])
    p_backup_target.add_argument("--backup-dir", default=None)
    p_backup_target.set_defaults(func=cmd_backup_target)

    p_backup_key_check = sub.add_parser("backup-key-check")
    p_backup_key_check.add_argument("--backup-dir", default=None)
    p_backup_key_check.add_argument("--identity", required=True)
    p_backup_key_check.add_argument("--restore-point", default=None)
    p_backup_key_check.set_defaults(func=cmd_backup_key_check)

    p_backup_list = sub.add_parser("backup-list")
    p_backup_list.add_argument("--backup-dir", default=None)
    p_backup_list.set_defaults(func=cmd_backup_list)

    p_backup_delete = sub.add_parser("backup-delete")
    p_backup_delete.add_argument("--backup-dir", default=None)
    p_backup_delete.add_argument("--restore-point", action="append", required=True)
    p_backup_delete.set_defaults(func=cmd_backup_delete)

    p_upgrade_fetch = sub.add_parser("upgrade-fetch")
    p_upgrade_fetch.set_defaults(func=cmd_upgrade_fetch)

    p_upgrade_resolve = sub.add_parser("upgrade-resolve")
    p_upgrade_resolve.add_argument("--tags-file", required=True)
    p_upgrade_resolve.add_argument("--version", default=None)
    p_upgrade_resolve.set_defaults(func=cmd_upgrade_resolve)

    p_upgrade_preflight = sub.add_parser("upgrade-preflight")
    p_upgrade_preflight.add_argument("--kept-restore-point", action="store_true")
    p_upgrade_preflight.add_argument("--migrations-due", action="store_true")
    p_upgrade_preflight.add_argument("--external-proxy-checked", action="store_true")
    # The stage plan `upgrade-stage plan` wrote: which add-ons move, and to which checkout.
    p_upgrade_preflight.add_argument("--steps-file", default=None)
    p_upgrade_preflight.add_argument("--accept-files", action="append", default=[])
    # Where the digests of the files shown for it are written, for addon-files-confirm.
    p_upgrade_preflight.add_argument("--files-out", default=None)
    p_upgrade_preflight.set_defaults(func=cmd_upgrade_preflight)

    p_files_confirm = sub.add_parser("addon-files-confirm")
    p_files_confirm.add_argument("--name", required=True)
    p_files_confirm.add_argument("--steps-file", required=True)
    p_files_confirm.add_argument("--files-shown", required=True)
    p_files_confirm.add_argument("--correlation-id", default=None)
    p_files_confirm.set_defaults(func=cmd_addon_files_confirm)

    p_upgrade_plan = sub.add_parser("upgrade-plan")
    p_upgrade_plan.add_argument("--from", dest="from_version", required=True)
    p_upgrade_plan.add_argument("--to", dest="to_version", required=True)
    p_upgrade_plan.add_argument("--check-markers", action="store_true")
    p_upgrade_plan.set_defaults(func=cmd_upgrade_plan)

    # The change manifests of an upgrade (ADR 0039): change-walk, -record, -verify.
    cli_changes.add_parsers(sub)

    p_upgrade_record = sub.add_parser("upgrade-record")
    p_upgrade_record.add_argument("--migration-id", required=True)
    p_upgrade_record.add_argument("--duration", type=int, default=0)
    p_upgrade_record.set_defaults(func=cmd_upgrade_record)

    p_upgrade_stage = sub.add_parser("upgrade-stage")
    p_upgrade_stage.add_argument(
        "action",
        choices=["plan", "identity-check", "restore-point", "kept-key", "begin", "block", "record",
                 "resume-check", "steps", "moved", "finish", "release-lock", "finalize",
                 "rollback-plan", "rollback-scope", "rollback-env", "rollback-volumes",
                 "rollback-addon-volumes", "rollback-journals", "rollback-done"],
    )
    p_upgrade_stage.add_argument("--check-file", default=None)
    p_upgrade_stage.add_argument("--target", default=None)
    p_upgrade_stage.add_argument("--target-core", default=None)
    p_upgrade_stage.add_argument("--addon-path", action="append", default=None)
    p_upgrade_stage.add_argument("--force", action="store_true")
    p_upgrade_stage.add_argument("--stage", default=None)
    p_upgrade_stage.add_argument("--out", default=None)
    p_upgrade_stage.add_argument("--identity", default=None)
    p_upgrade_stage.add_argument("--from", dest="from_version", default=None)
    p_upgrade_stage.add_argument("--from-commit", default=None)
    p_upgrade_stage.add_argument("--to", dest="to_version", default=None)
    p_upgrade_stage.add_argument("--restore-point", default=None)
    p_upgrade_stage.add_argument("--steps-file", default=None)
    p_upgrade_stage.add_argument("--result", default=None)
    p_upgrade_stage.add_argument("--seconds", type=int, default=None)
    p_upgrade_stage.add_argument("--upgrade-id", default=None)
    p_upgrade_stage.set_defaults(func=cmd_upgrade_stage)

    p_restore_resolve = sub.add_parser("restore-resolve")
    p_restore_resolve.add_argument("--backup-dir", default=None)
    p_restore_resolve.add_argument("--restore-point", default=None)
    p_restore_resolve.add_argument("--only", default=None)
    p_restore_resolve.add_argument("--identity", default=None)
    p_restore_resolve.add_argument("--host-loss", action="store_true")
    p_restore_resolve.add_argument("--check-release", action="store_true")
    p_restore_resolve.set_defaults(func=cmd_restore_resolve)

    p_restore_unheld = sub.add_parser("restore-unheld")
    p_restore_unheld.add_argument("--backup-dir", default=None)
    p_restore_unheld.add_argument("--restore-point", required=True)
    p_restore_unheld.set_defaults(func=cmd_restore_unheld)

    p_erasure_probe = sub.add_parser("erasure-probe")
    p_erasure_probe.add_argument("--backup-dir", default=None)
    p_erasure_probe.add_argument("--restore-point", required=True)
    p_erasure_probe.add_argument("--addons", default=None)
    p_erasure_probe.set_defaults(func=cmd_erasure_probe)

    p_backup_identities = sub.add_parser("backup-identities")
    p_backup_identities.add_argument("--identity", required=True)
    p_backup_identities.set_defaults(func=cmd_backup_identities)

    p_restore_open = sub.add_parser("restore-open")
    p_restore_open.add_argument("--snapshot", required=True)
    p_restore_open.add_argument("--archive", required=True)
    p_restore_open.add_argument("--identity", required=True)
    p_restore_open.set_defaults(func=cmd_restore_open)

    p_restore_record = sub.add_parser("restore-record")
    p_restore_record.add_argument("--restore-point", required=True)
    p_restore_record.add_argument("--operation", required=True)
    p_restore_record.add_argument("--result", required=True)
    p_restore_record.add_argument("--duration", type=int, required=True)
    p_restore_record.add_argument("--post-restore", required=True)
    p_restore_record.add_argument("--module-actions", required=True)
    p_restore_record.add_argument("--artifacts", required=True)
    p_restore_record.add_argument("--encrypted", action="store_true")
    p_restore_record.set_defaults(func=cmd_restore_record)

    p_ma_mark = sub.add_parser("module-actions-mark")
    p_ma_mark.add_argument("--trigger", required=True)
    p_ma_mark.add_argument("--restore-point", required=True)
    p_ma_mark.add_argument("--addons", default=None)
    p_ma_mark.add_argument("--restored-volumes", default=None)
    p_ma_mark.set_defaults(func=cmd_module_actions_mark)

    p_cj_plan = sub.add_parser("core-journal-plan")
    p_cj_plan.add_argument("--profiles", default=None)
    p_cj_plan.set_defaults(func=cmd_core_journal_plan)
    sub.add_parser("core-journal-blocked-services").set_defaults(
        func=cmd_core_journal_blocked_services)
    p_cj_replays = sub.add_parser("core-journal-replays")
    p_cj_replays.add_argument("--module", choices=[m.name for m in core_journal.MODULES],
                              default=core_journal.WORKPLACE.name)  # fmt: skip
    p_cj_replays.set_defaults(func=cmd_core_journal_replays)
    p_knowledge = sub.add_parser("knowledge-journal")
    p_knowledge.add_argument("step", choices=["script", "begin", "match", "row"])
    p_knowledge.add_argument("--cid", default=None)
    p_knowledge.set_defaults(func=cmd_knowledge_journal)
    sub.add_parser("core-journal-unsupported").set_defaults(
        func=cmd_core_journal_unsupported)
    sub.add_parser("core-journal-images").set_defaults(func=cmd_core_journal_images)
    p_cj_services = sub.add_parser("core-journal-restore-services")
    p_cj_services.add_argument("--volume", required=True)
    p_cj_services.set_defaults(func=cmd_core_journal_restore_services)
    p_cj_mark = sub.add_parser("core-journal-restore-mark")
    p_cj_mark.add_argument("--volume", required=True)
    p_cj_mark.add_argument("--trigger", choices=module_actions.TRIGGERS, required=True)
    p_cj_mark.add_argument("--restore-point", required=True)
    p_cj_mark.set_defaults(func=cmd_core_journal_restore_mark)
    p_cj_rollback = sub.add_parser("core-journal-rollback-check")
    p_cj_rollback.add_argument("--replays", type=int, choices=[0, 1], required=True)
    p_cj_rollback.set_defaults(func=cmd_core_journal_rollback_check)

    p_ma_pending = sub.add_parser("module-actions-pending")
    p_ma_pending.add_argument("--name", required=True)
    p_ma_pending.set_defaults(func=cmd_module_actions_pending)

    p_ma_done = sub.add_parser("module-actions-done")
    p_ma_done.add_argument("--name", required=True)
    p_ma_done.add_argument("--action", required=True)
    p_ma_done.add_argument("--exit-code", type=int, required=True)
    p_ma_done.add_argument("--output", default=None)
    p_ma_done.add_argument("--target", choices=[erasure_targetless.NONE], default=None)
    p_ma_done.set_defaults(func=cmd_module_actions_done)

    p_journal_kept = sub.add_parser("erasure-journal-kept")
    p_journal_kept.set_defaults(func=cmd_erasure_journal_kept)

    p_not_applied = sub.add_parser("erasure-not-applied")
    p_not_applied.set_defaults(func=cmd_erasure_not_applied)

    p_mirror = sub.add_parser("erasure-mirror")
    p_mirror.add_argument("action", choices=["show", "configure", "union", "sync"])
    p_mirror.add_argument("--backup-dir", default=None)
    p_mirror.add_argument("--erasure-mirror", default=None)
    p_mirror.add_argument("--offsite-retention", default=None)
    p_mirror.add_argument("--dry-run", action="store_true")
    p_mirror.set_defaults(func=cmd_erasure_mirror)

    p_epoch_confirm = sub.add_parser("state-epoch-confirm")
    p_epoch_confirm.add_argument("--backup-dir", default=None)
    p_epoch_confirm.add_argument("--by", choices=["recover-snapshot", "restore"], required=True)
    p_epoch_confirm.add_argument("--replay-of", type=int, default=None)
    p_epoch_confirm.set_defaults(func=cmd_state_epoch_confirm)

    p_seed = sub.add_parser("startgate-seed")
    p_seed.add_argument("--backup-dir", default=None)
    p_seed.add_argument("--restore-point", required=True)
    p_seed.add_argument("--output", default=None)
    p_seed.set_defaults(func=cmd_startgate_seed)
    p_rewind = sub.add_parser("startgate-rewind")
    p_rewind.add_argument("--backup-dir", default=None)
    p_rewind.add_argument("--restore-point", default=None)
    p_rewind.add_argument("--mark", action="store_true")
    p_rewind.add_argument("--plan", action="store_true")
    p_rewind.add_argument("--state", default=None)
    p_rewind.add_argument("--output", default=None)
    p_rewind.set_defaults(func=cmd_startgate_rewind)

    p_recover_record = sub.add_parser("recover-snapshot-record")
    p_recover_record.add_argument("--result", choices=["ok", "failed"], required=True)
    p_recover_record.add_argument("--rollback-keys", type=int, required=True)
    p_recover_record.add_argument("--mirror-added", type=int, required=True)
    p_recover_record.add_argument("--duration", type=int, required=True)
    p_recover_record.set_defaults(func=cmd_recover_snapshot_record)

    p_ma_state = sub.add_parser("module-actions-state")
    p_ma_state.add_argument("--marked", action="store_true")
    p_ma_state.set_defaults(func=cmd_module_actions_state)

    p_restore_selectors = sub.add_parser("restore-selectors")
    p_restore_selectors.add_argument("--backup-dir", default=None)
    p_restore_selectors.add_argument("--restore-point", default=None)
    p_restore_selectors.set_defaults(func=cmd_restore_selectors)

    p_status = sub.add_parser("status")
    p_status.add_argument("--profiles", action="append", default=None)
    p_status.add_argument("--addons", action="store_true")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=cmd_status)

    p_doctor = sub.add_parser("doctor")
    p_doctor.add_argument("checks", nargs="*", metavar="CHECK")
    p_doctor.add_argument("--skip", action="append", default=None)
    p_doctor.add_argument("--json", action="store_true")
    p_doctor.set_defaults(func=cmd_doctor)

    p_logs = sub.add_parser("logs")
    p_logs.add_argument("target")
    p_logs.add_argument("--since", default=None)
    p_logs.add_argument("--lines", default=str(support.LOG_LINES))
    p_logs.add_argument("--follow", action="store_true")
    p_logs.set_defaults(func=cmd_logs)

    p_bundle = sub.add_parser("support-bundle")
    p_bundle.add_argument("--out", default=None)
    p_bundle.add_argument("--lines", default=str(support.LOG_LINES))
    p_bundle.set_defaults(func=cmd_support_bundle)

    p_metrics = sub.add_parser("metrics")
    p_metrics.add_argument("--out", default=None)
    p_metrics.set_defaults(func=cmd_metrics)

    p_clear = sub.add_parser("librechat-clear-history")
    p_clear.add_argument("--email", required=True)
    p_clear.add_argument("--before", default=None)
    p_clear.add_argument("--dry-run", action="store_true")
    p_clear.set_defaults(func=cmd_librechat_clear_history)

    p_work_clear = sub.add_parser("work-clear-history")
    p_work_clear.add_argument("--email", required=True)
    p_work_clear.add_argument("--before", default=None)
    p_work_clear.add_argument("--dry-run", action="store_true")
    p_work_clear.set_defaults(func=cmd_work_clear_history)

    p_work_account = sub.add_parser("work-account-step")
    p_work_account.set_defaults(func=cmd_work_account_step)

    p_audit_prepare = sub.add_parser("audit-prepare")
    p_audit_prepare.set_defaults(func=cmd_audit_prepare)

    p_audit_source_certs = sub.add_parser("audit-source-certs")
    p_audit_source_certs.add_argument("--profiles", default=None)
    p_audit_source_certs.set_defaults(func=cmd_audit_source_certs)

    p_audit_cert = sub.add_parser("audit-cert")
    p_audit_cert.add_argument("--source", required=True)
    p_audit_cert.set_defaults(func=cmd_audit_cert)

    p_audit_verify = sub.add_parser("audit-verify")
    p_audit_verify.add_argument("--source", default=None)
    p_audit_verify.add_argument("--against", default=None)
    p_audit_verify.add_argument("--json", action="store_true")
    p_audit_verify.set_defaults(func=cmd_audit_run, audit_command="verify")

    p_audit_token_keys = sub.add_parser("audit-token-keys")
    p_audit_token_keys.add_argument("--when-audit", action="store_true")
    p_audit_token_keys.add_argument("--from-issuer", action="store_true")
    # The node `start --node` named, in a distributed installation (with --when-audit).
    p_audit_token_keys.add_argument("--node", default=None)
    p_audit_token_keys.set_defaults(func=cmd_audit_token_keys)
    p_audit_token_keys_fetch = sub.add_parser(TOKEN_KEYS_FETCH)
    p_audit_token_keys_fetch.set_defaults(func=cmd_audit_token_keys_fetch)

    p_agentgateway_ui_keys = sub.add_parser("agentgateway-ui-keys")
    p_agentgateway_ui_keys.add_argument("--node", default=None)
    p_agentgateway_ui_keys.set_defaults(func=cmd_agentgateway_ui_keys)

    p_audit_heads = sub.add_parser("audit-heads")
    p_audit_heads.set_defaults(func=cmd_audit_run, audit_command="heads")
    p_audit_retention = sub.add_parser("audit-retention")
    p_audit_retention.set_defaults(func=cmd_audit_run, audit_command="retention")
    p_audit_siem_status = sub.add_parser("audit-siem-status")
    p_audit_siem_status.set_defaults(func=cmd_audit_run, audit_command="siem-status")
    p_audit_siem_skip = sub.add_parser("audit-siem-skip")
    p_audit_siem_skip.add_argument("--source", required=True)
    p_audit_siem_skip.add_argument("--until", required=True)
    p_audit_siem_skip.add_argument("--reason", default="")
    p_audit_siem_skip.add_argument("--target", default=None)
    p_audit_siem_skip.set_defaults(func=cmd_audit_siem_skip)
    p_audit_continue = sub.add_parser("audit-continue")
    p_audit_continue.add_argument("--source", required=True)
    p_audit_continue.add_argument("--at", default="")
    p_audit_continue.add_argument("--reason", default="")
    p_audit_continue.add_argument("--accept-gap", action="store_true")
    p_audit_continue.set_defaults(func=cmd_audit_continue)
    p_audit_deliver = sub.add_parser("audit-deliver")
    p_audit_deliver.add_argument("--wait", type=float, default=0.0)
    p_audit_deliver.add_argument("--quiet", action="store_true")
    p_audit_deliver.set_defaults(func=cmd_audit_deliver)
    p_audit_quarantine = sub.add_parser("audit-quarantine")
    p_audit_quarantine.add_argument("--source", default="")
    p_audit_quarantine.add_argument("--archive", action="store_true")
    p_audit_quarantine.add_argument("--resume", action="store_true")
    p_audit_quarantine.set_defaults(func=cmd_audit_quarantine)
    p_audit_idmap = sub.add_parser("audit-idmap")
    p_audit_idmap.add_argument("--ticket", required=True)
    p_audit_idmap.add_argument("--pseud", default=None)
    p_audit_idmap.add_argument("--tid", default=None)
    p_audit_idmap.add_argument("--oid", default=None)
    p_audit_idmap.set_defaults(func=cmd_audit_idmap)

    return parser


_ADDON_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def _admin_step_elsewhere(args: argparse.Namespace, argv: list[str]) -> int | None:
    """Run a Keycloak admin step in the one-shot container on the stack network when this
    process cannot reach the admin API: on the host, where Keycloak publishes no port.
    None when the step runs here."""
    if args.command not in keycloak_admin_path.ADMIN_COMMANDS:
        return None
    config_dir = Path(args.config_dir)
    root = common.parse_env_file(config_dir / ".env")
    if not keycloak_admin_path.needs_oneshot(root):
        return None
    command = argv[len(argv) - 1 - argv[::-1].index(args.command):]
    return keycloak_admin_path.run(root, config_dir, Path(args.repo_root), command)


def cmd_addon_clients_sync(args: argparse.Namespace) -> int:
    """The managed Keycloak clients of the named add-ons (`addon start` and `addon upgrade`
    on the host run this in the one-shot container)."""
    config_dir = Path(args.config_dir)
    repo_root = Path(args.repo_root)
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    names = {n for n in args.names.split(",") if n}
    if not names or not all(_ADDON_NAME.match(n) for n in names) or not 0 <= args.wait <= 300:
        print("ERROR: --names takes add-on names, --wait 0 to 300 seconds", file=sys.stderr)
        return 2
    ok = keycloak_role_sync.sync_addon_clients(
        tree, config_dir, repo_root, names, wait=args.wait
    )
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(raw)
    written = realm_sync.ROWS_APPENDED
    # An admin step run in the one-shot container appends its rows to the outbox there,
    # so this process's counter does not see them: deliver after it as well.
    handed_off = False
    try:
        provenance.use_test_anchor(
            Path(args.repo_root), Path(args.config_dir), args.addon_test_anchor,
            args.addon_test_anchor_correlation,
        )
    except prerelease_anchor.AnchorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        elsewhere = _admin_step_elsewhere(args, raw)
        if elsewhere is not None:
            handed_off = True
            return elsewhere
        return args.func(args)
    except render_core.RenderError as exc:
        # A layer that does not parse (a typo in a hand-edited overlay), or a realm
        # placeholder without a value: say which file, not a traceback.
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    finally:
        if handed_off or realm_sync.ROWS_APPENDED != written:
            _deliver_quietly(args)


def _deliver_quietly(args: argparse.Namespace) -> None:
    """After a command that wrote audit rows: deliver papaia-ctl's outbox to papaia-audit
    (lib/audit_delivery.py), best effort, silent and within END_OF_COMMAND_SECONDS, so it
    never stalls the command. Rows that do not go now wait for the next command, `start`
    or `papaia-ctl audit deliver`; `doctor audit_outbox` warns when they wait long. An
    interrupt (Ctrl-C) here ends the delivery quietly; the command's exit code stays. Without
    papaia-kit (a hook on a node, whose Python has PyYAML only) nothing is delivered."""
    try:
        from . import audit_delivery
    except ModuleNotFoundError as exc:
        if (exc.name or "").partition(".")[0] != "papaia_kit":
            raise
        return

    if os.environ.get(audit_delivery.NO_DELIVERY_ENV) or args.func is cmd_audit_deliver:
        return
    try:
        config_dir = Path(args.config_dir)
        if audit_delivery.enabled(config_dir):
            audit_delivery.deliver(config_dir, budget=audit_delivery.END_OF_COMMAND_SECONDS)
    except (Exception, KeyboardInterrupt):  # noqa: BLE001 - never fails the command it follows
        return


if __name__ == "__main__":
    sys.exit(main())
