"""Operating a distributed installation from the controller: start, stop, status, doctor.

Every action reaches a node through its executor (lib/executor.py), which ends in the node's
`papaia-ctl node-shell`. The controller is a node like the others; its executor is local.

**Order.** `start` brings the services up in groups (`ServiceSpec.start_group`): Keycloak and
the mail relay first, then LiteLLM, then the application (LibreChat, web search, RAG, LocalAI,
papaia-manager), and the Nginx Proxy Manager last, so nothing is exposed half-started. Within
a group the nodes go one after another. The link gateways come first, since every service
that calls another node needs its own. `stop` runs the same order backwards. A node that
fails stops the sequence with the node, the services and the exit code. What already runs
keeps running, and re-running the command is safe.

**Hooks.** The provisioning steps that follow `start` on a single host run on the node of
their service: `npm-provision` where the proxy runs, `keycloak-role-sync` where Keycloak runs.
Their targets did not change: thanks to the link gateway, `librechat:3080` is a valid
upstream for the proxy on any node.

**Reports.** `status` asks every node and returns one report. It has the same shape as on
one host, with `node` added to every module and container, and `nodes` listing each node's
reachability and version. `doctor` runs the controller's own checks and adds two checks of
its own: `nodes` (each node's own doctor, version skew, clock deviation) and `links` (a TLS
handshake per link from the calling side, certificate expiry, unreachable peers named as the
firewall rule they need). Both additions appear in distributed mode only; `schema_version`
stays 1.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import (
    addon_carry,
    addon_link,
    common,
    doctor,
    envtree,
    executor,
    link,
    nodes,
    replay_access,
    stack_network,
    status,
    topology,
)
from .topology import CATALOGUE, Topology

# A JWT carries `exp` and `nbf`; services accept a few seconds of skew at most.
CLOCK_WARN_SECONDS = 5.0
CLOCK_FAIL_SECONDS = 60.0
CERT_WARN_DAYS = 30


class ClusterError(Exception):
    """A distributed operation that cannot start (broken topology, unknown node)."""


@dataclass
class Cluster:
    config_dir: Path
    repo_root: Path
    topology: Topology
    profiles: list[str]

    @property
    def active(self) -> list[str]:
        return topology.active_services(self.profiles)

    def executor(self, name: str) -> executor.Executor:
        return executor.for_node(
            self.topology, name, config_dir=self.config_dir, repo_root=self.repo_root
        )

    def services_on(self, name: str) -> list[str]:
        return self.topology.services_on(name, self.active)


def load(config_dir: Path, repo_root: Path) -> Cluster:
    try:
        topo = topology.load_config(config_dir)
    except topology.TopologyError as exc:
        raise ClusterError(f"deployment.yaml: {exc}") from exc
    if not topo.distributed:
        raise ClusterError("this installation runs on one host")
    env = topology.validation_env(config_dir, repo_root)
    profiles = [p for p in env.get("COMPOSE_PROFILES", "").split(",") if p]
    return Cluster(config_dir, repo_root, topo, profiles)


def _say(text: str) -> None:
    print(f"[papaia-ctl] {text}", flush=True)


def _warn(text: str) -> None:
    print(f"WARNING: {text}", file=sys.stderr, flush=True)


# ─────────────────────────────────────────────────────────────────────────
# the start gate after a restore
# ─────────────────────────────────────────────────────────────────────────


def set_startgate_back(cluster: Cluster, *, stop_service: bool = True) -> None:
    """Apply the pending plan of a restore that replaced Keycloak's database
    (lib/startgate_seed.py) to the state of papaia-lifecycle, on the node it runs on; without
    a plan nothing happens. `stop_service` stops it first; without (--no-restart) a running
    one is left alone and the plan stays for the next `start`. ClusterError when the state
    could not be written: the plan stays, and the service must not start on its old state."""
    from . import erasure_mirror, module_actions, node_shell, startgate_seed  # papaia_kit

    plan = startgate_seed.read_plan(cluster.config_dir)
    if plan is None or "lifecycle" not in cluster.active:
        return
    name = cluster.topology.node_of("lifecycle")

    def failed(reason: str) -> ClusterError:
        return ClusterError(
            f"the start gate could not be set back to the restore point: {reason} "
            f"papaia-lifecycle on node '{name}' must not run on its old state; fix the cause, "
            "then run 'papaia-ctl start'."
        )

    try:
        node = cluster.executor(name)
        if stop_service and node.run(["compose-stop", "lifecycle"]).returncode != 0:
            raise failed("it could not be stopped.")
        found = node.run(["startgate-state", "get"], capture=True)
        if found.returncode not in (0, node_shell.EXIT_MISSING):
            raise failed(f"its state could not be read ({found.stderr.strip()}).")
        generation = 0
        if found.stdout:
            # The journal the service writes lies on its node, which the controller's own
            # copy is not for a remote one.
            journal = node.run(["startgate-state", "journal"], capture=True)
            if journal.returncode not in (0, node_shell.EXIT_MISSING):
                raise failed(f"its erasure journal could not be read ({journal.stderr.strip()}).")
            rewind = startgate_seed.apply_since(
                cluster.config_dir, cluster.repo_root, plan, found.stdout.encode("utf-8"),
                journal.stdout.encode("utf-8"))
            put = node.run(["startgate-state", "put"], stdin=rewind.archive, capture=True)
            if put.returncode == node_shell.EXIT_BUSY and not stop_service:
                _warn("The start gate still counts every deletion since the restore point as "
                      "applied. Run 'papaia-ctl stop', then 'papaia-ctl start': it is set back "
                      "before anything starts.")
                return
            if put.returncode != 0:
                raise failed(f"its state could not be written ({put.stderr.strip()}).")
            startgate_seed.record_rewind(
                cluster.config_dir, plan, rewind, module_actions.env_correlation())
            generation = rewind.generation
            _say("Start gate: set back to the restore point; what was deleted or changed since "
                 "is applied again before the platform opens.")
    except startgate_seed.StateUnreadable as exc:
        # The service cannot read that state either and keeps the edge closed.
        _warn(f"The start gate was not set back: {exc}")
        return
    except (executor.ExecutorError, startgate_seed.SeedError) as exc:
        raise failed(f"{exc}.") from None
    (Path(cluster.config_dir) / startgate_seed.PLAN_FILE).unlink(missing_ok=True)
    # The replay that is ahead raises the generation once: the restore's own raise.
    backup_dir = common.parse_env_file(cluster.config_dir / ".env").get("PAPAIA_BACKUP_DIR", "")
    if backup_dir:
        try:
            erasure_mirror.confirm_generation(
                cluster.config_dir, Path(backup_dir) / erasure_mirror.JOURNAL_FOLDER,
                by="restore", replay_of=generation)
        except (erasure_mirror.MirrorError, OSError) as exc:
            _warn(f"The generation of the erasure journal was not confirmed: {exc}")


def _nodes(cluster: Cluster, only: str | None) -> list[str]:
    if only is None:
        return list(cluster.topology.nodes)
    if only not in cluster.topology.nodes:
        raise ClusterError(f"no node named '{only}' (one of {', '.join(cluster.topology.nodes)})")
    return [only]


def _filter(services: list[str], profiles: list[str] | None) -> list[str]:
    if not profiles:
        return services
    wanted = set(profiles)
    return [s for s in services if wanted.intersection(CATALOGUE[s].profiles)]


def _groups(cluster: Cluster, names: list[str], profiles: list[str] | None, *, reverse: bool):
    """(group, node, services) in start order (or stop order with `reverse`)."""
    steps = []
    for group in sorted({spec.start_group for spec in CATALOGUE.values()}, reverse=reverse):
        for name in names:
            services = [
                s
                for s in _filter(cluster.services_on(name), profiles)
                if CATALOGUE[s].start_group == group
            ]
            if services:
                steps.append((group, name, services))
    return steps


# ─────────────────────────────────────────────────────────────────────────
# distribution
# ─────────────────────────────────────────────────────────────────────────


def push(cluster: Cluster, names: list[str]) -> None:
    """Hand each remote node its release (when it differs) and its bundle.

    The node is asked which release it runs rather than trusting what the controller
    recorded: after a restore of an earlier point the record and the node can disagree, and
    the node has to follow the configuration that was put back."""
    version = envtree.resolve_platform_version(cluster.repo_root)
    for name in names:
        if cluster.topology.nodes[name].is_local:
            continue
        running = nodes.node_version(cluster.config_dir, cluster.repo_root, name)
        if not running.get("reachable"):
            raise ClusterError(
                f"node '{name}' does not answer ({running.get('reason')}). Check it with"
                f" 'papaia-ctl node check {name}'."
            )
        if running.get("papaia_version") != version:
            _say(f"node {name}: installing release {version}")
            try:
                result = nodes.push_checkout(cluster.config_dir, cluster.repo_root, name)
            except nodes.NodeError as exc:
                raise ClusterError(f"node '{name}': {exc}") from exc
            if not result.ok:
                raise ClusterError(
                    f"node '{name}': the release could not be installed (exit"
                    f" {result.returncode}). Check the connection with"
                    f" 'papaia-ctl node check {name}'."
                )
            nodes.record_state(cluster.config_dir, name, release=version)
        _say(f"node {name}: installing its bundle")
        result = nodes.push_bundle(cluster.config_dir, cluster.repo_root, name)
        if not result.ok:
            raise ClusterError(
                f"node '{name}': its bundle could not be installed (exit {result.returncode})"
            )
        nodes.record_state(
            cluster.config_dir,
            name,
            bundle_pushed_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            agentgateway_files=nodes.agentgateway_digest(cluster.config_dir, name),
        )


def push_gateway(cluster: Cluster) -> str | None:
    """agentgateway reads its keys and models from files on its node. Where what it reads
    there has changed since the last push, the node gets its bundle again; the running
    gateway and its guard take up a new key without a restart. Returns what is left to do,
    or None."""
    service = topology.AGENTGATEWAY_SERVICE
    if service not in cluster.active:
        return None
    node = cluster.topology.node_of(service)
    try:
        topology.project(cluster.config_dir, cluster.repo_root, cluster.topology)
        if cluster.topology.nodes[node].is_local:
            return None
        pushed = nodes.read_state(cluster.config_dir, node).get("agentgateway_files")
        if nodes.agentgateway_digest(cluster.config_dir, node) != pushed:
            push(cluster, [node])
    except (topology.TopologyError, ClusterError, link.LinkError, executor.ExecutorError,
            nodes.NodeError, OSError) as exc:
        return (
            f"agentgateway on node '{node}' still has the keys it had: {exc}. Run"
            " 'papaia-ctl start' once this is solved."
        )
    return None


# ─────────────────────────────────────────────────────────────────────────
# start / stop
# ─────────────────────────────────────────────────────────────────────────


def _run(cluster: Cluster, name: str, command: list[str]) -> int:
    try:
        return cluster.executor(name).run(command).returncode
    except executor.ExecutorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 3


def addons_by_node(cluster: Cluster) -> dict[str, list[str]]:
    """Active add-ons per node, in the order deployment.yaml lists them."""
    from . import deployment

    found: dict[str, list[str]] = {name: [] for name in cluster.topology.nodes}
    for entry in deployment.active_addons(deployment.load(cluster.config_dir)):
        name = str(entry.get("name") or "")
        node = topology.addon_node(cluster.topology, entry)
        if name and node in found:
            found[node].append(name)
    return found


MODEL_KEYS_TIMEOUT_SECONDS = 120


def _model_keys(cluster: Cluster, names: list[str], *, addons: bool) -> str | None:
    """After `compose-up`, as `model-keys-sync` on one host (docs/model-gateway.md): every
    module with model needs holds its own model key. LiteLLM makes it where it runs, which
    may be any node; with agentgateway papaia-ctl makes it and the gateway's node gets the
    new files. The keys go into the controller's `.env` files, and a module whose key
    changed gets its node's new bundle and is started again. Returns what is left to do,
    or None."""
    from . import agentgateway, model_gateway, model_routes

    if not model_routes.gateway_on(cluster.config_dir):
        return None
    own = model_routes.issues_own_keys(cluster.config_dir)
    gateway = topology.AGENTGATEWAY_SERVICE if own else topology.LITELLM_SERVICE
    owner = cluster.topology.node_of(gateway)
    if owner not in names and cluster.topology.controller not in names:
        return None
    written = True
    try:
        admin = None
        if not own:
            admin = model_gateway.connect(cluster.config_dir)
            model_gateway.wait_ready(admin, timeout=MODEL_KEYS_TIMEOUT_SECONDS)
        changed, failed = model_gateway.sync(
            cluster.config_dir, cluster.repo_root, admin,
            correlation=model_gateway.new_correlation(),
        )
    except model_gateway.ModelGatewayError as exc:
        return (
            f"the module keys of {'agentgateway' if own else 'LiteLLM'} on node '{owner}'"
            " could not be checked:"
            f" {exc}. The workplace and add-ons without their key cannot use a model. Once"
            " the gateway is healthy, run 'papaia-ctl start' again."
        )
    finally:
        # agentgateway takes the same keys, also after a sync that stopped half way.
        if own:
            written = agentgateway.refresh(cluster.config_dir, cluster.repo_root)
    problems = [f"the model key of '{name}' could not be checked (see above)" for name in failed]
    if not written:
        problems.append("agentgateway has not taken up the module keys (see above)")
    if changed:
        problems += _restart_for_new_keys(cluster, names, changed, addons=addons)
    return "; ".join(problems) if problems else None


def _restart_for_new_keys(
    cluster: Cluster, names: list[str], changed: list[str], *, addons: bool
) -> list[str]:
    """The nodes of the modules in `changed` get new bundles and start them again."""
    from . import model_gateway

    by_node = addons_by_node(cluster)
    restart: dict[str, list[str]] = {}
    problems: list[str] = []
    for module in changed:
        if module in model_gateway.KEY_FILES:
            continue  # its service reads the key again at every call
        if module in model_gateway.CORE_MODULES:
            service = topology.service_of_profile(model_gateway.CORE_MODULES[module][0])
            node, target = cluster.topology.node_of(service), service
        else:
            node = next((n for n, found in by_node.items() if module in found), None)
            target = f"addon:{module}"
        if node is None or node not in names or (target.startswith("addon:") and not addons):
            problems.append(
                f"'{module}' has a new model key and was not started again; run"
                " 'papaia-ctl start --addons'"
            )
            continue
        # The two modules of rag share one profile: start it once.
        if target not in restart.setdefault(node, []):
            restart[node].append(target)
    if not restart:
        return problems
    try:
        topology.project(cluster.config_dir, cluster.repo_root, cluster.topology)
    except topology.TopologyError as exc:
        return [*problems, f"the node bundles were not written again: {exc}"]
    push(cluster, list(restart))
    for node, targets in restart.items():
        core = [t for t in targets if not t.startswith("addon:")]
        for command in ([core] if core else []) + [[t] for t in targets if t.startswith("addon:")]:
            _say(f"node {node}: new model key, starting {', '.join(command)} again")
            if _run(cluster, node, ["compose-up", *command]) != 0:
                problems.append(
                    f"{', '.join(command)} on node '{node}' still runs with the old model key"
                )
    return problems


def start(
    cluster: Cluster,
    *,
    node: str | None = None,
    profiles: list[str] | None = None,
    addons: bool = False,
) -> int:
    names = _nodes(cluster, node)
    links = refresh_links(cluster)
    push(cluster, names)
    if (topology.AGENTGATEWAY_SERVICE in cluster.active
            and cluster.topology.node_of(topology.AGENTGATEWAY_SERVICE) not in names):
        from . import agentgateway  # local: it builds on what builds on this module

        agentgateway.hand_over_after_render(cluster.config_dir, cluster.repo_root)
    # A restore cut off before the start gate was set back: nothing starts until it is, as
    # on one host.
    try:
        set_startgate_back(cluster)
    except ClusterError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 3
    for name in names:
        _say(f"node {name}: link gateway")
        code = _run(cluster, name, ["compose-up", link.GATEWAY_SERVICE])
        if code == 0 and nodes.gateway_outdated(cluster.config_dir, name):
            _say(f"node {name}: restarting its link gateway for its new link files")
            code = _run(cluster, name, ["gateway-reload"])
            if code == 0:
                nodes.record_gateway_restart(cluster.config_dir, name)
        if code == 0:
            # The networks of add-ons that run elsewhere, before the core services here join
            # them.
            code = _links_up(cluster, name, links, home=False)
        if code != 0:
            return _stopped("start", name, [link.GATEWAY_SERVICE], code)
    failed_addons: list[str] = []
    if addons:
        # Before the core, as on one host: an add-on's network has to exist before the
        # core services of its node can be attached to it. An add-on that fails does not
        # keep the core down: it is named, the next one starts, and `start` fails at its
        # end.
        by_node = addons_by_node(cluster)
        for name in names:
            for addon in by_node[name]:
                _say(f"node {name}: add-on {addon}")
                code = _run(cluster, name, ["compose-up", f"addon:{addon}"])
                if code != 0:
                    print(f"ERROR: add-on {addon} did not start on node '{name}' (exit {code});"
                          " the core starts without it.", file=sys.stderr, flush=True)
                    failed_addons.append(addon)
    for name in names:
        code = _links_up(cluster, name, links, home=True)
        if code != 0:
            return _stopped("start", name, ["the links of its add-ons"], code)
    if {topology.LITELLM_SERVICE, topology.AGENTGATEWAY_SERVICE} & set(cluster.active):
        # Also for a start of some profiles: the gateway that is switched off answers under
        # the same name as the one that runs, so nothing starts beside it.
        for name in names:
            if _run(cluster, name, ["gateway-prune"]) != 0:
                print(f"ERROR: node '{name}': the model gateway that is switched off could not"
                      " be removed (see above), so nothing else was started. Run 'papaia-ctl"
                      " start' again once this is solved.", file=sys.stderr, flush=True)
                return 3
    if not profiles:
        # As on one host: a whole start runs exactly what is on. What a profile switched off
        # (or a service moved to another node) left running on a node goes now, its data
        # stays. A failure only warns; the next start tries again.
        for name in names:
            if _run(cluster, name, ["compose-prune"]) != 0:
                print(f"WARNING: node '{name}': the containers of services that no longer run"
                      " there could not be removed (see above); the next start tries again.",
                      file=sys.stderr, flush=True)
    for _group, name, services in _groups(cluster, names, profiles, reverse=False):
        _say(f"node {name}: starting {', '.join(services)}")
        code = _run(cluster, name, ["compose-up", *services])
        if code != 0:
            return _stopped("start", name, services, code)
    keys_left = _model_keys(cluster, names, addons=addons)
    # In a container (papaia-manager and its runners) a hook on the controller reaches the
    # stack over its network; on the host this does nothing.
    root = envtree.load_config_dir_tree(cluster.config_dir, cluster.repo_root).get("", {})
    network = root.get("DOCKER_NETWORK") or stack_network.DEFAULT_NETWORK
    joined, reason = stack_network.join(network)
    if not joined:
        print(f"WARNING: cannot join {network}: {reason}", file=sys.stderr, flush=True)
    # As on one host (docs/adr/0033): the role sync creates the realm's clients, roles and
    # rights, so its failure fails `start`; the proxy hosts grant nothing and only warn.
    failed = 0
    if any(cluster.topology.nodes_of("keycloak")[0] == n for n in names):
        take_client_keys(cluster)
    for hook, service in (("npm-provision", "nginx"), ("keycloak-role-sync", "keycloak")):
        if service not in cluster.active:
            continue
        # Every proxy provisions its own hosts; there may be more than one.
        for owner in cluster.topology.nodes_of(service):
            if owner not in names:
                continue
            _say(f"node {owner}: {hook}")
            if _run(cluster, owner, ["hook", hook]) != 0:
                fatal = hook == "keycloak-role-sync"
                failed += fatal
                print(
                    f"{'ERROR' if fatal else 'WARNING'}: {hook} failed on node '{owner}'."
                    " Once the services are healthy, retry with"
                    f" 'papaia-ctl start --node={owner}'.",
                    file=sys.stderr,
                    flush=True,
                )
    _push_carried(cluster, names)
    if not node and not profiles:
        for name in names:
            _drop_links(cluster, name, links)
    if failed:
        print("ERROR: start did not complete: the containers run, but the role sync failed.",
              file=sys.stderr, flush=True)
    chat_role = _replay_chat_role(cluster, names)
    if not chat_role:
        print("ERROR: start did not complete: the chat role of papaia-replay is not set up.",
              file=sys.stderr, flush=True)
    if keys_left:
        print(f"ERROR: start did not complete: {keys_left}", file=sys.stderr, flush=True)
    if failed_addons:
        print(f"ERROR: start did not complete: add-on(s) not started: {' '.join(failed_addons)}."
              " The core and the other add-ons run; fix the cause above, then run"
              " 'papaia-ctl addon start <name>' for each.", file=sys.stderr, flush=True)
    return 3 if failed or failed_addons or keys_left or not chat_role else 0


# ─────────────────────────────────────────────────────────────────────────
# add-ons apart from their core services (lib/addon_link.py)
# ─────────────────────────────────────────────────────────────────────────


def _linked(cluster: Cluster) -> dict[str, list[str]]:
    """Node -> the add-ons whose lanes its bundle names."""
    return {
        name: addon_link.linked_addons(topology.bundle_dir(cluster.config_dir, name))
        for name in cluster.topology.nodes
    }


def refresh_links(cluster: Cluster) -> dict[str, list[str]]:
    """The add-ons with lanes, by node. Their bundles are written once more: certificates
    are issued after the render that wrote them. Nothing is written without such an add-on."""
    links = _linked(cluster)
    try:
        apart = addon_link.routes(
            cluster.config_dir, cluster.repo_root, cluster.topology, cluster.active)
    except link.LinkError as exc:
        raise ClusterError(str(exc)) from exc
    if apart or any(links.values()):
        try:
            topology.project(cluster.config_dir, cluster.repo_root, cluster.topology)
        except topology.TopologyError as exc:
            raise ClusterError(f"the node bundles could not be written: {exc}") from exc
        links = _linked(cluster)
    return links


def _links_up(cluster: Cluster, name: str, links: dict[str, list[str]], *, home: bool) -> int:
    """Start the lanes of node `name`: those of the add-ons that run there (`home`), whose
    networks exist once they run, or those of the others."""
    own = addons_by_node(cluster)[name]
    for addon in links[name]:
        if (addon in own) != home:
            continue
        _say(f"node {name}: link of add-on {addon}")
        code = _run(cluster, name, ["compose-up", f"link:{addon}"])
        if code != 0:
            return code
        known = nodes.read_state(cluster.config_dir, name).get("addon_links") or []
        nodes.record_state(cluster.config_dir, name, addon_links=sorted({*known, addon}))
    return 0


def _drop_links(cluster: Cluster, name: str, links: dict[str, list[str]]) -> None:
    """Remove the lanes, and the stand-in networks, of add-ons that no longer have any on
    node `name`; after the core started, since its services have left those networks then."""
    known = nodes.read_state(cluster.config_dir, name).get("addon_links") or []
    left = [addon for addon in known if addon not in links[name]]
    kept = [addon for addon in left
            if _run(cluster, name, ["compose-down", f"link:{addon}"]) != 0]
    if left:
        nodes.record_state(
            cluster.config_dir, name, addon_links=sorted({*links[name], *kept} & set(known))
        )


def take_client_keys(cluster: Cluster) -> None:
    """The public keys the add-ons of other nodes made, into the configuration directory, where
    the realm sync of a Keycloak on the controller reads them. A node that does not answer is
    named; its registered keys stay as they are."""
    from . import client_keys, deployment

    topo = cluster.topology
    if "keycloak" not in cluster.active or topo.node_of("keycloak") != topo.controller:
        return
    for entry in deployment.active_addons(deployment.load(cluster.config_dir)):
        name, node = str(entry.get("name") or ""), topology.addon_node(topo, entry)
        if node == topo.controller:
            continue
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(entry, cluster.repo_root))  # fmt: skip
        label = f"add-on {name}"
        try:
            declared = client_keys.parse_declarations(
                (manifest or {}).get("client_keys") or [], label)
            if not declared:
                continue
            answer, reason = _node_json(cluster, node, "client-keys", timeout=60)
            if not isinstance(answer, dict):
                raise client_keys.ClientKeyError(reason or "its answer is no key list")
            for item in declared:
                if answer.get(item.client) is None:
                    continue
                keys = client_keys.check_jwks(answer[item.client], f"{label}, {item.client}")
                target = cluster.config_dir / "addons" / name / item.jwks_file
                common.atomic_write(target, json.dumps({"keys": keys}, indent=2) + "\n")
        except (client_keys.ClientKeyError, OSError) as exc:
            _warn(f"node {node}: the public keys of {label} could not be taken over: {exc}")


def _push_carried(cluster: Cluster, names: list[str]) -> None:
    """The realm sync has written allow lists and the catalog on the controller: the nodes
    whose add-ons read a copy get it. A failure is named; the next start does it again."""
    def carries(name: str) -> bool:
        path = topology.bundle_dir(cluster.config_dir, name) / topology.NODE_MANIFEST
        try:
            return addon_carry.MANIFEST_KEY in json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False

    due = [n for n in names if n != cluster.topology.controller and carries(n)]
    if not due:
        return
    before = {name: nodes.bundle_digest(cluster.config_dir, name) for name in due}
    try:
        topology.project(cluster.config_dir, cluster.repo_root, cluster.topology)
        push(cluster, [n for n in due
                       if nodes.bundle_digest(cluster.config_dir, n) != before[n]])
    except (topology.TopologyError, ClusterError) as exc:
        _warn(f"what the realm sync wrote did not reach the add-ons of {', '.join(due)}: {exc}."
              " Run 'papaia-ctl start' again.")


def _replay_chat_role(cluster: Cluster, names: list[str]) -> bool:
    """The database role papaia-replay reads the chat with, as `replay-chat-sync` on one
    host (docs/replay.md). Only where papaia-replay and the chat database both run on the
    controller, which `names` includes: elsewhere papaia-replay has no login. False when
    it could not be set up."""
    services = ("lifecycle", "librechat")
    if not set(services) <= set(cluster.active):
        return True
    topo = cluster.topology
    if topo.controller not in names or any(
        topo.node_of(service) != topo.controller for service in services
    ):
        return True
    try:
        state = replay_access.sync_chat_role(cluster.config_dir)
    except replay_access.ReplayAccessError as exc:
        print(f"ERROR: the chat role of papaia-replay could not be set up ({exc}). Once the "
              "chat database is healthy, run 'papaia-ctl start' again.",
              file=sys.stderr, flush=True)  # fmt: skip
        return False
    if state == "absent":
        _warn("the chat database does not run on this host; the role of papaia-replay was "
              "not checked")  # fmt: skip
    return True


def stop(
    cluster: Cluster,
    *,
    node: str | None = None,
    profiles: list[str] | None = None,
    clean_up: bool = False,
    addons: bool = False,
) -> int:
    names = _nodes(cluster, node)
    verb = "compose-down" if clean_up else "compose-stop"
    links = _linked(cluster)
    by_node = addons_by_node(cluster)
    for name in names:
        # Before the add-ons: a lane keeps the networks of an add-on in use.
        for addon in (a for a in links[name] if a in by_node[name] and not profiles):
            code = _run(cluster, name, [verb, f"link:{addon}"])
            if code != 0:
                return _stopped("stop", name, [f"link of add-on {addon}"], code)
    if addons:
        for name in names:
            for addon in reversed(by_node[name]):
                _say(f"node {name}: add-on {addon}")
                code = _run(cluster, name, [verb, f"addon:{addon}"])
                if code != 0:
                    return _stopped("stop", name, [f"add-on {addon}"], code)
    for _group, name, services in _groups(cluster, names, profiles, reverse=True):
        _say(f"node {name}: {'removing' if clean_up else 'stopping'} {', '.join(services)}")
        code = _run(cluster, name, [verb, *services])
        if code != 0:
            return _stopped("stop", name, services, code)
    if not profiles:
        for name in names:
            _say(f"node {name}: link gateway")
            for addon in (a for a in links[name] if a not in by_node[name]):
                code = _run(cluster, name, [verb, f"link:{addon}"])
                if code != 0:
                    return _stopped("stop", name, [f"link of add-on {addon}"], code)
            code = _run(cluster, name, [verb, link.GATEWAY_SERVICE])
            if code != 0:
                return _stopped("stop", name, [link.GATEWAY_SERVICE], code)
    return 0


def addon_action(cluster: Cluster, name: str, verb: str) -> int:
    """One add-on's containers, on its node: `up` (after its node got the current bundle,
    which carries the add-on), `stop` or `down`."""
    from . import deployment

    entries = deployment.load(cluster.config_dir).get("addons") or []
    entry = next((a for a in entries if a.get("name") == name), None)
    if entry is None:
        raise ClusterError(f"add-on '{name}' is not registered")
    node = topology.addon_node(cluster.topology, entry)
    command = {"up": "compose-up", "stop": "compose-stop", "down": "compose-down"}.get(verb)
    if command is None:
        raise ClusterError(f"unknown add-on action '{verb}'")
    links = _linked(cluster)
    apart = [n for n, addons in links.items() if name in addons]
    if verb == "up":
        push(cluster, list(dict.fromkeys([node, *apart])))
        for other in apart:
            # The gateway of each side knows the routes before the add-on calls.
            code = _run(cluster, other, ["compose-up", link.GATEWAY_SERVICE])
            if code == 0 and nodes.gateway_outdated(cluster.config_dir, other):
                code = _run(cluster, other, ["gateway-reload"])
                if code == 0:
                    nodes.record_gateway_restart(cluster.config_dir, other)
            if code == 0:
                code = _links_up(cluster, other, links, home=False)
            if code != 0:
                return _stopped("addon start", other, [link.GATEWAY_SERVICE], code)
    elif node in apart:
        code = _run(cluster, node, [command, f"link:{name}"])
        if code != 0:
            return code
    _say(f"node {node}: add-on {name}: {verb}")
    code = _run(cluster, node, [command, f"addon:{name}"])
    if verb == "up" and code == 0 and apart:
        code = _links_up(cluster, node, links, home=True)
        _say(f"add-on {name}: 'papaia-ctl start' joins the core services of the other nodes")
    return code


# ─────────────────────────────────────────────────────────────────────────
# version-skew lock
# ─────────────────────────────────────────────────────────────────────────

LOCK_NAME = "upgrade.lock"


def lock_path(config_dir: Path) -> Path:
    return config_dir / LOCK_NAME


def set_lock(cluster: Cluster, *, from_version: str, to_version: str, restore_point: str) -> None:
    from . import common

    common.atomic_write(
        lock_path(cluster.config_dir),
        json.dumps(
            {
                "from": from_version,
                "to": to_version,
                "restore_point": restore_point or None,
                "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            indent=2,
        )
        + "\n",
    )


def clear_lock(cluster: Cluster) -> None:
    lock_path(cluster.config_dir).unlink(missing_ok=True)


def skew(cluster: Cluster) -> str | None:
    """Why the installation is locked, or None. Locked while an upgrade has not finished,
    and while a node runs another release than the controller's checkout."""
    path = lock_path(cluster.config_dir)
    if path.is_file():
        try:
            lock = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            lock = {}
        back = "'papaia-ctl restore'"
        if lock.get("restore_point"):
            back = f"'papaia-ctl restore --restore-point={lock['restore_point']}'"
        return (
            f"an upgrade from {lock.get('from', '?')} to {lock.get('to', '?')} has not"
            f" finished. Run 'papaia-ctl upgrade' again, or go back with {back}."
        )
    version = envtree.resolve_platform_version(cluster.repo_root)
    behind = []
    for name, node in cluster.topology.nodes.items():
        if node.is_local:
            continue
        release = nodes.read_state(cluster.config_dir, name).get("release")
        if release and release != version:
            behind.append(f"{name} runs {release}")
    if behind:
        return (
            f"the controller's checkout is {version}, but {', '.join(behind)}. Move all nodes"
            " together with 'papaia-ctl upgrade'."
        )
    return None


def _stopped(action: str, node: str, services: list[str], code: int) -> int:
    print(
        f"ERROR: {action} stopped at node '{node}' ({', '.join(services)}, exit {code})."
        " Nodes and services before it are left as they are; fix the cause and run"
        f" 'papaia-ctl {action}' again.",
        file=sys.stderr,
        flush=True,
    )
    return 3


# ─────────────────────────────────────────────────────────────────────────
# status
# ─────────────────────────────────────────────────────────────────────────


def _node_json(
    cluster: Cluster, name: str, verb: str, timeout: float = 120
) -> tuple[dict | None, str]:
    try:
        result = cluster.executor(name).run([verb], capture=True, timeout=timeout)
    except executor.ExecutorError as exc:
        return None, str(exc)
    if not result.ok:
        lines = (result.stderr or result.stdout).strip().splitlines()
        return None, lines[-1] if lines else f"exit {result.returncode}"
    try:
        return json.loads(result.stdout), ""
    except ValueError:
        return None, "the node's answer is not JSON"


def _worst(values) -> str:
    return status.worst(status.Health(v) for v in values).value


def collect_status(
    cluster: Cluster,
    *,
    profiles: list[str] | None = None,
    include_addons: bool = False,
    now: datetime | None = None,
) -> dict:
    """One report for the whole installation, in the shape of `status --json`."""
    modules: list[dict] = []
    node_rows: list[dict] = []
    reachable_all = True
    for name, node in cluster.topology.nodes.items():
        report, reason = _node_json(cluster, name, "status")
        row = {
            "name": name,
            "address": node.address,
            "controller": name == cluster.topology.controller,
        }
        if report is None or not (report.get("docker") or {}).get("reachable"):
            reachable_all = False
            row.update(
                reachable=False,
                reason=reason or (report or {}).get("docker", {}).get("reason"),
                papaia_version=None,
            )
            node_rows.append(row)
            continue
        row.update(reachable=True, reason=None, papaia_version=report.get("platform_version"))
        node_rows.append(row)
        for module in report.get("modules") or []:
            if module.get("kind") == "addon" and not include_addons:
                continue
            module["node"] = name
            for container in module.get("containers") or []:
                container["node"] = name
            modules.append(module)

    if profiles:
        wanted = set(profiles)
        modules = [m for m in modules if wanted.intersection(m.get("profiles") or [])]
    modules.sort(key=lambda m: (status._SEVERITY[status.Health(m["status"])], m["name"], m["node"]))

    groups: dict[str, dict] = {}
    for module in modules:
        if module.get("kind") != "core":
            continue
        for profile in module.get("profiles") or []:
            group = groups.setdefault(
                profile, {"profile": profile, "modules": [], "containers": 0, "statuses": []}
            )
            if module["name"] not in group["modules"]:
                group["modules"].append(module["name"])
            group["containers"] += len(module.get("containers") or [])
            group["statuses"].append(module["status"])
    group_list = [
        {
            "profile": g["profile"],
            "modules": sorted(g["modules"]),
            "containers": g["containers"],
            "status": _worst(g["statuses"]),
        }
        for g in groups.values()
    ]
    group_list.sort(key=lambda g: (status._SEVERITY[status.Health(g["status"])], g["profile"]))

    core = [m["status"] for m in modules if m.get("kind") == "core"]
    addons = [m["status"] for m in modules if m.get("kind") == "addon"]
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return {
        "schema_version": status.SCHEMA_VERSION,
        "generated_at": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform_version": envtree.resolve_platform_version(cluster.repo_root),
        "compose_project": status.compose_project(cluster.config_dir),
        "docker": {
            "reachable": reachable_all,
            "reason": None if reachable_all else "not every node answered; see nodes",
        },
        "modules": modules,
        "groups": group_list,
        "aggregate": {
            "core": _worst(core) if core else (None if reachable_all else "unknown"),
            "addons": _worst(addons) if addons else None,
        },
        "nodes": node_rows,
    }


def format_status(report: dict) -> str:
    lines = [
        f"papAIa {report['platform_version']} - compose project '{report['compose_project']}'"
        f" on {len(report['nodes'])} nodes"
    ]
    for row in report["nodes"]:
        lines.append("")
        role = " (controller)" if row.get("controller") else ""
        if not row.get("reachable"):
            lines.append(
                f"NODE {row['name']} {row['address']}{role}: unreachable ({row.get('reason')})"
            )
            continue
        own = [m for m in report["modules"] if m["node"] == row["name"]]
        verdict = _worst(m["status"] for m in own) if own else "no modules"
        lines.append(f"NODE {row['name']} {row['address']}{role}: {verdict}")
        if own:
            rows = [
                (
                    m["name"],
                    m["status"],
                    ",".join(m.get("profiles") or []) or "-",
                    f"{len(m.get('containers') or [])} container(s)",
                )
                for m in own
            ]
            lines.extend(status._format_rows(("MODULE", "STATUS", "PROFILES", "DETAIL"), rows))
            for module in own:
                for container in module.get("containers") or []:
                    if container["health"] not in ("healthy", "completed"):
                        lines.append(
                            f"  {module['name']}/{container['service']}: {container['status_text']}"
                        )
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────
# doctor
# ─────────────────────────────────────────────────────────────────────────


def _parse_cert_time(text: str | None) -> datetime | None:
    if not text:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def check_nodes(
    cluster: Cluster, answers: dict[str, dict | None], reasons: dict[str, str], now: datetime
) -> doctor.CheckResult:
    version = envtree.resolve_platform_version(cluster.repo_root)
    details: dict[str, Any] = {"controller_version": version, "nodes": []}
    statuses: list[str] = []
    problems: list[str] = []
    for name in cluster.topology.nodes:
        answer = answers.get(name)
        entry: dict[str, Any] = {"node": name}
        if answer is None:
            entry.update(reachable=False, reason=reasons.get(name))
            statuses.append(doctor.FAIL)
            problems.append(f"{name} unreachable")
            details["nodes"].append(entry)
            continue
        node_report = answer.get("doctor") or {}
        checks = node_report.get("checks") or []
        worst = doctor._worst(c["status"] for c in checks) if checks else doctor.SKIP
        offset = answer.get("clock_offset")
        entry.update(
            reachable=True,
            papaia_version=answer.get("papaia_version"),
            clock_offset=offset,
            status=worst,
            failing=[c["name"] for c in checks if c["status"] == doctor.FAIL],
            warning=[c["name"] for c in checks if c["status"] == doctor.WARN],
        )
        details["nodes"].append(entry)
        statuses.append(worst if worst != doctor.SKIP else doctor.PASS)
        if entry["failing"]:
            problems.append(f"{name}: {', '.join(entry['failing'])} failing")
        if entry["warning"]:
            problems.append(f"{name}: {', '.join(entry['warning'])} warning")
        if answer.get("papaia_version") != version:
            statuses.append(doctor.FAIL)
            problems.append(
                f"{name} runs {answer.get('papaia_version')}, the controller {version}"
                " (version skew: run 'papaia-ctl upgrade')"
            )
        if isinstance(offset, (int, float)):
            if abs(offset) >= CLOCK_FAIL_SECONDS:
                statuses.append(doctor.FAIL)
                problems.append(f"{name}'s clock is {offset:+.0f}s off; tokens will be refused")
            elif abs(offset) >= CLOCK_WARN_SECONDS:
                statuses.append(doctor.WARN)
                problems.append(f"{name}'s clock is {offset:+.1f}s off")
    result = doctor._worst(statuses) if statuses else doctor.SKIP
    summary = (
        "; ".join(problems)
        if problems
        else (f"{len(cluster.topology.nodes)} nodes reachable, same version, clocks in step")
    )
    return doctor.CheckResult("nodes", result, summary, details)


def check_links(
    cluster: Cluster, answers: dict[str, dict | None], now: datetime
) -> doctor.CheckResult:
    statuses: list[str] = []
    problems: list[str] = []
    probes: list[dict] = []
    for name, answer in answers.items():
        if answer is None:
            continue
        for probe in answer.get("links") or []:
            probe = {"from": name, **probe}
            probes.append(probe)
            if probe.get("ok"):
                statuses.append(doctor.PASS)
                not_after = _parse_cert_time(probe.get("peer_not_after"))
                if not_after and not_after - now < timedelta(days=CERT_WARN_DAYS):
                    statuses.append(doctor.WARN)
                    problems.append(
                        f"the link certificate of {probe['peer']} expires {not_after:%Y-%m-%d}"
                    )
                continue
            statuses.append(doctor.FAIL)
            if probe.get("stage") == "connect":
                problems.append(
                    f"{name} cannot reach {probe['peer']} at {probe['address']}:{probe['port']}"
                    f" ({probe.get('reason')}) -- is the firewall rule {name} -> {probe['peer']}"
                    f" tcp/{probe['port']} open and the gateway running there?"
                )
            else:
                problems.append(
                    f"{name} -> {probe['peer']}: {probe.get('stage')}: {probe.get('reason')}"
                )
    certificates: list[dict] = []
    for name in cluster.topology.nodes:
        path = link.leaf_dir(cluster.config_dir, name) / "node.crt"
        not_after = link.cert_not_after(path) if path.is_file() else None
        if not_after is None:
            continue
        days = (not_after - now).days
        certificates.append(
            {"node": name, "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"), "days_left": days}
        )
        if days < 0:
            statuses.append(doctor.FAIL)
            problems.append(
                f"the link certificate of {name} expired; run 'papaia-ctl node renew-link {name}'"
            )
        elif days < CERT_WARN_DAYS:
            statuses.append(doctor.WARN)
            problems.append(
                f"the link certificate of {name} expires in {days} days;"
                f" run 'papaia-ctl node renew-link {name}'"
            )
    result = doctor._worst(statuses) if statuses else doctor.SKIP
    if not probes and not certificates:
        return doctor.CheckResult("links", doctor.SKIP, "no links between nodes to check", {})
    summary = (
        "; ".join(dict.fromkeys(problems))
        if problems
        else (f"{sum(1 for p in probes if p.get('ok'))} link(s) up, certificates valid")
    )
    return doctor.CheckResult(
        "links", result, summary, {"probes": probes, "certificates": certificates}
    )


def _startgate_of_node(
    cluster: Cluster,
    report: doctor.DoctorReport,
    answers: dict[str, dict | None],
    reasons: dict[str, str],
    ask: Callable[[str], None],
) -> None:
    """Where papaia-lifecycle runs on another node than the controller, the controller's
    `startgate` check has nothing to look at: the one of that node takes its place, with
    the node named. A result of the controller's own (a restore that has not set the gate
    back) stays."""
    node = cluster.topology.node_of("lifecycle")
    here = next((c for c in report.checks if c.name == "startgate"), None)
    if (
        here is None
        or here.status != doctor.SKIP
        or "lifecycle" not in cluster.active
        or node == cluster.topology.controller
    ):
        return
    if node not in answers:
        ask(node)
    answer = answers.get(node)
    if answer is None:
        found = doctor.CheckResult(
            "startgate", doctor.FAIL,
            f"node {node} is unreachable ({reasons.get(node)}): the start gate is not known",
        )  # fmt: skip
    else:
        checks = (answer.get("doctor") or {}).get("checks") or []
        theirs = next((c for c in checks if c.get("name") == "startgate"), None)
        if theirs is None or theirs.get("status") not in (
            doctor.PASS, doctor.WARN, doctor.FAIL,
        ):  # fmt: skip
            return
        found = doctor.CheckResult(
            "startgate", theirs["status"], f"node {node}: {theirs.get('summary')}",
            theirs.get("details") or {},
        )  # fmt: skip
    report.checks[report.checks.index(here)] = found


def run_doctor(
    cluster: Cluster, *, skip: list[str] | None = None, now: datetime | None = None
) -> doctor.DoctorReport:
    """The controller's own node checked as on one host (its bundle says what runs here,
    the configuration directory holds the files), plus `nodes`, `links` and `file_modes`."""
    skipped = set(doctor.parse_skip(skip))
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    controller = cluster.topology.controller
    report = doctor.run_checks(
        topology.bundle_dir(cluster.config_dir, controller),
        cluster.repo_root,
        skip=[s for s in skipped
              if s in (*doctor.CHECK_NAMES, *doctor.IDP_BRIDGE_CHECK_NAMES)],
        now=moment,
        files_dir=cluster.config_dir,
    )
    answers: dict[str, dict | None] = {}
    reasons: dict[str, str] = {}

    def ask(name: str) -> None:
        asked = datetime.now(timezone.utc).timestamp()
        answer, reason = _node_json(cluster, name, "doctor", timeout=300)
        answered = datetime.now(timezone.utc).timestamp()
        if answer is not None and isinstance(answer.get("time"), (int, float)):
            answer["clock_offset"] = round(answer["time"] - (asked + answered) / 2, 3)
        answers[name] = answer
        reasons[name] = reason

    if not {"nodes", "links"} <= skipped:
        for name in cluster.topology.nodes:
            ask(name)
    if "startgate" not in skipped:
        _startgate_of_node(cluster, report, answers, reasons, ask)
    for name, check in (("nodes", check_nodes), ("links", check_links)):
        if name in skipped:
            report.checks.append(doctor.CheckResult(name, doctor.SKIP, "skipped (--skip)"))
        elif name == "nodes":
            report.checks.append(check(cluster, answers, reasons, moment))
        else:
            report.checks.append(check(cluster, answers, moment))
    if "file_modes" in skipped:
        report.checks.append(doctor.CheckResult("file_modes", doctor.SKIP, "skipped (--skip)"))
    else:
        report.checks.append(check_file_modes(cluster))
    return report


def check_file_modes(cluster: Cluster) -> doctor.CheckResult:
    """The controller's config dir keeps file modes, which the link keys rely on."""
    try:
        problem = common.file_mode_problem(cluster.config_dir)
    except OSError as exc:
        reason = exc.strerror or str(exc)
        return doctor.CheckResult(
            "file_modes",
            doctor.FAIL,
            f"cannot create a file in the config dir ({reason}); run doctor as the user "
            "that owns it",
            {"config_dir": str(cluster.config_dir), "problem": reason},
        )
    if problem:
        return doctor.CheckResult(
            "file_modes",
            doctor.FAIL,
            f"the config dir does not keep file modes ({problem}); move it to a Linux "
            "filesystem",
            {"config_dir": str(cluster.config_dir), "problem": problem},
        )
    return doctor.CheckResult(
        "file_modes",
        doctor.PASS,
        "the config dir keeps file modes",
        {"config_dir": str(cluster.config_dir)},
    )


# ─────────────────────────────────────────────────────────────────────────
# preflight (distributed setup)
# ─────────────────────────────────────────────────────────────────────────

MIN_COMPOSE = doctor.MIN_COMPOSE


def preflight(cluster: Cluster) -> int:
    """Before the first start: every node answers over its executor, has Docker and a
    recent Compose, and keeps time with the controller."""
    failed = 0
    for name in cluster.topology.nodes:
        data = nodes.node_version(cluster.config_dir, cluster.repo_root, name)
        if not data.get("reachable"):
            failed += 1
            print(f"  {name}: unreachable ({data.get('reason')})", flush=True)
            continue
        problems = []
        if not data.get("docker"):
            problems.append("Docker does not answer")
        compose = data.get("compose") or ""
        if not compose:
            problems.append("no docker compose plugin")
        else:
            try:
                from . import semver

                if semver.compare(compose.lstrip("v").split("-")[0], MIN_COMPOSE) < 0:
                    problems.append(f"Compose {compose} is older than {MIN_COMPOSE}")
            except ValueError:
                pass
        offset = data.get("clock_offset")
        if isinstance(offset, (int, float)) and abs(offset) >= CLOCK_WARN_SECONDS:
            problems.append(f"clock {offset:+.1f}s off")
        if problems:
            failed += 1
            print(f"  {name}: {'; '.join(problems)}", flush=True)
        else:
            print(
                f"  {name}: Docker {data.get('docker')}, Compose {compose}, clock in step",
                flush=True,
            )
    return 0 if failed == 0 else 3
