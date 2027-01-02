"""The key service of the connection registry (lib/connect_keys.py, ADR 0062): the profile
in the compose file, the setup switch and its refusals, the override, and the operator's
commands against a key service that is only a stand-in at the HTTP level
(tests/keyservice_fake.py). The real image is run by test_connect_keys_docker.py.
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import stat
import subprocess
from pathlib import Path

import keyservice_fake as fake
import pytest
import yaml

from lib import (
    backup,
    checks,
    cli_connect_keys,
    common,
    compat,
    connect_keys,
    connect_network,
    resolve,
    subnet_pool,
    topology,
)

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "src" / "infra" / "connect" / "docker-compose.yml"
PROJECT = "testproj"


def _compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))


# ─── the profile in the compose file ──────────────────────────────────────


def test_the_key_service_is_an_optional_service_of_its_own_profile():
    body = _compose()["services"]["connect-keyservice"]
    assert body["profiles"] == ["connect-keyservice"]
    # Nothing of the registry's own services changes: the profile adds, it does not edit.
    for name in ("connect", "connect-migrate", "connect-db"):
        assert "connect-keyservice" not in _compose()["services"][name].get("profiles", [])
        assert connect_keys.NETWORK not in (_compose()["services"][name].get("networks") or [])


def test_the_key_service_is_pinned_read_only_unprivileged_and_not_published():
    body = _compose()["services"]["connect-keyservice"]
    assert "@sha256:" in body["image"] and body["image"].startswith("openbao/openbao:2.7.4@")
    assert body["read_only"] is True
    assert body["cap_drop"] == ["ALL"] and "cap_add" not in body
    assert "no-new-privileges:true" in body["security_opt"]
    assert str(body["user"]) == "100:1000"
    for key in ("ports", "expose", "privileged"):
        assert key not in body
    assert body["networks"] == [connect_keys.NETWORK]
    assert _compose()["networks"][connect_keys.NETWORK]["internal"] is True
    members = {n for n, s in _compose()["services"].items()
               if connect_keys.NETWORK in (s.get("networks") or [])}  # fmt: skip
    assert members == {"connect-keyservice"}  # the registry joins through the override


def test_the_health_check_tells_a_sealed_store_from_an_unreachable_one():
    shell, script = _compose()["services"]["connect-keyservice"]["healthcheck"]["test"]
    assert shell == "CMD-SHELL"
    assert "echo sealed; exit 0" in script and "echo unreachable; exit 1" in script


def test_the_store_is_a_volume_the_backup_takes_and_the_token_is_one_it_leaves_out(tmp_path):
    from datetime import datetime

    assert "connect-keyservice" in _compose()["volumes"]
    assert "connect-keyservice-token" not in _compose()["volumes"]  # no row in every manifest
    # The plan of an installation without the profile lists nothing for the store: the
    # volume is not among the declared ones (tests/golden stay as they are) ...
    assert "connect-keyservice" not in backup.resolve_core_volumes(REPO)
    config = _config(tmp_path / "config")
    none = backup.build_plan(config, REPO, tmp_path / "a", existing=[], now=datetime(2027, 1, 1))
    assert not [v for v in [*none.skipped, *none.excluded] if "keyservice" in str(v)], none
    # ... and where it exists, with the project label, it is taken with the module `connect`,
    # the token of the registry for it is not
    existing = [(PROJECT, f"{PROJECT}_connect-keyservice"),
                (PROJECT, f"{PROJECT}_connect-keyservice-token")]  # fmt: skip
    plan = backup.build_plan(config, REPO, tmp_path / "b", existing=existing,
                             now=datetime(2027, 1, 1))  # fmt: skip
    (store,) = [a for a in plan.artifacts if a.source == f"{PROJECT}_connect-keyservice"]
    assert store.module == "connect" and store.profiles == ["connect-keyservice"]
    assert not [a for a in plan.artifacts if a.source.endswith("keyservice-token")]
    assert f"{PROJECT}_connect-keyservice-token" in [e["volume"] for e in plan.excluded]
    scoped = backup.scope_plan(plan, "module:connect")
    assert store.source in {a.source for a in scoped.artifacts}


def test_the_tls_certificate_is_requested_from_the_platform_pki():
    doc = yaml.safe_load((REPO / "src/infra/connect/keyservice/pki.yaml").read_text())
    assert doc["profile"] == "connect-keyservice"
    (service,) = doc["pki"]["services"]
    assert service["name"] == "connect-keyservice" and service["uid"] == 100
    assert service["server"]["dns"] == ["connect-keyservice"]
    config = (REPO / "src/infra/connect/keyservice/config/openbao.hcl").read_text()
    assert 'tls_min_version = "tls13"' in config and 'storage "raft"' in config
    assert "log_raw" not in config.replace("`log_raw`", "")


def test_no_add_on_may_attach_the_key_service_and_it_is_in_the_catalogue():
    assert "connect-keyservice" in compat.NEVER_ATTACHABLE
    assert ("connect", "connect-keyservice") == topology.CATALOGUE["connect"].profiles
    assert "papaia-connect-keys-net" in subnet_pool.PROFILE_NETWORKS


def test_the_policy_of_the_registry_allows_its_two_keys_and_nothing_more():
    text = (REPO / "src/infra/connect/keyservice/policies/connect-registry.hcl").read_text()
    paths = [line.split('"')[1] for line in text.splitlines() if line.startswith("path ")]
    assert paths == [
        "transit/encrypt/papaia-connect", "transit/decrypt/papaia-connect",
        "transit/hmac/papaia-connect-journal/sha2-384",
        "transit/verify/papaia-connect-journal/sha2-384",
        "auth/token/renew-self", "auth/token/lookup-self",
    ]
    for word in ("sudo", "export", "rotate", "delete", "*", "+"):
        assert f'"{word}"' not in text


# ─── the setup switch ────────────────────────────────────────────────────


def _tree(profiles: str, **connect_env: str) -> dict:
    return {"": {"COMPOSE_PROFILES": profiles}, "infra/connect": dict(connect_env)}


def _args(value: bool | None) -> resolve.SetupArgs:
    return resolve.SetupArgs(config_dir=Path("/nonexistent"), enable_connect_key_service=value)


def test_setup_switches_the_profile_on_and_sets_the_registry_provider():
    tree = resolve.resolve_connect_key_service(_tree("connect"), _args(True))
    assert tree[""]["COMPOSE_PROFILES"].split(",") == ["connect", "connect-keyservice"]
    env = tree["infra/connect"]
    assert env["CONNECT_KEY_PROVIDER"] == "openbao"
    assert env["CONNECT_OPENBAO_URL"] == "https://connect-keyservice:8200"
    assert env["CONNECT_OPENBAO_TOKEN_FILE"] == "/run/papaia/keys/registry.token"
    # only names the pinned image reads (the check of lib/connect_env.py stays green)
    reads = set(json.loads((REPO / "src/infra/connect/service-env.json").read_text())["reads"])
    assert set(env) <= reads


def test_setup_without_the_switch_keeps_everything_as_it_was():
    tree = _tree("connect,connect-keyservice", CONNECT_KEY_PROVIDER="openbao")
    before = json.dumps(tree, sort_keys=True)
    assert json.dumps(resolve.resolve_connect_key_service(tree, _args(None)), sort_keys=True) \
        == before  # fmt: skip
    plain = _tree("connect")
    assert resolve.resolve_connect_key_service(plain, _args(None)) == _tree("connect")


@pytest.mark.parametrize(
    ("tree", "message"),
    [
        (_tree("me"), "needs the connection registry"),
        (_tree("connect", CONNECT_KEY_PROVIDER="pkcs11"), "CONNECT_KEY_PROVIDER is pkcs11"),
    ],
)
def test_setup_refuses_the_switch_where_it_cannot_work(tree, message):
    with pytest.raises(resolve.SetupError, match=message):
        resolve.resolve_connect_key_service(tree, _args(True))


def test_setup_takes_an_external_identity_provider_too():
    # the registry's CA file holds the system roots of its image again (write_trust)
    tree = _tree("connect")
    tree[""]["AUTH_PROVIDER"] = "external_oidc"
    done = resolve.resolve_connect_key_service(tree, _args(True))
    assert "connect-keyservice" in done[""]["COMPOSE_PROFILES"]


def test_setup_cannot_switch_the_registry_off_under_its_key_service():
    with pytest.raises(resolve.SetupError, match="cannot be switched off"):
        resolve.resolve_connect_key_service(_tree("connect-keyservice"), _args(None))


def test_setup_switching_the_key_service_off_returns_the_registry_to_key_files():
    tree = resolve.resolve_connect_key_service(
        resolve.resolve_connect_key_service(_tree("connect"), _args(True)), _args(False)
    )
    assert tree[""]["COMPOSE_PROFILES"] == "connect"
    assert tree["infra/connect"]["CONNECT_KEY_PROVIDER"] == "file"
    assert tree["infra/connect"]["CONNECT_OPENBAO_URL"] == ""


# ─── existing data: the switch is for a new installation ────────────────────


class _Volumes:
    def __init__(self, *names: str, broken: bool = False) -> None:
        self.names, self.broken = names, broken

    def __call__(self, argv, **_kw):
        code = 1 if self.broken else 0
        return subprocess.CompletedProcess(argv, code, "\n".join(self.names), "")


@pytest.mark.parametrize("volume", [f"{PROJECT}_connect-keys", f"{PROJECT}_connect-db"])
def test_a_registry_that_has_run_with_key_files_refuses_the_key_service(volume):
    with pytest.raises(connect_keys.KeyServiceError, match="already run on this host"):
        connect_keys.refuse_existing_data(PROJECT, _Volumes(volume, f"{PROJECT}_other"))


def test_a_new_installation_and_a_store_of_an_earlier_run_pass():
    connect_keys.refuse_existing_data(PROJECT, _Volumes(f"{PROJECT}_prefs-db"))
    connect_keys.refuse_existing_data(
        PROJECT, _Volumes(f"{PROJECT}_connect-db", f"{PROJECT}_connect-keyservice")
    )
    # another project's volumes are no signal
    connect_keys.refuse_existing_data(PROJECT, _Volumes("other_connect-keys"))


def test_docker_that_cannot_be_asked_refuses_instead_of_guessing():
    with pytest.raises(connect_keys.KeyServiceError, match="does not list the volumes"):
        connect_keys.refuse_existing_data(PROJECT, _Volumes(broken=True))


def test_switching_off_is_refused_while_the_store_exists_and_only_then():
    with pytest.raises(connect_keys.KeyServiceError, match="holds the keys"):
        connect_keys.refuse_switch_off(PROJECT, _Volumes(f"{PROJECT}_connect-keyservice"))
    # a wiped store is no reason: what the state file still says does not count
    connect_keys.refuse_switch_off(PROJECT, _Volumes())


# ─── the override and the closed route ───────────────────────────────────────


def _config(tmp_path: Path, profiles: str = "connect,connect-keyservice,keycloak",
            **env: str) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    lines = [f"COMPOSE_PROFILES={profiles}", f"COMPOSE_PROJECT_NAME={PROJECT}",
             *(f"{k}={v}" for k, v in env.items())]  # fmt: skip
    (tmp_path / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return tmp_path


def test_the_override_joins_the_registry_to_the_key_network_and_gives_it_its_token(tmp_path):
    config = _config(tmp_path)
    path = connect_keys.generate_override(config)
    doc = yaml.safe_load(path.read_text())
    registry = doc["services"]["connect"]
    assert list(registry["networks"]) == [connect_keys.NETWORK]
    assert doc["volumes"] == {"connect-keyservice-token": {}}
    assert registry["volumes"][0] == "connect-keyservice-token:/run/papaia/keys:ro"
    assert registry["volumes"][1].endswith("infra/connect/key-trust:/run/papaia/key-trust:ro")
    assert registry["environment"] == {"SSL_CERT_FILE": "/run/papaia/key-trust/ca.pem"}
    assert set(doc["services"]) == {"connect"}


def test_the_override_is_gone_while_the_profile_is_off(tmp_path):
    config = _config(tmp_path)
    path = connect_keys.generate_override(config)
    (config / ".env").write_text("COMPOSE_PROFILES=connect\n")
    assert connect_keys.generate_override(config) is None and not path.exists()
    assert connect_keys.override(config) is None


def test_the_trust_file_holds_the_local_and_the_platform_ca(tmp_path):
    config = _config(tmp_path)
    assert connect_keys.write_trust(config) is None
    (config / "certs" / "trust").mkdir(parents=True)
    (config / "certs/local-ca.crt").write_text("LOCAL\n")
    (config / "certs/trust/ca-bundle.pem").write_text("PLATFORM\n")
    path = connect_keys.write_trust(config)
    assert path.read_text() == "LOCAL\nPLATFORM\n"


def _edge(monkeypatch, config: Path) -> dict[str, str]:
    """An installation whose identity provider is a name on the bundled proxy, with an edge CA."""
    from lib import edge_pki

    monkeypatch.setattr(edge_pki, "enabled", lambda _config, _root: True)
    monkeypatch.setattr(edge_pki, "public_issuer", lambda _root: False)
    env = common.parse_env_file(config / ".env")
    env.update(
        REVERSE_PROXY_PROVIDER="internal_nginx",
        OIDC_ISSUER="https://auth.itest.papaia.localhost:52143/realms/papaia",
    )
    (config / ".env").write_text("".join(f"{k}={v}\n" for k, v in env.items()))
    return env


def test_behind_the_edge_the_registry_trusts_the_edge_bundle_and_the_platform_ca(
    tmp_path, monkeypatch
):
    from lib import edge_pki, edge_reach

    config = _config(tmp_path)
    root = _edge(monkeypatch, config)
    (config / "certs" / "trust").mkdir(parents=True)
    (config / "certs/local-ca.crt").write_text("LOCAL\n")
    edge_pki.trust_bundle_path(config).write_text("LOCAL\nEDGE\n")
    (config / "certs/trust/ca-bundle.pem").write_text("PLATFORM\n")
    assert connect_keys.write_trust(config).read_text() == "LOCAL\nEDGE\nPLATFORM\n"
    # the edge override does not set the variable for the registry while the key service is on:
    # two overrides for one variable would leave the registry with the one that loads last
    services = edge_reach.override(config, root)["services"]
    assert "environment" not in services["connect"]
    assert services["connect"]["extra_hosts"]
    monkeypatch.setitem(root, "COMPOSE_PROFILES", "connect,keycloak")
    without = edge_reach.override(config, root)["services"]["connect"]
    assert without["environment"] == {"SSL_CERT_FILE": "/certs/edge-trust.crt"}


def test_the_trust_folder_is_readable_by_the_registry_whatever_the_umask(tmp_path):
    import os
    import stat

    config = _config(tmp_path)
    (config / "certs" / "trust").mkdir(parents=True)
    (config / "certs/local-ca.crt").write_text("LOCAL\n")
    (config / "certs/trust/ca-bundle.pem").write_text("PLATFORM\n")
    old = os.umask(0o077)
    try:
        path = connect_keys.write_trust(config)
    finally:
        os.umask(old)
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(path.stat().st_mode) & 0o044 == 0o044


def _route(tmp_path: Path, provider: str, profiles: str) -> bool:
    config = _config(
        tmp_path, profiles, AUTH_PROVIDER="internal_keycloak", OIDC_JWKS_URL="https://k/certs",
        CONNECT_KEY_PROVIDER=provider,
    )  # fmt: skip
    return connect_network.route_closed(config, reads_jwks=True)


def test_the_route_is_closed_for_the_key_service_of_this_host_and_open_for_a_remote_one(tmp_path):
    assert _route(tmp_path, "openbao", "connect,keycloak,connect-keyservice") is True
    assert _route(tmp_path, "openbao", "connect,keycloak") is False  # an openbao elsewhere
    assert _route(tmp_path, "file", "connect,keycloak") is True
    assert "connect-keyservice" in connect_network.NO_PROXY


def test_the_proxy_never_sits_between_the_registry_and_its_key_service(tmp_path):
    config = _config(
        tmp_path, AUTH_PROVIDER="internal_keycloak", OIDC_JWKS_URL="https://k/certs",
        CONNECT_KEY_PROVIDER="openbao",
    )  # fmt: skip
    env = connect_network.override(config, reads_jwks=True)["services"]["connect"]["environment"]
    assert "connect-keyservice" in env["NO_PROXY"].split(",")


# ─── the commands ────────────────────────────────────────────────────────────


@pytest.fixture
def world(tmp_path, monkeypatch):
    config = _config(tmp_path / "config")
    # the host of the test is no statement about swap or a timer; the file the registry trusts
    # is there, as `start` leaves it
    monkeypatch.setattr(connect_keys, "swap_state", lambda: ("off", "no swap"))
    monkeypatch.setattr(connect_keys, "renewal_runs", lambda _config, _now: True)
    (config / "certs" / "trust").mkdir(parents=True)
    (config / "certs/local-ca.crt").write_text("LOCAL\n")
    (config / "certs/trust/ca-bundle.pem").write_text("PLATFORM\n")
    connect_keys.write_trust(config)
    bao = fake.FakeBao()
    docker = fake.FakeDocker(bao)
    ctx = connect_keys.context(config, REPO, run=docker)
    yield type("World", (), {"config": config, "bao": bao, "docker": docker, "ctx": ctx})
    bao.close()


def _asker(values):
    queue = list(values)
    return lambda _prompt: queue.pop(0) if queue else ""


def _init(world):
    out = io.StringIO()
    connect_keys.init(world.ctx, out=out)
    lines = out.getvalue().splitlines()
    shares = [x.split(": ", 1)[1] for x in lines if x.strip().startswith("share ")]
    root = next(x.split(": ", 1)[1] for x in lines if "initial root token" in x)
    return shares, root, out.getvalue()


def _unseal(world, shares, count=3):
    connect_keys.unseal(world.ctx, ask=_asker(shares[:count]), out=io.StringIO())


def _everything_said(world) -> str:
    """Every command line, input of the fake docker and file the commands left."""
    parts = [" ".join(c) for c in world.docker.commands]
    parts += [p.read_text(errors="replace") for p in world.config.rglob("*")
              if p.is_file() and p.name != ".env"]  # fmt: skip
    return "\n".join(parts)


def test_init_is_for_a_terminal_and_shows_the_shares_once(world):
    with pytest.raises(connect_keys.KeyServiceError, match="terminal"):
        connect_keys.init(world.ctx, interactive=False)
    assert world.bao.initialized is False
    shares, root, shown = _init(world)
    assert len(shares) == 5 and shown.count("share 1:") == 1
    assert "any 3 of them" in shown and root.startswith("s.")
    # they are in no file, audit row or command line
    said = _everything_said(world)
    assert not any(value in said for value in (*shares, root))
    journal = list(world.config.rglob("*.jsonl"))
    assert journal and "connect_keys_init" in journal[0].read_text()
    # a second init refuses, says nothing of the shares, and changes nothing
    again = io.StringIO()
    with pytest.raises(connect_keys.KeyServiceError, match="initialised already"):
        connect_keys.init(world.ctx, out=again)
    assert again.getvalue() == "" and world.bao.shares == shares


@pytest.mark.parametrize(
    ("shares", "threshold"), [(5, 3), (3, 2), (1, 1)]
)
def test_init_takes_the_number_of_shares_from_the_operator(world, shares, threshold):
    out = io.StringIO()
    connect_keys.init(world.ctx, shares=shares, threshold=threshold, out=out)
    assert len(world.bao.shares) == shares and world.bao.threshold == threshold


@pytest.mark.parametrize(("shares", "threshold"), [(5, 6), (0, 0), (11, 3), (5, 1)])
def test_init_refuses_shares_that_make_no_sense(world, shares, threshold):
    with pytest.raises(connect_keys.KeyServiceError):
        connect_keys.init(world.ctx, shares=shares, threshold=threshold, out=io.StringIO())
    assert world.bao.initialized is False


def test_unseal_reads_the_shares_one_by_one_and_is_idempotent(world):
    shares, _, _ = _init(world)
    assert connect_keys.status_of(world.ctx).state == "sealed"
    out = io.StringIO()
    prompts = []

    def ask(prompt):
        prompts.append(prompt)
        return shares[len(prompts) - 1]

    found = connect_keys.unseal(world.ctx, ask=ask, out=out)
    assert found.state == "unsealed" and len(prompts) == 3
    assert "hidden" in prompts[0] and "3 more" in prompts[0] and "2 more" in prompts[1]
    assert "accepted, 1/3" in out.getvalue()
    # sealed state cleared; a second call asks for nothing
    assert "sealed_since" not in connect_keys.read_state(world.config)
    again = io.StringIO()
    assert connect_keys.unseal(world.ctx, ask=_asker([]), out=again).state == "unsealed"
    assert "unsealed already" in again.getvalue()


def test_unseal_refuses_a_wrong_share_an_empty_answer_stops_and_uninitialised_refuses(world):
    with pytest.raises(connect_keys.KeyServiceError, match="not initialised"):
        connect_keys.unseal(world.ctx, ask=_asker(["x"]), out=io.StringIO())
    shares, _, _ = _init(world)
    with pytest.raises(connect_keys.KeyServiceError, match="not a key share"):
        connect_keys.unseal(world.ctx, ask=_asker(["not a share!"]), out=io.StringIO())
    with pytest.raises(connect_keys.KeyServiceError):
        connect_keys.unseal(world.ctx, ask=_asker([fake._b64(b"x" * 33)]), out=io.StringIO())
    out = io.StringIO()
    stopped = connect_keys.unseal(world.ctx, ask=_asker([shares[0], ""]), out=out)
    assert stopped.state == "sealed" and "SEALED" in out.getvalue()


def test_shares_reach_the_key_service_on_standard_input_only(world):
    shares, root, _ = _init(world)
    _unseal(world, shares)
    connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=io.StringIO())
    lines = [" ".join(c) for c in world.docker.commands]
    assert not any(s in line for line in lines for s in (*shares, root, world.docker.token_file))
    assert any(shares[0] in data for data in world.docker.inputs)  # stdin carried it
    # a token goes in through the environment of `docker exec -e BAO_TOKEN`, never as a value
    assert any(c[:4] == ["docker", "exec", "-i", "-e"] and c[4] == "BAO_TOKEN"
               for c in world.docker.commands)  # fmt: skip


def test_bootstrap_makes_the_store_ready_and_revokes_the_root_token(world):
    shares, root, _ = _init(world)
    _unseal(world, shares)
    out = io.StringIO()
    changed = connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=out)
    assert changed == [
        "enabled the transit engine", "raised the longest period of a token",
        "wrote the policy connect-registry", "wrote the policy connect-recovery",
        "created the key papaia-connect", "created the key papaia-connect-journal",
        "issued the registry's service token", "issued the recovery token",
        "revoked the root token",
    ]
    bao = world.bao
    assert bao.keys["papaia-connect"] == {"type": "aes256-gcm96", "derived": True,
                                          "exportable": False}  # fmt: skip
    assert bao.keys["papaia-connect-journal"]["type"] == "hmac"
    assert root not in bao.tokens
    registry = bao.tokens[world.docker.token_file]
    assert registry["policies"] == ["connect-registry"] and registry["period"] == 720 * 3600
    # the token file: written by a throw-away container, for the registry's user, no network
    (run,) = [c for c in world.docker.commands if c[1] == "run" and "sh" in c]
    assert "--network" in run and run[run.index("--network") + 1] == "none"
    assert world.docker.token_file_uid == "10001"
    assert "--cap-add" in run and run[run.index("--cap-add") + 1] == "CHOWN"
    # the recovery token: a file only its owner reads
    recovery = world.config / connect_keys.RECOVERY_DIR / connect_keys.RECOVERY_FILE
    assert stat.S_IMODE(recovery.stat().st_mode) == 0o600
    held = bao.tokens[recovery.read_text().strip()]
    assert held["policies"] == ["connect-recovery"] and held["period"] == 8760 * 3600
    assert connect_keys.read_state(world.config)["bootstrapped"] is True


def test_a_registry_that_runs_is_restarted_to_read_its_new_token_and_one_that_does_not_is_not(
    world,
):
    shares, root, _ = _init(world)
    _unseal(world, shares)
    world.docker.running.add("connect")
    out = io.StringIO()
    connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=out)
    assert world.docker.restarted == [fake.CONTAINER]
    assert "restarted the registry" in out.getvalue()
    # a renewal of a token that is there changes no file and needs no restart
    world.docker.restarted.clear()
    connect_keys.renew(world.ctx, force=True, out=io.StringIO())
    assert world.docker.restarted == []
    # a new token: again
    connect_keys.bootstrap(
        world.ctx, ask=_asker(["", *shares[:3]]), token_only=True, out=io.StringIO()
    )
    assert world.docker.restarted == [fake.CONTAINER]


def test_a_registry_that_does_not_run_is_told_it_reads_the_token_at_its_start(world):
    shares, root, _ = _init(world)
    _unseal(world, shares)
    out = io.StringIO()
    connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=out)
    assert world.docker.restarted == []
    assert "reads its token when it starts" in out.getvalue()


def test_prepare_gives_the_registry_a_token_file_before_the_first_start(world):
    # The pinned registry stops at its start without the file; a placeholder lets it run.
    assert connect_keys.prepare(world.config, REPO, run=world.docker) is True
    assert world.docker.token_file == connect_keys.PLACEHOLDER
    (volume,) = [c for c in world.docker.commands if c[:3] == ["docker", "volume", "create"]][:1]
    assert "com.docker.compose.volume=connect-keyservice-token" in volume
    # nothing is written over a file that is there, a real token included
    world.docker.token_file = "a real token"
    assert connect_keys.prepare(world.config, REPO, run=world.docker) is False
    assert world.docker.token_file == "a real token"
    # the placeholder is no token: bootstrap issues one over it
    world.docker.token_file = connect_keys.PLACEHOLDER
    shares, root, _ = _init(world)
    _unseal(world, shares)
    changed = connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=io.StringIO())
    assert "issued the registry's service token" in changed
    assert world.docker.token_file != connect_keys.PLACEHOLDER
    # without the profile: nothing
    (world.config / ".env").write_text("COMPOSE_PROFILES=connect\n")
    assert connect_keys.prepare(world.config, REPO, run=world.docker) is False


def test_bootstrap_repeated_changes_nothing_and_needs_the_shares_not_a_root_token(world):
    shares, root, _ = _init(world)
    _unseal(world, shares)
    connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=io.StringIO())
    first = world.docker.token_file
    # Enter at the token prompt: a root token is generated from the recovery token and a
    # quorum of the shares, used, and revoked
    out = io.StringIO()
    again = connect_keys.bootstrap(world.ctx, ask=_asker(["", *shares[2:5]]), out=out)
    assert again == ["revoked the root token"]
    assert world.docker.token_file == first
    assert not [t for t in world.bao.tokens.values() if "root" in t["policies"]]
    assert "generated for this step" in out.getvalue()


def test_bootstrap_token_only_replaces_the_registry_token_and_revokes_the_old_one(world):
    shares, root, _ = _init(world)
    _unseal(world, shares)
    connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=io.StringIO())
    old = world.docker.token_file
    changed = connect_keys.bootstrap(
        world.ctx, ask=_asker(["", *shares[:3]]), token_only=True, out=io.StringIO()
    )
    assert "issued the registry's service token" in changed
    assert world.docker.token_file != old and old not in world.bao.tokens
    assert world.docker.token_file in world.bao.tokens


def test_bootstrap_stops_at_a_key_that_can_be_exported_and_at_a_sealed_store(world):
    shares, root, _ = _init(world)
    with pytest.raises(connect_keys.KeyServiceError, match="SEALED"):
        connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=io.StringIO())
    _unseal(world, shares)
    world.bao.mounts.add("transit")
    world.bao.keys["papaia-connect"] = {"type": "aes256-gcm96", "derived": True,
                                        "exportable": True}  # fmt: skip
    with pytest.raises(connect_keys.KeyServiceError, match="exportable"):
        connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=io.StringIO())
    assert world.docker.token_file is None  # no token was made over a wrong key


def test_bootstrap_refuses_a_token_the_store_does_not_know(world):
    shares, _, _ = _init(world)
    _unseal(world, shares)
    with pytest.raises(connect_keys.KeyServiceError, match="refused"):
        connect_keys.bootstrap(world.ctx, ask=_asker(["s.nonsense"]), out=io.StringIO())


def test_without_a_token_and_without_a_recovery_token_bootstrap_says_what_is_missing(world):
    shares, _, _ = _init(world)
    _unseal(world, shares)
    with pytest.raises(connect_keys.KeyServiceError, match="recovery token"):
        connect_keys.bootstrap(world.ctx, ask=_asker([""]), out=io.StringIO())


def test_every_state_change_leaves_an_audit_row_without_a_secret(world):
    shares, root, _ = _init(world)
    _unseal(world, shares)
    connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=io.StringIO())
    rows = [json.loads(line) for p in world.config.rglob("*.jsonl")
            for line in p.read_text().splitlines()]  # fmt: skip
    events = [row["event"] for row in rows]
    assert events == ["connect_keys_init", "connect_keys_unsealed", "connect_keys_token_issued",
                      "connect_keys_token_issued", "connect_keys_bootstrap"]
    assert all(row["operation"] == "connect-keys" and row["effect"] == "write" for row in rows)
    text = json.dumps(rows)
    assert not any(s in text for s in (*shares, root, world.docker.token_file))


# ─── status, start, doctor and the alert check ────────────────────────────────


def test_status_names_each_state_and_the_command_that_leaves_it(world):
    assert "not initialised" in connect_keys.probe(world.config, REPO, run=world.docker).line
    shares, root, _ = _init(world)
    sealed = connect_keys.probe(world.config, REPO, run=world.docker)
    assert sealed.state == "sealed" and "connect-keys unseal" in sealed.line
    world.docker.running.clear()
    assert connect_keys.probe(world.config, REPO, run=world.docker).state == "stopped"
    world.docker.running.add("connect-keyservice")
    _unseal(world, shares)
    assert connect_keys.probe(world.config, REPO, run=world.docker).state == "unsealed"
    world.docker.refuse_docker = True
    assert connect_keys.probe(world.config, REPO, run=world.docker).state == "unreachable"
    (world.config / ".env").write_text("COMPOSE_PROFILES=connect\n")
    assert connect_keys.probe(world.config, REPO, run=world.docker).state == "off"


def test_the_cli_status_and_the_start_notice(world, monkeypatch, capsys):
    import argparse

    real_probe = connect_keys.probe
    monkeypatch.setattr(
        connect_keys, "probe", lambda config, root: real_probe(config, root, run=world.docker)
    )
    args = argparse.Namespace(config_dir=str(world.config), repo_root=str(REPO))
    _init(world)
    assert cli_connect_keys.cmd_connect_keys_status(args) == 1
    assert "SEALED" in capsys.readouterr().out
    assert cli_connect_keys.cmd_connect_keys_notice(args) == 0  # start does not fail on it
    captured = capsys.readouterr()
    assert captured.err.startswith("WARNING: The key service is SEALED")
    assert "papaia-ctl connect-keys unseal" in captured.err
    (world.config / ".env").write_text("COMPOSE_PROFILES=connect\n")
    assert cli_connect_keys.cmd_connect_keys_notice(args) == 0
    assert capsys.readouterr().err == ""  # off: not a word


def test_the_start_notice_renews_a_token_that_is_due_while_the_store_is_open(
    world, monkeypatch, capsys
):
    import argparse

    real_probe, real_context = connect_keys.probe, connect_keys.context
    monkeypatch.setattr(
        connect_keys, "probe", lambda config, root: real_probe(config, root, run=world.docker)
    )
    monkeypatch.setattr(
        connect_keys, "context", lambda config, root: real_context(config, root, run=world.docker)
    )
    shares, root, _ = _init(world)
    _unseal(world, shares)
    connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=io.StringIO())
    world.bao.tokens[world.docker.token_file]["ttl"] = 86400  # a day left of 30
    args = argparse.Namespace(config_dir=str(world.config), repo_root=str(REPO))
    assert cli_connect_keys.cmd_connect_keys_notice(args) == 0
    assert world.bao.tokens[world.docker.token_file]["ttl"] == 720 * 3600
    assert capsys.readouterr().err == ""  # an open store with valid tokens: not a word


def test_a_new_store_starts_a_new_state(world):
    connect_keys.write_state(world.config, {
        "bootstrapped": True, "sealed_since": "2020-01-01T00:00:00Z",
        "registry_token": {"accessor": "gone", "expires_at": "2020-01-01T00:00:00Z"},
    })  # fmt: skip
    _init(world)
    state = connect_keys.read_state(world.config)
    assert "bootstrapped" not in state and "registry_token" not in state
    assert state["initialised"] is True


def test_the_alert_check_fails_after_the_limit_of_minutes_sealed_and_not_before(world):
    shares, root, _ = _init(world)
    start = connect_keys._now()
    status, text = connect_keys.evaluate(world.config, REPO, run=world.docker, now=start)
    assert status == "warn" and "SEALED" in text
    status, text = connect_keys.evaluate(world.config, REPO, run=world.docker, now=start + 14 * 60)
    assert status == "warn"
    status, text = connect_keys.evaluate(world.config, REPO, run=world.docker, now=start + 16 * 60)
    assert status == "fail" and "Sealed for 16 minutes" in text
    (world.config / "infra" / "connect").mkdir(parents=True, exist_ok=True)
    (world.config / connect_keys.CONNECT_ENV).write_text(
        "CONNECT_KEYSERVICE_SEALED_MINUTES=30\n")
    status, _ = connect_keys.evaluate(world.config, REPO, run=world.docker, now=start + 16 * 60)
    assert status == "warn"


def _ready(world):
    shares, root, _ = _init(world)
    _unseal(world, shares)
    connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=io.StringIO())
    return shares


def test_the_check_renews_a_token_that_is_due_and_passes(world):
    _ready(world)
    run = world.docker
    assert connect_keys.evaluate(world.config, REPO, run=run)[0] == "pass"
    world.bao.tokens[run.token_file]["ttl"] = 5 * 86400
    assert connect_keys.evaluate(world.config, REPO, run=run, auto_renew=True)[0] == "pass"
    assert world.bao.tokens[run.token_file]["ttl"] == 720 * 3600
    assert connect_keys.renew(world.ctx, out=io.StringIO()) == []  # not due: left alone


@pytest.mark.parametrize("who", ["registry", "recovery"])
def test_a_revoked_token_fails_the_check_though_its_date_is_far(world, who):
    _ready(world)
    run = world.docker
    token = run.token_file if who == "registry" else connect_keys._read_recovery(world.ctx)
    del world.bao.tokens[token]  # revoked at the key service; the state file still has a date
    status, text = connect_keys.evaluate(world.config, REPO, run=run)
    assert status == "fail" and f"the {who} token is refused by the key service" in text
    assert "--token-only" in text or "--rotate-recovery" in text


def test_a_token_that_ends_soon_fails_the_check(world):
    _ready(world)
    world.bao.tokens[world.docker.token_file]["ttl"] = 3 * 86400
    status, text = connect_keys.evaluate(world.config, REPO, run=world.docker)
    assert status == "fail" and "registry token ends in 72 hours" in text


def test_while_sealed_the_check_names_the_last_date_it_saw_as_such(world):
    _ready(world)
    world.bao.restart()
    status, text = connect_keys.evaluate(world.config, REPO, run=world.docker)
    assert status == "warn" and "SEALED" in text and "when last seen" in text
    state = connect_keys.read_state(world.config)
    state["registry_token"]["expires_at"] = connect_keys._stamp(connect_keys._now() + 2 * 86400)
    connect_keys.write_state(world.config, state)
    status, text = connect_keys.evaluate(world.config, REPO, run=world.docker)
    assert status == "fail" and "(as last seen)" in text


def test_without_a_timer_the_check_warns_and_fails_once_a_renewal_is_due(world, monkeypatch):
    _ready(world)
    run = world.docker
    monkeypatch.setattr(connect_keys, "renewal_runs", lambda _config, _now: False)
    status, text = connect_keys.evaluate(world.config, REPO, run=run)
    assert status == "warn" and "nothing renews the tokens" in text
    # the renewal threshold is a third of the 30 days: 9 days left is past it
    world.bao.tokens[run.token_file]["ttl"] = 9 * 86400
    status, text = connect_keys.evaluate(world.config, REPO, run=run)
    assert status == "fail" and "nothing renews it" in text
    # the alert check is itself what renews: no complaint about a missing timer there
    status, _ = connect_keys.evaluate(world.config, REPO, run=run, auto_renew=True)
    assert status == "pass"


def test_renewal_runs_follows_the_timer_and_the_last_run_of_checks(tmp_path, monkeypatch):
    from datetime import datetime, timezone

    from lib import checks_timer

    config = _config(tmp_path / "c")
    monkeypatch.undo()  # the real function, no stand-in of another test
    monkeypatch.setattr(checks_timer, "state", lambda _project: checks_timer.ABSENT)
    monkeypatch.setattr(checks, "last_run", lambda _dir: None)
    assert connect_keys.renewal_runs(config, 1000.0) is False
    monkeypatch.setattr(checks_timer, "state", lambda _project: checks_timer.ACTIVE)
    assert connect_keys.renewal_runs(config, 1000.0) is True
    monkeypatch.setattr(checks_timer, "state", lambda _project: checks_timer.ABSENT)
    at = datetime.fromtimestamp(900.0, timezone.utc)
    monkeypatch.setattr(checks, "last_run", lambda _dir: at)
    assert connect_keys.renewal_runs(config, 1000.0) is True  # a scheduler of the operator's
    assert connect_keys.renewal_runs(config, 900.0 + 16 * 60) is False


def _swap(tmp_path, rows: str, *, crypt: str | None = None, name="dm-1"):
    proc = tmp_path / "swaps"
    proc.write_text("Filename\tType\tSize\tUsed\tPriority\n" + rows)
    for stale in (tmp_path / "sys" / "block" / name / "dm" / "uuid",):
        stale.unlink(missing_ok=True)
    sysroot = tmp_path / "sys"
    (sysroot / "block" / name / "dm").mkdir(parents=True, exist_ok=True)
    if crypt is not None:
        (sysroot / "block" / name / "dm" / "uuid").write_text(crypt)
    return proc, sysroot


def test_swap_is_seen_off_encrypted_plain_or_not_at_all(tmp_path):
    proc, sysroot = _swap(tmp_path, "")
    assert connect_keys.swap_state(proc, sysroot)[0] == "off"
    device = tmp_path / "dm-1"
    device.touch()
    proc, sysroot = _swap(tmp_path, f"{device}\tpartition\t1\t0\t-2\n", crypt="CRYPT-LUKS2-x")
    assert connect_keys.swap_state(proc, sysroot)[0] == "encrypted"
    proc, sysroot = _swap(tmp_path, f"{device}\tpartition\t1\t0\t-2\n", crypt="LVM-x")
    assert connect_keys.swap_state(proc, sysroot)[0] == "unencrypted"
    proc, sysroot = _swap(tmp_path, "/swapfile\tfile\t1\t0\t-2\n")
    assert connect_keys.swap_state(proc, sysroot)[0] == "unknown"
    assert connect_keys.swap_state(tmp_path / "none", sysroot)[0] == "unknown"  # macOS


def test_the_check_warns_about_swap_it_cannot_call_safe(world, monkeypatch):
    _ready(world)
    monkeypatch.setattr(connect_keys, "swap_state", lambda: ("unencrypted", "plain swap"))
    status, text = connect_keys.evaluate(world.config, REPO, run=world.docker)
    assert status == "warn" and "plain swap" in text and "without mlock" in text
    monkeypatch.setattr(connect_keys, "swap_state", lambda: ("encrypted", "fine"))
    assert connect_keys.evaluate(world.config, REPO, run=world.docker)[0] == "pass"


def test_the_pad_of_a_root_token_generation_is_on_no_command_line(world):
    shares, root, _ = _init(world)
    _unseal(world, shares)
    connect_keys.bootstrap(world.ctx, ask=_asker([root]), out=io.StringIO())
    world.docker.commands.clear()
    connect_keys.bootstrap(world.ctx, ask=_asker(["", *shares[2:5]]), out=io.StringIO())
    (pad,) = world.docker.otps
    assert not [c for c in world.docker.commands if any(pad in part for part in c)]
    assert any(pad in data for data in world.docker.inputs)  # it went in on standard input


def test_the_recovery_token_is_replaced_on_request_the_old_one_revoked_and_audited(world):
    shares = _ready(world)
    old = connect_keys._read_recovery(world.ctx)
    assert connect_keys.bootstrap(world.ctx, ask=_asker(["", *shares[:3]]),
                                  out=io.StringIO()) == ["revoked the root token"]  # fmt: skip
    assert connect_keys._read_recovery(world.ctx) == old  # a valid one is kept as it is
    changed = connect_keys.bootstrap(
        world.ctx, ask=_asker(["", *shares[:3]]), rotate_recovery=True, out=io.StringIO()
    )
    assert "replaced the recovery token" in changed
    new = connect_keys._read_recovery(world.ctx)
    assert new != old and old not in world.bao.tokens and new in world.bao.tokens
    assert world.bao.tokens[new]["policies"] == ["connect-recovery"]
    rows = [json.loads(line) for p in world.config.rglob("*.jsonl")
            for line in p.read_text().splitlines()]  # fmt: skip
    issued = [r for r in rows if r["event"] == "connect_keys_token_issued"]
    assert issued[-1]["detail"] == {"token": "recovery", "rotated": True}
    assert old not in json.dumps(rows) and new not in json.dumps(rows)


# ─── the registry's CA file with an external identity provider ────────────────


_OPENSSL = shutil.which("openssl")
needs_openssl = pytest.mark.skipif(_OPENSSL is None, reason="openssl is not available")


def _pem(name: str) -> str:
    """A placeholder block, for files the core does not validate (the platform's bundle)."""
    return f"-----BEGIN CERTIFICATE-----\n{name}AAAA\n-----END CERTIFICATE-----\n"


def _certificate(folder: Path, name: str, *, ca: bool = True, key: bool = False) -> str:
    """A real self-signed certificate (a CA one, or a leaf), or with `key` its private key."""
    folder.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [_OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(folder / f"{name}.key"), "-out", str(folder / f"{name}.crt"),
         "-days", "5", "-subj", f"/CN={name}",
         "-addext", f"basicConstraints=critical,CA:{'TRUE' if ca else 'FALSE'}"],
        check=True, capture_output=True,
    )  # fmt: skip
    return (folder / f"{name}.{'key' if key else 'crt'}").read_text()


class _RootsOfTheImage:
    """`docker run ... cat /etc/ssl/certs/ca-certificates.crt` of the registry's image."""

    def __init__(self, output: str = "", *, fail: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.fail, self.output = fail, output

    def __call__(self, argv, **_kw):
        self.calls.append(list(argv))
        if self.fail:
            return subprocess.CompletedProcess(argv, 125, "", "Unable to find image locally")
        return subprocess.CompletedProcess(argv, 0, self.output, "")


def _external(tmp_path: Path, *, company: str = "") -> Path:
    config = _config(tmp_path / "ext", AUTH_PROVIDER="external_oidc")
    (config / "certs" / "trust").mkdir(parents=True)
    (config / "certs/trust/ca-bundle.pem").write_text(_pem("PLATFORM") + company)
    return config


@needs_openssl
def test_bundled_provider_trust_is_unchanged_by_the_external_code(tmp_path):
    config = _config(tmp_path / "b")
    (config / "certs" / "trust").mkdir(parents=True)
    (config / "certs/local-ca.crt").write_text("LOCAL\n")
    (config / "certs/trust/ca-bundle.pem").write_text("PLATFORM\n")
    roots = _RootsOfTheImage()
    assert connect_keys.write_trust(config, REPO, roots).read_text() == "LOCAL\nPLATFORM\n"
    assert roots.calls == []  # the image is not asked


@needs_openssl
def test_an_external_provider_with_a_public_certificate_is_trusted_by_the_image_roots(tmp_path):
    one, two = (_certificate(tmp_path / "pki", n) for n in ("publicone", "publictwo"))
    config = _external(tmp_path)
    roots = _RootsOfTheImage(one + two)
    text = connect_keys.write_trust(config, REPO, roots).read_text()
    assert one.strip() in text and two.strip() in text and "PLATFORMAAAA" in text
    (run,) = roots.calls
    assert run[run.index("--pull") + 1] == "never"  # never pulls: the image must be here
    assert "no-new-privileges:true" in run and run[run.index("--network") + 1] == "none"
    assert run[-1] == "/etc/ssl/certs/ca-certificates.crt"
    assert "@sha256:" in run[run.index("--entrypoint") + 2]
    # kept per image: a second write does not run the image again
    connect_keys.write_trust(config, REPO, roots)
    assert len(roots.calls) == 1


@needs_openssl
def test_an_external_provider_with_a_private_ca_is_trusted_through_the_company_roots(tmp_path):
    public = _certificate(tmp_path / "pki", "public")
    config = _external(tmp_path, company=_pem("COMPANYROOT"))  # `setup --ca-bundle`
    text = connect_keys.write_trust(config, REPO, _RootsOfTheImage(public)).read_text()
    assert "COMPANYROOTAAAA" in text and public.strip() in text and "PLATFORMAAAA" in text


def test_an_image_that_is_not_here_or_cannot_run_leaves_no_trust_file(tmp_path):
    config = _external(tmp_path)
    assert connect_keys.write_trust(config, REPO, _RootsOfTheImage(fail=True)) is None
    assert not (config / "infra/connect/key-trust/ca.pem").exists()


@needs_openssl
@pytest.mark.parametrize(
    "refusal",
    ["oversized", "too many", "not a certificate", "private key", "leaf", "stray text"],
)
def test_output_that_is_not_a_list_of_ca_certificates_becomes_no_trust_file(
    tmp_path, capsys, refusal
):
    good = _certificate(tmp_path / "pki", "good")
    bad = {
        "oversized": good + "#" * connect_keys.MAX_ROOTS_BYTES,
        "too many": good * (connect_keys.MAX_ROOTS_BLOCKS + 1),
        "not a certificate": good + _pem("NOTACERT"),
        "private key": good + _certificate(tmp_path / "pki", "k", key=True),
        "leaf": good + _certificate(tmp_path / "pki", "leaf", ca=False),
        "stray text": good + "trust me\n",
    }[refusal]
    said = {
        "oversized": "larger than", "too many": "more than", "not a certificate": "is not a certi",
        "private key": "private key", "leaf": "not a CA certificate",
        "stray text": "something else",
    }[refusal]
    with pytest.raises(connect_keys.KeyServiceError, match=said):
        connect_keys.validated_roots(bad)
    config = _external(tmp_path)
    assert connect_keys.write_trust(config, REPO, _RootsOfTheImage(bad)) is None
    assert "was not written" in capsys.readouterr().err
    folder = config / "infra/connect/key-trust"
    assert not (folder / "ca.pem").exists() and not (folder / "image-roots.pem").exists()
    assert not (folder / "image-roots.from").exists()  # nothing kept, so it is asked again


@needs_openssl
def test_the_roots_of_a_good_output_pass_as_they_are(tmp_path):
    good = _certificate(tmp_path / "pki", "a") + _certificate(tmp_path / "pki", "b")
    assert connect_keys.validated_roots(good).count("BEGIN CERTIFICATE") == 2


def test_prepare_pulls_the_registry_image_for_an_external_provider_and_only_then(tmp_path):
    config = _external(tmp_path)
    (config / ".env").write_text(
        "COMPOSE_PROFILES=connect,connect-keyservice\nAUTH_PROVIDER=external_oidc\n"
    )
    calls: list[list[str]] = []

    def run(argv, **_kw):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 1, "", "")

    with contextlib.suppress(connect_keys.KeyServiceError):  # the token volume is not the point
        connect_keys.prepare(config, REPO, run=run)
    pulls = [c for c in calls if c[:2] == ["docker", "pull"]]
    assert len(pulls) == 1 and "@sha256:" in pulls[0][-1]
    calls.clear()
    (config / ".env").write_text("COMPOSE_PROFILES=connect,connect-keyservice\n")
    with contextlib.suppress(connect_keys.KeyServiceError):
        connect_keys.prepare(config, REPO, run=run)
    assert not [c for c in calls if c[:2] == ["docker", "pull"]]


def test_the_override_of_an_external_provider_does_not_empty_the_registrys_file(tmp_path):
    from lib import gen_override

    config = _external(tmp_path)
    (config / ".env").write_text(
        "COMPOSE_PROFILES=connect,connect-keyservice\nAUTH_PROVIDER=external_oidc\n"
    )
    gen_override.generate_ssl_cert_override(config, "external_oidc")
    doc = yaml.safe_load((config / "overrides/docker-compose.ssl-cert.override.yml").read_text())
    assert "connect" not in doc["services"]
    (config / ".env").write_text("COMPOSE_PROFILES=connect\nAUTH_PROVIDER=external_oidc\n")
    gen_override.generate_ssl_cert_override(config, "external_oidc")
    doc = yaml.safe_load((config / "overrides/docker-compose.ssl-cert.override.yml").read_text())
    assert doc["services"]["connect"]["environment"]["SSL_CERT_FILE"] == ""  # key files: as before


# ─── the emergency path must not stay open ────────────────────────────────────


def _open_config(repo: Path, tmp_path: Path) -> Path:
    import shutil as _shutil

    copy = tmp_path / "repo"
    _shutil.copytree(REPO / "src/infra/connect/keyservice", copy / "src/infra/connect/keyservice")
    _shutil.copy(REPO / "src/infra/connect/docker-compose.yml", copy / "src/infra/connect")
    path = copy / "src/infra/connect/keyservice/config/openbao.hcl"
    path.write_text(path.read_text().replace(
        'tls_min_version = "tls13"',
        'tls_min_version = "tls13"\n  disable_unauthed_generate_root_endpoints = false',
    ))
    return copy


def test_the_check_fails_while_the_listener_allows_unauthenticated_root_generation(
    world, tmp_path
):
    _ready(world)
    assert connect_keys.evaluate(world.config, REPO, run=world.docker)[0] == "pass"
    opened = _open_config(REPO, tmp_path)
    status, text = connect_keys.evaluate(world.config, opened, run=world.docker)
    assert status == "fail" and "without authentication" in text
    assert "back to true" in text and "docker restart" in text and "doctor key_service" in text


def test_the_check_fails_while_the_running_service_answers_on_the_open_endpoint(world):
    _ready(world)
    world.bao.unauthed_root_open = True  # restarted with the setting, the file since restored
    status, text = connect_keys.evaluate(world.config, REPO, run=world.docker)
    assert status == "fail" and "the running service answers on it" in text
    world.bao.unauthed_root_open = False
    assert connect_keys.evaluate(world.config, REPO, run=world.docker)[0] == "pass"


# ─── what renews, seen from a scheduler of the operator's own ─────────────────


_REAL_RENEWAL_RUNS = connect_keys.renewal_runs


def test_a_cron_style_renew_is_all_the_check_needs_to_see(world, monkeypatch):
    from lib import checks_timer

    _ready(world)
    run = world.docker
    monkeypatch.setattr(connect_keys, "renewal_runs", _REAL_RENEWAL_RUNS)
    monkeypatch.setattr(checks_timer, "state", lambda _project: checks_timer.ABSENT)
    monkeypatch.setattr(checks, "last_run", lambda _dir: None)
    # nothing renews: a warning, and a failure once a renewal is due
    status, text = connect_keys.evaluate(world.config, REPO, run=run)
    assert status == "warn" and "nothing renews" in text
    world.bao.tokens[run.token_file]["ttl"] = 9 * 86400
    assert connect_keys.evaluate(world.config, REPO, run=run)[0] == "fail"
    # a run of `connect-keys renew` from cron (it renews what is due) leaves its trace
    connect_keys.renew(world.ctx, out=io.StringIO())
    assert connect_keys.read_state(world.config)["last_renew_run"]
    assert connect_keys.evaluate(world.config, REPO, run=run)[0] == "pass"
    # a trace older than two days is no scheduler
    state = connect_keys.read_state(world.config)
    state["last_renew_run"] = connect_keys._stamp(connect_keys._now() - 3 * 86400)
    connect_keys.write_state(world.config, state)
    world.bao.tokens[run.token_file]["ttl"] = 9 * 86400
    assert connect_keys.evaluate(world.config, REPO, run=run)[0] == "fail"


def test_a_failed_renew_leaves_no_trace(world):
    shares = _ready(world)
    connect_keys.renew(world.ctx, out=io.StringIO())
    before = connect_keys.read_state(world.config)["last_renew_run"]
    world.bao.restart()  # sealed: renew refuses
    with pytest.raises(connect_keys.KeyServiceError):
        connect_keys.renew(world.ctx, out=io.StringIO())
    assert connect_keys.read_state(world.config)["last_renew_run"] == before
    del shares


# ─── a rotation whose revocation fails ────────────────────────────────────────


def test_a_recovery_token_whose_old_one_cannot_be_revoked_is_not_called_replaced(world):
    shares = _ready(world)
    old = connect_keys._read_recovery(world.ctx)
    old_accessor = world.bao.tokens[old]["accessor"]
    world.bao.fail_revoke_accessor = True
    out = io.StringIO()
    with pytest.raises(connect_keys.KeyServiceError) as caught:
        connect_keys.bootstrap(
            world.ctx, ask=_asker(["", *shares[:3]]), rotate_recovery=True, out=out
        )
    message = str(caught.value)
    assert "may still be valid" in message and f"revoke -accessor {old_accessor}" in message
    # the new token is in place and valid; the old one is still valid, and nothing says "replaced"
    new = connect_keys._read_recovery(world.ctx)
    assert new != old and new in world.bao.tokens and old in world.bao.tokens
    assert "replaced the recovery token" not in out.getvalue()
    assert "the old one is NOT revoked" in out.getvalue()
    rows = [json.loads(line) for p in world.config.rglob("*.jsonl")
            for line in p.read_text().splitlines()]  # fmt: skip
    failed = [r for r in rows if r["event"] == "connect_keys_token_revoke_failed"]
    assert failed and failed[-1]["result"] == "failed"
    assert old not in json.dumps(rows) and new not in json.dumps(rows)


def test_the_cli_exits_non_zero_when_an_old_token_could_not_be_revoked(world, monkeypatch, capsys):
    import argparse

    shares = _ready(world)
    world.bao.fail_revoke_accessor = True
    real_context, real_bootstrap = connect_keys.context, connect_keys.bootstrap
    monkeypatch.setattr(connect_keys, "context", lambda c, r: real_context(c, r, run=world.docker))
    monkeypatch.setattr(
        connect_keys, "bootstrap",
        lambda ctx, **kw: real_bootstrap(
            ctx, ask=_asker(["", *shares[:3]]), out=io.StringIO(), **kw
        ),
    )  # fmt: skip
    monkeypatch.setattr(cli_connect_keys.sys, "stdin", type("T", (), {"isatty": lambda s: True})())
    args = argparse.Namespace(config_dir=str(world.config), repo_root=str(REPO),
                              token_only=False, keep_root=False, rotate_recovery=True)  # fmt: skip
    assert cli_connect_keys.cmd_connect_keys_bootstrap(args) == 3
    assert "may still be valid" in capsys.readouterr().err


def test_a_missing_ca_file_of_the_registry_fails_the_check(world):
    (world.config / "infra/connect/key-trust/ca.pem").unlink()
    status, text = connect_keys.evaluate(world.config, REPO, run=world.docker)
    assert status == "fail" and "CA file" in text


def test_the_service_variables_are_the_ones_the_pinned_image_reads():
    reads = set(json.loads((REPO / "src/infra/connect/service-env.json").read_text())["reads"])
    assert set(connect_keys.settings()) <= reads
    # the variable of a later registry release for a signing token is not set or documented
    # before that release is pinned
    assert not [name for name in reads if "SIGN_TOKEN" in name]
    example = common.parse_env_file(REPO / "src/infra/connect/.env.example")
    assert not [name for name in example if "SIGN_TOKEN" in name]
    compose = yaml.safe_load(COMPOSE.read_text())["services"]["connect"]["environment"]
    assert not [name for name in compose if "SIGN_TOKEN" in name]


# ─── setup, end to end ────────────────────────────────────────────────────────


@pytest.fixture
def real_repo(tmp_path: Path) -> Path:
    import shutil

    root = tmp_path / "repo"
    shutil.copytree(
        REPO / "src", root / "src",
        ignore=shutil.ignore_patterns(".env", "node_modules", "__pycache__", "tests"),
    )  # fmt: skip
    (root / "tools").mkdir()
    shutil.copy(REPO / "tools" / "deployment.template.yaml", root / "tools")
    for name in ("VERSION", "ADDON_API"):
        shutil.copy(REPO / name, root / name)
    return root


def _setup(repo_root: Path, config_dir: Path, *flags: str) -> int:
    from lib import cli

    return cli.main(
        ["--repo-root", str(repo_root), "--config-dir", str(config_dir), "setup",
         "--app-host=https://papaia.example.com", *flags]
    )  # fmt: skip


def _volumes(monkeypatch, *names: str) -> None:
    monkeypatch.setattr(
        connect_keys, "_volume_names", lambda project, run: {f"{project}_{n}" for n in names}
    )


def _env(config_dir: Path) -> dict[str, str]:
    return common.parse_env_file(config_dir / "infra" / "connect" / ".env")


def test_setup_with_the_key_service_writes_profile_settings_and_certificate_request(
    real_repo, config_dir, monkeypatch, capsys
):
    from lib import pki

    _volumes(monkeypatch)
    assert _setup(real_repo, config_dir, "--enable-connect=true",
                  "--enable-connect-key-service=true") == 0  # fmt: skip
    profiles = common.parse_env_file(config_dir / ".env")["COMPOSE_PROFILES"].split(",")
    assert {"connect", "connect-keyservice"} <= set(profiles)
    env = _env(config_dir)
    assert env["CONNECT_KEY_PROVIDER"] == "openbao"
    assert env["CONNECT_OPENBAO_URL"] == "https://connect-keyservice:8200"
    assert env["CONNECT_OPENBAO_TOKEN_FILE"] == "/run/papaia/keys/registry.token"
    requests = {r.name: r for r in pki.collect(config_dir, real_repo)}
    assert requests["connect-keyservice"].uid == 100
    assert requests["connect-keyservice"].dns == ("connect-keyservice",)
    # repeated: the store of the first run is no "registry that ran with key files"
    _volumes(monkeypatch, "connect-db", "connect-keys", "connect-keyservice")
    assert _setup(real_repo, config_dir, "--enable-connect=true") == 0
    assert "connect-keyservice" in common.parse_env_file(config_dir / ".env")["COMPOSE_PROFILES"]
    capsys.readouterr()


def test_setup_refuses_a_registry_that_has_run_with_key_files_and_changes_nothing(
    real_repo, config_dir, monkeypatch, capsys
):
    _volumes(monkeypatch, "connect-db", "connect-keys")
    code = _setup(
        real_repo, config_dir, "--enable-connect=true", "--enable-connect-key-service=true"
    )
    assert code == 3
    err = capsys.readouterr().err
    assert "already run on this host with key files" in err and "Nothing was changed" in err
    assert not (config_dir / ".env").exists()


def test_setup_refuses_to_switch_the_key_service_off_while_its_store_exists(
    real_repo, config_dir, monkeypatch, capsys
):
    _volumes(monkeypatch)
    assert _setup(real_repo, config_dir, "--enable-connect=true",
                  "--enable-connect-key-service=true") == 0  # fmt: skip
    _volumes(monkeypatch, "connect-keyservice")
    assert _setup(real_repo, config_dir, "--enable-connect-key-service=false") == 3
    assert "holds the keys" in capsys.readouterr().err
    assert _setup(real_repo, config_dir, "--enable-connect=false") == 3
    assert "cannot be switched off" in capsys.readouterr().err
    assert "connect-keyservice" in common.parse_env_file(config_dir / ".env")["COMPOSE_PROFILES"]


def test_without_the_switch_nothing_of_the_key_service_exists(
    real_repo, config_dir, monkeypatch
):
    # The profile is off by default: no Docker question is asked, no setting differs.
    monkeypatch.setattr(
        connect_keys, "_volume_names", lambda *a: pytest.fail("Docker was asked")
    )
    assert _setup(real_repo, config_dir, "--enable-connect=true") == 0
    assert "connect-keyservice" not in common.parse_env_file(config_dir / ".env")[
        "COMPOSE_PROFILES"
    ]
    env = _env(config_dir)
    assert env["CONNECT_KEY_PROVIDER"] == "file" and env["CONNECT_OPENBAO_URL"] == ""
    assert not (config_dir / "overrides" / connect_keys.OVERRIDE).exists()
    assert connect_keys.generate_override(config_dir) is None


# ─── the image of the key service is on every list of the core's images ───────


def _listed_image() -> str:
    return _compose()["services"]["connect-keyservice"]["image"]


def test_the_image_is_on_the_list_the_bill_of_materials_and_the_checks_are_made_from(
    tmp_path,
):
    """`installation-images` is the list the bill of materials of an installation is generated
    from and the list `start`, `upgrade` and the add-on steps check: the image is on it while the
    profile is on (and is no image of an installation without it)."""
    from lib import images

    on = images.project_services(REPO, {"connect", "connect-keyservice"})
    off = images.project_services(REPO, {"connect"})
    assert on["connect-keyservice"] == _listed_image()
    assert "connect-keyservice" not in off
    # every service of the project, profile or not: what the mirror override rewrites
    assert images.project_services(REPO)["connect-keyservice"] == _listed_image()


def test_the_image_is_pinned_in_the_form_the_image_check_accepts():
    from lib import images

    ref = images.parse_ref(_listed_image())
    assert ref.digest and ref.repository == "openbao/openbao" and ref.tag == "2.7.4"


def test_a_mirror_serves_the_image_of_the_key_service_like_every_other_image(tmp_path):
    from lib import gen_override

    config = tmp_path / "config"
    config.mkdir()
    mirror = "registry.example.org/mirror/"
    gen_override.generate_image_mirror_override(config, REPO, mirror)
    doc = yaml.safe_load((config / "overrides" / gen_override.IMAGE_MIRROR_OVERRIDE).read_text())
    assert doc["services"]["connect-keyservice"]["image"] == mirror + _listed_image()


def test_a_bill_of_materials_without_the_image_refuses_it_and_one_with_it_does_not_complain():
    """`doctor image_signatures` and `start` refuse an image the bill does not list, without a
    network call: the bill of a release is made from the list above, so it lists the image."""
    from lib import images

    ref = _listed_image()
    parsed = images.parse_ref(ref)
    bom = {
        "signing_key": {"public_key": "x", "fingerprint": "sha256:" + "0" * 64},
        "repos": [{"name": "papaia", "role": "core", "images": []}],
    }
    problems = images.verify_images([ref], bom, registry=None)
    assert len(problems) == 1 and problems[0].unlisted
    bom["repos"][0]["images"].append(
        {"name": parsed.repository, "tag": parsed.tag, "digest": parsed.digest,
         "license": "MPL-2.0", "license_class": "W", "sbom_digest": "sha256:" + "1" * 64,
         "delivery": "customer-pulled"}
    )  # fmt: skip
    listed = images._listed_problem(images._bom_index(bom), parsed)
    assert listed is None
