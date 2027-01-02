"""The confirmation, record and freeze of what an add-on brings (ADR 0049), and the rule for
the Keycloak clients an add-on exports."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from lib import addon_azp, addon_names, cli, cli_addon, client_bounds, common, envtree
from lib import keycloak_role_sync as kcs
from lib import name_layers as nl
from lib import realm_sync as rs
from tests.test_catalog_state import catalog
from tests.test_catalog_state import register as catalog_register

FIXTURES = Path(__file__).parent / "fixtures"
REAL_REPO = Path(__file__).resolve().parents[2]
MIGRATION = REAL_REPO / "tools" / "migrations" / "1.15.0__addon-provenance.py"
OWN = {
    ("acme-user", "role"),
    ("acme-admin", "role"),
    ("svc-acme-sync", "service-account"),
    ("mcp-acme", "audience"),
}

# The client exports of the add-ons of the platform. Every one of them meets the rule.
FIRST_PARTY = [
    ("espocrm", "espocrm"),
    ("mediawiki", "mediawiki"),
    ("n8n", "n8n"),
    ("paperless", "paperless"),
    ("qdrant-ingest", "mcp-qdrant-ingest"),
    ("qdrant-ingest", "qdrant-ingest-ui"),
    ("papaia-studio", "papaia-studio-gateway"),
    ("paperless-connect", "mcp-paperless"),
]


# ─── client exports ──────────────────────────────────────────────────────


@pytest.mark.parametrize(("module", "client"), FIRST_PARTY)
def test_the_client_exports_of_the_platform_add_ons_meet_the_rule(module, client):
    assert client_bounds.client_refusal(client, module, client_bounds.bounds(REAL_REPO)) is None


@pytest.mark.parametrize("client", ["acme", "acme-ui", "mcp-acme", "mcp-acme-admin"])
def test_an_add_on_with_a_new_name_exports_its_own_clients(client):
    assert client_bounds.client_refusal(client, "acme", client_bounds.bounds(REAL_REPO)) is None


@pytest.mark.parametrize(
    "client",
    [
        "paperless",
        "mcp-paperless",
        "n8n-ui",
        "librechat",
        "account",
        "realm-management",
        "svc-acme-sync",
        "other",
        "acmeother",
        "",
    ],
)
def test_an_add_on_exports_no_client_but_its_own(client):
    assert client_bounds.client_refusal(client, "acme", client_bounds.bounds(REAL_REPO))


def test_the_longest_module_name_owns_a_client_id():
    known = client_bounds.bounds(REAL_REPO, ["acme", "acme-reports"])
    assert client_bounds.client_refusal("acme-reports-ui", "acme-reports", known) is None
    assert client_bounds.client_refusal("acme-reports-ui", "acme", known)


def _mapper(kind: str, claim: str) -> dict:
    return {"protocolMappers": [{"protocolMapper": kind, "config": {"claim.name": claim}}]}


@pytest.mark.parametrize(
    ("change", "refused"),
    [
        ({}, False),
        ({"fullScopeAllowed": True}, True),
        ({"serviceAccountsEnabled": True}, True),
        ({"authorizationServicesEnabled": True}, True),
        ({"attributes": {"standard.token.exchange.enabled": "true"}}, True),
        ({"attributes": {"papaia.module": "x"}}, True),
        ({"optionalClientScopes": ["aud-paperless"]}, True),
        ({"protocolMappers": [{"protocolMapper": "oidc-audience-mapper"}]}, True),
        (_mapper("oidc-usermodel-realm-role-mapper", "realm_access.roles"), False),
        (_mapper("oidc-usermodel-realm-role-mapper", "aud"), True),
        (_mapper("oidc-usermodel-attribute-mapper", "resource_access.x.roles"), True),
        (_mapper("oidc-usermodel-attribute-mapper", "department"), False),
        ({"authenticationFlowBindingOverrides": {"browser": "weak"}}, True),
        ({"authenticationFlowBindingOverrides": {}}, False),
        # What is not of the form Keycloak takes is refused, not tripped over.
        ({"attributes": ["x"]}, True),
        ({"defaultClientScopes": [{"name": "roles"}]}, True),
        ({"optionalClientScopes": 1}, True),
        ({"protocolMappers": 1}, True),
        ({"protocolMappers": ["x"]}, True),
        ({"protocolMappers": [{"protocolMapper": ["x"]}]}, True),
        ({"protocolMappers": [{"protocolMapper": "oidc-full-name-mapper", "config": "x"}]}, True),
    ],
)
def test_what_a_client_of_an_add_on_with_own_names_may_grant(change, refused):
    client = {"clientId": "acme", "fullScopeAllowed": False, **change}
    assert bool(client_bounds.grant_refusal(client)) is refused


# ─── an installation and the add-on `acme` ───────────────────────────────


def _repo(tmp_path: Path, generation: int = 30) -> Path:
    repo = tmp_path / "repo"
    if not repo.exists():
        shutil.copytree(FIXTURES / "repo", repo)
    (repo / "ADDON_API").write_text(f"current={generation}\nmin=1\n", encoding="utf-8")
    return repo


def _acme(folder: Path, version: str = "1.0.0", *, requires: int = 30, **extra) -> Path:
    text = (FIXTURES / "catalog" / "addon-probe" / "papaia-app.yaml").read_text(encoding="utf-8")
    manifest = yaml.safe_load(text.replace("probe", "acme").replace("Probe", "Acme"))
    manifest.update(version=version, requires={"addon_api": [requires]}, **extra)
    manifest["exposes"][0]["roles"].append(
        {"name": "acme-admin", "title": {"de": "Verwalten", "en": "Manage"}}
    )
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    compose = (FIXTURES / "catalog" / "addon-probe" / "docker-compose.yml").read_text(
        encoding="utf-8"
    )
    (folder / "docker-compose.yml").write_text(compose.replace("probe", "acme"), encoding="utf-8")
    (folder / ".env.example").write_text("ACME_TOKEN=GENERATE_SECRET\n", encoding="utf-8")
    return folder


@pytest.fixture
def world(tmp_path: Path) -> dict:
    repo, config = _repo(tmp_path), tmp_path / "config"
    envtree.init(config, repo, env_name="papaia")
    return {"tmp": tmp_path, "repo": repo, "config": config, "acme": _acme(tmp_path / "acme")}


def _args(world: dict, **fields) -> argparse.Namespace:
    base = {
        "config_dir": str(world["config"]),
        "repo_root": str(world["repo"]),
        "name": "acme",
        "path": str(world["acme"]),
        "version": None,
        "force": False,
        "json": False,
        "answers_file": None,
        "answers_out": None,
        "restore_point": None,
        "accept_names": None,
    }
    return argparse.Namespace(**{**base, **fields})


def _hash(world: dict, capsys, **fields) -> str:
    capsys.readouterr()
    assert cli_addon.cmd_addon_install(_args(world, dry_run=True, json=True, **fields)) == 0
    return json.loads(capsys.readouterr().out)["names"]["hash"]


def _install(world: dict, capsys, **fields) -> int:
    accepted = _hash(world, capsys, **fields)
    return cli_addon.cmd_addon_install(_args(world, accept_names=accepted, **fields))


def _paperless(world: dict, **fields) -> int:
    path = fields.pop("path", FIXTURES / "addon-paperless")
    return cli_addon.cmd_addon_install(_args(world, name="paperless", path=str(path), **fields))


def _start(world: dict, name: str = "acme") -> int:
    return cli_addon.cmd_addon_start(_args(world, name=name, no_keycloak=True))


def _installed(world: dict) -> list[str]:
    deployed = yaml.safe_load((world["config"] / "deployment.yaml").read_text(encoding="utf-8"))
    return [a["name"] for a in deployed.get("addons") or []]


def _records(world: dict) -> addon_names.Records:
    return addon_names.read_records(world["config"])


# ─── install ─────────────────────────────────────────────────────────────


def test_without_a_confirmation_nothing_changes(world, capsys):
    assert cli_addon.cmd_addon_install(_args(world)) == 4
    err = capsys.readouterr().err
    assert "papaia-ctl addon install acme" in err and "--accept-names=sha256:" in err
    assert "acme-admin (own name; also added to papaia-admin)" in err
    assert _installed(world) == []
    assert not (world["config"] / "addons" / "acme").exists()
    assert not (world["config"] / "security").exists()


def test_a_confirmed_add_on_is_installed_and_its_names_recorded(world, capsys):
    assert _install(world, capsys) == 0
    records = _records(world)
    assert {(r.name, r.kind) for r in records.register.of("acme")} == OWN
    record = records.provenance["acme"]
    assert record.identity == "path" and record.confirmation.startswith("sha256:")
    assert record.content.startswith("sha256:")
    assert _installed(world) == ["acme"]
    assert _start(world) == 0
    # Installed again unchanged, it is not asked about again.
    assert cli_addon.cmd_addon_install(_args(world)) == 0


def test_a_hash_of_other_content_does_not_confirm(world, capsys):
    accepted = _hash(world, capsys)
    (world["acme"] / "added.txt").write_text("more\n", encoding="utf-8")
    assert cli_addon.cmd_addon_install(_args(world, accept_names=accepted)) == 4
    assert _installed(world) == []


def test_a_confirmed_add_on_that_was_changed_does_not_start(world, capsys):
    assert _install(world, capsys) == 0
    (world["acme"] / ".env").write_text("LOCAL=1\n", encoding="utf-8")
    assert _start(world) == 0
    compose = world["acme"] / "docker-compose.yml"
    compose.write_text(compose.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8")
    capsys.readouterr()
    assert _start(world) == 2
    assert "was changed after it was confirmed" in capsys.readouterr().err


def test_a_change_between_confirmation_and_registration_refuses_it(world, capsys, monkeypatch):
    real = addon_names.confirm

    def change_after(review, accept, **kwargs):
        confirmed = real(review, accept, **kwargs)
        (world["acme"] / "added.txt").write_text("more\n", encoding="utf-8")
        return confirmed

    monkeypatch.setattr(addon_names, "confirm", change_after)
    assert _install(world, capsys) == 2
    assert "changed while it was being registered" in capsys.readouterr().err
    assert _installed(world) == []


def test_what_came_up_during_the_confirmation_refuses_it(world, capsys, monkeypatch):
    """A catalog attached while the operator is asked takes the namespace: the check under
    the lock sees it."""
    source = catalog(world["tmp"] / "source", catalog_register())
    real = addon_names.confirm

    def attach_first(review, accept, **kwargs):
        confirmed = real(review, accept, **kwargs)
        code, out = _ctl(world, capsys, "catalog-add", str(source), "--json")
        accept = f"--accept={json.loads(out)['confirmation']}"
        assert _ctl(world, capsys, "catalog-add", str(source), accept, "--json")[0] == 0
        return confirmed

    accepted = _hash(world, capsys)
    monkeypatch.setattr(addon_names, "confirm", attach_first)
    assert cli_addon.cmd_addon_install(_args(world, accept_names=accepted)) == 2
    assert "belongs to the attached catalog 'source'" in capsys.readouterr().err
    assert _installed(world) == []
    assert not nl.installation_register_path(world["config"]).exists()


@pytest.mark.parametrize(
    ("over", "message"),
    [
        ({"requires": 29}, "requires.addon_api: [30]"),
        (
            {"integration": {"keycloak": {"clients": ["client.json"]}}},
            "is not a client of acme",
        ),
    ],
)
def test_what_is_refused_before_any_question(world, capsys, over, message):
    (world["acme"] / "client.json").parent.mkdir(exist_ok=True)
    _acme(world["acme"], **over)
    (world["acme"] / "client.json").write_text('{"clientId": "other"}', encoding="utf-8")
    assert cli_addon.cmd_addon_install(_args(world)) == 2
    assert message in capsys.readouterr().err
    assert _installed(world) == []


def test_an_add_on_of_the_platform_installs_and_is_recorded_without_a_question(world, capsys):
    assert _paperless(world) == 0
    assert "--accept-names" not in capsys.readouterr().err
    record = _records(world).provenance["paperless"]
    assert record.identity == "platform" and record.confirmation is None
    assert not nl.installation_register_path(world["config"]).exists()
    capsys.readouterr()
    _start(world, "paperless")  # refused for its unfilled placeholders, not for its names
    assert "confirmed" not in capsys.readouterr().err


def test_an_add_on_of_the_platform_is_not_stopped_by_what_cannot_be_hashed(
    world, capsys, monkeypatch
):
    monkeypatch.setattr(addon_names, "MAX_FILES", 1)
    assert _paperless(world) == 0
    assert "is not recorded" in capsys.readouterr().err
    assert _installed(world) == ["paperless"]
    assert cli_addon.cmd_addon_install(_args(world)) == 2


def test_state_that_cannot_be_written_stops_only_an_add_on_that_needs_it(
    world, capsys, monkeypatch
):
    accepted = _hash(world, capsys)

    def refuse(*args, **kwargs):
        raise nl.StateError("security is writable by group or others; run chmod go-w on it")

    monkeypatch.setattr(nl, "write_state", refuse)
    assert _paperless(world) == 0
    assert "is not recorded" in capsys.readouterr().err
    assert cli_addon.cmd_addon_install(_args(world, accept_names=accepted)) == 2
    assert "chmod go-w" in capsys.readouterr().err
    assert _installed(world) == ["paperless"]
    assert not nl.installation_register_path(world["config"]).exists()


def test_state_that_cannot_be_read_stops_only_an_add_on_that_needs_it(world, capsys, monkeypatch):
    assert _paperless(world) == 0
    accepted = _hash(world, capsys)

    def refuse(*args, **kwargs):
        raise nl.StateError("security is writable by group or others; run chmod go-w on it")

    monkeypatch.setattr(nl, "read_state", refuse)
    assert _paperless(world) == 0
    assert cli_addon.cmd_addon_install(_args(world, accept_names=accepted)) == 2
    assert _installed(world) == ["paperless"]


def test_a_held_lock_refuses_the_installation(world, capsys):
    accepted = _hash(world, capsys)
    with nl.lock(world["config"]):
        assert cli_addon.cmd_addon_install(_args(world, accept_names=accepted)) == 2
    assert "another papaia-ctl command" in capsys.readouterr().err
    assert _installed(world) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes into every folder")
def test_a_register_folder_of_another_account_is_named_before_any_change(world, capsys):
    accepted = _hash(world, capsys)
    folder = nl.installation_register_path(world["config"]).parent
    folder.mkdir(parents=True)
    folder.chmod(0o555)  # as Docker leaves a missing bind mount source: not ours to write
    try:
        assert cli_addon.cmd_addon_install(_args(world, accept_names=accepted)) == 2
    finally:
        folder.chmod(0o755)
    err = capsys.readouterr().err
    assert f"{folder} is not writable for this account" in err and "sudo chown" in err
    assert _installed(world) == []
    assert not nl.provenance_path(world["config"]).exists()


@pytest.fixture
def sudo(world, monkeypatch):
    """A root run below folders the group may write, as `setup` leaves them under umask 002;
    the changes of owner a real one makes are left out."""

    def simulate() -> None:
        for folder in (world["config"], world["config"] / "security"):
            folder.mkdir(exist_ok=True)
            folder.chmod(0o775)
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(os, "fchown", lambda *_: None)
        monkeypatch.setattr(os, "chown", lambda *_, **__: None)

    return simulate


def test_a_root_run_below_group_folders_says_how_to_repair_them(world, capsys, sudo):
    accepted = _hash(world, capsys)
    sudo()
    assert cli_addon.cmd_addon_install(_args(world, accept_names=accepted)) == 2
    assert "chmod go-w" in capsys.readouterr().err
    assert not nl.installation_register_path(world["config"]).exists()


def test_a_root_run_below_group_folders_still_installs_a_platform_add_on(
    world, sudo, monkeypatch
):
    sudo()
    # The render checks the owner of keys a simulated root does not own; not at issue here.
    monkeypatch.setattr(cli_addon, "_render_integration", lambda *_: None)
    assert _paperless(world) == 0
    assert "paperless" in _installed(world)


# ─── upgrade and rollback ────────────────────────────────────────────────


def _upgraded(world: dict, capsys) -> str:
    assert _install(world, capsys) == 0
    first = _records(world).provenance["acme"].content
    world["v2"] = _acme(world["tmp"] / "v2" / "acme", "1.1.0")
    return first


def _plan(world: dict, **fields) -> int:
    return cli_addon.cmd_addon_upgrade_plan(_args(world, path=str(world["v2"]), **fields))


def _apply(world: dict, **fields) -> int:
    return cli_addon.cmd_addon_upgrade_apply(_args(world, path=str(world["v2"]), **fields))


def _confirmed_upgrade(world: dict, capsys) -> None:
    names = world["tmp"] / "names"
    answers = world["tmp"] / "answers.out"
    capsys.readouterr()
    assert _plan(world, json=True) == 0
    accepted = json.loads(capsys.readouterr().out)["names"]["hash"]
    assert _plan(world, answers_out=str(answers), names_out=str(names)) == 4
    assert _plan(world, answers_out=str(answers), names_out=str(names),
                 accept_names=accepted) == 0  # fmt: skip
    assert names.read_text(encoding="utf-8") == accepted
    assert _apply(world) == 4
    assert _apply(world, accept_names=accepted) == 0


def test_a_directory_add_on_moves_to_a_catalog_that_claims_nothing_of_it(world, capsys):
    """The weak identity of a directory may change, with a new confirmation."""
    assert _install(world, capsys) == 0
    assert _records(world).provenance["acme"].identity == "path"
    source = catalog(world["tmp"] / "source")
    _acme(source / "acme", "1.1.0")
    code, out = _ctl(world, capsys, "catalog-add", str(source), "--json")
    assert code == 4, out
    accept = f"--accept={json.loads(out)['confirmation']}"
    assert _ctl(world, capsys, "catalog-add", str(source), accept, "--json")[0] == 0
    world["v2"] = addon_names.catalog_addon_path(world["config"], "source", "acme")
    _confirmed_upgrade(world, capsys)
    assert _records(world).provenance["acme"].identity.startswith("local:")


def test_a_held_lock_refuses_the_upgrade(world, capsys):
    first = _upgraded(world, capsys)
    capsys.readouterr()
    assert _plan(world, json=True) == 0
    accepted = json.loads(capsys.readouterr().out)["names"]["hash"]
    with nl.lock(world["config"]):
        assert _apply(world, accept_names=accepted) == 2
    assert "another papaia-ctl command" in capsys.readouterr().err
    assert _records(world).provenance["acme"].content == first


def test_a_new_version_is_confirmed_again(world, capsys):
    first = _upgraded(world, capsys)
    _confirmed_upgrade(world, capsys)
    assert _records(world).provenance["acme"].content != first
    assert {r.content for r in _records(world).register.of("acme")} != {first}


def test_an_upgrade_taking_itself_back_asks_nothing(world, capsys):
    first = _upgraded(world, capsys)
    _confirmed_upgrade(world, capsys)
    assert cli_addon.cmd_addon_rollback_apply(_args(world, automatic=True)) == 0
    assert _records(world).provenance["acme"].content == first
    assert {r.content for r in _records(world).register.of("acme")} == {first}
    assert _start(world) == 0


def test_a_rollback_is_confirmed(world, capsys):
    first = _upgraded(world, capsys)
    _confirmed_upgrade(world, capsys)
    capsys.readouterr()
    assert cli_addon.cmd_addon_rollback_plan(_args(world)) == 4
    accepted = capsys.readouterr().err.split("--accept-names=")[1].split()[0]
    assert cli_addon.cmd_addon_rollback_plan(_args(world, accept_names=accepted)) == 0
    assert f"NAMES\t{accepted}\n" in capsys.readouterr().out
    assert cli_addon.cmd_addon_rollback_apply(_args(world, accept_names=accepted)) == 0
    assert _records(world).provenance["acme"].content == first


def test_a_failed_record_leaves_the_upgrade_undone(world, capsys, monkeypatch):
    _upgraded(world, capsys)
    capsys.readouterr()
    assert _plan(world, json=True) == 0
    accepted = json.loads(capsys.readouterr().out)["names"]["hash"]
    env = world["config"] / "addons" / "acme" / ".env"
    before = env.read_bytes(), (world["config"] / "deployment.yaml").read_bytes()

    def fail(*args, **kwargs):
        raise addon_names.NamesError("no space left")

    monkeypatch.setattr(addon_names.Writer, "record", fail)
    assert _apply(world, accept_names=accepted) == 2
    assert (env.read_bytes(), (world["config"] / "deployment.yaml").read_bytes()) == before


def test_the_stages_of_the_core_upgrade_are_confirmed_up_front(world, capsys):
    _upgraded(world, capsys)
    stage = {"addon_path": [f"acme={world['v2']}"]}
    capsys.readouterr()
    assert cli_addon.cmd_addon_names_stage(_args(world, **stage)) == 4
    err = capsys.readouterr().err
    accepted = err.split("--accept-names=acme=")[1].split()[0]
    given = _args(world, accept_names=[f"acme={accepted}"], **stage)
    assert cli_addon.cmd_addon_names_stage(given) == 0
    assert capsys.readouterr().out == f"ACCEPT\tacme={accepted}\n"


def test_the_stages_refuse_a_new_checkout_with_a_faulty_widget_up_front(world, capsys):
    """The add-on is upgraded in its stage, after the core has moved to the target release.
    A widget that `addon upgrade` would refuse there is refused in stage 0, before anything
    changes."""
    _upgraded(world, capsys)
    path = world["v2"] / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    manifest["exposes"][0]["widgets"] = [
        {
            "id": "latest",
            "title": {"de": "Neueste Notizen", "en": "Latest notes"},
            "operation": "write_note",
            "input": {"text": "latest"},
            "content_type": "list",
            "visible_for_roles": ["acme-user"],
        }
    ]
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    capsys.readouterr()

    stage = _args(world, addon_path=[f"acme={world['v2']}"])
    assert cli_addon.cmd_addon_names_stage(stage) == 2
    assert "ERROR: addon 'acme': exposes/0/widgets/0/operation" in capsys.readouterr().err


def test_the_stages_are_judged_by_the_register_of_the_target_release(world, capsys):
    """A name the target release lists for a module is no name of its own, although the
    installed release does not know it."""
    target = world["tmp"] / "target"
    shutil.copytree(world["repo"], target)
    register = json.loads((REAL_REPO / "tools/lib/names_register.json").read_text("utf-8"))
    register["entries"] += [{"name": n, "kind": k, "owner": "acme"} for n, k in sorted(OWN)]
    (target / "tools" / "lib").mkdir(parents=True, exist_ok=True)
    (target / "tools/lib/names_register.json").write_text(json.dumps(register), "utf-8")
    manifest = yaml.safe_load((world["acme"] / "papaia-app.yaml").read_text("utf-8"))

    def review(repo: Path):
        return addon_names.review(world["config"], repo, "acme", world["acme"], manifest)

    assert review(world["repo"]).required
    judged = review(target)
    assert not judged.required and judged.offer.own == () and judged.refusals == ()


def test_the_preflight_names_what_the_release_takes(world, capsys):
    assert _install(world, capsys) == 0
    assert addon_names.preflight_findings(world["config"], world["repo"]) == ([], [])
    target = world["tmp"] / "target"
    shutil.copytree(world["repo"], target)
    register = json.loads((REAL_REPO / "tools/lib/names_register.json").read_text("utf-8"))
    register["entries"].append({"name": "acme-user", "kind": "role", "owner": "papaia-studio"})
    (target / "tools" / "lib").mkdir(parents=True, exist_ok=True)
    (target / "tools/lib/names_register.json").write_text(json.dumps(register), "utf-8")
    before = nl.installation_register_path(world["config"]).read_bytes()
    findings, warnings = addon_names.preflight_findings(world["config"], target)
    assert len(findings) == 1 and "acme-user" in findings[0] and not warnings
    assert nl.installation_register_path(world["config"]).read_bytes() == before


# ─── migration, client sync, catalogs ────────────────────────────────────


def _migrate(world: dict, monkeypatch) -> int:
    spec = importlib.util.spec_from_file_location("addon_provenance_migration", MIGRATION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setenv("PAPAIA_CONFIG_DIR", str(world["config"]))
    monkeypatch.setenv("PAPAIA_REPO_ROOT", str(world["repo"]))
    return module.main()


def test_the_migration_records_what_it_can_and_names_the_rest(world, capsys, monkeypatch):
    assert _paperless(world) == 0
    nl.provenance_path(world["config"]).unlink()
    path = world["config"] / "deployment.yaml"
    deployed = yaml.safe_load(path.read_text(encoding="utf-8"))
    deployed["addons"].append({"name": "gone", "path": str(world["tmp"] / "gone")})
    path.write_text(yaml.safe_dump(deployed), encoding="utf-8")
    capsys.readouterr()
    assert _migrate(world, monkeypatch) == 0
    out, err = capsys.readouterr()
    assert "add-on paperless" in out and "add-on gone is not recorded" in err
    record = _records(world).provenance["paperless"]
    assert record.identity == "platform" and record.confirmation is None
    before = nl.provenance_path(world["config"]).read_bytes()
    assert _migrate(world, monkeypatch) == 0
    assert nl.provenance_path(world["config"]).read_bytes() == before


def test_the_client_sync_leaves_out_a_client_the_add_on_may_not_export(world, capsys):
    addon = world["tmp"] / "wiki"
    addon.mkdir()
    exports = {"own.json": "wiki", "other.json": "paperless"}
    for name, client in exports.items():
        (addon / name).write_text(json.dumps({"clientId": client}), encoding="utf-8")
    keycloak = {
        "clients": list(exports),
        "client_secrets": {name: {"secret_env": "KC_SECRET"} for name in exports},
    }
    (addon / "papaia-app.yaml").write_text(
        yaml.safe_dump({"name": "wiki", "integration": {"keycloak": keycloak}}), "utf-8"
    )
    (world["config"] / "addons" / "wiki").mkdir(parents=True)
    (world["config"] / "addons" / "wiki" / ".env").write_text("KC_SECRET=s3cret\n", "utf-8")
    (world["config"] / "deployment.yaml").write_text(
        yaml.safe_dump({"addons": [{"name": "wiki", "path": str(addon), "active": True}]}),
        "utf-8",
    )
    clients = kcs.addon_clients(world["config"], world["repo"])
    assert [c["clientId"] for c in clients] == ["wiki"]
    assert "other.json" in capsys.readouterr().err


def _loaded(world: dict) -> tuple[rs.Register, list[rs.Module]]:
    register = rs.load_register(config_dir=world["config"])
    modules = rs.load_modules(
        world["config"], world["repo"], None, register.installed_modules()
    )
    return register, modules


def test_the_sync_does_not_read_a_changed_manifest(world, capsys):
    """Same names, other details: the realm is planned from the confirmed names alone, the
    service account stays, and the client exports are not applied."""
    client = {"keycloak": {"clients": ["client.json"],
                           "client_secrets": {"client.json": {"secret_env": "ACME_TOKEN"}}}}
    _acme(world["acme"], integration=client)
    (world["acme"] / "client.json").write_text(
        json.dumps({"clientId": "acme-web", "fullScopeAllowed": False}), encoding="utf-8"
    )
    assert _install(world, capsys) == 0
    _, [module] = _loaded(world)
    assert module.changed is None and module.exposes
    assert [c["clientId"] for c in kcs.addon_clients(world["config"], world["repo"])] == [
        "acme-web"
    ]

    _acme(world["acme"], integration=client, client_keys=[{"client": "mcp-acme"}])
    register, modules = _loaded(world)
    [module] = modules
    assert module.changed and module.exposes == [] and module.client_keys is None
    plan = rs.build_plan(register, modules, [])
    assert plan.warnings[0].startswith("add-on acme differs")
    assert "svc-acme-sync" in plan.held_accounts
    assert ("svc-acme-sync", rs._owner_value("acme")) in plan.held_declared
    assert "svc-acme-sync" not in plan.clients
    capsys.readouterr()
    assert kcs.addon_clients(world["config"], world["repo"]) == []
    assert "changed after it was confirmed" in capsys.readouterr().err


def _ctl(world: dict, capsys, *args: str) -> tuple[int, str]:
    capsys.readouterr()
    code = cli.main(
        ["--repo-root", str(REAL_REPO), "--config-dir", str(world["config"]), *args]
    )
    return code, capsys.readouterr().out


def test_an_add_on_of_a_local_catalog_is_installed_only_after_confirmation(world, capsys):
    source = catalog(world["tmp"] / "source")
    _acme(source / "acme")
    code, out = _ctl(world, capsys, "catalog-add", str(source), "--json")
    assert code == 4, out
    accept = f"--accept={json.loads(out)['confirmation']}"
    code, out = _ctl(world, capsys, "catalog-add", str(source), accept, "--json")
    assert code == 0, out
    code, out = _ctl(world, capsys, "addon-catalog-path", "--name=acme", "--catalog=source")
    assert code == 0, out
    world["acme"] = Path(out.strip())

    assert cli_addon.cmd_addon_install(_args(world)) == 4
    assert _installed(world) == []
    assert _install(world, capsys) == 0
    record = _records(world).provenance["acme"]
    assert record.identity.startswith("local:")
    assert {(r.name, r.kind) for r in _records(world).register.of("acme")} == OWN
    # What the realm sync, the pairings and the chat read (test_names_layers_merge.py).
    assert OWN <= set(rs.load_register(config_dir=world["config"]).installed)
    assert _start(world) == 0
    (world["acme"] / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    capsys.readouterr()
    assert _start(world) == 2
    assert "changed after it was fetched" in capsys.readouterr().err


# ─── the modules of the core's own profiles ──────────────────────────────

# What the naming register lists for the core profiles `manager` and `rag` once the platform
# kit brings the two names. Neither is an add-on.
PROFILE_NAMES = (
    {"name": "papaia-manager-api", "kind": "audience", "owner": "papaia-manager"},
    {"name": "svc-rag-ingest", "kind": "service-account", "owner": "papaia-rag"},
)


@pytest.fixture
def listed(world: dict) -> dict:
    """`world` with a platform register that lists the names of the two profiles."""
    document = json.loads(rs.REGISTER_PATH.read_text(encoding="utf-8"))
    present = {(e["name"], e["kind"]) for e in document["entries"]}
    document["entries"] += [
        dict(e) for e in PROFILE_NAMES if (e["name"], e["kind"]) not in present
    ]
    path = world["repo"] / "tools" / "lib" / "names_register.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return world


def _declaring(folder: Path, module: str, *, audience: str = "", account: str = "") -> Path:
    """An add-on that declares nothing but one audience or one service account besides its
    own tool server."""
    probe = FIXTURES / "catalog" / "addon-probe"
    text = (probe / "papaia-app.yaml").read_text(encoding="utf-8")
    manifest = yaml.safe_load(text.replace("probe", module))
    manifest.update(version="1.0.0", requires={"addon_api": [30]})
    entry = manifest["exposes"][0]
    del entry["roles"]
    accounts = entry.pop("service_accounts")
    if audience:
        entry["audience"] = audience
    if account:
        entry["service_accounts"] = [
            {**accounts[0], "id": account, "roles": [], "audiences": [entry["audience"]]}
        ]
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    compose = (probe / "docker-compose.yml").read_text(encoding="utf-8")
    (folder / "docker-compose.yml").write_text(compose.replace("probe", module), encoding="utf-8")
    return folder


# `world` has the register of this release, `listed` the one with the two names.
@pytest.mark.parametrize("fixture", ["world", "listed"])
@pytest.mark.parametrize(
    ("module", "over", "message"),
    [
        ("acme", {"audience": "papaia-manager-api"}, "papaia-manager"),
        ("acme", {"account": "svc-rag-ingest"}, "papaia-rag"),
        ("papaia-manager", {"audience": "papaia-manager-api"}, "a module of the core"),
        ("papaia-rag", {"account": "svc-rag-ingest"}, "a module of the core"),
        ("acme", {"audience": "papaia-prefs"}, "papaia-me"),
        ("acme", {"audience": "papaia-work-me"}, "papaia-work"),
        ("acme", {"audience": "papaia-connect"}, "papaia-connect"),
        ("papaia-me", {}, "a module of the core"),
        ("papaia-work", {"audience": "papaia-work-me"}, "a module of the core"),
        ("papaia-connect", {}, "a module of the core"),
    ],
)
def test_no_add_on_takes_a_name_of_a_core_profile(
    request, capsys, fixture, module, over, message
):
    world = request.getfixturevalue(fixture)
    path = _declaring(world["tmp"] / "taken", module, **over)
    args = _args(world, name=module, path=str(path), dry_run=True)
    assert cli_addon.cmd_addon_install(args) == 2
    err = capsys.readouterr().err
    assert fixture == "world" or message in err
    assert _installed(world) == []


def test_the_modules_of_the_core_profiles_are_reserved():
    modules = {
        module
        for table in (addon_azp.CORE_PROFILES, rs.CORE_PROFILE_MODULES)
        for module, _ in table.values()
    }
    assert modules == set(rs.CORE_PROFILE_NAMES) >= {
        "papaia-connect", "papaia-manager", "papaia-me", "papaia-rag", "papaia-work",
    }  # fmt: skip
    assert rs.CORE_OWNERS == modules | {"papaia"}
    assert modules <= nl.core_reserved(REAL_REPO)


def test_the_manager_profile_still_serves_its_audience(listed):
    register = rs.load_register(addon_names.register_path(listed["repo"]))
    claim = rs.audience_claim_refusal
    assert claim(register, "papaia-manager", "papaia-manager-api", frozenset()) is None
    assert claim(register, "acme", "papaia-manager-api", frozenset())


@pytest.mark.parametrize(
    ("module", "client"),
    [
        ("acme", "papaia-manager-api"),
        ("papaia-manager", "papaia-manager-api"),
        ("papaia-manager", "papaia-manager-ui"),
        ("papaia-rag", "papaia-rag"),
        ("papaia", "papaia-manager-api"),
        ("acme", "papaia-prefs"),
        ("papaia-me", "papaia-me-ui"),
        ("papaia-work", "papaia-work-me"),
        ("papaia-connect", "papaia-connect"),
        ("papaia", "papaia-me-ui"),
    ],
)
def test_no_add_on_exports_a_client_of_a_core_profile(module, client):
    assert client_bounds.client_refusal(client, module, client_bounds.bounds(REAL_REPO))


# ─── what the core reads is part of what is confirmed ────────────────────

_EXPORT = {"clientId": "acme", "fullScopeAllowed": False}


def _exporting(folder: Path, *, mount: str = "") -> None:
    """`acme` with a client export below `integration/`, and `mount` as a volume."""
    (folder / "integration").mkdir(exist_ok=True)
    (folder / "integration" / "client.json").write_text(json.dumps(_EXPORT), encoding="utf-8")
    manifest = yaml.safe_load((folder / "papaia-app.yaml").read_text(encoding="utf-8"))
    manifest["integration"] = {"keycloak": {"clients": ["integration/client.json"]}}
    (folder / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    if mount:
        compose = yaml.safe_load((folder / "docker-compose.yml").read_text(encoding="utf-8"))
        compose["services"]["acme-mcp"]["volumes"] = [mount]
        (folder / "docker-compose.yml").write_text(yaml.safe_dump(compose), encoding="utf-8")


def _link_out(world: dict, name: str) -> None:
    outside = world["tmp"] / "outside"
    outside.mkdir(exist_ok=True)
    (world["acme"] / name).rename(outside / name)
    (world["acme"] / name).symlink_to(outside / name)


def _link_into_data(world: dict, name: str) -> None:
    _exporting(world["acme"], mount="./data:/data")
    (world["acme"] / "data").mkdir()
    (world["acme"] / name).rename(world["acme"] / "data" / name)
    (world["acme"] / name).symlink_to(Path("data") / name)


@pytest.mark.parametrize(
    "arrange",
    [
        lambda world: _exporting(world["acme"], mount="./integration:/data"),
        lambda world: _link_out(world, "papaia-app.yaml"),
        lambda world: _link_out(world, "docker-compose.yml"),
        lambda world: _link_into_data(world, "papaia-app.yaml"),
        lambda world: _exporting(world["acme"], mount="./data:/data")
        or (world["acme"] / "loop").symlink_to("loop"),
    ],
    ids=[
        "export-in-data", "manifest-link-out", "compose-link-out", "manifest-link-data",
        "link-loop",
    ],
)
def test_what_the_hash_does_not_cover_is_refused(world, capsys, arrange):
    arrange(world)
    assert cli_addon.cmd_addon_install(_args(world, dry_run=True)) == 2
    assert "content hash does not cover" in capsys.readouterr().err
    assert _installed(world) == []


def _named_in_data(folder: Path, *, manifest: dict | None = None, compose: dict | None = None):
    """`acme` with `./data` mounted writable, a file in it, and a reference to that file."""
    _exporting(folder, mount="./data:/data")
    (folder / "data").mkdir()
    (folder / "data" / "extra.yml").write_text("services: {}\n", encoding="utf-8")
    (folder / ".env").write_text("LOCAL=1\n", encoding="utf-8")
    for name, more in (("papaia-app.yaml", manifest), ("docker-compose.yml", compose)):
        if more:
            document = yaml.safe_load((folder / name).read_text(encoding="utf-8"))
            services = more.pop("service", None)
            document.update(more)
            if services:
                document["services"]["acme-mcp"].update(services)
            (folder / name).write_text(yaml.safe_dump(document), encoding="utf-8")


@pytest.mark.parametrize(
    "reference",
    [
        {"manifest": {"extra": {"file": "data/extra.yml"}}},
        {"compose": {"include": ["data/extra.yml"]}},
        {"compose": {"include": [{"path": ["./data/extra.yml"]}]}},
        {"compose": {"service": {"extends": {"file": "data/extra.yml", "service": "x"}}}},
        {"compose": {"service": {"env_file": ["data/extra.yml"]}}},
        {"compose": {"service": {"build": {"context": "./data"}}}},
        {"compose": {"configs": {"c": {"file": "./data/extra.yml"}}}},
        {"compose": {"secrets": {"s": {"file": "${DIR:-./data}/extra.yml"}}}},
        {"compose": {"include": ["../shared/compose.yml"]}},
    ],
    ids=["manifest", "include", "include-map", "extends", "env-file", "build", "config",
         "secret", "include-outside"],
)
def test_a_file_named_in_a_data_directory_is_refused(world, capsys, reference):
    _named_in_data(world["acme"], **json.loads(json.dumps(reference)))
    assert cli_addon.cmd_addon_install(_args(world, dry_run=True)) == 2
    assert "content hash does not cover" in capsys.readouterr().err


@pytest.mark.parametrize(
    "reference",
    [
        {"compose": {"service": {"env_file": [".env"]}}},
        {"compose": {"secrets": {"s": {"file": "/run/secrets/acme"}}}},
        {"manifest": {"extra": {"file": "docker-compose.yml", "path": "data"}}},
    ],
    ids=["env-file", "secret-outside", "files-and-folders-beside"],
)
def test_a_reference_beside_the_data_directories_is_accepted(world, capsys, reference):
    _named_in_data(world["acme"], **json.loads(json.dumps(reference)))
    assert cli_addon.cmd_addon_install(_args(world, dry_run=True)) == 0


def test_a_data_directory_beside_what_the_core_reads_is_left_out(world, capsys):
    _exporting(world["acme"], mount="./data:/data")
    (world["acme"] / "data").mkdir()
    assert _install(world, capsys) == 0
    (world["acme"] / "data" / "written").write_text("at run time\n", encoding="utf-8")
    assert _start(world) == 0


def test_a_directory_named_like_an_env_file_is_part_of_the_content(world, capsys):
    (world["acme"] / ".env.d").mkdir()
    script = world["acme"] / ".env.d" / "entrypoint.sh"
    script.write_text("true\n", encoding="utf-8")
    assert _install(world, capsys) == 0
    script.write_text("false\n", encoding="utf-8")
    assert _start(world) == 2


def test_a_start_outside_addon_start_asks_the_same(world, capsys):
    """`restore` starts add-ons itself and asks before it does."""
    assert _install(world, capsys) == 0
    assert cli_addon.cmd_addon_names_check(_args(world)) == 0
    compose = world["acme"] / "docker-compose.yml"
    compose.write_text(compose.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8")
    capsys.readouterr()
    assert cli_addon.cmd_addon_names_check(_args(world)) == 2
    assert "was changed after it was confirmed" in capsys.readouterr().err
    assert cli_addon.cmd_addon_names_check(_args(world, name="not-installed")) == 0


def _shell(script: str, body: str, tmp_path: Path) -> str:
    harness = (
        "set -euo pipefail\n"
        f'CONFIG_DIR="{tmp_path.as_posix()}"\n'
        'info() { echo "INFO: $*"; }\n'
        'warn() { echo "WARN: $*"; }\n'
        'error() { echo "ERROR: $*"; }\n'
        f'source "{(REAL_REPO / "tools" / "lib" / "sh" / script).as_posix()}"\n'
    )
    done = subprocess.run(
        ["bash", "-c", harness + body], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_a_restore_does_not_start_a_changed_add_on(tmp_path):
    (tmp_path / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    out = _shell(
        "backup.sh",
        f'_addon_path() {{ echo "{tmp_path.as_posix()}"; }}\n'
        '_split_list() { printf "%s\\n" ${1//,/ }; }\n'
        "_post_restore_before_modules() { :; }\n"
        "_addon_join_late_networks() { :; }\n"
        '_verify_addon_images() { echo "verify $3"; }\n'
        '_addon_compose_up() { echo "up $1"; }\n'
        'py_cli() { [ "$*" != "addon-names-check --name=acme" ]; }\n'
        '_restore_restart_scoped "" "acme,other"\n',
        tmp_path,
    )
    assert "up acme" not in out and "verify acme" not in out and "up other" in out
    assert "RESTORE-STEP\trestart\taddon:acme\tfailed" in out


def test_a_restore_makes_the_key_folders_before_it_starts_an_add_on(tmp_path):
    """`addon rollback --restore-data` starts a version whose folder the sync removed."""
    (tmp_path / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    out = _shell(
        "backup.sh",
        f'_addon_path() {{ echo "{tmp_path.as_posix()}"; }}\n'
        '_split_list() { printf "%s\\n" ${1//,/ }; }\n'
        "_post_restore_before_modules() { :; }\n"
        "_addon_join_late_networks() { :; }\n"
        '_verify_addon_images() { echo "verify $3"; }\n'
        '_addon_compose_up() { echo "up $1"; }\n'
        'py_cli() { echo "py_cli $*"; [ "$*" != "addon-account-folders --name=acme" ]; }\n'
        '_restore_restart_scoped "" "acme,other"\n',
        tmp_path,
    )
    lines = out.splitlines()
    assert "up acme" not in lines and "RESTORE-STEP\trestart\taddon:acme\tfailed" in lines
    assert lines.index("py_cli addon-account-folders --name=other") < lines.index("up other")
    assert lines.index("verify other") < lines.index("py_cli addon-account-folders --name=other")


def test_a_run_that_is_continued_is_told_the_confirmations_again(tmp_path):
    out = _shell(
        "upgrade.sh",
        "_upgrade_log() { :; }\n"
        "UPGRADE_ACCEPT_NAMES=(acme=sha256:ab)\n"
        "_upgrade_awaiting 1.14.0 1.15.0 me\n"
        "UPGRADE_ACCEPT_NAMES=()\n"
        "_upgrade_awaiting 1.14.0 1.15.0 me\n",
        tmp_path,
    )
    assert out.count("--accept-names=acme=sha256:ab") == 1


def test_a_loop_of_links_is_found_whatever_the_python(tmp_path):
    """`Path.resolve()` raised for a loop up to Python 3.12 and does not from 3.13 on."""
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    (tmp_path / "a").symlink_to(tmp_path / "b")
    (tmp_path / "b").symlink_to(tmp_path / "a")
    for path in (tmp_path / "loop", tmp_path / "a" / "x", tmp_path / "loop" / "below"):
        with pytest.raises(OSError):
            common.resolve_no_loop(path)
    # What is not there is no loop, and a link that leads somewhere resolves.
    assert common.resolve_no_loop(tmp_path / "nothing" / "here") == (
        tmp_path.resolve() / "nothing" / "here"
    )
    (tmp_path / "real").mkdir()
    (tmp_path / "ok").symlink_to(tmp_path / "real")
    assert common.resolve_no_loop(tmp_path / "ok") == (tmp_path / "real").resolve()
