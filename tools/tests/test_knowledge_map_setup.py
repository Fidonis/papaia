"""The `knowledge-map` choice in `papaia-ctl setup`: the profile toggle, its sticky
default, and that switching it on through `setup` leaves a module that can start --
its secrets generated and its map rendered -- on an installation that was set up
before the module existed."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from lib import cli, common, defaults, envtree, render_core, resolve

REAL_REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def real_repo(tmp_path: Path) -> Path:
    """A copy of the real checkout's src/: the synthetic fixture repo has no knowledge
    map, and the switch-on renders one."""
    root = tmp_path / "repo"
    shutil.copytree(
        REAL_REPO / "src",
        root / "src",
        ignore=shutil.ignore_patterns(".env", "node_modules", "__pycache__", "tests"),
    )
    (root / "tools").mkdir()
    shutil.copy(REAL_REPO / "tools" / "deployment.template.yaml", root / "tools")
    for name in ("VERSION", "ADDON_API"):
        shutil.copy(REAL_REPO / name, root / name)
    return root


def _args(repo_root, **kwargs) -> resolve.SetupArgs:
    kwargs.setdefault("non_interactive", True)
    return resolve.SetupArgs(config_dir=repo_root, **kwargs)


def _tree(repo_root) -> dict:
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["PAPAIA_HOST"] = "https://papaia.example.com"
    return tree


def test_enabling_adds_the_profile_once_and_keeps_the_others(repo_root):
    tree = _tree(repo_root)
    tree[""]["COMPOSE_PROFILES"] = "keycloak,librechat,rag"

    tree = resolve.resolve_knowledge_map(tree, _args(repo_root, enable_knowledge_map=True))
    tree = resolve.resolve_knowledge_map(tree, _args(repo_root, enable_knowledge_map=True))

    assert tree[""]["COMPOSE_PROFILES"] == "keycloak,librechat,rag,knowledge-map"


def test_disabling_removes_only_the_profile(repo_root):
    tree = _tree(repo_root)
    tree[""]["COMPOSE_PROFILES"] = "keycloak,knowledge-map,librechat"

    tree = resolve.resolve_knowledge_map(tree, _args(repo_root, enable_knowledge_map=False))

    assert tree[""]["COMPOSE_PROFILES"] == "keycloak,librechat"


@pytest.mark.parametrize("profiles", ["keycloak,librechat", "keycloak,knowledge-map,librechat"])
def test_no_flag_leaves_the_profiles_alone(repo_root, profiles):
    tree = _tree(repo_root)
    tree[""]["COMPOSE_PROFILES"] = profiles

    tree = resolve.resolve_knowledge_map(tree, _args(repo_root))

    assert tree[""]["COMPOSE_PROFILES"] == profiles


def test_defaults_report_the_stored_choice_for_the_wizard(repo_root, config_dir):
    assert defaults.compute_defaults(config_dir, repo_root)["KNOWLEDGE_MAP_STICKY"] == ""

    envtree.init(config_dir, repo_root, env_name="papaia")
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    tree[""]["COMPOSE_PROFILES"] = "keycloak,librechat,knowledge-map"
    envtree.persist_tree(tree, config_dir, repo_root)

    assert defaults.compute_defaults(config_dir, repo_root)["KNOWLEDGE_MAP_STICKY"] == "true"


def _setup(repo_root, config_dir, *flags: str) -> int:
    return cli.main(
        [
            "--repo-root",
            str(repo_root),
            "--config-dir",
            str(config_dir),
            "setup",
            "--app-host=https://papaia.example.com",
            *flags,
        ]
    )


def _stored(config_dir, relative: str = "") -> dict[str, str]:
    path = config_dir / relative / ".env" if relative else config_dir / ".env"
    return common.parse_env_file(path)


def _profiles(config_dir) -> list[str]:
    return _stored(config_dir)["COMPOSE_PROFILES"].split(",")


def test_the_module_is_off_unless_asked_for(real_repo, config_dir):
    assert _setup(real_repo, config_dir) == 0

    assert "knowledge-map" not in _profiles(config_dir)
    assert not (config_dir / "knowledge-map").exists()


def test_switching_on_and_off_through_setup(real_repo, config_dir):
    assert _setup(real_repo, config_dir, "--enable-knowledge-map=true") == 0
    assert "knowledge-map" in _profiles(config_dir)
    assert (config_dir / "knowledge-map" / "index.yaml").is_file()

    # A re-run without the flag keeps the choice.
    assert _setup(real_repo, config_dir) == 0
    assert "knowledge-map" in _profiles(config_dir)

    assert _setup(real_repo, config_dir, "--enable-knowledge-map=false") == 0
    assert "knowledge-map" not in _profiles(config_dir)


def test_an_installation_older_than_the_module_gets_its_secrets_on_the_switch_on(
    real_repo, config_dir
):
    """`start` only copies the bundles that exist; a module that arrived with a newer
    checkout has none until `setup` writes it. The switch-on is that `setup`."""
    assert _setup(real_repo, config_dir) == 0
    shutil.rmtree(config_dir / "ai" / "knowledge-map")

    assert _setup(real_repo, config_dir, "--enable-knowledge-map=true") == 0

    stored = _stored(config_dir, "ai/knowledge-map")
    assert stored["KM_ADMIN_TOKEN"] and not stored["KM_ADMIN_TOKEN"].startswith("GENERATE_")
    assert stored["KM_EMBEDDING_API_KEY"] == _stored(config_dir, "ai/litellm")["LITELLM_MASTER_KEY"]


# ── papaia-knowledge-map 0.3.0: what an earlier installation carries over ─────


def test_the_settings_the_server_no_longer_reads_are_named_and_dropped():
    tree = {
        "": {"COMPOSE_PROFILES": "keycloak,knowledge-map"},
        "ai/knowledge-map": {
            "KM_EXTRA_AUDIENCES": "team-assistant",
            "KM_ALLOWED_AZP": "",
            "KM_ADMIN_TOKEN": "kept",
        },
    }
    warnings = resolve.dropped_knowledge_map_settings(tree)
    assert len(warnings) == 1
    assert "KM_EXTRA_AUDIENCES=team-assistant" in warnings[0]
    assert "exchanges it for mcp-knowledge-map" in warnings[0]
    tree = resolve.migrate_env_keys(tree)
    assert tree["ai/knowledge-map"] == {"KM_ADMIN_TOKEN": "kept"}
    assert resolve.dropped_knowledge_map_settings(tree) == []


@pytest.mark.parametrize(
    ("issuer", "ttl", "expected"),
    [
        ("https://auth.papaia.example.com/realms/papaia", "", []),
        ("https://auth.papaia.example.com/realms/papaia", "3600", []),
        ("https://auth.papaia.example.com/realms/papaia", "30", []),
        ("http://auth.papaia.example.com/realms/papaia", "", ["https issuer"]),
        ("https://auth.papaia.example.com/realms/papaia", "7200", ["KM_OIDC_JWKS_CACHE_TTL=7200"]),
        ("https://auth.papaia.example.com/realms/papaia", "10", ["KM_OIDC_JWKS_CACHE_TTL=10"]),
        ("https://auth.papaia.example.com/realms/papaia", "1h", ["KM_OIDC_JWKS_CACHE_TTL=1h"]),
    ],
)
def test_what_keeps_the_server_from_starting_is_named(issuer, ttl, expected):
    tree = {
        "": {"COMPOSE_PROFILES": "keycloak,knowledge-map", "OIDC_ISSUER": issuer},
        "ai/knowledge-map": {"KM_OIDC_JWKS_CACHE_TTL": ttl},
    }
    problems = resolve.knowledge_map_problems(tree)
    assert len(problems) == len(expected)
    for problem, text in zip(problems, expected, strict=True):
        assert text in problem
    # Nothing to say while the profile is off.
    tree[""]["COMPOSE_PROFILES"] = "keycloak"
    assert resolve.knowledge_map_problems(tree) == []


def test_setup_drops_the_settings_of_an_earlier_release_and_says_so(
    real_repo, config_dir, capsys
):
    """An installation of 1.10.0-rc.1 with the profile on and an extra audience set."""
    assert _setup(real_repo, config_dir, "--enable-knowledge-map=true") == 0
    env_file = config_dir / "ai" / "knowledge-map" / ".env"
    env_file.write_text(
        env_file.read_text() + "KM_EXTRA_AUDIENCES=team-assistant\nKM_ALLOWED_AZP=assist-gate\n"
    )
    capsys.readouterr()
    assert _setup(real_repo, config_dir) == 0
    err = capsys.readouterr().err
    assert "WARNING: KM_EXTRA_AUDIENCES=team-assistant" in err
    assert "WARNING: KM_ALLOWED_AZP=assist-gate" in err
    stored = _stored(config_dir, "ai/knowledge-map")
    assert "KM_EXTRA_AUDIENCES" not in stored and "KM_ALLOWED_AZP" not in stored
    assert "KM_EXTRA_AUDIENCES=" not in env_file.read_text()
    # The render prepared what the server mounts: the chat client's allow list and the
    # folder of the platform catalog.
    from lib import knowledge_map_access

    allowlist = knowledge_map_access.allowlist_path(config_dir)
    assert '"librechat"' in allowlist.read_text()
    assert (config_dir / "platform").is_dir()
    assert _setup(real_repo, config_dir) == 0
    assert "KM_EXTRA_AUDIENCES" not in capsys.readouterr().err


def test_professional_secrecy_stated_once_switches_the_map_telemetry_off(
    real_repo, config_dir
):
    assert _setup(real_repo, config_dir, "--enable-knowledge-map=true") == 0
    override = config_dir / render_core.KNOWLEDGE_MAP_TELEMETRY_OVERRIDE
    env = config_dir / ".env"
    stated = env.read_text(encoding="utf-8")
    assert "\nPAPAIA_PROFESSIONAL_SECRECY=false\n" in stated
    assert not override.exists()

    env.write_text(
        stated.replace("PAPAIA_PROFESSIONAL_SECRECY=false", "PAPAIA_PROFESSIONAL_SECRECY=true"),
        encoding="utf-8",
    )
    # A re-run keeps the statement and renders the override.
    assert _setup(real_repo, config_dir) == 0
    assert _stored(config_dir)["PAPAIA_PROFESSIONAL_SECRECY"] == "true"
    assert override.is_file()
