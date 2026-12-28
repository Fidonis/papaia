"""Web search as the profile `web-search`, with and without the chat (Fidonis/papaia#925).

`web-search` is SearXNG and Firecrawl; the server for persons of the workplace
(`web-search-mcp`) and what only the chat needs (`librechat-websearch`) follow from it. An
installation that has web search under an earlier name keeps it. The workplace gets
`work.web_search_default` (off under `kritis` unless the operator sets it), the server the
revocation list where `papaia-lifecycle` runs beside it, and the realm sync the audience
`mcp-websearch`. The server itself: tests/test_websearch_server.py.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import tomllib
import yaml

from lib import (
    catalog,
    chat_servers,
    cli,
    common,
    defaults,
    envtree,
    gen_override,
    kit_names,
    resolve,
    settings,
    topology,
    work_settings,
)
from lib import realm_sync as rs
from tests.test_librechat_optional import _profiles, _setup
from tests.test_me_setup import real_repo  # noqa: F401  (fixture)
from tests.test_settings import _config, _set, _settings_rows
from tests.test_stop_volumes import _HARNESS, LIFECYCLE

REPO = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash")
SERVER_PROFILE = "web-search-mcp"
CHAT_SEARCH = "librechat-websearch"
ALL_THREE = {"web-search", SERVER_PROFILE, CHAT_SEARCH}


def _web(profiles: list[str]) -> set[str]:
    return {p for p in profiles if p in ALL_THREE or p in ("searxng", "firecrawl", "jinaai")}


# ── the profiles ─────────────────────────────────────────────────────────────


def _switched(repo_root: Path, profiles: str, choice: bool | None) -> list[str]:
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["COMPOSE_PROFILES"] = profiles
    args = resolve.SetupArgs(config_dir=repo_root, enable_web_search=choice)
    tree = resolve.resolve_web_search(tree, args)
    return resolve.derive_web_search_profiles(tree)[""]["COMPOSE_PROFILES"].split(",")


@pytest.mark.parametrize(
    ("profiles", "expected"),
    [
        ("keycloak,work", {"web-search", SERVER_PROFILE}),
        ("keycloak,librechat", {"web-search", CHAT_SEARCH}),
        ("keycloak,librechat,work", ALL_THREE),
    ],
)
def test_what_follows_from_web_search(repo_root, profiles, expected):
    on = _switched(repo_root, f"{profiles},nginx", True)
    assert _web(on) == expected
    assert on[-1] == "nginx"
    assert _web(_switched(repo_root, ",".join(on), False)) == set()


def test_web_search_needs_the_chat_or_the_workplace(repo_root):
    with pytest.raises(resolve.SetupError, match="workplace"):
        _switched(repo_root, "keycloak,litellm", True)
    assert _switched(repo_root, "keycloak,litellm", False) == ["keycloak", "litellm"]


def test_a_derived_profile_without_web_search_is_dropped(repo_root):
    kept = _switched(repo_root, f"keycloak,work,librechat,{SERVER_PROFILE}", None)
    assert _web(kept) == set()


@pytest.mark.parametrize(
    "stored",
    [CHAT_SEARCH, "searxng,firecrawl,jinaai", "web-search", f"web-search,{CHAT_SEARCH}"],
)
def test_an_installation_with_web_search_keeps_it(repo_root, stored):
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["COMPOSE_PROFILES"] = f"keycloak,librechat,{stored},nginx"
    profiles = resolve.migrate_web_search_profiles(tree)[""]["COMPOSE_PROFILES"].split(",")
    assert profiles.count("web-search") == 1
    assert not {"searxng", "firecrawl", "jinaai"} & set(profiles)


def test_an_installation_without_web_search_gets_none(repo_root):
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["COMPOSE_PROFILES"] = "keycloak,librechat,work,nginx"
    assert resolve.migrate_web_search_profiles(tree)[""]["COMPOSE_PROFILES"] == (
        "keycloak,librechat,work,nginx"
    )


@pytest.mark.parametrize(
    ("profiles", "sticky"),
    [(CHAT_SEARCH, "true"), ("web-search", "true"), ("searxng", "true"), ("work", "false")],
)
def test_the_wizard_reads_the_stored_choice_under_every_name(
    repo_root, config_dir, profiles, sticky
):
    envtree.init(config_dir, repo_root, env_name="papaia")
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    tree[""]["COMPOSE_PROFILES"] = f"keycloak,{profiles}"
    tree[""]["PAPAIA_VERSION"] = "1.15.0"
    envtree.persist_tree(tree, config_dir, repo_root)
    assert defaults.compute_defaults(config_dir, repo_root)["WEB_SEARCH_STICKY"] == sticky


# ── setup end to end ─────────────────────────────────────────────────────────


def test_web_search_stays_when_the_chat_is_switched_off(real_repo, config_dir):  # noqa: F811
    assert _setup(real_repo, config_dir, "--enable-web-search=true") == 0
    assert _web(_profiles(config_dir)) == ALL_THREE

    assert _setup(real_repo, config_dir, "--enable-librechat=false") == 0
    assert _web(_profiles(config_dir)) == {"web-search", SERVER_PROFILE}

    assert _setup(real_repo, config_dir, "--enable-librechat=true") == 0
    assert _web(_profiles(config_dir)) == ALL_THREE

    assert _setup(real_repo, config_dir, "--enable-web-search=false") == 0
    assert _web(_profiles(config_dir)) == set()


def test_the_chat_is_not_given_the_workplaces_server(real_repo, config_dir):  # noqa: F811
    assert _setup(real_repo, config_dir, "--enable-web-search=true") == 0
    listed = {e["id"] for e in catalog.build(config_dir, real_repo)["services"]}
    assert "websearch.web" in listed
    offered = {s.audience for s in chat_servers.servers(config_dir, real_repo)}
    assert "mcp-websearch" not in offered
    rendered = (config_dir / "ai" / "librechat" / "librechat.yaml").read_text(encoding="utf-8")
    assert "mcp-websearch" not in rendered
    # The server still searches as the chat does: setup wrote the override after the render.
    override = config_dir / "overrides" / gen_override.WEB_SEARCH_OVERRIDE
    server = yaml.safe_load(override.read_text(encoding="utf-8"))["services"]["mcp-websearch"]
    assert server["environment"] == {"WEBSEARCH_SAFE_SEARCH": "1"}


@pytest.mark.parametrize("chat", ["true", "false"])
def test_a_rerun_over_an_installation_of_the_previous_release_keeps_web_search(
    real_repo,  # noqa: F811
    config_dir,
    chat,
):
    """`upgrade` runs `setup` without any switch over the stored profiles."""
    assert _setup(real_repo, config_dir, "--enable-web-search=true") == 0
    env = config_dir / ".env"
    before = _profiles(config_dir)
    old = [p for p in before if p not in ("web-search", SERVER_PROFILE)]
    env.write_text(
        re.sub(r"(?m)^COMPOSE_PROFILES=.*$", f"COMPOSE_PROFILES={','.join(old)}",
               env.read_text(encoding="utf-8")),
        encoding="utf-8",
    )
    if chat == "false":
        assert _setup(real_repo, config_dir, "--enable-librechat=false") == 0
        expected = {"web-search", SERVER_PROFILE}
    else:
        assert cli.main(
            ["--repo-root", str(real_repo), "--config-dir", str(config_dir), "setup"]
        ) == 0
        expected = ALL_THREE
    assert _web(_profiles(config_dir)) == expected


# ── start and stop --profiles ────────────────────────────────────────────────


def _completed(tmp_path: Path, profiles: str, on: str, action: str) -> set[str]:
    assert BASH is not None
    env = tmp_path / ".env"
    env.write_text(f"COMPOSE_PROFILES={on}\n", encoding="utf-8")
    harness = (
        _HARNESS.replace("@DEFAULT@", tmp_path.as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@LOG@", (tmp_path / "log").as_posix())
        .replace("@LIFECYCLE@", LIFECYCLE.as_posix())
    )
    done = subprocess.run(
        [BASH, "-c", f"{harness}\n_complete_profiles '{profiles}' '{env.as_posix()}' {action}"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert done.returncode == 0, done.stderr
    return set(filter(None, done.stdout.split(",")))


@pytest.mark.skipif(BASH is None, reason="bash is not available")
@pytest.mark.parametrize(
    ("named", "chat_search", "action", "expected"),
    [
        # The name the manager up to 1.13 passes still means all of web search.
        (CHAT_SEARCH, True, "stop", ALL_THREE),
        (CHAT_SEARCH, True, "start", ALL_THREE),
        ("web-search", True, "start", ALL_THREE),
        ("web-search", False, "start", {"web-search", SERVER_PROFILE}),
        # Stopping takes what may still run from before the chat was switched off.
        ("web-search", False, "stop", ALL_THREE),
        ("librechat", True, "stop", {"librechat", CHAT_SEARCH}),
        ("librechat", False, "stop", {"librechat"}),
        # What the manager up to 1.13 passes to switch the chat off: web search stays.
        (f"librechat,{CHAT_SEARCH}", True, "stop", {"librechat", CHAT_SEARCH}),
        ("rag", True, "start", {"rag"}),
    ],
)
def test_the_named_profiles_are_completed(tmp_path, named, chat_search, action, expected):
    on = f"keycloak,librechat,web-search,{SERVER_PROFILE}" + (
        f",{CHAT_SEARCH}" if chat_search else ""
    )
    assert _completed(tmp_path, named, on, action) == expected


@pytest.mark.skipif(BASH is None, reason="bash is not available")
@pytest.mark.parametrize(
    ("named", "on", "action", "expected"),
    [
        # Web search without the workplace: a start takes no server nothing was prepared for.
        ("web-search", f"librechat,web-search,{CHAT_SEARCH}", "start",
         {"web-search", CHAT_SEARCH}),
        (CHAT_SEARCH, f"librechat,web-search,{CHAT_SEARCH}", "start",
         {"web-search", CHAT_SEARCH}),
        # Web search without the chat: the old name does not start the chat's part.
        (CHAT_SEARCH, f"web-search,{SERVER_PROFILE}", "start", {"web-search", SERVER_PROFILE}),
        # A stop takes every part, whether it is on or not.
        (CHAT_SEARCH, f"librechat,web-search,{CHAT_SEARCH}", "stop", ALL_THREE),
    ],
)
def test_a_start_adds_only_the_parts_that_are_on(tmp_path, named, on, action, expected):
    assert _completed(tmp_path, named, f"keycloak,{on}", action) == expected


# ── the compose files and the catalog ────────────────────────────────────────


def _profiles_of(path: str) -> dict[str, list[str]]:
    doc = yaml.safe_load((REPO / path).read_text(encoding="utf-8"))
    return {name: body.get("profiles") for name, body in doc["services"].items()}


def test_the_search_stack_does_not_depend_on_the_chat():
    for path in ("src/services/searxng", "src/services/firecrawl"):
        found = _profiles_of(f"{path}/docker-compose.yml")
        assert set(map(tuple, found.values())) == {("web-search",)}, found
    for path in ("src/ai/jinaai", "src/ai/mcp-firecrawl"):
        found = _profiles_of(f"{path}/docker-compose.yml")
        assert set(map(tuple, found.values())) == {(CHAT_SEARCH,)}, found
    assert _profiles_of("src/ai/websearch/docker-compose.yml") == {
        "mcp-websearch": [SERVER_PROFILE]
    }
    assert "./ai/websearch/docker-compose.yml" in (
        REPO / "src" / "docker-compose.yml"
    ).read_text(encoding="utf-8")


def test_the_workplace_is_told_which_catalog_entry_searches():
    doc = yaml.safe_load(
        (REPO / "src/infra/work/docker-compose.yml").read_text(encoding="utf-8")
    )
    env = doc["services"]["papaia-work-bff"]["environment"]
    declared = yaml.safe_load(
        (REPO / "src/ai/websearch/exposes.yaml").read_text(encoding="utf-8")
    )["exposes"][0]
    assert env["WORK_WEB_SEARCH_SERVER"] == declared["id"] == "websearch.web"
    assert env["WORK_WEB_SEARCH_DEFAULT"] == "off", "start sets the value in effect"
    assert declared["identity"] == ["person"]
    assert catalog.CORE_PROFILES[SERVER_PROFILE] == "src/ai/websearch"


def test_the_server_requirements_are_the_locked_ones():
    lock = tomllib.loads((REPO / "tools" / "uv.lock").read_text(encoding="utf-8"))
    locked = {p["name"]: p for p in lock["package"]}
    text = (REPO / "src/ai/websearch/requirements.txt").read_text(encoding="utf-8")
    entries = re.findall(r"(?m)^([a-z0-9-]+)==(\S+) \\\n((?: +--hash=\S+(?: \\)?\n)+)", text)
    assert entries
    for name, version, hashes in entries:
        package = locked[name]
        assert package["version"] == version, name
        known = {w["hash"] for w in package.get("wheels", [])}
        assert set(re.findall(r"--hash=(\S+)", hashes)) <= known, name


# ── the realm ────────────────────────────────────────────────────────────────


def test_the_kit_lists_the_audience_and_the_client_of_the_server():
    snapshot = json.loads(rs.REGISTER_PATH.read_text(encoding="utf-8"))
    kinds = {e["kind"] for e in snapshot["entries"] if e["name"] == "mcp-websearch"}
    assert kinds == {"audience", "client"}
    assert "mcp-websearch" not in {e["name"] for e in rs.PROFILE_ENTRIES}
    register = rs.load_register()
    assert "mcp-websearch" in register.audiences
    assert register.clients["mcp-websearch"].owner == "papaia-websearch"


@pytest.mark.skipif(sys.platform == "win32", reason="the kit is installed for Linux runs")
def test_the_written_out_exchange_scope_is_the_one_the_kit_builds():
    for audience, scope in rs.PROFILE_EXCHANGE_SCOPES.items():
        assert kit_names.installed_exchange_scope(audience) == scope


def test_a_confirmed_pairing_of_the_workplace_reaches_the_server(tmp_path):
    register = rs.load_register()
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(f"COMPOSE_PROFILES=work,{SERVER_PROFILE}\n", encoding="utf-8")
    pairings = rs.parse_pairings(
        {
            "format": "papaia.pairings/1",
            "pairings": [{
                "client": "papaia-work", "audience": "mcp-websearch", "effects": ["r", "x"],
                "state": "confirmed", "requested_by": "host:anna", "confirmed_by": "host:bert",
            }],
        },
        register,
    )
    plan = rs.build_plan(register, rs.core_profile_modules(config, REPO), pairings)
    assert plan.exchange_scopes["aud-mcp-websearch"] == "mcp-websearch"
    assert "aud-mcp-websearch" in plan.clients["papaia-work"].optional_scopes
    assert plan.clients["mcp-websearch"].owner == "papaia-websearch"

    (config / ".env").write_text("COMPOSE_PROFILES=work\n", encoding="utf-8")
    plan = rs.build_plan(register, rs.core_profile_modules(config, REPO), pairings)
    assert "aud-mcp-websearch" not in plan.exchange_scopes


# ── work.web_search_default and the generated override ──────────────────────


def _installation(tmp_path: Path, profiles: str, profile: str = "standard") -> Path:
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    (config / ".env").write_text(
        f"COMPOSE_PROFILES={profiles}\nPAPAIA_SECURITY_PROFILE={profile}\n", encoding="utf-8"
    )
    return config


def _override(config: Path) -> dict | None:
    path = gen_override.generate_web_search_override(config)
    return None if path is None else yaml.safe_load(path.read_text(encoding="utf-8"))["services"]


@pytest.mark.parametrize(("profile", "expected"), [("standard", "on"), ("kritis", "off")])
def test_web_search_is_not_preselected_under_kritis(tmp_path, profile, expected):
    config = _installation(tmp_path, f"work,{SERVER_PROFILE}", profile)
    assert _override(config)["papaia-work-bff"]["environment"] == {
        "WORK_WEB_SEARCH_DEFAULT": expected
    }


def test_the_operator_decides_under_either_security_profile(tmp_path):
    config = _installation(tmp_path, f"work,{SERVER_PROFILE}", "kritis")
    (config / "overlay" / "platform").mkdir(parents=True)
    (config / work_settings.OVERLAY).write_bytes(work_settings.document("on"))
    assert _override(config)["papaia-work-bff"]["environment"] == {
        "WORK_WEB_SEARCH_DEFAULT": "on"
    }
    (config / work_settings.OVERLAY).write_text("web_search_default: maybe\n", encoding="utf-8")
    with pytest.raises(work_settings.WorkSettingsError):
        work_settings.in_effect(config)
    (config / work_settings.OVERLAY).write_text("web_search_default: off\n", encoding="utf-8")
    with pytest.raises(work_settings.WorkSettingsError, match="quoted text"):
        work_settings.in_effect(config)


def test_the_server_takes_the_safe_search_value_the_chat_has(tmp_path):
    config = _installation(tmp_path, f"work,{SERVER_PROFILE}")
    chat = config / "ai" / "librechat" / "librechat.yaml"
    chat.parent.mkdir(parents=True)
    for value in (0, 2):
        chat.write_text(f"webSearch:\n  safeSearch: {value}\n", encoding="utf-8")
        assert _override(config)["mcp-websearch"] == {
            "environment": {"WEBSEARCH_SAFE_SEARCH": str(value)}
        }
    # Nothing usable: the server keeps LibreChat's default.
    for text in ("webSearch:\n  safeSearch: strict\n", "webSearch: {}\n", "version: 1.3.0\n"):
        chat.write_text(text, encoding="utf-8")
        assert "mcp-websearch" not in _override(config)


def test_without_the_server_there_is_no_override(tmp_path):
    config = _installation(tmp_path, f"work,{SERVER_PROFILE}")
    path = gen_override.generate_web_search_override(config)
    assert path is not None and path.name in topology.CORE_OVERRIDES
    (config / ".env").write_text("COMPOSE_PROFILES=work\n", encoding="utf-8")
    assert gen_override.generate_web_search_override(config) is None
    assert not path.exists()


def test_the_server_gets_the_revocation_list_where_lifecycle_runs_beside_it(tmp_path):
    config = _installation(tmp_path, f"work,{SERVER_PROFILE},lifecycle")
    server = _override(config)["mcp-websearch"]
    assert server["environment"] == {"WEBSEARCH_REVOCATIONS_DIR": "/run/papaia/revocations"}
    assert server["volumes"] == [{
        "type": "volume", "source": "papaia-security-state",
        "target": "/run/papaia/revocations", "read_only": True,
    }]

    config = _installation(tmp_path, f"work,{SERVER_PROFILE}")
    assert "mcp-websearch" not in _override(config)


def test_on_another_node_the_list_is_not_required_and_start_says_so(tmp_path, capsys):
    config = _installation(tmp_path, f"work,{SERVER_PROFILE},lifecycle,keycloak")
    topo = topology.Topology(
        mode=topology.DISTRIBUTED,
        controller="internal",
        nodes={
            "internal": topology.Node("internal", address="10.0.2.10", executor="local"),
            "edge": topology.Node("edge", address="10.0.1.10", executor="ssh"),
        },
        placement={"keycloak": "edge", "lifecycle": "edge"},
    )
    (config / "deployment.yaml").write_text(
        yaml.safe_dump({"topology": topo.to_dict()}), encoding="utf-8"
    )
    assert gen_override.web_search_revocations(config) == "elsewhere"
    assert "mcp-websearch" not in _override(config)
    assert "revocation list" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="settings lock with fcntl")
def test_the_setting_is_written_shown_and_removed(tmp_path):
    config = _config(tmp_path, "kritis")
    assert settings.show(config)["work"] == {"web_search_default": "off", "default": True}

    outcome = _set(config, "work.web_search_default", "on")
    assert outcome.changed and outcome.at_start
    assert settings.show(config)["work"] == {"web_search_default": "on", "default": False}
    assert not _set(config, "work.web_search_default", "on").changed
    with pytest.raises(settings.SettingsError, match="on or off"):
        _set(config, "work.web_search_default", "yes")

    assert settings.unset(config, REPO, "work.web_search_default").changed
    assert not (config / work_settings.OVERLAY).exists()
    operations = [r["operation"] for r in _settings_rows(config)]
    assert any("work_web_search_write" in o for o in operations), operations
    assert any("work_web_search_delete" in o for o in operations), operations
    assert common.parse_env_file(config / ".env")["PAPAIA_SECURITY_PROFILE"] == "kritis"
