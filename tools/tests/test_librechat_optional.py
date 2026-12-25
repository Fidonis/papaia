"""The chat (profile `librechat`: LibreChat, its stores and the chat relay) is optional.

It is on by default: a first setup gets it from the default profiles, and a later setup or an
upgrade keeps what the installation has. `--no-librechat` (`--enable-librechat=false`)
switches it off and the web search with it, which serves only the chat; web search with the
chat off is refused. Its data and settings stay when it is off; `stop --volumes` and the
module operations may delete them like those of any other optional module. While it is off,
its client signs nobody in (no redirect, no origin), its address neither stops the `kritis`
profile nor decides the HSTS header, the relay waits (tests/test_chat_relay_realm.py) and the
checklist of an external identity provider names nothing of it as a step now. The Bash front end
asks for it (default on, a previous opt-out stays the default), asks the chat's address and
the web search only while it is on, and passes `--librechat` / `--no-librechat` on.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from lib import (
    chat_servers,
    cli,
    common,
    defaults,
    envtree,
    librechat_history,
    modules,
    reporting,
    resolve,
)
from lib import realm_hardening as rh
from tests.test_me_setup import _ANSWERED, real_repo  # noqa: F401  (fixture)
from tests.test_realm_hardening import HOSTS, LIBRECHAT

REAL_REPO = Path(__file__).resolve().parents[2]
SH_LIB = REAL_REPO / "tools" / "lib" / "sh"
BASH = shutil.which("bash")

needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")


# ── the toggle ───────────────────────────────────────────────────────────────


def _resolved(repo_root: Path, profiles: str, choice: bool | None) -> str:
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["COMPOSE_PROFILES"] = profiles
    args = resolve.SetupArgs(config_dir=repo_root, non_interactive=True, enable_librechat=choice)
    return resolve.resolve_librechat(tree, args)[""]["COMPOSE_PROFILES"]


def test_the_default_profiles_have_the_chat_on(repo_root):
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["COMPOSE_PROFILES"] = ""
    args = resolve.SetupArgs(config_dir=repo_root, non_interactive=True)
    profiles = resolve.resolve_reverse_proxy(tree, args)[""]["COMPOSE_PROFILES"].split(",")
    assert resolve.CHAT_PROFILE in profiles


@pytest.mark.parametrize(
    "profiles", ["keycloak,librechat,litellm,nginx", "keycloak,litellm,nginx", "keycloak"]
)
def test_without_a_choice_nothing_changes(repo_root, profiles):
    assert _resolved(repo_root, profiles, None) == profiles


def test_switching_it_on_keeps_its_place_and_the_bundled_proxy_last(repo_root):
    assert _resolved(repo_root, "keycloak,librechat,litellm,nginx", True) == (
        "keycloak,librechat,litellm,nginx"
    )
    assert _resolved(repo_root, "keycloak,litellm,nginx", True) == (
        "keycloak,litellm,librechat,nginx"
    )
    assert _resolved(repo_root, "keycloak,litellm", True) == "keycloak,litellm,librechat"


def test_switching_it_off_takes_the_chats_part_of_the_web_search_with_it(repo_root):
    assert _resolved(
        repo_root, "keycloak,librechat,litellm,web-search,librechat-websearch,searxng,nginx", False
    ) == ("keycloak,litellm,web-search,nginx")


def _web_search(repo_root: Path, profiles: str, choice: bool) -> str:
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["COMPOSE_PROFILES"] = profiles
    args = resolve.SetupArgs(config_dir=repo_root, enable_web_search=choice)
    return resolve.resolve_web_search(tree, args)[""]["COMPOSE_PROFILES"]


def test_web_search_needs_the_chat_or_the_workplace(repo_root):
    # The synthetic checkout ships no workplace.
    with pytest.raises(resolve.SetupError, match="--librechat"):
        _web_search(repo_root, "keycloak,litellm", True)
    # Switching it off never needs either.
    assert _web_search(repo_root, "keycloak,litellm", False) == "keycloak,litellm"
    assert _web_search(repo_root, "keycloak,librechat", True) == "keycloak,librechat,web-search"
    assert _web_search(repo_root, "keycloak,work", True) == "keycloak,work,web-search"


def test_defaults_report_the_stored_choice_for_the_wizard(repo_root, config_dir):
    assert defaults.compute_defaults(config_dir, repo_root)["LIBRECHAT_STICKY"] == ""

    envtree.init(config_dir, repo_root, env_name="papaia")
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    tree[""]["COMPOSE_PROFILES"] = "keycloak,librechat"
    tree[""]["PAPAIA_VERSION"] = "1.10.1"
    envtree.persist_tree(tree, config_dir, repo_root)
    assert defaults.compute_defaults(config_dir, repo_root)["LIBRECHAT_STICKY"] == "true"

    tree[""]["COMPOSE_PROFILES"] = "keycloak"
    envtree.persist_tree(tree, config_dir, repo_root)
    assert defaults.compute_defaults(config_dir, repo_root)["LIBRECHAT_STICKY"] == "false"


def test_it_is_an_optional_module_whose_secrets_stay():
    module = modules.MODULES["librechat"]
    assert module.profile == resolve.CHAT_PROFILE
    assert module.env_dirs == ("ai/librechat",)
    assert not module.mandatory
    assert not module.regenerate_secrets
    assert not module.settings_need_data


@pytest.mark.parametrize(
    ("root", "on"),
    [
        ({}, True),
        ({"COMPOSE_PROFILES": "keycloak,librechat"}, True),
        ({"COMPOSE_PROFILES": "keycloak"}, False),
        # A node without the chat in a distributed installation: the chat runs elsewhere.
        ({"COMPOSE_PROFILES": "egress", "PAPAIA_ACTIVE_MODULES": "keycloak,librechat"}, True),
        ({"COMPOSE_PROFILES": "librechat", "PAPAIA_ACTIVE_MODULES": "keycloak"}, False),
    ],
)
def test_whether_the_chat_is_on_is_decided_for_the_installation(root, on):
    assert chat_servers.chat_on(root) is on


# ── the realm ────────────────────────────────────────────────────────────────


def test_with_the_chat_off_its_client_signs_nobody_in():
    clients = rh.load(HOSTS, LIBRECHAT, chat=False).clients
    assert clients["librechat"] == rh.ClientUris((), ())
    # The other clients keep theirs.
    assert clients["litellm"].redirects == ("https://llm.example.org/*",)

    # A realm that has the chat's addresses loses them; switched on, they come back.
    client = {
        "clientId": "librechat",
        "redirectUris": ["https://chat.example.org/*"],
        "webOrigins": ["https://chat.example.org"],
    }
    body, _ = rh.harden_client(client, rh.load(HOSTS, LIBRECHAT, chat=False), uris_only=True)
    assert body["redirectUris"] == [] and body["webOrigins"] == []
    body, _ = rh.harden_client(client, rh.load(HOSTS, LIBRECHAT), uris_only=True)
    assert "redirectUris" not in body and "webOrigins" not in body


def test_with_the_chat_off_its_client_is_disabled_and_enabled_again_with_it():
    """A disabled client refuses every refresh and token, so a chat session that was open
    before ends with the switch; the chat switched on again gets its client back."""
    client = {"clientId": "librechat", "enabled": True}
    body, drift = rh.harden_client(client, rh.load(HOSTS, LIBRECHAT, chat=False), uris_only=True)
    assert body["enabled"] is False and "enabled" in drift

    disabled = {"clientId": "librechat", "enabled": False}
    body, _ = rh.harden_client(disabled, rh.load(HOSTS, LIBRECHAT, chat=False), uris_only=True)
    assert "enabled" not in body, "already in line"

    body, _ = rh.harden_client(disabled, rh.load(HOSTS, LIBRECHAT), uris_only=True)
    assert body["enabled"] is True
    # Another client is not switched by the chat's profile.
    other = {"clientId": "litellm", "enabled": True}
    assert "enabled" not in rh.harden_client(
        other, rh.load(HOSTS, LIBRECHAT, chat=False), uris_only=True
    )[0]


def test_with_the_chat_off_its_plain_http_address_does_not_stop_kritis():
    env = {rh.PROFILE_KEY: "kritis"}
    plain = {"DOMAIN_CLIENT": "http://chat.example.org", "DOMAIN_SERVER": "http://chat.example.org"}
    with pytest.raises(rh.HardeningError, match="https"):
        rh.load(env, plain)
    assert rh.load(env, plain, chat=False).clients["librechat"] == rh.ClientUris((), ())


# ── the checklist of an external identity provider ───────────────────────────


def _external_tree(profiles: str) -> dict:
    return {
        "": {
            "PAPAIA_HOST": "https://papaia.example.com",
            "OIDC_ISSUER": "https://idp.example.com/realms/x",
            "COMPOSE_PROFILES": profiles,
        },
        "ai/librechat": {
            "DOMAIN_SERVER": "https://chat.papaia.example.com",
            "OPENID_CLIENT_SECRET": "REPLACE_WITH_VALID_SECRET",
        },
    }


def test_the_checklist_names_the_chat_only_while_it_is_on(tmp_path, capsys):
    reporting.print_external_oidc_checklist(tmp_path, _external_tree("librechat,rag,knowledge-map"))
    on = capsys.readouterr().out
    reporting.print_external_oidc_checklist(tmp_path, _external_tree("rag,knowledge-map"))
    off = capsys.readouterr().out

    assert "https://chat.papaia.example.com/oauth/openid/callback" in on
    assert "ai/librechat/.env" in on
    assert "on the 'librechat' client's access tokens" in on

    assert "/oauth/openid/callback" not in off
    assert "ai/librechat/.env" not in off
    assert "on the 'librechat' client's access tokens" not in off
    assert "mcp-qdrant-ingest" in off and "mcp-knowledge-map" in off
    # RAG and the knowledge map name the chat's part as a later step.
    assert off.count("with the chat off") == 2


def test_clearing_a_history_while_the_chat_is_off_says_so(tmp_path):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak,litellm\n", encoding="utf-8")
    assert "switched off" in librechat_history._not_running_hint(tmp_path)
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak,librechat\n", encoding="utf-8")
    assert "papaia-ctl start" in librechat_history._not_running_hint(tmp_path)


# ── setup ────────────────────────────────────────────────────────────────────


def _setup(repo_root: Path, config_dir: Path, *flags: str) -> int:
    return cli.main(
        [
            "--repo-root",
            str(repo_root),
            "--config-dir",
            str(config_dir),
            "setup",
            "--app-host=https://papaia.test",
            *flags,
        ]
    )


def _profiles(config_dir: Path) -> list[str]:
    return common.parse_env_file(config_dir / ".env")["COMPOSE_PROFILES"].split(",")


def test_a_fresh_install_has_it_on(real_repo, config_dir):  # noqa: F811
    assert _setup(real_repo, config_dir) == 0
    assert resolve.CHAT_PROFILE in _profiles(config_dir)


def test_it_is_switched_off_and_on_again_with_its_settings_kept(
    real_repo,  # noqa: F811
    config_dir,
):
    assert _setup(real_repo, config_dir, "--enable-web-search=true") == 0
    chat_env = config_dir / "ai" / "librechat" / ".env"
    before = chat_env.read_bytes()

    assert _setup(real_repo, config_dir, "--enable-librechat=false") == 0
    profiles = _profiles(config_dir)
    assert resolve.CHAT_PROFILE not in profiles
    assert "librechat-websearch" not in profiles
    assert chat_env.read_bytes() == before

    # A bare re-run keeps it off.
    assert cli.main(["--repo-root", str(real_repo), "--config-dir", str(config_dir), "setup"]) == 0
    assert resolve.CHAT_PROFILE not in _profiles(config_dir)

    assert _setup(real_repo, config_dir, "--enable-librechat=true") == 0
    assert resolve.CHAT_PROFILE in _profiles(config_dir)
    assert chat_env.read_bytes() == before


def test_web_search_without_the_chat_serves_the_workplace(
    real_repo,  # noqa: F811
    config_dir,
):
    assert _setup(real_repo, config_dir, "--enable-librechat=false") == 0
    assert _setup(real_repo, config_dir, "--enable-web-search=true") == 0
    profiles = _profiles(config_dir)
    assert {"web-search", "web-search-mcp"} <= set(profiles)
    assert "librechat-websearch" not in profiles
    # What the server and the search engine start with.
    assert (config_dir / "services" / "searxng" / ".env").is_file()
    assert (config_dir / "services" / "firecrawl" / ".env").is_file()
    assert (config_dir / "security" / "addon-azp" / "mcp-websearch").is_dir()


# ── the Bash front end ───────────────────────────────────────────────────────


def _cmd_setup(args: str, *, sticky: str = "", interactive: bool = False, answer: str = "") -> str:
    """cmd_setup up to the call into Python, which prints the chat arguments and the web
    search it would get. `sticky` is the stored choice `defaults` reports (empty: a fresh
    install), `answer` the answer to the chat question (empty: its default)."""
    assert BASH is not None
    seeded = "true" if sticky else "false"
    stored = (
        f"LIBRECHAT_STICKY={sticky}\\nCONFIG_SEEDED={seeded}\\n"
        "APP_HOST_STICKY=https://papaia.example.com\\n"
        "AUTH_HOST_DERIVED=https://auth.papaia.example.com\\n"
        "LIBRECHAT_HOST_STICKY=https://chat.papaia.example.com\\n"
    )
    tty = "is_tty() { return 0; }\n_installation_exists() { return 0; }\n" if interactive else ""
    script = (
        "set -euo pipefail\n"
        f'source "{(SH_LIB / "log.sh").as_posix()}"; source "{(SH_LIB / "prompt.sh").as_posix()}"\n'
        f'source "{(SH_LIB / "setup.sh").as_posix()}"\n'
        f"py_cli() {{ case \"$1\" in defaults) printf '{stored}' ;; esac; }}\n"
        "_run_setup_py() { printf 'SETUP_PY chat=<%s> host=<%s> web=<%s>\\n'"
        ' "${SETUP_LIBRECHAT_ARGS[*]-}" "${10}" "${11}"; exit 0; }\n'
        + tty
        + f'DEFAULT_CONFIG_DIR="/nonexistent"; cmd_setup {args}\n'
    )
    done = subprocess.run(
        [BASH, "-c", script],
        input=(answer + "\n" * 100).encode(),
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    return done.stdout.decode("utf-8") + done.stderr.decode("utf-8", "replace")


@needs_bash
@pytest.mark.parametrize(
    ("flags", "expected"),
    [("--librechat", "--enable-librechat=true"), ("--no-librechat", "--enable-librechat=false"),
     ("", "")],
)  # fmt: skip
def test_the_switches_reach_python(flags, expected):
    out = _cmd_setup(f"-y --app-host=https://papaia.example.com {flags}")
    assert f"SETUP_PY chat=<{expected}>" in out


# Every question answered by a switch, except the chat, its address and the web search.
_OPEN = " ".join(
    flag
    for flag in _ANSWERED.split()
    if not flag.startswith(("--librechat-host=", "--no-web-search"))
)


@needs_bash
@pytest.mark.parametrize(("sticky", "default"), [("", "true"), ("true", "true"),
                                                 ("false", "false")])  # fmt: skip
def test_setup_asks_for_it_with_on_as_the_default(sticky, default):
    out = _cmd_setup(_OPEN, sticky=sticky, interactive=True)
    assert "Install the chat (LibreChat)" in out
    assert f"SETUP_PY chat=<--enable-librechat={default}>" in out


@needs_bash
def test_with_the_chat_off_web_search_is_asked_and_the_chats_address_is_not():
    out = _cmd_setup(_OPEN, interactive=True, answer="2")
    assert "SETUP_PY chat=<--enable-librechat=false> host=<> web=<" in out
    assert "Public URL of LibreChat" not in out
    assert "Enable Web Search" in out
    # Only the chat reranks results.
    assert "reranker" not in out.lower()


@needs_bash
def test_with_the_chat_on_its_address_and_web_search_are_asked():
    out = _cmd_setup(_OPEN, interactive=True, answer="1")
    assert "Public URL of LibreChat" in out
    assert "Enable Web Search" in out
    assert "SETUP_PY chat=<--enable-librechat=true> host=<https://chat.papaia.example.com>" in out


@needs_bash
@pytest.mark.parametrize(("sticky", "label"), [("true", "enabled"), ("false", "disabled")])
def test_a_bare_rerun_shows_the_stored_choice(sticky, label):
    out = _cmd_setup("", sticky=sticky, interactive=True)
    assert f"LibreChat         = {label}" in out
    assert ("LibreChat URL" in out) is (sticky == "true")
    assert "SETUP_PY chat=<>" in out


@needs_bash
def test_the_bundled_argument_reaches_python():
    assert BASH is not None
    script = (
        "set -euo pipefail\n"
        f'source "{(SH_LIB / "setup.sh").as_posix()}"\n'
        'py_cli() { printf "ARG %s\\n" "$@"; }\n'
        "SETUP_SMTP_ARGS=()\nSETUP_LIBRECHAT_ARGS=(--enable-librechat=false)\n"
        '_run_setup_py papaia "" "" "" 0 "" 0 "" "" "" "" "" "" "" "" "" "" "" "" "" "" "" ""\n'
    )
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=30,
                          check=False)  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert "ARG --enable-librechat=false" in done.stdout.splitlines()
