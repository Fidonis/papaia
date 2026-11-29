"""The `me` choice of `papaia-ctl setup`: Mein Bereich (ADR 0020) as an optional module that is
on by default.

A first setup without a choice switches the profile on where it can work, `--enable-me=true|false`
switches it either way, and a later setup without a choice keeps what is stored, so an
installation set up without Mein Bereich stays without it. Where it cannot work -- the mail relay
is on and Me's mail test has no https address, as with `no_proxy` -- the default leaves it off
with a warning instead of stopping setup; asked for, it stops setup with the variable named. The
Bash front end turns `--me` / `--no-me` and its question (default on, a stored opt-out stays the
default) into that option.

With the profile off and the connection registry on, the registry runs on its own: nothing puts
`me-web` on its network, `papaia-me` is no person client of it, no client certificate is
issued for `me-web`, and the pairing of Me with the registry stays inactive.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from lib import cli, common, defaults, envtree, me_connect, pki, resolve
from lib import pairing_approval as pa
from lib import realm_sync as rs
from tests.test_me_connect import REGISTER, _bom_config, _modules

REAL_REPO = Path(__file__).resolve().parents[2]
SH_LIB = REAL_REPO / "tools" / "lib" / "sh"
BASH = shutil.which("bash")

needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")


@pytest.fixture
def real_repo(tmp_path: Path) -> Path:
    """A copy of the real checkout's src/: the synthetic fixture repo has no profile `me`."""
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


# ── the toggle ───────────────────────────────────────────────────────────────


def _resolved(
    repo_root: Path, profiles: str, choice: bool | None, *, first: bool, shipped: bool = True
) -> str:
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["COMPOSE_PROFILES"] = profiles
    # The synthetic checkout ships no profile `me`; its settings stand for one that does.
    if shipped:
        tree.setdefault(resolve.ME_ENV_DIR, {})
    args = resolve.SetupArgs(
        config_dir=repo_root, non_interactive=True, enable_me=choice, fresh_init=first
    )
    return resolve.resolve_me(tree, args)[""]["COMPOSE_PROFILES"]


def test_a_first_setup_without_a_choice_switches_it_on(repo_root):
    assert _resolved(repo_root, "keycloak,librechat", None, first=True) == (
        "keycloak,librechat,me"
    )
    assert _resolved(repo_root, "keycloak,me,librechat", None, first=True) == (
        "keycloak,librechat,me"
    )


def test_a_checkout_without_the_profile_has_nothing_to_switch_on(repo_root):
    assert _resolved(repo_root, "keycloak,librechat", None, first=True, shipped=False) == (
        "keycloak,librechat"
    )


@pytest.mark.parametrize("profiles", ["keycloak,librechat", "keycloak,me,librechat"])
def test_a_later_setup_without_a_choice_keeps_what_is_stored(repo_root, profiles):
    assert _resolved(repo_root, profiles, None, first=False) == profiles


@pytest.mark.parametrize("first", [True, False])
def test_the_choice_switches_only_the_profile(repo_root, first):
    assert _resolved(repo_root, "keycloak,librechat", True, first=first) == (
        "keycloak,librechat,me"
    )
    assert _resolved(repo_root, "keycloak,librechat,me", True, first=first) == (
        "keycloak,librechat,me"
    )
    assert _resolved(repo_root, "keycloak,me,librechat", False, first=first) == (
        "keycloak,librechat"
    )


@pytest.mark.parametrize(("choice", "first"), [(None, True), (True, False)])
def test_switching_it_on_keeps_the_bundled_proxy_last(repo_root, choice, first):
    assert _resolved(repo_root, "keycloak,librechat,nginx", choice, first=first) == (
        "keycloak,librechat,me,nginx"
    )


def test_defaults_report_the_stored_choice_for_the_wizard(repo_root, config_dir):
    assert defaults.compute_defaults(config_dir, repo_root)["ME_STICKY"] == ""

    envtree.init(config_dir, repo_root, env_name="papaia")
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    tree[""]["COMPOSE_PROFILES"] = "keycloak,librechat,me"
    tree[""]["PAPAIA_VERSION"] = "1.10.0"
    envtree.persist_tree(tree, config_dir, repo_root)
    assert defaults.compute_defaults(config_dir, repo_root)["ME_STICKY"] == "true"

    tree[""]["COMPOSE_PROFILES"] = "keycloak,librechat"
    envtree.persist_tree(tree, config_dir, repo_root)
    assert defaults.compute_defaults(config_dir, repo_root)["ME_STICKY"] == "false"


# ── setup ────────────────────────────────────────────────────────────────────


def _setup(
    repo_root: Path, config_dir: Path, *flags: str, host: str = "https://papaia.test"
) -> int:
    return cli.main(
        [
            "--repo-root",
            str(repo_root),
            "--config-dir",
            str(config_dir),
            "setup",
            f"--app-host={host}",
            *flags,
        ]
    )


def _profiles(config_dir: Path) -> list[str]:
    return common.parse_env_file(config_dir / ".env")["COMPOSE_PROFILES"].split(",")


def _secrets(config_dir: Path) -> dict[str, str]:
    env = common.parse_env_file(config_dir / "infra" / "me" / ".env")
    return {k: env[k] for k in ("ME_OIDC_CLIENT_SECRET", "ME_SESSION_SECRET", "PREFS_DB_PASSWORD")}


def test_a_fresh_install_has_it_on_and_its_secrets_generated(real_repo, config_dir):
    assert _setup(real_repo, config_dir) == 0

    assert "me" in _profiles(config_dir)
    assert "connect" not in _profiles(config_dir)
    for name, value in _secrets(config_dir).items():
        assert value and not value.startswith("GENERATE_"), name
    assert common.parse_env_file(config_dir / ".env")["ME_PUBLIC_URL"] == "https://me.papaia.test"
    assert defaults.compute_defaults(config_dir, real_repo)["ME_STICKY"] == "true"


def test_a_repeated_setup_leaves_the_root_env_as_it_is(real_repo, config_dir):
    """The default must not make a bare re-run rewrite the stored profiles."""
    assert _setup(real_repo, config_dir) == 0
    before = (config_dir / ".env").read_bytes()

    assert cli.main(["--repo-root", str(real_repo), "--config-dir", str(config_dir), "setup"]) == 0

    assert (config_dir / ".env").read_bytes() == before


def test_switching_off_and_on_through_setup_keeps_the_secrets(real_repo, config_dir):
    assert _setup(real_repo, config_dir) == 0
    secrets = _secrets(config_dir)

    assert _setup(real_repo, config_dir, "--enable-me=false") == 0
    assert "me" not in _profiles(config_dir)
    assert _secrets(config_dir) == secrets
    # A re-run without the option keeps the choice: the default applies to a first setup only.
    assert _setup(real_repo, config_dir) == 0
    assert "me" not in _profiles(config_dir)
    assert defaults.compute_defaults(config_dir, real_repo)["ME_STICKY"] == "false"

    assert _setup(real_repo, config_dir, "--enable-me=true") == 0
    assert "me" in _profiles(config_dir)
    assert _setup(real_repo, config_dir) == 0
    assert "me" in _profiles(config_dir)
    assert _secrets(config_dir) == secrets


def test_a_first_setup_can_leave_it_off(real_repo, config_dir):
    assert _setup(real_repo, config_dir, "--enable-me=false") == 0

    assert "me" not in _profiles(config_dir)
    assert _setup(real_repo, config_dir) == 0
    assert "me" not in _profiles(config_dir)


def test_an_installation_set_up_without_it_stays_without_it(real_repo, config_dir):
    """An installation whose stored profiles lack `me` (one set up before the module could be
    switched, for one) is no first setup: a later setup or upgrade leaves it off."""
    assert _setup(real_repo, config_dir) == 0
    env = config_dir / ".env"
    root = common.parse_env_file(env)
    stored = ",".join(p for p in root["COMPOSE_PROFILES"].split(",") if p != "me")
    common.write_env_file(env, {"COMPOSE_PROFILES": stored})

    assert _setup(real_repo, config_dir) == 0
    assert "me" not in _profiles(config_dir)
    assert cli.main(["--repo-root", str(real_repo), "--config-dir", str(config_dir), "setup"]) == 0
    assert "me" not in _profiles(config_dir)


def test_a_synthetic_checkout_without_the_profile_sets_up_without_it(repo_root, config_dir):
    assert _setup(repo_root, config_dir) == 0
    assert "me" not in _profiles(config_dir)


_MAIL = (
    "--enable-smtp=true",
    "--smtp-host=smtp.example.org",
    "--smtp-security=none",
    "--smtp-no-auth",
    "--smtp-from=noreply@papaia.test",
)


@pytest.mark.parametrize(
    ("host", "flags"),
    [
        ("http://papaia.test", ()),
        ("https://papaia.test", ("--reverse-proxy-provider=no_proxy", "--host-ip=127.0.0.1")),
    ],
    ids=["http", "no_proxy"],
)
def test_without_an_https_address_the_relay_keeps_the_default_off(
    real_repo, config_dir, capsys, host, flags
):
    """With the mail relay on, Me's mail test needs an https address of Mein Bereich. A first
    setup without a choice leaves the module off and says why; asked for, it stops setup and
    names the way out."""
    assert _setup(real_repo, config_dir, *_MAIL, *flags, host=host) == 0
    assert "me" not in _profiles(config_dir)
    assert "smtp" in _profiles(config_dir)
    err = capsys.readouterr().err
    assert "Mein Bereich is left off" in err
    assert "PREFS_NOTIFICATIONS_URL" in err and "setup --me" in err
    assert defaults.compute_defaults(config_dir, real_repo)["ME_STICKY"] == "false"

    assert _setup(real_repo, config_dir, "--enable-me=true", host=host) == 3
    err = capsys.readouterr().err
    assert "PREFS_NOTIFICATIONS_URL" in err and "setup --no-me" in err
    assert "me" not in _profiles(config_dir)


_EXTERNAL = ("--auth-provider=external_oidc", "--oidc-issuer=https://login.papaia.test/realms/x")


def test_an_external_identity_provider_keeps_the_default_off(real_repo, config_dir, capsys):
    """With an external provider nothing writes the allow-list of `prefs` yet, so Mein Bereich
    could neither read nor write a preference (#448): a first setup without a choice leaves
    it off and says why; asked for, it is switched on anyway."""
    assert _setup(real_repo, config_dir, *_EXTERNAL) == 0
    assert "me" not in _profiles(config_dir)
    err = capsys.readouterr().err
    assert "Mein Bereich is left off" in err
    assert "external identity provider" in err and "#448" in err and "setup --me" in err
    assert defaults.compute_defaults(config_dir, real_repo)["ME_STICKY"] == "false"

    assert _setup(real_repo, config_dir, "--enable-me=true") == 0
    assert "me" in _profiles(config_dir)
    assert "Mein Bereich is left off" not in capsys.readouterr().err


def test_with_an_https_address_the_relay_keeps_the_default_on(real_repo, config_dir, capsys):
    assert _setup(real_repo, config_dir, *_MAIL) == 0
    assert {"me", "smtp"} <= set(_profiles(config_dir))
    assert "Mein Bereich is left off" not in capsys.readouterr().err
    mail = common.parse_env_file(config_dir / "infra" / "me" / ".env")
    assert mail["PREFS_NOTIFICATIONS_URL"] == "https://me.papaia.test/notifications"


# ── the connection registry without Mein Bereich ─────────────────────────────


def test_the_registry_runs_without_mein_bereich(real_repo, config_dir):
    assert _setup(real_repo, config_dir, "--enable-me=false", "--enable-connect=true") == 0
    assert "connect" in _profiles(config_dir) and "me" not in _profiles(config_dir)

    root = common.parse_env_file(config_dir / ".env")
    connect_env = {"CONNECT_PERSON_CLIENTS": "papaia-me,flow-console"}
    doc = me_connect.override(root, connect_env)
    assert doc is not None
    assert set(doc["services"]) == {me_connect.REGISTRY_SERVICE}
    assert doc["services"]["connect"]["environment"] == {
        "CONNECT_PERSON_CLIENTS": "flow-console"
    }

    plan = rs.build_plan(rs.load_register(), rs.load_modules(config_dir, real_repo), [])
    assert "papaia-connect" in plan.clients
    assert "papaia-me" not in plan.clients
    issued = {(r.module, r.name) for r in pki.collect(config_dir, real_repo)}
    assert ("core", "connect") in issued
    assert not any(name == "me-web" for _, name in issued)


def test_the_approved_pairing_is_inactive_without_mein_bereich(tmp_path):
    config, entries = _bom_config(tmp_path)
    pa.confirm_installation(config, REGISTER, entries, pa.list_digest(entries), person="host:anna")
    pa.approve(config, REGISTER, "papaia-me", "papaia-connect", None, person="host:bert")

    plan = rs.build_plan(
        REGISTER, _modules("connect"), rs.load_pairings(rs.pairings_path(config), REGISTER)
    )

    assert "papaia-me" not in plan.clients
    assert not any("aud-papaia-connect" in c.optional_scopes for c in plan.clients.values())
    assert any("inactive until both sides are installed" in n for n in plan.notes)


# ── the Bash front end ───────────────────────────────────────────────────────


# Every other question of the interactive setup answered by a switch: only the one of Mein
# Bereich is left to ask.
_ANSWERED = (
    "--app-host=https://papaia.example.com --auth-provider=internal_keycloak"
    " --auth-host=https://auth.papaia.example.com --reverse-proxy-provider=internal_nginx"
    " --npm-admin-host=https://npm.papaia.example.com"
    " --librechat-host=https://chat.papaia.example.com"
    " --litellm-host=https://llm.papaia.example.com --no-web-search --no-local-ai --no-manager"
    " --no-rag --no-voice --no-knowledge-map --no-connect --no-smtp"
)


def _cmd_setup(
    args: str, *, sticky: str = "", interactive: bool = False, answer: str = ""
) -> str:
    """cmd_setup up to the call into Python, which prints the Mein Bereich arguments it would
    get. `sticky` is the stored choice `defaults` reports (empty: a fresh install), `answer`
    the answer to the first question (empty: its default)."""
    assert BASH is not None
    seeded = "true" if sticky else "false"
    stored = (
        f"ME_STICKY={sticky}\\nCONFIG_SEEDED={seeded}\\n"
        "APP_HOST_STICKY=https://papaia.example.com\\n"
        "AUTH_HOST_DERIVED=https://auth.papaia.example.com\\n"
    )
    tty = "is_tty() { return 0; }\n_installation_exists() { return 0; }\n" if interactive else ""
    script = (
        "set -euo pipefail\n"
        f'source "{(SH_LIB / "log.sh").as_posix()}"; source "{(SH_LIB / "prompt.sh").as_posix()}"\n'
        f'source "{(SH_LIB / "setup.sh").as_posix()}"\n'
        f"py_cli() {{ case \"$1\" in defaults) printf '{stored}' ;; esac; }}\n"
        "_run_setup_py() { printf 'SETUP_PY me=<%s>\\n' \"${SETUP_ME_ARGS[*]-}\"; exit 0; }\n"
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
    [
        ("--me", "--enable-me=true"),
        ("--no-me", "--enable-me=false"),
        # No switch: Python decides (on for a first setup, the stored choice afterwards).
        ("", ""),
    ],
)
def test_the_switches_reach_python(flags, expected):
    out = _cmd_setup(f"-y --app-host=https://papaia.example.com {flags}")
    assert f"SETUP_PY me=<{expected}>" in out


@needs_bash
@pytest.mark.parametrize(
    ("sticky", "answer", "expected"),
    [
        # A fresh install: Yes is the default of the first setup, which Python applies.
        ("", "", ""),
        ("", "1", ""),
        ("", "2", "--enable-me=false"),
        # A re-run: the stored choice is the default, and the answer is passed on.
        ("true", "", "--enable-me=true"),
        ("false", "", "--enable-me=false"),
        ("false", "1", "--enable-me=true"),
    ],
)
def test_the_question_defaults_to_on_and_keeps_a_stored_opt_out(sticky, answer, expected):
    out = _cmd_setup(_ANSWERED, sticky=sticky, interactive=True, answer=answer)
    assert "Install Mein Bereich" in out
    assert f"SETUP_PY me=<{expected}>" in out


@needs_bash
def test_a_switch_skips_the_question():
    out = _cmd_setup(f"{_ANSWERED} --no-me", interactive=True)
    assert "Install Mein Bereich" not in out
    assert "SETUP_PY me=<--enable-me=false>" in out


@needs_bash
@pytest.mark.parametrize(("sticky", "label"), [("true", "enabled"), ("false", "disabled")])
def test_a_bare_rerun_shows_the_stored_choice_and_passes_none(sticky, label):
    out = _cmd_setup("", sticky=sticky, interactive=True)
    assert f"Mein Bereich      = {label}" in out
    # An empty answer to "Reconfigure?" re-renders: the stored choice stays as it is.
    assert "SETUP_PY me=<>" in out


@needs_bash
def test_the_bundled_arguments_reach_python():
    assert BASH is not None
    script = (
        "set -euo pipefail\n"
        f'source "{(SH_LIB / "setup.sh").as_posix()}"\n'
        'py_cli() { printf "ARG %s\\n" "$@"; }\n'
        "SETUP_SMTP_ARGS=()\nSETUP_ME_ARGS=(--enable-me=false)\n"
        '_run_setup_py papaia "" "" "" 0 "" 0 "" "" "" "" "" "" "" "" "" "" "" "" "" "" "" ""\n'
    )
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=30,
                          check=False)  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert "ARG --enable-me=false" in done.stdout.splitlines()
