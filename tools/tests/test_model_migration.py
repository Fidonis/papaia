"""The move of an installation from LiteLLM to agentgateway (lib/model_migration.py,
ADR 0057): what `--write` puts into the operator's files, when an upgrade moves, and what the
shell step of `upgrade` does with it. With the installation of test_agentgateway.py, where
LiteLLM serves the consumers."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import test_agentgateway_standalone as standalone
import test_model_config as models
import yaml
from install_helpers import REPO, Installation, run_cli
from test_cluster import NODE_FLAGS
from test_model_config import _litellm, _render, _served
from test_topology import FULL

from lib import (
    cli,
    common,
    gateway_address,
    model_config,
    model_file,
    model_gateway,
    model_migration,
    topology,
)

_stored = standalone._stored
prepared, installation = models.prepared, models.installation  # the fixtures


class Admin(standalone.DatabaseLiteLLM):
    """LiteLLM with models, keys and teams of its database."""

    def __init__(self, *models: dict, keys: tuple[dict, ...] = (), teams: tuple = ()) -> None:
        super().__init__(*models)
        self.teams = list(teams)
        for number, row in enumerate(keys):
            self.keys[str(number)] = dict(row)


def _key(alias: str, *models: str, **more) -> dict:
    return {"key_alias": alias, "models": list(models), **more}


# What LiteLLM holds of its own accord: no key or team of the operator.
_OWN_ACCORD = (
    _key(model_gateway.key_alias("papaia-work"), "papaia-chat"),
    _key("", team_id="litellm-dashboard"),
    _key("old", expires="2020-01-01T00:00:00+00:00"),
)


def _from_before(inst, **root: str) -> None:
    """The root .env of an installation no gateway was ever named for, on one host."""
    path = inst.config / ".env"
    lines = path.read_bytes().splitlines(keepends=True)
    name = f"{gateway_address.SETTING}=".encode()
    path.write_bytes(b"".join(line for line in lines if not line.startswith(name)))
    common.write_env_file(path, root)


def _move(inst, admin, *, answer: bool | None = None, since: str = "1.16.2"):
    """(the options or None, what was said, the defaults of the questions)."""
    said: list[str] = []
    defaults: list[bool] = []

    def ask(question: str, default: bool) -> bool:
        said.append(question)
        defaults.append(default)
        return default if answer is None else answer

    unattended = answer is None
    options = model_migration.move(
        inst.config, inst.repo, since, lambda: admin,
        ask=None if unattended else ask, say=said.append)
    return options, "\n".join(said), defaults


_SWITCH = ["--model-gateway=agentgateway"]


def test_an_installation_with_nothing_of_its_own_moves(installation):
    _from_before(installation)
    options, said, _ = _move(installation, Admin(keys=_OWN_ACCORD))
    assert options == _SWITCH, said
    assert "no budgets" in said and "usage history" in said and "images" in said

    asked: list[bool] = []
    options = model_migration.move(
        installation.config, installation.repo, "1.16.0", lambda: Admin(keys=_OWN_ACCORD),
        ask=lambda question, default: asked.append(default) or default, say=lambda line: None)
    assert options == _SWITCH and asked == [True], "one confirmation, yes by default"
    options, _, _ = _move(installation, Admin(), answer=False)
    assert options is None


def test_what_litellm_holds_keeps_it_without_a_yes(installation):
    _from_before(installation)
    admin = Admin(_stored("team-db"), keys=(_key("CI tool", "team-db"),),
                  teams=({"team_id": "1", "team_alias": "research"},))
    before = (installation.config / ".env").read_bytes()

    options, said, _ = _move(installation, admin)
    assert options is None
    for named in ("model 'team-db'", "key 'CI tool'", "team 'research'", "migrate-report"):
        assert named in said, said

    options, _, _ = _move(installation, admin, answer=False)
    assert options is None
    options, _, defaults = _move(installation, admin, answer=True)
    assert options == _SWITCH and defaults == [False], "what stays behind is no by default"
    assert (installation.config / ".env").read_bytes() == before


def test_a_named_litellm_is_left_on_a_yes_only(installation):
    common.write_env_file(installation.config / ".env",
                          {gateway_address.SETTING: gateway_address.LITELLM})
    options, said, _ = _move(installation, Admin())
    assert options is None and "is named" in said
    asked: list[bool] = []
    model_migration.move(
        installation.config, installation.repo, "1.16.0", lambda: Admin(),
        ask=lambda question, default: asked.append(default) or default, say=lambda line: None)
    assert asked == [False]


def test_which_upgrades_move(installation):
    _from_before(installation)
    options, said, _ = _move(installation, Admin(), since="1.15.3")
    assert options is None and "setup --model-gateway=agentgateway" in said
    assert _move(installation, Admin(), since="1.17.0")[:2] == (None, "")
    common.write_env_file(installation.config / ".env",
                          {gateway_address.SETTING: gateway_address.AGENTGATEWAY})
    assert _move(installation, Admin())[:2] == (None, "")


def test_a_distributed_installation_moves_as_well(tmp_path: Path):
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL, *NODE_FLAGS)
    assert topology.is_distributed(inst.config)

    options, said, _ = _move(inst, Admin(keys=_OWN_ACCORD))

    assert options == _SWITCH, said
    assert "its own address goes away" in said
    inst.setup(*options)
    run_cli(inst.repo, inst.config, "render")
    profiles = common.parse_env_file(inst.config / ".env")["COMPOSE_PROFILES"].split(",")
    assert topology.is_distributed(inst.config)
    assert "agentgateway" in profiles and "litellm" not in profiles


def test_behind_an_own_proxy_the_move_needs_the_word(installation):
    _from_before(installation, REVERSE_PROXY_PROVIDER="external_proxy")
    options, said, _ = _move(installation, Admin())
    assert options is None and "forward" in said
    options, _, _ = _move(installation, Admin(), answer=True)
    assert options == [*_SWITCH, gateway_address.FORWARDS_FLAG]


def test_a_litellm_that_cannot_be_asked_keeps_it(installation):
    _from_before(installation)

    def down():
        raise model_gateway.Unavailable("LiteLLM does not run")

    said: list[str] = []
    assert model_migration.move(installation.config, installation.repo, "1.16.0", down,
                                ask=None, say=said.append) is None
    assert "LiteLLM does not run" in "\n".join(said)


_TYPED_KEYS = """\
# Keys of the team.
keys:
  - name: kept   # as typed
    models:
    - team-db
"""


def _write_keys_file(inst, text: str) -> Path:
    path = inst.config / model_file.KEYS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _database() -> Admin:
    return Admin(
        _stored("team-db", input_cost_per_token=1.5e-07, output_cost_per_token=6e-07),
        _stored("cloud", model="bedrock/titan"),
        keys=(*_OWN_ACCORD, _key("Everything"), _key("one model", "team-db", "gone"),
              _key("kept", "team-db")),
    )


def test_write_puts_models_and_keys_into_files_start_takes(installation):
    common.write_env_file(installation.config / ".env",
                          {"PAPAIA_MODEL_DATABASE_ROUTES": "team-db=public,other=internal"})
    keys = _write_keys_file(installation, _TYPED_KEYS)

    lines = "\n".join(model_migration.write(installation.config, installation.repo, _database()))

    assert "model 'team-db': written" in lines and "NOT WRITTEN 'cloud'" in lines
    env = common.parse_env_file(installation.config / ".env")
    assert env["PAPAIA_MODEL_DATABASE_ROUTES"] == "other=internal", "its class is in the file now"
    assert keys.read_text(encoding="utf-8").startswith(_TYPED_KEYS), "what was there stays"
    found = {name: models for name, models, _ in model_file.keys(installation.config)}
    assert found["kept"] == ["team-db"] and found["one-model"] == ["team-db"]
    assert "team-db" in found["everything"] and "papaia-chat" in found["everything"]

    # With agentgateway as the gateway, the render takes both files as they are.
    common.write_env_file(installation.config / ".env", {
        gateway_address.SETTING: gateway_address.AGENTGATEWAY,
        gateway_address.ALIAS_KEY: gateway_address.STANDBY_ALIAS})
    _render(installation)
    assert "team-db" in _served(installation)
    params = _litellm(installation)["team-db"]["litellm_params"]
    assert params["input_cost_per_token"] == 1.5e-07
    assert params["output_cost_per_token"] == 6e-07
    assert set(found["everything"]) <= set(_served(installation)), "no name it leaves out"

    # A second run changes nothing: everything it can take over is there.
    before = keys.read_bytes()
    again = "\n".join(model_migration.write(installation.config, installation.repo, _database()))
    assert keys.read_bytes() == before and "written" not in again.replace("NOT WRITTEN", "")
    outstanding = model_migration.inventory(
        installation.config, _database(), installation.repo).outstanding(installation.config)
    assert outstanding == ["model 'cloud'"]


def test_one_model_that_cannot_be_declared_stops_no_other(installation):
    admin = Admin(
        _stored("team-local"),
        _stored("team-lan", api_base="https://inference.example.lan:8443/v1"),
        _stored("team-name", api_base="http://gpu.example.lan:8000/v1"),
    )

    lines = "\n".join(model_migration.write(installation.config, installation.repo, admin,
                                            declare=True))

    written = {item["name"] for item in model_file.raw_models(installation.config)}
    assert written == {"team-local", "team-lan"}, lines
    assert "NOT WRITTEN 'team-name'" in lines and "plain http" in lines
    env = common.parse_env_file(installation.config / ".env")
    assert env["PAPAIA_MODEL_TRUSTED_ENDPOINTS"] == "https://inference.example.lan:8443"
    _render(installation)


def test_without_the_word_no_server_is_declared(installation):
    lines = "\n".join(model_migration.write(
        installation.config, installation.repo,
        Admin(_stored("team-lan", api_base="https://inference.example.lan:8443/v1"))))
    assert "--declare-servers declares it" in lines, lines
    assert not (installation.config / model_file.MODELS_FILE).exists()


def test_two_keys_of_one_name_and_keys_that_are_over(installation):
    admin = Admin(keys=(
        _key("CI tool", "papaia-chat", expires="2099-01-01T00:00:00+00:00"),
        _key("ci-tool", "papaia-chat"), _key("stopped", "papaia-chat", blocked=True),
    ))

    lines = "\n".join(model_migration.write(installation.config, installation.repo, admin))

    assert [name for name, _, _ in model_file.keys(installation.config)] == ["ci-tool"]
    assert "not carried over" in lines and "another key has the name ci-tool" in lines
    assert "stopped" not in lines
    outstanding = model_migration.inventory(
        installation.config, admin, installation.repo).outstanding(installation.config)
    assert outstanding == ["key 'ci-tool': models 'papaia-chat'"]


def test_write_creates_the_key_file(installation):
    model_migration.write(installation.config, installation.repo,
                          Admin(keys=(_key("tool", "papaia-chat"),)))
    path = installation.config / model_file.KEYS_FILE
    assert yaml.safe_load(path.read_text(encoding="utf-8")) == {
        "keys": [{"name": "tool", "models": ["papaia-chat"]}]}
    _render(installation)


@pytest.mark.parametrize("text", ["keys: [{name: a, models: [papaia-chat]}]\n",
                                  "keys:\n  - name: a\n    models: [papaia-chat]\n...\n"])
def test_a_key_file_that_cannot_be_extended_stays_as_it_is(installation, text):
    path = _write_keys_file(installation, text)
    with pytest.raises((model_gateway.ModelGatewayError, model_file.ModelFileError)):
        model_migration.write(installation.config, installation.repo,
                              Admin(keys=(_key("tool", "papaia-chat"),)))
    assert path.read_text(encoding="utf-8") == text


def test_write_waits_for_a_second_person(installation):
    _render(installation)
    cli.main(["--repo-root", str(installation.repo), "--config-dir", str(installation.config),
              "settings-set", "--key=approvals.four_eyes", "--value=on"])
    admin = Admin(_stored("team-db"),
                  keys=(_key("all"), _key("db", "team-db"), _key("chat", "papaia-chat")))

    lines = "\n".join(model_migration.write(installation.config, installation.repo, admin))

    assert "waits for a second person" in lines and "model 'team-db': written" not in lines
    assert not (installation.config / model_file.MODELS_FILE).exists()
    assert [name for name, _, _ in model_file.keys(installation.config)] == ["chat"]
    assert model_config.show(installation.config, installation.repo)["pending"]


def test_the_commands_of_the_move(installation, monkeypatch, capsys):
    monkeypatch.setattr(model_gateway, "connect", lambda config_dir: Admin(_stored("team-db")))
    argv = ["--repo-root", str(installation.repo), "--config-dir", str(installation.config)]
    assert cli.main([*argv, "model-migrate-report"]) == 0
    assert yaml.safe_load(capsys.readouterr().out)["models"][0]["name"] == "team-db"
    assert cli.main([*argv, "model-migrate-report", "--declare-servers"]) == 2
    assert cli.main([*argv, "model-migrate-report", "--write"]) == 0
    assert "written" in capsys.readouterr().out

    _from_before(installation)
    assert cli.main([*argv, "model-gateway-move", "--from=1.16.0"]) == 0
    assert capsys.readouterr().out.split() == _SWITCH
    assert cli.main([*argv, "model-gateway-move", "--from=1.17.0"]) == cli.MODEL_GATEWAY_STAYS


# ── the step of `upgrade` ──────────────────────────────────────────────────

_HARNESS = """
set -euo pipefail
source "@SH@/log.sh"; source "@SH@/prompt.sh"; source "@SH@/upgrade.sh"
CONFIG_DIR=/nowhere
py_cli() { @PY_CLI@; }
cmd_setup() { echo "setup $*"; @SETUP@; echo "setup done"; }
cmd_start() { echo "start $*"; @START@; }
_upgrade_move_gateway 1.16.0 0 0
echo "step over"
"""
_MOVES = 'printf "%s\\n" --model-gateway=agentgateway'


def _step(*, py_cli: str = _MOVES, setup: str = ":", start: str = "return 0"):
    script = (_HARNESS.replace("@SH@", (REPO / "tools" / "lib" / "sh").as_posix())
              .replace("@PY_CLI@", py_cli).replace("@SETUP@", setup).replace("@START@", start))
    done = subprocess.run([shutil.which("bash") or "bash", "-c", script], capture_output=True,
                          text=True, timeout=60, check=False, stdin=subprocess.DEVNULL)
    return done.returncode, done.stdout + done.stderr


def test_the_upgrade_step_leaves_alone_what_stays():
    for nothing in ("return 10", ":"):
        code, said = _step(py_cli=nothing)
        assert code == 0 and "step over" in said and "setup" not in said, (nothing, said)


def test_the_upgrade_step_moves_and_starts():
    code, said = _step()
    assert code == 0, said
    assert "setup -y --model-gateway=agentgateway --config-dir=/nowhere" in said
    assert "start --addons --config-dir=/nowhere" in said and "agentgateway serves" in said
    assert _step(start="return 4")[0] == 0


def test_a_setup_that_fails_on_its_way_moves_nothing():
    code, said = _step(setup="false; echo ran-past")
    assert code == 0 and "ran-past" not in said, said
    assert "not moved" in said and "start " not in said and "step over" in said


def test_a_start_that_fails_goes_back_to_litellm():
    once = 'if [ -e "$mark" ]; then return 0; fi; : > "$mark"; return 1'
    code, said = _step(start=f'mark="${{TMPDIR:-/tmp}}/papaia-move-$$"; {once}')
    assert code == 0 and "setup -y --model-gateway=litellm" in said and "serves again" in said
    code, said = _step(start="return 1")
    assert code == 1 and "did not come back" in said and "step over" not in said, said
