"""The questions of `addon install` at a terminal, and how an install with open values ends.

An answer is taken only when it is there and fits `type` and `pattern` of its prompt
(Fidonis/papaia#1133); a prompt with `optional: true` takes an empty one. Without a terminal
nothing is checked and nothing fails: the open values are named, and the command does not
end like a complete installation.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from lib import addons, cli
from tests.test_addon_start_placeholders import _addon, _install
from tests.test_addon_upgrade_cli import _run

UUID = "0b5c8a52-6f0e-4d4e-9a77-2f1f3e1d2c3b"


def _asked(tmp_path: Path, monkeypatch, cfg: dict, *answers: str | type[EOFError],
           core_env: str = "") -> dict[str, str]:
    """What the install stores for one CHANGE_ME key; every answer has to be asked for."""
    (tmp_path / ".env").write_text(core_env, encoding="utf-8")
    bundle = tmp_path / "bundle.env"
    bundle.write_text("KEY=CHANGE_ME\n", encoding="utf-8")
    left = list(answers)

    def answer(_question: str) -> str:
        assert left, "asked once more than there are answers"
        given = left.pop(0)
        if given is EOFError:
            raise EOFError
        return str(given)

    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", answer)
    updates = addons.prompt_change_me_vars(bundle, {"env_prompts": {"KEY": cfg}}, tmp_path)
    assert left == [], "an answer was taken that had to be asked again"
    return updates


@pytest.mark.parametrize("cfg, refused, taken", [
    ({}, "", "x"),
    ({"type": "url", "pattern": "^https://[^/]+$"}, "", "https://flow.example.com"),
    ({"type": "url", "pattern": "^https://[^/]+$"}, "abc", "https://flow.example.com"),
    ({"type": "url", "pattern": "^https://[^/]+$"}, "https://flow.example.com/x",
     "https://flow.example.com"),
    ({"type": "url"}, "abc", "http://docs.example.com:8010/x"),
    ({"type": "url"}, "ftp://docs.example.com", "https://docs.example.com"),
    ({"type": "url"}, "https://[docs", "https://docs.example.com"),
    ({"type": "text", "pattern": "^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"}, "admin", UUID),
    ({"pattern": "[a-z]+"}, "abc1", "abc"),  # the whole value, as in papaia-manager
    ({"type": "integer"}, "8o10", "8010"),
    ({"type": "decimal"}, "1,5", "1.5"),
    ({"type": "decimal"}, "nan", "0.5"),
])
def test_an_answer_that_does_not_fit_is_asked_again_with_the_hint(
    tmp_path, monkeypatch, capsys, cfg, refused, taken
):
    updates = _asked(tmp_path, monkeypatch, {**cfg, "hint": "as the browser sees it"},
                     refused, taken)

    assert updates == {"KEY": taken}
    assert "as the browser sees it" in capsys.readouterr().out


def test_an_optional_prompt_takes_an_empty_answer_and_no_wrong_one(tmp_path, monkeypatch):
    cfg = {"type": "url", "optional": True}
    assert _asked(tmp_path, monkeypatch, cfg, "") == {"KEY": ""}
    assert _asked(tmp_path, monkeypatch, cfg, "abc", "") == {"KEY": ""}


def test_enter_takes_the_default_as_it_is(tmp_path, monkeypatch):
    """Also one that does not fit: it is the manifest's or the core's, and an install without
    a terminal takes the same."""
    cfg = {"type": "url", "pattern": "^https://[^/]+$", "default_from_core": "OIDC_ISSUER"}
    core_env = "OIDC_ISSUER=http://localhost:8110/realms/papaia\n"
    assert _asked(tmp_path, monkeypatch, cfg, "", core_env=core_env) == {
        "KEY": "http://localhost:8110/realms/papaia"}
    assert _asked(tmp_path, monkeypatch, {"type": "integer", "default": 0}, "") == {"KEY": "0"}


def test_end_of_input_leaves_the_value_open(tmp_path, monkeypatch):
    """Whoever does not know a value yet finishes the install; `addon start` refuses."""
    assert _asked(tmp_path, monkeypatch, {"type": "url"}, "abc", EOFError) == {}


def test_a_pattern_that_is_no_regular_expression_refuses_no_answer(tmp_path, monkeypatch):
    assert _asked(tmp_path, monkeypatch, {"pattern": "^[a-z"}, "abc") == {"KEY": "abc"}


def _open_values(repo_root: Path, config_dir: Path, capsys) -> list[str]:
    capsys.readouterr()
    assert cli.main(["--repo-root", str(repo_root), "--config-dir", str(config_dir),
                     "addon-open-values", "--name=paperless"]) == 0
    return capsys.readouterr().out.split()


def test_without_a_terminal_the_open_values_are_named(tmp_path, repo_root, config_dir, capsys):
    addon = _addon(tmp_path, extra_env="MAIL_URL=CHANGE_ME\nSPARE=CHANGE_ME\n",
                   prompts={"MAIL_URL": {"type": "url"}, "SPARE": {"optional": True}})
    bundle = _install(repo_root, config_dir, addon)

    # Not the secret copied from Keycloak later, and not what may stay open.
    assert _open_values(repo_root, config_dir, capsys) == ["PAPERLESS_PUBLIC_URL", "MAIL_URL"]

    text = bundle.read_text(encoding="utf-8")
    bundle.write_text(text.replace("_URL=CHANGE_ME", "_URL=https://x.example.test"), "utf-8")
    assert _open_values(repo_root, config_dir, capsys) == []


_OPEN = """
eval "_harness_$(declare -f py_cli)"
py_cli() {
    if [ "$1" = addon-open-values ]; then printf 'PUBLIC_URL\\nTENANT\\n'; return; fi
    _harness_py_cli "$@"
}
"""


def _installed(tmp_path: Path, before: str = "") -> subprocess.CompletedProcess[str]:
    return _run(tmp_path, f"{before}\ncmd_addon_install paperless --path=@V2@")[0]


def test_an_install_with_open_values_does_not_end_like_a_complete_one(tmp_path):
    done = _installed(tmp_path, _OPEN)

    assert done.returncode == 0, done.stderr  # registered, as before
    assert "addon install complete" not in done.stdout
    assert "no value yet for PUBLIC_URL TENANT" in done.stderr
    assert "addons/paperless/.env" in done.stderr


def test_an_install_without_open_values_is_complete(tmp_path):
    done = _installed(tmp_path)

    assert done.returncode == 0, done.stderr
    assert "OK: addon install complete: paperless" in done.stdout
