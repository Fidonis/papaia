"""The speech routes of the profile voice for the workplace (Fidonis/papaia#956).

While the profile is on, the key of the workplace holds `voice-stt` and `voice-tts` and the
two audio routes of the gateway, and `infra/work/.env` names the routes, which is how the
workplace knows they are there. Without the profile it holds neither and `doctor` misses
nothing. The routes to the local engines take every data class; a route that an operator
points elsewhere takes the class the operator declares. LibreChat is not needed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from lib import common, doctor, model_gateway, model_routes, render_core
from tests import test_hosted_model as hosted
from tests.test_model_gateway import REAL_REPO, FakeLiteLLM
from tests.test_render_core import _install_voice_module

CHAT = ["papaia-chat", "papaia-structured"]
SPEECH = ["voice-stt", "voice-tts"]
TOP = "professional_secret"
WORK_ENV = (
    "WORK_SECRET_KEY=kept\n"
    'WORK_INSTALLATION_NAME="Example Org"\n'
    "WORK_LITELLM_API_KEY=\n"
    "# Speech routes of the profile voice.\n"
    "WORK_VOICE_STT_MODEL=\n"
    "WORK_VOICE_TTS_MODEL=\n"
)


def _install(repo_root: Path, config_dir: Path, profiles: str = "litellm,work,voice") -> None:
    hosted._setup(repo_root, config_dir)
    _install_voice_module(repo_root)
    hosted._stack_service(repo_root, "checker")
    work = config_dir / "infra" / "work" / ".env"
    work.parent.mkdir(parents=True, exist_ok=True)
    work.write_text(WORK_ENV, encoding="utf-8")
    _switch(repo_root, config_dir, profiles)


def _switch(repo_root: Path, config_dir: Path, profiles: str) -> None:
    # As .env.example ships it: the class of every route nobody decided about.
    hosted._set_root(config_dir, COMPOSE_PROFILES=profiles, PAPAIA_MODEL_MAX_CLASS="internal")
    render_core.render(config_dir, repo_root)


def _work_env(config_dir: Path) -> dict[str, str]:
    return common.parse_env_file(config_dir / "infra" / "work" / ".env")


def _sync(config_dir: Path, gateway: FakeLiteLLM) -> dict:
    model_gateway.sync(config_dir, REAL_REPO, gateway)
    (row,) = gateway.keys.values()
    return row


def _speech_findings(config_dir: Path) -> list[dict]:
    details = doctor.check_model_gateway_classes_file(config_dir, REAL_REPO).details
    found = details["above_route"] + details["without_route"] + details["undeclared"]
    return [item for item in found if item["alias"] in SPEECH]


def test_with_voice_and_without_librechat_the_workplace_holds_the_speech_routes(
    repo_root, config_dir
):
    _install(repo_root, config_dir)
    gateway = FakeLiteLLM()

    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == (["papaia-work"], [])

    routes = model_routes.read_route_file(config_dir)
    assert {alias: routes[alias] for alias in SPEECH} == {"voice-stt": TOP, "voice-tts": TOP}
    (row,) = gateway.keys.values()
    assert row["models"] == CHAT + SPEECH
    assert row["allowed_routes"] == list(
        model_gateway.MODULE_ROUTES + model_gateway.AUDIO_ROUTES
    )
    assert row["metadata"]["papaia_need_classes"] == {a: TOP for a in CHAT + SPEECH}
    env = _work_env(config_dir)
    assert env["WORK_VOICE_STT_MODEL"] == "voice-stt"
    assert env["WORK_VOICE_TTS_MODEL"] == "voice-tts"
    assert _speech_findings(config_dir) == []
    # A second start changes nothing.
    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == ([], [])


def test_naming_the_routes_leaves_every_other_line_of_the_env_as_it_is(repo_root, config_dir):
    _install(repo_root, config_dir)

    _sync(config_dir, FakeLiteLLM())

    text = (config_dir / "infra" / "work" / ".env").read_text(encoding="utf-8")
    assert "WORK_VOICE_STT_MODEL=voice-stt\n" in text
    assert "# Speech routes of the profile voice.\n" in text


def test_without_voice_the_key_reaches_no_speech_route_and_doctor_misses_nothing(
    repo_root, config_dir
):
    _install(repo_root, config_dir, "litellm,work")

    row = _sync(config_dir, FakeLiteLLM())

    assert row["models"] == CHAT
    assert row["allowed_routes"] == list(model_gateway.MODULE_ROUTES)
    env = _work_env(config_dir)
    assert env["WORK_VOICE_STT_MODEL"] == env["WORK_VOICE_TTS_MODEL"] == ""
    assert _speech_findings(config_dir) == []


def test_switching_voice_off_takes_the_routes_away(repo_root, config_dir):
    _install(repo_root, config_dir)
    gateway = FakeLiteLLM()
    model_gateway.sync(config_dir, REAL_REPO, gateway)

    _switch(repo_root, config_dir, "litellm,work")

    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == (["papaia-work"], [])
    (row,) = gateway.keys.values()
    assert row["models"] == CHAT
    assert row["allowed_routes"] == list(model_gateway.MODULE_ROUTES)
    env = _work_env(config_dir)
    assert env["WORK_VOICE_STT_MODEL"] == env["WORK_VOICE_TTS_MODEL"] == ""


@pytest.mark.parametrize(
    ("api_base", "declared", "expected"),
    [
        # The operator lowers the local engine with an entry of the same name.
        ("http://chatterbox:8004/v1", "confidential", "confidential"),
        # A further deployment elsewhere takes its declared class, or the default of the
        # installation, and the name gets the lowest class of its deployments.
        ("http://checker:8080/v1", "personal", "personal"),
        ("http://checker:8080/v1", None, "internal"),
    ],
)
def test_the_operator_decides_the_class_of_a_route_they_change(
    repo_root, config_dir, api_base, declared, expected
):
    _install(repo_root, config_dir)
    entry: dict = {
        "model_name": "voice-tts",
        "litellm_params": {"model": "hosted_vllm/tts-1", "api_base": api_base, "api_key": "x"},
    }
    if declared:
        entry["model_info"] = {model_routes.CLASS_KEY: declared}
    hosted._overlay(config_dir, entry)

    render_core.render(config_dir, repo_root)

    routes = model_routes.read_route_file(config_dir)
    assert routes["voice-tts"] == expected
    assert routes["voice-stt"] == TOP
    (finding,) = _speech_findings(config_dir)
    assert (finding["alias"], finding["route_class"]) == ("voice-tts", expected)


def test_no_other_route_takes_the_class_of_the_speech_engines(repo_root, config_dir):
    _install(repo_root, config_dir)
    hosted._overlay(config_dir, {
        "model_name": "local-chat",
        "litellm_params": {
            "model": "hosted_vllm/x", "api_base": "http://checker:8080/v1", "api_key": "x"
        },
    })

    render_core.render(config_dir, repo_root)

    assert model_routes.read_route_file(config_dir)["local-chat"] == "internal"


@pytest.mark.parametrize(
    ("module", "aliases"),
    [("flow", CHAT + SPEECH), ("papaia-work", CHAT), ("papaia-rag-search", SPEECH)],
)
def test_the_audio_routes_are_on_the_key_of_the_workplace_only(module, aliases):
    assert model_gateway.module_routes(module, aliases) == model_gateway.MODULE_ROUTES
