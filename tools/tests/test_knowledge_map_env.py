"""The variables of the knowledge map server against the profile `knowledge-map`.

`src/ai/knowledge-map/service-env.json` is generated from the source of the pinned image
(`python -m lib.knowledge_map_env generate`): every name the server reads, with the image
and its source commit. `knowledge_map_env.check` passes only when the service sets each of
them or the name is on the core's default list with a reason, when none of the settings
the image refuses to start with is set, and when the service runs the listed image. The
checks read the real checkout, so a drift fails CI; the drift cases run against copies.
"""

from __future__ import annotations

import json
import shutil
import textwrap
from pathlib import Path

import pytest
import yaml

from lib import common, knowledge_map_access, knowledge_map_env

REPO = Path(__file__).resolve().parents[2]
PROFILE_DIR = REPO / "src" / "ai" / "knowledge-map"
SERVICE = knowledge_map_env.SERVICE


def _compose(root: Path = REPO) -> dict:
    return yaml.safe_load((root / knowledge_map_env.COMPOSE_REL).read_text(encoding="utf-8"))


def _env_list(root: Path = REPO) -> dict:
    return json.loads((root / knowledge_map_env.ENV_LIST_REL).read_text(encoding="utf-8"))


def _copy(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    for rel in (
        knowledge_map_env.COMPOSE_REL,
        knowledge_map_env.ENV_EXAMPLE_REL,
        knowledge_map_env.ENV_LIST_REL,
    ):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, root / rel)
    return root


def _rewrite_compose(root: Path, change) -> None:
    doc = _compose(root)
    change(doc)
    path = root / knowledge_map_env.COMPOSE_REL
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def _rewrite_list(root: Path, change) -> None:
    doc = _env_list(root)
    change(doc)
    path = root / knowledge_map_env.ENV_LIST_REL
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _environment(root: Path = REPO) -> dict:
    return _compose(root)["services"][SERVICE]["environment"]


# ── the real checkout ────────────────────────────────────────────────────────


def test_the_checkout_passes_the_check():
    assert knowledge_map_env.check(REPO) == []


def test_every_name_the_server_reads_is_set_or_kept_at_its_default_with_a_reason():
    reads = set(_env_list()["reads"])
    environment = set(_environment())
    defaults = knowledge_map_env.DEFAULTS
    never = knowledge_map_env.NEVER_SET
    for name, reason in {**defaults, **never}.items():
        assert len(reason) >= 20, name
    assert reads <= environment | set(defaults) | set(never)
    assert not environment & set(defaults)
    assert not environment & set(never)
    # The settings of the check chain are decided on, one way or the other.
    for name in ("OIDC_AUDIENCE", "AUTHZ_TRUST", "AUTHZ_ALLOWLIST_FILE", "KM_CATALOG_FILE",
                 "OIDC_JWKS_CACHE_TTL", "AUTHZ_UPSTREAM_ORIGINS"):
        assert name in reads, name
        assert name in environment or name in defaults, name


def test_the_service_runs_the_listed_image_with_its_source_commit():
    listed = _env_list()
    assert listed["format"] == knowledge_map_env.FORMAT
    assert listed["source"]["repository"] == "papaia-knowledge-map"
    commit = listed["source"]["commit"]
    assert len(commit) == 40 and int(commit, 16) >= 0
    assert _compose()["services"][SERVICE]["image"] == listed["image"]
    assert listed["image"].startswith("ghcr.io/fidonis/papaia-knowledge-map:0.3.0@sha256:")
    text = (PROFILE_DIR / "docker-compose.yml").read_text(encoding="utf-8")
    assert f"papaia-knowledge-map {commit[:7]}" in text


def test_the_settings_of_the_check_chain_take_one_audience_and_the_core_lists():
    environment = _environment()
    assert environment["OIDC_AUDIENCE"] == "mcp-knowledge-map"
    assert environment["AUTHZ_TRUST"] == "platform"
    assert environment["AUTHZ_ALLOWLIST_FILE"] == knowledge_map_access.MOUNTED_FILE
    assert environment["KM_CATALOG_FILE"] == "/run/papaia/platform/services.json"
    # The image's range: a default outside it would stop the server.
    default = environment["OIDC_JWKS_CACHE_TTL"].split(":-", 1)[1].rstrip("}")
    assert 30 <= int(default) <= 3600


def test_the_dropped_settings_are_offered_nowhere():
    example = common.parse_env_file(PROFILE_DIR / ".env.example")
    text = (PROFILE_DIR / "docker-compose.yml").read_text(encoding="utf-8")
    for name in (*knowledge_map_env.DROPPED, *knowledge_map_env.NEVER_SET):
        assert name not in example, name
        assert name not in _environment(), name
    for name in knowledge_map_env.DROPPED:
        assert name not in text, name


# ── the check fails on every drift ───────────────────────────────────────────


def test_a_read_name_neither_set_nor_on_the_default_list_fails(tmp_path):
    root = _copy(tmp_path)
    _rewrite_list(root, lambda d: d["reads"].append("KM_NEW_SETTING"))
    problems = knowledge_map_env.check(root)
    assert any("KM_NEW_SETTING" in p and "neither set" in p for p in problems)


@pytest.mark.parametrize("name", ["OIDC_ALLOWED_AZP", "OIDC_ROLES_CLAIM"])
def test_a_setting_the_image_refuses_to_start_with_fails(tmp_path, name):
    root = _copy(tmp_path)
    _rewrite_compose(
        root, lambda d: d["services"][SERVICE]["environment"].update({name: "roles"})
    )
    problems = knowledge_map_env.check(root)
    assert any(name in p and "never be set" in p for p in problems)


@pytest.mark.parametrize("name", ["KM_EXTRA_AUDIENCES", "KM_ALLOWED_AZP", "OIDC_ALLOWED_AZP"])
def test_a_dropped_setting_in_the_env_example_fails(tmp_path, name):
    root = _copy(tmp_path)
    path = root / knowledge_map_env.ENV_EXAMPLE_REL
    path.write_text(path.read_text(encoding="utf-8") + f"{name}=\n", encoding="utf-8")
    problems = knowledge_map_env.check(root)
    assert any(name in p and ".env.example" in p for p in problems)


def test_a_dropped_setting_in_the_compose_file_fails(tmp_path):
    root = _copy(tmp_path)
    _rewrite_compose(
        root,
        lambda d: d["services"][SERVICE]["environment"].update(
            OIDC_AUDIENCE="mcp-knowledge-map,${KM_EXTRA_AUDIENCES:-}"
        ),
    )
    problems = knowledge_map_env.check(root)
    assert any("KM_EXTRA_AUDIENCES" in p for p in problems)


def test_a_name_the_image_does_not_read_fails(tmp_path):
    root = _copy(tmp_path)
    _rewrite_compose(
        root, lambda d: d["services"][SERVICE]["environment"].update(KM_UNKNOWN="1")
    )
    problems = knowledge_map_env.check(root)
    assert any(SERVICE in p and "KM_UNKNOWN" in p for p in problems)


def test_a_default_that_is_set_as_well_fails(tmp_path):
    root = _copy(tmp_path)
    _rewrite_compose(
        root, lambda d: d["services"][SERVICE]["environment"].update(KM_MAX_K="8")
    )
    problems = knowledge_map_env.check(root)
    assert any("KM_MAX_K" in p and "decide for one" in p for p in problems)


def test_a_default_for_a_name_the_image_no_longer_reads_fails(tmp_path):
    root = _copy(tmp_path)
    _rewrite_list(root, lambda d: d["reads"].remove("KM_MAX_K"))
    problems = knowledge_map_env.check(root)
    assert any("KM_MAX_K" in p and "no longer read" in p for p in problems)


def test_another_image_fails(tmp_path):
    root = _copy(tmp_path)
    other = "ghcr.io/fidonis/papaia-knowledge-map:0.2.0@sha256:" + "b" * 64
    _rewrite_compose(root, lambda d: d["services"][SERVICE].update(image=other))
    problems = knowledge_map_env.check(root)
    assert any(SERVICE in p and "listed image" in p for p in problems)


def test_a_floating_list_image_fails(tmp_path):
    root = _copy(tmp_path)
    _rewrite_list(root, lambda d: d.update(image="ghcr.io/fidonis/papaia-knowledge-map:0.3.0"))
    problems = knowledge_map_env.check(root)
    assert any("not pinned by digest" in p for p in problems)


def test_the_cli_check_exits_non_zero_on_drift(tmp_path, capsys):
    root = _copy(tmp_path)
    assert knowledge_map_env.main(["check", "--repo", str(root)]) == 0
    _rewrite_list(root, lambda d: d["reads"].append("KM_NEW_SETTING"))
    assert knowledge_map_env.main(["check", "--repo", str(root)]) == 1
    assert "KM_NEW_SETTING" in capsys.readouterr().err


def test_the_image_pins_name_the_generator_of_the_list():
    from lib import image_pins

    assert image_pins.SERVICE_ENV_GENERATORS[
        knowledge_map_env.ENV_LIST_REL.as_posix()
    ] == "lib.knowledge_map_env"


# ── the list is generated, not written by hand ───────────────────────────────

_CONFIG = '''
def settings(env):
    if env.get("OIDC_ALLOWED_AZP") is not None:
        raise ValueError("OIDC_ALLOWED_AZP is no longer read")
    return env["OIDC_ISSUER_URL"], env.get("KM_MAP_DIR", "/map"), env.get("LOG_LEVEL")
'''

_SERVER = '''
PORT = "MCP_PORT"
# A message is not a name: "set AUTHZ_TRUST to platform".
TRUST = "AUTHZ_TRUST"
OTHER = "CONNECT_PORT"
'''

_TEST = '''
def test_it(monkeypatch):
    monkeypatch.setenv("KM_ONLY_IN_TESTS", "1")
'''


def _source(tmp_path: Path) -> Path:
    src = tmp_path / "papaia-knowledge-map" / "src"
    (src / "mcp_app").mkdir(parents=True)
    (src / "tests").mkdir()
    (src / "config.py").write_text(textwrap.dedent(_CONFIG), "utf-8")
    (src / "mcp_app" / "server.py").write_text(textwrap.dedent(_SERVER), "utf-8")
    (src / "tests" / "test_config.py").write_text(textwrap.dedent(_TEST), "utf-8")
    return tmp_path / "papaia-knowledge-map"


def test_the_generator_reads_every_name_of_the_server_but_not_of_its_tests(tmp_path):
    image = "ghcr.io/fidonis/papaia-knowledge-map:0.3.0@sha256:" + "a" * 64
    listed = knowledge_map_env.generate(_source(tmp_path), image=image, commit="1" * 40)
    assert listed == {
        "format": knowledge_map_env.FORMAT,
        "image": image,
        "source": {"repository": "papaia-knowledge-map", "commit": "1" * 40},
        "reads": [
            "AUTHZ_TRUST",
            "KM_MAP_DIR",
            "LOG_LEVEL",
            "MCP_PORT",
            "OIDC_ALLOWED_AZP",
            "OIDC_ISSUER_URL",
        ],
        "runtime": list(knowledge_map_env.RUNTIME_READS),
    }


def test_the_generator_refuses_a_floating_image_a_short_commit_and_no_server(tmp_path):
    source = _source(tmp_path)
    floating = "ghcr.io/fidonis/papaia-knowledge-map:0.3.0"
    with pytest.raises(knowledge_map_env.KnowledgeMapEnvError, match="digest"):
        knowledge_map_env.generate(source, image=floating, commit="1" * 40)
    image = floating + "@sha256:" + "a" * 64
    with pytest.raises(knowledge_map_env.KnowledgeMapEnvError, match="40-character"):
        knowledge_map_env.generate(source, image=image, commit="1234567")
    with pytest.raises(knowledge_map_env.KnowledgeMapEnvError, match="config.py"):
        knowledge_map_env.generate(tmp_path / "elsewhere", image=image, commit="1" * 40)
