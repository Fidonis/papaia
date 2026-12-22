"""The embedding models of the RAG collections against the routes of the gateway (#915).

- the script runs inside the search server's container: it pages through the meta
  collection with Qdrant's api-key from the environment and prints names only;
- `upgrade` stops in its preflight for a model the installed configuration serves as an
  embedding route and the target's does not, warns for one that had no route before and when
  the models cannot be read;
- the overlay example of docs/rag.md renders to an embedding route.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from lib import backup_crypt, cli, hosted_model, model_routes, rag_models, render_core
from lib.status import CommandResult

REPO = Path(__file__).resolve().parents[2]
# Synthetic; never a real key.
API_KEY = "synthetic-qdrant-api-key-0000"

# ─────────────────────────────────────────────────────────────────────────
# the script, against a stand-in Qdrant
# ─────────────────────────────────────────────────────────────────────────


class Qdrant:
    """Serves `points/scroll` of one collection in pages of two points, and the list of the
    collections: `existing`, by default every collection a point names."""

    def __init__(self, points: list[dict], status: int = 200,
                 existing: list[str] | None = None):
        self.points = points
        self.status = status
        self.requests: list[tuple[str, dict, dict]] = []
        self.listings: list[tuple[str, dict]] = []
        if existing is None:
            existing = [p["payload"]["collection"] for p in points]
        self.existing = existing

    def __enter__(self) -> Qdrant:
        stand_in = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the name http.server calls
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                headers = {k.lower(): v for k, v in self.headers.items()}
                stand_in.requests.append((self.path, headers, body))
                if stand_in.status != 200:
                    self.send_response(stand_in.status)
                    self.end_headers()
                    self.wfile.write(b'{"status":{"error":"secret detail"}}')
                    return
                start = body.get("offset") or 0
                page = stand_in.points[start:start + 2]
                following = start + 2 if start + 2 < len(stand_in.points) else None
                answer = {"result": {"points": page, "next_page_offset": following}}
                data = json.dumps(answer).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802 - the name http.server calls
                headers = {k.lower(): v for k, v in self.headers.items()}
                stand_in.listings.append((self.path, headers))
                names = [{"name": name} for name in stand_in.existing]
                data = json.dumps({"result": {"collections": names}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.server.shutdown()
        self.server.server_close()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"


def _run_script(qdrant: Qdrant, meta: str | None = None) -> dict:
    env = {"QDRANT_URL": qdrant.url, "QDRANT_JWT_SECRET": API_KEY,
           "HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9"}
    if meta is not None:
        env["EMBEDDING_META_COLLECTION"] = meta
    argv = rag_models.read_argv("search")
    done = subprocess.run([sys.executable, *argv[4:]], env=env, capture_output=True,
                          text=True, timeout=60, check=False)  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert API_KEY not in done.stdout + done.stderr
    assert "secret detail" not in done.stdout + done.stderr
    return json.loads(done.stdout)


def _point(collection: str, model: str) -> dict:
    return {"id": collection, "payload": {"collection": collection, "embedding_model": model}}


def test_the_script_pages_through_the_meta_collection_with_the_api_key():
    points = [_point(f"c{i}", "papaia-embed" if i % 2 else "bge-m3") for i in range(5)]
    points.append({"id": "x", "payload": {"collection": "broken"}})
    with Qdrant(points) as qdrant:
        answer = _run_script(qdrant)
    assert answer == {"collections": [
        ["c0", "bge-m3"], ["c1", "papaia-embed"], ["c2", "bge-m3"], ["c3", "papaia-embed"],
        ["c4", "bge-m3"],
    ]}
    assert len(qdrant.requests) == 3
    for path, headers, body in qdrant.requests:
        assert path == "/collections/_collection_meta/points/scroll"
        assert headers["api-key"] == API_KEY
        assert body["with_vector"] is False
        assert body["with_payload"] == ["collection", "embedding_model"]
    assert [body.get("offset") for _, _, body in qdrant.requests] == [None, 2, 4]
    assert [(path, headers["api-key"]) for path, headers in qdrant.listings] == [
        ("/collections", API_KEY)]


def test_the_record_of_a_deleted_collection_is_left_out():
    points = [_point("docs", "papaia-embed"), _point("deleted", "bge-m3")]
    with Qdrant(points, existing=["docs", "_collection_meta"]) as qdrant:
        answer = _run_script(qdrant)
    assert answer == {"collections": [["docs", "papaia-embed"]]}


def test_the_script_takes_the_meta_collection_of_the_environment():
    with Qdrant([_point("docs", "bge-m3")]) as qdrant:
        _run_script(qdrant, meta="my meta")
    assert qdrant.requests[0][0] == "/collections/my%20meta/points/scroll"


def test_a_missing_meta_collection_means_no_collection_yet():
    with Qdrant([], status=404) as qdrant:
        assert _run_script(qdrant) == {"collections": []}


def test_a_refused_key_is_one_status_code_without_the_body():
    with Qdrant([], status=401) as qdrant:
        answer = _run_script(qdrant)
    assert answer == {"error": "http", "code": 401}


# ─────────────────────────────────────────────────────────────────────────
# reading the answer
# ─────────────────────────────────────────────────────────────────────────


class Docker:
    """Answers `docker ps` with the search server's id and `docker exec` with `answer`."""

    def __init__(self, answer: object = None, *, running: bool = True, exec_code: int = 0):
        self.answer = answer
        self.running = running
        self.exec_code = exec_code
        self.calls: list[list[str]] = []

    def __call__(self, cmd, timeout):
        cmd = list(cmd)
        self.calls.append(cmd)
        if cmd[:3] == ["docker", "ps", "-q"]:
            return CommandResult(0, "abc123\n" if self.running else "", "")
        if cmd[:2] == ["docker", "exec"]:
            text = self.answer if isinstance(self.answer, str) else json.dumps(self.answer)
            return CommandResult(self.exec_code, text + "\n", "")
        return CommandResult(127, "", f"unexpected {cmd}")


def test_the_command_names_no_secret_and_no_environment():
    argv = rag_models.read_argv("abc123")
    assert argv[:7] == ["docker", "exec", "abc123", "python", "-I", "-c", argv[6]]
    assert len(argv) == 7
    assert "-e" not in argv and "--env" not in argv
    assert "os.environ.get('QDRANT_JWT_SECRET'" in argv[6]
    assert "ProxyHandler({})" in argv[6]


def test_the_models_of_the_collections_are_read():
    docker = Docker({"collections": [["docs", "bge-m3"], ["wiki", "papaia-embed"]]})
    assert rag_models.read_collection_models("abc123", docker) == (
        {"docs": "bge-m3", "wiki": "papaia-embed"}, ""
    )


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        ({"error": "http", "code": 403}, "Qdrant answered with HTTP 403"),
        ({"error": "unreachable"}, "Qdrant did not answer the search server"),
        ({"error": "something"}, "qdrant-mcp gave no answer"),
        ({"collections": [["docs"]]}, "qdrant-mcp gave no answer"),
        ({"collections": [["docs", 7]]}, "qdrant-mcp gave no answer"),
        ({"collections": [], "body": "x"}, "qdrant-mcp gave no answer"),
        ("Traceback (most recent call last):", "qdrant-mcp gave no answer"),
    ],
)
def test_an_answer_that_does_not_hold_is_a_reason(answer, reason):
    assert rag_models.read_collection_models("abc123", Docker(answer)) == (None, reason)


def test_a_failed_exec_is_a_reason():
    models, reason = rag_models.read_collection_models("abc123", Docker({}, exec_code=126))
    assert models is None
    assert "exit 126" in reason


def test_the_message_names_models_and_collections_once_each():
    missing = rag_models.unrouted(
        {"docs": "bge-m3", "wiki": "bge-m3", "mail": "papaia-embed", "old": "e5\x1b[31m"},
        ["papaia-embed"],
    )
    assert missing == {"bge-m3": ["docs", "wiki"], "e5\x1b[31m": ["old"]}
    text = rag_models.unrouted_message(missing, "the gateway configuration")
    assert "bge-m3 (collections docs, wiki)" in text
    assert "e5[31m (collection old)" in text
    assert "\x1b" not in text
    assert "model_info.mode: embedding" in text
    assert rag_models.DOC in text


def test_a_long_list_of_collections_is_cut():
    models = {f"c{i:02d}": "bge-m3" for i in range(8)}
    text = rag_models.unrouted_message(rag_models.unrouted(models, []), "x")
    assert "c00, c01, c02, c03, c04 and 3 more" in text


# ─────────────────────────────────────────────────────────────────────────
# upgrade
# ─────────────────────────────────────────────────────────────────────────

ROUTES = yaml.safe_dump({"model_list": [
    {"model_name": "papaia-embed"},
    {"model_name": "papaia-chat"},
]})


def _config(tmp_path: Path, profiles: str = "rag,litellm") -> Path:
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    (config / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")
    return config


BGE = {"model_name": "bge-m3", "model_info": {"mode": "embedding"}}


def _installed(config: Path, *entries: dict) -> Path:
    """The rendered gateway configuration of the installed release: papaia-embed and
    `entries`."""
    path = config / model_routes.LITELLM_CONFIG
    path.parent.mkdir(parents=True, exist_ok=True)
    models = [{"model_name": "papaia-embed"}, *entries]
    path.write_text(yaml.safe_dump({"model_list": models}), encoding="utf-8")
    return config


def _rag_keys(config: Path, setting: str, value: str) -> None:
    for rel, line in (
        ("ai/litellm/.env", "LITELLM_MASTER_KEY=sk-synthetic-master"),
        ("ai/rag/.env", f"{setting}={value}"),
    ):
        (config / rel).parent.mkdir(parents=True, exist_ok=True)
        (config / rel).write_text(line + "\n", encoding="utf-8")


def test_a_route_the_target_would_take_away_stops_the_upgrade(tmp_path):
    config = _installed(_config(tmp_path), BGE)
    docker = Docker({"collections": [["docs", "bge-m3"], ["wiki", "papaia-embed"]]})
    findings, warnings = rag_models.upgrade_findings(config, ROUTES, run=docker)
    assert warnings == []
    [finding] = findings
    assert "no embedding route of the target release's gateway configuration" in finding
    assert "bge-m3 (collection docs)" in finding
    assert "wiki" not in finding
    assert "not known" not in finding
    ps = docker.calls[0]
    assert "label=com.docker.compose.project=papaia" in ps
    assert "label=com.docker.compose.service=qdrant-mcp" in ps


@pytest.mark.parametrize("entries", [(), ({"model_name": "bge-m3"},)],
                         ids=["not listed", "no embedding mode"])  # fmt: skip
def test_a_model_without_a_route_before_the_upgrade_only_warns(tmp_path, entries):
    config = _installed(_config(tmp_path), *entries)
    docker = Docker({"collections": [["docs", "bge-m3"]]})
    findings, warnings = rag_models.upgrade_findings(config, ROUTES, run=docker)
    assert findings == []
    [warning] = warnings
    assert "no embedding route before this upgrade either: bge-m3 (collection docs)" in warning
    assert "overlay/ai/litellm/config.yaml" in warning
    assert "model_info.mode: embedding" in warning
    assert rag_models.DOC in warning


def test_each_model_is_judged_on_its_own(tmp_path):
    config = _installed(_config(tmp_path), BGE)
    docker = Docker({"collections": [["docs", "bge-m3"], ["mail", "nomic"]]})
    findings, warnings = rag_models.upgrade_findings(config, ROUTES, run=docker)
    [finding], [warning] = findings, warnings
    assert "bge-m3 (collection docs)" in finding
    assert "nomic" not in finding
    assert "nomic (collection mail)" in warning
    assert "bge-m3" not in warning
    assert "This does not stop the upgrade" in warning


@pytest.mark.parametrize("text", [
    None,
    "model_list: [",
    "- just a list\n",
    "model_list:\n- model_name: bge-m3\n  model_info: broken\n",
], ids=["missing", "not yaml", "not a mapping", "malformed entry"])  # fmt: skip
def test_an_unreadable_installed_configuration_still_stops_the_upgrade(tmp_path, text):
    config = _config(tmp_path)
    if text is not None:
        path = config / model_routes.LITELLM_CONFIG
        path.parent.mkdir(parents=True)
        path.write_text(text, encoding="utf-8")
    docker = Docker({"collections": [["docs", "bge-m3"]]})
    findings, warnings = rag_models.upgrade_findings(config, ROUTES, run=docker)
    assert warnings == []
    [finding] = findings
    assert "bge-m3 (collection docs)" in finding
    assert "Whether this was so before the upgrade is not known" in finding
    assert "'papaia-ctl start' renders that file" in finding


@pytest.mark.parametrize("setting", ["QDRANT_MCP_EMBEDDING_API_KEY", "QI_EMBEDDING_API_KEY"])
def test_a_service_on_the_master_key_still_stops_the_upgrade(tmp_path, setting):
    config = _installed(_config(tmp_path))
    _rag_keys(config, setting, "sk-synthetic-master")
    docker = Docker({"collections": [["docs", "bge-m3"]]})
    findings, warnings = rag_models.upgrade_findings(config, ROUTES, run=docker)
    assert warnings == []
    [finding] = findings
    assert "still hold the gateway's master key" in finding
    # `start` takes the master key away: the entries have to come before it.
    assert finding.index("add the overlay entries first") < finding.index(
        "then run 'papaia-ctl start'"
    )


def test_a_service_on_a_module_key_does_not_stop_the_upgrade(tmp_path):
    config = _installed(_config(tmp_path))
    _rag_keys(config, "QI_EMBEDDING_API_KEY", "sk-synthetic-module")
    docker = Docker({"collections": [["docs", "bge-m3"]]})
    findings, warnings = rag_models.upgrade_findings(config, ROUTES, run=docker)
    assert findings == []
    assert "bge-m3" in warnings[0]


def test_collections_on_routes_pass(tmp_path):
    docker = Docker({"collections": [["wiki", "papaia-embed"]]})
    assert rag_models.upgrade_findings(_config(tmp_path), ROUTES, run=docker) == ([], [])


def test_an_overlay_entry_with_the_embedding_mode_is_a_route(tmp_path):
    text = yaml.safe_dump({"model_list": [
        {"model_name": "bge-m3", "model_info": {"mode": "embedding"}},
    ]})
    docker = Docker({"collections": [["docs", "bge-m3"]]})
    assert rag_models.upgrade_findings(_config(tmp_path), text, run=docker) == ([], [])


@pytest.mark.parametrize("profiles", ["litellm", "rag", ""])
def test_without_both_profiles_nothing_is_asked(tmp_path, profiles):
    docker = Docker({"collections": [["docs", "bge-m3"]]})
    assert rag_models.upgrade_findings(_config(tmp_path, profiles), ROUTES,
                                       run=docker) == ([], [])  # fmt: skip
    assert docker.calls == []


def test_a_refused_render_is_not_judged_again(tmp_path):
    docker = Docker({"collections": [["docs", "bge-m3"]]})
    assert rag_models.upgrade_findings(_config(tmp_path), None, run=docker) == ([], [])
    assert docker.calls == []


def test_a_search_server_that_does_not_run_is_a_warning(tmp_path):
    findings, warnings = rag_models.upgrade_findings(
        _config(tmp_path), ROUTES, run=Docker(running=False)
    )
    assert findings == []
    [warning] = warnings
    assert "could not be read (qdrant-mcp does not run)" in warning
    assert rag_models.DOC in warning


def test_a_qdrant_that_refuses_is_a_warning(tmp_path):
    findings, warnings = rag_models.upgrade_findings(
        _config(tmp_path), ROUTES, run=Docker({"error": "http", "code": 401})
    )
    assert findings == []
    assert "HTTP 401" in warnings[0]


def test_a_distributed_installation_is_not_checked(tmp_path, monkeypatch):
    monkeypatch.setattr(rag_models.topology, "is_distributed", lambda _config: True)
    docker = Docker({"collections": [["docs", "bge-m3"]]})
    findings, warnings = rag_models.upgrade_findings(_config(tmp_path), ROUTES, run=docker)
    assert findings == []
    assert "not checked on a distributed installation" in warnings[0]
    assert docker.calls == []


@pytest.fixture
def preflight(monkeypatch, tmp_path):
    """The preflight with every other check passing, the installed gateway configuration
    serving bge-m3 and the target's rendering ROUTES without it."""
    config = _installed(_config(tmp_path), BGE)
    (tmp_path / "src" / "ai" / "litellm").mkdir(parents=True)
    (tmp_path / "src" / "ai" / "litellm" / "config.yaml").write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(render_core, "BASE_RENDER_TARGETS", [model_routes.LITELLM_CONFIG])
    monkeypatch.setattr(render_core, "_active_layers", lambda _config: [])
    monkeypatch.setattr(render_core, "_effective_text", lambda *a, **k: ROUTES)
    monkeypatch.setattr(backup_crypt, "require_recipients", lambda _config: ["ops"])
    monkeypatch.setattr(cli, "_resolve_backup_dir", lambda _config, _override: tmp_path)
    monkeypatch.setattr(backup_crypt, "check_target", lambda _config, _dir: "id")
    monkeypatch.setattr(backup_crypt, "check_free_space", lambda _dir: None)
    docker = Docker({"collections": [["docs", "bge-m3"]]})
    monkeypatch.setattr(rag_models.status, "run_command", docker)
    return config, tmp_path


def test_the_preflight_stops_for_a_collection_without_a_route(preflight):
    config, target = preflight
    findings, warnings = cli.upgrade_preflight_findings(
        config, target, kept_restore_point=False, migrations_due=False
    )
    assert warnings == []
    [finding] = findings
    assert finding.startswith("the RAG collections embed with a model that is no embedding "
                              "route of the target release's gateway configuration: bge-m3")


def test_the_preflight_only_warns_while_migrations_are_due(preflight):
    config, target = preflight
    findings, warnings = cli.upgrade_preflight_findings(
        config, target, kept_restore_point=False, migrations_due=True
    )
    assert findings == []
    assert "bge-m3" in warnings[0]


@pytest.mark.parametrize(("entries", "status"), [((BGE,), 3), ((), 0)],
                         ids=["route taken away", "no route before"])  # fmt: skip
def test_the_preflight_command_stops_only_for_a_route_it_would_take_away(
    preflight, capsys, entries, status
):
    config, target = preflight
    _installed(config, *entries)
    args = argparse.Namespace(
        config_dir=str(config),
        repo_root=str(target),
        kept_restore_point=False,
        migrations_due=False,
        external_proxy_checked=False,
    )
    assert cli.cmd_upgrade_preflight(args) == status
    err = capsys.readouterr().err
    assert err.startswith("ERROR: " if status else "WARNING: ")
    assert "bge-m3" in err


def test_the_preflight_does_not_judge_a_refused_gateway_configuration(preflight, monkeypatch):
    def refused(*_a, **_k):
        raise render_core.RenderError("model gateway: broken")

    monkeypatch.setattr(render_core, "_effective_text", refused)
    config, target = preflight
    findings, _ = cli.upgrade_preflight_findings(
        config, target, kept_restore_point=False, migrations_due=False
    )
    assert len(findings) == 1
    assert "would be refused" in findings[0]


# ─────────────────────────────────────────────────────────────────────────
# the example of docs/rag.md
# ─────────────────────────────────────────────────────────────────────────


def _doc_example() -> tuple[str, dict]:
    """(.env line, overlay) of the section "Embedding models at the upgrade"."""
    text = (REPO / "docs" / "rag.md").read_text(encoding="utf-8")
    section = text.split("### Embedding models at the upgrade", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"```[a-z]*\n(.*?)```", section, flags=re.S)
    env = next(b for b in blocks if b.startswith("# $PAPAIA_CONFIG_DIR/.env"))
    overlay = next(b for b in blocks if "overlay/ai/litellm/config.yaml" in b)
    return env.splitlines()[1], yaml.safe_load(overlay)


def test_the_example_of_the_docs_renders_to_an_embedding_route(repo_root, config_dir):
    from tests.test_hosted_model import _overlay, _rendered_models, _set_root, _setup

    line, overlay = _doc_example()
    key, _, value = line.partition("=")
    [entry] = overlay["model_list"]
    _setup(repo_root, config_dir)
    _set_root(config_dir, **{key: value})
    _overlay(config_dir, entry)
    env = config_dir / hosted_model.LITELLM_ENV
    env.parent.mkdir(parents=True, exist_ok=True)
    before = env.read_text(encoding="utf-8") if env.is_file() else ""
    var = entry["litellm_params"]["api_key"].removeprefix("os.environ/")
    env.write_text(f"{before}\n{var}=synthetic-0000\n", encoding="utf-8")

    render_core.render(config_dir, repo_root)

    names = {e["model_name"] for e in _rendered_models(config_dir)}
    assert entry["model_name"] in names
    rendered = model_routes.load_rendered(config_dir)
    assert entry["model_name"] in model_routes.embedding_aliases(rendered)
