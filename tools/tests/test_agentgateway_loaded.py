"""Whether the running agentgateway uses the configuration `render` wrote
(lib/agentgateway.py, `take_effect`), and what happens when it does not.

The question is run as model-guard would run it, against a stand-in that knows the keys of
one version of the file, as the gateway does. Docker is a fake."""

from __future__ import annotations

import http.server
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest
import yaml

from lib import agentgateway, model_gateway

# Synthetic values only.
PROBE_KEY = "sk-" + "p" * 24
METRICS_KEY = "sk-" + "m" * 24


def _write(config: Path, models: tuple[str, ...] = ("team-chat",)) -> str:
    document = agentgateway.gateway_config(
        [{"name": name, "provider": "synthetic"} for name in models], [],
        "sk-" + "a" * 24, METRICS_KEY, False)
    text = agentgateway._with_version(
        "# Generated\n" + yaml.safe_dump(document, sort_keys=False, width=4096), PROBE_KEY)
    path = config / agentgateway.CONFIG_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())
    return text


class Host:
    """A host with the two containers. `loaded` is the version the gateway runs."""

    def __init__(self, config: Path, loaded: str | None):
        self.config = config
        self.loaded = loaded
        self.probe_key = PROBE_KEY
        self.running = {"agentgateway": "g1", "model-guard": "m1"}
        self.valid = True
        self.reads_on_restart = True
        self.calls: list[list[str]] = []
        host = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                key = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
                known = re.findall(r"keyHash: sha256:([0-9a-f]{64})", host.loaded or "")
                self.send_response(200 if model_gateway.key_id(key) in known else 401)
                self.end_headers()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def restarts(self) -> int:
        return sum(call[:2] == ["docker", "restart"] for call in self.calls)

    def __call__(self, argv, stdin, timeout):
        argv = list(argv)
        self.calls.append(argv)
        if argv[:2] == ["docker", "ps"]:
            return self._done(0, "".join(f"{s} {i}\n" for s, i in self.running.items()))
        if argv == ["docker", "restart", "g1"]:
            if self.reads_on_restart:
                self.loaded = (self.config / agentgateway.CONFIG_FILE).read_text("utf-8")
            return self._done(0)
        if argv[:3] == ["docker", "exec", "g1"]:
            assert argv[3] == "/app/agentgateway" and argv[-1] == "--validate-only"
            return self._done(0 if self.valid else 1)
        assert argv[:6] == ["docker", "exec", "m1", "python", "-I", "-c"], argv
        assert not any(PROBE_KEY in part for part in argv)
        script = argv[6].replace("http://agentgateway:15022",
                                 f"http://127.0.0.1:{self.server.server_port}")
        assert script != argv[6]
        return subprocess.run([sys.executable, "-I", "-c", script, *argv[7:]],
                              capture_output=True, text=True, timeout=60, check=False,
                              env=os.environ | {"PAPAIA_PROBE_KEY": self.probe_key})

    @staticmethod
    def _done(code: int, stdout: str = "") -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess([], code, stdout, "")


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr(agentgateway, "SETTLE_SECONDS", 1)
    monkeypatch.setattr(agentgateway, "RESTART_SECONDS", 1)
    made = Host(tmp_path, _write(tmp_path))
    yield made
    made.server.shutdown()
    made.server.server_close()


def _apply(host: Host) -> str | None:
    return agentgateway.take_effect(host.config, runner=host)


def test_the_file_holds_a_version_that_follows_its_content(tmp_path):
    first = _write(tmp_path)
    assert _write(tmp_path) == first, "an unchanged configuration stays the same file"
    other = _write(tmp_path, ("team-chat", "team-embedding"))
    found = [agentgateway._LOADED_RE.findall(text) for text in (first, other)]
    assert [len(one) for one in found] == [1, 1] and found[0] != found[1]
    assert agentgateway._NO_DIGEST not in first + other


def test_a_gateway_that_loaded_the_file_is_left_alone(host):
    assert _apply(host) is None
    assert host.restarts() == 0


def test_a_gateway_that_loads_the_file_by_itself_is_not_restarted(host, monkeypatch):
    monkeypatch.setattr(agentgateway, "SETTLE_SECONDS", 20)
    text = _write(host.config, ("team-chat", "added"))
    later = threading.Timer(0.7, setattr, (host, "loaded", text))
    later.start()
    assert _apply(host) is None
    assert host.restarts() == 0


def test_a_gateway_with_an_earlier_version_is_restarted(host, capsys):
    """The case of a configuration on a Windows drive (Fidonis/papaia#1098)."""
    _write(host.config, ("team-chat", "added"))
    assert _apply(host) is None
    assert host.restarts() == 1
    assert "it is restarted" in capsys.readouterr().err


def test_a_configuration_the_gateway_refuses_restarts_nothing(host):
    _write(host.config, ("team-chat", "added"))
    host.valid = False
    assert "refuses its new configuration" in _apply(host)
    assert host.restarts() == 0


def test_a_restart_that_does_not_help_is_named(host):
    _write(host.config, ("team-chat", "added"))
    host.reads_on_restart = False
    assert "does not answer with its new configuration" in _apply(host)
    assert host.restarts() == 1


@pytest.mark.parametrize("gone", ["agentgateway", "model-guard"])
def test_without_the_containers_nothing_is_asked(host, gone):
    del host.running[gone]
    _write(host.config, ("team-chat", "added"))
    assert _apply(host) is None
    assert [call[:2] for call in host.calls] == [["docker", "ps"]]


def test_the_gateway_of_another_installation_is_left_alone(host):
    _write(host.config, ("team-chat", "added"))
    host.probe_key = "sk-" + "o" * 24
    assert _apply(host) is None
    assert host.restarts() == 0


@pytest.mark.parametrize(("old", "new"), [
    ("team-chat", "by-hand"), (agentgateway.LOADED_LABEL, "earlier-release")])
def test_a_file_without_its_version_gives_no_answer(host, old, new):
    path = host.config / agentgateway.CONFIG_FILE
    path.write_bytes(path.read_text("utf-8").replace(old, new).encode())
    assert _apply(host) is None
    assert host.restarts() == 0


@pytest.mark.parametrize(("silent", "said"), [
    ("ps", False), ("m1", False), ("g1", True), ("restart", True)])
def test_a_docker_that_does_not_answer_is_named_once_the_version_is_known(host, silent, said):
    _write(host.config, ("team-chat", "added"))

    def run(argv, stdin, timeout):
        if silent in argv[1:3]:
            raise model_gateway.Unavailable("docker did not answer")
        return host(argv, stdin, timeout)

    left = agentgateway.take_effect(host.config, runner=run)
    assert ("docker did not answer" in left) if said else left is None
