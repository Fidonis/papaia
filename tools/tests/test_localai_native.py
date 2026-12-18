"""The native LocalAI runtime of an Apple Silicon Mac (lib/localai_native.py, ADR 0012).

Nothing is downloaded: the release files come from a fake opener.
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import stat
import subprocess
import sys
import urllib.error
from pathlib import Path

import pytest

from lib import common, localai_native
from lib.status import CommandResult

BINARY = b"\x7fELF-not-really-a-local-ai-binary" * 64
VERSION = "v9.9.9"  # the pin of the fixture repo's LocalAI compose file


def _checksums(version: str = VERSION, digest: str | None = None) -> bytes:
    digest = digest or hashlib.sha256(BINARY).hexdigest()
    return (
        f"{'0' * 64}  LocalAI-{version}-source.tar.gz\n"
        f"{digest}  local-ai-{version}-darwin-arm64\n"
        f"{'1' * 64}  local-ai-{version}-linux-amd64\n"
    ).encode()


class FakeOpener:
    """Answers the two release URLs; records what was asked."""

    def __init__(self, *, checksums: bytes | None = None, binary: bytes = BINARY, fail=None):
        self.checksums = _checksums() if checksums is None else checksums
        self.binary = binary
        self.fail = fail
        self.calls: list[str] = []

    def __call__(self, url: str):
        self.calls.append(url)
        if self.fail is not None:
            raise self.fail
        if url.endswith("-checksums.txt"):
            return io.BytesIO(self.checksums)
        return io.BytesIO(self.binary)


def _root(tmp_path: Path, **extra: str) -> dict[str, str]:
    values = {
        "PAPAIA_WORKSPACE_DIR": str(tmp_path / "workspace"),
        "COMPOSE_PROJECT_NAME": "papaia",
        "LOCALAI_EXT_PORT": "8200",
        "LOCALAI_RUNTIME": "native",
    }
    values.update(extra)
    return values


# ── settings ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value, expected",
    [("native", "native"), (" native ", "native"), ("container", "container"), ("", "container"),
     ("gpu", "container")],
)  # fmt: skip
def test_only_native_selects_the_native_runtime(value, expected):
    assert localai_native.runtime({"LOCALAI_RUNTIME": value}) == expected
    assert localai_native.runtime({}) == "container"


def test_the_home_is_derived_per_project(tmp_path):
    first = localai_native.localai_home(_root(tmp_path))
    second = localai_native.localai_home(_root(tmp_path, COMPOSE_PROJECT_NAME="papaia-second"))
    assert first == tmp_path / "workspace" / "localai" / "papaia"
    assert second == tmp_path / "workspace" / "localai" / "papaia-second"


def test_a_home_needs_a_workspace(tmp_path):
    with pytest.raises(localai_native.InstallError, match="PAPAIA_WORKSPACE_DIR"):
        localai_native.localai_home(_root(tmp_path, PAPAIA_WORKSPACE_DIR=""))


def test_the_urls_follow_the_port(tmp_path):
    root = _root(tmp_path)
    assert localai_native.public_url(root) == "http://localhost:8200"
    assert localai_native.api_base(root) == "http://host.docker.internal:8200/v1"
    assert localai_native.probe_url(root, inside_container=False) == "http://127.0.0.1:8200/readyz"
    assert (
        localai_native.probe_url(root, inside_container=True)
        == "http://host.docker.internal:8200/readyz"
    )


def test_the_version_is_the_pin_of_the_compose_file(repo_root):
    assert localai_native.pinned_version(repo_root) == VERSION
    assert localai_native.binary_url(VERSION) == (
        "https://github.com/mudler/LocalAI/releases/download/v9.9.9/local-ai-v9.9.9-darwin-arm64"
    )
    assert localai_native.checksums_url(VERSION).endswith("/v9.9.9/LocalAI-v9.9.9-checksums.txt")


def test_an_unpinned_image_has_no_version(repo_root):
    compose = repo_root / "src" / "ai" / "localai" / "docker-compose.yml"
    compose.write_text(compose.read_text().replace("localai/localai:v9.9.9", "localai/localai"))
    with pytest.raises(localai_native.InstallError, match="not pinned"):
        localai_native.pinned_version(repo_root)


# ── install ─────────────────────────────────────────────────────────────────


def test_install_verifies_and_puts_the_binary_in_place(tmp_path):
    home = tmp_path / "home"
    opener = FakeOpener()
    path, changed, replaced = localai_native.install(home, VERSION, opener=opener)

    assert path == home / "bin" / "local-ai-v9.9.9"
    assert path.read_bytes() == BINARY
    assert stat.S_IMODE(path.stat().st_mode) == 0o755
    assert changed is True and replaced is None
    assert [u.rsplit("/", 1)[-1] for u in opener.calls] == [
        "LocalAI-v9.9.9-checksums.txt",
        "local-ai-v9.9.9-darwin-arm64",
    ]
    assert list((home / "bin").iterdir()) == [path]


def test_a_second_install_downloads_nothing(tmp_path):
    home = tmp_path / "home"
    localai_native.install(home, VERSION, opener=FakeOpener())
    opener = FakeOpener()
    _, changed, _ = localai_native.install(home, VERSION, opener=opener)
    assert changed is False
    assert opener.calls == []


def test_a_new_pin_replaces_the_old_binary(tmp_path):
    home = tmp_path / "home"
    localai_native.install(home, "v1.0.0", opener=FakeOpener(checksums=_checksums("v1.0.0")))
    path, changed, replaced = localai_native.install(home, VERSION, opener=FakeOpener())
    assert changed is True and replaced == "v1.0.0"
    assert sorted(p.name for p in (home / "bin").iterdir()) == [path.name]


def test_a_checksum_mismatch_installs_nothing(tmp_path):
    home = tmp_path / "home"
    opener = FakeOpener(binary=BINARY + b"tampered")
    with pytest.raises(localai_native.InstallError, match="does not match its published checksum"):
        localai_native.install(home, VERSION, opener=opener)
    assert list((home / "bin").iterdir()) == []


def test_a_checksum_file_without_the_asset_is_refused(tmp_path):
    opener = FakeOpener(checksums=b"abc  local-ai-v9.9.9-linux-amd64\n")
    with pytest.raises(localai_native.InstallError, match="has no checksum for"):
        localai_native.install(tmp_path / "home", VERSION, opener=opener)
    assert not (tmp_path / "home" / "bin" / "local-ai-v9.9.9").exists()


def test_a_network_error_is_reported_and_leaves_nothing(tmp_path):
    opener = FakeOpener(fail=urllib.error.URLError("no route to host"))
    with pytest.raises(localai_native.InstallError, match="could not download LocalAI v9.9.9"):
        localai_native.install(tmp_path / "home", VERSION, opener=opener)
    assert not any((tmp_path / "home").rglob("local-ai-*"))


def test_an_interrupted_download_leaves_no_partial_file(tmp_path):
    class Broken(io.BytesIO):
        def read(self, size=-1):
            raise OSError("connection reset")

    def opener(url):
        return io.BytesIO(_checksums()) if url.endswith(".txt") else Broken()

    with pytest.raises(localai_native.InstallError):
        localai_native.install(tmp_path / "home", VERSION, opener=opener)
    assert list((tmp_path / "home" / "bin").iterdir()) == []


# ── start script ────────────────────────────────────────────────────────────


def _config_with_key(tmp_path: Path, key: str = "sk-local-test-value") -> Path:
    config = tmp_path / "config"
    (config / "ai" / "localai").mkdir(parents=True)
    (config / "ai" / "localai" / ".env").write_text(
        f"LOCALAI_LOG_LEVEL=info\nLOCALAI_API_KEY={key}\n", encoding="utf-8"
    )
    return config


def test_the_script_is_private_and_holds_no_key(tmp_path):
    config = _config_with_key(tmp_path)
    home = tmp_path / "home"
    binary = home / "bin" / "local-ai-v9.9.9"
    assert localai_native.write_run_script(home, binary, config, "8200") is True
    path = localai_native.script_path(home)

    assert stat.S_IMODE(path.stat().st_mode) == 0o700
    text = path.read_text(encoding="utf-8")
    assert "sk-local-test-value" not in text
    assert "LOCALAI_AUTH" not in text
    assert "LOCALAI_ADDRESS=127.0.0.1:8200" in text
    assert "LOCALAI_EXTERNAL_BACKENDS=llama-cpp" in text
    exported = text.split("export ", 1)[1]
    for line in (
        "LOCALAI_ADDONS_ENABLED=false",
        "LOCALAI_DISABLE_CHATS=true",
        "LOCALAI_DISABLE_COLLECTIONS=true",
        "LOCALAI_PROMPT_CACHE_DISK=false",
    ):
        assert line in text
        assert line.split("=")[0] in exported


@pytest.mark.skipif(shutil.which("sh") is None, reason="sh is not available")
def test_the_script_reads_the_key_when_it_runs_and_starts_in_the_home(tmp_path):
    config = _config_with_key(tmp_path)
    home = tmp_path / "home"
    binary = home / "bin" / "local-ai-v9.9.9"
    binary.parent.mkdir(parents=True)
    binary.write_text(
        "#!/bin/sh\n"
        'echo "$1|$LOCALAI_API_KEY|$LOCALAI_ADDRESS|$LOCALAI_MODELS_PATH|$(pwd -P)|"\\\n'
        '"$DOCKER_CONFIG"\n'
    )
    binary.chmod(0o755)
    localai_native.write_run_script(home, binary, config, "8200")
    path = localai_native.script_path(home)

    done = subprocess.run([str(path)], capture_output=True, text=True, check=True)
    command, key, address, models, cwd, docker_config = done.stdout.strip().split("|")
    assert (command, key, address) == ("run", "sk-local-test-value", "127.0.0.1:8200")
    assert models == str(home / "models")
    assert Path(cwd) == home.resolve()
    # The Metal backend is pulled without the credential helper of ~/.docker/config.json,
    # which is not on launchd's PATH.
    assert docker_config == str(home / "docker")

    (config / "ai" / "localai" / ".env").write_text("LOCALAI_API_KEY=\n", encoding="utf-8")
    missing = subprocess.run([str(path)], capture_output=True, text=True, check=False)
    assert missing.returncode == 1
    assert "LOCALAI_API_KEY is missing" in missing.stderr


def test_the_script_reports_whether_it_changed(tmp_path):
    config = _config_with_key(tmp_path)
    home = tmp_path / "home"
    binary = home / "bin" / "local-ai-v9.9.9"
    assert localai_native.write_run_script(home, binary, config, "8200") is True
    assert localai_native.write_run_script(home, binary, config, "8200") is False
    assert localai_native.write_run_script(home, binary, config, "8300") is True


def test_install_for_prepares_the_home_of_the_installation(tmp_path, repo_root):
    config = _config_with_key(tmp_path)
    (config / ".env").write_text(
        "\n".join(f"{k}={v}" for k, v in _root(tmp_path).items()) + "\n", encoding="utf-8"
    )
    result = localai_native.install_for(config, repo_root, opener=FakeOpener())
    home = tmp_path / "workspace" / "localai" / "papaia"
    assert result.version == VERSION and result.changed and result.script_changed
    assert result.script == home / "run-localai"
    assert (home / "models").is_dir() and (home / "backends").is_dir()
    assert localai_native.installed_version(home) == VERSION


def test_install_for_removes_the_prompt_cache_an_earlier_release_wrote(tmp_path, repo_root):
    config = _config_with_key(tmp_path)
    (config / ".env").write_text(
        "\n".join(f"{k}={v}" for k, v in _root(tmp_path).items()) + "\n", encoding="utf-8"
    )
    home = tmp_path / "workspace" / "localai" / "papaia"
    entry = home / "data" / "prompt-cache" / "llama-cpp" / "pin-model" / "a.cache"
    entry.parent.mkdir(parents=True)
    entry.write_bytes(b"kv")
    other = home / "data" / "other.json"
    other.write_text("{}", encoding="utf-8")

    localai_native.install_for(config, repo_root, opener=FakeOpener())

    assert not (home / "data" / "prompt-cache").exists()
    assert other.read_text(encoding="utf-8") == "{}"
    assert localai_native.remove_prompt_cache_on_disk(home) is False


def test_the_prompt_cache_removal_deletes_a_link_but_not_its_target(tmp_path):
    home = tmp_path / "home"
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "keep").write_text("x", encoding="utf-8")
    (home / "data").mkdir(parents=True)
    try:
        (home / "data" / "prompt-cache").symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are not available")

    assert localai_native.remove_prompt_cache_on_disk(home) is True
    assert not (home / "data" / "prompt-cache").exists()
    assert (target / "keep").read_text(encoding="utf-8") == "x"


def test_a_changed_key_is_noticed_through_its_fingerprint(tmp_path, repo_root):
    config = _config_with_key(tmp_path, "sk-local-first-value")
    (config / ".env").write_text(
        "\n".join(f"{k}={v}" for k, v in _root(tmp_path).items()) + "\n", encoding="utf-8"
    )
    opener = FakeOpener()
    home = tmp_path / "workspace" / "localai" / "papaia"
    first = localai_native.install_for(config, repo_root, opener=opener)
    assert first.key_changed and first.restart
    # What a successful start does once launchd has (re)started the process.
    localai_native.clear_restart_pending(home)

    again = localai_native.install_for(config, repo_root, opener=opener)
    assert not (again.changed or again.script_changed or again.key_changed)
    assert not again.restart

    (config / "ai" / "localai" / ".env").write_text(
        "LOCALAI_API_KEY=sk-local-second-value\n", encoding="utf-8"
    )
    rotated = localai_native.install_for(config, repo_root, opener=opener)
    assert rotated.key_changed and rotated.restart
    assert not (rotated.changed or rotated.script_changed)

    fingerprint = localai_native.fingerprint_path(home)
    assert stat.S_IMODE(fingerprint.stat().st_mode) == 0o600
    assert fingerprint.read_text(encoding="utf-8") == (
        hashlib.sha256(b"sk-local-second-value").hexdigest() + "\n"
    )
    for path in home.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert b"sk-local-first-value" not in data, path
            assert b"sk-local-second-value" not in data, path


# ── host ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "system, machine, desktop, ok",
    [
        ("Darwin", "arm64", True, True),
        ("Darwin", "arm64", False, False),
        ("Darwin", "x86_64", True, False),
        ("Linux", "aarch64", True, False),
        ("Linux", "x86_64", True, False),
    ],
)
def test_only_an_apple_silicon_mac_with_docker_desktop_is_supported(
    monkeypatch, system, machine, desktop, ok
):
    monkeypatch.setattr(common, "in_container", lambda: False)
    supported, why = localai_native.host_supported(
        system=system, machine=machine, docker_desktop=lambda: desktop
    )
    assert supported is ok
    assert bool(why) is not ok


def test_inside_a_container_the_host_is_never_supported(monkeypatch):
    monkeypatch.setattr(common, "in_container", lambda: True)
    supported, why = localai_native.host_supported(
        system="Darwin", machine="arm64", docker_desktop=lambda: True
    )
    assert not supported and "inside a container" in why


# ── models ──────────────────────────────────────────────────────────────────


def test_the_model_list_is_seeded_once_with_the_defaults(tmp_path, repo_root):
    config = tmp_path / "config"
    path = localai_native.seed_models(config, repo_root)
    assert path == config / "overlay" / "ai" / "localai" / "models.txt"
    text = path.read_text(encoding="utf-8")
    assert text.startswith((repo_root / "src" / "ai" / "localai" / "models.txt").read_text())
    active = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert active[-2:] == list(localai_native.NATIVE_DEFAULT_MODELS)

    path.write_text("# my own list\n", encoding="utf-8")
    assert localai_native.seed_models(config, repo_root) is None
    assert path.read_text(encoding="utf-8") == "# my own list\n"


def test_the_default_models_have_shipped_yamls():
    """Every seeded line is registered in LiteLLM: a shipped YAML points at its file."""
    import yaml

    repo = Path(__file__).resolve().parents[2]
    files = {
        yaml.safe_load(p.read_text(encoding="utf-8"))["parameters"]["model"]
        for p in (repo / "src" / "ai" / "localai" / "models").glob("*.yaml")
    }
    for url in localai_native.NATIVE_DEFAULT_MODELS:
        assert url.rsplit("/", 1)[-1] in files, url


# ── probe ───────────────────────────────────────────────────────────────────


def test_the_probe_reads_readyz():
    class Answer(io.BytesIO):
        status = 200

    assert localai_native.probe("http://127.0.0.1:1/readyz", opener=lambda url: Answer(b"ok"))

    def refused(url):
        raise urllib.error.URLError(ConnectionRefusedError())

    assert not localai_native.probe("http://127.0.0.1:1/readyz", opener=refused)


def test_installed_version_ignores_partial_downloads(tmp_path):
    home = tmp_path / "home"
    (home / "bin").mkdir(parents=True)
    (home / "bin" / "local-ai-v2.0.0.part").write_bytes(b"x")
    assert localai_native.installed_version(home) is None
    (home / "bin" / "local-ai-v1.0.0").write_bytes(b"x")
    assert localai_native.installed_version(home) == "v1.0.0"
    assert os.access(home / "bin", os.W_OK)


def test_installed_version_compares_version_numbers(tmp_path):
    home = tmp_path / "home"
    (home / "bin").mkdir(parents=True)
    for version in ("v4.7.1", "v4.10.0", "v4.9.12"):
        (home / "bin" / f"local-ai-{version}").write_bytes(b"x")
    assert localai_native.installed_version(home) == "v4.10.0"


@pytest.mark.parametrize(
    "older, newer",
    [("v4.7.1", "v4.10.0"), ("v4.9.9", "v4.12.1"), ("v4.12.1", "v5.0.0"), ("v4.12", "v4.12.1")],
)  # fmt: skip
def test_versions_sort_by_number(older, newer):
    assert localai_native._version_key(older) < localai_native._version_key(newer)


def test_a_download_is_announced_and_a_rerun_is_not(tmp_path):
    announced: list[str] = []
    home = tmp_path / "home"
    localai_native.install(home, VERSION, opener=FakeOpener(), announce=announced.append)
    assert announced == [VERSION]
    localai_native.install(home, VERSION, opener=FakeOpener(), announce=announced.append)
    assert announced == [VERSION]


# ── setup and render ────────────────────────────────────────────────────────


@pytest.fixture
def papaia_repo(repo_root: Path, tmp_path: Path) -> Path:
    """The fixture checkout under the name `papaia`, so setup derives the workspace."""
    target = tmp_path / "workspace" / "papaia"
    target.parent.mkdir()
    shutil.move(str(repo_root), target)
    return target


def _setup(papaia_repo: Path, config_dir: Path, *flags: str) -> int:
    from lib import cli

    return cli.main(
        [
            "--repo-root",
            str(papaia_repo),
            "--config-dir",
            str(config_dir),
            "setup",
            "--app-host=https://papaia.example.com",
            "--enable-local-ai=true",
            *flags,
        ]
    )


def test_setup_switches_to_native_and_back(papaia_repo, config_dir, capsys):
    override = config_dir / "overrides" / "docker-compose.localai-runtime.override.yml"
    overlay = config_dir / "overlay" / "ai" / "localai" / "models.txt"

    assert _setup(papaia_repo, config_dir) == 0
    assert not override.exists() and not overlay.exists()

    assert _setup(papaia_repo, config_dir, "--localai-runtime=native") == 0
    stored = common.parse_env_file(config_dir / ".env")
    assert stored["LOCALAI_RUNTIME"] == "native"
    assert stored["LOCALAI_PUBLIC_URL"] == f"http://localhost:{stored['LOCALAI_EXT_PORT']}"
    home = localai_native.localai_home(stored)
    assert str(home / "models") in override.read_text(encoding="utf-8")
    assert localai_native.NATIVE_DEFAULT_MODELS[0] in overlay.read_text(encoding="utf-8")
    # The render that followed the seeding has the list in the config dir.
    rendered = (config_dir / "ai" / "localai" / "models.txt").read_text(encoding="utf-8")
    assert localai_native.NATIVE_DEFAULT_MODELS[0] in rendered
    assert "Seeded the LocalAI model list" in capsys.readouterr().out

    assert _setup(papaia_repo, config_dir, "--localai-runtime=container") == 0
    stored = common.parse_env_file(config_dir / ".env")
    assert stored["LOCALAI_RUNTIME"] == "container"
    assert (
        stored["LOCALAI_PUBLIC_URL"] == f"https://papaia.example.com:{stored['LOCALAI_EXT_PORT']}"
    )
    assert not override.exists()
    assert overlay.exists(), "going back to the container leaves the seeded list in place"


def test_install_command_is_quiet_for_the_container_runtime(papaia_repo, config_dir, capsys):
    from lib import cli

    assert _setup(papaia_repo, config_dir) == 0
    capsys.readouterr()
    argv = ["--repo-root", str(papaia_repo), "--config-dir", str(config_dir)]
    assert cli.main([*argv, "localai-native-install"]) == 0
    assert capsys.readouterr().out == "LOCALAI_NATIVE=off\n"


def test_install_command_skips_an_unsupported_host(papaia_repo, config_dir, capsys, monkeypatch):
    from lib import cli

    assert _setup(papaia_repo, config_dir, "--localai-runtime=native") == 0
    capsys.readouterr()
    monkeypatch.setattr(localai_native, "host_supported", lambda: (False, "not a Mac"))
    argv = ["--repo-root", str(papaia_repo), "--config-dir", str(config_dir)]
    assert cli.main([*argv, "localai-native-install"]) == 0
    out = capsys.readouterr()
    assert out.out == "LOCALAI_NATIVE=skipped\n"
    assert "native LocalAI skipped: not a Mac" in out.err
    assert "'papaia-ctl setup --localai-runtime=container'" in out.err


def test_install_command_reports_an_install(papaia_repo, config_dir, capsys, monkeypatch):
    from lib import cli

    assert _setup(papaia_repo, config_dir, "--localai-runtime=native") == 0
    capsys.readouterr()
    monkeypatch.setattr(localai_native, "host_supported", lambda: (True, ""))
    monkeypatch.setattr(localai_native, "_open", FakeOpener())
    argv = ["--repo-root", str(papaia_repo), "--config-dir", str(config_dir)]
    assert cli.main([*argv, "localai-native-install"]) == 0
    out = capsys.readouterr()
    lines = dict(line.split("=", 1) for line in out.out.splitlines())
    assert f"Installing LocalAI {VERSION} for the Apple GPU..." in out.err
    assert lines["LOCALAI_NATIVE"] == "installed"
    assert lines["LOCALAI_NATIVE_VERSION"] == VERSION
    assert lines["LOCALAI_NATIVE_SCRIPT"].endswith("/run-localai")

    monkeypatch.setattr(localai_native, "_open", FakeOpener(fail=AssertionError("no download")))
    assert cli.main([*argv, "localai-native-install"]) == 0
    out = capsys.readouterr()
    assert "LOCALAI_NATIVE=unchanged" in out.out
    assert "Installing LocalAI" not in out.err


def test_install_command_fails_on_a_bad_download(papaia_repo, config_dir, capsys, monkeypatch):
    from lib import cli

    assert _setup(papaia_repo, config_dir, "--localai-runtime=native") == 0
    capsys.readouterr()
    monkeypatch.setattr(localai_native, "host_supported", lambda: (True, ""))
    monkeypatch.setattr(localai_native, "_open", FakeOpener(binary=b"tampered"))
    argv = ["--repo-root", str(papaia_repo), "--config-dir", str(config_dir)]
    assert cli.main([*argv, "localai-native-install"]) == 1
    assert "does not match its published checksum" in capsys.readouterr().err


def test_setup_refuses_native_without_a_workspace(repo_root, config_dir, capsys):
    # The fixture checkout is not named `papaia`, so no workspace is derived.
    assert _setup(repo_root, config_dir, "--localai-runtime=native") == 3
    err = capsys.readouterr().err
    assert "LOCALAI_RUNTIME=native: PAPAIA_WORKSPACE_DIR is not set" in err
    assert "run 'papaia-ctl setup' first" not in err
    assert not (config_dir / "overrides" / "docker-compose.localai-runtime.override.yml").exists()


def test_a_refused_native_setup_leaves_the_root_env_as_it_was(repo_root, config_dir, capsys):
    assert _setup(repo_root, config_dir) == 0
    before = (config_dir / ".env").read_bytes()
    capsys.readouterr()
    assert _setup(repo_root, config_dir, "--localai-runtime=native") == 3
    assert "Nothing was changed." in capsys.readouterr().err
    assert (config_dir / ".env").read_bytes() == before
    assert common.parse_env_file(config_dir / ".env").get("LOCALAI_RUNTIME", "") != "native"
    assert not (config_dir / "overlay" / "ai" / "localai" / "models.txt").exists()


def test_a_refused_first_native_setup_writes_nothing(repo_root, config_dir, capsys):
    # A fresh config directory: the refusal comes before it is seeded, so the next setup
    # does not take template files for an existing installation.
    config_dir.mkdir()
    assert _setup(repo_root, config_dir, "--localai-runtime=native") == 3
    assert "Nothing was changed." in capsys.readouterr().err
    assert list(config_dir.iterdir()) == []


def test_a_refused_first_native_setup_does_not_create_the_config_dir(repo_root, config_dir):
    assert _setup(repo_root, config_dir, "--localai-runtime=native") == 3
    assert not config_dir.exists()


def test_a_stored_workspace_lets_native_through_in_any_checkout(repo_root, config_dir, tmp_path):
    assert _setup(repo_root, config_dir) == 0
    env = config_dir / ".env"
    workspace = tmp_path / "elsewhere"
    text = env.read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if not ln.startswith("PAPAIA_WORKSPACE_DIR=")]
    env.write_text("\n".join([*lines, f"PAPAIA_WORKSPACE_DIR={workspace}"]) + "\n")
    assert _setup(repo_root, config_dir, "--localai-runtime=native") == 0
    assert common.parse_env_file(env)["LOCALAI_RUNTIME"] == "native"


def test_a_stored_native_without_a_workspace_is_refused_before_seeding(
    repo_root, config_dir, capsys
):
    # Only the root .env is there; the stored runtime alone triggers the check.
    config_dir.mkdir()
    (config_dir / ".env").write_text("LOCALAI_RUNTIME=native\n", encoding="utf-8")
    assert _setup(repo_root, config_dir) == 3
    assert "Nothing was changed." in capsys.readouterr().err
    assert sorted(p.name for p in config_dir.iterdir()) == [".env"]


# ── launchd ─────────────────────────────────────────────────────────────────

LAUNCHCTL_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "launchctl"
# What `launchctl print` says on macOS for a job that is not loaded (exit 113).
NOT_LOADED = (
    'Bad request.\nCould not find service "de.fidonis.papaia.papaia.localai" in domain for'
    " user gui: 501\n"
)
LABEL = "de.fidonis.papaia.papaia.localai"
UID = 501
TARGET = f"gui/{UID}/{LABEL}"


class FakeLaunchctl:
    """launchd of one user, as far as `launchctl` shows it: answers print from the recorded
    output, refuses to bootstrap a disabled job, records every call."""

    def __init__(self, *, loaded=False, running=True, disabled=False, fail=None):
        self.loaded = loaded
        self.running = running
        self.disabled = disabled
        # {verb: CommandResult} for a call that fails.
        self.fail = fail or {}
        self.calls: list[list[str]] = []

    def __call__(self, cmd, timeout):
        cmd = list(cmd)
        assert cmd[0] == "launchctl", cmd
        self.calls.append(cmd[1:])
        verb = cmd[1]
        if verb in self.fail:
            return self.fail[verb]
        if verb == "print":
            if not self.loaded:
                return CommandResult(113, "", NOT_LOADED)
            name = "print-running.txt" if self.running else "print-crashed.txt"
            return CommandResult(0, (LAUNCHCTL_FIXTURES / name).read_text(encoding="utf-8"), "")
        if verb == "enable":
            self.disabled = False
        elif verb == "disable":
            self.disabled = True
        elif verb == "bootstrap":
            if self.disabled:
                return CommandResult(5, "", "Bootstrap failed: 5: Input/output error\n")
            if self.loaded:
                return CommandResult(5, "", "Bootstrap failed: 5: Input/output error\n")
            self.loaded = self.running = True
        elif verb == "kickstart":
            if not self.loaded:
                return CommandResult(113, "", NOT_LOADED)
            self.running = True
        elif verb == "bootout":
            if not self.loaded:
                return CommandResult(3, "", "Boot-out failed: 3: No such process\n")
            self.loaded = self.running = False
        else:
            raise AssertionError(f"unexpected launchctl call: {cmd}")
        return CommandResult(0, "", "")

    def verbs(self) -> list[str]:
        return [" ".join(call) for call in self.calls if call[0] != "print"]


def _job_home(tmp_path: Path) -> tuple[Path, Path]:
    home = tmp_path / "workspace" / "localai" / "papaia"
    (home / "bin").mkdir(parents=True)
    (home / "bin" / f"local-ai-{VERSION}").write_bytes(b"binary")
    (home / "run-localai").write_text("#!/bin/sh\n", encoding="utf-8")
    for sub in ("models", "backends", "data", "configuration"):
        (home / sub).mkdir()
    (home / "models" / "qwen.gguf").write_bytes(b"model")
    return home, tmp_path / "LaunchAgents" / f"{LABEL}.plist"


def _start(home, plist, fake, **kwargs):
    return localai_native.start_job(
        home, LABEL, plist, run=fake, uid=UID, sleep=lambda s: None, **kwargs
    )


def test_the_label_and_the_plist_are_per_installation(tmp_path):
    assert localai_native.label("papaia") == LABEL
    assert localai_native.label_for({"COMPOSE_PROJECT_NAME": "papaia-two"}) == (
        "de.fidonis.papaia.papaia-two.localai"
    )
    assert localai_native.label_for({}) == LABEL
    assert localai_native.plist_path(LABEL, user_home=tmp_path) == (
        tmp_path / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    )
    with pytest.raises(localai_native.LaunchdError):
        localai_native.label("../evil")


def test_the_plist_runs_the_script_and_holds_no_key(tmp_path):
    import plistlib

    config = _config_with_key(tmp_path)
    home, plist = _job_home(tmp_path)
    localai_native.write_run_script(home, home / "bin" / f"local-ai-{VERSION}", config, "8200")
    assert localai_native.write_plist(plist, localai_native.plist_document(LABEL, home))

    text = plist.read_text(encoding="utf-8")
    assert "sk-local-test-value" not in text and "LOCALAI_API_KEY" not in text
    document = plistlib.loads(plist.read_bytes())
    assert document["Label"] == LABEL
    assert document["ProgramArguments"] == [str(home / "run-localai")]
    assert document["RunAtLoad"] is True
    assert document["KeepAlive"] == {"SuccessfulExit": False}
    assert document["ThrottleInterval"] == 10
    assert document["StandardOutPath"] == str(home / "logs" / "localai.log")
    assert document["StandardErrorPath"] == document["StandardOutPath"]
    assert "EnvironmentVariables" not in document
    # The same document again is no change.
    assert not localai_native.write_plist(plist, localai_native.plist_document(LABEL, home))


def test_the_state_is_read_from_launchctl_print():
    running = localai_native.state(LABEL, run=FakeLaunchctl(loaded=True), uid=UID)
    assert running == localai_native.JobState(True, "running", 70027, "(never exited)")
    assert running.running

    crashed = localai_native.state(LABEL, run=FakeLaunchctl(loaded=True, running=False), uid=UID)
    assert crashed.loaded and not crashed.running
    assert (crashed.state, crashed.pid, crashed.last_exit) == ("not running", None, "1")

    absent = localai_native.state(LABEL, run=FakeLaunchctl(), uid=UID)
    assert absent == localai_native.JobState(loaded=False)


def test_the_nested_blocks_of_print_do_not_override_the_job_state():
    text = (LAUNCHCTL_FIXTURES / "print-running.txt").read_text(encoding="utf-8")
    # The coalition blocks further down say `state = active`.
    assert "\t\tstate = active" in text
    assert localai_native.parse_print(text).state == "running"


def test_a_first_start_enables_and_loads_the_job(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    result = _start(home, plist, fake, restart=True)

    assert result.action == "loaded"
    assert fake.verbs() == [f"enable {TARGET}", f"bootstrap gui/{UID} {plist}"]
    assert plist.is_file()
    assert (home / "logs").is_dir(), "launchd opens the log but does not create its directory"
    assert result.log == home / "logs" / "localai.log"


def test_a_running_job_with_nothing_new_is_left_alone(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    _start(home, plist, fake)
    fake.calls.clear()

    result = _start(home, plist, fake)
    assert result.action == "running"
    assert fake.verbs() == [f"enable {TARGET}"]


def test_a_new_binary_restarts_the_running_job(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    _start(home, plist, fake)
    fake.calls.clear()

    result = _start(home, plist, fake, restart=True)
    assert result.action == "restarted"
    assert fake.verbs() == [f"enable {TARGET}", f"kickstart -k {TARGET}"]


def test_a_pending_restart_is_carried_out_and_then_cleared(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    _start(home, plist, fake)
    localai_native.mark_restart_pending(home)
    fake.calls.clear()

    # No restart flag: the marker of an earlier install step is enough.
    result = _start(home, plist, fake)
    assert result.action == "restarted"
    assert fake.verbs() == [f"enable {TARGET}", f"kickstart -k {TARGET}"]
    assert not localai_native.restart_pending(home)

    fake.calls.clear()
    assert _start(home, plist, fake).action == "running"
    assert fake.verbs() == [f"enable {TARGET}"]


def test_a_failed_restart_stays_pending(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    _start(home, plist, fake)
    localai_native.mark_restart_pending(home)
    fake.fail = {"kickstart": CommandResult(1, "", "kickstart failed\n")}

    with pytest.raises(localai_native.LaunchdError, match="kickstart"):
        _start(home, plist, fake)
    assert localai_native.restart_pending(home)

    fake.fail = {}
    assert _start(home, plist, fake).action == "restarted"
    assert not localai_native.restart_pending(home)


def test_a_bootstrap_clears_a_pending_restart(tmp_path):
    home, plist = _job_home(tmp_path)
    localai_native.mark_restart_pending(home)

    # Not loaded (after `stop`, or the first start): the new process reads everything anew.
    assert _start(home, plist, FakeLaunchctl()).action == "loaded"
    assert not localai_native.restart_pending(home)


def test_a_loaded_job_that_exited_is_started_again(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    _start(home, plist, fake)
    fake.running = False
    fake.calls.clear()

    assert _start(home, plist, fake).action == "started"
    assert fake.verbs() == [f"enable {TARGET}", f"kickstart {TARGET}"]


def test_a_changed_plist_is_loaded_anew(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    _start(home, plist, fake)
    plist.write_text("<plist>an older version</plist>\n", encoding="utf-8")
    fake.calls.clear()

    assert _start(home, plist, fake).action == "loaded"
    assert fake.verbs() == [
        f"enable {TARGET}",
        f"bootout {TARGET}",
        f"bootstrap gui/{UID} {plist}",
    ]


def test_a_stopped_job_is_enabled_before_it_is_loaded(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    _start(home, plist, fake)
    localai_native.stop_job(LABEL, run=fake, uid=UID, sleep=lambda s: None)
    assert fake.disabled and not fake.loaded

    assert _start(home, plist, fake).action == "loaded"
    assert fake.loaded and not fake.disabled


def test_a_failed_bootstrap_says_what_launchctl_said(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl(
        fail={"bootstrap": CommandResult(5, "", "Bootstrap failed: 5: Input/output error\n")}
    )
    with pytest.raises(localai_native.LaunchdError, match="bootstrap .* Input/output error"):
        _start(home, plist, fake)


def test_a_missing_launchctl_is_an_error(tmp_path):
    home, plist = _job_home(tmp_path)

    def missing(cmd, timeout):
        return CommandResult(127, "", "launchctl: command not found")

    with pytest.raises(localai_native.LaunchdError, match="not found"):
        _start(home, plist, missing)


def test_launchctl_goes_through_the_status_runner(tmp_path, monkeypatch):
    from lib import status

    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    monkeypatch.setattr(status, "run_command", fake)
    localai_native.start_job(home, LABEL, plist, uid=UID)
    assert fake.verbs()[-1].startswith("bootstrap")


def test_stop_unloads_and_disables_the_job(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    _start(home, plist, fake)
    fake.calls.clear()

    assert localai_native.stop_job(LABEL, run=fake, uid=UID, sleep=lambda s: None) is True
    assert fake.verbs() == [f"bootout {TARGET}", f"disable {TARGET}"]
    assert not fake.loaded and fake.disabled


def test_stopping_a_job_that_is_not_loaded_only_disables_it():
    fake = FakeLaunchctl()
    assert localai_native.stop_job(LABEL, run=fake, uid=UID, sleep=lambda s: None) is False
    assert fake.verbs() == [f"disable {TARGET}"]


def test_a_job_that_went_away_during_bootout_is_no_error():
    class Racing(FakeLaunchctl):
        def __call__(self, cmd, timeout):
            if cmd[1] == "bootout":
                self.calls.append(list(cmd[1:]))
                self.loaded = False
                return CommandResult(3, "", "Boot-out failed: 3: No such process\n")
            return super().__call__(cmd, timeout)

    fake = Racing(loaded=True)
    assert localai_native.stop_job(LABEL, run=fake, uid=UID, sleep=lambda s: None) is True
    assert fake.disabled


def test_a_job_that_does_not_unload_is_an_error():
    fake = FakeLaunchctl(loaded=True, fail={"bootout": CommandResult(0, "", "")})
    with pytest.raises(localai_native.LaunchdError, match="still loaded"):
        localai_native.stop_job(LABEL, run=fake, uid=UID, sleep=lambda s: None)


def test_readiness_is_awaited_and_times_out():
    now = [0.0]
    asked: list[str] = []

    def never(url):
        asked.append(url)
        return False

    def sleep(seconds):
        now[0] += seconds

    url = "http://127.0.0.1:8200/readyz"
    assert not localai_native.wait_ready(url, 60, ready=never, sleep=sleep, clock=lambda: now[0])
    assert now[0] == 60 and len(asked) == 61

    answers = iter([False, False, True])
    assert localai_native.wait_ready(
        url, 60, ready=lambda u: next(answers), sleep=sleep, clock=lambda: now[0]
    )


def test_uninstall_keeps_the_models(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    _start(home, plist, fake)

    removed = localai_native.uninstall(home, LABEL, plist, run=fake, uid=UID, sleep=lambda s: None)
    assert not fake.loaded and fake.disabled
    assert set(removed) == {plist, home / "run-localai", home / "bin"}
    assert (home / "models" / "qwen.gguf").is_file()
    assert (home / "backends").is_dir() and (home / "logs").is_dir()


def test_uninstall_with_purge_removes_the_directory(tmp_path):
    home, plist = _job_home(tmp_path)
    fake = FakeLaunchctl()
    _start(home, plist, fake)

    localai_native.uninstall(
        home, LABEL, plist, purge=True, run=fake, uid=UID, sleep=lambda s: None
    )
    assert not plist.exists()
    assert not home.exists()
    assert not home.parent.exists(), "the empty localai/ directory goes too"
    assert (tmp_path / "workspace").is_dir()


def test_uninstall_with_purge_removes_the_state_of_newer_localai_releases(tmp_path):
    home, plist = _job_home(tmp_path)
    for sub in ("cache/vram", "downloading", "docker"):
        (home / sub).mkdir(parents=True)
    (home / "cache" / "vram" / "size-1.json").write_text("{}\n", encoding="utf-8")

    localai_native.uninstall(
        home, LABEL, plist, purge=True, run=FakeLaunchctl(), uid=UID, sleep=lambda s: None
    )
    assert not home.exists()


def test_uninstall_with_purge_leaves_files_it_does_not_know(tmp_path):
    home, plist = _job_home(tmp_path)
    (home / "notes.txt").write_text("mine\n", encoding="utf-8")
    localai_native.uninstall(
        home, LABEL, plist, purge=True, run=FakeLaunchctl(), uid=UID, sleep=lambda s: None
    )
    assert (home / "notes.txt").is_file()
    assert not (home / "models").exists()


def test_purge_data_deletes_models_and_backends_only(tmp_path):
    home, _ = _job_home(tmp_path)
    assert localai_native.purge_data(home) == [home / "models", home / "backends"]
    assert (home / "bin").is_dir() and (home / "data").is_dir()
    assert localai_native.purge_data(home) == []


@pytest.mark.parametrize(
    "below, folder",
    [("Documents", "~/Documents"), ("Desktop", "~/Desktop"), ("Downloads", "~/Downloads"),
     ("papaia-workspace", None)],
)  # fmt: skip
def test_the_protected_folders_are_recognised(tmp_path, below, folder):
    home = tmp_path / below / "work" / "localai" / "papaia"
    assert localai_native.protected_folder(home, user_home=tmp_path) == folder


def test_launchd_is_only_at_hand_on_a_mac_outside_a_container(monkeypatch):
    monkeypatch.undo()  # the real launchd_host, not the guard from conftest
    monkeypatch.setattr(common, "in_container", lambda: False)
    assert localai_native.launchd_host(system="Darwin") == (True, "")
    assert not localai_native.launchd_host(system="Linux")[0]
    monkeypatch.setattr(common, "in_container", lambda: True)
    available, why = localai_native.launchd_host(system="Darwin")
    assert not available and "inside a container" in why


# ── the launchd commands ────────────────────────────────────────────────────


@pytest.fixture
def native_install(papaia_repo, config_dir, tmp_path, monkeypatch, capsys):
    """A native installation after `start`'s install step, with HOME in tmp_path."""
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    assert _setup(papaia_repo, config_dir, "--localai-runtime=native") == 0
    monkeypatch.setattr(localai_native, "host_supported", lambda: (True, ""))
    monkeypatch.setattr(localai_native, "launchd_host", lambda: (True, ""))
    monkeypatch.setattr(localai_native, "_open", FakeOpener())
    # The port of the fixture installation is free unless a test says otherwise; no test
    # binds a real port of the machine it runs on.
    monkeypatch.setattr(localai_native, "port_free", lambda listen_port: True)
    argv = ["--repo-root", str(papaia_repo), "--config-dir", str(config_dir)]
    from lib import cli

    assert cli.main([*argv, "localai-native-install"]) == 0
    capsys.readouterr()
    home = localai_native.localai_home(common.parse_env_file(config_dir / ".env"))
    return argv, home


def _cli(argv, *args):
    from lib import cli

    return cli.main([*argv, *args])


def test_start_command_loads_the_job_and_waits_for_readyz(native_install, monkeypatch, capsys):
    from lib import status

    argv, home = native_install
    fake = FakeLaunchctl()
    monkeypatch.setattr(status, "run_command", fake)
    asked: list[str] = []
    monkeypatch.setattr(
        localai_native, "wait_ready", lambda url, timeout: asked.append(url) or True
    )

    assert _cli(argv, "localai-native-start") == 0
    out = capsys.readouterr().out
    assert fake.loaded
    assert f"log: {home / 'logs' / 'localai.log'}" in out
    assert asked and asked[0].endswith("/readyz") and "127.0.0.1" in asked[0]
    plist = localai_native.plist_path(LABEL)
    assert plist.is_relative_to(Path(os.environ["HOME"]))


def test_start_command_warns_on_a_readiness_timeout(native_install, monkeypatch, capsys):
    from lib import status

    argv, home = native_install
    monkeypatch.setattr(status, "run_command", FakeLaunchctl())
    monkeypatch.setattr(localai_native, "probe", lambda url, opener=None: False)

    assert _cli(argv, "localai-native-start", "--wait=0") == 0
    err = capsys.readouterr().err
    assert "does not answer" in err
    assert str(home / "logs" / "localai.log") in err
    assert "launchctl print gui/" in err


def test_start_command_fails_when_launchctl_does(native_install, monkeypatch, capsys):
    from lib import status

    argv, _ = native_install
    fail = {"bootstrap": CommandResult(5, "", "Bootstrap failed: 5: Input/output error\n")}
    monkeypatch.setattr(status, "run_command", FakeLaunchctl(fail=fail))
    assert _cli(argv, "localai-native-start", "--wait=0") == 1
    assert "Input/output error" in capsys.readouterr().err


def test_start_command_skips_a_container_or_an_unsupported_host(
    native_install, monkeypatch, capsys
):
    from lib import status

    argv, _ = native_install
    monkeypatch.setattr(
        localai_native, "host_supported", lambda: (False, "papaia-ctl runs inside a container")
    )
    fake = FakeLaunchctl()
    monkeypatch.setattr(status, "run_command", fake)
    assert _cli(argv, "localai-native-start") == 0
    assert "not started: papaia-ctl runs inside a container" in capsys.readouterr().err
    assert fake.calls == []


class FakeHost:
    """launchd plus `lsof`: the commands `localai-native-start` runs before and while it
    loads the job. `listening` is the output of lsof -Fpc for the port."""

    def __init__(self, launchctl: FakeLaunchctl, listening: str = ""):
        self.launchctl = launchctl
        self.listening = listening
        self.lsof_calls: list[list[str]] = []

    def __call__(self, cmd, timeout):
        if list(cmd)[0] == "lsof":
            self.lsof_calls.append(list(cmd))
            return CommandResult(0 if self.listening else 1, self.listening, "")
        return self.launchctl(cmd, timeout)


def test_start_command_stops_at_a_port_another_process_holds(
    native_install, monkeypatch, capsys
):
    from lib import status

    argv, home = native_install
    monkeypatch.setattr(localai_native, "port_free", lambda listen_port: False)
    host = FakeHost(FakeLaunchctl(), "p4242\ncpython3\n")
    monkeypatch.setattr(status, "run_command", host)
    monkeypatch.setattr(
        localai_native, "wait_ready", lambda url, timeout: pytest.fail("waited for readiness")
    )

    assert _cli(argv, "localai-native-start") == 1
    err = capsys.readouterr().err
    assert "port 8080 on 127.0.0.1" in err and "already in use by python3 (pid 4242)" in err
    assert "not loaded" in err
    assert host.lsof_calls == [["lsof", "-nP", "-iTCP:8080", "-sTCP:LISTEN", "-Fpc"]]
    # The job was neither enabled nor loaded: nothing but a `print` reached launchctl.
    assert host.launchctl.verbs() == []
    assert not localai_native.plist_path(LABEL).exists()


def test_start_command_names_the_port_when_lsof_cannot_name_the_process(
    native_install, monkeypatch, capsys
):
    from lib import status

    argv, _ = native_install
    monkeypatch.setattr(localai_native, "port_free", lambda listen_port: False)
    host = FakeHost(FakeLaunchctl())
    monkeypatch.setattr(status, "run_command", host)

    assert _cli(argv, "localai-native-start") == 1
    err = capsys.readouterr().err
    assert "port 8080 on 127.0.0.1" in err and "already in use." in err
    assert host.launchctl.verbs() == []


def test_start_command_stops_at_a_foreign_listener_while_the_job_crashes(
    native_install, monkeypatch, capsys
):
    from lib import status

    argv, _ = native_install
    monkeypatch.setattr(localai_native, "port_free", lambda listen_port: False)
    # Loaded, but not running: the crash loop of a job whose port is taken.
    host = FakeHost(FakeLaunchctl(loaded=True, running=False), "p4242\ncnginx\n")
    monkeypatch.setattr(status, "run_command", host)

    assert _cli(argv, "localai-native-start") == 1
    assert "already in use by nginx (pid 4242)" in capsys.readouterr().err
    assert host.launchctl.verbs() == []


def test_start_command_leaves_the_port_to_the_running_job_of_this_installation(
    native_install, monkeypatch, capsys
):
    from lib import status

    argv, _ = native_install
    monkeypatch.setattr(localai_native, "port_free", lambda listen_port: False)
    # The fixture's running job has pid 70027: the listener is this installation's LocalAI.
    host = FakeHost(FakeLaunchctl(loaded=True), "p70027\ncGo-local-ai\n")
    monkeypatch.setattr(status, "run_command", host)
    monkeypatch.setattr(localai_native, "wait_ready", lambda url, timeout: True)

    assert _cli(argv, "localai-native-start") == 0
    assert "through launchd" in capsys.readouterr().out


def test_start_command_does_not_block_a_running_job_when_lsof_is_blind(
    native_install, monkeypatch, capsys
):
    from lib import status

    argv, _ = native_install
    monkeypatch.setattr(localai_native, "port_free", lambda listen_port: False)
    monkeypatch.setattr(status, "run_command", FakeHost(FakeLaunchctl(loaded=True)))
    monkeypatch.setattr(localai_native, "wait_ready", lambda url, timeout: True)

    assert _cli(argv, "localai-native-start") == 0
    assert "through launchd" in capsys.readouterr().out


def test_start_command_blocks_a_running_job_when_another_process_holds_the_port(
    native_install, monkeypatch, capsys
):
    from lib import status

    argv, _ = native_install
    monkeypatch.setattr(localai_native, "port_free", lambda listen_port: False)
    host = FakeHost(FakeLaunchctl(loaded=True), "p4242\ncpython3\n")
    monkeypatch.setattr(status, "run_command", host)

    assert _cli(argv, "localai-native-start") == 1
    assert "pid 4242" in capsys.readouterr().err
    assert host.launchctl.verbs() == []


def test_a_readiness_timeout_quotes_the_last_lines_of_the_log(
    native_install, monkeypatch, capsys
):
    from lib import status

    argv, home = native_install
    monkeypatch.setattr(status, "run_command", FakeHost(FakeLaunchctl()))
    monkeypatch.setattr(localai_native, "probe", lambda url, opener=None: False)
    (home / "backends").mkdir(exist_ok=True)
    (home / "backends" / "llama-cpp").mkdir()
    log = home / "logs" / "localai.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"line {i}" for i in range(20)]
    lines[-1] = "listen tcp 127.0.0.1:8080: bind: address already in use"
    log.write_text("\n".join(lines) + "\n\n", encoding="utf-8")

    assert _cli(argv, "localai-native-start", "--wait=0") == 0
    err = capsys.readouterr().err
    assert "does not answer" in err
    assert "bind: address already in use" in err
    assert "line 15" in err and "line 14" not in err, "the last five lines, no more"
    assert "downloads the Metal backend" not in err
    assert "launchctl print gui/" in err


def test_a_readiness_timeout_names_the_backend_download_only_before_it_happened(
    native_install, monkeypatch, capsys
):
    from lib import status

    argv, home = native_install
    monkeypatch.setattr(status, "run_command", FakeHost(FakeLaunchctl()))
    monkeypatch.setattr(localai_native, "probe", lambda url, opener=None: False)
    for backend in (home / "backends").glob("*"):
        shutil.rmtree(backend)

    assert _cli(argv, "localai-native-start", "--wait=0") == 0
    err = capsys.readouterr().err
    assert "is empty or missing" in err
    assert "first start downloads the Metal backend" in err


def test_the_listeners_are_read_from_lsof():
    seen: list[list[str]] = []

    def run(cmd, timeout):
        seen.append(list(cmd))
        return CommandResult(0, "p123\ncpython3.12\np456\ncnginx\n", "")

    found = localai_native.listeners("8080", run=run)
    assert found == [
        localai_native.Listener(123, "python3.12"),
        localai_native.Listener(456, "nginx"),
    ]
    assert seen == [["lsof", "-nP", "-iTCP:8080", "-sTCP:LISTEN", "-Fpc"]]
    assert localai_native.listeners("not-a-port", run=run) == []
    assert localai_native.listeners("8080", run=lambda c, t: CommandResult(127, "", "gone")) == []


def test_a_free_port_is_no_conflict():
    ran: list[object] = []
    assert localai_native.port_conflict(
        {"LOCALAI_EXT_PORT": "8200"}, free=lambda p: True, run=lambda c, t: ran.append(c)
    ) is None
    assert ran == [], "lsof is not asked while the bind works"


def test_the_default_port_is_named_when_none_is_set():
    message = localai_native.port_conflict(
        {}, free=lambda p: False, run=lambda c, t: CommandResult(1)
    )
    assert message is not None and "port 8080 on 127.0.0.1" in message


@pytest.mark.skipif(sys.platform == "win32", reason="Windows lets a second socket take a port")
def test_a_port_with_a_listener_is_not_free_and_a_closed_one_is():
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as holder:
        holder.bind(("127.0.0.1", 0))
        holder.listen()
        number = str(holder.getsockname()[1])
        assert not localai_native.port_free(number)
    assert localai_native.port_free(number), "a port the listener gave up is free again"
    assert localai_native.port_free("not-a-port")
    # bind() raises OverflowError, not OSError, outside 0-65535; left to LocalAI.
    assert localai_native.port_free("70000")


def test_stop_command_unloads_the_job(native_install, monkeypatch, capsys):
    from lib import status

    argv, home = native_install
    fake = FakeLaunchctl(loaded=True)
    monkeypatch.setattr(status, "run_command", fake)
    assert _cli(argv, "localai-native-stop") == 0
    assert "Stopped the native LocalAI" in capsys.readouterr().out
    target = f"gui/{os.getuid()}/{LABEL}"
    assert fake.verbs() == [f"bootout {target}", f"disable {target}"]
    assert (home / "models").is_dir()


def test_stop_command_with_purge_deletes_the_models(native_install, monkeypatch, capsys):
    from lib import status

    argv, home = native_install
    monkeypatch.setattr(status, "run_command", FakeLaunchctl(loaded=True))
    assert _cli(argv, "localai-native-stop", "--purge-models") == 0
    assert not (home / "models").exists() and not (home / "backends").exists()
    assert (home / "bin").is_dir()


def test_stop_command_in_a_container_warns_and_still_deletes_the_models(
    native_install, monkeypatch, capsys
):
    from lib import status

    argv, home = native_install
    monkeypatch.setattr(
        localai_native, "launchd_host", lambda: (False, "papaia-ctl runs inside a container")
    )
    fake = FakeLaunchctl()
    monkeypatch.setattr(status, "run_command", fake)
    assert _cli(argv, "localai-native-stop", "--purge-models") == 0
    assert "not stopped: papaia-ctl runs inside a container" in capsys.readouterr().err
    assert fake.calls == []
    # The workspace is mounted into the manager at the same path.
    assert not (home / "models").exists()


def test_stop_command_is_silent_for_the_container_runtime(
    papaia_repo, config_dir, tmp_path, monkeypatch, capsys
):
    from lib import status

    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    assert _setup(papaia_repo, config_dir) == 0
    capsys.readouterr()
    fake = FakeLaunchctl()
    monkeypatch.setattr(status, "run_command", fake)
    argv = ["--repo-root", str(papaia_repo), "--config-dir", str(config_dir)]
    assert _cli(argv, "localai-native-stop") == 0
    assert _cli(argv, "localai-native-uninstall", "--purge") == 0
    assert fake.calls == []
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""


def test_state_command_prints_the_job(native_install, monkeypatch, capsys):
    from lib import status

    argv, _ = native_install
    monkeypatch.setattr(status, "run_command", FakeLaunchctl(loaded=True))
    assert _cli(argv, "localai-native-state") == 0
    lines = dict(line.split("=", 1) for line in capsys.readouterr().out.splitlines())
    assert lines["LABEL"] == LABEL
    assert (lines["LOADED"], lines["STATE"], lines["PID"]) == ("yes", "running", "70027")


@pytest.mark.parametrize("purge", [False, True])
def test_uninstall_command_removes_the_job(native_install, monkeypatch, capsys, purge):
    from lib import status

    argv, home = native_install
    fake = FakeLaunchctl()
    monkeypatch.setattr(status, "run_command", fake)
    monkeypatch.setattr(localai_native, "wait_ready", lambda url, timeout: True)
    assert _cli(argv, "localai-native-start") == 0
    plist = localai_native.plist_path(LABEL)
    assert plist.is_file()

    assert _cli(argv, "localai-native-uninstall", *(["--purge"] if purge else [])) == 0
    assert not fake.loaded
    assert not plist.exists()
    assert not (home / "bin").exists() and not (home / "run-localai").exists()
    assert not localai_native.fingerprint_path(home).exists()
    assert not localai_native.restart_marker_path(home).exists()
    assert (home / "models").is_dir() is not purge
    assert home.exists() is not purge


def _fake_on(monkeypatch, fake):
    from lib import status

    monkeypatch.setattr(status, "run_command", fake)
    monkeypatch.setattr(localai_native, "wait_ready", lambda url, timeout: True)


def test_a_new_key_restarts_the_running_job(native_install, monkeypatch, capsys):
    argv, home = native_install
    env_file = Path(argv[-1]) / "ai" / "localai" / ".env"
    old_key, new_key = "sk-local-first-value-0123456789", "sk-local-rotated-value-0123456789"
    env_file.parent.mkdir(parents=True, exist_ok=True)
    env_file.write_text(f"LOCALAI_API_KEY={old_key}\n", encoding="utf-8")
    assert _cli(argv, "localai-native-install") == 0
    fake = FakeLaunchctl()
    _fake_on(monkeypatch, fake)
    assert _cli(argv, "localai-native-start") == 0
    assert fake.loaded and fake.running
    capsys.readouterr()

    assert _cli(argv, "localai-native-install") == 0
    lines = dict(line.split("=", 1) for line in capsys.readouterr().out.splitlines())
    assert lines["LOCALAI_NATIVE_RESTART"] == "0"

    # What `setup --force` or a restore does: a new key in the LocalAI .env.
    env_file.write_text(f"LOCALAI_API_KEY={new_key}\n", encoding="utf-8")

    assert _cli(argv, "localai-native-install") == 0
    lines = dict(line.split("=", 1) for line in capsys.readouterr().out.splitlines())
    assert (lines["LOCALAI_NATIVE"], lines["LOCALAI_NATIVE_RESTART"]) == ("unchanged", "1")

    fake.calls.clear()
    assert _cli(argv, "localai-native-start", "--restart") == 0
    target = f"gui/{os.getuid()}/{LABEL}"
    assert fake.verbs() == [f"enable {target}", f"kickstart -k {target}"]

    # Neither key is in a file papaia-ctl wrote for the native LocalAI or for launchd.
    user_home = Path(os.environ["HOME"])
    for path in [*home.rglob("*"), *user_home.rglob("*")]:
        if path.is_file():
            data = path.read_bytes()
            assert old_key.encode() not in data, path
            assert new_key.encode() not in data, path


def _install_lines(argv, capsys) -> dict[str, str]:
    assert _cli(argv, "localai-native-install") == 0
    return dict(line.split("=", 1) for line in capsys.readouterr().out.splitlines())


def _start_as_lifecycle(argv, lines, capsys) -> None:
    """localai-native-start the way lifecycle.sh calls it after `docker compose up`."""
    flags = ["--restart"] if lines["LOCALAI_NATIVE_RESTART"] == "1" else []
    assert _cli(argv, "localai-native-start", *flags) == 0
    capsys.readouterr()


def test_a_new_key_restarts_the_job_after_a_start_that_ended_early(
    native_install, monkeypatch, capsys
):
    argv, home = native_install
    env_file = Path(argv[-1]) / "ai" / "localai" / ".env"
    env_file.parent.mkdir(parents=True, exist_ok=True)
    env_file.write_text("LOCALAI_API_KEY=sk-local-first-value-0123456789\n", encoding="utf-8")
    fake = FakeLaunchctl()
    _fake_on(monkeypatch, fake)
    _start_as_lifecycle(argv, _install_lines(argv, capsys), capsys)
    assert fake.loaded and fake.running

    env_file.write_text("LOCALAI_API_KEY=sk-local-rotated-value-0123456789\n", encoding="utf-8")
    assert _install_lines(argv, capsys)["LOCALAI_NATIVE_RESTART"] == "1"
    # `docker compose up` fails here: papaia-ctl ends (set -e) before localai-native-start.

    lines = _install_lines(argv, capsys)
    assert (lines["LOCALAI_NATIVE"], lines["LOCALAI_NATIVE_RESTART"]) == ("unchanged", "1")
    fake.calls.clear()
    _start_as_lifecycle(argv, lines, capsys)
    target = f"gui/{os.getuid()}/{LABEL}"
    assert fake.verbs() == [f"enable {target}", f"kickstart -k {target}"]

    # Done once: the next start leaves the job alone.
    lines = _install_lines(argv, capsys)
    assert lines["LOCALAI_NATIVE_RESTART"] == "0"
    fake.calls.clear()
    _start_as_lifecycle(argv, lines, capsys)
    assert fake.verbs() == [f"enable {target}"]


def test_a_new_binary_restarts_the_job_after_a_start_that_ended_early(
    native_install, monkeypatch, capsys
):
    argv, home = native_install
    fake = FakeLaunchctl()
    _fake_on(monkeypatch, fake)
    _start_as_lifecycle(argv, _install_lines(argv, capsys), capsys)

    # The pinned binary is missing (a moved pin): the install step puts it in place.
    for binary in (home / "bin").iterdir():
        binary.unlink()
    lines = _install_lines(argv, capsys)
    assert (lines["LOCALAI_NATIVE"], lines["LOCALAI_NATIVE_RESTART"]) == ("installed", "1")
    # `docker compose up` fails here.

    lines = _install_lines(argv, capsys)
    assert (lines["LOCALAI_NATIVE"], lines["LOCALAI_NATIVE_RESTART"]) == ("unchanged", "1")
    fake.calls.clear()
    _start_as_lifecycle(argv, lines, capsys)
    assert fake.verbs()[-1] == f"kickstart -k gui/{os.getuid()}/{LABEL}"
    assert not localai_native.restart_pending(home)


def test_switching_back_to_the_container_removes_the_job(
    native_install, papaia_repo, config_dir, monkeypatch, capsys
):
    argv, home = native_install
    fake = FakeLaunchctl()
    _fake_on(monkeypatch, fake)
    assert _cli(argv, "localai-native-start") == 0
    plist = localai_native.plist_path(LABEL)
    assert fake.loaded and plist.is_file()

    assert _setup(papaia_repo, config_dir, "--localai-runtime=container") == 0
    err = capsys.readouterr().err
    assert "Removed the launchd job of the native LocalAI" in err
    assert "LocalAI runs in its container now" in err
    target = f"gui/{os.getuid()}/{LABEL}"
    assert fake.verbs()[-2:] == [f"bootout {target}", f"disable {target}"]
    assert not fake.loaded and fake.disabled
    assert not plist.exists()
    # The models stay for a later switch back to native.
    assert (home / "models").is_dir()

    # start: nothing left to do, and no launchctl call.
    fake.calls.clear()
    assert _cli(argv, "localai-native-install") == 0
    assert capsys.readouterr().out == "LOCALAI_NATIVE=off\n"
    assert _cli(argv, "localai-native-start") == 0
    assert fake.calls == []


def test_start_removes_a_job_that_setup_could_not_reach(
    native_install, papaia_repo, config_dir, monkeypatch, capsys
):
    argv, _ = native_install
    fake = FakeLaunchctl()
    _fake_on(monkeypatch, fake)
    assert _cli(argv, "localai-native-start") == 0
    plist = localai_native.plist_path(LABEL)

    # setup from papaia-manager's container: no launchd at hand there.
    monkeypatch.setattr(
        localai_native, "launchd_host", lambda: (False, "papaia-ctl runs inside a container")
    )
    assert _setup(papaia_repo, config_dir, "--localai-runtime=container") == 0
    assert "cannot be removed here" in capsys.readouterr().err
    assert fake.loaded and plist.is_file()

    # The next start on the Mac, before docker compose up.
    monkeypatch.setattr(localai_native, "launchd_host", lambda: (True, ""))
    assert _cli(argv, "localai-native-install") == 0
    out = capsys.readouterr()
    assert out.out == "LOCALAI_NATIVE=off\n"
    assert "Removed the launchd job" in out.err
    assert not fake.loaded and fake.disabled
    assert not plist.exists()


def test_switching_localai_off_removes_the_job_and_says_so(
    native_install, papaia_repo, config_dir, monkeypatch, capsys
):
    argv, _ = native_install
    fake = FakeLaunchctl()
    _fake_on(monkeypatch, fake)
    assert _cli(argv, "localai-native-start") == 0
    capsys.readouterr()

    assert _setup(papaia_repo, config_dir, "--enable-local-ai=false") == 0
    err = capsys.readouterr().err
    assert f"Removed the launchd job of the native LocalAI ({LABEL}): LocalAI is switched off." in (
        err
    )
    assert "container" not in err
    assert not fake.loaded and fake.disabled
    assert not localai_native.plist_path(LABEL).exists()


def _into_the_container(monkeypatch, tmp_path) -> None:
    """papaia-manager's container: no launchd, and a home of its own without the plist."""
    monkeypatch.setattr(common, "in_container", lambda: True)
    monkeypatch.setattr(
        localai_native, "launchd_host", lambda: (False, "papaia-ctl runs inside a container")
    )
    container_home = tmp_path / "container-home"
    container_home.mkdir()
    monkeypatch.setenv("HOME", str(container_home))


@pytest.mark.parametrize(
    "flag, reason",
    [
        ("--enable-local-ai=false", "LocalAI is switched off"),
        ("--localai-runtime=container", "LocalAI runs in its container now"),
    ],
)
def test_a_switch_from_a_container_warns_about_the_job_on_the_mac(
    native_install, papaia_repo, config_dir, monkeypatch, capsys, tmp_path, flag, reason
):
    argv, _ = native_install
    fake = FakeLaunchctl()
    _fake_on(monkeypatch, fake)
    assert _cli(argv, "localai-native-start") == 0
    plist = localai_native.plist_path(LABEL)
    capsys.readouterr()

    _into_the_container(monkeypatch, tmp_path)
    fake.calls.clear()
    assert _setup(papaia_repo, config_dir, flag) == 0
    err = capsys.readouterr().err
    assert f"WARNING: {reason}, but the launchd job of the native LocalAI on the Mac" in err
    assert "Run 'papaia-ctl stop' on the Mac" in err
    assert "'papaia-ctl doctor'" in err
    # Nothing was asked of launchctl, and the job on the Mac is untouched.
    assert fake.calls == []
    assert fake.loaded and plist.is_file()

    # The switch warns once: a repeated setup and a start in the container stay quiet.
    assert _setup(papaia_repo, config_dir, flag) == 0
    assert "launchd job" not in capsys.readouterr().err
    assert _cli(argv, "localai-native-install") == 0
    out = capsys.readouterr()
    assert out.out == "LOCALAI_NATIVE=off\n"
    assert "launchd job" not in out.err

    # Back on the Mac, start removes the job and names the reason.
    monkeypatch.setattr(common, "in_container", lambda: False)
    monkeypatch.setattr(localai_native, "launchd_host", lambda: (True, ""))
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    assert _cli(argv, "localai-native-install") == 0
    assert f"Removed the launchd job of the native LocalAI ({LABEL}): {reason}." in (
        capsys.readouterr().err
    )
    assert not fake.loaded and not plist.exists()


def test_a_container_that_never_ran_native_says_nothing_about_launchd(
    papaia_repo, config_dir, monkeypatch, capsys, tmp_path
):
    _into_the_container(monkeypatch, tmp_path)
    assert _setup(papaia_repo, config_dir) == 0
    assert _setup(papaia_repo, config_dir, "--enable-local-ai=false") == 0
    assert "launchd" not in capsys.readouterr().err


def test_setup_warns_when_the_home_is_in_a_protected_folder(tmp_path, monkeypatch, capsys):
    from lib import cli

    monkeypatch.setenv("HOME", str(tmp_path))
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(
        f"LOCALAI_RUNTIME=native\nPAPAIA_WORKSPACE_DIR={tmp_path / 'Documents' / 'work'}\n",
        encoding="utf-8",
    )
    cli._warn_protected_localai_home(config)
    err = capsys.readouterr().err
    assert "below ~/Documents" in err and "macOS may deny" in err

    (config / ".env").write_text(
        f"LOCALAI_RUNTIME=native\nPAPAIA_WORKSPACE_DIR={tmp_path / 'work'}\n", encoding="utf-8"
    )
    cli._warn_protected_localai_home(config)
    assert capsys.readouterr().err == ""


def test_setup_warns_when_the_config_dir_is_in_a_protected_folder(tmp_path, monkeypatch, capsys):
    from lib import cli

    monkeypatch.setenv("HOME", str(tmp_path))
    config = tmp_path / "Desktop" / "papaia-config"
    config.mkdir(parents=True)
    (config / ".env").write_text(
        f"LOCALAI_RUNTIME=native\nPAPAIA_WORKSPACE_DIR={tmp_path / 'work'}\n", encoding="utf-8"
    )
    cli._warn_protected_localai_home(config)
    err = capsys.readouterr().err
    assert "configuration directory" in err and "below ~/Desktop" in err
    assert "keeps its files in" not in err

    (config / ".env").write_text(
        f"LOCALAI_RUNTIME=container\nPAPAIA_WORKSPACE_DIR={tmp_path / 'work'}\n",
        encoding="utf-8",
    )
    cli._warn_protected_localai_home(config)
    assert capsys.readouterr().err == ""
