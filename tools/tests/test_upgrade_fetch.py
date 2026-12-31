"""The fetch of the release tags (lib/upgrade_fetch.py): it never asks a question, ends in
time and says why it failed.

A stand-in `ssh` on PATH records what `git` hands it; nothing leaves the host.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from lib import upgrade_fetch

GIT = shutil.which("git")

pytestmark = pytest.mark.skipif(
    GIT is None or os.name != "posix", reason="git missing, or no POSIX stand-in for ssh"
)

_SSH = """#!{python}
import os, sys, time
with open({record!r}, "w", encoding="utf-8") as out:
    out.write("\\n".join(sys.argv[1:]) + "\\n")
    out.write("GIT_TERMINAL_PROMPT=" + os.environ.get("GIT_TERMINAL_PROMPT", "") + "\\n")
    out.write("session=" + str(os.getsid(0)) + "\\n")
time.sleep({sleep})
sys.stderr.write({says!r})
sys.exit(255)
"""


@pytest.fixture(autouse=True)
def _plain_git(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("GIT_SSH", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        [GIT, "-c", "commit.gpgsign=false", "-c", "user.name=Test",
         "-c", "user.email=test@example.invalid", "-C", str(repo), *args],
        check=True, capture_output=True, text=True,
    ).stdout.strip()


def _checkout(tmp_path: Path, url: str) -> Path:
    repo = tmp_path / "checkout"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "remote", "add", "origin", url)
    return repo


def _fake_ssh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *,
              says: str = "Host key verification failed.\n", sleep: float = 0) -> Path:
    record = tmp_path / "ssh-call"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "ssh"
    script.write_text(_SSH.format(python=sys.executable, record=str(record), sleep=sleep,
                                  says=says), encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return record


SSH_URL = "git@github.invalid:Fidonis/papaia.git"


def test_ssh_runs_in_batch_mode_without_a_terminal_and_the_reason_is_named(
        tmp_path, monkeypatch):
    record = _fake_ssh(tmp_path, monkeypatch)
    reason = upgrade_fetch.fetch_tags(_checkout(tmp_path, SSH_URL))
    assert reason is not None and "Host key verification failed." in reason
    assert "\n" not in reason
    call = record.read_text("utf-8").splitlines()
    assert "-oBatchMode=yes" in call
    assert "GIT_TERMINAL_PROMPT=0" in call
    # A session of its own: no command finds the operator's terminal to ask at.
    assert f"session={os.getsid(0)}" not in call


def test_a_command_of_the_operator_is_not_overridden(tmp_path, monkeypatch):
    record = _fake_ssh(tmp_path, monkeypatch)
    monkeypatch.setenv("GIT_SSH_COMMAND", "ssh -oIdentityFile=/srv/deploy.key")
    assert upgrade_fetch.fetch_tags(_checkout(tmp_path, SSH_URL)) is not None
    call = record.read_text("utf-8").splitlines()
    assert "-oIdentityFile=/srv/deploy.key" in call
    assert "-oBatchMode=yes" not in call


def test_a_configured_ssh_command_of_the_checkout_is_not_overridden(tmp_path, monkeypatch):
    record = _fake_ssh(tmp_path, monkeypatch)
    repo = _checkout(tmp_path, SSH_URL)
    _git(repo, "config", "core.sshCommand", "ssh -oIdentityFile=/srv/deploy.key")
    assert upgrade_fetch.fetch_tags(repo) is not None
    call = record.read_text("utf-8").splitlines()
    assert "-oIdentityFile=/srv/deploy.key" in call
    assert "-oBatchMode=yes" not in call


def test_a_fetch_that_does_not_end_is_given_up(tmp_path, monkeypatch):
    _fake_ssh(tmp_path, monkeypatch, sleep=30)
    repo = _checkout(tmp_path, SSH_URL)
    started = time.monotonic()
    reason = upgrade_fetch.fetch_tags(repo, timeout=2)
    assert time.monotonic() - started < 20
    assert reason == "git timed out after 2s"


def test_credentials_of_a_url_are_not_part_of_the_reason(tmp_path, monkeypatch):
    _fake_ssh(tmp_path, monkeypatch, says="refused: https://bot:s3cret@github.invalid/x.git\n")
    reason = upgrade_fetch.fetch_tags(_checkout(tmp_path, SSH_URL))
    assert reason is not None and "github.invalid" in reason
    assert "s3cret" not in reason


def test_a_fetch_that_works_brings_the_tags(tmp_path):
    remote = tmp_path / "remote"
    remote.mkdir()
    _git(remote, "init", "-q")
    _git(remote, "commit", "-q", "--allow-empty", "-m", "release")
    _git(remote, "tag", "v1.0.0")
    repo = _checkout(tmp_path, str(remote))
    assert upgrade_fetch.fetch_tags(repo) is None
    assert _git(repo, "tag", "--list") == "v1.0.0"
