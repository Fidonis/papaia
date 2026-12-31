"""The `git fetch` of `papaia-ctl upgrade`: it never asks a question and ends in time.

An `ssh` login that does not know the host of the remote, or a remote that wants a password,
would otherwise wait for an answer while the screen shows nothing (Fidonis/papaia#1114). A
fetch that fails is not the end of the upgrade: it goes on with the tags of the checkout.
"""

from __future__ import annotations

import os
from pathlib import Path

from . import catalog_fetch, status

TIMEOUT_SECONDS = 60.0


def fetch_tags(repo_root: Path, timeout: float = TIMEOUT_SECONDS) -> str | None:
    """`git fetch --tags origin` of the checkout: None once it succeeded, otherwise what git
    said, on one line and without the credentials of a URL.

    No prompt of git, SSH in batch mode unless the operator set a command of their own
    (`GIT_SSH_COMMAND`, `GIT_SSH`, `core.sshCommand`), and a session of its own, so that
    such a command finds no terminal to ask at either."""
    git = ["git", "-C", str(repo_root)]
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "SSH_ASKPASS_REQUIRE": "never"}
    if "GIT_SSH_COMMAND" not in env and "GIT_SSH" not in env:
        configured = status.run_command([*git, "config", "--get", "core.sshCommand"], 15)
        if configured.returncode != 0:
            env["GIT_SSH_COMMAND"] = "ssh -oBatchMode=yes"
    done = status.run_command([*git, "fetch", "--tags", "--quiet", "origin"], timeout,
                              env=env, start_new_session=True)
    if done.returncode == 0:
        return None
    said = catalog_fetch.clean_message(done.stderr)
    return said or f"git ended with status {done.returncode}"
