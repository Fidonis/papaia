"""The chat account ids and mail addresses of a person whose erasure is not finished.

The chat's erasure removes the accounts, and with them the only place their ids come from,
while the model gateway keeps end users under these ids. `person erase` therefore writes
them down before the chat deletes anything, in

    $PAPAIA_CONFIG_DIR/state/person-chat-ids/<SHA-256 of the sub>.json

(folder 0700, file 0600; the ids and addresses in clear, the gateway is asked with them).
A later request for the person, erasure or export, reads them, and an erasure reads them
again before each step: a second run of the person may have written ids down since this one
began. The file is removed once chat and model gateway have erased and the reconciliation
finds nothing of the person in either, and only when it holds nothing the run did not erase
under (lib/person.py). `state/` is in no backup and `restore` leaves it as it is, so the
file does not survive the loss of the host.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import common, halt

FOLDER = Path("state") / "person-chat-ids"
FORMAT = "papaia.person-chat-ids/1"

_ACCOUNT_RE = re.compile(r"[0-9a-f]{24}")
_MAIL_RE = re.compile(r"[^@\s\x00-\x1f\x7f]{1,64}@[^@\s\x00-\x1f\x7f]{1,255}")


class ChatIdsError(ValueError):
    """The file of a person cannot be read or written; the message names it."""


@dataclass(frozen=True)
class Kept:
    accounts: tuple[str, ...]
    mails: tuple[str, ...]
    # LiteLLM was part of the installation: it has to erase under these ids.
    litellm: bool


def relative(sub: str) -> Path:
    """The file of a person, below the configuration directory."""
    return FOLDER / f"{hashlib.sha256(sub.encode('utf-8')).hexdigest()}.json"


def load(config_dir: Path, sub: str) -> Kept | None:
    """What an earlier erasure of the person left to do, or None."""
    path = Path(config_dir) / relative(sub)
    try:
        doc = json.loads(path.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        doc = None
    if (
        not isinstance(doc, dict)
        or set(doc) != {"format", "accounts", "mails", "litellm"}
        or doc["format"] != FORMAT
        or not isinstance(doc["litellm"], bool)
        or not _all_match(doc["accounts"], _ACCOUNT_RE)
        or not _all_match(doc["mails"], _MAIL_RE)
    ):
        raise ChatIdsError(f"{relative(sub).as_posix()} cannot be read")
    return Kept(tuple(doc["accounts"]), tuple(doc["mails"]), doc["litellm"])


def _all_match(values: object, pattern: re.Pattern) -> bool:
    return isinstance(values, list) and all(
        isinstance(v, str) and pattern.fullmatch(v) for v in values
    )


@contextmanager
def _locked(folder: Path) -> Iterator[None]:
    """One writer in the folder at a time: two runs of one person can overlap."""
    fd = os.open(folder, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def keep(config_dir: Path, sub: str, accounts: Iterable[str], mails: Iterable[str], *,
         litellm: bool) -> None:
    """Add these ids to the file of the person and have it on disk before returning.
    OSError or ChatIdsError when that is not possible."""
    try:
        halt.ensure_dir(Path(config_dir))
    except halt.HaltError as exc:
        raise OSError(str(exc)) from None
    folder = Path(config_dir) / FOLDER
    common.ensure_owned_dir(folder)
    common.restrict(folder, 0o700)
    path = Path(config_dir) / relative(sub)
    with _locked(folder):
        found = load(config_dir, sub)
        if found is not None:
            accounts = [*found.accounts, *accounts]
            mails = [*found.mails, *mails]
            litellm = litellm or found.litellm
        doc = {"format": FORMAT, "accounts": list(dict.fromkeys(accounts)),
               "mails": list(dict.fromkeys(mails)), "litellm": litellm}
        common.write_env_text(path, json.dumps(doc, sort_keys=True) + "\n")
        for written in (path, folder):
            fd = os.open(written, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def forget(config_dir: Path, sub: str, *, accounts: Iterable[str], mails: Iterable[str],
           litellm: bool) -> None:
    """Remove the file of the person when it holds nothing but what was erased: under these
    accounts and mails, and in LiteLLM (`litellm`) when that had to erase. OSError or
    ChatIdsError when it cannot be read or removed."""
    folder = Path(config_dir) / FOLDER
    if not folder.is_dir():
        return
    with _locked(folder):
        kept = load(config_dir, sub)
        if (
            kept is not None
            and set(kept.accounts) <= set(accounts)
            and set(kept.mails) <= set(mails)
            and (litellm or not kept.litellm)
        ):
            (Path(config_dir) / relative(sub)).unlink(missing_ok=True)
