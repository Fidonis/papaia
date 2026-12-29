"""The data folders an add-on mounts from the host, in `papaia-ctl restore`: a missing one
of an installed add-on is created and filled, one of an add-on that is not installed is not.

The bash harness is the one of test_restore_journal_cli: `docker` runs `tar` on host
directories. The add-on's folders are mounted like those of Paperless, by a relative path
with a variable. Whether the add-on is installed is asked of the real `addon-path`.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest
import yaml

from lib import backup
from tests.test_host_loss_restore import _SETUP_GATE, _host_stack, _lose_the_host, _start_stub
from tests.test_restore_journal_cli import BASH, TAR, _run

pytestmark = [
    pytest.mark.skipif(BASH is None or TAR is None, reason="bash or tar missing"),
    pytest.mark.skipif(sys.platform != "linux", reason="modes and paths of a Linux host"),
]

_REGISTRATION = '_addon_path() { py_cli addon-path --name="$1"; }\n'
_TEXT = "an old document"


@pytest.fixture
def stack(tmp_path) -> dict:
    """An installation with one add-on and a document in its media folder, and a backup."""
    made = _host_stack(tmp_path)
    addon = made["addons"] / "flow"
    (addon / "docker-compose.yml").write_text(
        "services:\n  app:\n    image: stub\n    volumes:\n"
        "      - ${MEDIA_DIRECTORY:-./data/media}:/media\n"
        "volumes:\n  flow-db:\n  flow-delegation-key:\n", encoding="utf-8")
    made["media"] = addon / "data" / "media"
    return made


def _document(media: Path) -> None:
    originals = media / "documents" / "originals"
    originals.mkdir(parents=True)
    (originals / "0000001.pdf").write_text(_TEXT, encoding="utf-8")
    (originals / "0000001.pdf").chmod(0o600)
    originals.chmod(0o700)
    media.chmod(0o750)


def _tree(media: Path) -> dict[str, tuple[int, int, int]]:
    return {str(p.relative_to(media)): (p.stat().st_mode, p.stat().st_uid, p.stat().st_gid)
            for p in [media, *sorted(media.rglob("*"))]}


def _backup(tmp_path: Path, stack: dict, flags: str = "") -> str:
    done, _calls = _run(tmp_path, stack, f'cmd_backup --backup-dir="{stack["target"]}" {flags}')
    assert done.returncode == 0, done.stderr + done.stdout
    return backup.load_index(stack["target"])["backups"][-1]["id"]


def _restore(tmp_path: Path, stack: dict, flags: str):
    body = (_SETUP_GATE + _start_stub(tmp_path, stack) + _REGISTRATION
            + f'cmd_restore -y --identity="{stack["key"]}" {flags}')
    return _run(tmp_path, stack, body)


def _whole(stack: dict) -> str:
    return f'--from="{stack["target"]}"'


def _scoped(stack: dict) -> str:
    return f'--backup-dir="{stack["target"]}" --only=addon:flow'


def _read(media: Path) -> str:
    return (media / "documents" / "originals" / "0000001.pdf").read_text(encoding="utf-8")


def _logged_partial(stack: dict) -> bool:
    """Whether the line of the restore itself (the probe logs one more) says `partial`."""
    log = (stack["target"] / "backup.log").read_text(encoding="utf-8")
    restores = [line for line in log.splitlines() if line.split()[1].startswith("restore")]
    return "result=partial" in restores[-1]


def test_a_new_host_gets_the_folder_back_with_its_modes(tmp_path, stack):
    _document(stack["media"])
    before = _tree(stack["media"])
    _backup(tmp_path, stack)
    _lose_the_host(stack)
    shutil.rmtree(stack["addons"] / "flow" / "data")  # the add-on's files, provided anew

    done, _calls = _restore(tmp_path, stack, _whole(stack))

    assert done.returncode == 0, done.stderr + done.stdout
    assert "restore complete:" in done.stdout
    assert _read(stack["media"]) == _TEXT
    assert _tree(stack["media"]) == before


def test_a_folder_outside_the_version_is_created_with_the_folders_above_it(tmp_path, stack):
    media = tmp_path / "workspace" / "addon-data" / "flow" / "media"
    bundle = stack["config"] / "addons" / "flow"
    bundle.mkdir(parents=True)
    (bundle / ".env").write_text(f"MEDIA_DIRECTORY={media}\n", encoding="utf-8")
    _document(media)
    before = _tree(media)
    _backup(tmp_path, stack)
    _lose_the_host(stack)
    shutil.rmtree(tmp_path / "workspace")

    done, _calls = _restore(tmp_path, stack, _whole(stack))

    assert done.returncode == 0, done.stderr + done.stdout
    assert _read(media) == _TEXT
    assert _tree(media) == before
    assert not stack["media"].exists()


def test_a_point_from_before_the_folder_was_moved_puts_it_back_at_the_old_place(tmp_path, stack):
    _document(stack["media"])
    _backup(tmp_path, stack)
    moved = tmp_path / "workspace" / "media"
    moved.parent.mkdir()
    stack["media"].rename(moved)
    bundle = stack["config"] / "addons" / "flow"
    bundle.mkdir(parents=True)
    (bundle / ".env").write_text(f"MEDIA_DIRECTORY={moved}\n", encoding="utf-8")

    done, _calls = _restore(tmp_path, stack, _whole(stack))

    assert done.returncode == 0, done.stderr + done.stdout
    # The configuration of the point names no other folder, so the add-on reads this one.
    assert "MEDIA_DIRECTORY" not in "".join(
        p.read_text() for p in stack["config"].glob("addons/flow/.env"))
    assert _read(stack["media"]) == _TEXT
    assert _read(moved) == _TEXT


def _ask(tmp_path: Path, stack: dict, point: str):
    """A scoped restore that stops at the question."""
    return _run(tmp_path, stack, _SETUP_GATE + _REGISTRATION
                + f'cmd_restore --identity="{stack["key"]}" --restore-point={point} '
                + _scoped(stack))[0]


def test_a_scoped_restore_to_a_place_the_add_on_left_warns_before_it_asks(tmp_path, stack):
    _document(stack["media"])
    before = _backup(tmp_path, stack)
    moved = tmp_path / "workspace" / "media"
    moved.parent.mkdir()
    stack["media"].rename(moved)
    bundle = stack["config"] / "addons" / "flow"
    bundle.mkdir(parents=True)
    (bundle / ".env").write_text(f"MEDIA_DIRECTORY={moved}\n", encoding="utf-8")

    asked = _ask(tmp_path, stack, before)

    assert asked.returncode == 2 and "without confirmation" in asked.stderr, asked.stderr
    assert f"Add-on flow no longer reads {stack['media']}. It reads {moved} now." in asked.stderr

    # The check `addon rollback` makes before it moves the version back says nothing.
    checked, _calls = _run(tmp_path, stack, "py_cli restore-resolve --only=addon:flow "
                           f'--identity="{stack["key"]}" --backup-dir="{stack["target"]}"')
    assert checked.returncode == 0 and "no longer reads" not in checked.stderr, checked.stderr


def test_a_folder_that_is_only_missing_is_no_move(tmp_path, stack):
    _document(stack["media"])
    point = _backup(tmp_path, stack)
    shutil.rmtree(stack["media"])

    asked = _ask(tmp_path, stack, point)

    assert "without confirmation" in asked.stderr and "no longer reads" not in asked.stderr


def test_a_scoped_restore_creates_a_folder_that_was_deleted(tmp_path, stack):
    _document(stack["media"])
    _backup(tmp_path, stack)
    shutil.rmtree(stack["media"])

    done, _calls = _restore(tmp_path, stack, _scoped(stack))

    assert done.returncode == 0, done.stderr + done.stdout
    assert _read(stack["media"]) == _TEXT


def test_an_add_on_that_is_not_installed_gets_no_folder(tmp_path, stack):
    _document(stack["media"])
    _backup(tmp_path, stack)
    (stack["config"] / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")
    shutil.rmtree(stack["addons"] / "flow" / "data")

    done, calls = _restore(tmp_path, stack, _scoped(stack))

    assert "flow is not installed, skipping: " + str(stack["media"]) in done.stderr
    assert not (stack["addons"] / "flow" / "data").exists()
    assert not any(str(stack["media"]) in c for c in calls if c.startswith("docker run"))
    assert "restore completed with errors" in done.stderr
    assert _logged_partial(stack)


def test_an_existing_folder_is_restored_as_before_also_without_a_registration(tmp_path, stack):
    _document(stack["media"])
    _backup(tmp_path, stack)
    (stack["config"] / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")
    (stack["media"] / "documents" / "originals" / "0000001.pdf").write_text("later")

    done, _calls = _restore(tmp_path, stack, _scoped(stack))

    assert done.returncode == 0, done.stderr + done.stdout
    assert _read(stack["media"]) == _TEXT


def test_a_folder_that_cannot_be_created_is_named_and_the_rest_is_restored(tmp_path, stack):
    _document(stack["media"])
    _backup(tmp_path, stack)
    _lose_the_host(stack)
    shutil.rmtree(stack["addons"] / "flow" / "data")
    (stack["addons"] / "flow" / "data").write_text("a file in the way", encoding="utf-8")

    done, calls = _restore(tmp_path, stack, _whole(stack))

    assert f"cannot create {stack['media']}" in done.stderr
    assert "restore completed with errors" in done.stderr
    assert not any(str(stack["media"]) in c for c in calls if c.startswith("docker run"))
    assert _logged_partial(stack)
    flow_db = stack["volumes"] / "flow_flow-db"
    assert (flow_db / "run-1").read_text() == "canary-flow-4410"


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root may write")
def test_a_folder_without_the_right_to_create_it_is_named(tmp_path, stack):
    _document(stack["media"])
    _backup(tmp_path, stack)
    shutil.rmtree(stack["addons"] / "flow" / "data")
    (stack["addons"] / "flow").chmod(0o555)
    try:
        done, calls = _restore(tmp_path, stack, _scoped(stack))
    finally:
        (stack["addons"] / "flow").chmod(0o755)

    assert f"cannot create {stack['media']}" in done.stderr
    assert not any(str(stack["media"]) in c for c in calls if c.startswith("docker run"))
    assert _logged_partial(stack)


@pytest.mark.parametrize("target", ["{config}", "{config}/..", "data/media"])
def test_a_target_the_check_refuses_is_not_created(tmp_path, stack, target):
    """The manifest lies at the backup target; its paths are checked before the first
    archive is read, also for an installed add-on."""
    _document(stack["media"])
    point = _backup(tmp_path, stack)
    path = stack["target"] / point / "manifest.yaml"
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    bind = next(a for a in manifest["artifacts"] if a["target"] == str(stack["media"]))
    bind["target"] = os.path.normpath(target.format(config=stack["config"])) \
        if target.startswith("{") else target
    path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")

    done, calls = _restore(tmp_path, stack, _scoped(stack))

    assert done.returncode != 0
    assert "Refusing" in done.stderr
    assert not any(c.startswith("docker run") for c in calls)


@pytest.mark.parametrize("profiles", ["audit", "keycloak,audit,work", "keycloak", "audit-x"])
def test_a_restore_says_how_to_find_the_sources_the_audit_store_refuses(
    tmp_path, stack, profiles
):
    _document(stack["media"])
    env = stack["config"] / ".env"
    lines = [x for x in env.read_text(encoding="utf-8").splitlines()
             if not x.startswith("COMPOSE_PROFILES=")]
    env.write_text("\n".join([*lines, f"COMPOSE_PROFILES={profiles}", ""]), encoding="utf-8")
    _backup(tmp_path, stack)

    done, _calls = _restore(tmp_path, stack, _whole(stack))

    assert done.returncode == 0, done.stderr + done.stdout
    said = "papaia-ctl doctor siem" in done.stdout + done.stderr
    assert said is ("audit" in profiles.split(","))
