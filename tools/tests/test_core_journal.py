"""The erasure journal of the workplace (Fidonis/papaia#521, lib/core_journal.py): kept with
the profiles `work` and `lifecycle` from the version of papaia-work that fits it, applied
again after a restore before the workplace starts, and unchanged behaviour before that
version."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from lib import (
    audit,
    backup,
    cli,
    core_journal,
    deployment,
    doctor,
    erasure_journal,
    erasure_mirror,
    gen_override,
    halt,
    host_restore,
    images,
    module_actions,
    person,
    pki,
    service_files,
    work_history,
)
from tests import test_host_loss_restore as host
from tests import test_restore_journal_cli as harness
from tests.test_audit_read import signer as signer  # noqa: F401 - the shared fixture
from tests.test_audit_source_certs import _Owners
from tests.test_person import (
    ANNA,
    CORE_PROFILES,
    REPO,
    SUBMISSION,
    Modules,
    _erase,
    _export,
    _rows,
    make_desk,
    make_install,
)
from tests.test_person_workplace import WORK_CATEGORIES, _receipt
from tests.test_startgate_seed import installation as installation  # noqa: F401 - a fixture

NAME = "papaia-work"
LIFECYCLE_SH = REPO / "tools" / "lib" / "sh" / "lifecycle.sh"
BASH = shutil.which("bash")
needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")
needs_posix = pytest.mark.skipif(os.name != "posix", reason="file ownership and modes")


def _pin(monkeypatch, since: tuple[int, int, int]) -> None:
    """Move the line between a pin with and one without the journal, so that these tests
    say the same whatever papaia-work is pinned."""
    workplace = replace(core_journal.WORKPLACE, since=since)
    monkeypatch.setattr(core_journal, "WORKPLACE", workplace)
    monkeypatch.setattr(core_journal, "MODULES", (workplace,))


@pytest.fixture()
def journaling(monkeypatch):
    _pin(monkeypatch, (0, 0, 0))


@pytest.fixture()
def not_yet(monkeypatch):
    _pin(monkeypatch, (999, 0, 0))


@pytest.fixture()
def install(tmp_path):
    return make_install(tmp_path, f"{CORE_PROFILES},work")


@pytest.fixture()
def desk(install, signer):  # noqa: F811
    return make_desk(install, signer)


def _profiles(install: dict, value: str) -> None:
    env = install["config"] / ".env"
    lines = [line for line in env.read_text(encoding="utf-8").splitlines()
             if not line.startswith("COMPOSE_PROFILES=")]
    env.write_text("\n".join([*lines, f"COMPOSE_PROFILES={value}"]) + "\n", encoding="utf-8")


def _render(install: dict) -> dict | None:
    path = core_journal.generate_override(install["config"], REPO)
    return None if path is None else yaml.safe_load(path.read_text(encoding="utf-8"))


def _journal(install: dict) -> Path:
    return install["backup"] / "erasure-journal" / f"{NAME}.jsonl"


def _entry(install: dict, at: str = "2026-11-23T10:00:00.000Z", seq: int = 1) -> None:
    line = {"id": str(uuid.uuid4()), "module": NAME, "seq": seq, "kind": "erase_subject",
            "object_ref": "category:conversations", "subject_ref": "0" * 64, "at": at,
            "reason": "person_erase"}  # fmt: skip
    with open(_journal(install), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(line) + "\n")
    _journal(install).chmod(0o600)


def _epoch(install: dict, seq: dict) -> None:
    (install["backup"] / "erasure-journal" / "epoch").write_text(
        json.dumps({"format": "papaia.erasure-epoch/1", "generation": 3, "seq": seq}) + "\n",
        encoding="utf-8",
    )


def _due(install: dict) -> dict:
    pending = module_actions.load(install["config"])
    return {} if pending is None else pending["modules"]


def _mark(install: dict, *, addons: str | None = None, restored: str | None = None,
          trigger: str = "restore", capsys=None) -> list[str]:
    args = argparse.Namespace(
        config_dir=str(install["config"]), repo_root=str(REPO), addons=addons,
        restored_volumes=restored, trigger=trigger, restore_point="2026-12-01T00-00-00Z",
    )  # fmt: skip
    assert cli.cmd_module_actions_mark(args) == 0
    return capsys.readouterr().out.splitlines()


def _plan(install: dict) -> list[list[str]]:
    return [line.split("\t") for line in core_journal.plan(install["config"], REPO)]


def _doctor(install: dict) -> list[tuple[str, str]]:
    ctx = SimpleNamespace(config_dir=install["config"], repo_root=REPO)
    return [(f.status, f.text) for f in doctor._core_journal_findings(ctx)]


# ── without the profile, and before the version ──────────────────────────────


def _tree(tmp_path: Path, tag: str) -> Path:
    """A release tree that pins papaia-work-bff at `tag`."""
    root = tmp_path / f"release-{tag}"
    for relative in (core_journal.WORKPLACE.compose, core_journal.INIT_IMAGE_COMPOSE):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        text = (REPO / relative).read_text(encoding="utf-8")
        text = re.sub(r"(/papaia-work-bff):[^\s@]+(@sha256:[0-9a-f]+)?", rf"\g<1>:{tag}", text)
        target.write_text(text, encoding="utf-8")
    assert core_journal.pinned_version(root, core_journal.WORKPLACE) == tag
    return root


@pytest.mark.parametrize(("tag", "on"), [
    ("0.5.0", False),
    ("0.5.9", False),
    ("0.6.0-rc.1", False),
    ("0.6.0", True),
    ("0.6.1-rc.1", True),
    ("1.0.0", True),
])  # fmt: skip
def test_the_version_in_the_tag_switches_the_journal_on(tag, on):
    image = f"registry.example:5000/fidonis/papaia-work-bff:{tag}@sha256:" + "a" * 64
    assert core_journal.fits(image, core_journal.WORKPLACE) is on


@pytest.mark.parametrize("image", ["papaia-work-bff:latest", "registry:5000/papaia-work-bff", None])
def test_an_image_without_a_version_does_not_switch_it_on(image):
    assert not core_journal.fits(image, core_journal.WORKPLACE)


def test_with_papaia_work_0_5_0_nothing_changes(install, tmp_path):
    tree = _tree(tmp_path, "0.5.0")
    config = install["config"]

    assert core_journal.generate_override(config, tree) is None
    assert not _journal(install).exists()

    _entry(install)  # as a newer version would have left it
    assert core_journal.generate_override(config, tree) is None
    assert not (config / core_journal.OVERRIDE).exists()
    assert not halt.signals_dir(config).exists()
    assert module_actions.load(config) is None
    assert not core_journal.restore_due(config, tree, core_journal.WORKPLACE)
    assert core_journal.plan(config, tree) == []
    assert core_journal.blocker(config, tree, core_journal.WORKPLACE) is None
    assert core_journal.blocked_services(config, tree) == []
    assert core_journal.one_shot_images(config) == []
    assert core_journal.service_user(config, "papaia-work-bff") is None
    (finding,) = doctor._core_journal_findings(
        SimpleNamespace(config_dir=config, repo_root=tree))
    assert finding.status == doctor.WARN
    assert "with papaia-work 0.5.0" in finding.text and "from papaia-work 0.6.0 on" in finding.text


@needs_posix
def test_the_settings_follow_the_pin_both_ways(install, tmp_path):
    config = install["config"]
    path = core_journal.generate_override(config, _tree(tmp_path, "0.6.0"))
    assert "WORK_ERASURE_KEY_FILE" in path.read_text(encoding="utf-8")

    assert core_journal.generate_override(config, _tree(tmp_path, "0.5.0")) is None
    assert not path.exists()


def test_without_the_profile_nothing_is_kept_or_due(tmp_path, journaling, capsys):
    install = make_install(tmp_path, CORE_PROFILES)
    _entry(install)

    assert _render(install) is None
    assert _mark(install, capsys=capsys) == []
    assert module_actions.load(install["config"]) is None
    assert _plan(install) == []
    assert _doctor(install) == []
    assert core_journal.blocker(install["config"], REPO, core_journal.WORKPLACE) is None


def test_an_older_pin_changes_nothing_and_doctor_says_so(install, not_yet, capsys):
    assert _render(install) is None
    assert not _journal(install).exists()
    assert _mark(install, capsys=capsys) == []
    assert _plan(install) == []
    assert core_journal.blocker(install["config"], REPO, core_journal.WORKPLACE) is None
    assert audit.source_reader(install["config"], NAME) == audit.SOURCE_READERS[NAME]
    ((status, message),) = _doctor(install)
    assert status == doctor.WARN
    assert "brings the data back" in message and "999.0.0" in message


# ── the override ─────────────────────────────────────────────────────────────


@needs_posix
def test_the_workplace_gets_its_journal_and_runs_as_the_owner(install, journaling):
    document = _render(install)

    owner = os.stat(install["config"])
    user = f"{owner.st_uid}:{owner.st_gid}"
    bff = document["services"]["papaia-work-bff"]
    assert bff["user"] == user
    assert bff["environment"] == {
        "WORK_ERASURE_KEY_FILE": "/run/papaia/erasure/erasure-hmac",
        "WORK_ERASURE_TARGET_DIR": "/var/lib/papaia-backup/erasure-journal",
        "WORK_ERASURE_LOCAL_DIR": "/var/lib/papaia-work-erasure",
    }
    key, signals, journal, volume = bff["volumes"]
    assert key["read_only"] is True and key["source"].endswith("security/erasure-hmac")
    assert signals["target"] == "/run/papaia-halt" and signals["read_only"] is True
    assert journal["source"] == str(_journal(install))
    assert journal["target"] == "/var/lib/papaia-backup/erasure-journal/papaia-work.jsonl"
    assert journal["read_only"] is False and journal["bind"] == {"create_host_path": False}
    assert volume == "work-erasure:/var/lib/papaia-work-erasure"
    assert document["volumes"] == {"work-erasure": None}
    st = _journal(install).stat()
    assert (st.st_mode & 0o777, st.st_uid) == (0o600, owner.st_uid)

    init = document["services"]["papaia-work-erasure-init"]
    assert init["profiles"] == ["core-journal-init"]  # `up` never creates it
    assert init["network_mode"] == "none" and init["cap_add"] == ["CHOWN"]
    assert init["cap_drop"] == ["ALL"] and init["read_only"] is True
    assert init["image"].startswith("ghcr.io/fidonis/papaia-lifecycle:")
    assert init["volumes"] == ["work-erasure:/var/lib/papaia-work-erasure"]


@needs_posix
def test_the_volume_that_has_its_owner_is_left_alone(tmp_path, install, journaling):
    """The one-shot service runs on every start: with the owner set it changes nothing."""
    script = _render(install)["services"]["papaia-work-erasure-init"]["command"][2]
    folder = tmp_path / "local"
    folder.mkdir(mode=0o750)
    owner = os.stat(install["config"])
    script = script.replace("$$", "$").replace("/var/lib/papaia-work-erasure", str(folder))
    assert f"{owner.st_uid}:{owner.st_gid}" in script

    result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)

    assert result.returncode == 0, result.stderr
    assert folder.stat().st_mode & 0o777 == 0o750


@needs_posix
def test_the_keys_of_the_module_follow_its_user(install, journaling):
    before = {r.name: r.uid for r in pki.collect(install["config"], REPO)}
    assert before["papaia-work-bff"] == 999
    _render(install)

    after = {r.name: r.uid for r in pki.collect(install["config"], REPO)}

    owner = os.stat(install["config"]).st_uid
    assert after["papaia-work-bff"] == owner
    assert {n: u for n, u in after.items() if n != "papaia-work-bff"} == \
        {n: u for n, u in before.items() if n != "papaia-work-bff"}
    assert audit.source_reader(install["config"], NAME) == owner


@needs_posix
def test_switching_lifecycle_off_takes_the_override_back(install, journaling):
    assert _render(install) is not None
    _profiles(install, "work")

    assert _render(install) is None
    assert not (install["config"] / core_journal.OVERRIDE).exists()
    assert not core_journal.journals(install["config"], NAME)


@needs_posix
def test_a_journal_with_entries_is_replayed_when_it_is_switched_on(install, journaling):
    """A release without the journal ran in between, or the target was used before."""
    _entry(install)

    _render(install)

    assert _due(install) == {NAME: ["erasure-replay", "post-restore"]}
    assert module_actions.load(install["config"])["trigger"] == "recover-snapshot"
    (install["config"] / module_actions.MARKER).unlink()
    _render(install)  # it is on now: nothing new is due
    assert _due(install) == {}


@needs_posix
def test_a_render_without_the_journal_file_holds_the_workplace(install, journaling):
    """The backup target was not mounted at the last start and is there again: nothing is
    erased for a person before `start` has rendered the mount of the journal file."""
    folder = install["backup"] / "erasure-journal"
    away = folder.with_name("erasure-journal.away")
    folder.rename(away)
    document = _render(install)
    away.rename(folder)
    _journal(install).touch(mode=0o600)
    volumes = document["services"]["papaia-work-bff"]["volumes"]
    assert not [v for v in volumes if isinstance(v, dict) and v["target"].endswith(".jsonl")]
    code, why = core_journal.blocker(install["config"], REPO, core_journal.WORKPLACE)
    assert code == "journal_unusable" and "does not mount it" in why
    assert "papaia-ctl start" in why
    assert "HOLD" in [line[0] for line in _plan(install)]
    assert any(status == doctor.FAIL and "does not mount it" in message
               for status, message in _doctor(install))
    # The next start renders the mount.
    _render(install)
    assert core_journal.blocker(install["config"], REPO, core_journal.WORKPLACE) is None
    assert "HOLD" not in [line[0] for line in _plan(install)]


@needs_posix
def test_a_lost_journal_holds_the_workplace_and_is_not_replaced(install, journaling):
    _epoch(install, {NAME: 2})

    document = _render(install)

    assert not _journal(install).exists()
    targets = [v["target"] for v in document["services"]["papaia-work-bff"]["volumes"]
               if isinstance(v, dict)]  # fmt: skip
    assert targets == ["/run/papaia/erasure/erasure-hmac", "/run/papaia-halt"]
    module, hold, end = _plan(install)
    assert module[:2] == ["MODULE", NAME] and end == ["END"]
    assert hold[0] == "HOLD" and "journal_missing" in hold[1]
    assert "accept-loss --module=papaia-work --confirm" in hold[1]
    assert any(status == doctor.FAIL and "journal_missing" in message
               for status, message in _doctor(install))


@needs_posix
def test_a_target_that_is_not_mounted_holds_the_workplace(install, journaling):
    _render(install)
    shutil.rmtree(install["backup"] / "erasure-journal")

    _module, hold, _end = _plan(install)

    assert hold[0] == "HOLD" and "not mounted" in hold[1]


def test_no_backup_holds_the_journal_copy_of_the_workplace(install):
    """The volume carries the project label although no core compose file declares it."""
    volume = f"papaia_{core_journal.WORKPLACE.volume}"
    plan = backup.build_plan(
        install["config"], REPO, install["backup"],
        existing=[("papaia", "papaia_work-pgdata"), ("papaia", volume)],
    )  # fmt: skip

    assert [a.source for a in plan.artifacts if a.kind == "volume"] == ["papaia_work-pgdata"]
    assert volume in [e["volume"] for e in plan.excluded]


def _handed_to_the_image(monkeypatch, *keys: Path) -> None:
    """`keys` as a run as root left them on Linux: owned by the user of the image."""
    real = service_files._stat
    monkeypatch.setattr(service_files, "_stat", lambda path: SimpleNamespace(
        st_uid=999, st_mode=0o100600) if path in keys else real(path))
    monkeypatch.setattr(service_files.platform, "system", lambda: "Linux")
    monkeypatch.setattr(service_files, "_owner_is_ignored", lambda: False)


@needs_posix
@pytest.mark.parametrize("key", [
    "pki/core/papaia-work-bff/tls.key", "infra/audit/clients/papaia-work/client.key",
])  # fmt: skip
def test_keys_the_workplace_cannot_read_hold_it(install, journaling, monkeypatch, key):
    _render(install)
    path = install["config"] / key
    path.parent.mkdir(parents=True)
    path.write_text("key", encoding="ascii")
    path.chmod(0o600)
    assert core_journal.problem(install["config"], core_journal.WORKPLACE) is None

    _handed_to_the_image(monkeypatch, path)

    _module, hold, _end = _plan(install)
    assert hold[0] == "HOLD" and str(path) in hold[1]
    assert "sudo tools/papaia-ctl pki renew" in hold[1]
    assert core_journal.blocked_services(install["config"], REPO) == \
        ["papaia-work-bff", "work-web"]


@needs_posix
def test_an_audit_folder_still_the_image_users_does_not_stop_the_whole_start(
        install, journaling, monkeypatch):
    """Without root the folder cannot be handed on: the step that issues the certificates
    of every source goes on, and `start` holds the workplace."""
    config = install["config"]
    known = audit.declared_profiles(audit.core_compose_files(REPO))
    audit.prepare(config)
    audit.ensure_source_certificates(config, ["work"], known_profiles=known)
    _render(install)
    folder = audit.audit_dir(config) / "clients" / NAME
    image_user = audit.SOURCE_READERS[NAME]
    owners = _Owners(monkeypatch, euid=os.getuid())
    owners.own(folder, 0)
    owners.own(folder / "client.key", image_user)

    result = audit.ensure_source_certificates(config, ["work"], known_profiles=known)

    assert result.issued == []
    assert any("pki renew" in warning for warning in result.warnings)

    owners.own(folder, 4242)  # a third account is refused as before
    with pytest.raises(audit.AuditError, match="belongs to uid 4242"):
        audit.ensure_source_certificates(config, ["work"], known_profiles=known)


def test_an_older_release_does_not_load_the_override():
    """1.15.0 and older add every `docker-compose.*.override.yml`, and their workplace keeps
    no journal."""
    assert not core_journal.OVERRIDE.match("docker-compose.*.override.yml")


@needs_bash
@pytest.mark.parametrize(("unsupported", "loaded"), [(1, True), (0, False)])
def test_this_release_loads_the_override_by_name(tmp_path, unsupported, loaded):
    override = tmp_path / core_journal.OVERRIDE
    override.parent.mkdir()
    override.write_text("services: {}\n", encoding="utf-8")
    path = override.as_posix()
    script = "\n".join((
        "set -euo pipefail", "warn() { :; }", "docker() { :; }",
        "py_cli() {",
        f'    [ "$1" != core-journal-unsupported ] || return {unsupported}',
        "}",
        f'source "{LIFECYCLE_SH.as_posix()}"',
        f'CONFIG_DIR="{tmp_path.as_posix()}"',
        "_core_override_files 0",
        "_core_overrides",
        'echo "${CORE_OVERRIDES[*]:-}"',
    ))  # fmt: skip
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, check=False)

    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ([path, "-f", path] if loaded else [])


def test_the_loaders_ask_for_the_pinned_version(tmp_path, journaling):
    args = argparse.Namespace(config_dir=str(tmp_path), repo_root=str(REPO))
    assert cli.cmd_core_journal_unsupported(args) == 1


# ── what a restore leaves due ────────────────────────────────────────────────


@pytest.mark.parametrize(("addons", "restored", "due"), [
    (None, None, True),
    ("tasks", "papaia_work-pgdata,papaia_keycloak-postgresql", True),
    ("tasks", "papaia_keycloak-postgresql", False),
    ("tasks", None, False),
])  # fmt: skip
def test_a_restore_leaves_the_replay_of_the_workplace_due(install, journaling, capsys,
                                                          addons, restored, due):  # fmt: skip
    lines = _mark(install, addons=addons, restored=restored, capsys=capsys)

    marked = f"{NAME}\terasure-replay,post-restore\tcore module"
    assert (marked in lines) is due
    assert (NAME in _due(install)) is due


def test_a_restore_without_a_journal_and_without_lifecycle_marks_nothing(
        install, journaling, capsys):
    _profiles(install, "work")

    assert _mark(install, capsys=capsys) == []


@needs_posix
def test_start_is_told_what_is_due(install, journaling, capsys):
    _render(install)
    _mark(install, capsys=capsys)

    lines = _plan(install)

    assert lines[0] == ["MODULE", NAME, "papaia-work-bff", "work-web", "work-db",
                        "papaia-work-erasure-init", "workplace"]  # fmt: skip
    assert lines[1][:2] == ["TRIGGER", "restore"]
    assert lines[2:] == [["ACTION", "erasure-replay"], ["ACTION", "post-restore"], ["END"]]
    assert core_journal.blocked_services(install["config"], REPO) == \
        ["papaia-work-bff", "work-web"]


@needs_posix
def test_a_due_replay_without_lifecycle_holds_the_workplace(install, journaling, capsys):
    _render(install)
    _entry(install)
    _profiles(install, "work")
    _render(install)
    _mark(install, capsys=capsys)

    _module, hold, _end = _plan(install)

    assert hold[0] == "HOLD" and "switch the profile lifecycle on" in hold[1]


@needs_posix
def test_a_workplace_that_can_start_is_not_blocked(install, journaling):
    _render(install)

    assert core_journal.blocked_services(install["config"], REPO) == []


@needs_posix
def test_the_one_shot_image_follows_the_mirror_like_the_service_it_is_taken_from(
        install, journaling):
    env = install["config"] / ".env"
    env.write_text(env.read_text(encoding="utf-8")
                   + "PAPAIA_IMAGE_MIRROR=registry.example:5000/mirror/\n", encoding="utf-8")
    (install["config"] / "overrides").mkdir(exist_ok=True)
    document = _render(install)
    mirror = images.validate_mirror("registry.example:5000/mirror/")
    gen_override.generate_image_mirror_override(install["config"], REPO, mirror)
    mirrored = yaml.safe_load(
        (install["config"] / "overrides" / "docker-compose.image-mirror.override.yml")
        .read_text(encoding="utf-8"))  # fmt: skip

    image = document["services"]["papaia-work-erasure-init"]["image"]
    assert image == mirrored["services"]["papaia-lifecycle-init"]["image"]
    assert core_journal.one_shot_images(install["config"]) == [image]


@needs_posix
def test_a_restore_warns_about_the_workplace_only_when_nothing_applies_its_journal(
        install, journaling):
    args = argparse.Namespace(config_dir=str(install["config"]), repo_root=str(REPO),
                              module=core_journal.WORKPLACE.name)
    assert cli.cmd_core_journal_replays(args) == 0

    _profiles(install, "work")

    assert cli.cmd_core_journal_replays(args) == 1


@needs_bash
@pytest.mark.parametrize("volume", ["papaia_work-pgdata", "papaia_qdrant-storage"])
@pytest.mark.parametrize(("replays", "words", "not_said"), [
    # With the journal, what was erased before it was kept is still named.
    (0, "erased while none was kept", "keeps no erasure journal"),
    (1, "keeps no erasure journal", "is applied before it starts"),
])  # fmt: skip
def test_a_volume_with_an_erasure_journal_is_restored_with_the_right_words(
        tmp_path, volume, replays, words, not_said):
    (tmp_path / "volume.tar").write_bytes(b"")
    backup_sh = (REPO / "tools" / "lib" / "sh" / "backup.sh").as_posix()
    script = "\n".join((
        "set -euo pipefail",
        'info() { :; }', 'warn() { echo "$*" >&2; }', "docker() { :; }",
        f"py_cli() {{ return {replays}; }}",
        f'source "{backup_sh}"',
        '_docker_hostpath() { echo "$1"; }',
        f'_restore_artifact "{tmp_path.as_posix()}" volume volume.tar {volume} core',
    ))  # fmt: skip
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, check=False)

    assert done.returncode == 0, done.stderr
    assert words in done.stderr and not_said not in done.stderr


# ── rollback ─────────────────────────────────────────────────────────────────


def _target(version: str) -> str:
    return yaml.safe_dump({"services": {"papaia-work-bff": {
        "image": f"ghcr.io/fidonis/papaia-work-bff:{version}"}}})  # fmt: skip


def test_a_rollback_says_when_the_target_cannot_apply_the_journal(install, monkeypatch):
    _pin(monkeypatch, (0, 6, 0))
    assert core_journal.rollback_warnings(install["config"], _target("0.5.0"),
                                          replays=False) == []  # fmt: skip
    _entry(install)

    for target, replays in (("0.5.0", True), ("0.6.0", False)):
        (warning,) = core_journal.rollback_warnings(install["config"], _target(target),
                                                    replays=replays)  # fmt: skip
        assert "comes back" in warning
    assert core_journal.rollback_warnings(install["config"], _target("0.6.0"),
                                          replays=True) == []  # fmt: skip


# ── the probe of a restore ───────────────────────────────────────────────────


def _probe(install: dict, correlation: str, addons: list[str] | None = None):
    return host_restore.erasure_probe(
        install["config"], REPO, install["backup"], restore_point="2026-12-01T00-00-00Z",
        manifest={"created_at": "2026-11-01T00:00:00Z"}, correlation_id=correlation,
        addons=addons,
    )  # fmt: skip


def _probed(result) -> dict[str, tuple[str, str]]:
    return {m.module: (m.result, m.reason) for m in result.modules}


@needs_posix
def test_the_probe_passes_only_once_the_workplace_applied_its_journal(
        install, journaling, capsys):
    _render(install)
    _entry(install)
    _mark(install, capsys=capsys)
    correlation = module_actions.load(install["config"])["correlation_id"]

    assert _probed(_probe(install, correlation))[NAME] == ("fail", "replay_missing")
    module_actions.done(install["config"], NAME, "erasure-replay", 1)
    assert _probed(_probe(install, correlation))[NAME] == ("fail", "replay_failed")
    module_actions.done(install["config"], NAME, "erasure-replay", 0)

    assert _probed(_probe(install, correlation))[NAME] == ("pass", "replayed")
    # A scoped restore that left it due checks it as well.
    assert _probed(_probe(install, correlation, ["tasks"]))[NAME] == ("pass", "replayed")


def test_the_probe_does_not_pass_a_journal_the_pinned_version_cannot_apply(install, not_yet):
    _entry(install)

    result = _probe(install, str(uuid.uuid4()))

    assert _probed(result)[NAME] == ("fail", "no_replay_action") and not result.passed


def test_the_probe_leaves_a_workplace_that_is_off_for_later(tmp_path, journaling):
    install = make_install(tmp_path, CORE_PROFILES)
    _entry(install)

    assert _probed(_probe(install, str(uuid.uuid4())))[NAME] == ("pass", "applied_when_enabled")


# ── person export and erase ──────────────────────────────────────────────────


@needs_posix
def test_with_its_journal_an_erasure_of_the_workplace_names_the_entry(
        install, desk, journaling):
    _render(install)
    modules = Modules(install)
    receipt = _receipt(3)
    receipt["journal"] = [modules._journal(NAME, ANNA, "conversations")]
    modules.receipts["core:work"] = receipt

    report = _erase(install, desk, modules)

    assert report.state == "done", report.notes
    proof = {p["category"]: p for p in report.proof if p["module"] == NAME}
    assert proof["conversations"]["journal"] == "at_target"
    assert not [note for note in report.notes if "core:work" in note]


@needs_posix
def test_with_its_journal_a_deletion_without_an_entry_fails(install, desk, journaling):
    _render(install)
    modules = Modules(install)
    modules.receipts["core:work"] = _receipt(3)

    report = _erase(install, desk, modules)

    assert report.state == "partial" and report.modules[NAME] == "failed"


@needs_posix
def test_nothing_is_erased_in_a_workplace_whose_replay_is_due(install, desk, journaling):
    _render(install)
    module_actions.mark_module(install["config"], NAME, correlation_id=str(uuid.uuid4()))
    modules = Modules(install)

    report = _erase(install, desk, modules)

    assert not [s for s in modules.steps if s.addon == "core:work"]
    assert report.state == "partial" and report.modules[NAME] == "failed"
    assert {p["category"] for p in report.proof
            if p["module"] == NAME and p["state"] == "failed"} >= set(WORK_CATEGORIES)  # fmt: skip
    assert any("papaia-ctl start" in note for note in report.notes)
    row = next(r for r in _rows(install["config"]) if r["catalog_id"] == "work.me")
    assert (row["result"], row["error_code"]) == ("error", "replay_due")
    assert list(SUBMISSION.iter_errors(row)) == []


@needs_posix
def test_nothing_is_exported_from_a_workplace_whose_replay_is_due(install, desk, journaling):
    _render(install)
    module_actions.mark_module(install["config"], NAME, correlation_id=str(uuid.uuid4()))
    modules = Modules(install)

    report, _passphrase = _export(install, desk, modules)

    assert not [s for s in modules.steps if s.addon == "core:work"]
    assert report.modules[NAME] == "failed"


def test_the_workplace_is_not_run_before_start_configured_its_journal(install, journaling):
    code, why = core_journal.blocker(install["config"], REPO, core_journal.WORKPLACE)

    assert code == "journal_unusable"
    assert "not configured with its erasure journal yet" in why and "papaia-ctl start" in why


# ── what `start` runs ────────────────────────────────────────────────────────

# Bash 3.2 (macOS) has no `mapfile`: without the builtin every case below must still hold.
_HARNESS = r"""
set -euo pipefail
enable -n mapfile readarray
REPO_ROOT="@ROOT@"
error() { echo "ERROR: $*" >&2; }
warn() { echo "WARN: $*"; }
info() { echo "INFO: $*"; }
source "@LIFECYCLE@"
docker() {
    echo "docker $*"
    case " $* " in
        *" $FAIL_DOCKER "*) return 1 ;;
    esac
    return 0
}
py_cli() {
    case "$1" in
        core-journal-plan)
            [ -z "$FAIL_PLAN" ] || return 3
            printf '%s\n' "$PLAN" ;;
        module-actions-done)
            echo "py_cli $1 $3 $4" >&2
            [ -z "$FAIL_RECORD" ] || return 3
            printf 'COUNT\t2 entries\n' ;;
    esac
    return 0
}
rc=0
_core_journal_before_up work -f base.yml || rc=$?
echo "rc=$rc"
echo "flags=${CORE_HOLD_FLAGS[*]:-}"
echo "held=$CORE_HELD_MODULES"
"""

_MODULE = "\t".join(("MODULE", NAME, "papaia-work-bff", "work-web", "work-db",
                     "papaia-work-erasure-init", "workplace"))  # fmt: skip
_DUE = "\n".join((_MODULE, "TRIGGER\trestore\tcid-1", "ACTION\terasure-replay",
                  "ACTION\tpost-restore", "END"))  # fmt: skip
_HELD = "\n".join((_MODULE, "HOLD\tthe journal is gone", "END"))
_SCALE = "flags=--scale papaia-work-bff=0 --scale work-web=0"


def _before_up(tmp_path: Path, plan: str, **env_vars: str) -> subprocess.CompletedProcess:
    harness = (_HARNESS.replace("@ROOT@", tmp_path.as_posix())
               .replace("@LIFECYCLE@", LIFECYCLE_SH.as_posix()))  # fmt: skip
    env = {**os.environ, "PLAN": plan, "FAIL_DOCKER": "nothing", "FAIL_PLAN": "",
           "FAIL_RECORD": "", **env_vars}  # fmt: skip
    return subprocess.run([BASH, "-c", harness], capture_output=True, text=True, timeout=30,
                          check=False, env=env)  # fmt: skip


def _calls(result: subprocess.CompletedProcess) -> list[str]:
    return [line for line in result.stdout.splitlines() if line.startswith("docker ")]


@needs_bash
def test_what_is_due_runs_while_the_workplace_is_stopped(tmp_path):
    result = _before_up(tmp_path, _DUE)

    run = "docker compose -f base.yml run --rm -T --no-deps"
    action = f"{run} -e PAPAIA_ERASURE_TRIGGER=restore -e PAPAIA_CORRELATION_ID=cid-1"
    assert _calls(result) == [
        "docker compose -f base.yml stop work-web papaia-work-bff",
        f"{run} papaia-work-erasure-init",
        "docker compose -f base.yml up -d --wait --no-deps --no-recreate work-db",
        f"{action} papaia-work-bff erasure-replay",
        f"{action} papaia-work-bff post-restore",
    ], result.stderr
    assert "rc=0" in result.stdout and "flags=\n" in result.stdout
    assert result.stderr.count("py_cli module-actions-done") == 2
    assert "INFO:   papaia-work: 2 entries" in result.stdout


@needs_bash
def test_a_start_without_anything_due_only_prepares_the_volume(tmp_path):
    result = _before_up(tmp_path, f"{_MODULE}\nEND")

    assert _calls(result) == [
        "docker compose -f base.yml run --rm -T --no-deps papaia-work-erasure-init"
    ]
    assert "flags=\n" in result.stdout


@needs_bash
@pytest.mark.parametrize(("env_vars", "reason"), [
    ({"FAIL_DOCKER": "erasure-replay"}, "erasure-replay failed (exit 1)"),
    ({"FAIL_DOCKER": "post-restore"}, "post-restore failed (exit 1)"),
    ({"FAIL_DOCKER": "stop"}, "could not be stopped"),
    ({"FAIL_DOCKER": "papaia-work-erasure-init"}, "could not be prepared"),
    ({"FAIL_DOCKER": "work-db"}, "database did not come up"),
    ({"FAIL_RECORD": "1"}, "could not be recorded"),
])  # fmt: skip
def test_a_step_that_fails_keeps_the_workplace_down(tmp_path, env_vars, reason):
    result = _before_up(tmp_path, _DUE, **env_vars)

    assert _SCALE in result.stdout, result.stderr
    assert "held= papaia-work" in result.stdout
    assert "The workplace is not started: " in result.stderr and reason in result.stderr
    if env_vars.get("FAIL_DOCKER") == "erasure-replay":
        assert not any(line.endswith("post-restore") for line in _calls(result))


@needs_bash
def test_a_held_workplace_is_not_created(tmp_path):
    result = _before_up(tmp_path, _HELD)

    assert _calls(result) == []
    assert _SCALE in result.stdout and "the journal is gone" in result.stderr


@needs_bash
def test_nothing_starts_when_it_cannot_be_told_what_is_due(tmp_path):
    result = _before_up(tmp_path, "", FAIL_PLAN="1")

    assert "rc=3" in result.stdout and _calls(result) == []


@needs_bash
@pytest.mark.parametrize(("blocked", "left"), [
    ("papaia-work-bff work-web", "keycloak"),
    ("", "keycloak papaia-work-bff work-web"),
])  # fmt: skip
def test_the_add_on_commands_leave_a_blocked_workplace_as_it_is(tmp_path, blocked, left):
    script = "\n".join((
        "set -euo pipefail", 'info() { :; }',
        f'source "{LIFECYCLE_SH.as_posix()}"',
        f'py_cli() {{ echo "{blocked}"; }}',
        "services=(keycloak papaia-work-bff work-web)",
        "_core_journal_leave_blocked",
        'echo "${services[*]}"',
    ))  # fmt: skip
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, check=False)

    assert done.stdout.strip() == left, done.stderr


@needs_bash
def test_the_add_on_commands_leave_the_workplace_when_nothing_can_be_told(tmp_path):
    script = "\n".join((
        "set -euo pipefail", 'info() { :; }',
        f'source "{LIFECYCLE_SH.as_posix()}"',
        "py_cli() { return 3; }",
        "services=(keycloak papaia-work-bff work-web)",
        "_core_journal_leave_blocked",
        'echo "${services[*]}"',
    ))  # fmt: skip
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, check=False)

    assert done.stdout.strip() == "keycloak", done.stderr


@needs_bash
def test_start_leaves_a_held_workplace_out_of_every_up_and_fails(tmp_path):
    from tests.test_start_addon_failures import _HARNESS as START

    stub = 'py_cli() {\n    case "$1" in\n        core-journal-plan) printf \'%s\\n\' "$PLAN"; ' \
        'return 0 ;;\n    esac\n'
    assert START.count("py_cli() {\n") == 1
    harness = (START.replace("py_cli() {\n", stub + "    :\n", 1)
               .replace("@CONFIG@", tmp_path.as_posix())
               .replace("@LIFECYCLE@", LIFECYCLE_SH.as_posix())
               .replace("@ARGS@", ""))  # fmt: skip
    env = {**os.environ, "PLAN": _HELD, "CORE_KEYS_CHANGED": "papaia-work-bff litellm"}

    result = subprocess.run([BASH, "-c", harness], capture_output=True, text=True, timeout=30,
                            check=False, env=env)  # fmt: skip

    ups = [line for line in result.stdout.splitlines() if line.startswith("docker-up-args")]
    assert ups, result.stderr
    assert "--scale papaia-work-bff=0 --scale work-web=0" in ups[0]
    assert not [up for up in ups[1:] if "papaia-work-bff" in up and "=0" not in up]
    assert any("litellm" in up for up in ups[1:])
    assert result.returncode == 3, result.stdout + result.stderr
    assert "not level with their erasure journal: papaia-work" in result.stderr
    assert "SUCCESS: start complete." not in result.stdout


# ── beside the journal of the memory ─────────────────────────────────────────


def test_both_core_journals_are_kept_side_by_side(install, journaling, capsys):
    """The memory applies its journal itself; only that of the workplace is due for `start`."""
    _profiles(install, f"{CORE_PROFILES},work,memory")
    _render(install)

    modules, _rows_of_core = person.collect(install["config"], REPO)

    assert {m.name: m.journaled for m in modules if m.core} == {
        "papaia-work": True, "papaia-memory": True}
    _mark(install, capsys=capsys)
    assert NAME in _due(install)
    assert "papaia-memory" not in _due(install)


@pytest.mark.parametrize("name", ["papaia-work", "papaia-memory"])
def test_no_add_on_writes_a_journal_of_the_core(install, monkeypatch, name):
    monkeypatch.setattr(deployment, "load", lambda config_dir: {"addons": [{"name": name}]})
    monkeypatch.setattr(erasure_journal, "_active_writers", lambda *_: ["writer"])

    with pytest.raises(erasure_journal.ErasureJournalError, match="belongs to the core"):
        erasure_journal.generate_overrides(install["config"], REPO)


def test_no_history_is_cleared_while_a_replay_is_due(install, journaling):
    _render(install)
    module_actions.mark_module(install["config"], NAME, correlation_id=str(uuid.uuid4()))
    calls = []

    def runner(argv, stdin, timeout):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="papaia-work-bff-1\n", stderr="")

    with pytest.raises(work_history.ClearHistoryError, match="Nothing was deleted"):
        work_history.clear_history(REPO, install["config"], "anna@example.org",
                                   runner=runner, lookup=lambda *_: "sub-1")

    assert not [argv for argv in calls if "exec" in argv]


# ── what lies beside the halt file (Fidonis/papaia#1015) ─────────────────────


@needs_posix
def test_the_workplace_sees_only_the_halt_file_and_the_write_lock(install, journaling):
    config = install["config"]
    state = halt.ensure_dir(config)
    (state / "rollback").mkdir()
    (state / "rollback" / "run.key").write_text("canary", encoding="ascii")
    (state / "upgrade.json").write_text("{}", encoding="utf-8")
    halt.set_halt(config, "incident")

    volumes = _render(install)["services"]["papaia-work-bff"]["volumes"]

    (mount,) = [v for v in volumes
                if isinstance(v, dict) and v["target"] == core_journal.HALT_TARGET]
    assert mount == {
        "type": "bind", "source": str(halt.signals_dir(config)), "target": "/run/papaia-halt",
        "read_only": True, "bind": {"create_host_path": False},
    }
    assert sorted(p.name for p in halt.signals_dir(config).iterdir()) == ["halt.json"]
    assert halt.read(halt.signals_dir(config) / "halt.json").active
    # The mount it replaces: Compose merges the volumes of a service by their target.
    base = yaml.safe_load((REPO / core_journal.WORKPLACE.compose).read_text(encoding="utf-8"))
    (replaced,) = [v for v in base["services"]["papaia-work-bff"]["volumes"]
                   if isinstance(v, dict) and v["target"] == core_journal.HALT_TARGET]
    assert replaced["source"] == "${PAPAIA_CONFIG_DIR}/state"


# ── a restore that is cut off ────────────────────────────────────────────────

WORK_VOLUME = "papaia_work-pgdata"


def _with_a_workplace(stack: dict, tag: str) -> Path:
    """The stack of test_startgate_seed with the profile `work`, its database volume and a
    release that pins papaia-work-bff at `tag`; returns the data file of the database."""
    env = stack["config"] / ".env"
    env.write_text(env.read_text(encoding="utf-8").replace(
        "COMPOSE_PROFILES=keycloak,lifecycle", "COMPOSE_PROFILES=keycloak,lifecycle,work"),
        encoding="utf-8")
    compose = stack["repo"] / "src" / "infra" / "docker-compose.yml"
    compose.write_text(compose.read_text(encoding="utf-8").replace(
        "volumes:\n  keycloak-postgresql:\n",
        "  work-db:\n    image: stub\n    profiles: [work]\n"
        "    volumes: [work-pgdata:/data]\n"
        "volumes:\n  work-pgdata:\n  keycloak-postgresql:\n",
    ), encoding="utf-8")
    pin = stack["repo"] / core_journal.WORKPLACE.compose
    pin.parent.mkdir(parents=True)
    pin.write_text(f"services:\n  papaia-work-bff:\n    image: x/papaia-work-bff:{tag}\n",
                   encoding="utf-8")
    volume = stack["volumes"] / WORK_VOLUME
    volume.mkdir()
    (volume / "data").write_text("at-the-point", encoding="utf-8")
    with open(stack["list"], "a", encoding="utf-8") as fh:
        fh.write(f"papaia\t{WORK_VOLUME}\n")
    return volume / "data"


def _restore_work(tmp_path: Path, stack: dict, extra: str,
                  only: str = f"--only=volume:{WORK_VOLUME}"):
    stub = (host._start_stub(tmp_path, stack) + "_require_profiles_resolve() { :; }\n"
            + extra + "\n")  # fmt: skip
    done, _calls = harness._run(
        tmp_path, stack,
        stub + f'cmd_restore -y --backup-dir="{stack["target"]}" '
        f'--identity="{stack["key"]}" {only}',
    )
    return done


@needs_posix
@needs_bash
@pytest.mark.parametrize("cut", [
    "_restore_artifact() { return 1; }",  # every artifact failed: no mark after them
    "_restore_artifact() { exit 137; }",  # the run is gone in the middle of the volume
])  # fmt: skip
def test_a_restore_cut_off_after_the_database_leaves_the_replay_due(tmp_path, installation,
                                                                    cut):  # fmt: skip
    _with_a_workplace(installation, "0.6.0")
    point = host._backup(tmp_path, installation)

    done = _restore_work(tmp_path, installation, cut)

    assert done.returncode != 0 or "failed" in done.stderr, done.stderr + done.stdout
    pending = module_actions.load(installation["config"])
    assert pending["modules"] == {NAME: ["erasure-replay", "post-restore"]}
    assert (pending["trigger"], pending["restore_point"]) == ("restore", point)


@needs_posix
@needs_bash
def test_the_record_of_a_whole_restore_comes_after_the_configuration(tmp_path, installation):
    """The archive of the configuration directory brings the record of the point along."""
    _with_a_workplace(installation, "0.6.0")
    point = host._backup(tmp_path, installation)
    gone_at_the_database = (
        'eval "$(declare -f _restore_artifact | sed \'1s/_restore_artifact/_real_artifact/\')"\n'
        f'_restore_artifact() {{ case "$4" in {WORK_VOLUME}) exit 137 ;; esac; '
        '_real_artifact "$@"; }'
    )

    done = _restore_work(tmp_path, installation, gone_at_the_database, only="")

    assert done.returncode == 137, done.stderr + done.stdout
    pending = module_actions.load(installation["config"])
    assert pending["modules"][NAME] == ["erasure-replay", "post-restore"]
    assert pending["restore_point"] == point


@needs_posix
@needs_bash
def test_a_restore_of_an_older_pin_records_nothing_before_the_database(tmp_path, installation):
    _with_a_workplace(installation, "0.5.0")
    host._backup(tmp_path, installation)

    _restore_work(tmp_path, installation, "_restore_artifact() { exit 137; }")

    assert module_actions.load(installation["config"]) is None


@needs_posix
@needs_bash
def test_the_database_is_not_written_when_the_replay_cannot_be_recorded(tmp_path,
                                                                        installation):  # fmt: skip
    data = _with_a_workplace(installation, "0.6.0")
    host._backup(tmp_path, installation)
    data.write_text("after-the-point", encoding="utf-8")
    broken = (
        'eval "$(declare -f py_cli | sed \'1s/py_cli/_real_py_cli/\')"\n'
        'py_cli() { [ "$1" != core-journal-restore-mark ] || return 3; _real_py_cli "$@"; }'
    )

    done = _restore_work(tmp_path, installation, broken)

    assert f"skipped {WORK_VOLUME}: could not record" in done.stderr
    assert data.read_text(encoding="utf-8") == "after-the-point"


def _with_a_search_server(stack: dict) -> None:
    """The stack of test_startgate_seed with the profile `rag`, Qdrant's volume and a pin of
    qdrant-mcp that goes with the journal."""
    env = stack["config"] / ".env"
    env.write_text(env.read_text(encoding="utf-8").replace(
        "COMPOSE_PROFILES=keycloak,lifecycle", "COMPOSE_PROFILES=keycloak,lifecycle,rag"),
        encoding="utf-8")
    compose = stack["repo"] / "src" / "infra" / "docker-compose.yml"
    compose.write_text(compose.read_text(encoding="utf-8").replace(
        "volumes:\n  keycloak-postgresql:\n",
        "  qdrant:\n    image: stub\n    profiles: [rag]\n"
        "    volumes: [qdrant-storage:/data]\n"
        "volumes:\n  qdrant-storage:\n  keycloak-postgresql:\n",
    ), encoding="utf-8")
    pin = stack["repo"] / core_journal.KNOWLEDGE.compose
    pin.parent.mkdir(parents=True)
    pin.write_text("services:\n  qdrant-mcp:\n    image: x/qdrant-mcp-rbac:0.8.0\n",
                   encoding="utf-8")
    volume = stack["volumes"] / "papaia_qdrant-storage"
    volume.mkdir()
    (volume / "data").write_text("at-the-point", encoding="utf-8")
    with open(stack["list"], "a", encoding="utf-8") as fh:
        fh.write("papaia\tpapaia_qdrant-storage\n")


@needs_posix
@needs_bash
def test_a_restore_cut_off_in_the_search_store_leaves_the_replay_due(tmp_path, installation):
    _with_a_search_server(installation)
    point = host._backup(tmp_path, installation)

    _restore_work(tmp_path, installation, "_restore_artifact() { exit 137; }",
                  only="--only=volume:papaia_qdrant-storage")

    pending = module_actions.load(installation["config"])
    assert pending["modules"] == {KNOWLEDGE: ["erasure-replay"]}
    assert (pending["trigger"], pending["restore_point"]) == ("restore", point)


def test_a_rollback_names_the_journal_of_the_search_server_a_release_does_not_know(rag):
    _knowledge_entry(rag)
    manifest = {"created_at": "2026-11-20T00:00:00Z", "addons": []}

    def older(path: str) -> bytes:
        return b'CORE = ("identity", "core-chat", "model-gateway", "papaia-work")'

    def this_one(path: str) -> bytes:
        return (REPO / path).read_bytes()

    assert host_restore.failing_after_rollback(rag["backup"], manifest, older) == [
        (KNOWLEDGE, 1)]
    assert host_restore.failing_after_rollback(rag["backup"], manifest, this_one) == []


def _holds(tmp_path: Path, volume: str) -> Path:
    """A running container on `volume`, as the harness answers `docker ps` (in-use.tsv)."""
    path = tmp_path / "in-use.tsv"
    path.write_text(f"{volume}\tc0ffee\n", encoding="utf-8")
    return path


@needs_posix
@needs_bash
@pytest.mark.parametrize(("with_module", "volume", "services"), [
    (_with_a_search_server, "papaia_qdrant-storage", "qdrant-mcp-tls qdrant-mcp qdrant"),
    (lambda stack: _with_a_workplace(stack, "0.6.0"), WORK_VOLUME,
     "work-web papaia-work-bff work-db"),
])  # fmt: skip
@pytest.mark.parametrize("stops", [True, False])
def test_without_restart_a_journaled_database_is_written_only_when_it_is_down(
        tmp_path, installation, with_module, volume, services, stops):
    with_module(installation)
    host._backup(tmp_path, installation)
    data = installation["volumes"] / volume / "data"
    data.write_text("after-the-point", encoding="utf-8")
    holders = _holds(tmp_path, volume)
    extra = "_core_compose_args() { CORE_COMPOSE_ARGS=(); }\n"
    if stops:
        extra += (
            "eval \"$(declare -f docker | sed '1s/docker/_harness_docker/')\"\n"
            f'docker() {{ case "$*" in "compose stop "*) : > "{holders.as_posix()}" ;; esac; '
            '_harness_docker "$@"; }'
        )

    done = _restore_work(tmp_path, installation, extra,
                         only=f"--no-restart --only=volume:{volume}")

    calls = (tmp_path / "calls.log").read_text(encoding="utf-8").splitlines()
    assert f"docker compose stop {services}" in calls
    if stops:
        assert data.read_text(encoding="utf-8") == "at-the-point", done.stderr + done.stdout
        write = next(i for i, c in enumerate(calls)
                     if c.startswith("docker run") and f"{volume}:/volume" in c)
        assert calls.index(f"docker compose stop {services}") < write
    else:
        assert f"skipped {volume}: still in use by c0ffee" in done.stderr
        assert data.read_text(encoding="utf-8") == "after-the-point"
        assert module_actions.load(installation["config"]) is None


@needs_posix
def test_a_pending_file_that_cannot_be_read_holds_the_workplace_and_stays(install, journaling):
    pending = install["config"] / "module-actions.pending"
    pending.write_text("{broken", encoding="utf-8")

    core_journal.mark_before_restore(
        install["config"], REPO, "papaia_work-pgdata", trigger="restore",
        restore_point="2026-12-01T00-00-00Z", correlation_id=str(uuid.uuid4()))

    assert pending.read_text(encoding="utf-8") == "{broken"
    assert core_journal.blocker(install["config"], REPO, core_journal.MODULES[0])[0] == \
        "replay_due"


def test_marking_before_a_restore_keeps_what_is_due(install, journaling):
    module_actions.mark_module(install["config"], "other", correlation_id=str(uuid.uuid4()))

    core_journal.mark_before_restore(
        install["config"], REPO, "papaia_work-pgdata", trigger="rollback",
        restore_point="2026-12-01T00-00-00Z", correlation_id=str(uuid.uuid4()))
    core_journal.mark_before_restore(
        install["config"], REPO, "papaia_keycloak-postgresql", trigger="restore",
        restore_point="2026-12-02T00-00-00Z", correlation_id=str(uuid.uuid4()))

    assert set(_due(install)) == {"other", NAME}
    assert module_actions.load(install["config"])["trigger"] == "rollback"


# ── the mirror union ─────────────────────────────────────────────────────────

BACKUP_SH = REPO / "tools" / "lib" / "sh" / "backup.sh"


@needs_bash
@pytest.mark.parametrize(("env", "steps"), [
    ({}, ["stop", "union", "start"]),
    ({"UNION_RC": "3"}, ["stop", "union", "start", "failed"]),
    # A step is due: only `start` brings the workplace up again.
    ({"BLOCKED": "papaia-work-bff work-web"}, ["stop", "union"]),
    ({"AHEAD": "flow"}, ["union"]),
    ({"RUNNING": "0"}, ["union"]),
    ({"JOURNAL": "0"}, ["union"]),
    ({"RUNNING": "x"}, ["failed"]),  # not known whether it runs: nothing is written
    # A stop that fails may have stopped one of the two: both are started again.
    ({"STOP_RC": "1"}, ["stop", "start", "failed"]),
])  # fmt: skip
def test_the_workplace_is_stopped_while_the_union_writes_its_journal(tmp_path, env, steps):
    values = {"UNION_RC": "0", "BLOCKED": "", "AHEAD": NAME, "RUNNING": "1", "JOURNAL": "1",
              "STOP_RC": "0", **env}  # fmt: skip
    log = tmp_path / "log"
    (tmp_path / ".env").write_text("COMPOSE_PROJECT_NAME=other\n", encoding="utf-8")
    # Whether it runs is asked by the labels of this installation's project, without Compose.
    asked = ("ps -q --filter label=com.docker.compose.project=other "
             "--filter label=com.docker.compose.service=papaia-work-bff")  # fmt: skip
    if values["JOURNAL"] == "1":
        (tmp_path / "overrides").mkdir()
        (tmp_path / core_journal.OVERRIDE).write_text("services: {}\n", encoding="utf-8")
    script = "\n".join((
        "set -euo pipefail",
        *(f'{key}="{value}"' for key, value in values.items()),
        f'CONFIG_DIR="{tmp_path.as_posix()}"',
        "info() { :; }", "warn() { :; }", "error() { :; }",
        "_core_compose_args() { CORE_COMPOSE_ARGS=(); }",
        "docker() {",
        f'    if [ "$*" = "{asked}" ]; then',
        '        [ "$RUNNING" != x ] || return 1; [ "$RUNNING" != 1 ] || echo cid; return 0',
        "    fi",
        '    case "$*" in',
        f'        "compose stop papaia-work-bff work-web") echo stop >> "{log.as_posix()}"; '
        'return "$STOP_RC" ;;',
        f'        "compose start papaia-work-bff work-web") echo start >> "{log.as_posix()}" ;;',
        f'        *) echo "unexpected: $*" >> "{log.as_posix()}" ;;',
        "    esac",
        "}",
        "py_cli() {",
        '    case "$*" in',
        '        core-journal-blocked-services) echo "$BLOCKED" ;;',
        r'        *--dry-run*) printf "ADDED\t%s\t1\n" "$AHEAD" ;;',
        f'        *) echo union >> "{log.as_posix()}"; return "$UNION_RC" ;;',
        "    esac",
        "}",
        f'source "{BACKUP_SH.as_posix()}"',
        host._real_functions("_core_journal_leave_blocked", "_env_file_value"),
        f'_erasure_mirror_union "{tmp_path.as_posix()}" 0 || echo failed >> "{log.as_posix()}"',
    ))  # fmt: skip

    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, check=False)

    assert done.returncode == 0, done.stderr
    assert log.read_text(encoding="utf-8").splitlines() == steps


# Compose does nothing with an env file that is not there.
_COMPOSE_NEEDS_ITS_ENV_FILE = r"""
eval "$(declare -f docker | sed '1s/docker/_harness_docker/')"
docker() {
    [ "$1" = compose ] || { _harness_docker "$@"; return; }
    local previous="" argument
    for argument in "$@"; do
        if [ "$previous" = --env-file ] && [ ! -f "$argument" ]; then
            echo "couldn't find env file: $argument" >&2; return 1
        fi
        previous="$argument"
    done
}
_core_compose_args() { CORE_COMPOSE_ARGS=(--env-file "$REPO_ROOT/src/.env"); }
"""


@needs_posix
@needs_bash
def test_a_restore_after_the_loss_of_the_host_merges_the_journal_of_the_workplace(
        tmp_path, installation):
    """A new host has no env file for Compose when the mirror is merged."""
    _with_a_workplace(installation, "0.6.0")
    config, target = installation["config"], installation["target"]
    (config / "overrides").mkdir(exist_ok=True)
    (config / core_journal.OVERRIDE).write_text("services: {}\n", encoding="utf-8")
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    erasure_mirror.configure(config, mirror=str(mirror), offsite=None)
    # Stamped before the point whatever the clock does: the stand-in start below applies no
    # journal, so the probe of the restore must have nothing to count.
    before = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    host._journal(installation, NAME, "conv-1", seq=1, at=before)
    at_target = target / "erasure-journal" / f"{NAME}.jsonl"
    host._backup(tmp_path, installation)
    later = at_target.read_text(encoding="utf-8").replace("conv-1", "conv-2").replace(
        "000000000001", "000000000002").replace('"seq": 1', '"seq": 2')
    (mirror / f"{NAME}.jsonl").write_text(
        at_target.read_text(encoding="utf-8") + later, encoding="utf-8")
    shutil.rmtree(installation["volumes"])
    installation["volumes"].mkdir()
    shutil.rmtree(config)
    assert not (installation["repo"] / "src" / ".env").exists()

    done, _calls = harness._run(
        tmp_path, installation,
        host._SETUP_GATE + host._start_stub(tmp_path, installation)
        + _COMPOSE_NEEDS_ITS_ENV_FILE + host._real_functions("_env_file_value")
        + f'cmd_restore -y --from="{target}" --identity="{installation["key"]}"')

    assert done.returncode == 0, done.stderr + done.stdout
    assert [json.loads(line)["object_ref"] for line in
            at_target.read_text(encoding="utf-8").splitlines()] == ["conv-1", "conv-2"]
    assert module_actions.load(config)["modules"][NAME] == ["erasure-replay", "post-restore"]


# ── doctor where this installation keeps no journal ──────────────────────────


def test_doctor_says_so_while_the_profile_lifecycle_is_off(install, journaling):
    _profiles(install, "work")
    ctx = SimpleNamespace(configured=True, config_dir=install["config"], repo_root=REPO)

    result = doctor.check_erasure_journal(ctx)

    assert result.status == doctor.WARN
    assert "keeps no erasure journal while the profile lifecycle is off" in result.summary
    assert "brings the data back" in result.summary
    _profiles(install, "")
    assert doctor.check_erasure_journal(ctx).status == doctor.SKIP


@pytest.mark.parametrize(("profiles", "distributed"), [("work", False), ("lifecycle,work", True)])
def test_doctor_says_nothing_new_with_a_version_without_the_journal(
        install, not_yet, monkeypatch, profiles, distributed):
    """With an older pin no setting of this installation would bring the journal."""
    _profiles(install, profiles)
    monkeypatch.setattr(core_journal, "_distributed", lambda _config: distributed)

    assert _doctor(install) == []


def test_doctor_says_so_in_a_distributed_installation(install, journaling, monkeypatch):
    monkeypatch.setattr(core_journal, "_distributed", lambda _config: True)

    ((status, message),) = _doctor(install)

    assert status == doctor.WARN
    assert "keeps no erasure journal in a distributed installation" in message


# ── before an upgrade stops anything ─────────────────────────────────────────


@needs_posix
def test_an_upgrade_says_before_it_stops_that_root_has_to_hand_the_keys_over(
        install, tmp_path, monkeypatch):
    config = install["config"]
    target, older = _tree(tmp_path, "0.6.0"), _tree(tmp_path, "0.5.0")
    key = config / "pki" / "core" / "papaia-work-bff" / "tls.key"
    key.parent.mkdir(parents=True)
    key.write_text("key", encoding="ascii")
    monkeypatch.setattr(core_journal.os, "geteuid", lambda: 1000)
    assert core_journal.upgrade_warning(config, target) is None  # the key is the owner's
    _handed_to_the_image(monkeypatch, key)

    message = core_journal.upgrade_warning(config, target)

    assert "sudo tools/papaia-ctl pki renew" in message and "upgrade --resume" in message
    assert core_journal.upgrade_warning(config, older) is None
    _findings, warnings = cli.upgrade_preflight_findings(
        config, target, kept_restore_point=True, migrations_due=False)
    assert message in warnings
    core_journal.generate_override(config, target)  # the journal is on: `doctor` reports it
    assert core_journal.upgrade_warning(config, target) is None
    (config / core_journal.OVERRIDE).unlink()
    monkeypatch.setattr(core_journal.os, "geteuid", lambda: 0)  # a run as root hands over
    assert core_journal.upgrade_warning(config, target) is None


# ── the journal file of a run as root ────────────────────────────────────────


@needs_posix
def test_a_new_journal_file_is_handed_over_by_its_descriptor(install, monkeypatch):
    folder = _journal(install).parent
    handed = []
    monkeypatch.setattr(erasure_journal.os, "geteuid", lambda: 0)
    monkeypatch.setattr(erasure_journal.os, "fchown",
                        lambda fd, uid, gid: handed.append((os.fstat(fd).st_ino, uid, gid)))
    monkeypatch.setattr(erasure_journal.os, "chown",
                        lambda *_a, **_k: pytest.fail("handed over by its path"))

    core_journal._journal_file(install["config"], folder, core_journal.WORKPLACE, 4321)

    assert handed == [(_journal(install).stat().st_ino, 4321, -1)]
    erasure_journal.ensure_journal_file(folder, "flow", 4321)  # an add-on's stays as it was
    assert len(handed) == 1


# ── the search server: papaia-ctl applies its journal (Fidonis/papaia#1090) ──

KNOWLEDGE = "knowledge-base"


@pytest.fixture()
def rag(tmp_path):
    return make_install(tmp_path, f"{CORE_PROFILES},rag")


def _knowledge_entry(install: dict) -> None:
    path = install["backup"] / "erasure-journal" / f"{KNOWLEDGE}.jsonl"
    line = {"id": str(uuid.uuid4()), "module": KNOWLEDGE, "seq": 1, "kind": "erase_subject",
            "object_ref": "person_request:r", "subject_ref": "0" * 64,
            "at": "2026-11-23T10:00:00.000Z", "reason": "person_erase"}  # fmt: skip
    path.write_text(json.dumps(line) + "\n", encoding="utf-8")
    path.chmod(0o600)


def test_the_journal_of_the_search_server_needs_no_service_of_its_own(rag):
    document = _render(rag)

    assert document[core_journal.HOST_JOURNALS] == [KNOWLEDGE]
    assert document["services"] == {} and document["volumes"] == {}
    assert core_journal.journals(rag["config"], KNOWLEDGE)
    assert core_journal.one_shot_images(rag["config"]) == []
    # Nothing to do and nothing held: the search server starts like every service.
    assert core_journal.plan(rag["config"], REPO) == []
    assert core_journal.blocked_services(rag["config"], REPO) == []
    assert _due(rag) == {}


def test_without_the_profile_lifecycle_the_search_server_is_left_as_it_is(tmp_path):
    install = make_install(tmp_path, "rag,audit")

    assert _render(install) is None
    assert core_journal.plan(install["config"], REPO) == []
    assert core_journal.blocked_services(install["config"], REPO) == []


def test_entries_are_replayed_when_the_journal_of_the_search_server_is_switched_on(rag):
    _knowledge_entry(rag)

    _render(rag)

    assert _due(rag) == {KNOWLEDGE: ["erasure-replay"]}
    module, trigger, *rest = core_journal.plan(rag["config"], REPO)
    assert module.split("\t") == ["MODULE", KNOWLEDGE, "qdrant-mcp", "qdrant-mcp-tls",
                                  "qdrant", "-", "search server"]  # fmt: skip
    assert trigger.startswith("TRIGGER\t")
    assert rest == ["ACTION\terasure-replay", "END"]
    assert core_journal.blocked_services(rag["config"], REPO) == ["qdrant-mcp",
                                                                   "qdrant-mcp-tls"]


@pytest.mark.parametrize("only", [None, "papaia_qdrant-storage"])
def test_a_restore_leaves_the_replay_of_the_search_server_due(rag, capsys, only):
    _render(rag)

    marked = _mark(rag, addons=None if only is None else "", restored=only, capsys=capsys)

    assert f"{KNOWLEDGE}\terasure-replay\tcore module" in marked
    assert _due(rag) == {KNOWLEDGE: ["erasure-replay"]}


def test_the_volume_of_the_search_server_is_recorded_before_it_is_written(rag):
    _render(rag)

    core_journal.mark_before_restore(
        rag["config"], REPO, "papaia_qdrant-storage", trigger="restore",
        restore_point="2026-12-01T00-00-00Z", correlation_id=str(uuid.uuid4()))

    assert _due(rag) == {KNOWLEDGE: ["erasure-replay"]}


def test_a_lost_journal_holds_the_search_server_while_a_replay_is_due(rag, capsys):
    _render(rag)
    _mark(rag, capsys=capsys)
    _epoch(rag, {KNOWLEDGE: 1})
    (rag["backup"] / "erasure-journal" / f"{KNOWLEDGE}.jsonl").unlink(missing_ok=True)

    lines = core_journal.plan(rag["config"], REPO)

    assert lines[1].startswith("HOLD\tjournal_missing: ")
    assert not any(line.startswith("ACTION") for line in lines)


_KNOWLEDGE_HARNESS = r"""
set -euo pipefail
REPO_ROOT="@ROOT@"
error() { echo "ERROR: $*" >&2; }
warn() { echo "WARN: $*"; }
info() { echo "INFO: $*"; }
source "@LIFECYCLE@"
docker() {
    echo "docker $*" >&2
    case " $* " in
        *" $FAIL_DOCKER "*) return 1 ;;
    esac
    case " $* " in
        *" run "*) asked="$(cat)"
            [ -n "${SILENT:-}" ] && [[ "$asked" == matched-* ]] || echo "from-the-container" ;;
    esac
}
py_cli() {
    case "$1 ${2:-}" in
        "core-journal-plan "*) printf '%s\n' "$PLAN" ;;
        "knowledge-journal begin") printf '%s\n' "$BEGIN" ;;
        "knowledge-journal script") echo "the-script" ;;
        "knowledge-journal match") echo "matched-from-$(cat)" ;;
        "knowledge-journal row") echo "row-of-$(cat)-$3" ;;
        "module-actions-done "*)
            echo "py_cli $1 $2 $3 $4" >&2
            cat "${5#--output=}" >&2
            printf 'COUNT\t1 entries\n' ;;
    esac
}
_core_journal_before_up rag -f base.yml
echo "flags=${CORE_HOLD_FLAGS[*]:-}"
"""

_KNOWLEDGE_DUE = "\n".join((
    "\t".join(("MODULE", KNOWLEDGE, "qdrant-mcp", "qdrant-mcp-tls", "qdrant", "-",
               "search server")),
    "TRIGGER\trestore\tcid-1", "ACTION\terasure-replay", "END"))  # fmt: skip


def _apply_knowledge(tmp_path: Path, **env_vars: str) -> subprocess.CompletedProcess:
    harness = (_KNOWLEDGE_HARNESS.replace("@ROOT@", tmp_path.as_posix())
               .replace("@LIFECYCLE@", LIFECYCLE_SH.as_posix()))  # fmt: skip
    env = {**os.environ, "PLAN": _KNOWLEDGE_DUE, "FAIL_DOCKER": "nothing",
           "BEGIN": '{"operation": "holders"}', **env_vars}  # fmt: skip
    done = subprocess.run([BASH, "-c", harness], capture_output=True, text=True, timeout=30,
                          check=False, env=env)  # fmt: skip
    assert done.returncode == 0, done.stderr
    return done


def _docker(result: subprocess.CompletedProcess) -> list[str]:
    return [line for line in result.stderr.splitlines() if line.startswith("docker ")]


@needs_bash
def test_the_replay_of_the_search_server_runs_while_it_is_stopped(tmp_path):
    result = _apply_knowledge(tmp_path)

    run = ("docker compose -f base.yml run --rm -T --no-deps --entrypoint python "
           "qdrant-mcp -I -c the-script")  # fmt: skip
    assert _docker(result) == [
        "docker compose -f base.yml stop qdrant-mcp-tls qdrant-mcp",
        "docker compose -f base.yml up -d --wait --no-deps --no-recreate qdrant",
        run,
        run,
    ]
    assert "py_cli module-actions-done --name=knowledge-base --action=erasure-replay " \
        "--exit-code=0" in result.stderr  # fmt: skip
    # The row is made of the second answer of the container.
    assert "row-of-from-the-container---cid=cid-1" in result.stderr
    assert "flags=\n" in result.stdout and "INFO:   knowledge-base: 1 entries" in result.stdout


@needs_bash
def test_an_empty_journal_leaves_qdrant_alone(tmp_path):
    result = _apply_knowledge(tmp_path, BEGIN="")

    assert _docker(result) == ["docker compose -f base.yml stop qdrant-mcp-tls qdrant-mcp"]
    assert "--exit-code=0" in result.stderr and "flags=\n" in result.stdout


@needs_bash
@pytest.mark.parametrize("fails", ["up", "python"])
def test_a_replay_that_fails_keeps_the_search_server_down(tmp_path, fails):
    result = _apply_knowledge(tmp_path, FAIL_DOCKER=fails)

    assert "--exit-code=3" in result.stderr
    assert "The search server is not started: erasure-replay failed (exit 3)" in result.stderr
    assert "flags=--scale qdrant-mcp=0 --scale qdrant-mcp-tls=0" in result.stdout


@needs_bash
def test_no_answer_to_the_removal_keeps_the_replay_due(tmp_path):
    result = _apply_knowledge(tmp_path, SILENT="1")

    assert "--exit-code=3" in result.stderr
    assert "flags=--scale qdrant-mcp=0 --scale qdrant-mcp-tls=0" in result.stdout


@needs_bash
def test_the_add_on_commands_leave_the_search_server_when_nothing_can_be_told(tmp_path):
    script = "\n".join((
        "set -euo pipefail", "info() { :; }", f'source "{LIFECYCLE_SH.as_posix()}"',
        "py_cli() { return 3; }", "services=(keycloak qdrant-mcp qdrant-mcp-tls qdrant)",
        "_core_journal_leave_blocked", 'echo "${services[*]}"'))  # fmt: skip
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=30,
                          check=True)  # fmt: skip

    assert done.stdout.split() == ["keycloak", "qdrant"]
