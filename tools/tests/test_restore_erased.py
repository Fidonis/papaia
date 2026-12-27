"""Erased data must not come back through a restore (lib/host_restore.py): chat or model
gateway data is not replaced without Keycloak's database while a journal records an erasure
after the restore point.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from lib import backup, host_restore
from tests import test_host_loss_restore as host
from tests.test_startgate_seed import _keycloak_profile, _restart_clean
from tests.test_startgate_seed import installation as installation  # noqa: F401 - a fixture

CHAT = "papaia_librechat-mongodb"
GATEWAY = "papaia_litellm-postgresql"
DATABASE = "papaia_keycloak-postgresql"
USAGE = "papaia_agentgateway-postgresql"
CHAT_ONLY = f"--only=volume:{CHAT}"


def _store(stack: dict, volume_name: str, service: str, profile: str) -> Path:
    """A database volume in a profile of its own (before the backup); its data file."""
    path = stack["repo"] / "src" / "infra" / "docker-compose.yml"
    key = volume_name.removeprefix("papaia_")
    path.write_text(path.read_text(encoding="utf-8").replace(
        "\nvolumes:\n",
        f"\n  {service}:\n    image: stub\n    profiles: [{profile}]\n"
        f"    volumes: [{key}:/data]\n"
        f"volumes:\n  {key}:\n",
    ), encoding="utf-8")
    volume = stack["volumes"] / volume_name
    volume.mkdir()
    (volume / "data").write_text(f"{service}-at-the-point", encoding="utf-8")
    with open(stack["volumes"].parent / "volume-list.tsv", "a", encoding="utf-8") as fh:
        fh.write(f"papaia\t{volume_name}\n")
    return volume / "data"


def _chat(stack: dict) -> Path:
    """The chat's database in a profile of its own (before the backup); its data file."""
    data = _store(stack, CHAT, "mongo", "librechat")
    data.write_text("chats-at-the-point", encoding="utf-8")
    return data


def _point_of_chat(tmp_path: Path, stack: dict) -> Path:
    _keycloak_profile(stack)
    data = _chat(stack)
    host._backup(tmp_path, stack)
    data.write_text("chats-after-the-erasure", encoding="utf-8")
    return data


def test_a_chat_restore_without_keycloaks_database_is_refused_after_an_erasure(
        tmp_path, installation):
    data = _point_of_chat(tmp_path, installation)
    host._journal(installation, "core-chat", "person_request:1")

    done, calls = _restart_clean(tmp_path, installation, CHAT_ONLY)

    assert done.returncode == 2, done.stderr + done.stdout
    assert "Restore refused: 1 erasure(s) recorded after this restore point" in done.stderr
    assert f"volume:{DATABASE}" in done.stderr
    assert data.read_text(encoding="utf-8") == "chats-after-the-erasure"
    # Refused while the point is resolved: nothing was stopped, emptied or written.
    assert not any(c.startswith(("docker ", "start ", "compose")) for c in calls), calls


def _replay_with_request_log(stack: dict) -> None:
    """The checkout's papaia-replay says it applies erasures to the request log."""
    path = stack["repo"] / "src" / "infra" / "docker-compose.yml"
    path.write_text(path.read_text(encoding="utf-8").replace(
        "\nvolumes:\n",
        "\n  papaia-replay:\n    image: stub\n    profiles: [lifecycle]\n"
        "    command: [serve, --usage-db=agentgateway-db:5432]\n"
        "volumes:\n",
    ), encoding="utf-8")


@pytest.mark.parametrize("only", ["", f"--only=volume:{USAGE},volume:{DATABASE}"])
def test_the_request_log_is_not_restored_while_replay_cannot_erase_in_it(
        tmp_path, installation, only):
    _keycloak_profile(installation)
    # The profiles that make the request log and replay part of the installation.
    env = installation["config"] / ".env"
    text = env.read_text(encoding="utf-8")
    assert "COMPOSE_PROFILES=keycloak,lifecycle\n" in text
    env.write_text(text.replace("COMPOSE_PROFILES=keycloak,lifecycle\n",
                                "COMPOSE_PROFILES=keycloak,lifecycle,agentgateway\n"),
                   encoding="utf-8")
    usage = _store(installation, USAGE, "agentgateway", "agentgateway")
    host._backup(tmp_path, installation)
    usage.write_text("rows-of-now", encoding="utf-8")

    done, calls = _restart_clean(tmp_path, installation, only)

    assert done.returncode == 2, done.stderr + done.stdout
    assert "cannot apply erasures to the request log" in done.stderr
    assert usage.read_text(encoding="utf-8") == "rows-of-now"
    assert not any(c.startswith(("docker ", "start ", "compose")) for c in calls), calls


def test_the_request_log_is_not_written_when_the_chats_database_was_not(tmp_path, installation):
    _keycloak_profile(installation)
    _replay_with_request_log(installation)
    _chat(installation)
    usage = _store(installation, USAGE, "agentgateway", "agentgateway")
    host._backup(tmp_path, installation)
    usage.write_text("rows-after-the-erasure", encoding="utf-8")
    (tmp_path / "in-use.tsv").write_text(f"{CHAT}\tother-1\n", encoding="utf-8")

    done, _calls = _restart_clean(
        tmp_path, installation, f"{CHAT_ONLY},volume:{USAGE},volume:{DATABASE}")

    assert f"skipped {USAGE}: the chat's database was not restored" in done.stderr
    assert usage.read_text(encoding="utf-8") == "rows-after-the-erasure"


@pytest.mark.parametrize("case", ["with keycloak", "erased before", "revoked key only"])
def test_a_chat_restore_goes_through_when_nothing_erased_comes_back(
        tmp_path, installation, case):
    if case == "erased before":
        host._journal(installation, "core-chat", "person_request:1",
                      at="2026-01-01T00:00:00.000Z")
    data = _point_of_chat(tmp_path, installation)
    only = CHAT_ONLY
    if case == "with keycloak":
        host._journal(installation, "core-chat", "person_request:1")
        only = f"{CHAT_ONLY},volume:{DATABASE}"
    if case == "revoked key only":
        _entry(installation["target"] / "erasure-journal", "model-gateway", "key_revoke")

    done, _calls = _restart_clean(tmp_path, installation, only)

    assert done.returncode == 0, done.stderr + done.stdout
    assert data.read_text(encoding="utf-8") == "chats-at-the-point"


def test_chat_data_is_not_written_when_keycloaks_database_was_not(tmp_path, installation):
    data = _point_of_chat(tmp_path, installation)
    host._journal(installation, "core-chat", "person_request:1")
    # A container outside the restore holds Keycloak's volume: it is skipped, and the
    # chat data, which only goes back together with it, stays as it is.
    (tmp_path / "in-use.tsv").write_text(f"{DATABASE}\tother-1\n", encoding="utf-8")

    done, _calls = _restart_clean(
        tmp_path, installation, f"{CHAT_ONLY},volume:{DATABASE}")

    assert f"skipped {CHAT}: Keycloak's database was not restored" in done.stderr
    assert data.read_text(encoding="utf-8") == "chats-after-the-erasure"


# ── the check itself ───────────────────────────────────────────────────────

POINT = "2026-03-01_10-00-00"


def _entry(folder: Path, source: str, kind: str = "erase_subject", *, seq: int = 1,
           at: datetime | None = None) -> None:
    at = at or datetime.now(timezone.utc)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = at.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    with open(folder / f"{source}.jsonl", "a", encoding="utf-8") as fh:
        fh.write(
            f'{{"id":"0199a000-0000-4000-8000-{seq:012d}","module":"{source}","seq":{seq},'
            f'"kind":"{kind}","object_ref":"person_request:{seq}","subject_ref":"{"ab" * 32}",'
            f'"at":"{stamp}","reason":"person_request"}}\n'
        )


@pytest.fixture
def places(tmp_path: Path) -> dict:
    config, own = tmp_path / "config", tmp_path / "backup"
    config.mkdir()
    (own / "erasure-journal").mkdir(parents=True)
    (config / ".env").write_text(
        f"COMPOSE_PROFILES=keycloak,lifecycle\nPAPAIA_BACKUP_DIR={own}\n", encoding="utf-8")
    return {"config": config, "own": own, "root": tmp_path}


def _manifest(*volumes: str, **fields) -> dict:
    return {
        "id": POINT, "created_at": "2026-03-01T09:30:00Z", "core_project": "papaia",
        "started_at": "2026-03-01T09:00:00Z",
        "artifacts": [{"kind": "volume", "target": v} for v in volumes], **fields,
    }


def _check(places: dict, *volumes: str, backup_dir: Path | None = None,
           manifest: dict | None = None) -> None:
    artifacts = [backup.Artifact("volume", "a.tar.gz", v, "core", "papaia") for v in volumes]
    host_restore.check_erased_stay_erased(
        places["config"], backup_dir or places["own"],
        manifest or _manifest(DATABASE, CHAT, GATEWAY), artifacts)


def at(hour: int, minute: int = 0) -> datetime:
    return datetime(2026, 3, 1, hour, minute, tzinfo=timezone.utc)


@pytest.mark.parametrize(("volume", "source", "label"), [
    (CHAT, "core-chat", "chat data"),
    (GATEWAY, "model-gateway", "model gateway data"),
])
def test_each_store_is_held_against_its_own_journal(places, volume, source, label):
    other = CHAT if volume == GATEWAY else GATEWAY
    _entry(places["own"] / "erasure-journal", source, at=at(12))
    with pytest.raises(host_restore.ErasedDataError, match=f"replaces {label} without"):
        _check(places, volume)
    _check(places, other)


def test_an_erasure_during_the_backup_counts(places):
    # Between the start of the backup and its end: the point may still hold the data.
    _entry(places["own"] / "erasure-journal", "core-chat", at=at(9, 10))
    with pytest.raises(host_restore.ErasedDataError):
        _check(places, CHAT)


def test_a_point_without_a_start_time_counts_from_the_earlier_of_id_and_end(places):
    manifest = _manifest(DATABASE, CHAT)
    del manifest["started_at"]
    # 09:30 is the end; an id before it is the start, whatever the zone of this host.
    manifest["id"] = "2026-02-27_10-00-00"
    _entry(places["own"] / "erasure-journal", "core-chat", at=at(9, 10))
    with pytest.raises(host_restore.ErasedDataError):
        _check(places, CHAT, manifest=manifest)


@pytest.mark.parametrize("where", ["own", "copy", "local"])
def test_an_erasure_in_any_journal_of_the_installation_counts(places, where):
    copy = places["root"] / "copy"
    (copy / "erasure-journal").mkdir(parents=True)
    folder = {
        "own": places["own"] / "erasure-journal",
        "copy": copy / "erasure-journal",
        # Not at the target yet: the writer keeps it beside the configuration.
        "local": places["config"] / "state" / "erasure-journal",
    }[where]
    _entry(folder, "core-chat", at=at(12))
    with pytest.raises(host_restore.ErasedDataError, match="1 erasure"):
        _check(places, CHAT, backup_dir=copy)


def test_one_erasure_in_two_journals_is_one(places):
    for folder in (places["own"] / "erasure-journal",
                   places["config"] / "state" / "erasure-journal"):
        _entry(folder, "core-chat", at=at(12))
    with pytest.raises(host_restore.ErasedDataError, match="1 erasure"):
        _check(places, CHAT)


@pytest.mark.parametrize("damage", ["not json", "no folder"])
def test_a_journal_that_cannot_be_read_refuses(places, damage):
    folder = places["own"] / "erasure-journal"
    if damage == "no folder":
        folder.rmdir()
    else:
        (folder / "core-chat.jsonl").write_text("{broken\n", encoding="utf-8")
    with pytest.raises(host_restore.ErasedDataError, match="cannot be ruled out"):
        _check(places, CHAT)


def _lifecycle_off(places: dict) -> None:
    (places["config"] / ".env").write_text(
        f"COMPOSE_PROFILES=keycloak\nPAPAIA_BACKUP_DIR={places['own']}\n", encoding="utf-8")


def test_without_the_lifecycle_profile_keycloaks_database_does_not_help(places):
    # Nothing applies the journals again, so adding the database changes nothing.
    _lifecycle_off(places)
    _entry(places["own"] / "erasure-journal", "core-chat", at=at(12))
    with pytest.raises(host_restore.ErasedDataError, match="not applied again") as refused:
        _check(places, DATABASE, CHAT)
    assert "Add 'volume:" not in str(refused.value)


def test_without_the_lifecycle_profile_a_whole_restore_warns(places):
    _lifecycle_off(places)
    _entry(places["own"] / "erasure-journal", "core-chat", at=at(12))
    artifacts = [backup.Artifact("volume", "a.tar.gz", v, "core", "papaia")
                 for v in (DATABASE, CHAT)]
    (warning,) = host_restore.check_erased_stay_erased(
        places["config"], places["own"], _manifest(DATABASE, CHAT), artifacts, whole=True)
    assert "1 erasure" in warning and "Erase those persons again" in warning


def test_without_the_lifecycle_profile_there_is_no_journal_to_miss(places):
    (places["own"] / "erasure-journal").rmdir()
    (places["config"] / ".env").write_text(
        f"COMPOSE_PROFILES=keycloak\nPAPAIA_BACKUP_DIR={places['own']}\n", encoding="utf-8")
    _check(places, CHAT)


def test_a_point_without_keycloaks_database_names_another_way_out(places):
    _entry(places["own"] / "erasure-journal", "core-chat",
           at=at(9) + timedelta(days=1))
    with pytest.raises(host_restore.ErasedDataError) as refused:
        _check(places, CHAT, manifest=_manifest(CHAT))
    assert "holds no copy of Keycloak's database" in str(refused.value)
    assert f"volume:{DATABASE}" not in str(refused.value)


def _usage_log(places: dict, profiles: str) -> None:
    (places["config"] / ".env").write_text(
        f"COMPOSE_PROFILES=keycloak,lifecycle,{profiles}\nPAPAIA_BACKUP_DIR={places['own']}\n",
        encoding="utf-8")
    _entry(places["own"] / "erasure-journal", "model-gateway", at=at(12))


def test_the_request_log_needs_the_chats_database_as_well(places):
    """Its rows name a pseudonym of the chat account id, which only that database holds."""
    _usage_log(places, "librechat,agentgateway")
    manifest = _manifest(DATABASE, CHAT, USAGE)
    with pytest.raises(host_restore.ErasedDataError, match="without the chat's database") as e:
        _check(places, DATABASE, USAGE, manifest=manifest)
    assert f"Add 'volume:{CHAT}' to --only" in str(e.value)
    with pytest.raises(host_restore.ErasedDataError) as e:
        _check(places, USAGE, manifest=manifest)
    assert f"'volume:{DATABASE}' and 'volume:{CHAT}'" in str(e.value)
    _check(places, DATABASE, CHAT, USAGE, manifest=manifest)


def test_without_the_chat_the_request_log_needs_keycloaks_database_alone(places):
    _usage_log(places, "agentgateway")
    with pytest.raises(host_restore.ErasedDataError, match="the request log of agentgateway"):
        _check(places, USAGE, manifest=_manifest(DATABASE, USAGE))
    _check(places, DATABASE, USAGE, manifest=_manifest(DATABASE, USAGE))


def test_with_the_profile_off_nothing_applies_the_erasures_to_the_request_log(places):
    _usage_log(places, "librechat")
    with pytest.raises(host_restore.ErasedDataError, match="without the profile agentgateway"):
        _check(places, DATABASE, CHAT, USAGE, manifest=_manifest(DATABASE, CHAT, USAGE))


def _checkout(places: dict, command: object) -> Path:
    """A checkout whose papaia-replay runs `command`, in an included compose file."""
    src = places["root"] / "checkout" / "src"
    (src / "infra" / "replay").mkdir(parents=True, exist_ok=True)
    (src / "docker-compose.yml").write_text(
        "include:\n  - infra/replay/docker-compose.yml\n", encoding="utf-8")
    service = {"image": "ghcr.io/fidonis/papaia-replay:1.15.0"}
    if command is not None:
        service["command"] = command
    (src / "infra" / "replay" / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {"papaia-replay": service}}), encoding="utf-8")
    return src.parent


def _check_log(places: dict, repo: Path, *volumes: str, whole: bool = False) -> None:
    artifacts = [backup.Artifact("volume", "a.tar.gz", v, "core", "papaia") for v in volumes]
    host_restore.check_request_log_can_be_erased(
        places["config"], repo, artifacts, whole=whole)


@pytest.mark.parametrize("command", [
    ["python3", "replay.py", "serve", "--usage-db=agentgateway-db:5432"],
    ["serve", "--usage-db", "agentgateway-db:5432"],
    "python3 replay.py serve --usage-db=agentgateway-db:5432",
])
def test_a_replay_that_is_given_the_request_log_may_have_it_restored(places, command):
    _usage_log(places, "agentgateway")
    _check_log(places, _checkout(places, command), USAGE, whole=True)


@pytest.mark.parametrize("command", [
    None, ["python3", "replay.py", "serve", "--gateway-url=http://litellm:4000"], 7,
])
@pytest.mark.parametrize("whole", [True, False])
def test_the_request_log_is_refused_while_replay_cannot_erase_in_it(places, command, whole):
    """Also without any erasure after the point: none may be skipped unnoticed later."""
    _usage_log(places, "agentgateway")
    (places["own"] / "erasure-journal" / "model-gateway.jsonl").unlink()
    with pytest.raises(host_restore.ErasedDataError, match="cannot apply erasures"):
        _check_log(places, _checkout(places, command), DATABASE, USAGE, whole=whole)
    _check_log(places, _checkout(places, command), DATABASE, CHAT, whole=whole)


def test_a_checkout_that_cannot_be_read_counts_as_not_able(places):
    repo = _checkout(places, ["--usage-db=x:1"])
    (repo / "src" / "infra" / "replay" / "docker-compose.yml").write_text(
        "services: [", encoding="utf-8")
    assert not host_restore.replay_knows_request_log(repo)
    assert not host_restore.replay_knows_request_log(places["root"] / "nothing")


def test_without_settings_the_request_log_is_refused(places):
    """After the loss of a host there is no `.env` that could say the profile is off."""
    (places["config"] / ".env").unlink()
    repo = _checkout(places, ["serve"])
    for whole in (True, False):
        with pytest.raises(host_restore.ErasedDataError):
            _check_log(places, repo, USAGE, whole=whole)


@pytest.mark.parametrize("profiles", ["keycloak,lifecycle", "keycloak,agentgateway"])
def test_a_whole_restore_brings_the_points_profiles(places, profiles):
    """With the profile off now, or nothing that applies a journal, a selection is left to
    the other check; a whole restore is still refused."""
    (places["config"] / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    repo = _checkout(places, ["serve"])
    _check_log(places, repo, USAGE)
    if "lifecycle" in profiles:
        with pytest.raises(host_restore.ErasedDataError):
            _check_log(places, repo, USAGE, whole=True)


def test_other_data_is_not_looked_at(places):
    _entry(places["own"] / "erasure-journal", "core-chat", at=at(12))
    _check(places, "flow_flow-db", "papaia_librechat-uploads")
    _check(places, CHAT, DATABASE)
