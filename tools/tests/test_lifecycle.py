"""papaia-lifecycle: revocation on deactivation and the signed revocation list.

The service (`src/infra/lifecycle/lifecycle.py`) is one standard-library file in the core's
own image `ghcr.io/fidonis/papaia-lifecycle`, so it is imported here straight from the
checkout, like papaia-egress. Keycloak is replaced by an
in-memory admin API; `test_lifecycle_live.py` runs the same code against a throwaway
Keycloak of the pinned version.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import http.client
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import types
import urllib.parse
import uuid
from pathlib import Path

import live_names
import pytest
import yaml

from lib import backup, own_images, render_core, topology
from lib import lifecycle_account as la
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm

REPO = Path(__file__).resolve().parents[2]
MODULE_DIR = REPO / "src" / "infra" / "lifecycle"
PERSON = "0b9c7b1e-1c1f-4e55-9a51-2f7c0c3d4e5f"
OTHER = "5d0f6a2b-8e1c-4a7d-b3f2-9c8e7d6a5b4c"
THIRD = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
SERVICE_USER = "3c2b1a09-8f7e-4d6c-9b5a-4f3e2d1c0b9a"
GROUP = "7e6d5c4b-3a29-4180-9f7e-6d5c4b3a2918"
CLIENT = "1f2e3d4c-5b6a-4798-8a7b-6c5d4e3f2a1b"


# The two reads of every poll: admin events and user events.
EVENT_READS = ("/admin-events?", "/events?")


def _service_module():
    path = MODULE_DIR / "lifecycle.py"
    module = types.ModuleType("papaia_lifecycle_service")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), module.__dict__)
    return module


lc = _service_module()


# ─────────────────────────────────────────────────────────────────────────
# compose service
# ─────────────────────────────────────────────────────────────────────────


def _compose() -> dict:
    return yaml.safe_load((MODULE_DIR / "docker-compose.yml").read_text(encoding="utf-8"))


def test_the_root_compose_includes_the_lifecycle_file():
    root = yaml.safe_load((REPO / "src" / "docker-compose.yml").read_text(encoding="utf-8"))
    assert {"path": "./infra/lifecycle/docker-compose.yml"} in root["include"]


def test_the_service_is_on_its_own_internal_network_only():
    doc = _compose()
    service = doc["services"]["papaia-lifecycle"]
    # papaia-replay-net: the start gate's jobs to papaia-replay (test_replay.py).
    assert service["networks"] == ["papaia-lifecycle-net", "papaia-replay-net"]
    assert doc["networks"]["papaia-lifecycle-net"]["internal"] is True
    assert "ports" not in service
    assert service["profiles"] == ["lifecycle"]
    keycloak = yaml.safe_load(
        (REPO / "src" / "infra" / "keycloak" / "docker-compose.yml").read_text(encoding="utf-8")
    )["services"]["keycloak"]
    assert "papaia-lifecycle-net" in keycloak["networks"]


def test_the_service_is_hardened_and_pinned():
    doc = _compose()
    for name in ("papaia-lifecycle", "papaia-lifecycle-init"):
        service = doc["services"][name]
        assert "@sha256:" in service["image"]
        assert service["read_only"] is True
        assert service["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in service["security_opt"]
    service = doc["services"]["papaia-lifecycle"]
    assert service["image"].startswith("ghcr.io/fidonis/papaia-lifecycle:")
    assert not any(m["source"].startswith("./") for m in service["volumes"])
    assert "cap_add" not in service
    assert service["user"] == "${UID:-1000}:${GID:-1000}"
    init = doc["services"]["papaia-lifecycle-init"]
    assert init["cap_add"] == ["CHOWN"]
    assert init["network_mode"] == "none"
    assert service["depends_on"]["papaia-lifecycle-init"]["condition"] == (
        "service_completed_successfully"
    )


# The command of the init service: unchanged since it ran on the stock Python base.
INIT_COMMAND = [
    "sh",
    "-c",
    'for spec in /var/lib/papaia-lifecycle:0700 /var/lib/papaia-security-state:0755 '
    '/var/lib/papaia-revocations:0755; do '
    'dir=$${spec%:*}; mode=$${spec#*:}; '
    'if [ "$$(stat -c %u "$$dir")" = 0 ]; then chmod "$$mode" "$$dir" || exit 1; fi; '
    'done && '
    'chown ${UID:-1000}:${GID:-1000} /var/lib/papaia-lifecycle /var/lib/papaia-security-state '
    '/var/lib/papaia-revocations',
]


def test_the_init_runs_from_the_own_lifecycle_image():
    """The init service runs from the core's own image papaia-lifecycle (the digest the
    service pins, which carries the Debian fixes of its build), not from a stock base
    image: one pin less, and no third-party base with open fixable findings. Its
    command, user and capabilities are the ones it had on the stock base."""
    doc = _compose()
    init = doc["services"]["papaia-lifecycle-init"]
    assert init["image"] == doc["services"]["papaia-lifecycle"]["image"]
    assert init["image"].startswith("ghcr.io/fidonis/papaia-lifecycle:")
    assert "entrypoint" not in init
    assert init["command"] == INIT_COMMAND
    assert init["user"] == "0:0"
    assert init["restart"] == "no"
    (own,) = [
        image
        for image in yaml.safe_load(
            (REPO / "compat" / "own-images.yaml").read_text(encoding="utf-8")
        )["images"]
        if image["name"] == "ghcr.io/fidonis/papaia-lifecycle"
    ]
    assert "papaia-lifecycle-init" in own["services"]
    # The compose command reaches the shell as written: the image sets no entrypoint.
    dockerfile = (MODULE_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert not any(line.lstrip().upper().startswith("ENTRYPOINT")
                   for line in dockerfile.splitlines())


def _docker_daemon() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        done = subprocess.run(["docker", "info"], capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


@pytest.mark.skipif(not _docker_daemon(), reason="no Docker daemon")
def test_init_completes_again_on_volumes_it_already_handed_over(tmp_path):
    """The init service runs before every start of papaia-lifecycle. After its first run
    the folders belong to the unprivileged user, so a second run must not need a
    capability the first one used (CAP_FOWNER for chmod), or every later `up` fails.

    The init runs from the core's own image papaia-lifecycle; it is built here from its
    Dockerfile and the inputs compat/own-images.yaml declares (the pinned image is not
    pulled: the test is about the init step, the image path is
    test_own_images_registry.py)."""
    doc = _compose()
    init = copy.deepcopy(doc["services"]["papaia-lifecycle-init"])
    init.pop("profiles")
    name = live_names.project("test-lifecycle", "PAPAIA_TEST_COMPOSE_PROJECT")
    (own,) = [i for i in own_images.load(REPO) if "papaia-lifecycle-init" in i.services]
    assert init["image"].startswith(f"{own.name}:")
    image = f"{name}-lifecycle:test"
    context = own_images.stage_context(REPO, own, tmp_path / "build")
    built = subprocess.run(
        ["docker", "buildx", "build", "--load", "--provenance=false", "-t", image,
         "-f", str(context / own.dockerfile), str(context)],
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    # The compose command reaches the shell as written: no entrypoint in front of it.
    entrypoint = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{json .Config.Entrypoint}}", image],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert entrypoint.returncode == 0, entrypoint.stderr
    assert entrypoint.stdout.strip() in ("null", "[]")
    init["image"] = image
    after = {
        "image": init["image"],
        "user": "${UID:-1000}:${GID:-1000}",
        "command": [
            "stat",
            "-c",
            "%u %a",
            "/var/lib/papaia-lifecycle",
            "/var/lib/papaia-security-state",
            "/var/lib/papaia-revocations",
        ],
        "volumes": copy.deepcopy(init["volumes"]),
        "network_mode": "none",
        "read_only": True,
        "cap_drop": ["ALL"],
        "depends_on": {"papaia-lifecycle-init": {"condition": "service_completed_successfully"}},
    }
    project = {
        "services": {"papaia-lifecycle-init": init, "after": after},
        "volumes": copy.deepcopy(doc["volumes"]),
    }
    path = tmp_path / "docker-compose.yml"
    path.write_text(yaml.safe_dump(project), encoding="utf-8")
    # The project name also names the volume of the add-ons: never the one of an
    # installation on this host.
    env = dict(os.environ, UID="1000", GID="1000", PAPAIA_PROJECT=name)
    base = ["docker", "compose", "-p", name, "-f", str(path)]
    try:
        for attempt in (1, 2, 3):
            done = subprocess.run(
                [*base, "up", "--no-color", "after"],
                env=env,
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            assert done.returncode == 0, f"run {attempt}: {done.stdout}\n{done.stderr}"
            logs = subprocess.run(
                [*base, "logs", "--no-log-prefix", "after"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            ).stdout.split()
            assert logs[-6:] == ["1000", "700", "1000", "755", "1000", "755"], (
                f"run {attempt}: {logs}"
            )
    finally:
        subprocess.run([*base, "down", "-v"], env=env, capture_output=True, timeout=120)
        subprocess.run(["docker", "image", "rm", image], capture_output=True, timeout=120)


def test_the_volumes_are_the_signing_key_and_the_security_state():
    doc = _compose()
    volumes = {"papaia-lifecycle-key", "papaia-security-state", "papaia-revocations"}
    assert set(doc["volumes"]) == volumes
    # A fixed name: the compose project of an add-on mounts the volume by it (ADR 0043).
    assert doc["volumes"]["papaia-revocations"] == {
        "name": "${PAPAIA_PROJECT:-papaia}-revocations"
    }
    mounts = doc["services"]["papaia-lifecycle"]["volumes"]
    named = {m["source"]: m for m in mounts if m["type"] == "volume"}
    assert set(named) == volumes
    binds = {m["target"]: m for m in mounts if m["type"] == "bind"}
    # The journal at the backup target is the only bind the service writes.
    assert all(m["read_only"] for t, m in binds.items() if t != JOURNAL_TARGET)
    account = binds["/run/papaia-lifecycle/account"]
    assert account["source"].endswith("/security/service-accounts/svc-papaia-lifecycle")
    assert account["bind"]["create_host_path"] is False


JOURNAL_TARGET = "/var/lib/papaia-backup/erasure-journal"


def test_the_service_mounts_only_the_journal_folder_of_the_backup_target():
    """A-02: the service sees `erasure-journal/` of the backup target, nothing else of it,
    and the installation key erasure-hmac read-only. A missing folder must not be created
    by Compose: an empty folder would look like an empty journal."""
    service = _compose()["services"]["papaia-lifecycle"]
    binds = {m["target"]: m for m in service["volumes"] if m["type"] == "bind"}
    target = binds[JOURNAL_TARGET]
    assert target["source"] == "${PAPAIA_BACKUP_DIR}/erasure-journal"
    assert target.get("read_only", False) is False
    assert target["bind"]["create_host_path"] is False
    key = binds["/run/papaia-lifecycle/erasure-hmac"]
    assert key["source"] == "${PAPAIA_CONFIG_DIR}/security/erasure-hmac"
    assert key["read_only"] is True
    assert key["bind"]["create_host_path"] is False
    sources = [m["source"] for m in service["volumes"]]
    assert sum("PAPAIA_BACKUP_DIR" in s for s in sources) == 1
    for command in (service["command"], service["healthcheck"]["test"]):
        assert f"--journal-dir={JOURNAL_TARGET}" in command
        assert "--journal-local-dir=/var/lib/papaia-lifecycle/erasure-journal" in command
    assert "--erasure-key=/run/papaia-lifecycle/erasure-hmac" in service["command"]


def test_the_signing_key_volume_is_left_out_of_backups():
    assert "papaia-lifecycle-key" in backup.EXCLUDED_CORE_VOLUMES
    assert "papaia-lifecycle-key" not in backup.resolve_core_volumes(REPO)
    assert "papaia-security-state" in backup.resolve_core_volumes(REPO)


def test_the_catalogue_places_the_service_next_to_keycloak():
    spec = topology.CATALOGUE["lifecycle"]
    assert spec.profiles == ("lifecycle",)
    assert ("lifecycle", "keycloak") in topology.COLOCATED


def test_render_creates_the_account_key_only_with_the_profile(tmp_path):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak,egress\n")
    render_core.ensure_lifecycle_key(tmp_path)
    folder = tmp_path / "security" / "service-accounts" / "svc-papaia-lifecycle"
    assert not folder.exists()
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak,egress,lifecycle\n")
    render_core.ensure_lifecycle_key(tmp_path)
    key = folder / "private-key.pem"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    before = key.read_bytes()
    render_core.ensure_lifecycle_key(tmp_path)
    assert key.read_bytes() == before


def test_the_manager_reads_the_journal_folder_only_while_it_exists(tmp_path):
    config, backup_dir = tmp_path / "config", tmp_path / "backup"
    config.mkdir()
    backup_dir.mkdir()
    override = config / render_core.MANAGER_JOURNAL_OVERRIDE
    env = f"PAPAIA_BACKUP_DIR={backup_dir}\nCOMPOSE_PROFILES=keycloak,egress,manager"
    (config / ".env").write_text(env + ",lifecycle\n")
    # No folder yet: Compose must not create it, so no mount of it.
    render_core.render_manager_journal_mount(config)
    assert not override.exists()
    render_core.ensure_lifecycle_journal(config)
    render_core.render_manager_journal_mount(config)
    folder = str(backup_dir / "erasure-journal")
    assert yaml.safe_load(override.read_text("utf-8")) == {"services": {"papaia-manager": {
        "volumes": [{"type": "bind", "source": folder, "target": folder, "read_only": True,
                     "bind": {"create_host_path": False}}]}}}
    # Without the manager or without the lifecycle profile the override goes.
    for profiles in ("keycloak,egress,lifecycle", "keycloak,egress,manager"):
        (config / ".env").write_text(
            f"PAPAIA_BACKUP_DIR={backup_dir}\nCOMPOSE_PROFILES={profiles}\n")
        render_core.render_manager_journal_mount(config)
        assert not override.exists()
        (config / ".env").write_text(env + ",lifecycle\n")
        render_core.render_manager_journal_mount(config)
        assert override.exists()


def test_the_manager_keeps_the_backup_target_and_gets_the_folder_read_only():
    manager = yaml.safe_load((REPO / "src" / "manager" / "docker-compose.yml").read_text())
    volumes = manager["services"]["papaia-manager"]["volumes"]
    assert "${PAPAIA_BACKUP_DIR}:${PAPAIA_BACKUP_DIR}" in volumes
    assert "erasure-journal" not in json.dumps(volumes)


def test_render_creates_the_erasure_key_and_the_journal_folder_only_with_the_profile(tmp_path):
    config, backup_dir = tmp_path / "config", tmp_path / "backup"
    config.mkdir()
    backup_dir.mkdir()
    env = f"PAPAIA_BACKUP_DIR={backup_dir}\nCOMPOSE_PROFILES=keycloak,egress"
    (config / ".env").write_text(env + "\n")
    render_core.ensure_lifecycle_journal(config)
    assert not (config / "security" / "erasure-hmac").exists()
    assert list(backup_dir.iterdir()) == []
    (config / ".env").write_text(env + ",lifecycle\n")
    render_core.ensure_lifecycle_journal(config)
    key = config / "security" / "erasure-hmac"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert len(lc.read_erasure_key(key)) == 32
    folder = backup_dir / "erasure-journal"
    assert folder.is_dir()
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    # Kept on every later render: a new key would cut the link to every entry.
    before = key.read_bytes()
    render_core.ensure_lifecycle_journal(config)
    assert key.read_bytes() == before


def test_render_refuses_a_lifecycle_without_a_backup_target(tmp_path):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak,lifecycle\n")
    with pytest.raises(render_core.RenderError, match="PAPAIA_BACKUP_DIR"):
        render_core.ensure_lifecycle_journal(tmp_path)
    (tmp_path / ".env").write_text("PAPAIA_BACKUP_DIR=backup\nCOMPOSE_PROFILES=lifecycle\n")
    with pytest.raises(render_core.RenderError, match="absolute"):
        render_core.ensure_lifecycle_journal(tmp_path)


def _journal_env(config: Path, backup_dir: Path) -> None:
    config.mkdir(exist_ok=True)
    (config / ".env").write_text(
        f"PAPAIA_BACKUP_DIR={backup_dir}\nCOMPOSE_PROFILES=keycloak,lifecycle\n"
    )


def test_render_never_creates_the_backup_target(tmp_path):
    """RE-06, betrieb BE-16a Nr. 2a (e): a backup target that is not there (an external
    disk that is not mounted) must not turn into a folder on the host's own disk."""
    config, backup_dir = tmp_path / "config", tmp_path / "mnt" / "backup"
    _journal_env(config, backup_dir)
    with pytest.raises(render_core.RenderError, match="does not exist"):
        render_core.ensure_lifecycle_journal(config)
    assert not backup_dir.exists() and not backup_dir.parent.exists()


def test_render_refuses_a_journal_folder_that_went_missing(tmp_path):
    """Once the journal is set up for a target, a missing folder means the target is not
    mounted (its empty mount point is left): render stops instead of making a new,
    empty journal, so the service does not start on the host's own disk."""
    config, backup_dir = tmp_path / "config", tmp_path / "backup"
    backup_dir.mkdir()
    _journal_env(config, backup_dir)
    render_core.ensure_lifecycle_journal(config)
    folder = backup_dir / "erasure-journal"
    assert folder.is_dir()
    marker = config / "security" / "erasure-journal-target"
    assert marker.read_text() == f"{backup_dir}\n"
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    folder.rmdir()  # the target was unmounted: the mount point is empty
    with pytest.raises(render_core.RenderError, match="not mounted"):
        render_core.ensure_lifecycle_journal(config)
    assert not folder.exists()
    # Mounted again: render goes on.
    folder.mkdir(mode=0o700)
    render_core.ensure_lifecycle_journal(config)


def test_render_sets_up_the_journal_on_a_new_target(tmp_path):
    """An operator who points PAPAIA_BACKUP_DIR at another (existing) target gets the
    journal folder there; the service delivers its local copy into it."""
    config, first, second = tmp_path / "config", tmp_path / "one", tmp_path / "two"
    first.mkdir()
    second.mkdir()
    _journal_env(config, first)
    render_core.ensure_lifecycle_journal(config)
    _journal_env(config, second)
    render_core.ensure_lifecycle_journal(config)
    assert (second / "erasure-journal").is_dir()
    assert (config / "security" / "erasure-journal-target").read_text() == f"{second}\n"


def test_render_refuses_an_erasure_key_others_can_read(tmp_path):
    backup_dir = tmp_path / "backup"
    backup_dir.mkdir()
    (tmp_path / ".env").write_text(
        f"PAPAIA_BACKUP_DIR={backup_dir}\nCOMPOSE_PROFILES=keycloak,lifecycle\n"
    )
    render_core.ensure_lifecycle_journal(tmp_path)
    key = tmp_path / "security" / "erasure-hmac"
    key.chmod(0o644)
    with pytest.raises(render_core.RenderError, match="erasure-hmac"):
        render_core.ensure_lifecycle_journal(tmp_path)


def _writer_addon(tmp_path: Path, *, active: bool = True, writers: bool = True) -> Path:
    """A configuration without the lifecycle profile and without a backup target, and one
    add-on `mod`; with `writers` its manifest names the service of the reserved action
    `erasure-replay`, an erasure writer (lib/erasure_journal.py)."""
    config, addon = tmp_path / "config", tmp_path / "mod"
    config.mkdir()
    addon.mkdir()
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak,egress\n")
    manifest: dict = {"name": "mod"}
    if writers:
        manifest["actions"] = {"erasure-replay": {"service": "mod-api"}}
    (addon / "papaia-app.yaml").write_text(yaml.safe_dump(manifest))
    (addon / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {"mod-api": {"image": "x"}, "mod-db": {"image": "x"}}})
    )
    (config / "deployment.yaml").write_text(
        yaml.safe_dump({"addons": [{"name": "mod", "path": str(addon), "active": active}]})
    )
    return config


def test_render_makes_the_erasure_key_for_an_addon_with_erasure_writers_without_the_profile(
    tmp_path,
):
    """An add-on with erasure writers mounts the installation key whether or not the
    lifecycle profile is on; without the key Docker made a directory in its place and the
    add-on's key copy failed. The journal folder and the backup target stay untouched."""
    config = _writer_addon(tmp_path)
    render_core.ensure_lifecycle_journal(config, tmp_path / "repo")
    key = config / "security" / "erasure-hmac"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert len(lc.read_erasure_key(key)) == 32
    assert not (config / "security" / "erasure-journal-target").exists()
    before = key.read_bytes()
    render_core.ensure_lifecycle_journal(config, tmp_path / "repo")
    assert key.read_bytes() == before


@pytest.mark.parametrize(
    ("active", "writers"), [(False, True), (True, False)], ids=["inactive", "no-writers"]
)
def test_render_makes_no_erasure_key_without_the_profile_and_without_a_writer(
    tmp_path, active, writers
):
    config = _writer_addon(tmp_path, active=active, writers=writers)
    render_core.ensure_lifecycle_journal(config, tmp_path / "repo")
    assert not (config / "security" / "erasure-hmac").exists()


def test_render_replaces_the_empty_directory_docker_left_in_place_of_the_key(tmp_path, capsys):
    config = _writer_addon(tmp_path)
    key = config / "security" / "erasure-hmac"
    key.mkdir(parents=True)  # what a bind mount of a missing source leaves behind
    render_core.ensure_lifecycle_journal(config, tmp_path / "repo")
    assert stat.S_ISREG(os.lstat(key).st_mode)
    assert len(lc.read_erasure_key(key)) == 32
    assert "removed the empty directory" in capsys.readouterr().err


def test_render_refuses_a_directory_with_content_in_place_of_the_key(tmp_path):
    config = _writer_addon(tmp_path)
    key = config / "security" / "erasure-hmac"
    key.mkdir(parents=True)
    (key / "note").write_text("kept\n")
    with pytest.raises(render_core.RenderError, match="not empty"):
        render_core.ensure_lifecycle_journal(config, tmp_path / "repo")
    assert (key / "note").read_text() == "kept\n"


# ─────────────────────────────────────────────────────────────────────────
# in-memory Keycloak
# ─────────────────────────────────────────────────────────────────────────


PERSONS_GROUP_ID = "6f1c2b9e-0d4a-4c1e-9a77-3b5e8d2f4a10"


class FakeKeycloak:
    """The admin endpoints papaia-lifecycle uses, with a log of every call."""

    def __init__(self) -> None:
        self.users: dict[str, dict] = {}
        self.consents: dict[str, list[str]] = {}
        self.events: list[dict] = []
        self.user_events: list[dict] = []
        self.calls: list[tuple[str, str]] = []
        self.forbidden: set[str] = set()
        self.fail_logout = False
        self.fail_logout_for: set[str] = set()
        self.fail_consent_delete_for: set[str] = set()
        self.events_error: Exception | None = None
        # The user id of the service account itself (`sub` of its token).
        self.actor_id = SERVICE_USER
        self.users_error: Exception | None = None
        # (account, client) -> createdDate of the consent in ms; 0 when not given.
        self.created: dict[tuple[str, str], int] = {}
        self.extra_listed: list[object] = []
        # The id of papaia-persons as the realm sync writes it next to the account key.
        self.group_id: str | None = PERSONS_GROUP_ID
        # What the realm answers for an account that does not exist: 404, or 403 with
        # fine-grained admin permissions on (the account is not in a group it may see).
        self.missing_status = 404

    def persons_group(self) -> str:
        if self.group_id is None:
            raise lc.LifecycleError("the id of the persons group is not known")
        return self.group_id

    def add_user(self, uid: str, *, enabled: bool = True, consents=("flow-engine",)) -> None:
        self.users[uid] = {"id": uid, "username": f"u-{uid[:4]}", "enabled": enabled}
        self.consents[uid] = list(consents)

    def grant(self, uid: str, client: str, created_ms: int) -> None:
        self.consents[uid].append(client)
        self.created[(uid, client)] = created_ms

    def _members(self, q: dict) -> list:
        """`GET /groups/<persons>/members`: the members of papaia-persons (not the
        forbidden ones, which are outside the group), brief and paged. The endpoint has
        no filter by state."""
        if self.users_error is not None:
            raise self.users_error
        rows: list = [
            {k: u[k] for k in ("id", "username", "email", "enabled") if k in u}
            for uid, u in sorted(self.users.items())
            if uid not in self.forbidden
        ]
        rows.extend(self.extra_listed)
        first, size = int(q.get("first", "0")), int(q.get("max", "100"))
        return rows[first : first + size]

    def event(self, op: str, uid: str, ms: int, eid: str | None = None, path=None) -> None:
        self.events.append(
            {
                "id": eid or f"e{len(self.events):04d}",
                "time": ms,
                "operationType": op,
                "resourceType": "USER",
                "resourcePath": path or f"users/{uid}",
            }
        )

    def admin_event(self, op: str, rtype: str, path: str, ms: int, actor: str | None = None):
        row = {
            "id": f"e{len(self.events):04d}",
            "time": ms,
            "operationType": op,
            "resourceType": rtype,
            "resourcePath": path,
        }
        if actor is not None:
            row["authDetails"] = {"realmId": "papaia", "userId": actor}
        self.events.append(row)

    def user_event(self, etype: str, uid: str, ms: int, *, client="account", details=None):
        """A user event as Keycloak stores it (GET /events): no resource path."""
        self.user_events.append(
            {
                "id": f"u{len(self.user_events):04d}",
                "time": ms,
                "type": etype,
                "realmId": "papaia",
                "clientId": client,
                "userId": uid,
                "sessionId": "s-1",
                "ipAddress": "192.0.2.10",
                "details": details,
            }
        )

    def call(self, method: str, path: str, body=None):
        self.calls.append((method, path))
        base, _, query = path.partition("?")
        parts = base.strip("/").split("/")
        if parts in (["admin-events"], ["events"]):
            if self.events_error is not None:
                raise self.events_error
            q = urllib.parse.parse_qs(query)
            since = int(q.get("dateFrom", ["0"])[0])
            first, size = int(q.get("first", ["0"])[0]), int(q.get("max", ["100"])[0])
            source = self.events if parts == ["admin-events"] else self.user_events
            wanted = set(q.get("type", []))

            # A malformed time (a broken answer) is handed over as it is.
            def when(e):
                return e["time"] if isinstance(e["time"], int) else since

            rows = sorted(
                (e for e in source if when(e) >= since and (not wanted or e["type"] in wanted)),
                key=when,
            )
            return rows[first : first + size]
        if parts == ["users"]:
            # As the live Keycloak answers svc-papaia-lifecycle: the group permission
            # (view-members) does not cover the user search, nor a group lookup.
            raise lc.HttpError(403)
        if parts[0] == "groups":
            if parts != ["groups", PERSONS_GROUP_ID, "members"] or method != "GET":
                raise lc.HttpError(403)
            return self._members(dict(p.split("=", 1) for p in query.split("&") if "=" in p))
        uid = parts[1]
        if uid in self.forbidden:
            raise lc.HttpError(403)
        if uid not in self.users:
            raise lc.HttpError(self.missing_status)
        if len(parts) == 2 and method == "GET":
            return dict(self.users[uid])
        if len(parts) == 2 and method == "PUT":
            self.users[uid].update(body)
            return None
        if parts[2:] == ["logout"]:
            if self.fail_logout or uid in self.fail_logout_for:
                raise lc.HttpError(500)
            return None
        if parts[2:] == ["consents"]:
            return [
                {
                    "clientId": c,
                    "grantedClientScopes": [],
                    "createdDate": self.created.get((uid, c), 0),
                    "lastUpdatedDate": self.created.get((uid, c), 0),
                }
                for c in self.consents[uid]
            ]
        if parts[2] == "consents" and method == "DELETE":
            if uid in self.fail_consent_delete_for:
                raise lc.HttpError(500)
            self.consents[uid].remove(parts[3])
            self.created.pop((uid, parts[3]), None)
            return None
        raise AssertionError(f"unexpected call {method} {path}")


class Clock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _write_key(path: Path, key: bytes) -> Path:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, key.hex().encode("ascii") + b"\n")
    os.close(fd)
    return path


@pytest.fixture
def stack(tmp_path):
    key_dir, state_dir = tmp_path / "key", tmp_path / "state"
    key_dir.mkdir(mode=0o700)
    state_dir.mkdir()
    target, local = tmp_path / "backup" / "erasure-journal", key_dir / "erasure-journal"
    target.mkdir(parents=True)
    erasure_key = os.urandom(32)
    key_file = _write_key(tmp_path / "erasure-hmac", erasure_key)
    keycloak, clock, out = FakeKeycloak(), Clock(), io.StringIO()
    store = lc.Store(key_dir)
    publisher = lc.Publisher(state_dir, lc.Signer(key_dir))
    journal = lc.ErasureJournal(
        "identity",
        key=lc.read_erasure_key(key_file),
        target_dir=target,
        local_dir=local,
        clock=clock,
    )
    service = lc.Lifecycle(keycloak, store, publisher, out=out, clock=clock, journal=journal)
    return types.SimpleNamespace(
        keycloak=keycloak,
        clock=clock,
        out=out,
        store=store,
        service=service,
        state_dir=state_dir,
        key_dir=key_dir,
        journal=journal,
        target=target,
        local=local,
        erasure_key=erasure_key,
        key_file=key_file,
    )


def _settled(stack, *people: str, consents=("flow-engine",)) -> None:
    """Accounts active at start, the first round (with the reconciliation at start)
    done, then deactivated: what follows is the event path alone."""
    for uid in people:
        stack.keycloak.add_user(uid, consents=consents)
    stack.service.start()
    stack.service.step()
    stack.clock.now += lc.POLL_SECONDS
    for uid in people:
        stack.keycloak.users[uid]["enabled"] = False


def _per_account(calls: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Calls about one account (the reconciliation also lists the group's members)."""
    return [c for c in calls if c[1].startswith("/users/")]


def _rows(out: io.StringIO) -> list[dict]:
    return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]


def _published(state_dir: Path) -> dict:
    return json.loads((state_dir / lc.LIST_FILE).read_bytes())


# ─────────────────────────────────────────────────────────────────────────
# revocation
# ─────────────────────────────────────────────────────────────────────────


def test_deactivation_logs_out_removes_every_consent_and_lists_the_person(stack):
    """RE-05a: logout alone leaves offline sessions alive; every consent goes too."""
    kc = stack.keycloak
    kc.add_user(PERSON, enabled=False, consents=("flow-engine", "assist-gate"))
    kc.add_user(OTHER)
    stack.service.start()
    kc.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 500)
    kc.event("UPDATE", OTHER, int(stack.clock.now * 1000) + 600)
    stack.clock.now += 1
    stack.service.step()

    assert ("POST", f"/users/{PERSON}/logout") in kc.calls
    assert kc.consents[PERSON] == []
    assert kc.consents[OTHER] == ["flow-engine"]
    assert not any(c[1].startswith(f"/users/{OTHER}/") for c in kc.calls)
    doc = _published(stack.state_dir)
    assert set(doc) == {"seq", "issued_at", "entries"}
    assert doc["entries"] == [{"sub": PERSON, "since": 1_800_000_001, "reason": "account_disabled"}]


def test_every_write_is_one_audit_row_with_one_correlation_id(stack):
    kc = stack.keycloak
    _settled(stack, PERSON, consents=("flow-engine", "assist-gate"))
    kc.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    stack.service.step()
    rows = [r for r in _rows(stack.out) if r["object_ref"]["id"] == PERSON]
    assert [r["operation"] for r in rows] == [
        "lifecycle.logout",
        "lifecycle.consent_delete",
        "lifecycle.consent_delete",
    ]
    assert len({r["correlation_id"] for r in rows}) == 1
    assert {r["detail"]["client"] for r in rows[1:]} == {"flow-engine", "assist-gate"}
    for row in _rows(stack.out):
        assert row["format"] == "papaia.audit/1"
        assert row["writer"] == "papaia-lifecycle"
        assert row["service_account"] == "svc-papaia-lifecycle"
        assert row["result"] == "allowed"
    assert [r["event"] for r in rows] == ["operation", "delegation_revoked", "delegation_revoked"]
    issued = [r for r in _rows(stack.out) if r["operation"] == "lifecycle.revocation_list"]
    assert len(issued) == 2  # the first list at start, the list with the person


def test_a_deleted_account_is_listed_without_calls(stack):
    kc = stack.keycloak
    stack.service.start()
    kc.event("DELETE", PERSON, int(stack.clock.now * 1000) + 10)
    before = len(kc.calls)
    stack.service.step()
    assert _per_account(kc.calls[before:]) == []
    assert _published(stack.state_dir)["entries"][0]["reason"] == "account_deleted"


def test_an_update_of_an_active_account_changes_nothing(stack):
    kc = stack.keycloak
    kc.add_user(PERSON)
    stack.service.start()
    kc.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    stack.service.step()
    assert ("POST", f"/users/{PERSON}/logout") not in kc.calls
    assert _published(stack.state_dir)["entries"] == []


def test_an_event_is_handled_once(stack):
    kc = stack.keycloak
    _settled(stack, PERSON)
    kc.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    stack.service.step()
    stack.clock.now += 20
    stack.service.step()
    assert kc.calls.count(("POST", f"/users/{PERSON}/logout")) == 1


def test_a_failed_revocation_keeps_the_entry_and_is_retried(stack):
    kc = stack.keycloak
    kc.add_user(PERSON, enabled=False)
    kc.fail_logout = True
    stack.service.start()
    kc.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    stack.service.step()
    assert _published(stack.state_dir)["entries"][0]["sub"] == PERSON
    errors = [r for r in _rows(stack.out) if r["result"] == "error"]
    assert errors and errors[0]["error_code"] == "http_500"
    kc.fail_logout = False
    stack.clock.now += 20
    stack.service.step()
    assert kc.consents[PERSON] == []


def test_an_account_outside_the_persons_group_is_skipped_with_a_note(stack, capsys):
    kc = stack.keycloak
    kc.add_user(PERSON, enabled=False)
    kc.forbidden.add(PERSON)
    stack.service.start()
    kc.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    stack.service.step()
    assert "outside the group" in capsys.readouterr().err
    assert _published(stack.state_dir)["entries"] == []
    # The gap is visible: one audit row and a count in health.
    skipped = [r for r in _rows(stack.out) if r["operation"] == "lifecycle.revoke"]
    assert len(skipped) == 1
    assert skipped[0]["result"] == "denied"
    assert skipped[0]["error_code"] == "http_403"
    assert skipped[0]["object_ref"] == {"type": "user", "id": PERSON}
    _, report = lc.health(stack.state_dir, stack.key_dir, now=stack.clock.now)
    assert report["skipped_revocations"] == 1
    # The same event is not counted twice.
    stack.clock.now += 20
    stack.service.step()
    assert len([r for r in _rows(stack.out) if r["operation"] == "lifecycle.revoke"]) == 1


def test_a_revocation_that_keeps_failing_does_not_hold_up_later_ones(stack):
    """After a few attempts a failing event is parked: later deactivations go ahead, the
    parked one is tried again on every poll and health warns while it is parked."""
    kc = stack.keycloak
    _settled(stack, PERSON, OTHER)
    kc.fail_logout_for.add(PERSON)
    kc.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    kc.event("UPDATE", OTHER, int(stack.clock.now * 1000) + 20)
    for _ in range(lc.MAX_EVENT_ATTEMPTS):
        stack.clock.now += lc.POLL_SECONDS
        stack.service.step()
    assert ("POST", f"/users/{OTHER}/logout") in kc.calls
    assert kc.consents[OTHER] == []
    subs = {e["sub"] for e in _published(stack.state_dir)["entries"]}
    assert subs == {PERSON, OTHER}
    parked = [r for r in _rows(stack.out) if r["operation"] == "lifecycle.revocation_parked"]
    assert len(parked) == 1 and parked[0]["object_ref"]["id"] == PERSON
    assert parked[0]["result"] == "error"
    code, report = lc.health(stack.state_dir, stack.key_dir, now=stack.clock.now)
    assert code == 1 and report["status"] == "warn"
    assert report["parked_revocations"] == 1
    # Keycloak recovers: the parked event is handled on the next poll and leaves the park.
    kc.fail_logout_for.clear()
    stack.clock.now += lc.POLL_SECONDS
    stack.service.step()
    assert kc.consents[PERSON] == []
    code, report = lc.health(stack.state_dir, stack.key_dir, now=stack.clock.now)
    assert code == 0 and report["parked_revocations"] == 0


def test_a_broken_answer_of_keycloak_does_not_stop_the_service(stack):
    stack.service.start()
    stack.keycloak.events_error = http.client.IncompleteRead(b"")
    stack.service.step()
    stack.keycloak.events_error = http.client.RemoteDisconnected("closed")
    stack.clock.now += lc.POLL_SECONDS
    stack.service.step()
    assert _published(stack.state_dir)["seq"] >= 1


def test_a_restart_does_not_hide_a_poll_that_keeps_failing(stack):
    stack.service.start()
    stack.service.step()
    stack.keycloak.events_error = lc.HttpError(503)
    stack.clock.now += 400
    again = lc.Lifecycle(
        stack.keycloak,
        lc.Store(stack.key_dir),
        lc.Publisher(stack.state_dir, lc.Signer(stack.key_dir)),
        out=io.StringIO(),
        clock=stack.clock,
    )
    again.start()
    again.step()
    code, report = lc.health(stack.state_dir, stack.key_dir, now=stack.clock.now)
    assert code == 1 and report["status"] == "fail"
    assert report["last_poll_age_seconds"] >= 400


@pytest.mark.parametrize(
    "path",
    ["users/../clients", "users/a/b", "users/", "clients/x", "users/" + "a" * 80, "users/ä"],
)
def test_malformed_events_are_ignored(stack, path):
    kc = stack.keycloak
    stack.service.start()
    kc.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10, path=path)
    before = len(kc.calls)
    stack.service.step()
    assert _per_account(kc.calls[before:]) == []


def test_a_malformed_consent_client_is_not_put_into_a_path(stack):
    kc = stack.keycloak
    kc.add_user(PERSON, enabled=False, consents=("../../clients", "flow-engine"))
    stack.service.start()
    kc.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    stack.service.step()
    assert not any("clients" in path.split("consents", 1)[-1] for _, path in kc.calls)
    assert kc.consents[PERSON] == ["../../clients"]


# ─────────────────────────────────────────────────────────────────────────
# erasure journal (source identity)
# ─────────────────────────────────────────────────────────────────────────


def _lines(folder: Path, source: str = "identity") -> list[dict]:
    path = folder / f"{source}.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()]


def _ref(key: bytes, sub: str) -> str:
    return hmac.new(key, sub.encode(), hashlib.sha256).hexdigest()


def _ms(stack, offset: int) -> int:
    return int(stack.clock.now * 1000) + offset


def test_deactivation_deletion_and_role_removal_each_write_one_entry(stack):
    """sicherheit §4.9 (1), RE-99: account states survive a restored snapshot like module
    deletions, so each one is one line of the journal `identity`, `seq` strictly rising."""
    kc = stack.keycloak
    kc.add_user(PERSON, enabled=False)
    kc.add_user(THIRD)
    stack.service.start()
    kc.event("UPDATE", PERSON, _ms(stack, 10))
    kc.event("DELETE", OTHER, _ms(stack, 20))
    kc.admin_event(
        "DELETE", "REALM_ROLE_MAPPING", f"users/{THIRD}/role-mappings/realm", _ms(stack, 30)
    )
    stack.clock.now += 1
    stack.service.step()

    lines = _lines(stack.target)
    assert [(e["kind"], e["subject_ref"]) for e in lines] == [
        ("account_disable", _ref(stack.erasure_key, PERSON)),
        ("account_delete", _ref(stack.erasure_key, OTHER)),
        ("role_revoke", _ref(stack.erasure_key, THIRD)),
    ]
    assert [e["seq"] for e in lines] == [1, 2, 3]
    assert [e["object_ref"] for e in lines] == ["account", "account", "realm-roles"]
    assert [e["reason"] for e in lines] == ["account_disabled", "account_deleted", "role_removed"]
    for entry in lines:
        assert set(entry) == {
            "id",
            "module",
            "seq",
            "kind",
            "object_ref",
            "subject_ref",
            "at",
            "reason",
        }
        assert entry["module"] == "identity"
        assert uuid.UUID(entry["id"]).version == 4
        assert entry["at"] == "2027-01-15T08:00:01.000Z"
    # The local copy holds the same lines; no file holds a sub in clear.
    assert _lines(stack.local) == lines
    for folder in (stack.target, stack.local):
        text = (folder / "identity.jsonl").read_text()
        assert PERSON not in text and OTHER not in text and THIRD not in text


def test_every_role_and_group_removal_names_its_scope(stack):
    kc = stack.keycloak
    kc.add_user(PERSON)
    stack.service.start()
    kc.admin_event(
        "DELETE",
        "CLIENT_ROLE_MAPPING",
        f"users/{PERSON}/role-mappings/clients/{CLIENT}",
        _ms(stack, 10),
    )
    kc.admin_event("DELETE", "GROUP_MEMBERSHIP", f"users/{PERSON}/groups/{GROUP}", _ms(stack, 20))
    # Granting a role or joining a group revokes nothing.
    kc.admin_event(
        "CREATE", "REALM_ROLE_MAPPING", f"users/{PERSON}/role-mappings/realm", _ms(stack, 30)
    )
    kc.admin_event("CREATE", "GROUP_MEMBERSHIP", f"users/{PERSON}/groups/{GROUP}", _ms(stack, 40))
    stack.service.step()
    lines = _lines(stack.target)
    assert [(e["kind"], e["object_ref"]) for e in lines] == [
        ("role_revoke", f"client-roles:{CLIENT}"),
        ("role_revoke", f"group:{GROUP}"),
    ]


def test_ended_sessions_and_reset_credentials_are_journaled(stack):
    """RE-103: a password reset or a removed second factor, and sessions ended by the
    administration. The service's own logout (it revokes after a deactivation) is not a
    second entry: the account_disable entry covers it."""
    kc = stack.keycloak
    kc.add_user(PERSON)
    kc.add_user(OTHER)
    kc.add_user(THIRD, enabled=False)
    stack.service.start()
    kc.admin_event("ACTION", "USER", f"users/{PERSON}/logout", _ms(stack, 10), actor=OTHER)
    kc.admin_event("ACTION", "USER", f"users/{PERSON}/reset-password", _ms(stack, 20), actor=OTHER)
    kc.admin_event("DELETE", "USER", f"users/{OTHER}/credentials/{CLIENT}", _ms(stack, 30))
    kc.event("UPDATE", THIRD, _ms(stack, 40))
    kc.admin_event("ACTION", "USER", f"users/{THIRD}/logout", _ms(stack, 50), actor=SERVICE_USER)
    stack.service.step()
    lines = _lines(stack.target)
    assert [(e["kind"], e["object_ref"], e["subject_ref"]) for e in lines] == [
        ("session_revoke", "sessions", _ref(stack.erasure_key, PERSON)),
        ("credential_reset", "password", _ref(stack.erasure_key, PERSON)),
        ("credential_reset", f"credential:{CLIENT}", _ref(stack.erasure_key, OTHER)),
        ("account_disable", "account", _ref(stack.erasure_key, THIRD)),
    ]
    # A deleted credential is not mistaken for a deleted account.
    assert _published(stack.state_dir)["entries"] == [
        {"sub": THIRD, "since": 1_800_000_001, "reason": "account_disabled"}
    ]


def test_the_service_asks_for_every_event_it_journals(stack):
    stack.service.start()
    stack.service.step()
    query = next(p for _, p in stack.keycloak.calls if p.startswith("/admin-events"))
    params = urllib.parse.parse_qs(query.partition("?")[2])
    assert set(params["resourceTypes"]) == {
        "USER",
        "REALM_ROLE_MAPPING",
        "CLIENT_ROLE_MAPPING",
        "GROUP_MEMBERSHIP",
    }
    assert set(params["operationTypes"]) == {"UPDATE", "DELETE", "ACTION"}


def test_a_persons_own_password_change_factor_removal_and_sign_out_are_journaled(stack):
    """RE-103, sicherheit §4.9 (1) and §1.12 Nr. 1: what a person does on their own
    account shows only in the user events. A restored snapshot must not bring back the
    old password or the removed factor, so each is one entry, like the admin's."""
    kc = stack.keycloak
    kc.add_user(PERSON)
    stack.service.start()
    kc.user_event(
        "UPDATE_PASSWORD",
        PERSON,
        _ms(stack, 10),
        client="account-console",
        details={"credential_type": "password", "username": "anna"},
    )
    kc.user_event(
        "REMOVE_CREDENTIAL",
        PERSON,
        _ms(stack, 20),
        details={"credential_type": "otp", "selected_credential_id": CLIENT},
    )
    # "Sign out all devices" ends every session: one LOGOUT per session, at one time.
    for _ in range(3):
        kc.user_event("LOGOUT", PERSON, _ms(stack, 30))
    # Signing out of one application is not ending every session.
    kc.user_event("LOGOUT", PERSON, _ms(stack, 40), client="flow-web")
    stack.service.step()
    ref = _ref(stack.erasure_key, PERSON)
    lines = _lines(stack.target)
    assert [(e["kind"], e["object_ref"], e["subject_ref"]) for e in lines] == [
        ("credential_reset", "password", ref),
        ("credential_reset", f"credential:{CLIENT}", ref),
        ("session_revoke", "sessions", ref),
    ]
    assert [e["seq"] for e in lines] == [1, 2, 3]
    journal = [r for r in _rows(stack.out) if r["operation"] == "lifecycle.journal"]
    assert [r["detail"]["kind"] for r in journal] == [e["kind"] for e in lines]
    assert len({r["correlation_id"] for r in journal}) == 3
    text = stack.out.getvalue() + (stack.target / "identity.jsonl").read_text()
    assert "192.0.2.10" not in text and "anna" not in text and PERSON not in text
    # Nothing is revoked in Keycloak for these: they are journaled only.
    assert not any(m != "GET" for m, _ in kc.calls)


def test_a_removed_credential_without_its_id_still_writes_an_entry(stack):
    kc = stack.keycloak
    kc.add_user(PERSON)
    stack.service.start()
    kc.user_event("REMOVE_CREDENTIAL", PERSON, _ms(stack, 10), details={"x": "../y"})
    kc.user_event("REMOVE_CREDENTIAL", PERSON, _ms(stack, 20), details=None)
    stack.service.step()
    assert [(e["kind"], e["object_ref"]) for e in _lines(stack.target)] == [
        ("credential_reset", "credential"),
        ("credential_reset", "credential"),
    ]


@pytest.mark.parametrize(
    "row",
    [
        {"type": "LOGIN"},
        {"type": "UPDATE_PASSWORD", "userId": "../users"},
        {"type": "UPDATE_PASSWORD", "userId": None},
        {"type": "UPDATE_PASSWORD", "time": "soon"},
        {"type": "REMOVE_CREDENTIAL", "details": {"selected_credential_id": "a/b"}, "userId": 5},
    ],
)
def test_malformed_user_events_are_ignored(stack, row):
    kc = stack.keycloak
    kc.add_user(PERSON)
    stack.service.start()
    kc.user_event("UPDATE_PASSWORD", PERSON, _ms(stack, 10))
    kc.user_events[0].update(row)
    stack.service.step()
    assert _lines(stack.target) == []


def test_the_service_asks_for_the_user_events_it_journals(stack):
    stack.service.start()
    stack.service.step()
    query = next(p for _, p in stack.keycloak.calls if p.startswith("/events?"))
    params = urllib.parse.parse_qs(query.partition("?")[2])
    assert set(params["type"]) == {"UPDATE_PASSWORD", "REMOVE_CREDENTIAL", "LOGOUT", "LOGIN"}
    assert params["direction"] == ["asc"]
    assert int(params["dateFrom"][0]) == int(stack.clock.now * 1000) - lc.FIRST_LOOKBACK_MS


def test_a_full_page_of_one_stream_holds_back_later_events_of_the_other(stack, monkeypatch):
    """Both streams share one read position: while one stream has more pages than one
    poll reads, events of the other stream after its last one wait for the next poll."""
    monkeypatch.setattr(lc, "EVENT_PAGE", 2)
    monkeypatch.setattr(lc, "MAX_EVENT_PAGES", 1)
    kc = stack.keycloak
    for uid in (PERSON, OTHER, THIRD):
        kc.add_user(uid)
    stack.service.start()
    for n, uid in enumerate((PERSON, OTHER, THIRD)):
        kc.admin_event(
            "DELETE", "GROUP_MEMBERSHIP", f"users/{uid}/groups/{GROUP}", _ms(stack, 10 * n + 10)
        )
    kc.user_event("UPDATE_PASSWORD", PERSON, _ms(stack, 25))
    stack.service.step()
    assert [e["kind"] for e in _lines(stack.target)] == ["role_revoke", "role_revoke"]
    stack.clock.now += lc.POLL_SECONDS
    stack.service.step()
    assert [e["kind"] for e in _lines(stack.target)] == [
        "role_revoke",
        "role_revoke",
        "credential_reset",
        "role_revoke",
    ]


def test_a_full_page_of_plain_sign_outs_does_not_stop_the_read_position(stack, monkeypatch):
    """Rows read but not journaled (plain sign-outs of one application) still move the
    read position: a later deletion is handled within the next polls."""
    monkeypatch.setattr(lc, "EVENT_PAGE", 2)
    monkeypatch.setattr(lc, "MAX_EVENT_PAGES", 1)
    kc = stack.keycloak
    kc.add_user(PERSON)
    stack.service.start()
    for n in range(3):
        kc.user_event("LOGOUT", PERSON, _ms(stack, 10 * n + 10), client="flow-web")
    kc.event("DELETE", PERSON, _ms(stack, 40))
    for _ in range(3):
        stack.service.step()
        stack.clock.now += lc.POLL_SECONDS
    assert [e["kind"] for e in _lines(stack.target)] == ["account_delete"]
    assert PERSON in {e["sub"] for e in _published(stack.state_dir)["entries"]}


def test_malformed_user_rows_do_not_stop_the_read_position(stack, monkeypatch):
    monkeypatch.setattr(lc, "EVENT_PAGE", 2)
    monkeypatch.setattr(lc, "MAX_EVENT_PAGES", 1)
    kc = stack.keycloak
    kc.add_user(PERSON)
    stack.service.start()
    for n in range(3):
        kc.user_event("LOGOUT", PERSON, _ms(stack, 10 * n + 10))
        kc.user_events[-1]["userId"] = "../users"
    kc.event("DELETE", PERSON, _ms(stack, 40))
    for _ in range(3):
        stack.service.step()
        stack.clock.now += lc.POLL_SECONDS
    assert [e["kind"] for e in _lines(stack.target)] == ["account_delete"]


def test_one_sign_out_of_all_devices_is_one_entry_across_milliseconds_and_polls(stack, monkeypatch):
    """Keycloak's logout loop can cross a millisecond and a page boundary: the LOGOUTs
    of one account close together are one entry; a later one is an entry again."""
    monkeypatch.setattr(lc, "EVENT_PAGE", 2)
    monkeypatch.setattr(lc, "MAX_EVENT_PAGES", 1)
    kc = stack.keycloak
    kc.add_user(PERSON)
    kc.add_user(OTHER)
    stack.service.start()
    for offset in (30, 31, 33):
        kc.user_event("LOGOUT", PERSON, _ms(stack, offset))
    kc.user_event("LOGOUT", OTHER, _ms(stack, 34))
    later = _ms(stack, 33) + lc.SIGN_OUT_MERGE_MS + 1
    kc.user_event("LOGOUT", PERSON, later)
    for _ in range(4):
        stack.service.step()
        stack.clock.now += lc.POLL_SECONDS
    assert [(e["kind"], e["subject_ref"]) for e in _lines(stack.target)] == [
        ("session_revoke", _ref(stack.erasure_key, PERSON)),
        ("session_revoke", _ref(stack.erasure_key, OTHER)),
        ("session_revoke", _ref(stack.erasure_key, PERSON)),
    ]


def test_journal_only_events_of_accounts_the_service_may_not_read_write_nothing(stack, capsys):
    """Only persons (members of papaia-persons) are journaled: service and admin accounts
    outside the group (403) write no entry, and neither does an account that is gone
    (404; its deletion is an entry of its own)."""
    kc = stack.keycloak
    kc.add_user(OTHER)
    kc.forbidden.add(OTHER)
    stack.service.start()
    for uid in (OTHER, PERSON):  # PERSON does not exist (any more)
        kc.admin_event(
            "DELETE", "REALM_ROLE_MAPPING", f"users/{uid}/role-mappings/realm", _ms(stack, 10)
        )
        kc.admin_event("ACTION", "USER", f"users/{uid}/logout", _ms(stack, 20), actor=THIRD)
        kc.admin_event("ACTION", "USER", f"users/{uid}/reset-password", _ms(stack, 30))
        kc.user_event("UPDATE_PASSWORD", uid, _ms(stack, 40))
    stack.service.step()
    assert _lines(stack.target) == []
    assert "outside the group of persons" in capsys.readouterr().err
    assert lc.Store(stack.key_dir).load()["parked"] == {}
    # Nothing counts as a skipped revocation: nothing was to be revoked.
    _, report = lc.health(stack.state_dir, stack.key_dir, now=stack.clock.now)
    assert report["skipped_revocations"] == 0


def test_an_account_that_stays_disabled_writes_one_entry(stack):
    """Editing a disabled account again revokes again, but the journal already holds the
    state; after a reactivation, the next deactivation is an entry again."""
    kc = stack.keycloak
    _settled(stack, PERSON)
    kc.event("UPDATE", PERSON, _ms(stack, 10))
    kc.event("UPDATE", PERSON, _ms(stack, 20))
    stack.service.step()
    assert [e["kind"] for e in _lines(stack.target)] == ["account_disable"]
    assert kc.calls.count(("POST", f"/users/{PERSON}/logout")) == 2
    kc.users[PERSON]["enabled"] = True
    kc.event("UPDATE", PERSON, _ms(stack, 30))
    stack.clock.now += lc.POLL_SECONDS
    stack.service.step()
    kc.users[PERSON]["enabled"] = False
    kc.event("UPDATE", PERSON, _ms(stack, 40_000))
    stack.clock.now += lc.POLL_SECONDS
    stack.service.step()
    assert [e["kind"] for e in _lines(stack.target)] == ["account_disable", "account_disable"]


def test_a_state_file_of_the_previous_version_is_read(stack):
    stack.service.start()
    path = stack.key_dir / lc.STATE_FILE
    doc = json.loads(path.read_text())
    del doc["journal_disabled"]
    path.write_text(json.dumps(doc))
    assert lc.Store(stack.key_dir).load()["journal_disabled"] == []


def test_an_active_account_and_an_unreadable_one_write_no_entry(stack):
    kc = stack.keycloak
    kc.add_user(PERSON)
    kc.add_user(OTHER, enabled=False)
    kc.forbidden.add(OTHER)
    stack.service.start()
    kc.event("UPDATE", PERSON, _ms(stack, 10))
    kc.event("UPDATE", OTHER, _ms(stack, 20))
    stack.service.step()
    assert _lines(stack.target) == []


def test_each_entry_is_one_audit_row_with_the_correlation_id_of_its_event(stack):
    kc = stack.keycloak
    kc.add_user(OTHER)
    _settled(stack, PERSON)
    kc.event("UPDATE", PERSON, _ms(stack, 10))
    kc.admin_event(
        "DELETE", "REALM_ROLE_MAPPING", f"users/{OTHER}/role-mappings/realm", _ms(stack, 20)
    )
    stack.service.step()
    rows = _rows(stack.out)
    journal = [r for r in rows if r["operation"] == "lifecycle.journal"]
    assert [r["object_ref"] for r in journal] == [
        {"type": "erasure_journal", "id": "identity:1"},
        {"type": "erasure_journal", "id": "identity:2"},
    ]
    assert [r["detail"] for r in journal] == [{"kind": "account_disable"}, {"kind": "role_revoke"}]
    assert all(r["effect"] == "write" and r["result"] == "allowed" for r in journal)
    logout = next(r for r in rows if r["operation"] == "lifecycle.logout")
    assert journal[0]["correlation_id"] == logout["correlation_id"]
    assert journal[1]["correlation_id"] != logout["correlation_id"]
    text = stack.out.getvalue()
    assert _ref(stack.erasure_key, PERSON) not in text


def test_seq_keeps_rising_across_a_restart(stack):
    kc = stack.keycloak
    stack.service.start()
    kc.event("DELETE", PERSON, _ms(stack, 10))
    stack.service.step()
    journal = lc.ErasureJournal(
        "identity",
        key=lc.read_erasure_key(stack.key_file),
        target_dir=stack.target,
        local_dir=stack.local,
    )
    again = lc.Lifecycle(
        kc,
        lc.Store(stack.key_dir),
        lc.Publisher(stack.state_dir, lc.Signer(stack.key_dir)),
        out=io.StringIO(),
        clock=stack.clock,
        journal=journal,
    )
    again.start()
    kc.event("DELETE", OTHER, _ms(stack, 20))
    stack.clock.now += lc.POLL_SECONDS
    again.step()
    assert [e["seq"] for e in _lines(stack.target)] == [1, 2]


def test_an_unreachable_target_buffers_the_entry_and_delivers_it_later(stack):
    """sicherheit §4.9: the revocation goes ahead, the entry waits in the local copy and
    health warns until it is at the target."""
    kc = stack.keycloak
    kc.add_user(PERSON, enabled=False)
    stack.service.start()
    stack.target.rename(stack.target.with_name("away"))
    kc.event("UPDATE", PERSON, _ms(stack, 10))
    stack.service.step()
    assert kc.consents[PERSON] == []
    assert [e["kind"] for e in _lines(stack.local)] == ["account_disable"]
    assert not stack.target.exists()  # never created by the writer
    code, report = lc.health(
        stack.state_dir, stack.key_dir, now=stack.clock.now, journal=stack.journal
    )
    assert code == 1 and report["status"] == "warn"
    assert report["journal_pending"] == 1 and report["journal_target"] == "unreachable"
    stack.target.with_name("away").rename(stack.target)
    stack.clock.now += lc.POLL_SECONDS
    stack.service.step()
    assert _lines(stack.target) == _lines(stack.local)
    assert [e["seq"] for e in _lines(stack.target)] == [1]
    code, report = lc.health(
        stack.state_dir, stack.key_dir, now=stack.clock.now, journal=stack.journal
    )
    assert code == 0 and report["journal_pending"] == 0 and report["journal_target"] == "ok"


def test_an_entry_buffered_on_an_older_local_copy_takes_the_next_seq_at_the_target(stack):
    """The local copy came back from a VM backup and lacks the target's last entry: the
    buffered entry reaches the target under the next free seq and keeps the one first
    handed out as provisional_seq (kit format), so no seq holds two entries."""
    kc = stack.keycloak
    stack.service.start()
    kc.event("DELETE", PERSON, _ms(stack, 10))
    stack.service.step()
    (stack.local / "identity.jsonl").write_bytes(b"")
    stack.target.rename(stack.target.with_name("away"))
    kc.event("DELETE", OTHER, _ms(stack, 20))
    stack.clock.now += lc.POLL_SECONDS
    stack.service.step()
    assert [e["seq"] for e in _lines(stack.local)] == [1]
    stack.target.with_name("away").rename(stack.target)
    stack.clock.now += lc.POLL_SECONDS
    stack.service.step()
    target = _lines(stack.target)
    assert [(e["seq"], e.get("provisional_seq")) for e in target] == [(1, None), (2, 1)]
    assert target[1]["subject_ref"] == _ref(stack.erasure_key, OTHER)
    assert stack.journal.status() == {"local": "ok", "target": "ok", "pending": 0}
    # The local copy stays usable: the next entry follows the target's last seq.
    kc.event("DELETE", THIRD, _ms(stack, 30))
    stack.clock.now += lc.POLL_SECONDS
    stack.service.step()
    assert [e["seq"] for e in _lines(stack.target)] == [1, 2, 3]


def test_a_damaged_target_is_not_taken_as_delivered(stack):
    kc = stack.keycloak
    stack.service.start()
    (stack.target / "identity.jsonl").write_text('{"id": "x"}\n')
    kc.event("DELETE", PERSON, _ms(stack, 10))
    stack.service.step()
    assert stack.journal.status() == {"local": "ok", "target": "corrupt", "pending": 1}
    assert (stack.target / "identity.jsonl").read_text() == '{"id": "x"}\n'


def test_a_broken_local_copy_parks_the_event_and_later_revocations_go_ahead(stack):
    """Without a local copy no entry is safe: the event is retried and parked, while the
    revocation of later deactivations goes on."""
    kc = stack.keycloak
    kc.add_user(PERSON)
    kc.add_user(OTHER, enabled=False)
    stack.service.start()
    (stack.local / "identity.jsonl").write_text("not json\n")
    kc.admin_event("DELETE", "GROUP_MEMBERSHIP", f"users/{PERSON}/groups/{GROUP}", _ms(stack, 10))
    kc.event("UPDATE", OTHER, _ms(stack, 20))
    # Each event is tried MAX_EVENT_ATTEMPTS times before it is parked.
    for _ in range(2 * lc.MAX_EVENT_ATTEMPTS):
        stack.clock.now += lc.POLL_SECONDS
        stack.service.step()
    assert kc.consents[OTHER] == []
    state = lc.Store(stack.key_dir).load()
    assert len(state["parked"]) == 2
    # The copy is repaired: both parked events are journaled on the next poll.
    (stack.local / "identity.jsonl").write_text("")
    stack.clock.now += lc.POLL_SECONDS
    stack.service.step()
    assert [e["kind"] for e in _lines(stack.target)] == ["role_revoke", "account_disable"]
    assert lc.Store(stack.key_dir).load()["parked"] == {}


def test_a_parked_event_from_an_earlier_version_is_still_retried(stack):
    stack.service.start()
    path = stack.key_dir / lc.STATE_FILE
    doc = json.loads(path.read_text())
    doc["parked"] = {"e0001": {"time": _ms(stack, 0), "sub": PERSON, "op": "DELETE"}}
    path.write_text(json.dumps(doc))
    stack.service.step()
    assert [e["kind"] for e in _lines(stack.target)] == ["account_delete"]
    assert lc.Store(stack.key_dir).load()["parked"] == {}


def test_kinds_are_checked_per_source(stack, tmp_path):
    key = lc.read_erasure_key(stack.key_file)

    def journal(source: str):
        return lc.ErasureJournal(source, key=key, target_dir=stack.target, local_dir=stack.local)

    with pytest.raises(lc.LifecycleError, match="not allowed"):
        stack.journal.record("erase", object_ref="account", sub=PERSON, reason="art17")
    with pytest.raises(lc.LifecycleError, match="not allowed"):
        journal("core-chat").record("account_disable", object_ref="x", sub=PERSON, reason="r")
    chat = journal("core-chat").record(
        "erase_subject", object_ref="chat", sub=PERSON, reason="art17"
    )
    key_entry = journal("model-gateway").record(
        "key_revoke", object_ref="key:mod-flow", sub=PERSON, reason="rotation"
    )
    assert chat["seq"] == key_entry["seq"] == 1  # seq per source
    assert _lines(stack.target, "core-chat")[0]["kind"] == "erase_subject"
    assert _lines(stack.target, "model-gateway")[0]["kind"] == "key_revoke"
    with pytest.raises(lc.LifecycleError, match="source"):
        journal("flow")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("object_ref", "two words"),
        ("object_ref", ""),
        ("object_ref", "x" * 300),
        ("reason", "Free text"),
        ("sub", ""),
        ("sub", "a\nb"),
    ],
)
def test_entry_fields_are_checked_at_the_boundary(stack, field, value):
    args = {"object_ref": "account", "sub": PERSON, "reason": "account_disabled"}
    args[field] = value
    with pytest.raises(lc.LifecycleError):
        stack.journal.record("account_disable", **args)
    assert _lines(stack.local) == []


@pytest.mark.parametrize(
    ("content", "mode"),
    [
        (b"ab" * 32 + b"\n", 0o644),
        (b"ab" * 31 + b"\n", 0o600),
        (b"xy" * 32 + b"\n", 0o600),
        (b"a" * 65, 0o600),  # odd number of digits
        (os.urandom(32), 0o600),
    ],
)
def test_the_erasure_key_file_must_be_private_hex_of_at_least_32_bytes(tmp_path, content, mode):
    path = tmp_path / "erasure-hmac"
    path.write_bytes(content)
    path.chmod(mode)
    with pytest.raises(lc.LifecycleError):
        lc.read_erasure_key(path)


def test_the_writer_never_leaves_a_torn_line(stack):
    stack.service.start()
    (stack.local / "identity.jsonl").write_bytes(b'{"id": "torn')
    entry = stack.journal.record("account_delete", object_ref="account", sub=PERSON, reason="r")
    assert entry["seq"] == 1
    assert [e["seq"] for e in _lines(stack.local)] == [1]


# ─────────────────────────────────────────────────────────────────────────
# signed revocation list
# ─────────────────────────────────────────────────────────────────────────


def test_the_list_is_signed_with_ed25519_and_verifies(stack):
    stack.service.start()
    data = (stack.state_dir / lc.LIST_FILE).read_bytes()
    sig = (stack.state_dir / lc.SIG_FILE).read_bytes()
    pub = (stack.state_dir / lc.PUB_FILE).read_bytes()
    assert len(sig) == 64
    assert b"PRIVATE" not in pub
    assert lc.verify(data, sig, pub)
    assert not lc.verify(data.replace(b'"entries"', b'"entries" '), sig, pub)


def test_the_list_files_are_readable_by_modules_and_the_key_is_not(stack):
    stack.service.start()
    for name in (lc.LIST_FILE, lc.SIG_FILE, lc.PUB_FILE):
        assert stat.S_IMODE((stack.state_dir / name).stat().st_mode) == 0o644
    key = stack.key_dir / lc.KEY_FILE
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert not any(p.name == lc.KEY_FILE for p in stack.state_dir.iterdir())


def test_the_volume_of_the_add_ons_gets_the_same_three_files_and_nothing_else(stack, tmp_path):
    addons = tmp_path / "addons"
    addons.mkdir()
    stack.service.publisher.addon_dir = addons

    stack.service.start()

    names = {lc.LIST_FILE, lc.SIG_FILE, lc.PUB_FILE}
    assert {p.name for p in addons.iterdir()} == names
    for name in names:
        assert (addons / name).read_bytes() == (stack.state_dir / name).read_bytes()
        assert stat.S_IMODE((addons / name).stat().st_mode) == 0o644


def test_the_service_is_started_with_the_folder_of_the_add_ons():
    command = _compose()["services"]["papaia-lifecycle"]["command"]
    args = lc._parser().parse_args(command[3:])
    assert args.addon_dir == Path("/var/lib/papaia-revocations")


def test_the_list_is_reissued_every_15_seconds_with_a_new_seq(stack):
    stack.service.start()
    first = _published(stack.state_dir)
    stack.clock.now += 5
    stack.service.step()
    assert _published(stack.state_dir) == first
    stack.clock.now += 11
    stack.service.step()
    second = _published(stack.state_dir)
    assert second["seq"] == first["seq"] + 1
    assert second["issued_at"] == first["issued_at"] + 16
    # Reissue without change is not a write of new content: no further audit row.
    issued = [r for r in _rows(stack.out) if r["operation"] == "lifecycle.revocation_list"]
    assert len(issued) == 1


def test_the_list_matches_the_kit_format(stack):
    stack.keycloak.add_user(PERSON, enabled=False)
    stack.service.start()
    stack.keycloak.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    stack.service.step()
    doc = _published(stack.state_dir)
    assert isinstance(doc["seq"], int) and doc["seq"] >= 1
    assert isinstance(doc["issued_at"], int)
    for entry in doc["entries"]:
        assert set(entry) == {"sub", "since", "reason"}
        assert isinstance(entry["since"], int)


def test_global_since_is_set_once_and_never_moves_back(stack):
    stack.service.start()
    assert stack.service.set_global_since(1_800_000_100)
    stack.service.reissue()
    assert _published(stack.state_dir)["global_since"] == 1_800_000_100
    assert not stack.service.set_global_since(1_700_000_000)
    stack.service.reissue()
    assert _published(stack.state_dir)["global_since"] == 1_800_000_100
    rows = [r for r in _rows(stack.out) if r["operation"] == "lifecycle.global_since"]
    assert len(rows) == 1


def test_global_since_far_in_the_future_is_refused(stack):
    """global_since never moves back: a typo would refuse every token until the state
    file is edited by hand."""
    stack.service.start()
    with pytest.raises(lc.LifecycleError, match="future"):
        stack.service.set_global_since(int(stack.clock.now) + lc.GLOBAL_SINCE_SKEW_SECONDS + 1)
    assert stack.service.set_global_since(int(stack.clock.now) + lc.GLOBAL_SINCE_SKEW_SECONDS)
    assert lc.Store(stack.key_dir).load()["global_since"] == (
        int(stack.clock.now) + lc.GLOBAL_SINCE_SKEW_SECONDS
    )


def test_global_since_from_a_second_process_is_audited_by_the_running_service(stack):
    """`docker compose exec ... global-since` is a second process: its output is not the
    container log. The running service publishes the change and writes both rows."""
    stack.service.start()
    cli_out = io.StringIO()
    cli = lc.Lifecycle(
        None,
        lc.Store(stack.key_dir),
        lc.Publisher(stack.state_dir, lc.Signer(stack.key_dir)),
        out=cli_out,
        clock=stack.clock,
    )
    assert cli.set_global_since(1_800_000_050)
    assert cli_out.getvalue() == ""
    stack.service.step()
    assert _published(stack.state_dir)["global_since"] == 1_800_000_050
    rows = _rows(stack.out)
    since = [r for r in rows if r["operation"] == "lifecycle.global_since"]
    assert len(since) == 1 and since[0]["detail"] == {"global_since": 1_800_000_050}
    issued = [r for r in rows if r["operation"] == "lifecycle.revocation_list"]
    assert len(issued) == 2  # the first list at start, the list with global_since
    # A restart of the service does not write the row again.
    again = lc.Lifecycle(
        stack.keycloak,
        lc.Store(stack.key_dir),
        lc.Publisher(stack.state_dir, lc.Signer(stack.key_dir)),
        out=io.StringIO(),
        clock=stack.clock,
    )
    again.start()
    assert "lifecycle.global_since" not in again.out.getvalue()


def test_the_global_since_command_waits_for_the_running_service(stack, capsys, monkeypatch):
    stack.service.start()
    monkeypatch.setattr(lc, "GLOBAL_SINCE_WAIT_SECONDS", 0)
    code = lc.main(
        [
            "global-since",
            f"--key-dir={stack.key_dir}",
            f"--state-dir={stack.state_dir}",
            f"--at={int(lc.time.time())}",
        ]
    )
    assert code == 0
    assert "not yet published" in capsys.readouterr().out
    code = lc.main(
        [
            "global-since",
            f"--key-dir={stack.key_dir}",
            f"--state-dir={stack.state_dir}",
            f"--at={int(lc.time.time()) + 10 * lc.GLOBAL_SINCE_SKEW_SECONDS}",
        ]
    )
    assert code == 1


def test_the_state_survives_a_restart(stack):
    _settled(stack, PERSON)
    stack.keycloak.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    stack.service.step()
    seq = _published(stack.state_dir)["seq"]
    again = lc.Lifecycle(
        stack.keycloak,
        lc.Store(stack.key_dir),
        lc.Publisher(stack.state_dir, lc.Signer(stack.key_dir)),
        out=io.StringIO(),
        clock=stack.clock,
    )
    again.start()
    doc = _published(stack.state_dir)
    assert doc["seq"] == seq + 1
    assert doc["entries"][0]["sub"] == PERSON
    assert stack.keycloak.calls.count(("POST", f"/users/{PERSON}/logout")) == 1


def test_a_state_file_with_unknown_fields_is_refused(stack):
    stack.service.start()
    path = stack.key_dir / lc.STATE_FILE
    doc = json.loads(path.read_text())
    doc["extra"] = 1
    path.write_text(json.dumps(doc))
    with pytest.raises(lc.LifecycleError):
        lc.Store(stack.key_dir).load()


def test_an_entry_outlives_the_longest_delegation(stack):
    """A delegation may live 365 days (delegations.max_days, E-22): a revoked person stays
    on the list at least that long, so no token of such a delegation is accepted again."""
    assert lc.ENTRY_RETENTION_SECONDS >= 366 * 24 * 3600
    stack.keycloak.add_user(PERSON, enabled=False)
    stack.service.start()
    stack.keycloak.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    stack.service.step()
    stack.clock.now += 365 * 24 * 3600
    stack.service.step()
    assert [e["sub"] for e in _published(stack.state_dir)["entries"]] == [PERSON]


def test_old_entries_are_dropped_after_the_retention(stack):
    stack.keycloak.add_user(PERSON, enabled=False)
    stack.service.start()
    stack.keycloak.event("UPDATE", PERSON, int(stack.clock.now * 1000) + 10)
    stack.service.step()
    stack.clock.now += lc.ENTRY_RETENTION_SECONDS + 60
    stack.service.step()
    assert _published(stack.state_dir)["entries"] == []


# ─────────────────────────────────────────────────────────────────────────
# health
# ─────────────────────────────────────────────────────────────────────────


def test_health_reports_the_age_of_the_list(stack):
    stack.service.start()
    stack.service.step()
    code, report = lc.health(stack.state_dir, stack.key_dir, now=stack.clock.now + 7)
    assert code == 0
    assert report["status"] == "ok"
    assert report["revocations_age_seconds"] == 7


def test_health_fails_for_an_old_list(stack):
    stack.service.start()
    stack.service.step()
    code, report = lc.health(stack.state_dir, stack.key_dir, now=stack.clock.now + 61)
    assert code == 1 and report["status"] == "warn"
    code, report = lc.health(stack.state_dir, stack.key_dir, now=stack.clock.now + 301)
    assert code == 1 and report["status"] == "fail"


def test_health_fails_for_a_list_that_does_not_verify(stack):
    stack.service.start()
    path = stack.state_dir / lc.LIST_FILE
    path.write_bytes(path.read_bytes().replace(b'"entries":[]', b'"entries":[ ]'))
    code, report = lc.health(stack.state_dir, stack.key_dir, now=stack.clock.now)
    assert code == 1 and report["status"] == "fail"


def test_health_fails_without_a_recent_poll(stack):
    stack.service.start()
    stack.clock.now += 400
    stack.service.reissue()  # the list stays fresh while Keycloak is not read
    code, report = lc.health(stack.state_dir, stack.key_dir, now=stack.clock.now)
    assert code == 1
    assert report["last_poll_age_seconds"] >= 400


# ─────────────────────────────────────────────────────────────────────────
# boundaries
# ─────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "url",
    ["http://keycloak:8080", "ftp://keycloak", "https://", "https://kc/x?y", "http://10.0.0.1"],
)
def test_keycloak_url_is_https_or_loopback(url):
    with pytest.raises(lc.LifecycleError):
        lc.keycloak_url(url)


@pytest.mark.parametrize("url", ["https://keycloak:8443", "http://127.0.0.1:58540"])
def test_keycloak_url_accepted(url):
    assert lc.keycloak_url(url) == url


def test_the_client_assertion_is_es256_with_the_account_key(tmp_path):
    folder = tmp_path / "account"
    folder.mkdir(mode=0o700)
    pem = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        capture_output=True,
        check=True,
    ).stdout
    fd = os.open(folder / "private-key.pem", os.O_WRONLY | os.O_CREAT, 0o600)
    os.write(fd, pem)
    os.close(fd)
    account = lc.AccountKey(folder)
    token = account.assertion("https://auth.example.org/realms/papaia", now=1_800_000_000)
    header, claims, signature = token.split(".")
    decode = lc.b64decode
    assert json.loads(decode(header)) == {"alg": "ES256", "kid": account.kid, "typ": "JWT"}
    body = json.loads(decode(claims))
    assert body["iss"] == body["sub"] == "svc-papaia-lifecycle"
    assert body["exp"] - body["iat"] <= 60
    assert len(decode(signature)) == 64


def test_main_rejects_unknown_arguments():
    with pytest.raises(SystemExit):
        lc.main(["run", "--unknown"])


# ─────────────────────────────────────────────────────────────────────────
# realm switches of the account
# ─────────────────────────────────────────────────────────────────────────


def _switches(fake: FakeRealm, *, apply: bool = True) -> list:
    run = la._Align(fake.call, None, apply, None)
    run.realm_switches()
    return run.act.changes


def test_admin_events_are_stored_for_seven_days_only():
    """Admin events carry actor, address and resource path: Keycloak keeps them 7 days
    (sicherheit §1.12 events row, EXI-P08); papaia-audit is the record that lasts."""
    fake = FakeRealm()
    _switches(fake)
    assert fake.events_config["adminEventsEnabled"] is True
    assert fake.events_config["adminEventsDetailsEnabled"] is False
    assert fake.realm["attributes"]["adminEventsExpiration"] == str(7 * 24 * 3600)
    assert la.ADMIN_EVENTS_EXPIRATION == 7 * 24 * 3600
    assert _switches(fake, apply=False) == []


def test_a_retention_the_operator_set_is_kept():
    fake = FakeRealm()
    fake.realm["attributes"] = {"adminEventsExpiration": "86400", "other": "x"}
    _switches(fake)
    assert fake.realm["attributes"] == {"adminEventsExpiration": "86400", "other": "x"}


def test_unlimited_admin_events_get_the_retention():
    fake = FakeRealm()
    fake.events_config["adminEventsEnabled"] = True
    fake.realm["attributes"] = {"other": "x"}
    changes = _switches(fake)
    assert [c.action for c in changes if "retention" in c.action]
    assert fake.realm["attributes"] == {
        "adminEventsExpiration": str(la.ADMIN_EVENTS_EXPIRATION),
        "other": "x",
    }


@pytest.mark.parametrize("value", ["", "0", "-5", "x"])
def test_no_or_an_unlimited_retention_is_replaced(value):
    fake = FakeRealm()
    fake.realm["attributes"] = {"adminEventsExpiration": value}
    _switches(fake)
    assert fake.realm["attributes"]["adminEventsExpiration"] == str(la.ADMIN_EVENTS_EXPIRATION)


def test_the_realm_stores_the_user_events_the_service_journals():
    """sicherheit §1.12 Nr. 1, RE-103: a person's own password change, removed factor and
    ended sessions are user events; the realm stores those types (and no others for
    the service), kept like the sign-ins of service accounts."""
    fake = FakeRealm()
    changes = _switches(fake)
    assert any("user events" in c.action for c in changes)
    assert fake.events_config["eventsEnabled"] is True
    assert fake.events_config["enabledEventTypes"] == sorted(la.USER_EVENT_TYPES)
    assert set(la.USER_EVENT_TYPES) == set(lc.USER_EVENT_TYPES)
    assert fake.events_config["eventsExpiration"] == rs.EVENTS_EXPIRATION
    assert _switches(fake, apply=False) == []


def test_event_types_the_operator_chose_are_kept():
    fake = FakeRealm()
    fake.events_config.update(
        eventsEnabled=True, enabledEventTypes=["CLIENT_LOGIN", "LOGOUT"], eventsExpiration=3600
    )
    _switches(fake)
    assert fake.events_config["enabledEventTypes"] == sorted({"CLIENT_LOGIN", *la.USER_EVENT_TYPES})
    assert fake.events_config["eventsExpiration"] == 3600
    # The service-account sign-ins (realm sync) and these types live side by side.
    assert _switches(fake, apply=False) == []


# ─────────────────────────────────────────────────────────────────────────
# conformance with the kit's journal schema
# ─────────────────────────────────────────────────────────────────────────

KIT_DIR = os.environ.get("PAPAIA_KIT_DIR", "")


@pytest.mark.skipif(
    not KIT_DIR, reason="no papaia-kit checkout (PAPAIA_KIT_DIR) for the journal schema"
)
def test_every_line_the_writer_makes_matches_the_kit_schema(stack):
    """GV-25: the writer's lines are lines of the kit's erasure-journal-entry.v1, for every
    kind of every core source, also a renumbered entry with provisional_seq."""
    import jsonschema

    schema_path = Path(KIT_DIR) / "schemas" / "erasure-journal-entry.v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    key = lc.read_erasure_key(stack.key_file)
    for source, kinds in lc.JOURNAL_KINDS.items():
        journal = lc.ErasureJournal(source, key=key, target_dir=stack.target, local_dir=stack.local)
        for kind in sorted(kinds):
            journal.record(kind, object_ref="account", sub=PERSON, reason="probe")
    # One renumbered entry: the local copy lost the target's last line.
    (stack.local / "identity.jsonl").write_bytes(b"")
    stack.target.rename(stack.target.with_name("away"))
    stack.journal.record("account_delete", object_ref="account", sub=OTHER, reason="probe")
    stack.target.with_name("away").rename(stack.target)
    stack.journal.flush()
    lines = [
        line
        for source in lc.JOURNAL_KINDS
        for line in _lines(stack.target, source) + _lines(stack.local, source)
    ]
    assert any("provisional_seq" in line for line in lines)
    for line in lines:
        validator.validate(line)
