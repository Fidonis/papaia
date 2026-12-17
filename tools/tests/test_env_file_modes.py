"""`.env` files hold secrets: only their owner may read them, whatever an earlier release or
the umask left, and a run as root leaves them with the account that had them."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from lib import addons, common, envtree

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
linux = pytest.mark.skipif(not Path("/proc/self/fd").exists(), reason="reads /proc")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def _env(path: Path, text: str, mode: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


@pytest.mark.parametrize("before", [None, 0o644, 0o640, 0o600])
def test_a_write_leaves_the_file_to_its_owner(tmp_path, before):
    path = tmp_path / "ai" / ".env"
    if before is not None:
        _env(path, "A=old\n", before)

    common.write_env_file(path, {"A": "new"})

    assert _mode(path) == 0o600
    assert common.parse_env_file(path) == {"A": "new"}
    assert not (tmp_path / "ai" / ".env.tmp").exists()


def test_start_narrows_what_an_earlier_release_left(tmp_path):
    repo, config = tmp_path / "papaia", tmp_path / "papaia-config"
    for rel in ("", "ai/librechat"):
        _env(repo / "src" / rel / ".env.example", "A=\n", 0o644)
        _env(config / rel / ".env", f"A=secret-{rel}\n", 0o644)
    copy = _env(repo / "src" / "ai" / "librechat" / ".env", "A=old\n", 0o644)
    inode = copy.stat().st_ino

    envtree.materialize_core_env(config, repo)

    for rel in ("", "ai/librechat"):
        for path in (config / rel / ".env", repo / "src" / rel / ".env"):
            assert _mode(path) == 0o600, path
            assert common.parse_env_file(path)["A"] == f"secret-{rel}"
    # A container that mounts the single file keeps seeing it.
    assert copy.stat().st_ino == inode


def test_a_narrower_mode_is_not_widened(tmp_path):
    path = _env(tmp_path / ".env", "A=1\n", 0o440)
    common.restrict_env_file(path)
    assert _mode(path) == 0o400


def test_an_add_on_keeps_its_secrets_to_the_owner(tmp_path):
    addon, config = tmp_path / "espocrm", tmp_path / "papaia-config"
    _env(addon / ".env.example", "DB_PASSWORD=GENERATE_ME\n", 0o644)
    (addon / "papaia-app.yaml").write_text("name: espocrm\n", encoding="utf-8")
    bundle = config / "addons" / "espocrm" / ".env"

    addons.seed_addon_env(addon, config)
    assert _mode(bundle) == 0o600

    bundle.chmod(0o644)
    addons.materialize_addon_env(config, addon, "espocrm")
    assert _mode(bundle) == 0o600
    assert _mode(addon / ".env") == 0o600


class _Root:
    """os as a root run sees it: every file belongs to `owners` (path: uid), else to 1000."""

    def __init__(self, monkeypatch, owners: dict[Path, int]):
        self.given: dict[str, int] = {}
        inodes = {path.stat().st_ino: uid for path, uid in owners.items()}
        real_stat, real_fstat = os.stat, os.fstat

        def seen(st):
            values = list(st)
            values[stat.ST_UID] = values[stat.ST_GID] = inodes.get(st.st_ino, 1000)
            return os.stat_result(values)

        def fchown(fd, uid, gid):
            self.given[os.readlink(f"/proc/self/fd/{fd}")] = uid

        monkeypatch.setattr(common.os, "geteuid", lambda: 0)
        monkeypatch.setattr(common.os, "stat", lambda *a, **k: seen(real_stat(*a, **k)))
        monkeypatch.setattr(common.os, "fstat", lambda fd: seen(real_fstat(fd)))
        monkeypatch.setattr(common.os, "fchown", fchown)
        monkeypatch.setattr(common.os, "chown", lambda path, uid, gid, **_: self.given.update(
            {str(path): uid}))


@linux
def test_a_root_run_leaves_the_files_with_the_account_of_the_configuration(
    tmp_path, monkeypatch
):
    kept = _env(tmp_path / "kept" / ".env", "A=1\n", 0o600)
    left = _env(tmp_path / "left" / ".env", "A=1\n", 0o644)
    root = _Root(monkeypatch, {left: 0})

    common.write_env_file(kept, {"A": "2"})
    common.write_env_file(tmp_path / "addons" / "new" / ".env", {"A": "1"})
    common.restrict_env_file(left)

    assert root.given == {
        f"{kept}.tmp": 1000,
        str(tmp_path / "addons"): 1000,
        str(tmp_path / "addons" / "new"): 1000,
        str(tmp_path / "addons" / "new" / ".env.tmp"): 1000,
        str(left): 1000,
    }
    assert _mode(left) == 0o600


@linux
def test_a_root_run_takes_no_file_from_another_account(tmp_path, monkeypatch):
    other = _env(tmp_path / ".env", "A=1\n", 0o644)
    root = _Root(monkeypatch, {other: 1234})
    common.restrict_env_file(other)
    assert root.given == {}
    assert _mode(other) == 0o600


def test_the_folder_owner_replaces_what_a_root_run_left(tmp_path, monkeypatch):
    path = _env(tmp_path / ".env", "A=1\n", 0o644)

    def refused(*_):
        raise PermissionError

    monkeypatch.setattr(common.os, "fchmod", refused)
    common.restrict_env_file(path)
    assert _mode(path) == 0o600
    assert path.read_bytes() == b"A=1\n"


def test_a_second_name_is_left_alone(tmp_path):
    other = _env(tmp_path / "other", "keep\n", 0o644)
    (tmp_path / "bundle").mkdir()
    os.link(other, tmp_path / "bundle" / ".env")
    (tmp_path / "bundle" / "link").symlink_to(other)
    common.restrict_env_file(tmp_path / "bundle" / ".env")
    common.restrict_env_file(tmp_path / "bundle" / "link")
    assert _mode(other) == 0o644


def test_a_link_in_place_of_the_temp_file_is_not_followed(tmp_path):
    other = _env(tmp_path / "other", "keep\n", 0o644)
    (tmp_path / ".env.tmp").symlink_to(other)

    common.write_env_file(tmp_path / ".env", {"A": "1"})

    assert other.read_text(encoding="utf-8") == "keep\n"
    assert _mode(other) == 0o644


# ─── doctor env_files ────────────────────────────────────────────────────


def _installation(tmp_path: Path, mode: int) -> tuple[Path, Path, Path]:
    repo, config, addon = tmp_path / "repo", tmp_path / "config", tmp_path / "wiki"
    for rel in ("", "infra/keycloak"):
        _env(repo / "src" / rel / ".env.example", "A=\n", 0o644)
        _env(config / rel / ".env", "A=secret\n", mode)
        _env(repo / "src" / rel / ".env", "A=secret\n", mode)
    _env(config / "addons" / "wiki" / ".env", "B=secret\n", mode)
    _env(addon / ".env", "B=secret\n", mode)
    (config / "infra" / "keycloak").chmod(0o700)
    (config / "deployment.yaml").write_text(
        f"addons:\n  - {{name: wiki, path: {addon}, active: true}}\n", encoding="utf-8"
    )
    return repo, config, addon


def _doctor(repo: Path, config: Path):
    from datetime import datetime, timezone

    from lib import doctor, status

    ctx = doctor.Context(config, repo, run=status.run_command, probes=doctor.Probes(),
                         now=datetime.now(timezone.utc))  # fmt: skip
    return doctor.check_env_files(ctx)


def test_doctor_passes_files_only_their_owner_reads(tmp_path):
    repo, config, _ = _installation(tmp_path, 0o600)
    result = _doctor(repo, config)
    assert result.status == "pass", result.summary
    assert result.details["checked"] == 6


def test_doctor_names_every_file_the_group_or_others_may_read(tmp_path):
    repo, config, addon = _installation(tmp_path, 0o600)
    for path in (config / ".env", repo / "src" / "infra" / "keycloak" / ".env", addon / ".env"):
        path.chmod(0o644)
    (config / "infra" / "keycloak").chmod(0o750)
    result = _doctor(repo, config)
    assert result.status == "fail"
    assert sorted(result.details["open"]) == sorted(
        str(p) for p in (config / ".env", repo / "src" / "infra" / "keycloak" / ".env",
                         addon / ".env", config / "infra" / "keycloak")
    )  # fmt: skip
    assert "papaia-ctl start" in result.summary


@linux
def test_doctor_warns_of_a_file_another_account_owns(tmp_path, monkeypatch):
    repo, config, _ = _installation(tmp_path, 0o600)
    stranger = config / "addons" / "wiki" / ".env"
    real_stat = Path.stat

    def stat_of_root(self, *args, **kwargs):
        st = real_stat(self, *args, **kwargs)
        if self == stranger:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0,
                                   st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
        return st

    monkeypatch.setattr(Path, "stat", stat_of_root)
    if os.getuid() == 0:
        pytest.skip("root owns every file here")
    result = _doctor(repo, config)
    assert result.status == "warn"
    assert result.details["other_owner"] == [str(stranger)]
