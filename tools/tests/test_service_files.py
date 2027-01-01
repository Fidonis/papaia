"""Keys of services that run as a user of their own: handed over by root, readable by the
operator's later runs, and checked before `start` brings anything up.

A test does not run as root: the owner of a path and the account of the run are faked.
"""

from __future__ import annotations

import os
import platform
import shutil
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from lib import audit, cli, config_owner, envtree, pki, service_files
from tests import test_pki

TOOLS = Path(__file__).resolve().parents[1]
REPO_ROOT = TOOLS.parent
BASH = shutil.which("bash")

pytestmark = [
    pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not available"),
    pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX ownership"),
]

GATEWAY = "studio/studio-gateway"  # runs as uid 10001
install = test_pki.install  # fixture


class _Owners:
    """The owner lookup and os.chown of lib/pki.py, recorded instead of done."""

    def __init__(self, monkeypatch) -> None:
        self.owners: dict[Path, int] = {}
        real = os.lstat
        monkeypatch.setattr(pki, "_uid_of", lambda p: self.owners.get(Path(p), real(p).st_uid))
        monkeypatch.setattr(pki.os, "chown", self._chown)
        monkeypatch.setattr(pki, "_chown_fd", lambda path, fd, uid: self._chown(path, uid, -1))

    def _chown(self, path, uid, gid, *, follow_symlinks=True) -> None:
        self.owners[Path(path)] = uid

    def give(self, directory: Path, uid: int) -> None:
        """What a run as root leaves of one service directory."""
        for path in (directory, *directory.iterdir()):
            self.owners[path] = uid
        directory.chmod(pki.HANDED_MODE)


def _directory(install, label: str) -> Path:
    return pki.pki_dir(install["config"]).joinpath(*label.split("/"))


def _generation(install, label: str) -> str:
    return (_directory(install, label) / "generation").read_text()


def test_a_run_as_root_hands_over_what_exists_although_nothing_is_due(install, monkeypatch):
    test_pki._issue(install)
    owners = _Owners(monkeypatch)
    before = _generation(install, GATEWAY)
    monkeypatch.setattr(pki, "_euid", lambda: 0)

    result = test_pki._issue(install)

    assert result.issued == [] and result.renewed == []
    assert GATEWAY in result.handed_over
    gateway = _directory(install, GATEWAY)
    assert stat.S_IMODE(gateway.stat().st_mode) == 0o711
    for path in (gateway, gateway / "tls.key", gateway / "client.key", gateway / "request.json"):
        assert owners.owners[path] == 10001, path
    assert _generation(install, GATEWAY) == before
    assert test_pki._issue(install).handed_over == [], "a second run has nothing to do"


def test_a_linked_service_directory_is_never_followed(install, monkeypatch, tmp_path):
    test_pki._issue(install)
    gateway = _directory(install, GATEWAY)
    outside = tmp_path / "outside"
    gateway.rename(outside)
    gateway.symlink_to(outside, target_is_directory=True)
    mode = stat.S_IMODE(outside.stat().st_mode)
    owners = _Owners(monkeypatch)
    monkeypatch.setattr(pki, "_euid", lambda: 0)

    with pytest.raises(pki.PkiError, match="symbolic link"):
        test_pki._issue(install)

    assert stat.S_IMODE(outside.stat().st_mode) == mode
    assert not [p for p in owners.owners if outside in (p, *p.parents) or gateway in p.parents]


def test_the_operators_next_run_reads_a_handed_over_directory(install, monkeypatch):
    test_pki._issue(install)
    owners = _Owners(monkeypatch)
    owners.give(_directory(install, GATEWAY), 10001)
    before = _generation(install, GATEWAY)

    result = test_pki._issue(install)

    assert result.changed == [] and result.warnings == []
    assert stat.S_IMODE(_directory(install, GATEWAY).stat().st_mode) == 0o711

    forced = test_pki._issue(install, force=True)

    assert GATEWAY not in forced.renewed
    assert any(GATEWAY in w and pki.ROOT_COMMAND in w for w in forced.warnings)
    assert _generation(install, GATEWAY) == before


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs a mode that binds")
def test_a_directory_that_cannot_be_read_does_not_break_the_run(install, monkeypatch):
    test_pki._issue(install)
    owners = _Owners(monkeypatch)
    gateway = _directory(install, GATEWAY)
    owners.give(gateway, 10001)
    gateway.chmod(0o000)
    try:
        result = test_pki._issue(install)
    finally:
        gateway.chmod(0o700)

    assert any(GATEWAY in w and pki.ROOT_COMMAND in w for w in result.warnings)
    services = pki.read_inventory(install["config"])["services"]
    assert GATEWAY in {f"{s['module']}/{s['name']}" for s in services}


def test_what_only_root_can_write_is_refused_with_the_command(install, monkeypatch):
    test_pki._issue(install)
    owners = _Owners(monkeypatch)
    gateway = _directory(install, GATEWAY)
    (gateway / "tls.crt").unlink()
    owners.give(gateway, 10001)

    with pytest.raises(pki.PkiError, match="sudo tools/papaia-ctl pki renew"):
        test_pki._issue(install)
    with pytest.raises(pki.PkiError, match="sudo tools/papaia-ctl pki renew"):
        test_pki._issue(install, rotate_ca=True)
    with pytest.raises(pki.PkiError, match="Nothing was deleted"):
        pki.purge(install["config"])
    assert (gateway / "tls.key").is_file()


@pytest.fixture
def linux_operator(monkeypatch):
    monkeypatch.setattr(service_files.platform, "system", lambda: "Linux")
    monkeypatch.setattr(service_files, "_euid", os.geteuid)
    monkeypatch.setattr(service_files, "_owner_is_ignored", lambda: False)
    if os.geteuid() in (0, 999, 10001):
        pytest.skip("needs an account that is none of the service users")


def _unreadable(install, profiles=None):
    return service_files.unreadable(install["config"], install["repo"], profiles)


def test_start_is_refused_until_the_certificates_are_handed_over(
    install, monkeypatch, linux_operator
):
    test_pki._issue(install)

    found = _unreadable(install)

    assert any(GATEWAY in line and "10001" in line for line in found)

    real = os.lstat

    def handed(path):
        info = real(path)
        # Each key as its service's user owns it, whoever runs the tests.
        uid = {"studio-db": 999, "papaia-lifecycle": 1000}.get(Path(path).parent.name, 10001)
        return os.stat_result((*info[:4], uid, *info[5:10]))

    monkeypatch.setattr(service_files, "_stat", handed)
    assert _unreadable(install) == []


def test_services_of_another_node_are_not_asked_for_here(install, monkeypatch):
    """The placement unit `me` is not the name of its service `me-web`."""
    topo = SimpleNamespace(
        controller="a", node_of=lambda unit: "b" if unit in ("lifecycle", "me") else "a"
    )
    monkeypatch.setattr(service_files.topology, "is_distributed", lambda config: True)
    monkeypatch.setattr(service_files.topology, "load_config", lambda config: topo)
    monkeypatch.setattr(service_files.topology, "addon_node", lambda topo, entry: "b")
    monkeypatch.setattr(
        service_files.topology,
        "compose_services",
        lambda repo: [SimpleNamespace(name="papaia-lifecycle", profiles=("lifecycle",))],
    )

    labels, away = service_files._elsewhere(install["config"], install["repo"])

    assert {"core/papaia-lifecycle", GATEWAY} <= labels
    assert away == {"me"}


def test_start_is_refused_for_an_audit_client_folder(install, linux_operator):
    config = install["config"]
    folder = audit.audit_dir(config) / "clients" / "papaia-work"
    folder.mkdir(parents=True)
    (folder / "client.key").write_text("key\n")
    (folder / "client.key").chmod(0o600)

    assert any("papaia-work" in line for line in _unreadable(install, ["work"]))
    assert not any("papaia-work" in line for line in _unreadable(install, ["keycloak"]))


@pytest.mark.parametrize(
    ("euid", "system", "desktop"), [(0, "Linux", False), (1000, "Darwin", False),
                                    (1000, "Linux", True)],
)  # fmt: skip
def test_nothing_is_refused_where_the_owner_does_not_count(
    install, monkeypatch, euid, system, desktop
):
    test_pki._issue(install)
    monkeypatch.setattr(service_files, "_euid", lambda: euid)
    monkeypatch.setattr(service_files.platform, "system", lambda: system)
    monkeypatch.setattr(service_files, "_owner_is_ignored", lambda: desktop)

    assert _unreadable(install) == []


@pytest.mark.parametrize(
    ("release", "ignored"),
    [("6.6.87.2-microsoft-standard-WSL2", False), ("6.12.0-generic", True)],
)
def test_docker_desktop_keeps_the_owner_inside_wsl_only(monkeypatch, release, ignored):
    monkeypatch.setattr(service_files.platform, "release", lambda: release)
    monkeypatch.setattr(envtree, "_is_docker_desktop", lambda: True)

    assert service_files._owner_is_ignored() is ignored


def test_the_command_names_the_one_step_that_needs_root(
    install, linux_operator, capsys
):
    test_pki._issue(install)
    args = ["--repo-root", str(install["repo"]), "--config-dir", str(install["config"]),
            "service-files-check"]  # fmt: skip

    assert cli.main(args) == 3

    err = capsys.readouterr().err
    assert (f"sudo {install['repo'] / 'tools' / 'papaia-ctl'} pki renew "
            f"--config-dir={install['config']}") in err  # fmt: skip
    assert "nothing was started" in err


def test_an_add_on_is_refused_for_its_own_files_only(install, linux_operator, capsys):
    test_pki._issue(install)
    config, repo = install["config"], install["repo"]
    folder = audit.audit_dir(config) / "clients" / "papaia-work"
    folder.mkdir(parents=True)
    (folder / "client.key").write_text("key\n")
    (folder / "client.key").chmod(0o600)

    found = service_files.unreadable(config, repo, ["lifecycle", "work"], "studio")

    assert any(GATEWAY in line for line in found)
    assert all(line.startswith("certificate studio/") for line in found)
    assert service_files.unreadable(config, repo, ["lifecycle", "work"], "other") == []

    args = ["--repo-root", str(repo), "--config-dir", str(config), "service-files-check"]
    assert cli.main([*args, "--addon=other"]) == 0
    assert cli.main([*args, "--addon=studio"]) == 3
    err = capsys.readouterr().err
    assert "add-on studio was not started" in err and "nothing was started" not in err
    assert f"pki renew --config-dir={config}" in err


def test_what_root_owns_goes_back_to_the_owner_of_the_configuration(tmp_path, monkeypatch):
    config = tmp_path / "config"
    for folder in ("pki/ca", "pki/core/kept", "outside"):
        (config / folder).mkdir(parents=True)
    for name in ("pki/inventory.json", "pki/ca/ca.key", "pki/core/kept/tls.key", "outside/x"):
        (config / name).write_text("x")
    os.link(config / "outside" / "x", config / "pki" / "hardlink")
    (config / "pki" / "link").symlink_to(config / "outside")
    handed: set[str] = set()
    monkeypatch.setattr(config_owner, "_ROOT_UID", os.getuid())
    monkeypatch.setattr(config_owner, "owner_of", lambda st: (4242, 4242))
    monkeypatch.setattr(config_owner.os, "geteuid", lambda: 0)

    def chown(path, uid, gid, *, dir_fd=None, follow_symlinks=True):
        assert follow_symlinks is False
        handed.add(Path(path).name)

    monkeypatch.setattr(config_owner.os, "chown", chown)
    monkeypatch.setattr(config_owner.os, "fchown", lambda fd, uid, gid: None)

    config_owner.give_back(config, ("pki", "certs/trust"), keep={config / "pki" / "core" / "kept"})

    assert handed == {"inventory.json", "ca.key"}


_GATE = """
set -euo pipefail
source "@LIFECYCLE@"
_cluster_require_unlocked() { :; }
info() { :; }
error() { echo "$*" >&2; }
_verify_images() { :; }
_addon_image_files_remove() { :; }
py_cli() { echo "$*" >> "@LOG@"; [ "$1" != service-files-check ]; }
_start_distributed "" "work" 0 0 0
"""


@pytest.mark.skipif(BASH is None or platform.system() == "Windows", reason="needs bash")
def test_a_refused_check_ends_start_before_anything_runs(tmp_path):
    log = tmp_path / "calls.log"
    script = _GATE.replace("@LIFECYCLE@", str(TOOLS / "lib" / "sh" / "lifecycle.sh"))

    done = subprocess.run([BASH, "-c", script.replace("@LOG@", str(log))],
                          capture_output=True, text=True, timeout=30, check=False)  # fmt: skip

    assert done.returncode == 2, done.stderr
    calls = log.read_text().splitlines()
    assert calls[-1] == "service-files-check --profiles=work"
    assert not any(c.startswith("cluster-start") for c in calls)


_ADDON_START = """
set -euo pipefail
DEFAULT_CONFIG_DIR=/nonexistent
source "@ADDON@"
info() { :; }
success() { :; }
error() { echo "$*" >&2; }
_require_setup_done() { :; }
_require_no_pending_post_restore() { :; }
_addon_path() { echo /nonexistent; }
_egress_attach() { :; }
_docker_gate_refresh() { :; }
_addon_connect_core() { :; }
_me_web_reload_module_ca() { :; }
_verify_addon_images() { echo verify-images >> "@LOG@"; }
_addon_compose_up() { echo "up $1" >> "@LOG@"; }
py_cli() { echo "$*" >> "@LOG@"; [ "$1" != service-files-check ] || return @RC@; }
cmd_addon_start papaia-flow
"""


@pytest.mark.skipif(BASH is None or platform.system() == "Windows", reason="needs bash")
@pytest.mark.parametrize(("refused", "code", "after"),
                         [(3, 2, []), (0, 0, ["verify-images", "up papaia-flow"])])  # fmt: skip
def test_addon_start_checks_the_files_before_a_container_starts(tmp_path, refused, code, after):
    log = tmp_path / "calls.log"
    script = _ADDON_START.replace("@ADDON@", str(TOOLS / "lib" / "sh" / "addon.sh"))
    script = script.replace("@LOG@", str(log)).replace("@RC@", str(refused))

    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=30,
                          check=False)  # fmt: skip

    assert done.returncode == code, done.stderr
    assert log.read_text().splitlines() == [
        "addon-start --name=papaia-flow",
        "pki-issue",  # issues the files the check looks at
        "service-files-check --addon=papaia-flow",
        *after,
    ]


@pytest.mark.skipif(BASH is None or platform.system() == "Windows", reason="needs bash")
@pytest.mark.parametrize(("uid", "expected"), [(0, "audit-source-certs\n"), (1000, "")])
def test_pki_renew_as_root_hands_over_the_audit_folders_too(tmp_path, uid, expected):
    (tmp_path / "infra" / "audit" / "pki").mkdir(parents=True)
    (tmp_path / "infra" / "audit" / "pki" / "ca.crt").write_text("x")
    script = (
        f'source "{TOOLS / "lib" / "sh" / "certs.sh"}"\n'
        f'CONFIG_DIR="{tmp_path}"\nid() {{ echo {uid}; }}\n'
        'py_cli() { echo "$*"; }\n_pki_hand_over_audit\n'
    )

    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=30,
                          check=False)  # fmt: skip

    assert done.returncode == 0, done.stderr
    assert done.stdout == expected


def test_the_quick_start_names_the_step_that_needs_root():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    quick = readme.split("## Quick start", 1)[1].split("\n## ", 1)[0]
    assert "sudo tools/papaia-ctl pki renew" in quick
