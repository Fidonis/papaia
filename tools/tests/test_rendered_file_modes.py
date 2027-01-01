"""Rendered files keep the mode the containers need, whatever the operator's umask (#636).

With `umask 077` a render used to leave keycloak.conf 0600 and the realm-import folder 0700:
Keycloak, which does not run as root, could not read them and the stack waited on it.
atomic_write gives a file its mode, share_tree gives the folders the containers mount read
and search for everyone, and `doctor rendered_files` names what an earlier render left.
"""

from __future__ import annotations

import os
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest

from lib import common, doctor, envtree, render_core, status
from tests.test_render_core import _setup_minimal

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


@pytest.fixture
def umask_077():
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


# ─── atomic_write and share_tree ─────────────────────────────────────────


def test_atomic_write_ignores_a_restrictive_umask(tmp_path, umask_077):
    path = tmp_path / "conf" / "keycloak.conf"

    common.atomic_write(path, "a=1\n")

    assert _mode(path) == 0o644
    assert path.read_bytes() == b"a=1\n"


def test_atomic_write_widens_a_file_an_earlier_write_left_private(tmp_path, umask_077):
    path = tmp_path / "keycloak.conf"
    path.write_text("old\n", encoding="utf-8")
    path.chmod(0o600)

    common.atomic_write(path, "new\n")

    assert _mode(path) == 0o644
    assert path.read_text(encoding="utf-8") == "new\n"


def test_atomic_write_takes_a_private_mode_and_a_wide_temp_file_does_not_leak_it(tmp_path):
    path = tmp_path / "secret.env"
    tmp = tmp_path / "secret.env.tmp"
    tmp.write_text("left over\n", encoding="utf-8")
    tmp.chmod(0o666)

    common.atomic_write(path, "KEY=value\n", mode=0o600)

    assert _mode(path) == 0o600
    assert path.read_text(encoding="utf-8") == "KEY=value\n"
    assert not tmp.exists()


def test_atomic_write_keeps_the_text_byte_for_byte(tmp_path):
    path = tmp_path / "x.yaml"

    common.atomic_write(path, "ä: ö\nb: c")

    assert path.read_bytes() == "ä: ö\nb: c".encode()


def _identity(path: Path) -> tuple[int, int, int]:
    st = path.lstat()
    return st.st_dev, st.st_ino, st.st_mtime_ns


def _aged(path: Path) -> None:
    """Move the mtime back, so a rewrite within the same clock tick is still seen."""
    os.utime(path, ns=(1_000_000_000, 1_000_000_000))


def test_write_if_changed_leaves_a_file_with_the_same_content(tmp_path):
    # A container that mounts the file keeps the one it started with: the same content
    # must not give the path a new file (#706).
    target = tmp_path / "keycloak.conf"
    assert common.write_if_changed(target, "a=1\n") is True
    _aged(target)
    before = _identity(target)

    assert common.write_if_changed(target, "a=1\n") is False

    assert _identity(target) == before
    assert not target.with_suffix(".conf.tmp").exists()


def test_write_if_changed_sets_only_the_mode_of_an_unchanged_file(tmp_path, umask_077):
    target = tmp_path / "settings.yml"
    common.write_if_changed(target, "x: 1\n")
    target.chmod(0o600)
    _aged(target)
    before = _identity(target)

    assert common.write_if_changed(target, "x: 1\n") is False

    assert _identity(target) == before
    assert _mode(target) == 0o644


def test_write_if_changed_writes_a_changed_content_with_its_mode(tmp_path, umask_077):
    target = tmp_path / "secret"
    common.write_if_changed(target, "old", mode=0o600)

    assert common.write_if_changed(target, "new", mode=0o640) is True

    assert target.read_bytes() == b"new"
    assert _mode(target) == 0o640


def test_write_if_changed_replaces_a_link_and_a_directory(tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("same", encoding="utf-8")
    link = tmp_path / "link"
    link.symlink_to(elsewhere)
    stray = tmp_path / "stray"
    stray.mkdir()

    assert common.write_if_changed(link, "same") is True
    assert common.write_if_changed(stray, "same") is True

    assert not link.is_symlink() and link.read_text(encoding="utf-8") == "same"
    assert stray.is_file()
    assert elsewhere.read_text(encoding="utf-8") == "same"


def test_share_tree_opens_the_folders_and_leaves_the_files(tmp_path, umask_077):
    top = tmp_path / "themes" / "papaia"
    (top / "login" / "resources").mkdir(parents=True)
    secret = top / "login" / "private.txt"
    secret.write_text("x", encoding="utf-8")
    secret.chmod(0o600)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    (top / "elsewhere").symlink_to(outside, target_is_directory=True)

    common.share_tree(top)

    for folder in (top, top / "login", top / "login" / "resources"):
        assert _mode(folder) == 0o755, folder
    assert _mode(secret) == 0o600
    assert _mode(outside) == 0o700  # a link is not followed


def test_share_tree_only_adds_bits(tmp_path):
    top = tmp_path / "models"
    top.mkdir()
    top.chmod(0o775)

    common.share_tree(top)

    assert _mode(top) == 0o775


def test_share_tree_ignores_a_missing_folder(tmp_path):
    common.share_tree(tmp_path / "missing")


# ─── render ──────────────────────────────────────────────────────────────


def _theme(repo_root: Path) -> Path:
    """A login theme like the real one: a folder of text and binary files."""
    theme = repo_root / "src" / "infra" / "keycloak" / "themes" / "papaia"
    fonts = theme / "login" / "resources" / "fonts"
    fonts.mkdir(parents=True)
    (theme / "login" / "theme.properties").write_text("parent=keycloak\n", encoding="utf-8")
    (fonts / "inter.woff2").write_bytes(b"\x00font")
    return theme


def test_render_under_umask_077_leaves_everything_the_containers_mount_readable(
    repo_root, config_dir, umask_077
):
    _theme(repo_root)
    _setup_minimal(repo_root, config_dir)

    render_core.render(config_dir, repo_root)

    assert _mode(config_dir / "infra/keycloak/keycloak.conf") == 0o644
    assert _mode(config_dir / "ai/librechat/librechat.yaml") == 0o644
    realm_import = config_dir / render_core.REALM_IMPORT_DIR
    assert _mode(realm_import) == 0o755
    assert _mode(realm_import / "papaia-realm.json") == 0o644
    theme = config_dir / "infra/keycloak/themes/papaia"
    for folder in (theme, theme / "login", theme / "login/resources/fonts"):
        assert _mode(folder) == 0o755, folder
    assert _mode(theme / "login/theme.properties") == 0o644
    assert _mode(theme / "login/resources/fonts/inter.woff2") == 0o644
    models = config_dir / "ai/localai/models"
    assert _mode(models) == 0o755
    assert _mode(models / "stub.yaml") == 0o644
    assert render_core.unreadable_paths(config_dir) == []


def test_the_certificates_folder_is_open_under_umask_077(repo_root, config_dir, umask_077):
    # Mounted into services that run as accounts of their own (#1147).
    envtree.init(config_dir, repo_root, env_files=False)
    assert _mode(config_dir / "certs") == 0o755


def test_a_render_opens_the_certificates_folder_and_nothing_below_it(repo_root, config_dir):
    _setup_minimal(repo_root, config_dir)
    certs = config_dir / "certs"
    private = certs / "operator"
    private.mkdir(parents=True)
    private.chmod(0o700)
    trust = certs / "trust"
    trust.mkdir(mode=0o700)
    certs.chmod(0o700)

    render_core.render(config_dir, repo_root)

    assert (_mode(certs), _mode(trust), _mode(private)) == (0o755, 0o755, 0o700)


def test_share_dir_only_adds_bits_and_follows_no_link(tmp_path):
    folder = tmp_path / "folder"
    folder.mkdir()
    folder.chmod(0o770)
    link = tmp_path / "link"
    private = tmp_path / "private"
    private.mkdir()
    private.chmod(0o700)
    link.symlink_to(private, target_is_directory=True)

    for path in (folder, link, tmp_path / "missing"):
        common.share_dir(path)

    assert (_mode(folder), _mode(private)) == (0o775, 0o700)


def test_a_render_repairs_what_an_earlier_render_left_private(repo_root, config_dir):
    _theme(repo_root)
    _setup_minimal(repo_root, config_dir)
    render_core.render(config_dir, repo_root)
    conf = config_dir / "infra/keycloak/keycloak.conf"
    font = config_dir / "infra/keycloak/themes/papaia/login/resources/fonts/inter.woff2"
    realm_import = config_dir / render_core.REALM_IMPORT_DIR
    conf.chmod(0o600)
    font.chmod(0o600)
    realm_import.chmod(0o700)
    assert render_core.unreadable_paths(config_dir)

    render_core.render(config_dir, repo_root)

    assert (_mode(conf), _mode(font), _mode(realm_import)) == (0o644, 0o644, 0o755)
    assert render_core.unreadable_paths(config_dir) == []


def test_a_render_closes_the_folder_around_the_realm_import(repo_root, config_dir):
    # The realm import holds client secrets and has to stay readable for Keycloak, which gets
    # it as a mount of its own: the folder around it keeps the other accounts out.
    _setup_minimal(repo_root, config_dir)
    (config_dir / "infra/keycloak").chmod(0o755)

    render_core.render(config_dir, repo_root)

    assert _mode(config_dir / "infra/keycloak") == 0o700
    assert render_core.unreadable_paths(config_dir) == []


def test_a_second_render_keeps_the_single_files_the_containers_mount(repo_root, config_dir):
    # keycloak.conf and librechat.yaml are mounted as single files: a render while the
    # stack runs must not swap them under the running containers (#706).
    _setup_minimal(repo_root, config_dir)
    render_core.render(config_dir, repo_root)
    files = [
        config_dir / "infra/keycloak/keycloak.conf",
        config_dir / render_core.LIBRECHAT_CONFIG,
    ]
    for path in files:
        _aged(path)
    before = [_identity(path) for path in files]

    render_core.render(config_dir, repo_root)

    assert [_identity(path) for path in files] == before


# ─── doctor rendered_files ───────────────────────────────────────────────


def _ctx(config: Path) -> doctor.Context:
    return doctor.Context(config, config, run=status.run_command, probes=doctor.Probes(),
                          now=datetime.now(timezone.utc))  # fmt: skip


def _configured(config: Path) -> Path:
    config.mkdir(parents=True, exist_ok=True)
    (config / ".env").write_text("COMPOSE_PROFILES=\n", encoding="utf-8")
    (config / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")
    return config


def test_doctor_names_a_private_file_and_a_closed_folder(tmp_path):
    config = _configured(tmp_path / "config")
    conf = config / "infra/keycloak/keycloak.conf"
    common.atomic_write(conf, "a=1\n")
    conf.chmod(0o600)
    realm_import = config / render_core.REALM_IMPORT_DIR
    common.atomic_write(realm_import / "papaia-realm.json", "{}\n")
    realm_import.chmod(0o700)
    common.atomic_write(config / "ai/litellm/config.yaml", "model_list: []\n")

    result = doctor.check_rendered_files(_ctx(config))

    assert result.status == doctor.FAIL
    assert result.details["unreadable"] == [
        "infra/keycloak/keycloak.conf (600)",
        "infra/keycloak/realm-import (700)",
    ]
    assert "infra/keycloak/keycloak.conf (600)" in result.summary
    assert "'papaia-ctl start'" in result.summary


def test_doctor_shows_three_paths_and_counts_the_rest(tmp_path):
    config = _configured(tmp_path / "config")
    models = config / "ai/localai/models"
    for index in range(5):
        path = models / f"m{index}.yaml"
        common.atomic_write(path, "name: m\n")
        path.chmod(0o640)
    common.share_tree(models)

    result = doctor.check_rendered_files(_ctx(config))

    assert result.status == doctor.FAIL
    assert len(result.details["unreadable"]) == 5
    assert "(+2 more)" in result.summary
    assert "ai/localai/models/m3.yaml" not in result.summary


def test_doctor_passes_for_readable_files_and_ignores_what_is_not_rendered(tmp_path):
    config = _configured(tmp_path / "config")
    common.atomic_write(config / "infra/keycloak/keycloak.conf", "a=1\n")
    common.share_tree(config / "infra")

    result = doctor.check_rendered_files(_ctx(config))

    assert result.status == doctor.PASS
    assert result.details == {"unreadable": []}


def test_doctor_does_not_follow_a_link(tmp_path):
    config = _configured(tmp_path / "config")
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    target = config / "infra/keycloak"
    target.mkdir(parents=True)
    (target / "themes").mkdir()
    (target / "themes" / "papaia").symlink_to(private, target_is_directory=True)

    assert doctor.check_rendered_files(_ctx(config)).status == doctor.PASS


def test_doctor_skips_before_setup_and_before_the_first_render(tmp_path):
    assert doctor.check_rendered_files(_ctx(tmp_path / "none")).status == doctor.SKIP
    result = doctor.check_rendered_files(_ctx(_configured(tmp_path / "config")))
    assert result.status == doctor.SKIP
    assert "nothing rendered yet" in result.summary
