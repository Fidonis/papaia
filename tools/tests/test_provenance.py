"""Which add-ons carry a name of the suite (lib/provenance.py).

A name of the suite (`qdrant`, `paperless`, `papaia-data`, ...) carries the audiences and
the register names of a module of the suite. An add-on carries it on the files of a release
(a signed bill of materials names the commit, compat/addon-files.yaml lists its files) or,
for a module no verified bill lists, on the files the operator confirmed. Any other add-on
of that name is withheld: no entry, no audience, no client, and still part of the requests
of persons and of the records of processing.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest
import yaml

import addon_files
from lib import (
    catalog,
    cli,
    cli_addon,
    common,
    deployment,
    doctor,
    images,
    keycloak_admin_path,
    keycloak_role_sync,
    me_area,
    person,
    prerelease_anchor,
    privacy_pack,
    provenance,
    realm_sync,
    suite,
)
from tests import test_addon_upgrade
from tests.test_catalog import NOW, _install, _install_args
from tests.test_me_module_ca import SETTINGS
from tests.test_suite import _bom, _sign, keypair  # noqa: F401 (fixture)

pytestmark = pytest.mark.real_provenance

REPO_ROOT = Path(__file__).resolve().parents[2]
VERSION = "1.14.0"
COMPOSE = """\
services:
  qdrant:
    image: qdrant/qdrant:v1
    volumes:
      - ./data:/qdrant/storage
      - ./config:/qdrant/config:ro
"""


def _git(cwd: Path, *args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.org",
         "-c", "init.defaultBranch=main", *args],
        cwd=cwd, env=env, capture_output=True, text=True, check=True,
    )
    return done.stdout.strip()


def _addons_repo(tmp_path: Path) -> tuple[Path, str]:
    """A repository like papaia-addons with the add-on `qdrant`; (top, commit)."""
    top = tmp_path / "papaia-addons"
    qdrant = top / "qdrant"
    (qdrant / "config").mkdir(parents=True)
    (qdrant / "papaia-app.yaml").write_text("name: qdrant\nversion: 3.1.0\n", encoding="utf-8")
    (qdrant / "docker-compose.yml").write_text(COMPOSE, encoding="utf-8")
    (qdrant / "config" / "settings.yaml").write_text("a: 1\n", encoding="utf-8")
    (qdrant / ".env.example").write_text("QDRANT_KEY=CHANGE_ME\n", encoding="utf-8")
    hook = qdrant / "hooks.sh"
    hook.write_text("#!/bin/sh\n", encoding="utf-8")
    hook.chmod(0o755)
    (top / "README.md").write_text("add-ons\n", encoding="utf-8")
    _git(tmp_path, "init", "-q", str(top))
    _git(top, "add", "-A")
    _git(top, "commit", "-q", "-m", "release")
    return top, _git(top, "rev-parse", "HEAD")


def _archive(top: Path, *args: str) -> io.BytesIO:
    done = subprocess.run(["git", "archive", *args], cwd=top, capture_output=True, check=True)
    return io.BytesIO(done.stdout)


def _list(root: Path, top: Path, repository: str, version: str = "1.4.0") -> None:
    assert addon_files.main(
        [f"--repository={repository}", f"--version={version}", f"--repo-root={root}"],
        _archive(top, "HEAD"),
    ) == 0


def _bill(
    root: Path, keypair, version: str, commits: dict[str, str], module: str = ""  # noqa: F811
) -> None:
    """A signed bill of materials of suite `version` with these commits; `module` joins it as
    a repository. A name the bill does not hold is a fault of the test."""
    private, public = keypair
    doc = _bom(public.read_text("ascii"))
    doc["suite"] = version
    if module and module not in {repo["name"] for repo in doc["repos"]}:
        flow = next(repo for repo in doc["repos"] if repo["name"] == "papaia-flow")
        doc["repos"].append({**flow, "name": module, "containers": 0, "images": []})
    unknown = commits.keys() - {repo["name"] for repo in doc["repos"]}
    assert not unknown, f"the bill of materials does not hold {unknown}"
    for repo in doc["repos"]:
        repo["commit"] = commits.get(repo["name"], repo["commit"])
    path = root / "compat" / f"suite-{version}.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    _sign(private, path)


def _core(tmp_path: Path, keypair, version: str = VERSION) -> Path:  # noqa: F811
    root = tmp_path / "papaia"
    (root / "compat").mkdir(parents=True)
    (root / "VERSION").write_text(f"{version}\n", encoding="utf-8")
    shutil.copyfile(REPO_ROOT / suite.MATRIX_PATH, root / suite.MATRIX_PATH)
    shutil.copyfile(keypair[1], root / suite.RELEASE_KEY_PATH)
    return root


@pytest.fixture
def release(tmp_path, keypair):  # noqa: F811
    top, commit = _addons_repo(tmp_path)
    root = _core(tmp_path, keypair)
    _bill(root, keypair, VERSION, {"papaia-addons": commit})
    _list(root, top, "papaia-addons")
    (tmp_path / "config").mkdir()
    return top, commit, root


def _verdict(name: str, path: Path, root: Path, env: dict | None = None):
    return provenance.verdict(name, path, root, root.parent / "config", env or {})


# ── a release vouches for the files ──────────────────────────────────────────


def test_the_files_of_a_release_carry_the_name(release):
    top, commit, root = release
    found = _verdict("qdrant", top / "qdrant", root)
    assert found.reserved and found.genuine and found.proven and not found.refused
    assert (found.repository, found.commit, found.suite) == ("papaia-addons", commit, VERSION)


def test_a_copy_without_git_passes(release, tmp_path):
    # The manager and the core's own catalog install snapshots without a Git folder.
    top, _, root = release
    copy = tmp_path / "copy" / "qdrant"
    shutil.copytree(top / "qdrant", copy)
    assert _verdict("qdrant", copy, root).proven


def test_what_the_core_and_the_add_on_write_there_does_not_count(release):
    top, _, root = release
    qdrant = top / "qdrant"
    (qdrant / ".env").write_text("QDRANT_KEY=x\n", encoding="utf-8")
    (qdrant / "data" / "collections").mkdir(parents=True)
    (qdrant / "data" / "collections" / "a").write_bytes(b"x")
    (qdrant / "empty" / "deeper").mkdir(parents=True)
    assert _verdict("qdrant", qdrant, root).proven


def test_the_executable_bit_does_not_count(release):
    top, _, root = release
    for path in (top / "qdrant").rglob("*"):
        path.chmod(0o777)
    assert _verdict("qdrant", top / "qdrant", root).proven


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (lambda d: (d / "docker-compose.yml").write_text("services: {x: {}}\n"),
         "changed: 'docker-compose.yml'"),
        (lambda d: (d / "docker-compose.override.yml").write_text("services: {}\n"),
         "not part of it: 'docker-compose.override.yml'"),
        (lambda d: (d / "config" / "settings.yaml").unlink(), "missing: 'config/settings.yaml'"),
        (lambda d: (d / ".env.example").write_text("A=1\n"), "changed: '.env.example'"),
        (lambda d: os.symlink("/etc", d / "data"), "not part of it: 'data'"),
        (lambda d: (shutil.copy(d / "hooks.sh", d.parent / "same"), (d / "hooks.sh").unlink(),
                    os.symlink("../same", d / "hooks.sh")), "changed: 'hooks.sh'"),
    ],
    ids=["changed", "override", "missing", "env-example", "linked-data", "link-same-content"],
)
def test_any_other_content_refuses_the_name(release, change, says):
    top, _, root = release
    change(top / "qdrant")
    found = _verdict("qdrant", top / "qdrant", root)
    assert found.refused
    assert "those of no release of the suite" in found.reason
    assert says in found.reason


def test_a_writable_mount_of_a_changed_compose_file_hides_nothing(release):
    # The add-on's own Compose file says which folders are data, and it is compared too.
    top, _, root = release
    (top / "qdrant" / "docker-compose.yml").write_text(COMPOSE.replace(":ro", ""))
    assert _verdict("qdrant", top / "qdrant", root).refused


def test_an_env_value_that_makes_a_shipped_folder_data_hides_no_change(release, tmp_path):
    top, _, root = release
    compose = top / "qdrant" / "docker-compose.yml"
    compose.write_text(COMPOSE.replace("./data", "${DATA:-./data}"), encoding="utf-8")
    _git(top, "commit", "-qam", "variable")
    _bill(root, (tmp_path / "release.key", tmp_path / "release.pub"), VERSION,
          {"papaia-addons": _git(top, "rev-parse", "HEAD")})
    _list(root, top, "papaia-addons", "1.4.1")
    assert _verdict("qdrant", top / "qdrant", root).proven
    env = tmp_path / "config" / "addons" / "qdrant" / ".env"
    env.parent.mkdir(parents=True)
    env.write_text("DATA=./config\n", encoding="utf-8")
    (top / "qdrant" / "config" / "settings.yaml").write_text("a: 2\n", encoding="utf-8")
    assert _verdict("qdrant", top / "qdrant", root).refused


MOVABLE = """\
services:
  qdrant:
    image: qdrant/qdrant:v1
    volumes:
      - ${MEDIA:-./media}:/media
      - ./config:/qdrant/config:ro
"""


def _movable(path: Path, tmp_path: Path, media: str, name: str = "qdrant") -> None:
    """The installed `.env` of `name` names the folder of its writable mount."""
    env = tmp_path / "config" / "addons" / name / ".env"
    env.parent.mkdir(parents=True, exist_ok=True)
    env.write_text(f"MEDIA={media}\n", encoding="utf-8")


@pytest.fixture
def movable(release, tmp_path):
    """A release of `qdrant` whose writable folder the `.env` can move."""
    top, _, root = release
    (top / "qdrant" / "docker-compose.yml").write_text(MOVABLE, encoding="utf-8")
    _git(top, "commit", "-qam", "movable")
    _bill(root, (tmp_path / "release.key", tmp_path / "release.pub"), VERSION,
          {"papaia-addons": _git(top, "rev-parse", "HEAD")})
    _list(root, top, "papaia-addons", "1.4.1")
    return top / "qdrant", root


MOVES = [
    ("./data/other", "data/other/a.pdf", True),
    ("./data/other/deep", "data/other/deep/a.pdf", True),
    ("./data/other/", "data/other/a.pdf", True),
    # The shipped default stays data whatever the .env says.
    ("./data/other", "media/a.pdf", True),
    # Next to the folder, and a name that only starts like it.
    ("./data/other", "data/a.pdf", False),
    ("./data/other", "data/other2/a.pdf", False),
    ("./data", "data/a.pdf", False),
    ("./documents", "documents/a.pdf", False),
    ("./integration/ai", "integration/ai/librechat/librechat.yaml", False),
    ("./integration", "integration/ai/librechat/librechat.yaml", False),
    ("./data/../integration", "integration/x.yaml", False),
    ("./data/./other", "data/other/a.pdf", False),
    ("./data//other", "data/other/a.pdf", False),
    ("./config", "config/new.yaml", False),
]


@pytest.mark.parametrize(("media", "file", "passes"), MOVES)
def test_a_folder_the_env_names_is_data_below_data_only(movable, tmp_path, media, file, passes):
    path, root = movable
    _movable(path, tmp_path, media)
    (path / file).parent.mkdir(parents=True, exist_ok=True)
    (path / file).write_text("x", encoding="utf-8")
    found = _verdict("qdrant", path, root)
    assert found.proven is passes
    assert found.files == (() if passes else (file,))


@pytest.mark.parametrize(("media", "file", "passes"), MOVES)
def test_the_same_folders_are_data_of_a_confirmed_module(
    release, tmp_path, media, file, passes
):
    _, _, root = release
    path, config = _module(tmp_path), tmp_path / "config"
    (path / "docker-compose.yml").write_text(MOVABLE, encoding="utf-8")
    _movable(path, tmp_path, "./media", "papaia-data")
    provenance.confirm("papaia-data", path, config, "addon-install", None)
    _movable(path, tmp_path, media, "papaia-data")
    (path / file).parent.mkdir(parents=True, exist_ok=True)
    (path / file).write_text("x", encoding="utf-8")
    assert _verdict("papaia-data", path, root).confirmed is passes


@pytest.mark.parametrize(("link", "target"), [
    ("data", "integration"), ("data/other", "../integration"), ("data/other", "real")])
def test_a_folder_reached_through_a_link_is_no_data(movable, tmp_path, link, target):
    path, root = movable
    _movable(path, tmp_path, "./data/other")
    for folder in ("integration/other", "data" if "/" in link else "."):
        (path / folder).mkdir(parents=True, exist_ok=True)
    if target == "real":
        (path / "data" / "real").mkdir()
    os.symlink(target, path / link)
    (path / "integration" / "other" / "x.yaml").write_text("x", encoding="utf-8")
    found = _verdict("qdrant", path, root)
    assert found.refused
    assert "integration/other/x.yaml" in found.files and link in found.files


def test_a_folder_below_integration_the_release_mounts_writable_counts(release, tmp_path):
    top, _, root = release
    compose = COMPOSE.replace("./data:", "./integration/ai:")
    (top / "qdrant" / "docker-compose.yml").write_text(compose, encoding="utf-8")
    _git(top, "commit", "-qam", "integration")
    _bill(root, (tmp_path / "release.key", tmp_path / "release.pub"), VERSION,
          {"papaia-addons": _git(top, "rev-parse", "HEAD")})
    _list(root, top, "papaia-addons", "1.4.1")
    assert _verdict("qdrant", top / "qdrant", root).proven
    (top / "qdrant" / "integration" / "ai").mkdir(parents=True)
    (top / "qdrant" / "integration" / "ai" / "x.yaml").write_text("x", encoding="utf-8")
    assert _verdict("qdrant", top / "qdrant", root).files == ("integration/ai/x.yaml",)


def test_a_file_the_release_ships_below_data_is_not_hidden_by_the_env(movable, tmp_path):
    path, root = movable
    top = path.parent
    (path / "data" / "seed").mkdir(parents=True)
    (path / "data" / "seed" / "a.yaml").write_text("a: 1\n", encoding="utf-8")
    _git(top, "add", "-A")
    _git(top, "commit", "-qm", "seed")
    _bill(root, (tmp_path / "release.key", tmp_path / "release.pub"), VERSION,
          {"papaia-addons": _git(top, "rev-parse", "HEAD")})
    _list(root, top, "papaia-addons", "1.4.2")
    assert _verdict("qdrant", path, root).proven
    _movable(path, tmp_path, "./data/seed")
    (path / "data" / "seed" / "a.yaml").write_text("a: 2\n", encoding="utf-8")
    assert _verdict("qdrant", path, root).refused


def test_an_unsigned_or_missing_bill_of_materials_vouches_for_nothing(release):
    top, _, root = release
    (root / "compat" / f"suite-{VERSION}.yaml.sig").write_text("AAAA", encoding="ascii")
    found = _verdict("qdrant", top / "qdrant", root)
    assert found.refused
    assert "no verified bill of materials" in found.reason
    assert f"the bill of materials of suite {VERSION} does not verify" in found.reason


def test_the_list_alone_vouches_for_nothing(release, tmp_path, keypair):  # noqa: F811
    # Files listed for a commit that no signed bill of materials names.
    top, _, root = release
    _bill(root, keypair, VERSION, {"papaia-addons": "a" * 40})
    found = _verdict("qdrant", top / "qdrant", root)
    assert found.refused
    assert "compat/addon-files.yaml has no entry for it" in found.reason
    assert "a fault of this core release" in found.reason


@pytest.mark.parametrize("text", [None, "schema: other\n", "[", "schema: papaia.addon-files/1\n"])
def test_a_missing_or_malformed_list_refuses(release, text):
    top, _, root = release
    path = root / provenance.LIST_PATH
    path.unlink() if text is None else path.write_text(text, encoding="utf-8")
    assert _verdict("qdrant", top / "qdrant", root).refused


def test_a_directory_of_another_name_in_the_release_is_no_proof(release):
    # The release ships `qdrant`; an add-on that calls itself `paperless` from those
    # files is not the release's paperless.
    top, _, root = release
    found = _verdict("paperless", top / "qdrant", root)
    assert found.refused
    assert "no add-on of that name" in found.reason


def test_the_suite_before_counts_and_an_older_one_does_not(tmp_path, keypair):  # noqa: F811
    top, commit = _addons_repo(tmp_path)
    root = _core(tmp_path, keypair)
    _list(root, top, "papaia-addons")
    _bill(root, keypair, "1.12.0", {"papaia-addons": commit})
    assert _verdict("qdrant", top / "qdrant", root).refused
    _bill(root, keypair, "1.13.0", {"papaia-addons": commit})
    assert _verdict("qdrant", top / "qdrant", root).suite == "1.13.0"


def _put_back(text: str) -> bool:
    return "put the files back" in text or "--path=DIR" in text


@pytest.mark.parametrize("fault", ["no entry", "no signature", "no list", "none"])
def test_a_fault_of_the_core_asks_nobody_to_change_the_add_on(
    tmp_path, keypair, capsys, fault  # noqa: F811
):
    """The release of the suite before is valid and listed; the add-on is the newer one."""
    top, before = _addons_repo(tmp_path)
    root = _core(tmp_path, keypair)
    _list(root, top, "papaia-addons")
    _bill(root, keypair, "1.13.0", {"papaia-addons": before})
    manifest = top / "qdrant" / "papaia-app.yaml"
    manifest.write_text(yaml.safe_dump({"name": "qdrant", "version": "4.0.0"}), encoding="utf-8")
    _git(top, "commit", "-qam", "next")
    _bill(root, keypair, VERSION, {"papaia-addons": _git(top, "rev-parse", "HEAD")})
    if fault != "no entry":
        _list(root, top, "papaia-addons", "1.4.1")
    config = _config(tmp_path, top / "qdrant", env="COMPOSE_PROFILES=\n")
    if fault == "no signature":
        (root / "compat" / f"suite-{VERSION}.yaml.sig").write_text("AAAA", encoding="ascii")
    elif fault == "no list":
        (root / provenance.LIST_PATH).unlink()
    elif fault == "none":
        assert _verdict("qdrant", top / "qdrant", root).proven
        manifest.write_text("name: qdrant\n", encoding="utf-8")

    found = _verdict("qdrant", top / "qdrant", root)
    assert found.refused and found.core_fault is (fault != "none")
    doctors = doctor.check_addon_files(
        doctor.Context(config, root, run=None, probes=None, now=None)).summary
    modules, rows = person.collect(config, root)
    notes = [person._withheld_addons(modules, rows, action)[0]
             for action in (person.EXPORT, person.ERASE)]
    (preflight,) = cli._provenance_findings(config, root)
    texts = [provenance.remedy(found), doctors, *(note for (note,) in notes)]
    for text in texts:
        assert _put_back(text) is (fault == "none"), text
        assert ("report the fault" in text) is (fault != "none"), text
    assert ("upgrade qdrant to a release" in preflight) is (fault == "none")
    capsys.readouterr()
    assert cli_addon._provenance_refuses("qdrant", top / "qdrant", root, config)
    refusal = capsys.readouterr().err
    assert ("install it from a release" in refusal) is (fault == "none"), refusal
    assert ("report the fault" in refusal) is (fault != "none"), refusal


def _swap(path: Path, old: str, new: str) -> bytes:
    """Other content of the same size and time stamps; returns what was there."""
    before, stamp = path.read_bytes(), path.stat()
    after = before.replace(old.encode(), new.encode())
    assert after != before and len(after) == len(before)
    path.write_bytes(after)
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    return before


def test_the_same_bytes_are_verified_and_parsed_once(release, monkeypatch):
    top, _, root = release
    provenance._verified_bill.cache_clear()
    provenance._parsed_list.cache_clear()
    checked = []
    real = suite._signature_valid
    monkeypatch.setattr(suite, "_signature_valid", lambda *a: checked.append(a) or real(*a))
    for _ in range(3):
        assert _verdict("qdrant", top / "qdrant", root).proven
    assert len(checked) == 1
    assert provenance._parsed_list.cache_info().misses == 1


def test_a_bill_changed_in_the_same_process_is_judged_anew(release, keypair):  # noqa: F811
    top, commit, root = release
    path = root / "compat" / f"suite-{VERSION}.yaml"
    assert _verdict("qdrant", top / "qdrant", root).proven
    signed = _swap(path, commit, "a" * 40)
    found = _verdict("qdrant", top / "qdrant", root)
    assert found.refused and "does not verify" in found.reason
    _sign(keypair[0], path)
    found = _verdict("qdrant", top / "qdrant", root)
    assert found.refused and "has no entry for it" in found.reason
    path.write_bytes(signed)
    _sign(keypair[0], path)
    assert _verdict("qdrant", top / "qdrant", root).proven


@pytest.mark.parametrize("part", ["signature", "key", "list"])
def test_another_signature_key_or_list_is_judged_anew(release, tmp_path, part):
    top, commit, root = release
    assert _verdict("qdrant", top / "qdrant", root).proven
    if part == "list":
        path = root / provenance.LIST_PATH
        before = _swap(path, commit, "a" * 40)
    else:
        name = f"compat/suite-{VERSION}.yaml.sig" if part == "signature" else suite.RELEASE_KEY_PATH
        path = root / name
        before = path.read_bytes()
        other = tmp_path / "other"
        other.mkdir()
        private = other / "key"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                        "-out", str(private)], check=True, capture_output=True)
        if part == "key":
            subprocess.run(["openssl", "ec", "-in", str(private), "-pubout", "-out", str(path)],
                           check=True, capture_output=True)
        else:
            _sign(private, root / "compat" / f"suite-{VERSION}.yaml")
        assert path.read_bytes() != before
    assert _verdict("qdrant", top / "qdrant", root).refused
    path.write_bytes(before)
    assert _verdict("qdrant", top / "qdrant", root).proven


def test_a_bill_that_could_not_be_checked_is_checked_again(release, monkeypatch):
    top, _, root = release
    provenance._verified_bill.cache_clear()
    with monkeypatch.context() as patched:
        patched.setattr(suite, "_signature_valid", lambda *a: False)
        assert _verdict("qdrant", top / "qdrant", root).refused
    assert _verdict("qdrant", top / "qdrant", root).proven


def test_no_caller_changes_what_the_next_one_gets(release):
    top, commit, root = release
    listed, unverified = provenance.bills(root)
    with pytest.raises(AttributeError):
        listed[0].commit = "a" * 40
    listed.clear()
    unverified[VERSION] = "x"
    contents = provenance.load_list(root)
    addons = contents[("papaia-addons", commit)]
    for part, key in ((contents, ("papaia-addons", commit)), (addons, "qdrant"),
                      (addons["qdrant"], "papaia-app.yaml")):
        with pytest.raises(TypeError):
            part[key] = {}
        with pytest.raises(TypeError):
            del part[key]
    assert _verdict("qdrant", top / "qdrant", root).proven


def test_a_patch_release_of_the_core_brings_its_own_bill(tmp_path, keypair):  # noqa: F811
    top, commit = _addons_repo(tmp_path)
    root = _core(tmp_path, keypair, "1.14.1")
    _list(root, top, "papaia-addons")
    _bill(root, keypair, "1.14.0", {"papaia-addons": "a" * 40})
    _bill(root, keypair, "1.14.1", {"papaia-addons": commit})
    assert _verdict("qdrant", top / "qdrant", root).suite == "1.14.1"


# ── which names are judged ───────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name",
    ["papaia", "manager", "papaia-manager", "papaia-me", "papaia-work", "papaia-connect",
     "papaia-rag"],
)
def test_a_part_of_the_platform_is_never_an_add_on(release, name):
    top, _, root = release
    found = _verdict(name, top / "qdrant", root)
    assert found.refused
    assert "a module of the core" in found.reason


@pytest.mark.parametrize(
    "name", ["qdrant", "qdrant-connect", "qdrant-ingest", "paperless", "paperless-connect",
             "espocrm"],
)
def test_the_add_ons_of_the_suite_are_judged(release, name):
    _, _, root = release
    assert name in provenance.reserved_names(root)


def test_every_name_of_the_naming_register_is_judged(release):
    """The owners and declarers, the image repositories among them."""
    top, _, root = release
    register = realm_sync.load_register()
    assert "paperless-mcp-rbac" in register.owners and "paperless" in register.declarers
    # Also a declarer that no other source names.
    named = provenance._register_modules(provenance.addon_names.register_path(REPO_ROOT))
    assert register.owners | register.declarers <= named
    for name in register.owners | register.declarers:
        assert _verdict(name, top / "qdrant", root).refused, name


def test_a_name_an_installation_confirmed_is_not_reserved(release, monkeypatch):
    _, _, root = release
    asked = []
    real = realm_sync.load_register
    monkeypatch.setattr(realm_sync, "load_register",
                        lambda *a, **kw: asked.append(kw) or real(*a, **kw))
    provenance._register_modules.cache_clear()
    provenance.reserved_names(root)
    assert asked == [{}]


def test_a_name_of_its_own_is_not_judged(release):
    top, _, root = release
    found = _verdict("acme-crm", top / "qdrant", root)
    assert not found.reserved and not found.refused and not found.proven


# The modules with a repository of their own that the bill of materials of 1.16.0 lists.
LISTED = ("papaia-studio", "papaia-flow", "papaia-assist")


def _module_release(
    tmp_path: Path, keypair, name: str = "papaia-flow", compose: str = ""  # noqa: F811
) -> tuple[Path, Path]:
    """The module repository `name` with its add-on in deploy/papaia-addon, listed in the
    signed bill of materials; (add-on directory, core checkout)."""
    top = tmp_path / name
    addon = top / "deploy" / "papaia-addon"
    addon.mkdir(parents=True)
    (addon / "papaia-app.yaml").write_text(f"name: {name}\n", encoding="utf-8")
    if compose:
        (addon / "docker-compose.yml").write_text(compose, encoding="utf-8")
    (top / "src.py").write_text("x = 1\n", encoding="utf-8")
    _git(tmp_path, "init", "-q", str(top))
    _git(top, "add", "-A")
    _git(top, "commit", "-q", "-m", "release")
    commit = _git(top, "rev-parse", "HEAD")
    root = _core(tmp_path, keypair)
    _bill(root, keypair, VERSION, {name: commit}, module=name)
    _list(root, top, name, "0.1.0")
    (tmp_path / "config").mkdir()
    return addon, root


@pytest.mark.parametrize("name", LISTED)
def test_a_module_a_bill_lists_needs_the_files_of_that_release(
    tmp_path, keypair, name  # noqa: F811
):
    addon, root = _module_release(tmp_path, keypair, name)
    found = _verdict(name, addon, root)
    assert found.proven
    assert found.repository == name
    (addon / "papaia-app.yaml").write_text(f"name: {name}\nexposes: []\n")
    assert _verdict(name, addon, root).refused


def test_studios_data_files_count_only_where_the_env_names_a_folder_inside(
    tmp_path, keypair  # noqa: F811
):
    """Its default is a folder of the workspace, mounted read-only."""
    workspace = tmp_path / "workspace"
    compose = (
        "services:\n  studio:\n    image: example.invalid/studio:1\n    volumes:\n"
        "      - ${PAPAIA_STUDIO_FILE_SOURCES_HOST_DIR:-${PAPAIA_WORKSPACE_DIR:-/srv/papaia/"
        "workspace}/addon-data/papaia-studio/file-sources}:/data:ro\n"
    )
    addon, root = _module_release(tmp_path, keypair, "papaia-studio", compose)
    (tmp_path / "config" / ".env").write_text(
        f"PAPAIA_WORKSPACE_DIR={workspace}\n", encoding="utf-8")
    outside = workspace / "addon-data" / "papaia-studio" / "file-sources"
    env = tmp_path / "config" / "addons" / "papaia-studio" / ".env"
    env.parent.mkdir(parents=True)
    for folder in (outside, addon / "file-sources"):
        folder.mkdir(parents=True)
    (outside / "customers.csv").write_text("a;b\n", encoding="utf-8")
    for value in ("", "./file-sources"):  # the folder inside is empty
        env.write_text(f"PAPAIA_STUDIO_FILE_SOURCES_HOST_DIR={value}\n", encoding="utf-8")
        assert _verdict("papaia-studio", addon, root).proven
    (addon / "file-sources" / "customers.csv").write_text("a;b\n", encoding="utf-8")
    found = _verdict("papaia-studio", addon, root)
    assert found.refused and not found.unlisted
    assert found.files == ("file-sources/customers.csv",)


def test_every_module_repository_is_in_one_of_the_two_groups():
    assert set(LISTED) | set(UNLISTED) == provenance.OWN_REPOSITORY_ADDONS


# ── test installations ───────────────────────────────────────────────────────


def test_the_test_list_lets_an_unverified_add_on_carry_its_name(release, tmp_path):
    _, _, root = release
    dev = tmp_path / "dev" / "qdrant"
    dev.mkdir(parents=True)
    found = _verdict("qdrant", dev, root, {provenance.TEST_KEY: "qdrant, paperless"})
    assert found.genuine and found.test and found.proven


def test_the_test_list_never_covers_a_part_of_the_platform(release, tmp_path):
    _, _, root = release
    found = _verdict("manager", tmp_path, root, {provenance.TEST_KEY: "manager"})
    assert found.refused


def test_under_kritis_the_test_list_withholds_what_it_names_and_nothing_else(release):
    top, _, root = release
    env = {provenance.TEST_KEY: "paperless", "PAPAIA_SECURITY_PROFILE": "kritis"}
    found = _verdict("paperless", top / "qdrant", root, env)
    assert found.refused
    assert "kritis" in found.reason
    assert _verdict("qdrant", top / "qdrant", root, env).proven
    # Named, it is withheld on the files of a release as well: the key itself is refused.
    assert _verdict("qdrant", top / "qdrant", root, {**env, provenance.TEST_KEY: "qdrant"}).refused


# ── where the verdict is used ────────────────────────────────────────────────


def test_platform_trust_needs_the_proof_not_only_name_and_version():
    matrix = suite.load_matrix(REPO_ROOT)
    assert catalog._trust("qdrant", "3.1.0", matrix, VERSION) == "addon"
    assert catalog._trust("qdrant", "3.1.0", matrix, VERSION, proven=True) == "platform"
    assert catalog._trust("acme", "3.1.0", matrix, VERSION, proven=True) == "addon"


def _config(tmp_path: Path, addon_path: Path, name: str = "qdrant", env: str = "") -> Path:
    config = tmp_path / "config"
    (config / "addons" / name).mkdir(parents=True)
    (config / ".env").write_text(env, encoding="utf-8")
    deployment.save(
        config,
        {"addons": [{"name": name, "path": str(addon_path), "active": True,
                     "state": "running", "project": name}]},
    )
    return config


def test_install_upgrade_and_rollback_refuse_a_name_of_the_suite_on_other_files(
    release, tmp_path, capsys
):
    top, _, root = release
    (top / "qdrant" / "docker-compose.yml").write_text("services: {evil: {}}\n")
    config = _config(tmp_path, top / "qdrant")
    assert cli_addon._gate_refuses("qdrant", top / "qdrant", root, None, config)
    err = capsys.readouterr().err
    assert "addon 'qdrant' is refused" in err
    assert "Install your own add-on under a name of its own" in err


def test_install_of_a_release_passes(release, tmp_path):
    top, _, root = release
    config = _config(tmp_path, top / "qdrant")
    assert not cli_addon._provenance_refuses("qdrant", top / "qdrant", root, config)


def test_a_test_install_is_written_to_the_audit_trail(release, tmp_path, capsys):
    _, _, root = release
    dev = tmp_path / "dev" / "qdrant"
    dev.mkdir(parents=True)
    config = _config(tmp_path, dev, env=f"{provenance.TEST_KEY}=qdrant\n")
    assert not cli_addon._provenance_refuses("qdrant", dev, root, config, str(uuid.uuid4()))
    assert "not verified against a release of the suite" in capsys.readouterr().err
    lines = (config / images.AUDIT_LOG).read_text(encoding="utf-8").splitlines()
    rows = [line for line in lines if provenance.TEST_EVENT in line]
    assert len(rows) == 1
    assert '"addon":"qdrant"' in rows[0].replace(" ", "")


def test_the_realm_sync_leaves_out_a_name_of_the_suite_on_other_files(
    release, tmp_path, capsys
):
    top, _, root = release
    (top / "qdrant" / "papaia-app.yaml").write_text(
        "name: qdrant\nversion: 3.1.0\nexposes: []\n", encoding="utf-8"
    )
    config = _config(tmp_path, top / "qdrant")
    modules = realm_sync.load_modules(config, root, root={})
    assert "qdrant" not in {m.name for m in modules}
    assert "add-on qdrant is left out of the realm sync" in capsys.readouterr().err


def test_the_upgrade_stops_for_an_add_on_the_target_would_leave_out(release, tmp_path):
    top, _, root = release
    good = _config(tmp_path / "good", top / "qdrant")
    assert cli._provenance_findings(good, root) == []
    (top / "qdrant" / "docker-compose.yml").write_text("services: {evil: {}}\n")
    (finding,) = cli._provenance_findings(good, root)
    assert finding.startswith("add-on qdrant: the target core would leave it out")


def test_the_upgrade_judges_an_add_on_it_moves_by_its_new_checkout(release, tmp_path):
    top, _, root = release
    old = tmp_path / "old" / "qdrant"
    shutil.copytree(top / "qdrant", old)
    (old / "extra").write_text("x", encoding="utf-8")
    config = _config(tmp_path / "moved", old)
    step = {"stage": "addons", "addon": "qdrant", "path": str(top / "qdrant")}
    assert cli._provenance_findings(config, root, [{**step, "action": "upgrade"}]) == []
    assert cli._provenance_findings(config, root, [{**step, "action": "block"}]) == []
    assert len(cli._provenance_findings(config, root, [{**step, "action": "keep"}])) == 1
    assert len(cli._provenance_findings(config, root)) == 1


# ── a module no bill of materials lists: the operator's confirmation ─────────

CORRELATION = "0b5a4c84-6f0a-4f36-9a4e-0d0c5a7d1e11"
# The modules no bill of materials of the suite lists.
UNLISTED = ("papaia-data", "papaia-knowledge-map", "papaia-messenger")


def _module(tmp_path: Path, name: str = "papaia-data", version: str = "0.5.0",
            folder: str = "module", **manifest) -> Path:
    path = tmp_path / folder / name
    path.mkdir(parents=True)
    (path / "papaia-app.yaml").write_text(
        yaml.safe_dump({"name": name, "version": version, **manifest}), encoding="utf-8"
    )
    (path / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    return path


def _events(config: Path, event: str) -> list[dict]:
    path = config / images.AUDIT_LOG
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return [row for row in map(json.loads, lines) if row["event"] == event]


@pytest.mark.parametrize("name", UNLISTED)
def test_a_module_no_bill_lists_is_withheld_until_its_files_are_confirmed(
    release, tmp_path, name
):
    _, _, root = release
    path, config = _module(tmp_path, name), tmp_path / "config"
    found = _verdict(name, path, root)
    assert found.refused and found.unlisted
    provenance.confirm(name, path, config, "addon-install", CORRELATION)
    found = _verdict(name, path, root)
    assert found.genuine and found.confirmed and not found.proven
    (row,) = _events(config, provenance.CONFIRMED_EVENT)
    assert (row["detail"]["addon"], row["correlation_id"]) == (name, CORRELATION)
    (path / "docker-compose.yml").write_text("services: {x: {}}\n", encoding="utf-8")
    found = _verdict(name, path, root)
    assert found.refused
    assert "have changed since the operator confirmed them" in found.reason


def test_a_confirmation_covers_its_own_name_only(release, tmp_path):
    _, _, root = release
    path = _module(tmp_path)
    provenance.confirm("papaia-data", path, tmp_path / "config", "addon-install", None)
    assert _verdict("papaia-knowledge-map", path, root).refused
    with pytest.raises(provenance.ProvenanceError, match="no repository of its own"):
        provenance.confirm("qdrant", path, tmp_path / "config", "addon-install", None)


def test_a_bill_nobody_can_verify_opens_nothing_and_is_named(tmp_path, keypair):  # noqa: F811
    addon, root = _module_release(tmp_path, keypair)
    (root / "compat" / f"suite-{VERSION}.yaml.sig").write_text("AAAA", encoding="ascii")
    found = _verdict("papaia-flow", addon, root)
    assert found.refused and found.unlisted and found.core_fault
    assert f"the bill of materials of suite {VERSION} does not verify" in found.reason
    assert "leave the files of papaia-flow as they are" in provenance.remedy(found)


def test_once_a_bill_lists_the_module_a_confirmation_does_not_count(tmp_path, keypair):  # noqa: F811
    addon, root = _module_release(tmp_path, keypair)
    (addon / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    provenance.confirm("papaia-flow", addon, tmp_path / "config", "addon-install", None)
    found = _verdict("papaia-flow", addon, root)
    assert found.refused and not found.unlisted
    assert found.files == ("docker-compose.yml",)


def test_the_last_versions_stay_confirmed_for_a_rollback(release, tmp_path):
    _, _, root = release
    config = tmp_path / "config"
    paths = [_module(tmp_path, version=f"0.{i}.0", folder=f"v{i}")
             for i in range(provenance.MAX_CONFIRMED + 1)]
    for path in paths:
        provenance.confirm("papaia-data", path, config, "addon-upgrade", None)
    states = [_verdict("papaia-data", path, root).confirmed for path in paths]
    assert states == [False] + [True] * provenance.MAX_CONFIRMED


def test_forgetting_a_confirmation_is_audited(release, tmp_path):
    _, _, root = release
    config, path = tmp_path / "config", _module(tmp_path)
    assert not provenance.forget("papaia-data", config, "addon-uninstall", None)
    provenance.confirm("papaia-data", path, config, "addon-install", None)
    assert provenance.forget("papaia-data", config, "addon-uninstall", None)
    assert _verdict("papaia-data", path, root).refused
    assert len(_events(config, provenance.FORGOTTEN_EVENT)) == 1


@pytest.mark.parametrize("text", [
    "[", "{}", '{"schema": "other", "addons": {}}',
    '{"schema": "papaia.addon-files-confirmed/1", "addons": {"papaia-data": [{"files": "*"}]}}',
    '{"schema": "papaia.addon-files-confirmed/1", "addons": {"qdrant": []}}',
    '{"schema": "papaia.addon-files-confirmed/1", "addons": []}',
])
def test_a_malformed_record_confirms_nothing(release, tmp_path, text):
    _, _, root = release
    path = tmp_path / "config" / provenance.CONFIRMED_PATH
    path.parent.mkdir(parents=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    found = _verdict("papaia-data", _module(tmp_path), root)
    assert found.refused and str(provenance.CONFIRMED_PATH) in found.reason


@pytest.mark.parametrize(("change", "says"), [
    (lambda d: os.symlink("/etc", d / "etc"), "holds a link"),
    (lambda d: (d / "docker-compose.yml").write_text(
        "services: {x: {volumes: ['./desktop.ini:/x:ro']}}\n"), "names desktop.ini"),
    (lambda d: (d / "docker-compose.yml").unlink(), "docker-compose.yml"),
    (lambda d: (d / "docker-compose.yml").write_text("include: [../other.yml]\n"), "other.yml"),
], ids=["link", "desktop-file", "no-compose", "include"])
def test_what_a_confirmation_does_not_cover_cannot_be_confirmed(release, tmp_path, change, says):
    path, config = _module(tmp_path), tmp_path / "config"
    change(path)
    with pytest.raises(provenance.ProvenanceError, match=says):
        provenance.confirm("papaia-data", path, config, "addon-install", None)
    assert not (config / provenance.CONFIRMED_PATH).exists()


def test_the_install_gate_asks_for_the_confirmation_and_shows_what_the_name_brings(
    release, tmp_path, capsys
):
    _, _, root = release
    path = _module(tmp_path, exposes=[{
        "id": "data.api", "kind": "rest", "audience": "papaia-data",
        "roles": [{"name": "data-member"}]}])
    config = _config(tmp_path, path, "papaia-data")
    assert cli_addon._gate_refuses("papaia-data", path, root, None, config)
    err = capsys.readouterr().err
    assert "--accept-unlisted-images" in err and "data-member" in err
    assert not cli_addon._gate_refuses("papaia-data", path, root, None, config, accepted=True)
    # The gate alone records nothing: a dry run and a refused install end there.
    assert not (config / provenance.CONFIRMED_PATH).exists()


@pytest.mark.parametrize("name", ["qdrant", "manager"])
def test_the_option_confirms_no_other_name_of_the_suite(release, tmp_path, name):
    _, _, root = release
    path = _module(tmp_path, name)
    config = _config(tmp_path, path, name)
    assert cli_addon._gate_refuses(name, path, root, None, config, accepted=True)


def test_a_stage_of_an_upgrade_goes_on_with_a_withheld_module(release, tmp_path, capsys):
    _, _, root = release
    path = _module(tmp_path)
    config = _config(tmp_path, path, "papaia-data")
    assert not cli_addon._gate_refuses("papaia-data", path, root, None, config, withheld_ok=True)
    assert "is withheld from the platform" in capsys.readouterr().err
    assert _verdict("papaia-data", path, root).refused


def test_a_stage_of_an_upgrade_that_is_asked_to_confirms_the_files(release, tmp_path, capsys):
    """`upgrade --resume --accept-unlisted-images` on files no earlier stage confirmed: the
    stage shows and confirms them instead of putting the module in place withheld, which the
    confirmation after the switch would then fail on (Fidonis/papaia#1113)."""
    _, _, root = release
    path = _module(tmp_path)
    config = _config(tmp_path, path, "papaia-data")
    shown: dict[str, str] = {}
    assert not cli_addon._gate_refuses("papaia-data", path, root, None, config,
                                       accepted=True, withheld_ok=True, shown=shown)
    assert "is withheld" not in capsys.readouterr().err
    args = argparse.Namespace(accept_files=True, config_dir=str(config), repo_root=str(root),
                              name="papaia-data", correlation_id=None)
    assert cli_addon._confirm_files(args, path, "addon-upgrade", shown.get("papaia-data", ""))
    assert not _verdict("papaia-data", path, root).refused


def test_only_the_way_back_takes_other_files_of_a_released_add_on(release, tmp_path):
    top, _, root = release
    (top / "qdrant" / "extra").write_text("x", encoding="utf-8")
    config = _config(tmp_path, top / "qdrant")
    gate = ("qdrant", top / "qdrant", root, None, config)
    assert cli_addon._gate_refuses(*gate, withheld_ok=True)
    assert not cli_addon._gate_refuses(*gate, returning=True)


def _args(root: Path, config: Path, name: str, **extra):
    return cli.build_parser().parse_args(
        ["--repo-root", str(root), "--config-dir", str(config), "addon-files-confirm",
         f"--name={name}", *(f"--{k.replace('_', '-')}={v}" for k, v in extra.items())])


def test_the_files_are_confirmed_after_the_registration_only_with_the_option(release, tmp_path):
    _, _, root = release
    path = _module(tmp_path)
    config = _config(tmp_path, path, "papaia-data")
    args = _args(root, config, "papaia-data", steps_file="x", files_shown="x")
    shown = provenance.files_digest("papaia-data", path, config)
    args.accept_files = False
    assert cli_addon._confirm_files(args, path, "addon-install", shown)
    assert _verdict("papaia-data", path, root).refused
    args.accept_files = True
    assert cli_addon._confirm_files(args, path, "addon-install", shown)
    assert _verdict("papaia-data", path, root).confirmed


@pytest.mark.parametrize("shown", ["", "sha256:" + "0" * 64])
def test_other_files_than_those_shown_are_not_confirmed(release, tmp_path, capsys, shown):
    _, _, root = release
    path = _module(tmp_path)
    config = _config(tmp_path, path, "papaia-data")
    args = _args(root, config, "papaia-data", steps_file="x", files_shown="x")
    args.accept_files = True
    assert not cli_addon._confirm_files(args, path, "addon-install", shown)
    assert "are not those that were checked and shown" in capsys.readouterr().err
    assert _verdict("papaia-data", path, root).refused


def test_a_file_that_comes_between_the_check_and_the_confirmation_stops_install(
    tmp_path, capsys, monkeypatch
):
    config = _install(tmp_path, "", [])
    path = _module(tmp_path)
    monkeypatch.setattr(cli_addon, "_render_integration", lambda *_: None)
    real = cli_addon.addons.seed_addon_env

    def seed(*args):
        (path / "later.txt").write_text("x", encoding="utf-8")
        return real(*args)

    monkeypatch.setattr(cli_addon.addons, "seed_addon_env", seed)
    args = _install_args(config, "papaia-data", path)
    args.accept_files = True
    assert cli_addon.cmd_addon_install(args) == 2
    err = capsys.readouterr().err
    assert "are not those that were checked and shown" in err
    assert not (config / provenance.CONFIRMED_PATH).exists()


def test_the_option_passes_when_the_files_are_confirmed_already(tmp_path, capsys, monkeypatch):
    """Nothing is shown then, and nothing is to be confirmed: no digest is missed."""
    config = _install(tmp_path, "", [])
    path = _module(tmp_path)
    monkeypatch.setattr(cli_addon, "_render_integration", lambda *_: None)
    install = _install_args(config, "papaia-data", path)
    install.accept_files = True
    assert cli_addon.cmd_addon_install(install) == 0
    assert "Confirmed the files" in capsys.readouterr().out
    assert cli_addon.cmd_addon_install(install) == 0
    said = capsys.readouterr()
    assert "Confirmed the files" not in said.out and "With its name" not in said.err

    v2, out = _module(tmp_path, version="0.6.0", folder="v2"), tmp_path / "files"
    provenance.confirm("papaia-data", v2, config, "addon-install", None)
    options = {"name": "papaia-data", "json": False, "accept_files": True}
    plan = test_addon_upgrade._args(
        config, REPO_ROOT, path=str(v2), force=False, answers_file=None, restore_point=None,
        answers_out=str(tmp_path / "answers"), files_out=str(out), **options)
    assert cli_addon.cmd_addon_upgrade_plan(plan) == 0
    assert out.read_text(encoding="utf-8") == ""
    assert test_addon_upgrade._apply(
        config, REPO_ROOT, v2, **options, answers_out=None, files_shown="") == 0

    steps, files = tmp_path / "steps.json", tmp_path / "shown.json"
    steps.write_text("[]", encoding="utf-8")
    cli.main(["--repo-root", str(REPO_ROOT), "--config-dir", str(config), "upgrade-preflight",
              f"--steps-file={steps}", "--accept-files=papaia-data", f"--files-out={files}"])
    assert json.loads(files.read_text(encoding="utf-8")) == {}
    confirm = _args(REPO_ROOT, config, "papaia-data", steps_file=steps, files_shown=files)
    assert cli.cmd_addon_files_confirm(confirm) == 0
    # A file that comes in between is still noticed.
    (v2 / "later.txt").write_text("x", encoding="utf-8")
    assert cli.cmd_addon_files_confirm(confirm) == 2


def test_a_file_that_comes_after_the_plan_stops_addon_upgrade(tmp_path, capsys, monkeypatch):
    """The plan step shows the digest and hands it to the apply step, which refuses other
    files before anything is switched."""
    config = _install(tmp_path, "", [])
    v1, v2 = _module(tmp_path), _module(tmp_path, version="0.6.0", folder="v2")
    monkeypatch.setattr(cli_addon, "_render_integration", lambda *_: None)
    args = _install_args(config, "papaia-data", v1)
    args.accept_files = True
    assert cli_addon.cmd_addon_install(args) == 0
    out = tmp_path / "files"
    options = {"name": "papaia-data", "json": False, "accept_files": True}
    plan = test_addon_upgrade._args(
        config, REPO_ROOT, path=str(v2), force=False, answers_file=None, restore_point=None,
        answers_out=str(tmp_path / "answers"), files_out=str(out), **options)
    assert cli_addon.cmd_addon_upgrade_plan(plan) == 0, capsys.readouterr().err
    shown = out.read_text(encoding="utf-8")
    assert shown == provenance.files_digest("papaia-data", v2, config)
    assert shown in capsys.readouterr().err
    before = (config / "deployment.yaml").read_bytes()
    apply = {**options, "answers_out": None, "files_shown": shown}
    (v2 / "later.txt").write_text("x", encoding="utf-8")
    assert test_addon_upgrade._apply(config, REPO_ROOT, v2, **apply) == 2
    assert "are not those shown before" in capsys.readouterr().err
    assert (config / "deployment.yaml").read_bytes() == before
    (v2 / "later.txt").unlink()
    # Nothing was shown, because nothing was to be confirmed then: refused as well.
    assert test_addon_upgrade._apply(
        config, REPO_ROOT, v2, **{**apply, "files_shown": ""}) == 2
    assert test_addon_upgrade._apply(config, REPO_ROOT, v2, **apply) == 0


def test_addon_install_and_upgrade_register_a_module_only_with_the_confirmation(
    tmp_path, capsys, monkeypatch
):
    """The commands themselves, on the shipped core: refused without the option, nothing
    changed; with it the files are confirmed before anything is rendered."""
    config = _install(tmp_path, "", [])
    v1 = _module(tmp_path, version="0.5.0")
    v2 = _module(tmp_path, version="0.6.0", folder="v2")

    def confirmed(path: Path) -> bool:
        return provenance.verdict(
            "papaia-data", path, REPO_ROOT, config, provenance.root_env(config)).confirmed

    rendered = []
    monkeypatch.setattr(
        cli_addon, "_render_integration", lambda *_: rendered.append((confirmed(v1), confirmed(v2)))
    )
    args = _install_args(config, "papaia-data", v1)
    before = (config / "deployment.yaml").read_bytes()
    assert cli_addon.cmd_addon_install(args) == 2
    assert (config / "deployment.yaml").read_bytes() == before
    args.accept_files = True
    assert cli_addon.cmd_addon_install(args) == 0, capsys.readouterr().err
    assert confirmed(v1)

    upgrade = {"name": "papaia-data", "answers_out": None, "json": False}
    assert test_addon_upgrade._apply(config, REPO_ROOT, v2, **upgrade) == 2
    assert not confirmed(v2)
    assert test_addon_upgrade._apply(config, REPO_ROOT, v2, accept_files=True, **upgrade) == 0
    assert rendered == [(True, False), (True, True)]

    assert cli.main(["--repo-root", str(REPO_ROOT), "--config-dir", str(config),
                     "image-accept", "--addon=papaia-data", "--forget"]) == 0
    assert not confirmed(v1) and not confirmed(v2)

    # Installed and withheld, as after an upgrade: the command without a path.
    again = _install_args(config, "papaia-data", v2)
    again.path = None
    assert cli_addon.cmd_addon_install(again) == 2 and not confirmed(v2)
    again.accept_files = True
    assert cli_addon.cmd_addon_install(again) == 0, capsys.readouterr().err
    assert confirmed(v2) and rendered[2:] == [(False, True)]


def test_the_core_upgrade_confirms_the_files_the_module_runs_from_afterwards(
    release, tmp_path, capsys
):
    _, _, root = release
    old, new = _module(tmp_path), _module(tmp_path, version="0.6.0", folder="new")
    config = _config(tmp_path, old, "papaia-data")
    steps = [{"stage": "data", "addon": "papaia-data", "action": "upgrade", "path": str(new)}]
    assert len(cli._provenance_findings(config, root, steps)) == 1
    assert cli._provenance_findings(config, root, steps, frozenset({"papaia-data"})) == []
    steps_file, files = tmp_path / "steps.json", tmp_path / "files"
    steps_file.write_text(json.dumps(steps), encoding="utf-8")
    cli.main(["--repo-root", str(root), "--config-dir", str(config), "upgrade-preflight",
              f"--steps-file={steps_file}", "--accept-files=papaia-data",
              f"--files-out={files}"])
    # What the name brings, and the files it is given for, before anything is changed.
    digest = provenance.files_digest("papaia-data", new, config)
    said = capsys.readouterr().out
    assert "With its name it gets:" in said and digest in said
    confirm = _args(root, config, "papaia-data", steps_file=steps_file, files_shown=files)
    (new / "later.txt").write_text("x", encoding="utf-8")
    assert cli.cmd_addon_files_confirm(confirm) == 2
    assert _verdict("papaia-data", new, root).refused
    (new / "later.txt").unlink()
    assert cli.cmd_addon_files_confirm(confirm) == 0
    assert _verdict("papaia-data", new, root).confirmed
    assert _verdict("papaia-data", old, root).refused
    (row,) = _events(config, provenance.CONFIRMED_EVENT)
    assert row["operation"] == "upgrade"


# ── files a desktop leaves ───────────────────────────────────────────────────


@pytest.mark.parametrize("name", sorted(provenance.DESKTOP_FILES))
def test_what_a_desktop_leaves_does_not_count(release, name):
    top, _, root = release
    (top / "qdrant" / "config" / name).write_bytes(b"\0")
    assert _verdict("qdrant", top / "qdrant", root).proven


@pytest.mark.parametrize("name", [".DS_Store.sh", "thumbs.db", "Desktop.ini", "._x", ".directory",
                                  "notes~"])
def test_every_other_stray_file_counts(release, name):
    top, _, root = release
    (top / "qdrant" / name).write_bytes(b"x")
    found = _verdict("qdrant", top / "qdrant", root)
    assert found.refused and found.files == (name,)


def test_a_link_with_the_name_of_a_desktop_file_counts(release):
    top, _, root = release
    os.symlink("/etc/passwd", top / "qdrant" / "desktop.ini")
    assert _verdict("qdrant", top / "qdrant", root).refused


def test_doctor_names_the_add_on_the_files_and_the_command(release, tmp_path):
    top, _, root = release
    config = _config(tmp_path, top / "qdrant")
    ctx = doctor.Context(config, root, run=None, probes=None, now=None)
    assert doctor.check_addon_files(ctx).status == doctor.PASS
    (top / "qdrant" / "notes.txt").write_text("x", encoding="utf-8")
    found = doctor.check_addon_files(ctx)
    assert found.status == doctor.FAIL
    assert "qdrant" in found.summary and "notes.txt" in found.summary
    assert found.details["withheld"][0]["files"] == ["notes.txt"]
    (config / ".env").write_text(f"{provenance.TEST_KEY}=qdrant\n", encoding="utf-8")
    assert doctor.check_addon_files(ctx).status == doctor.WARN
    data = _module(tmp_path)
    deployment.save(config, {"addons": [{"name": "papaia-data", "path": str(data),
                                         "active": True}]})
    found = doctor.check_addon_files(ctx)
    assert "papaia-ctl addon install papaia-data --accept-unlisted-images" in found.summary


def test_doctor_names_a_way_out_for_every_withheld_add_on(release, tmp_path):
    top, _, root = release
    config = _config(tmp_path, top / "qdrant")
    ctx = doctor.Context(config, root, run=None, probes=None, now=None)
    (top / "qdrant" / "notes.txt").write_text("x", encoding="utf-8")
    said = doctor.check_addon_files(ctx).summary
    assert "put the files back" in said
    assert "papaia-ctl addon upgrade qdrant --path=DIR" in said
    assert "PAPERLESS_RETENTION_TABLE_FILE" not in said

    def remedy(name, **fields):
        return provenance.remedy(provenance.Verdict(name, True, False, "x", **fields))

    assert "PAPERLESS_RETENTION_TABLE_FILE" in remedy("paperless", files=("retention.yaml",))
    assert "name of its own" in remedy("papaia-me")
    # Every reserved name either has a release that ships it, or needs another name.
    listed = yaml.safe_load((REPO_ROOT / provenance.LIST_PATH).read_text(encoding="utf-8"))
    shipped = {name for release in listed["releases"] for name in release["addons"]}
    assert shipped <= provenance.suite_addons()
    others = provenance.reserved_names(REPO_ROOT) - provenance.suite_addons()
    assert {"paperless-mcp-rbac", "mssql-mcp-rbac", "mediawiki-mcp-rbac"} <= others
    for name in others:
        assert "name of its own" in remedy(name) and "--path" not in remedy(name), name
    assert "--accept-unlisted-images" in remedy("papaia-data", unlisted=True)


# ── what an add-on declares: held back alone, refused before it is put in place ──────


def _declaring(tmp_path: Path, case: str) -> tuple[str, Path]:
    """An add-on the realm sync leaves out: (name, directory)."""
    account = {"id": "svc-flow-events", "roles": ["studio-member"]}
    name, entry = {
        "account": ("papaia-flow", {"id": "flow.api", "service_accounts": [account]}),
        "audience": ("acme", {"id": "acme.mcp", "kind": "mcp", "audience": "mcp-paperless"}),
    }[case]
    return name, _module(tmp_path, name, exposes=[entry])


@pytest.fixture
def carried(monkeypatch):
    """Every add-on carries its name; what it declares is the question."""
    monkeypatch.setattr(provenance, "verdict",
                        lambda name, *_: provenance.Verdict(name, True, True, "a release"))


CASES = [("account", "role studio-member belongs to papaia-studio"),
         ("audience", "audience 'mcp-paperless' may be declared only by paperless")]


@pytest.mark.parametrize(("case", "says"), CASES)
def test_an_add_on_that_declares_what_it_may_not_is_left_out_alone(
    tmp_path, carried, capsys, case, says
):
    name, path = _declaring(tmp_path, case)
    other = _module(tmp_path, "papaia-studio", exposes=[{"id": "studio.ui", "kind": "ui"}])
    config = _config(tmp_path, path, name)
    deployment.save(config, {"addons": [
        {"name": name, "path": str(path), "active": True},
        {"name": "papaia-studio", "path": str(other), "active": True}]})
    modules = realm_sync.load_modules(config, REPO_ROOT, root={})
    assert {m.name for m in modules} == {"papaia-studio"}
    err = capsys.readouterr().err
    assert f"add-on {name} is left out of the realm sync" in err
    assert says in err and "papaia-ctl doctor addon_files" in err
    register = realm_sync.load_register()
    plan = realm_sync.build_plan(register, modules, [])
    realm_sync._withheld(config, REPO_ROOT, {}, register, plan)
    assert plan.withheld == {realm_sync._owner_value(name)}
    assert plan.standing == {"studio"}
    found = doctor.check_addon_files(
        doctor.Context(config, REPO_ROOT, run=None, probes=None, now=None))
    assert found.status == doctor.FAIL and says in found.summary
    assert found.details["left_out"][0]["addon"] == name


@pytest.mark.parametrize(("case", "says"), CASES)
def test_such_an_add_on_is_refused_before_it_is_put_in_place(
    tmp_path, carried, capsys, monkeypatch, case, says
):
    monkeypatch.setattr(cli_addon, "_render_integration", lambda *_: None)
    name, bad = _declaring(tmp_path, case)
    good = _module(tmp_path, name, folder="good")
    config = _install(tmp_path, "", [])
    assert cli_addon.cmd_addon_install(_install_args(config, name, bad)) == 2
    assert says in capsys.readouterr().err
    assert cli_addon.cmd_addon_install(_install_args(config, name, good)) == 0
    before = (config / "deployment.yaml").read_bytes()
    assert test_addon_upgrade._apply(
        config, REPO_ROOT, bad, name=name, answers_out=None, json=False) == 2
    assert says in capsys.readouterr().err
    assert (config / "deployment.yaml").read_bytes() == before
    # The preflight of the core judges the version the upgrade moves the add-on to.
    assert cli._provenance_findings(config, REPO_ROOT) == []
    step = {"stage": "x", "addon": name, "path": str(bad)}
    (finding,) = cli._provenance_findings(config, REPO_ROOT, [{**step, "action": "upgrade"}])
    assert f"add-on {name}" in finding and says in finding
    assert cli._provenance_findings(config, REPO_ROOT, [{**step, "action": "block"}]) == []


@pytest.mark.parametrize("audience", ["mcp-wiki", "mcp-mssql"])
def test_an_open_audience_keeps_no_add_on_out(tmp_path, carried, audience):
    entry = {"id": "acme.mcp", "kind": "mcp", "audience": audience}
    path = _module(tmp_path, "acme", exposes=[entry])
    config = _config(tmp_path, path, "acme")
    assert realm_sync.held_back(config, REPO_ROOT, {}) == {}
    assert [m.name for m in realm_sync.load_modules(config, REPO_ROOT, root={})] == ["acme"]


def test_no_exported_client_is_made_for_an_add_on_left_out(
    tmp_path, carried, monkeypatch, capsys
):
    name, path = _declaring(tmp_path, "audience")
    config = _config(tmp_path, path, name)
    asked = []
    monkeypatch.setattr(keycloak_role_sync, "managed_clients", lambda m: asked.append(m) or [])
    assert keycloak_role_sync.addon_clients(config, REPO_ROOT) == []
    assert asked == [] and f"clients of add-on {name} skipped" in capsys.readouterr().err


def test_mein_bereich_leaves_a_withheld_add_on_out(release, tmp_path):
    top, _, root = release
    manifest = top / "qdrant" / "papaia-app.yaml"
    settings = {**SETTINGS, "module": "qdrant"}
    manifest.write_text(yaml.safe_dump(
        {"name": "qdrant", "version": "3.1.0", "personal_settings": settings}), encoding="utf-8")
    config = _config(tmp_path, top / "qdrant", env="COMPOSE_PROFILES=\n")

    def modules():
        return [m["module"] for m in me_area.registry(config, root)[0]["modules"]]

    assert modules() == []
    _git(top, "commit", "-qam", "settings")
    _bill(root, (tmp_path / "release.key", tmp_path / "release.pub"), VERSION,
          {"papaia-addons": _git(top, "rev-parse", "HEAD")})
    _list(root, top, "papaia-addons", "1.4.1")
    assert modules() == ["qdrant"]


# ── the wiring: catalog, realm sync, clients, upgrade ────────────────────────


def _sources(config: Path, root: Path, version: str = VERSION, **kw) -> dict:
    env = common.parse_env_file(config / ".env")
    return {s.provider: s for s in catalog._addon_sources(config, root, env, version, None, **kw)}


def test_the_catalog_offers_a_release_and_leaves_other_files_out(release, tmp_path):
    top, _, root = release
    manifest = top / "qdrant" / "papaia-app.yaml"
    manifest.write_text("name: qdrant\nversion: 3.1.0\nexposes: []\n", encoding="utf-8")
    config = _config(tmp_path, top / "qdrant")
    assert _sources(config, root) == {}
    held = _sources(config, root, include_withheld=True)["qdrant"]
    assert held.trust == "addon" and "papaia-app.yaml" in held.withheld
    _git(top, "commit", "-qam", "exposes")
    _bill(root, (tmp_path / "release.key", tmp_path / "release.pub"), VERSION,
          {"papaia-addons": _git(top, "rev-parse", "HEAD")})
    _list(root, top, "papaia-addons", "1.4.1")
    found = _sources(config, root)["qdrant"]
    assert found.withheld == "" and found.trust == "platform"


def test_a_confirmed_module_is_offered_without_platform_trust(tmp_path, keypair):  # noqa: F811
    # Suite 1.11.0 is the last row of the matrix that names Data: name and version fit.
    root = _core(tmp_path, keypair, "1.11.0")
    row = next(r for r in suite.load_matrix(root)["suites"] if r["suite"] == "1.11.0")
    version = row["versions"]["papaia-data"].removeprefix(">=").split(",")[0]
    path = _module(tmp_path, version=version, exposes=[])
    config = _config(tmp_path, path, "papaia-data")
    assert _sources(config, root, "1.11.0") == {}
    provenance.confirm("papaia-data", path, config, "addon-install", None)
    assert _sources(config, root, "1.11.0")["papaia-data"].trust == "addon"
    matrix = suite.load_matrix(root)
    assert catalog._trust("papaia-data", version, matrix, "1.11.0", proven=True) == "platform"


def test_a_malformed_section_of_a_withheld_add_on_does_not_stop_the_catalog(release, tmp_path):
    top, _, root = release
    (top / "qdrant" / "papaia-app.yaml").write_text(
        "name: qdrant\nversion: 3.1.0\nexposes: {no: list}\n", encoding="utf-8")
    assert _sources(_config(tmp_path, top / "qdrant"), root) == {}


def test_no_client_is_made_for_a_withheld_add_on(release, tmp_path, monkeypatch, capsys):
    _, _, root = release
    path = _module(tmp_path, integration={"keycloak": {"client_secrets": []}})
    config = _config(tmp_path, path, "papaia-data")
    asked = []
    monkeypatch.setattr(keycloak_role_sync, "managed_clients", lambda m: asked.append(m) or [])
    assert keycloak_role_sync.addon_clients(config, root) == []
    assert asked == []
    assert "clients of add-on papaia-data skipped" in capsys.readouterr().err
    provenance.confirm("papaia-data", path, config, "addon-install", None)
    keycloak_role_sync.addon_clients(config, root)
    assert len(asked) == 1


def test_the_realm_plan_names_the_withheld_and_the_standing_add_ons(release, tmp_path):
    top, _, root = release
    path = _module(tmp_path, "papaia-flow")
    config = _config(tmp_path, path, "papaia-flow")
    deployment.save(config, {"addons": [
        {"name": "papaia-flow", "path": str(path), "active": True},
        {"name": "qdrant", "path": str(top / "qdrant"), "active": True}]})
    register = realm_sync.load_register()
    plan = realm_sync.build_plan(register, [], [])
    realm_sync._withheld(config, root, {}, register, plan)
    assert (plan.withheld, plan.standing) == ({"flow"}, {"qdrant"})
    assert plan.withheld_accounts == {"flow-directory", "flow-control"} & plan.legacy_accounts


def test_the_preflight_reports_an_add_on_the_target_would_leave_out(
    release, tmp_path, monkeypatch, capsys
):
    """cmd_upgrade_preflight itself: the finding is asked for, with the stage plan."""
    top, _, root = release
    bad = tmp_path / "old" / "qdrant"
    shutil.copytree(top / "qdrant", bad)
    (bad / "extra").write_text("x", encoding="utf-8")
    config = _config(tmp_path, bad)
    steps = tmp_path / "steps.json"
    args = ["--repo-root", str(root), "--config-dir", str(config), "upgrade-preflight",
            f"--steps-file={steps}"]
    for action, named in (("keep", True), ("upgrade", False)):
        steps.write_text(json.dumps([{"stage": "addons", "addon": "qdrant", "action": action,
                                      "path": str(top / "qdrant")}]), encoding="utf-8")
        cli.main(args)
        said = "add-on qdrant: the target core would leave it out" in capsys.readouterr().err
        assert said is named, action


def test_every_render_of_the_catalog_audits_what_the_test_list_offers(tmp_path, monkeypatch):
    config = _install(tmp_path, "rag", [])
    seen = []
    monkeypatch.setattr(catalog, "_audit_test_grants", lambda *a: seen.append(a[2]["services"]))
    catalog.render(config, REPO_ROOT, now=NOW)
    catalog.render(config, REPO_ROOT, now=NOW)
    assert len(seen) == 2 and all(seen)


def test_an_offer_on_the_test_list_alone_leaves_one_audit_row(release, tmp_path):
    top, _, root = release
    (top / "qdrant" / "extra").write_text("x", encoding="utf-8")
    config = _config(tmp_path, top / "qdrant", env=f"{provenance.TEST_KEY}=qdrant,paperless\n")
    catalog._audit_test_grants(config, root, {"services": [{"provider": "qdrant"}]})
    (row,) = _events(config, provenance.TEST_GRANT_EVENT)
    assert row["detail"]["addons"] == ["qdrant"]
    (top / "qdrant" / "extra").unlink()
    catalog._audit_test_grants(config, root, {"services": [{"provider": "qdrant"}]})
    assert len(_events(config, provenance.TEST_GRANT_EVENT)) == 1


# ── requests of persons and records of processing ────────────────────────────


def _person_module(tmp_path: Path, name: str = "papaia-data") -> Path:
    fixture = Path(__file__).parent / "fixtures" / "person" / "addon-tasks"
    path = tmp_path / "module" / name
    shutil.copytree(fixture, path)
    text = (path / "papaia-app.yaml").read_text(encoding="utf-8")
    manifest = yaml.safe_load(text.replace("tasks.api", "data.api"))
    manifest["name"] = name
    (path / "papaia-app.yaml").write_text(
        yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return path


def test_a_withheld_module_stays_in_requests_and_records(tmp_path):
    """The shipped core and its own bills of materials: Data after an upgrade, confirmed,
    and with a changed file."""
    path = _person_module(tmp_path)
    config = _config(tmp_path, path, "papaia-data", env="COMPOSE_PROFILES=\n")

    def state():
        offered = {s.provider for s in catalog.installation_sources(config, REPO_ROOT)}
        (module,) = [m for m in person.collect(config, REPO_ROOT)[0] if m.name == "papaia-data"]
        assert person.EXPORT in module.actions and person.ERASE in module.actions
        pack = privacy_pack.collect(REPO_ROOT, config)
        records = pack.modules["data"]
        assert any(block[0] == "table" for block in records.blocks)
        marked = any("Die Plattform bietet es nicht an" in str(b) for b in records.blocks)
        assert marked is bool(module.withheld)
        return "papaia-data" in offered, bool(module.withheld)

    assert state() == (False, True)
    provenance.confirm("papaia-data", path, config, "addon-install", None)
    assert state() == (True, False)
    (path / "new.txt").write_text("x", encoding="utf-8")
    assert state() == (False, True)


def test_a_withheld_module_without_a_declaration_is_named_in_both(tmp_path):
    config = _config(tmp_path, _module(tmp_path), "papaia-data", env="COMPOSE_PROFILES=\n")
    modules, rows = person.collect(config, REPO_ROOT)
    assert "papaia-data" not in {m.name for m in modules}
    (row,) = [r for r in rows if r[0] == "papaia-data"]
    assert "does not say which personal data it holds" in row[2]
    pack = privacy_pack.collect(REPO_ROOT, config)
    records = pack.modules["data"]
    assert "welche Daten es verarbeitet" in str(records.blocks)
    assert any("papaia-data: withheld" in w for w in pack.warnings)


# ── a pre-release core with a test trust anchor ──────────────────────────────

PRE = "1.14.0-rc.1"


@pytest.fixture
def anchored(tmp_path, keypair):  # noqa: F811
    """A pre-release core whose own bill has the scope `test`; (add-on, core, key file)."""
    addon, root = _module_release(tmp_path, keypair)
    (root / "VERSION").write_text(f"{PRE}\n", encoding="utf-8")
    path = root / "compat" / f"suite-{VERSION}.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    path.unlink()
    doc["scope"] = "test"
    doc["suite"] = images.suite_version(PRE)
    path = root / "compat" / f"suite-{doc['suite']}.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    _sign(keypair[0], path)
    (root / suite.RELEASE_KEY_PATH).unlink()
    yield addon, root, keypair[1]
    provenance.use_test_anchor(root, tmp_path / "config", None)


def test_the_anchor_vouches_for_the_files_of_its_own_command_only(anchored, tmp_path, capsys):
    addon, root, key = anchored
    config = tmp_path / "config"
    assert _verdict("papaia-flow", addon, root).refused
    provenance.use_test_anchor(root, config, str(key), CORRELATION)
    assert _verdict("papaia-flow", addon, root).proven
    assert _verdict("papaia-flow", addon, root).proven
    # Visible: one row per process, whatever is judged how often.
    (row,) = _events(config, prerelease_anchor.EVENT)
    assert (row["detail"]["command"], row["correlation_id"]) == ("addon-provenance", CORRELATION)
    assert "TEST TRUST ANCHOR" in capsys.readouterr().err
    (addon / "extra").write_text("x", encoding="utf-8")
    assert _verdict("papaia-flow", addon, root).refused
    (addon / "extra").unlink()
    provenance.use_test_anchor(root, config, None)
    assert _verdict("papaia-flow", addon, root).refused


def test_another_anchor_in_the_same_process_is_judged_anew(anchored, tmp_path):
    addon, root, key = anchored
    config = tmp_path / "config"
    other = tmp_path / "other.pub"
    private = tmp_path / "other.key"
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                    "-out", str(private)], check=True, capture_output=True)
    subprocess.run(["openssl", "ec", "-in", str(private), "-pubout", "-out", str(other)],
                   check=True, capture_output=True)
    for anchor, proven in ((key, True), (other, False), (key, True), (None, False)):
        provenance.use_test_anchor(root, config, str(anchor) if anchor else None, CORRELATION)
        assert _verdict("papaia-flow", addon, root).proven is proven, anchor


def test_under_kritis_the_anchor_vouches_for_no_add_on(anchored, tmp_path):
    addon, root, key = anchored
    config = tmp_path / "config"
    (config / ".env").write_text("PAPAIA_SECURITY_PROFILE=kritis\n", encoding="utf-8")
    provenance.use_test_anchor(root, config, str(key))
    found = _verdict("papaia-flow", addon, root, common.parse_env_file(config / ".env"))
    assert found.refused and "kritis" in found.reason


def test_a_release_core_refuses_the_anchor_in_every_call(anchored, tmp_path, capsys):
    addon, root, key = anchored
    (root / "VERSION").write_text(f"{VERSION}\n", encoding="utf-8")
    with pytest.raises(prerelease_anchor.AnchorError):
        provenance.use_test_anchor(root, tmp_path / "config", str(key))
    assert _verdict("papaia-flow", addon, root).refused
    assert cli.main(["--repo-root", str(root), "--config-dir", str(tmp_path / "config"),
                     f"{provenance.ANCHOR_OPTION}={key}", "active-addons"]) == 2
    assert "ERROR" in capsys.readouterr().err


def test_no_environment_variable_sets_the_anchor(anchored, tmp_path, monkeypatch):
    addon, root, key = anchored
    for name in ("TEST_TRUST_ANCHOR", "CTL_ANCHOR_FLAGS", "ADDON_TEST_ANCHOR"):
        monkeypatch.setenv(name, str(key))
    assert provenance.test_anchor_arguments() is None
    assert _verdict("papaia-flow", addon, root).refused


def test_the_admin_container_gets_the_anchor_of_the_command(anchored, tmp_path, monkeypatch):
    _, root, key = anchored
    config = tmp_path / "config"
    monkeypatch.setattr(keycloak_admin_path, "_runner_ids", lambda *a: (1000, 1000))
    monkeypatch.setattr(keycloak_admin_path, "_MOUNT", __import__("re").compile("."))
    env = {"KC_ADMIN_RUNNER_IMAGE": "x"}
    plain = keycloak_admin_path.oneshot_argv(env, config, REPO_ROOT, ["realm-sync"])
    assert provenance.ANCHOR_OPTION not in " ".join(plain)
    provenance.use_test_anchor(root, config, str(key), CORRELATION)
    argv = keycloak_admin_path.oneshot_argv(env, config, REPO_ROOT, ["realm-sync"])
    path = key.resolve()
    assert f"{path}:{path}:ro" in argv
    assert argv[-3:] == [f"{provenance.ANCHOR_OPTION}={path}",
                         f"{provenance.ANCHOR_CORRELATION_OPTION}={CORRELATION}", "realm-sync"]


# ── the options of lib.cli before the command ────────────────────────────────


@pytest.mark.parametrize("call", [
    ["image-verify", "--command=addon-install", "--addon=papaia-data"],
    ["image-verify", "--command=addon-install", "--addon", "papaia-data"],
    ["image-accept", "--addon=papaia-data"],
])
@pytest.mark.parametrize("anchor", [[], [f"{provenance.ANCHOR_OPTION}=/k.pub"]])
def test_an_option_of_a_command_is_not_taken_for_one_before_it(call, anchor):
    args = cli.build_parser().parse_args(["--repo-root=/r", "--config-dir=/c", *anchor, *call])
    assert args.addon == "papaia-data"
    assert args.addon_test_anchor == ("/k.pub" if anchor else None)


def _commands(parser) -> dict:
    (sub,) = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    return sub.choices


def test_no_option_of_a_command_is_short_for_one_before_it():
    """On every version of Python, also one whose argparse resolves such a call."""
    parser = cli.build_parser()
    before = {o for a in parser._actions for o in a.option_strings}
    short = {
        (name, option, long)
        for name, command in _commands(parser).items()
        for option in (o for a in command._actions for o in a.option_strings)
        for long in before
        if option.startswith("--") and long != option and long.startswith(option)
    }
    assert ("image-verify", "--addon", provenance.ANCHOR_OPTION) in short  # it looks at them
    assert parser.allow_abbrev is False, sorted(short)
    with pytest.raises(SystemExit):
        parser.parse_args(["--repo=/r", "--config-dir=/c", "active-addons"])
