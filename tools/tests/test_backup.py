"""Tests for the backup/restore planner, catalogue and retention.

Everything here is filesystem- and YAML-level; the docker side lives in
tools/lib/sh/backup.sh and is exercised manually per the PR test plan.
"""

from __future__ import annotations

import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from lib import age, backup, backup_crypt, cli, envtree

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip(), encoding="utf-8")
    return path


def _core_repo(tmp_path: Path, *, project_volumes: dict[str, list[str]] | None = None) -> Path:
    """A minimal checkout whose root compose `include:`s two files, mirroring
    the real repo's structure so the include-walk is actually exercised."""
    repo = tmp_path / "papaia"
    _write(
        repo / "src" / "docker-compose.yml",
        """
        include:
          - path: ./infra/keycloak/docker-compose.yml
          - path: ./ai/librechat/docker-compose.yml
        """,
    )
    volumes = project_volumes or {
        "infra/keycloak": ["keycloak-postgresql"],
        "ai/librechat": ["librechat-images", "librechat-mongodb"],
    }
    for rel, keys in volumes.items():
        block = "\n".join(f"  {key}:" for key in keys)
        _write(
            repo / "src" / rel / "docker-compose.yml",
            f"services:\n  stub:\n    image: stub\nvolumes:\n{block}\n",
        )
    return repo


def _grouped_core_repo(tmp_path: Path) -> Path:
    """Like _core_repo, but the services actually mount their volumes and carry
    the module label -- which is what the grouping is read out of."""
    repo = tmp_path / "papaia-grouped"
    _write(
        repo / "src" / "docker-compose.yml",
        """
        include:
          - path: ./ai/librechat/docker-compose.yml
        """,
    )
    _write(
        repo / "src" / "ai" / "librechat" / "docker-compose.yml",
        """
        services:
          librechat-mongodb:
            image: stub
            profiles: [librechat]
            labels:
              de.fidonis.module: papaia-librechat
            volumes:
              - librechat-mongodb:/data/db
        volumes:
          librechat-mongodb:
        """,
    )
    return repo


def _config_dir(
    tmp_path: Path, *, project: str = "papaia", addons: list[dict] | None = None
) -> Path:
    config_dir = tmp_path / "papaia-config"
    _write(config_dir / ".env", f"COMPOSE_PROJECT_NAME={project}\n")
    _write(
        config_dir / "deployment.yaml",
        yaml.safe_dump({"addons": addons or []}, sort_keys=False),
    )
    return config_dir


def _addon(tmp_path: Path, name: str, compose: str) -> Path:
    addon_path = tmp_path / "papaia-addons" / name
    _write(addon_path / "docker-compose.yml", compose)
    return addon_path


def _entry(backup_id: str, created_at: str, *, result: str = "ok", path: str = "") -> dict:
    return {
        "id": backup_id,
        "path": path or f"/backups/{backup_id}",
        "created_at": created_at,
        "size_mb": 1.0,
        "result": result,
    }


# ---------------------------------------------------------------------------
# core volume resolution
# ---------------------------------------------------------------------------


def test_resolve_core_volumes_walks_include_list(tmp_path: Path):
    repo = _core_repo(tmp_path)
    assert backup.resolve_core_volumes(repo) == [
        "keycloak-postgresql",
        "librechat-images",
        "librechat-mongodb",
    ]


def test_resolve_core_volumes_deduplicates(tmp_path: Path):
    repo = _core_repo(
        tmp_path,
        project_volumes={
            "infra/keycloak": ["shared"],
            "ai/librechat": ["shared", "librechat-images"],
        },
    )
    assert backup.resolve_core_volumes(repo) == ["shared", "librechat-images"]


def test_resolve_core_volumes_without_compose_file(tmp_path: Path):
    # Synthetic contexts (minimal test repos) must degrade, not raise.
    assert backup.resolve_core_volumes(tmp_path / "nowhere") == []


# ---------------------------------------------------------------------------
# variable expansion and mount splitting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "env", "expected"),
    [
        ("${MEDIA_DIRECTORY:-./data/media}", {}, "./data/media"),
        ("${MEDIA_DIRECTORY:-./data/media}", {"MEDIA_DIRECTORY": ""}, "./data/media"),
        ("${MEDIA_DIRECTORY:-./data/media}", {"MEDIA_DIRECTORY": "/srv/m"}, "/srv/m"),
        ("${PAPAIA_CONFIG_DIR}/certs", {"PAPAIA_CONFIG_DIR": "/cfg"}, "/cfg/certs"),
        ("$HOME/data", {"HOME": "/root"}, "/root/data"),
        ("${UNSET}", {}, ""),
        # Nested defaults, as Compose resolves them.
        ("${A:-${B:-x}}", {}, "x"),
        ("${A:-${B:-x}}", {"B": "b"}, "b"),
        ("${A:-${B:-x}}", {"A": "a", "B": "b"}, "a"),
        ("${A:-${B}}/data", {"B": "/srv"}, "/srv/data"),
    ],
)
def test_expand(value, env, expected):
    assert backup.expand(value, env) == expected


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ("./data/media:/usr/src/media", ("./data/media", "/usr/src/media", "")),
        ("/srv/x:/target:ro", ("/srv/x", "/target", "ro")),
        ("named-volume:/target", ("named-volume", "/target", "")),
        # A Windows source must not be split on its drive-letter colon.
        ("C:/data/media:/target", ("C:/data/media", "/target", "")),
    ],
)
def test_split_mount(entry, expected):
    assert backup._split_mount(entry) == expected


# ---------------------------------------------------------------------------
# add-on bind mounts
# ---------------------------------------------------------------------------


def test_addon_bind_dirs_selects_data_dirs_only(tmp_path: Path):
    config_dir = tmp_path / "papaia-config"
    (config_dir / "certs").mkdir(parents=True)
    addon_path = _addon(
        tmp_path,
        "paperless",
        """
        services:
          paperless:
            image: stub
            volumes:
              - ${PAPAIA_CONFIG_DIR}/certs:/certs:ro
              - paperless-data:/usr/src/paperless/data
              - ${MEDIA_DIRECTORY:-./data/media}:/usr/src/paperless/media
              - ${EXPORT_DIRECTORY:-./data/export}:/usr/src/paperless/export
              - /var/run/docker.sock:/var/run/docker.sock
        volumes:
          paperless-data:
        """,
    )
    (addon_path / "data" / "media").mkdir(parents=True)
    (addon_path / "data" / "export").mkdir(parents=True)

    env = {"PAPAIA_CONFIG_DIR": str(config_dir)}
    found = backup.addon_bind_dirs(addon_path, env, config_dir)

    assert found == [
        (addon_path / "data" / "media").resolve(),
        (addon_path / "data" / "export").resolve(),
    ]


def test_addon_bind_dirs_skips_missing_and_read_only(tmp_path: Path):
    config_dir = tmp_path / "papaia-config"
    config_dir.mkdir(parents=True)
    addon_path = _addon(
        tmp_path,
        "sample",
        """
        services:
          app:
            image: stub
            volumes:
              - ./never-created:/a
              - ./read-only:/b:ro
              - ./present:/c
        """,
    )
    (addon_path / "read-only").mkdir()
    (addon_path / "present").mkdir()

    found = backup.addon_bind_dirs(addon_path, {}, config_dir)

    assert found == [(addon_path / "present").resolve()]


@pytest.mark.parametrize(
    ("entry", "variable"),
    [
        ("${MEDIA:-./data/media}:/media", "MEDIA"),
        ("${MEDIA:-${ROOT:-./data}/media}:/media", "MEDIA"),
        ("${MEDIA}:/media", "MEDIA"),
        ("$MEDIA:/media", "MEDIA"),
        # Setting the variable moves more than this folder, or nothing names it.
        ("${ROOT:-./data}/media:/media", None),
        ("./data/media:/media", None),
    ],
)
def test_a_bind_source_names_the_variable_that_moves_it(tmp_path: Path, entry, variable):
    addon_path = _addon(
        tmp_path, "sample", f"services:\n  app:\n    image: stub\n    volumes:\n      - {entry}\n"
    )
    env = {"MEDIA": "./data/media"} if entry.startswith(("${MEDIA}", "$MEDIA")) else {}

    (found,) = backup.addon_bind_sources(addon_path, env, tmp_path / "papaia-config")

    assert (found.path, found.target, found.variable) == (
        (addon_path / "data" / "media").resolve(), "/media", variable
    )


def _with_data_folder(tmp_path: Path, folder: str) -> tuple[Path, Path]:
    addon_path = _addon(
        tmp_path, "paperless",
        """
        services:
          app:
            image: stub
            volumes:
              - ${MEDIA_DIRECTORY:-./data/media}:/media
        """,
    )
    config_dir = _config_dir(
        tmp_path, addons=[{"name": "paperless", "path": str(addon_path), "active": True}]
    )
    _write(config_dir / "addons" / "paperless" / ".env", f"MEDIA_DIRECTORY={folder}\n")
    return config_dir, addon_path


def test_a_data_folder_that_cannot_be_reached_is_recorded_not_dropped(tmp_path: Path):
    """The manager runs a backup in a container that sees three directories of the host: a
    folder elsewhere was left out without a word."""
    folder = tmp_path / "elsewhere" / "media"
    config_dir, _ = _with_data_folder(tmp_path, str(folder))
    backups = tmp_path / "backups"

    plan = backup.build_plan(config_dir, _core_repo(tmp_path), backups)

    missing = [{"addon": "paperless", "path": str(folder.resolve())}]
    assert plan.missing_dirs == missing
    assert [a for a in plan.artifacts if a.kind == "binddir"] == []
    plan.snapshot.mkdir(parents=True)
    backup.write_plan(plan)
    plan = backup.read_plan(plan.snapshot)
    manifest = backup.write_manifest(
        plan.snapshot, plan, {backup.CONFIG_ARCHIVE: "ok"}, papaia_version="1.14.0"
    )
    assert manifest["missing_dirs"] == missing
    assert backup.record_backup(backups, plan, manifest, "ok")["missing_dirs"] == missing
    assert backup.load_index(backups)["backups"][0]["missing_dirs"] == missing

    folder.mkdir(parents=True)
    assert backup.build_plan(config_dir, _core_repo(tmp_path), backups).missing_dirs == []


def test_a_folder_the_add_on_has_not_created_yet_is_not_missing(tmp_path: Path):
    config_dir, _ = _with_data_folder(tmp_path, "")
    plan = backup.build_plan(config_dir, _core_repo(tmp_path), tmp_path / "backups")
    assert plan.missing_dirs == []


def test_a_scoped_plan_names_only_the_folders_of_its_add_ons(tmp_path: Path):
    config_dir, addon_path = _with_data_folder(tmp_path, str(tmp_path / "elsewhere"))
    with (addon_path / "docker-compose.yml").open("a", encoding="utf-8") as handle:
        handle.write("volumes:\n  db:\n")
    existing = [("papaia", "papaia_keycloak-postgresql"), ("paperless", "paperless_db")]

    def plan():
        return backup.build_plan(
            config_dir, _core_repo(tmp_path), tmp_path / "backups", existing=existing
        )

    assert backup.scope_plan(plan(), "addon:paperless").missing_dirs
    assert not backup.scope_plan(plan(), "volume:papaia_keycloak-postgresql").missing_dirs


def test_addon_bind_dirs_without_compose_file(tmp_path: Path):
    assert backup.addon_bind_dirs(tmp_path / "nope", {}, tmp_path) == []


# ---------------------------------------------------------------------------
# plan construction
# ---------------------------------------------------------------------------


def test_build_plan_prefixes_core_volumes_with_project_name(tmp_path: Path):
    repo = _core_repo(tmp_path)
    config_dir = _config_dir(tmp_path, project="papaia-demo")
    existing = [
        ("papaia-demo", "papaia-demo_keycloak-postgresql"),
        ("papaia-demo", "papaia-demo_librechat-images"),
        ("papaia-demo", "papaia-demo_librechat-mongodb"),
    ]

    plan = backup.build_plan(config_dir, repo, tmp_path / "backups", existing=existing)

    assert plan.core_project == "papaia-demo"
    volumes = [a.source for a in plan.artifacts if a.kind == "volume"]
    assert volumes == [
        "papaia-demo_keycloak-postgresql",
        "papaia-demo_librechat-images",
        "papaia-demo_librechat-mongodb",
    ]


def test_build_plan_always_includes_the_config_dir(tmp_path: Path):
    plan = backup.build_plan(
        _config_dir(tmp_path), _core_repo(tmp_path), tmp_path / "backups"
    )
    config_artifacts = [a for a in plan.artifacts if a.kind == "configdir"]
    assert len(config_artifacts) == 1
    assert config_artifacts[0].archive == backup.CONFIG_ARCHIVE


def test_build_plan_skips_declared_volumes_that_do_not_exist(tmp_path: Path):
    repo = _core_repo(tmp_path)
    config_dir = _config_dir(tmp_path)
    # Only one of the three declared volumes was ever created (the others sit
    # behind a profile that is currently disabled).
    existing = [("papaia", "papaia_keycloak-postgresql")]

    plan = backup.build_plan(config_dir, repo, tmp_path / "backups", existing=existing)

    assert [a.source for a in plan.artifacts if a.kind == "volume"] == [
        "papaia_keycloak-postgresql"
    ]
    assert plan.skipped == ["papaia_librechat-images", "papaia_librechat-mongodb"]


def test_build_plan_includes_labelled_volumes_that_are_no_longer_declared(tmp_path: Path):
    """A volume from a profile that has since been removed from the compose
    files still holds data and must be archived."""
    repo = _core_repo(tmp_path)
    config_dir = _config_dir(tmp_path)
    existing = [
        ("papaia", "papaia_keycloak-postgresql"),
        ("papaia", "papaia_librechat-images"),
        ("papaia", "papaia_librechat-mongodb"),
        ("papaia", "papaia_searxng_data"),
    ]

    plan = backup.build_plan(config_dir, repo, tmp_path / "backups", existing=existing)

    assert "papaia_searxng_data" in [a.source for a in plan.artifacts if a.kind == "volume"]


def _listing(tmp_path: Path, text: str) -> Path:
    """The `PROJECT<TAB>VOLUME` file bash writes from `docker volume ls`, byte for byte."""
    path = tmp_path / "volumes.tsv"
    path.write_bytes(text.encode("utf-8"))
    return path


def test_parse_existing_volumes_reads_project_and_name(tmp_path: Path):
    listing = _listing(tmp_path, "papaia\tpapaia_keycloak-postgresql\nflow\tflow_flow-db\n")

    assert backup.parse_existing_volumes(listing) == [
        ("papaia", "papaia_keycloak-postgresql"),
        ("flow", "flow_flow-db"),
    ]


def test_parse_existing_volumes_keeps_a_volume_without_a_compose_label(tmp_path: Path):
    """`docker volume create`, which a restore runs, sets no compose label, so `docker volume
    ls` prints an empty project: the line is `<TAB>name`. Stripping the line ate that TAB and
    read the name as the project of a volume without a name."""
    listing = _listing(
        tmp_path, "\tpapaia_keycloak-postgresql\npapaia\tpapaia_librechat-images\n"
    )

    assert backup.parse_existing_volumes(listing) == [
        ("", "papaia_keycloak-postgresql"),
        ("papaia", "papaia_librechat-images"),
    ]


def test_parse_existing_volumes_accepts_crlf_line_ends(tmp_path: Path):
    """A docker.exe writes CRLF; the CR belongs to neither the project nor the name."""
    listing = _listing(
        tmp_path, "\tpapaia_keycloak-postgresql\r\npapaia\tpapaia_librechat-images\r\n"
    )

    assert backup.parse_existing_volumes(listing) == [
        ("", "papaia_keycloak-postgresql"),
        ("papaia", "papaia_librechat-images"),
    ]


def test_parse_existing_volumes_skips_blank_lines_and_a_missing_file(tmp_path: Path):
    listing = _listing(tmp_path, "\n\npapaia\tpapaia_keycloak-postgresql\n  \n\t\n")

    assert backup.parse_existing_volumes(listing) == [("papaia", "papaia_keycloak-postgresql")]
    assert backup.parse_existing_volumes(None) == []
    assert backup.parse_existing_volumes(tmp_path / "absent.tsv") == []


def test_build_plan_includes_declared_volumes_that_carry_no_label(tmp_path: Path):
    """A restore leaves its volumes without the compose label. They are declared and they
    exist, so they are archived: reading them as absent made every later backup, and the
    restore point of the next upgrade, hold no volume at all."""
    repo = _core_repo(tmp_path)
    config_dir = _config_dir(tmp_path)
    # One volume of the project still carries its label and another project's volume is
    # there too, so the listing is not empty and a volume read as absent is skipped.
    listing = _listing(
        tmp_path,
        "\tpapaia_keycloak-postgresql\n\tpapaia_librechat-images\n"
        "papaia\tpapaia_librechat-mongodb\nother\tother_data\n",
    )

    plan = backup.build_plan(
        config_dir,
        repo,
        tmp_path / "backups",
        existing=backup.parse_existing_volumes(listing),
    )

    assert [a.source for a in plan.artifacts if a.kind == "volume"] == [
        "papaia_keycloak-postgresql",
        "papaia_librechat-images",
        "papaia_librechat-mongodb",
    ]
    assert plan.skipped == []


def test_build_plan_leaves_an_unlabelled_volume_that_is_not_declared_alone(tmp_path: Path):
    """Without a label nothing ties a volume to this project but a declared name; one that no
    compose file declares is not picked up, and nobody else's volume is archived by mistake."""
    repo = _core_repo(tmp_path)
    listing = _listing(
        tmp_path,
        "\tpapaia_keycloak-postgresql\n\tpapaia_leftover\n\tsomeone-elses-data\n"
        "papaia\tpapaia_librechat-images\npapaia\tpapaia_librechat-mongodb\n",
    )

    plan = backup.build_plan(
        _config_dir(tmp_path),
        repo,
        tmp_path / "backups",
        existing=backup.parse_existing_volumes(listing),
    )

    assert [a.source for a in plan.artifacts if a.kind == "volume"] == [
        "papaia_keycloak-postgresql",
        "papaia_librechat-images",
        "papaia_librechat-mongodb",
    ]
    assert plan.skipped == []


def test_build_plan_falls_back_to_declared_names_without_docker(tmp_path: Path):
    plan = backup.build_plan(
        _config_dir(tmp_path), _core_repo(tmp_path), tmp_path / "backups", existing=[]
    )
    assert [a.source for a in plan.artifacts if a.kind == "volume"] == [
        "papaia_keycloak-postgresql",
        "papaia_librechat-images",
        "papaia_librechat-mongodb",
    ]


def test_build_plan_includes_addon_volumes_under_the_directory_basename(tmp_path: Path):
    """Add-on volumes are prefixed with the compose project, which is the
    add-on *directory* name -- not the manifest name."""
    repo = _core_repo(tmp_path)
    addon_path = _addon(
        tmp_path,
        "paperless-dir",
        """
        services:
          app:
            image: stub
        volumes:
          paperless-data:
          paperless-pgdata:
        """,
    )
    config_dir = _config_dir(
        tmp_path,
        addons=[{"name": "paperless", "path": str(addon_path), "active": True}],
    )

    plan = backup.build_plan(config_dir, repo, tmp_path / "backups", existing=[])

    addon_volumes = [a.source for a in plan.artifacts if a.owner == "addon:paperless"]
    assert addon_volumes == ["paperless-dir_paperless-data", "paperless-dir_paperless-pgdata"]


def test_build_plan_ignores_connector_addons(tmp_path: Path):
    """paperless-connect points at an *external* Paperless instance: it owns no
    volumes and no data bind mounts, so it must contribute nothing."""
    repo = _core_repo(tmp_path)
    addon_path = _addon(
        tmp_path,
        "paperless-connect",
        """
        services:
          paperless-mcp:
            image: stub
            environment:
              PAPERLESS_MCP_PAPERLESS_URL: https://paperless.example.com
            volumes:
              - ${PAPAIA_CONFIG_DIR}/certs:/certs:ro
        networks:
          papaia-paperless-connect-net:
            driver: bridge
        """,
    )
    config_dir = _config_dir(
        tmp_path,
        addons=[{"name": "paperless-connect", "path": str(addon_path), "active": True}],
    )

    plan = backup.build_plan(config_dir, repo, tmp_path / "backups", existing=[])

    assert [a for a in plan.artifacts if a.owner == "addon:paperless-connect"] == []
    assert plan.addons == ["paperless-connect"]


def test_build_plan_skips_inactive_addons(tmp_path: Path):
    repo = _core_repo(tmp_path)
    addon_path = _addon(
        tmp_path, "paperless", "services:\n  app:\n    image: stub\nvolumes:\n  data:\n"
    )
    config_dir = _config_dir(
        tmp_path, addons=[{"name": "paperless", "path": str(addon_path), "active": False}]
    )

    plan = backup.build_plan(config_dir, repo, tmp_path / "backups", existing=[])

    assert plan.addons == []


def test_build_plan_archive_names_are_unique(tmp_path: Path):
    repo = _core_repo(tmp_path)
    addon_path = _addon(
        tmp_path,
        "paperless",
        """
        services:
          app:
            image: stub
            volumes:
              - ./data/media:/a
              - ./data/export:/b
        """,
    )
    (addon_path / "data" / "media").mkdir(parents=True)
    (addon_path / "data" / "export").mkdir(parents=True)
    config_dir = _config_dir(
        tmp_path, addons=[{"name": "paperless", "path": str(addon_path), "active": True}]
    )

    plan = backup.build_plan(config_dir, repo, tmp_path / "backups", existing=[])

    archives = [a.archive for a in plan.artifacts]
    assert len(archives) == len(set(archives))
    assert sorted(a.archive for a in plan.artifacts if a.kind == "binddir") == [
        "binds/paperless--data-export.tar.gz.age",
        "binds/paperless--data-media.tar.gz.age",
    ]


# ---------------------------------------------------------------------------
# plan / manifest round trips
# ---------------------------------------------------------------------------


def _audit_plan(tmp_path: Path) -> backup.BackupPlan:
    """The audit store between other core volumes, and an add-on with a volume and a folder."""
    repo = _core_repo(tmp_path, project_volumes={
        "infra/keycloak": ["keycloak-postgresql", backup.AUDIT_STORE_VOLUME],
        "ai/librechat": ["librechat-mongodb", "work-pgdata"],
    })
    addon_path = _addon(tmp_path, "flow", """
        services:
          app:
            image: stub
            volumes:
              - flow-db:/data
              - ./data/files:/files
        volumes:
          flow-db:
        """)
    (addon_path / "data" / "files").mkdir(parents=True, exist_ok=True)
    config_dir = _config_dir(tmp_path, addons=[{
        "name": "flow", "path": str(addon_path), "compose_project": "flow", "active": True,
    }])
    return backup.build_plan(config_dir, repo, tmp_path / "backups", existing=[])


def test_the_audit_store_is_archived_after_every_source(tmp_path: Path, monkeypatch):
    store = f"papaia_{backup.AUDIT_STORE_VOLUME}"
    plan = _audit_plan(tmp_path / "ordered")

    assert plan.artifacts[-1].source == store
    assert [a.source for a in plan.artifacts].count(store) == 1
    assert plan.artifacts[0].kind == "configdir"
    kinds = [(a.kind, a.owner) for a in plan.artifacts]
    assert ("volume", "addon:flow") in kinds and ("binddir", "addon:flow") in kinds
    backup.common.ensure_dir(plan.snapshot)
    backup.write_plan(plan)
    assert backup.read_plan(plan.snapshot).artifacts[-1].source == store

    # Without the step the store lies before the workplace and the add-on.
    monkeypatch.setattr(backup, "audit_store_last", lambda artifacts, _project: artifacts)
    unordered = [a.source for a in _audit_plan(tmp_path / "unordered").artifacts]
    assert unordered.index(store) < unordered.index("papaia_work-pgdata") < len(unordered) - 2
    # Nothing else changes its place.
    assert [a.archive for a in plan.artifacts if a.source != store] == [
        a.archive for a in _audit_plan(tmp_path / "ordered").artifacts if a.source != store
    ]


def test_a_scoped_plan_keeps_the_audit_store_last_and_never_adds_it(tmp_path: Path):
    store = f"papaia_{backup.AUDIT_STORE_VOLUME}"
    both = backup.scope_plan(_audit_plan(tmp_path / "both"), f"volume:{store},addon:flow")
    assert len(both.artifacts) == 3 and both.artifacts[-1].source == store
    addon = backup.scope_plan(_audit_plan(tmp_path / "addon"), "addon:flow")
    assert {a.owner for a in addon.artifacts} == {"addon:flow"}


def test_a_volume_of_an_add_on_that_is_named_like_the_audit_store_is_not_it():
    def volume(source: str) -> backup.Artifact:
        return backup.Artifact("volume", f"volumes/{source}", source, "core")

    names = [f"flow_{backup.AUDIT_STORE_VOLUME}", "papaia_a", "papaia_b"]
    ordered = backup.audit_store_last([volume(n) for n in names], "papaia")
    assert [a.source for a in ordered] == names


def test_the_audit_store_is_a_volume_of_this_core():
    """A renamed volume would silently lose its place at the end of the plan."""
    repo = Path(__file__).resolve().parents[2]
    owner = backup.resolve_core_volume_owners(repo)[backup.AUDIT_STORE_VOLUME]
    assert owner.profiles == ("audit",)


def test_plan_round_trip(tmp_path: Path):
    plan = backup.build_plan(
        _config_dir(tmp_path), _core_repo(tmp_path), tmp_path / "backups", existing=[]
    )
    plan.snapshot.mkdir(parents=True)
    backup.write_plan(plan)

    restored = backup.read_plan(plan.snapshot)

    assert restored.backup_id == plan.backup_id
    assert restored.core_project == plan.core_project
    assert [a.archive for a in restored.artifacts] == [a.archive for a in plan.artifacts]


def test_read_plan_without_file_raises(tmp_path: Path):
    with pytest.raises(backup.BackupError):
        backup.read_plan(tmp_path)


def test_write_manifest_lists_successful_artifacts_only(tmp_path: Path):
    plan = backup.build_plan(
        _config_dir(tmp_path), _core_repo(tmp_path), tmp_path / "backups", existing=[]
    )
    plan.snapshot.mkdir(parents=True)
    results = {a.archive: "ok" for a in plan.artifacts}
    broken = plan.artifacts[-1].archive
    results[broken] = "failed"

    manifest = backup.write_manifest(plan.snapshot, plan, results, papaia_version="1.0.0")

    archives = [a["archive"] for a in manifest["artifacts"]]
    assert broken not in archives
    assert len(archives) == len(plan.artifacts) - 1
    assert backup.read_manifest(plan.snapshot)["id"] == plan.backup_id


def test_write_manifest_treats_unreported_artifacts_as_failed(tmp_path: Path):
    plan = backup.build_plan(
        _config_dir(tmp_path), _core_repo(tmp_path), tmp_path / "backups", existing=[]
    )
    plan.snapshot.mkdir(parents=True)

    manifest = backup.write_manifest(plan.snapshot, plan, {}, papaia_version="1.0.0")

    assert manifest["artifacts"] == []


def test_write_manifest_carries_the_grouping_fields(tmp_path: Path):
    """A partial restore selects on these, so they have to survive the plan ->
    manifest hop. `project` used to be computed and then dropped here."""
    plan = backup.build_plan(
        _config_dir(tmp_path), _grouped_core_repo(tmp_path), tmp_path / "backups", existing=[]
    )
    plan.snapshot.mkdir(parents=True)
    results = {a.archive: "ok" for a in plan.artifacts}

    manifest = backup.write_manifest(plan.snapshot, plan, results, papaia_version="1.0.0")

    assert manifest["version"] == backup.MANIFEST_VERSION
    mongodb = next(
        a for a in manifest["artifacts"] if a["target"] == "papaia_librechat-mongodb"
    )
    assert mongodb["module"] == "librechat"
    assert mongodb["profiles"] == ["librechat"]
    assert mongodb["services"] == ["librechat-mongodb"]
    assert mongodb["project"] == "papaia"
    # The config archive stays ungrouped: it is not selectable on its own.
    config = next(a for a in manifest["artifacts"] if a["kind"] == "configdir")
    assert config["module"] == ""


def test_build_plan_leaves_an_undeclared_volume_ungrouped(tmp_path: Path):
    """A volume that carries the project label but is no longer declared has no
    owner record. It keeps its data and stays reachable by name, but must not
    be invented into a module."""
    plan = backup.build_plan(
        _config_dir(tmp_path),
        _grouped_core_repo(tmp_path),
        tmp_path / "backups",
        existing=[("papaia", "papaia_leftover")],
    )
    leftover = next(a for a in plan.artifacts if a.source == "papaia_leftover")
    assert leftover.module == ""
    assert leftover.profiles == []


def test_build_plan_groups_addon_artifacts_under_the_addon_name(tmp_path: Path):
    addon_path = _addon(
        tmp_path,
        "paperless-dir",
        "services:\n  app:\n    image: stub\nvolumes:\n  paperless-data:\n",
    )
    config_dir = _config_dir(
        tmp_path,
        addons=[{"name": "paperless", "path": str(addon_path), "active": True}],
    )
    plan = backup.build_plan(
        config_dir,
        _grouped_core_repo(tmp_path),
        tmp_path / "backups",
        existing=[("paperless-dir", "paperless-dir_paperless-data")],
    )
    volume = next(a for a in plan.artifacts if a.owner == "addon:paperless")
    # Manifest name for the module, directory basename for the project -- the
    # two differ by design and a scoped restore needs both.
    assert volume.module == "paperless"
    assert volume.project == "paperless-dir"
    assert volume.profiles == []


def test_read_results_parses_tsv(tmp_path: Path):
    _write(tmp_path / backup.RESULTS_NAME, "volumes/a.tar.gz\tok\nvolumes/b.tar.gz\tfailed\n")
    assert backup.read_results(tmp_path) == {
        "volumes/a.tar.gz": "ok",
        "volumes/b.tar.gz": "failed",
    }


def test_read_manifest_without_file_raises(tmp_path: Path):
    with pytest.raises(backup.BackupError):
        backup.read_manifest(tmp_path)


# ---------------------------------------------------------------------------
# catalogue
# ---------------------------------------------------------------------------


def test_record_backup_round_trip(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    plan = backup.build_plan(
        _config_dir(tmp_path), _core_repo(tmp_path), backup_dir, existing=[]
    )
    plan.snapshot.mkdir(parents=True)
    (plan.snapshot / "payload.bin").write_bytes(b"x" * 3 * 1024 * 1024)
    manifest = backup.write_manifest(
        plan.snapshot,
        plan,
        {a.archive: "ok" for a in plan.artifacts},
        papaia_version="1.0.0",
    )

    entry = backup.record_backup(backup_dir, plan, manifest, "ok")

    assert entry["id"] == plan.backup_id
    assert entry["result"] == "ok"
    assert entry["size_mb"] == pytest.approx(3.0, abs=0.1)
    assert backup.load_index(backup_dir)["backups"] == [entry]


def test_record_backup_replaces_an_entry_with_the_same_id(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    plan = backup.build_plan(
        _config_dir(tmp_path), _core_repo(tmp_path), backup_dir, existing=[]
    )
    plan.snapshot.mkdir(parents=True)
    manifest = backup.write_manifest(plan.snapshot, plan, {}, papaia_version="1.0.0")

    backup.record_backup(backup_dir, plan, manifest, "failed")
    backup.record_backup(backup_dir, plan, manifest, "ok")

    backups = backup.load_index(backup_dir)["backups"]
    assert len(backups) == 1
    assert backups[0]["result"] == "ok"


def test_load_index_on_empty_directory(tmp_path: Path):
    assert backup.load_index(tmp_path) == {"version": 1, "backups": []}


def test_load_index_rejects_broken_yaml(tmp_path: Path):
    _write(tmp_path / backup.INDEX_NAME, "backups: [oops\n")
    with pytest.raises(backup.BackupError):
        backup.load_index(tmp_path)


# ---------------------------------------------------------------------------
# retention
# ---------------------------------------------------------------------------


def _seed_index(backup_dir: Path, entries: list[dict]) -> None:
    backup_dir.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        Path(entry["path"]).mkdir(parents=True, exist_ok=True)
    backup.save_index(backup_dir, {"version": 1, "backups": entries})


def test_prune_removes_old_snapshots_and_their_entries(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    now = datetime(2026, 7, 30, tzinfo=timezone.utc)
    old = _entry("old", (now - timedelta(days=30)).isoformat(), path=str(backup_dir / "old"))
    recent = _entry(
        "recent", (now - timedelta(days=2)).isoformat(), path=str(backup_dir / "recent")
    )
    _seed_index(backup_dir, [old, recent])

    removed = backup.prune(backup_dir, 14, now=now)

    assert removed == ["old"]
    assert not (backup_dir / "old").exists()
    assert (backup_dir / "recent").is_dir()
    assert [b["id"] for b in backup.load_index(backup_dir)["backups"]] == ["recent"]


def test_prune_leaves_unrecorded_directories_alone(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    now = datetime(2026, 7, 30, tzinfo=timezone.utc)
    old = _entry("old", (now - timedelta(days=30)).isoformat(), path=str(backup_dir / "old"))
    _seed_index(backup_dir, [old])
    stranger = backup_dir / "operator-notes"
    stranger.mkdir()

    backup.prune(backup_dir, 1, now=now)

    assert stranger.is_dir()


def test_prune_zero_days_removes_everything_recorded(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    now = datetime(2026, 7, 30, tzinfo=timezone.utc)
    entries = [
        _entry("a", (now - timedelta(hours=1)).isoformat(), path=str(backup_dir / "a")),
        _entry("b", (now - timedelta(days=3)).isoformat(), path=str(backup_dir / "b")),
    ]
    _seed_index(backup_dir, entries)

    removed = backup.prune(backup_dir, 0, now=now)

    assert sorted(removed) == ["a", "b"]
    assert backup.load_index(backup_dir)["backups"] == []


def test_prune_refuses_to_delete_outside_the_backup_dir(tmp_path: Path):
    """A `path` pointing elsewhere is dropped from the catalogue but must not
    take an unrelated directory with it."""
    backup_dir = tmp_path / "backups"
    outsider = tmp_path / "important"
    outsider.mkdir()
    now = datetime(2026, 7, 30, tzinfo=timezone.utc)
    _seed_index(
        backup_dir,
        [_entry("escape", (now - timedelta(days=30)).isoformat(), path=str(outsider))],
    )

    backup.prune(backup_dir, 1, now=now)

    assert outsider.is_dir()


def test_prune_rejects_a_negative_retention(tmp_path: Path):
    with pytest.raises(backup.BackupError):
        backup.prune(tmp_path, -1)


# ---------------------------------------------------------------------------
# deleting specific restore points
# ---------------------------------------------------------------------------


def test_delete_backups_removes_the_snapshot_and_its_entry(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    _seed_index(
        backup_dir,
        [
            _entry("keep", "2026-07-01T00:00:00Z", path=str(backup_dir / "keep")),
            _entry("drop", "2026-07-02T00:00:00Z", path=str(backup_dir / "drop")),
        ],
    )

    removed = backup.delete_backups(backup_dir, ["drop"])

    assert removed == ["drop"]
    assert not (backup_dir / "drop").exists()
    assert (backup_dir / "keep").is_dir()
    assert [b["id"] for b in backup.load_index(backup_dir)["backups"]] == ["keep"]


def test_delete_backups_removes_several_in_one_call(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    _seed_index(
        backup_dir,
        [
            _entry("a", "2026-07-01T00:00:00Z", path=str(backup_dir / "a")),
            _entry("b", "2026-07-02T00:00:00Z", path=str(backup_dir / "b")),
            _entry("c", "2026-07-03T00:00:00Z", path=str(backup_dir / "c")),
        ],
    )

    removed = backup.delete_backups(backup_dir, ["a", "c"])

    assert removed == ["a", "c"]
    assert not (backup_dir / "a").exists()
    assert not (backup_dir / "c").exists()
    assert [b["id"] for b in backup.load_index(backup_dir)["backups"]] == ["b"]


def test_delete_backups_deduplicates_repeated_ids(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    _seed_index(
        backup_dir,
        [_entry("x", "2026-07-01T00:00:00Z", path=str(backup_dir / "x"))],
    )

    assert backup.delete_backups(backup_dir, ["x", "x"]) == ["x"]
    assert backup.load_index(backup_dir)["backups"] == []


def test_delete_backups_unknown_id_removes_nothing(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    _seed_index(
        backup_dir,
        [_entry("real", "2026-07-01T00:00:00Z", path=str(backup_dir / "real"))],
    )

    with pytest.raises(backup.BackupError, match="ghost"):
        backup.delete_backups(backup_dir, ["real", "ghost"])

    assert (backup_dir / "real").is_dir()
    assert [b["id"] for b in backup.load_index(backup_dir)["backups"]] == ["real"]


def test_delete_backups_rejects_an_empty_id_list(tmp_path: Path):
    with pytest.raises(backup.BackupError):
        backup.delete_backups(tmp_path / "backups", [])


def test_delete_backups_refuses_to_delete_outside_the_backup_dir(tmp_path: Path):
    """A `path` pointing elsewhere loses its catalogue entry but must not take
    an unrelated directory with it."""
    backup_dir = tmp_path / "backups"
    outsider = tmp_path / "important"
    _seed_index(
        backup_dir,
        [_entry("escape", "2026-07-01T00:00:00Z", path=str(outsider))],
    )

    assert backup.delete_backups(backup_dir, ["escape"]) == ["escape"]
    assert outsider.is_dir()
    assert backup.load_index(backup_dir)["backups"] == []


def test_delete_backups_tolerates_an_already_missing_directory(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir(parents=True)
    backup.save_index(
        backup_dir,
        {"version": 1, "backups": [_entry("gone", "2026-07-01T00:00:00Z")]},
    )

    assert backup.delete_backups(backup_dir, ["gone"]) == ["gone"]
    assert backup.load_index(backup_dir)["backups"] == []


# ---------------------------------------------------------------------------
# snapshot location
# ---------------------------------------------------------------------------


def test_snapshot_path_ignores_a_recorded_path_from_another_environment(tmp_path: Path):
    """A catalogue written under WSL records /mnt/c/...; read back from Windows
    that path does not resolve, but <backup_dir>/<id> always does."""
    backup_dir = tmp_path / "backups"
    (backup_dir / "2026-07-30_11-42-47").mkdir(parents=True)
    entry = {"id": "2026-07-30_11-42-47", "path": "/mnt/c/elsewhere/2026-07-30_11-42-47"}

    assert backup.snapshot_path(backup_dir, entry) == backup_dir / "2026-07-30_11-42-47"


def test_snapshot_path_falls_back_to_the_recorded_path(tmp_path: Path):
    moved = tmp_path / "moved-aside"
    moved.mkdir()
    entry = {"id": "2026-07-30_11-42-47", "path": str(moved)}

    assert backup.snapshot_path(tmp_path / "backups", entry) == moved


def test_prune_finds_snapshots_recorded_with_a_foreign_path(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    now = datetime(2026, 7, 30, tzinfo=timezone.utc)
    entry = _entry(
        "old", (now - timedelta(days=30)).isoformat(), path="/mnt/c/elsewhere/old"
    )
    backup_dir.mkdir(parents=True)
    (backup_dir / "old").mkdir()
    backup.save_index(backup_dir, {"version": 1, "backups": [entry]})

    assert backup.prune(backup_dir, 1, now=now) == ["old"]
    assert not (backup_dir / "old").exists()


# ---------------------------------------------------------------------------
# restore point selection
# ---------------------------------------------------------------------------


def test_resolve_restore_point_defaults_to_the_newest(tmp_path: Path):
    _seed_index(
        tmp_path,
        [
            _entry("older", "2026-07-01T10:00:00Z", path=str(tmp_path / "older")),
            _entry("newer", "2026-07-20T10:00:00Z", path=str(tmp_path / "newer")),
        ],
    )
    entry, warnings = backup.resolve_restore_point(tmp_path)
    assert entry["id"] == "newer"
    assert warnings == []


def test_resolve_restore_point_never_picks_a_failed_backup_implicitly(tmp_path: Path):
    _seed_index(
        tmp_path,
        [
            _entry("good", "2026-07-01T10:00:00Z", path=str(tmp_path / "good")),
            _entry(
                "broken", "2026-07-20T10:00:00Z", result="failed", path=str(tmp_path / "broken")
            ),
        ],
    )
    entry, _ = backup.resolve_restore_point(tmp_path)
    assert entry["id"] == "good"


def test_resolve_restore_point_warns_about_a_partial_backup(tmp_path: Path):
    _seed_index(
        tmp_path,
        [_entry("half", "2026-07-20T10:00:00Z", result="partial", path=str(tmp_path / "half"))],
    )
    entry, warnings = backup.resolve_restore_point(tmp_path)
    assert entry["id"] == "half"
    assert warnings and "partial" in warnings[0]


def test_resolve_restore_point_accepts_an_explicit_failed_id(tmp_path: Path):
    _seed_index(
        tmp_path,
        [_entry("broken", "2026-07-20T10:00:00Z", result="failed", path=str(tmp_path / "b"))],
    )
    entry, _ = backup.resolve_restore_point(tmp_path, "broken")
    assert entry["id"] == "broken"


def test_resolve_restore_point_rejects_an_unknown_id(tmp_path: Path):
    _seed_index(tmp_path, [_entry("known", "2026-07-20T10:00:00Z", path=str(tmp_path / "k"))])
    with pytest.raises(backup.BackupError, match="known"):
        backup.resolve_restore_point(tmp_path, "typo")


def test_resolve_restore_point_on_an_empty_catalogue(tmp_path: Path):
    with pytest.raises(backup.BackupError, match="No restore points"):
        backup.resolve_restore_point(tmp_path)


def test_resolve_restore_point_when_everything_failed(tmp_path: Path):
    _seed_index(
        tmp_path,
        [_entry("a", "2026-07-20T10:00:00Z", result="failed", path=str(tmp_path / "a"))],
    )
    with pytest.raises(backup.BackupError, match="--restore-point"):
        backup.resolve_restore_point(tmp_path)


# ---------------------------------------------------------------------------
# scoped backup
# ---------------------------------------------------------------------------


def _scoped_stack(tmp_path: Path) -> tuple[Path, Path]:
    """Core volumes, an add-on with a volume and a data directory, and a
    connector add-on that owns nothing."""
    repo = _core_repo(tmp_path)
    data_addon = _addon(
        tmp_path,
        "paperless",
        """
        services:
          app:
            image: stub
            volumes:
              - ./data/media:/media
        volumes:
          pgdata:
        """,
    )
    (data_addon / "data" / "media").mkdir(parents=True)
    connector = _addon(tmp_path, "paperless-connect", "services:\n  mcp:\n    image: stub\n")
    config_dir = _config_dir(
        tmp_path,
        addons=[
            {"name": "paperless", "path": str(data_addon), "active": True},
            {"name": "paperless-connect", "path": str(connector), "active": True},
        ],
    )
    return repo, config_dir


def _scoped_plan(tmp_path: Path, raw: str) -> backup.BackupPlan:
    repo, config_dir = _scoped_stack(tmp_path)
    plan = backup.build_plan(config_dir, repo, tmp_path / "backups", existing=[])
    return backup.scope_plan(plan, raw)


def test_scope_plan_keeps_only_what_an_addon_owns(tmp_path: Path):
    plan = _scoped_plan(tmp_path, "addon:paperless")

    assert sorted((a.kind, a.owner) for a in plan.artifacts) == [
        ("binddir", "addon:paperless"),
        ("volume", "addon:paperless"),
    ]
    assert plan.addons == ["paperless"]
    assert plan.scope == ["addon:paperless"]


@pytest.mark.parametrize("raw", ["addon:paperless", "volume:papaia_keycloak-postgresql"])
def test_scope_plan_never_includes_the_config_directory(tmp_path: Path, raw: str):
    plan = _scoped_plan(tmp_path, raw)

    assert plan.artifacts
    assert all(a.kind != "configdir" for a in plan.artifacts)


def test_scope_plan_selects_a_core_module(tmp_path: Path):
    plan = backup.build_plan(
        _config_dir(tmp_path), _grouped_core_repo(tmp_path), tmp_path / "backups", existing=[]
    )

    backup.scope_plan(plan, "module:librechat")

    assert [(a.kind, a.source) for a in plan.artifacts] == [
        ("volume", "papaia_librechat-mongodb")
    ]
    assert plan.addons == []


def test_scope_plan_accepts_core_selectors_and_unions_them(tmp_path: Path):
    plan = _scoped_plan(tmp_path, "addon:paperless,volume:papaia_keycloak-postgresql")

    assert {a.source for a in plan.artifacts if a.kind == "volume"} == {
        "paperless_pgdata",
        "papaia_keycloak-postgresql",
    }
    assert plan.addons == ["paperless"]
    assert plan.scope == ["addon:paperless", "volume:papaia_keycloak-postgresql"]


@pytest.mark.parametrize("raw", ["addon:paperless-connect", "addon:ghost", "volume:no_such_volume"])
def test_scope_plan_refuses_a_selector_that_matches_nothing(tmp_path: Path, raw: str):
    with pytest.raises(backup.SelectionError, match="nothing to back up"):
        _scoped_plan(tmp_path, raw)


def test_scope_plan_refuses_when_any_one_selector_matches_nothing(tmp_path: Path):
    with pytest.raises(backup.SelectionError, match="addon:ghost"):
        _scoped_plan(tmp_path, "addon:paperless,addon:ghost")


@pytest.mark.parametrize("raw", ["", "paperless", "addon:", "profile:manager", "addon:../x"])
def test_scope_plan_refuses_a_malformed_selection(tmp_path: Path, raw: str):
    with pytest.raises(backup.SelectionError):
        _scoped_plan(tmp_path, raw)


def test_scope_plan_drops_warnings_about_other_projects(tmp_path: Path):
    repo, config_dir = _scoped_stack(tmp_path)
    existing = [("paperless", "paperless_media")]
    plan = backup.build_plan(config_dir, repo, tmp_path / "backups", existing=existing)
    assert len(plan.skipped) > 1  # core volumes and paperless_pgdata do not exist

    backup.scope_plan(plan, "addon:paperless")

    assert plan.skipped == ["paperless_pgdata"]


def test_a_scoped_plan_survives_the_round_trip_and_marks_its_manifest(tmp_path: Path):
    backup_dir = tmp_path / "backups"
    plan = _scoped_plan(tmp_path, "addon:paperless")
    plan.snapshot.mkdir(parents=True)
    backup.write_plan(plan)
    restored = backup.read_plan(plan.snapshot)
    assert restored.scope == ["addon:paperless"]

    manifest = backup.write_manifest(
        plan.snapshot, restored, {a.archive: "ok" for a in restored.artifacts}, papaia_version="1"
    )
    entry = backup.record_backup(backup_dir, restored, manifest, "ok")

    assert manifest["scope"] == ["addon:paperless"]
    assert backup.read_manifest(plan.snapshot)["scope"] == ["addon:paperless"]
    assert entry["scope"] == ["addon:paperless"]
    assert [s["selector"] for s in backup.selectors(manifest)] == ["addon:paperless"]


def test_a_backup_of_the_whole_stack_carries_no_scope(tmp_path: Path):
    repo, config_dir = _scoped_stack(tmp_path)
    plan = backup.build_plan(config_dir, repo, tmp_path / "backups", existing=[])
    plan.snapshot.mkdir(parents=True)

    manifest = backup.write_manifest(plan.snapshot, plan, {}, papaia_version="1")
    entry = backup.record_backup(tmp_path / "backups", plan, manifest, "ok")

    assert "scope" not in manifest
    assert "scope" not in entry
    assert backup.entry_scope(entry) == []
    backup.require_whole_stack(manifest)


def test_a_scoped_restore_point_is_not_restored_as_a_whole():
    manifest = {"id": "2026-10-25_10-00-00", "scope": ["addon:paperless"]}

    with pytest.raises(
        backup.ScopedRestorePointError, match="restore-scoped --only=addon:paperless"
    ):
        backup.require_whole_stack(manifest)


def test_a_plain_restore_skips_scoped_backups_when_choosing_the_newest(tmp_path: Path):
    scoped = _entry("scoped", "2026-07-20T10:00:00Z", path=str(tmp_path / "scoped"))
    scoped["scope"] = ["addon:paperless"]
    _seed_index(
        tmp_path,
        [_entry("whole", "2026-07-01T10:00:00Z", path=str(tmp_path / "whole")), scoped],
    )

    assert backup.resolve_restore_point(tmp_path)[0]["id"] == "scoped"
    assert backup.resolve_restore_point(tmp_path, whole_stack=True)[0]["id"] == "whole"
    assert backup.resolve_restore_point(tmp_path, "scoped", whole_stack=True)[0]["id"] == "scoped"


def test_a_plain_restore_with_only_scoped_backups_says_what_to_do(tmp_path: Path):
    scoped = _entry("scoped", "2026-07-20T10:00:00Z", path=str(tmp_path / "scoped"))
    scoped["scope"] = ["addon:paperless"]
    _seed_index(tmp_path, [scoped])

    with pytest.raises(backup.BackupError, match="restore-scoped"):
        backup.resolve_restore_point(tmp_path, whole_stack=True)


# The same paths through the CLI, for the exit codes bash acts on.


def _run(repo: Path, config_dir: Path, *args: str) -> int:
    return cli.main(["--repo-root", str(repo), "--config-dir", str(config_dir), *args])


def _encrypted_target(config_dir: Path, backup_dir: Path) -> Path:
    """A recipient and a confirmed target, which every backup needs (BE-14, RE-33)."""
    _identity, recipient = age.generate_identity()
    backup_crypt.add_recipient(config_dir, "betrieb", recipient)
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_crypt.init_target(config_dir, backup_dir)
    return backup_dir


def test_backup_plan_with_a_selection_prints_scope_and_artifacts(tmp_path: Path, capsys):
    repo, config_dir = _scoped_stack(tmp_path)
    _encrypted_target(config_dir, tmp_path / "b")

    code = _run(
        repo, config_dir, "backup-plan", f"--backup-dir={tmp_path / 'b'}", "--only=addon:paperless"
    )

    out = capsys.readouterr().out.splitlines()
    assert code == 0
    assert out[0].startswith("SNAPSHOT\t")
    assert out[1] == "SCOPE\taddon:paperless"
    assert sorted(line.split("\t")[0] for line in out[2:]) == ["binddir", "volume"]


def test_backup_plan_exits_2_and_writes_nothing_for_an_unmatched_selector(tmp_path: Path, capsys):
    repo, config_dir = _scoped_stack(tmp_path)
    backup_dir = tmp_path / "b"

    code = _run(
        repo,
        config_dir,
        "backup-plan",
        f"--backup-dir={backup_dir}",
        "--only=addon:paperless-connect",
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "nothing to back up" in captured.err
    assert captured.out == ""
    assert not backup_dir.exists()


def test_backup_plan_without_a_selection_still_covers_the_whole_stack(tmp_path: Path, capsys):
    repo, config_dir = _scoped_stack(tmp_path)
    _encrypted_target(config_dir, tmp_path / "b")

    code = _run(repo, config_dir, "backup-plan", f"--backup-dir={tmp_path / 'b'}")

    lines = capsys.readouterr().out.splitlines()
    assert code == 0
    assert not any(line.startswith("SCOPE") for line in lines)
    assert any(line.startswith("configdir\t") for line in lines)


def _seed_scoped_restore_point(tmp_path: Path) -> Path:
    backup_dir = tmp_path / "backups"
    plan = _scoped_plan(tmp_path / "seed", "addon:paperless")
    plan.snapshot.mkdir(parents=True)
    manifest = backup.write_manifest(
        plan.snapshot, plan, {a.archive: "ok" for a in plan.artifacts}, papaia_version="1"
    )
    backup.record_backup(backup_dir, plan, manifest, "ok")
    return backup_dir


def test_restore_resolve_refuses_a_scoped_point_as_a_whole_with_exit_2(tmp_path: Path, capsys):
    repo, config_dir = _scoped_stack(tmp_path)
    backup_dir = _seed_scoped_restore_point(tmp_path)
    point = backup.load_index(backup_dir)["backups"][0]["id"]

    code = _run(
        repo,
        config_dir,
        "restore-resolve",
        f"--backup-dir={backup_dir}",
        f"--restore-point={point}",
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "restore-scoped --only=addon:paperless" in captured.err
    assert captured.out == ""


def test_restore_resolve_serves_a_scoped_point_to_a_scoped_restore(tmp_path: Path, capsys):
    repo, config_dir = _scoped_stack(tmp_path)
    backup_dir = _seed_scoped_restore_point(tmp_path)

    code = _run(
        repo, config_dir, "restore-resolve", f"--backup-dir={backup_dir}", "--only=addon:paperless"
    )

    lines = capsys.readouterr().out.splitlines()
    assert code == 0
    assert "ADDONS\tpaperless" in lines
    assert {line.split("\t")[0] for line in lines[4:]} == {"binddir", "volume"}


def test_restore_resolve_serves_a_whole_stack_point_with_its_config_dir(
    tmp_path: Path, capsys
):
    repo, config_dir = _scoped_stack(tmp_path)
    backup_dir = tmp_path / "backups"
    plan = backup.build_plan(config_dir, repo, backup_dir, existing=[])
    plan.snapshot.mkdir(parents=True)
    manifest = backup.write_manifest(
        plan.snapshot, plan, {a.archive: "ok" for a in plan.artifacts}, papaia_version="1"
    )
    backup.record_backup(backup_dir, plan, manifest, "ok")
    point = backup.load_index(backup_dir)["backups"][0]["id"]

    code = _run(
        repo,
        config_dir,
        "restore-resolve",
        f"--backup-dir={backup_dir}",
        f"--restore-point={point}",
    )

    captured = capsys.readouterr()
    assert code == 0, captured.err
    config_rows = [line for line in captured.out.splitlines() if line.startswith("configdir\t")]
    assert len(config_rows) == 1
    assert config_rows[0].split("\t")[2] == str(config_dir)


def test_restore_list_shows_the_scope(tmp_path: Path, capsys):
    repo, config_dir = _scoped_stack(tmp_path)
    backup_dir = _seed_scoped_restore_point(tmp_path)
    index = backup.load_index(backup_dir)
    index["backups"].append(_entry("whole", "2026-01-01T00:00:00Z", path=str(backup_dir / "whole")))
    backup.save_index(backup_dir, index)

    code = _run(repo, config_dir, "backup-list", f"--backup-dir={backup_dir}")

    out = capsys.readouterr().out
    assert code == 0
    assert "SCOPE" in out
    assert "addon:paperless" in out
    assert any(line.rstrip().endswith(" all") for line in out.splitlines())


# ---------------------------------------------------------------------------
# PAPAIA_BACKUP_DIR stamping
# ---------------------------------------------------------------------------


def test_stamp_backup_dir_derives_from_the_workspace():
    tree = {"": {"PAPAIA_WORKSPACE_DIR": "/srv/papaia", "PAPAIA_BACKUP_DIR": "/srv/papaia/backup"}}
    assert (
        envtree.stamp_backup_dir(tree)[""]["PAPAIA_BACKUP_DIR"] == "/srv/papaia/backup"
    )

    tree = {"": {"PAPAIA_WORKSPACE_DIR": "/opt/workspace", "PAPAIA_BACKUP_DIR": ""}}
    assert (
        envtree.stamp_backup_dir(tree)[""]["PAPAIA_BACKUP_DIR"] == "/opt/workspace/backup"
    )


def test_stamp_backup_dir_replaces_the_shipped_placeholder():
    tree = {
        "": {
            "PAPAIA_WORKSPACE_DIR": "/opt/workspace",
            "PAPAIA_BACKUP_DIR": envtree._BACKUP_DIR_PLACEHOLDER,
        }
    }
    assert envtree.stamp_backup_dir(tree)[""]["PAPAIA_BACKUP_DIR"] == "/opt/workspace/backup"


def test_stamp_backup_dir_keeps_an_operator_value():
    tree = {"": {"PAPAIA_WORKSPACE_DIR": "/opt/workspace", "PAPAIA_BACKUP_DIR": "/mnt/nas/papaia"}}
    assert envtree.stamp_backup_dir(tree)[""]["PAPAIA_BACKUP_DIR"] == "/mnt/nas/papaia"


def test_stamp_backup_dir_override_beats_everything():
    tree = {"": {"PAPAIA_WORKSPACE_DIR": "/opt/workspace", "PAPAIA_BACKUP_DIR": "/mnt/nas/papaia"}}
    stamped = envtree.stamp_backup_dir(tree, override="/mnt/other")
    assert stamped[""]["PAPAIA_BACKUP_DIR"] == "/mnt/other"


def test_stamp_backup_dir_without_a_workspace_keeps_the_placeholder():
    tree = {"": {"PAPAIA_BACKUP_DIR": envtree._BACKUP_DIR_PLACEHOLDER}}
    assert (
        envtree.stamp_backup_dir(tree)[""]["PAPAIA_BACKUP_DIR"]
        == envtree._BACKUP_DIR_PLACEHOLDER
    )


def test_stamp_backup_dir_keeps_the_placeholder_path_of_a_configured_installation():
    # An operator who chose /srv/papaia/backup chose it: a setup that wrote the root .env
    # before keeps the value, wherever the workspace is.
    tree = {"": {"PAPAIA_WORKSPACE_DIR": "/opt/workspace",
                 "PAPAIA_BACKUP_DIR": envtree._BACKUP_DIR_PLACEHOLDER}}
    kept = envtree.stamp_backup_dir(tree, configured=True)[""]["PAPAIA_BACKUP_DIR"]
    assert kept == envtree._BACKUP_DIR_PLACEHOLDER


def test_stamp_backup_dir_derives_an_empty_value_even_when_configured():
    tree = {"": {"PAPAIA_WORKSPACE_DIR": "/opt/workspace", "PAPAIA_BACKUP_DIR": ""}}
    derived = envtree.stamp_backup_dir(tree, configured=True)[""]["PAPAIA_BACKUP_DIR"]
    assert derived == "/opt/workspace/backup"


def test_stamp_backup_dir_override_wins_when_configured():
    tree = {"": {"PAPAIA_WORKSPACE_DIR": "/opt/workspace", "PAPAIA_BACKUP_DIR": "/mnt/old"}}
    stamped = envtree.stamp_backup_dir(tree, override="/mnt/new", configured=True)
    assert stamped[""]["PAPAIA_BACKUP_DIR"] == "/mnt/new"
