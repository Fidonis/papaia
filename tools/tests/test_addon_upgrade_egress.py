"""`addon upgrade` and `addon rollback` set the egress of the version the add-on runs now.

`addon start` joins papaia-egress to the egress network of an add-on that declares one. An
upgrade or a rollback recreates the add-on from another version and renders the egress
attachment again (it appears for a version with an `egress` block and goes for one without),
but only `addon start` ran the join, so an upgraded add-on stayed without its way out until
the next `papaia-ctl start`, and a rolled-back one kept papaia-egress on a network it no
longer declares (#801).

Hermetic, on the harness of test_addon_upgrade_cli.py: the apply step is a function that
creates or removes the attachment override, docker logs what it is called with.
"""

from __future__ import annotations

from pathlib import Path

from tests.test_addon_upgrade_cli import _run

ATTACHMENT = "docker-compose.paperless.egress.override.yml"
_FILE = f'"$CONFIG_DIR/overrides/{ATTACHMENT}"'
CREATE = f'mkdir -p "$CONFIG_DIR/overrides"; echo "services: {{}}" > {_FILE}'
REMOVE = f"rm -f {_FILE}"
UPGRADE = "cmd_addon_upgrade paperless --path=@V2@ -y"
ROLLBACK = "cmd_addon_rollback paperless -y"


def _attachment(tmp_path: Path) -> Path:
    return tmp_path / "config" / "overrides" / ATTACHMENT


def _have_attachment(tmp_path: Path) -> Path:
    path = _attachment(tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("services: {}\n", encoding="utf-8")
    return path


def _egress_ups(calls: list[str]) -> list[str]:
    return [c for c in calls if " up -d --no-deps papaia-egress" in c]


def _index(calls: list[str], needle: str) -> int:
    return next(i for i, c in enumerate(calls) if needle in c)


# ── upgrade ───────────────────────────────────────────────────────────────────


def test_an_upgrade_to_a_version_with_egress_joins_papaia_egress(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, UPGRADE, APPLY_HOOK=CREATE, EGRESS_RUNNING="1")

    assert done.returncode == 0, done.stderr
    attachment = _attachment(tmp_path)
    assert attachment.exists()
    ups = _egress_ups(calls)
    assert len(ups) == 1
    assert f"-f {attachment.as_posix()} " in ups[0]
    assert "Joining papaia-egress to the egress network of paperless" in done.stdout
    # After the add-on's own recreate and its outcome, before the core services, the proxy
    # hosts and the realm, as in `addon start`.
    assert _index(calls, "py_cli addon-project") < calls.index(ups[0])
    assert calls.index(ups[0]) > _index(calls, "--outcome=completed")
    assert calls.index(ups[0]) < calls.index("step npm-provision")
    assert calls.index(ups[0]) < calls.index("step keycloak-role-sync")
    assert "WARN" not in done.stderr


def test_an_upgrade_between_versions_with_egress_keeps_the_join(tmp_path: Path) -> None:
    _have_attachment(tmp_path)

    done, calls = _run(tmp_path, UPGRADE, EGRESS_RUNNING="1")

    assert done.returncode == 0, done.stderr
    assert len(_egress_ups(calls)) == 1


def test_an_upgrade_to_a_version_without_egress_takes_papaia_egress_off(tmp_path: Path) -> None:
    _have_attachment(tmp_path)

    done, calls = _run(tmp_path, UPGRADE, APPLY_HOOK=REMOVE, EGRESS_RUNNING="1")

    assert done.returncode == 0, done.stderr
    ups = _egress_ups(calls)
    assert len(ups) == 1
    assert ATTACHMENT not in ups[0]
    assert "Taking papaia-egress off the egress network of paperless" in done.stdout


def test_an_upgrade_without_egress_before_and_after_leaves_papaia_egress_alone(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, UPGRADE, EGRESS_RUNNING="1")

    assert done.returncode == 0, done.stderr
    assert not any("papaia-egress" in c for c in calls)


def test_no_restart_touches_nothing_of_the_core(tmp_path: Path) -> None:
    done, calls = _run(
        tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --no-restart -y",
        APPLY_HOOK=CREATE, EGRESS_RUNNING="1",
    )  # fmt: skip

    assert done.returncode == 0, done.stderr
    assert not any("papaia-egress" in c for c in calls)
    assert not any(c.startswith("docker") for c in calls)


def test_an_add_on_that_does_not_run_touches_nothing_of_the_core(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, UPGRADE, APPLY_HOOK=CREATE, RUNNING="0", EGRESS_RUNNING="1")

    assert done.returncode == 0, done.stderr
    assert not any("papaia-egress" in c for c in calls)


def test_a_core_that_does_not_run_is_left_to_the_next_start(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, UPGRADE, APPLY_HOOK=CREATE, CORE_RUNNING="0", EGRESS_RUNNING="0")

    assert done.returncode == 0, done.stderr
    assert _egress_ups(calls) == []


def test_papaia_egress_that_does_not_run_is_not_started(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, UPGRADE, APPLY_HOOK=CREATE, EGRESS_RUNNING="0")

    assert done.returncode == 0, done.stderr
    assert _egress_ups(calls) == []


def test_a_failed_join_is_a_warning_naming_start(tmp_path: Path) -> None:
    done, calls = _run(
        tmp_path, UPGRADE, APPLY_HOOK=CREATE, EGRESS_RUNNING="1", EGRESS_UP_RC="1"
    )  # fmt: skip

    assert done.returncode == 0, done.stderr
    assert len(_egress_ups(calls)) == 1
    assert "papaia-egress did not join the egress network of paperless" in done.stderr
    assert "papaia-ctl start" in done.stderr
    # The rest of the connection still runs.
    assert "step keycloak-role-sync" in calls
    assert "OK: addon upgrade complete: paperless" in done.stdout


def test_a_failed_detach_is_a_warning_naming_start(tmp_path: Path) -> None:
    _have_attachment(tmp_path)

    done, _ = _run(
        tmp_path, UPGRADE, APPLY_HOOK=REMOVE, EGRESS_RUNNING="1", EGRESS_UP_RC="1"
    )  # fmt: skip

    assert done.returncode == 0, done.stderr
    assert "papaia-egress did not leave the egress network of paperless" in done.stderr
    assert "papaia-ctl start" in done.stderr


def test_a_distributed_installation_is_left_to_its_nodes(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, UPGRADE, APPLY_HOOK=CREATE, MODE="distributed",
                       EGRESS_RUNNING="1")  # fmt: skip

    assert done.returncode == 0, done.stderr
    assert not any("papaia-egress" in c for c in calls)


# ── rollback ──────────────────────────────────────────────────────────────────


def test_a_rollback_to_a_version_without_egress_takes_papaia_egress_off(tmp_path: Path) -> None:
    _have_attachment(tmp_path)

    done, calls = _run(tmp_path, ROLLBACK, APPLY_HOOK=REMOVE, EGRESS_RUNNING="1")

    assert done.returncode == 0, done.stderr
    assert not _attachment(tmp_path).exists()
    ups = _egress_ups(calls)
    assert len(ups) == 1
    assert ATTACHMENT not in ups[0]
    assert calls.index(ups[0]) < calls.index("step npm-provision")
    assert "Taking papaia-egress off the egress network of paperless" in done.stdout


def test_a_rollback_to_a_version_with_egress_joins_papaia_egress(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, ROLLBACK, APPLY_HOOK=CREATE, EGRESS_RUNNING="1")

    assert done.returncode == 0, done.stderr
    ups = _egress_ups(calls)
    assert len(ups) == 1
    assert ATTACHMENT in ups[0]


def test_a_rollback_with_restore_data_follows_the_egress_after_the_restore(
    tmp_path: Path,
) -> None:
    _have_attachment(tmp_path)

    done, calls = _run(
        tmp_path, "cmd_addon_rollback paperless --restore-data -y",
        APPLY_HOOK=REMOVE, EGRESS_RUNNING="1",
    )  # fmt: skip

    assert done.returncode == 0, done.stderr
    ups = _egress_ups(calls)
    assert len(ups) == 1
    assert _index(calls, "cmd_restore_scoped") < calls.index(ups[0])
    assert calls.index(ups[0]) < calls.index("step npm-provision")


def test_a_rollback_with_no_restart_touches_nothing_of_the_core(tmp_path: Path) -> None:
    _have_attachment(tmp_path)

    done, calls = _run(
        tmp_path, "cmd_addon_rollback paperless --no-restart -y",
        APPLY_HOOK=REMOVE, EGRESS_RUNNING="1",
    )  # fmt: skip

    assert done.returncode == 0, done.stderr
    assert not any("papaia-egress" in c for c in calls)


def test_a_rollback_of_an_add_on_that_does_not_run_touches_nothing_of_the_core(
    tmp_path: Path,
) -> None:
    _have_attachment(tmp_path)

    done, calls = _run(tmp_path, ROLLBACK, APPLY_HOOK=REMOVE, RUNNING="0", EGRESS_RUNNING="1")

    assert done.returncode == 0, done.stderr
    assert not any("papaia-egress" in c for c in calls)
