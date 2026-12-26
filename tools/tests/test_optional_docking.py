"""Optional docking onto a module that may be absent (addon_api 22).

A `networks.join_addons` entry with `network` may carry `optional: true`:

    networks:
      join_addons:
        - addon: flow
          services: [gate]
          network: ${PAPAIA_PROJECT:-papaia}-flow-modules
          optional: true

The target needs no `requires.addons` entry. The add-on installs, starts and passes the
gate without it, without a warning; the join is rendered only while the target is
installed, active and offering the network, and a target that does not offer it is
ignored with a note instead of refusing the add-on. The add-on starts after the targets
it docks onto.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from lib import cli_addon, compat, deployment, doctor, envtree, gen_override
from lib.status import CommandResult
from tests.test_offered_network import (
    OFFER,
    _core,
    _install,
    _offer_path,
    _overrides,
    _target_compose,
    shutil_copy_addon_api,
)


@pytest.fixture
def installed(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    return config_dir


def _docking_manifest(*entries: dict, addon_api: object = (22,)) -> dict:
    """A consumer that docks onto flow and does not require it."""
    return {
        "name": "assist",
        "version": "1.0.0",
        "requires": {"addon_api": list(addon_api)},
        "networks": {
            "app_network": "${PAPAIA_PROJECT:-papaia}-assist-net",
            "join_addons": list(entries)
            or [{"addon": "flow", "services": ["gate"], "network": OFFER, "optional": True}],
        },
    }


def _gate(config_dir: Path, repo_root: Path, assist: Path) -> tuple[compat.CompatResult, int]:
    deployed = deployment.load(config_dir)
    manifest, _ = deployment.load_addon_manifest(assist)
    return cli_addon._evaluate_gate(
        "assist", manifest, deployed, repo_root, force=False, addon_path=assist
    )


# ── manifest ──────────────────────────────────────────────────────────────────


def test_an_optional_entry_needs_no_requirement():
    (entry,) = compat.join_entries(_docking_manifest())
    assert (entry.addon, entry.network, entry.optional) == ("flow", OFFER, True)
    assert compat.addon_requirements(_docking_manifest()) == []


def test_an_entry_without_the_key_is_not_optional():
    manifest = _docking_manifest({"addon": "flow", "services": ["gate"], "network": OFFER})
    manifest["requires"]["addons"] = ["flow"]
    (entry,) = compat.join_entries(manifest)
    assert entry.optional is False


def test_a_required_entry_still_needs_the_requirement():
    manifest = _docking_manifest({"addon": "flow", "services": ["gate"], "network": OFFER})
    with pytest.raises(ValueError, match="not listed in requires.addons"):
        compat.join_entries(manifest)


@pytest.mark.parametrize(
    "entry,fragment",
    [
        ({"addon": "flow", "services": ["gate"], "optional": True}, "optional needs `network`"),
        ({"addon": "flow", "services": ["gate"], "network": OFFER, "optional": "yes"},
         "true or false"),
        ({"addon": "flow", "services": ["gate"], "network": "papaia-other-modules",
          "optional": True}, "scoped to the add-on 'flow'"),
    ],
)
def test_a_malformed_optional_entry_is_refused(entry, fragment):
    result = compat.evaluate_addon("assist", _docking_manifest(entry), _core((1, 22)))
    assert result.status == compat.STATUS_ERROR
    assert "networks.join_addons" in result.reason and fragment in result.reason
    assert compat.gate([result], mode=compat.MODE_WARN, force=True) == 2


def test_the_key_is_a_generation_feature():
    assert compat.GENERATION_FEATURES["networks.join_addons.optional"] == 22
    assert compat.manifest_generation_features(_docking_manifest()) == [
        ("networks.join_addons[0].network", 17),
        ("networks.join_addons[0].optional", 22),
    ]
    assert 22 in compat.ADDON_API_GENERATIONS


def test_a_core_below_the_generation_refuses_the_key():
    result = compat.evaluate_addon("assist", _docking_manifest(), _core((1, 21)))
    assert result.status == compat.STATUS_INCOMPATIBLE
    assert "networks.join_addons[0].optional" in result.reason
    assert "missing generation 22" in result.reason


def test_the_key_below_the_declared_generation_is_a_warning():
    result = compat.evaluate_addon("assist", _docking_manifest(addon_api=(17,)), _core((1, 22)))
    assert result.status == compat.STATUS_OK
    assert any("optional` needs addon_api 22" in warning for warning in result.warnings)


# ── gate ──────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("registered,active", [(False, False), (True, False)])
def test_the_add_on_passes_the_gate_without_the_module_and_without_a_warning(
    installed, repo_root, tmp_path, registered, active
):
    shutil_copy_addon_api(repo_root)
    _, assist = _install(installed, tmp_path, _docking_manifest(),
                         target_registered=registered, target_active=active)

    result, code = _gate(installed, repo_root, assist)

    assert code == 0, result.reason
    assert result.status == compat.STATUS_OK, result.reason
    assert not any("flow" in warning for warning in result.warnings), result.warnings


def test_a_module_that_does_not_offer_the_network_is_no_refusal(installed, repo_root, tmp_path):
    shutil_copy_addon_api(repo_root)
    compose = _target_compose()
    compose["networks"]["modules"] = {"name": OFFER}  # not internal: not offered
    _, assist = _install(installed, tmp_path, _docking_manifest(), target_compose=compose)

    result, code = _gate(installed, repo_root, assist)

    assert code == 0 and result.status == compat.STATUS_OK, result.reason


# ── render ────────────────────────────────────────────────────────────────────


def test_without_the_module_nothing_is_rendered_and_nothing_is_said(
    installed, repo_root, tmp_path, capsys
):
    _install(installed, tmp_path, _docking_manifest(), target_registered=False)

    gen_override.generate_addon_join_overrides(installed, repo_root)

    assert _overrides(installed, "assist") == {}
    err = capsys.readouterr().err
    assert "flow" not in err and "WARNING" not in err


def test_with_the_module_the_docking_is_rendered_with_a_note(
    installed, repo_root, tmp_path, capsys
):
    _install(installed, tmp_path, _docking_manifest())

    gen_override.generate_addon_join_overrides(installed, repo_root)

    override = _overrides(installed, "assist")[_offer_path(installed).name]
    assert override[gen_override.DOCKING_KEY] == gen_override.DOCKING_OPTIONAL
    assert override["services"] == {"gate": {"networks": ["own", "papaia-flow-modules"]}}
    assert override["networks"] == {"papaia-flow-modules": {"external": True}}
    err = capsys.readouterr().err
    assert "NOTE: addon 'assist' docks onto" in err and "WARNING" not in err

    # A second render with nothing changed says nothing about the docking.
    gen_override.generate_addon_join_overrides(installed, repo_root)
    assert "flow" not in capsys.readouterr().err


def test_the_marked_override_stays_valid_compose(installed, repo_root, tmp_path):
    # The marker is a compose extension field: `x-` keys at the top level are ignored.
    _install(installed, tmp_path, _docking_manifest())
    gen_override.generate_addon_join_overrides(installed, repo_root)
    keys = set(yaml.safe_load(_offer_path(installed).read_text(encoding="utf-8")))
    assert keys == {"x-papaia-docking", "services", "networks"}


def test_a_required_entry_onto_the_same_module_keeps_the_override_unmarked(
    installed, repo_root, tmp_path
):
    manifest = _docking_manifest(
        {"addon": "flow", "services": ["gate"], "network": OFFER, "optional": True},
        {"addon": "flow", "services": ["web"], "network": OFFER},
    )
    manifest["requires"]["addons"] = [{"name": "flow", "optional": True}]
    _install(installed, tmp_path, manifest)

    gen_override.generate_addon_join_overrides(installed, repo_root)

    override = yaml.safe_load(_offer_path(installed).read_text(encoding="utf-8"))
    assert gen_override.DOCKING_KEY not in override
    assert set(override["services"]) == {"gate", "web"}


def test_a_module_that_goes_away_detaches_with_a_note(installed, repo_root, tmp_path, capsys):
    _install(installed, tmp_path, _docking_manifest())
    gen_override.generate_addon_join_overrides(installed, repo_root)
    assert _offer_path(installed).is_file()
    capsys.readouterr()

    _install(installed, tmp_path, _docking_manifest(), target_active=False)
    gen_override.generate_addon_join_overrides(installed, repo_root)

    assert not _offer_path(installed).exists()
    err = capsys.readouterr().err
    assert "NOTE: addon 'assist': 'flow' is no longer installed and active" in err
    assert "papaia-flow-modules" in err and "WARNING" not in err

    # Once gone, it stays quiet.
    gen_override.generate_addon_join_overrides(installed, repo_root)
    assert "flow" not in capsys.readouterr().err


def test_a_module_that_does_not_offer_the_network_is_ignored_with_a_note(
    installed, repo_root, tmp_path, capsys
):
    compose = _target_compose()
    compose["services"]["relay"]["networks"] = {"relay": {}}
    _install(installed, tmp_path, _docking_manifest(), target_compose=compose)

    gen_override.generate_addon_join_overrides(installed, repo_root)

    assert _overrides(installed, "assist") == {}
    err = capsys.readouterr().err
    assert "NOTE: addon 'assist'" in err and "networks.join_addons[0]" in err
    assert "WARNING" not in err


# ── start ─────────────────────────────────────────────────────────────────────


def test_a_stopped_module_is_left_out_at_start_with_a_note(
    installed, repo_root, tmp_path, capsys, monkeypatch
):
    _install(installed, tmp_path, _docking_manifest())
    gen_override.generate_addon_join_overrides(installed, repo_root)
    capsys.readouterr()
    monkeypatch.setattr(gen_override, "network_exists", lambda name: False)

    usable = gen_override.usable_addon_override_files(installed, "assist")

    assert _offer_path(installed) not in usable
    err = capsys.readouterr().err
    assert err.startswith("NOTE: addon 'assist': 'flow' is not running")
    assert "WARNING" not in err


def test_a_running_module_is_docked_at_start(installed, repo_root, tmp_path, monkeypatch):
    _install(installed, tmp_path, _docking_manifest())
    gen_override.generate_addon_join_overrides(installed, repo_root)
    monkeypatch.setattr(gen_override, "network_exists", lambda name: True)

    assert _offer_path(installed) in gen_override.usable_addon_override_files(
        installed, "assist"
    )


def test_doctor_does_not_report_a_stopped_module_it_docks_onto(installed, repo_root, tmp_path):
    shutil_copy_addon_api(repo_root)
    _install(installed, tmp_path, _docking_manifest())
    gen_override.generate_addon_join_overrides(installed, repo_root)

    def run(cmd, timeout):
        if cmd[:3] == ["docker", "network", "inspect"]:
            return CommandResult(1, "", "No such network")
        return CommandResult(0, "", "")

    ctx = doctor.Context(installed, repo_root, run=run, probes=None,
                         now=datetime(2026, 12, 13, tzinfo=UTC))
    check = doctor.check_addon_compat(ctx)

    assert check.details["missing_joins"] == []
    assert "papaia-flow-modules" not in check.summary


def test_the_add_on_starts_after_the_module_it_docks_onto():
    manifests = {"assist": _docking_manifest(), "flow": {"name": "flow"}}
    assert compat.dependency_order(["assist", "flow"], manifests) == ["flow", "assist"]
    # Without the module nothing changes.
    assert compat.dependency_order(["assist"], manifests) == ["assist"]


def test_two_add_ons_that_dock_onto_each_other_have_no_order_that_serves_both():
    """One of them always starts before the network it joins exists: `start` connects it
    afterwards (gen_override.late_joins)."""
    back = {"addon": "assist", "services": ["gate"], "optional": True,
            "network": "${PAPAIA_PROJECT:-papaia}-assist-modules"}
    manifests = {"assist": _docking_manifest(), "flow": _docking_manifest(back) | {"name": "flow"}}
    for order in (["assist", "flow"], ["flow", "assist"]):
        assert compat.dependency_order(order, manifests) == order


# ── after start ───────────────────────────────────────────────────────────────

NETWORK = "papaia-flow-modules"


def _docker(networks: set[str], containers: dict[str, str], calls: list | None = None):
    """A docker with `networks` and the running containers {service: "net,net"}."""

    def run(cmd, timeout):
        if calls is not None:
            calls.append(list(cmd))
        if cmd[:3] == ["docker", "network", "inspect"]:
            return CommandResult(0 if cmd[3] in networks else 1, "", "")
        if cmd[:2] == ["docker", "ps"]:
            rows = "".join(f"{service}\t{nets}\n" for service, nets in containers.items())
            return CommandResult(0, rows, "")
        return CommandResult(0, "", "")

    return run


def _docked(installed, repo_root, tmp_path) -> None:
    _install(installed, tmp_path, _docking_manifest())
    gen_override.generate_addon_join_overrides(installed, repo_root)


def test_a_service_that_started_before_the_network_existed_is_named(
    installed, repo_root, tmp_path
):
    _docked(installed, repo_root, tmp_path)
    calls: list = []

    joins = gen_override.late_joins(
        installed, "assist", "assist",
        _docker({NETWORK}, {"gate": "papaia-assist-net", "web": "papaia-assist-net"}, calls),
    )

    assert joins == [{"service": "gate", "network": NETWORK, "target": "flow"}]
    [listed] = [c for c in calls if c[:2] == ["docker", "ps"]]
    assert "label=com.docker.compose.project=assist" in listed
    assert "label=com.docker.compose.oneoff=False" in listed
    assert "status=running" in listed and "status=restarting" in listed


@pytest.mark.parametrize("networks,containers", [
    # Already on it.
    ({NETWORK}, {"gate": f"papaia-assist-net,{NETWORK}"}),
    # The module is stopped: the add-on is built to run without it.
    (set(), {"gate": "papaia-assist-net"}),
    # The service is not running, so it stays stopped.
    ({NETWORK}, {"web": "papaia-assist-net"}),
    ({NETWORK}, {}),
])
def test_nothing_is_named_that_needs_no_join(installed, repo_root, tmp_path, networks, containers):
    _docked(installed, repo_root, tmp_path)
    run = _docker(networks, containers)
    assert gen_override.late_joins(installed, "assist", "assist", run) == []


def test_nothing_is_named_while_up_would_leave_the_override_out(installed):
    """One file holds every network of one target, and `up` leaves all of it out while one of
    them is missing (usable_addon_override_files): recreating the service would join nothing."""
    other = "papaia-flow-events"
    path = gen_override.offer_override_path(installed, "assist", "flow")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({
        "services": {"gate": {"networks": ["app", NETWORK, other]}},
        "networks": {NETWORK: {"external": True}, other: {"external": True}},
    }), "utf-8")
    containers = {"gate": "papaia-assist-net"}

    one = _docker({NETWORK}, containers)
    assert gen_override.late_joins(installed, "assist", "assist", one) == []

    both = gen_override.late_joins(
        installed, "assist", "assist", _docker({NETWORK, other}, containers)
    )
    assert [join["network"] for join in both] == [other, NETWORK]


def test_nothing_is_named_when_docker_cannot_be_asked(installed, repo_root, tmp_path):
    _docked(installed, repo_root, tmp_path)

    def run(cmd, timeout):
        return CommandResult(1 if cmd[1] == "ps" else 0, "", "Cannot connect")

    assert gen_override.late_joins(installed, "assist", "assist", run) == []


def test_doctor_names_the_add_on_that_is_not_docked_and_the_repair(
    installed, repo_root, tmp_path
):
    shutil_copy_addon_api(repo_root)
    _docked(installed, repo_root, tmp_path)
    ctx = doctor.Context(
        installed, repo_root, run=_docker({NETWORK}, {"gate": "papaia-assist-net"}),
        probes=None, now=datetime(2026, 12, 26, tzinfo=UTC),
    )

    check = doctor.check_addon_compat(ctx)

    assert check.status == doctor.WARN
    assert check.details["late_joins"] == [
        {"addon": "assist", "service": "gate", "network": NETWORK, "target": "flow"}
    ]
    assert f"assist: gate is not on the network {NETWORK} that 'flow' offers" in check.summary
    assert "run 'papaia-ctl addon start assist'" in check.summary
