"""Who can reach the volumes of the revocation list (ADR 0043, `doctor lifecycle`) and the
warning for an add-on with a person entry and no `revocations:`.

The compatibility gate reads an add-on's compose file as it is written. A volume that is
only named once Compose has resolved a variable, an `extends` or an `include` passes it, so
`doctor lifecycle` reads the mounts of the running containers.
"""

from __future__ import annotations

import json

import pytest
import yaml
from stack_helpers import FakeDocker, healthy_addon, healthy_core, lifecycle_container
from test_doctor import LIFECYCLE_OK, NOW, PROFILES, probes, result, set_env

from lib import compat, doctor, revocations
from lib.status import CommandResult

LIST = "papaia-revocations"
STATE = "papaia_papaia-security-state"
CONTAINER_DIR = "/var/lib/papaia-security-state"
ENV = {"PAPAIA_PROJECT": "papaia", "COMPOSE_PROJECT_NAME": "papaia"}


def _volume(name: str, target: str = CONTAINER_DIR, *, rw: bool) -> dict:
    return {"Type": "volume", "Name": name, "Source": f"/var/lib/docker/volumes/{name}/_data",
            "Destination": target, "Driver": "local", "RW": rw}


def _bind(source: str, target: str = "/x", *, rw: bool = True) -> dict:
    return {"Type": "bind", "Source": source, "Destination": target, "RW": rw}


def _judged(mounts: list[dict], **kw) -> list[tuple[str, str]]:
    kw.setdefault("service", "svc")
    return [(f.status, f.text) for f in revocations.inspect_mounts("c-1", mounts, ENV, **kw)]


# ── the rules for one container ─────────────────────────────────────────────


def test_a_service_that_can_write_the_list_fails_whoever_it_is():
    for kw in ({}, {"addon": "paperless"}, {"addon": "paperless", "declared": True}):
        (status, text), = _judged([_volume(LIST, rw=True)], **kw)
        assert status == "fail" and "can write the volume papaia-revocations" in text
    (status, _), = _judged([_volume(STATE, rw=True)], addon="paperless")
    assert status == "fail"


def test_papaia_lifecycle_and_its_init_are_the_writers():
    for service in revocations.WRITER_SERVICES:
        assert _judged([_volume(LIST, rw=True), _volume(STATE, rw=True)], service=service) == []


def test_an_add_on_service_with_the_name_of_the_writer_is_not_the_writer():
    for service in revocations.WRITER_SERVICES:
        (status, _), = _judged([_volume(LIST, rw=True)], service=service, addon="paperless")
        assert status == "fail"


def test_a_declared_service_with_the_list_read_only_passes():
    assert _judged([_volume(LIST, rw=False)], addon="paperless", declared=True) == []


def test_core_modules_read_the_state_volume_and_nothing_else_does():
    assert _judged([_volume(STATE, rw=False)]) == []
    (status, text), = _judged([_volume(STATE, rw=False)], addon="paperless")
    assert status == "warn" and "start gate's lease" in text


def test_an_undeclared_reader_of_the_add_on_volume_warns():
    (status, text), = _judged([_volume(LIST, rw=False)], addon="paperless")
    assert status == "warn" and "without naming its service under `revocations:`" in text
    (status, text), = _judged([_volume(LIST, rw=False)])
    assert status == "warn" and "for the servers of add-ons" in text


def test_a_declared_service_without_the_list_warns_with_the_way_out():
    (status, text), = _judged([], addon="paperless", declared=True)
    assert status == "warn" and "papaia-ctl addon start paperless" in text
    # The list at another place in the container is not the folder the loader reads.
    (status, _), = _judged([_volume(LIST, "/elsewhere", rw=False)], addon="paperless",
                           declared=True)
    assert status == "warn"


@pytest.mark.parametrize("source", [
    "/var/lib/docker/volumes/papaia-revocations/_data",
    "/var/lib/docker/volumes/papaia-revocations/_data/sub",
])
def test_a_bind_of_the_folder_docker_keeps_the_volume_in_counts(source):
    (status, _), = _judged([_bind(source)], addon="paperless", declared=True)
    assert status == "fail"


def test_other_volumes_and_binds_are_not_looked_at():
    other = [_volume("papaia-revocations-extra", rw=True), _volume("acme-revocations", rw=True),
             _bind("/srv/data"), {"Type": "tmpfs", "Destination": "/tmp"}, "junk"]  # noqa: S108
    assert _judged(other) == []


def test_the_volume_names_follow_the_project_names_of_the_installation():
    env = {"PAPAIA_PROJECT": "acme", "COMPOSE_PROJECT_NAME": "acmecore"}
    found = revocations.inspect_mounts(
        "c", [_volume("acme-revocations", rw=True), _volume("acmecore_papaia-security-state",
                                                             rw=True)], env, service="svc")
    assert [f.status for f in found] == ["fail", "fail"]
    assert revocations.inspect_mounts(
        "c", [_volume(LIST, rw=True)], env, service="svc") == []


# ── doctor lifecycle ────────────────────────────────────────────────────────


class MountDocker(FakeDocker):
    """FakeDocker that answers the `docker inspect` of the mounts, as Docker does."""

    def __init__(self, ps: list[str], mounts: dict[str, list[dict]], **kw):
        super().__init__(ps, **kw)
        self.mounts = mounts

    def __call__(self, cmd, timeout):
        cmd = list(cmd)
        if cmd[:2] == ["docker", "inspect"] and any("{{json .Mounts}}" in c for c in cmd):
            self.calls.append(cmd)
            # With a non-zero exit Docker names the containers it could read, not the others.
            names = [n for n in cmd[4:] if self.inspect_code == 0 or n in self.mounts]
            lines = "".join(
                f"/{n}\t{json.dumps(self.mounts.get(n, []))}\n" for n in names)
            return CommandResult(self.inspect_code, lines, "")
        return super().__call__(cmd, timeout)

    inspect_code = 0


def _declare(stack, services: list[str] | None) -> None:
    path = stack["repo"].parent / "addons" / "paperless" / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text("utf-8"))
    if services is not None:
        manifest["revocations"] = services
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")


def _lifecycle(stack, mounts: dict[str, list[dict]], *, declare=("paperless",), inspect_code=0):
    _declare(stack, list(declare) if declare is not None else None)
    set_env(stack, COMPOSE_PROFILES=f"{PROFILES},lifecycle")
    docker = MountDocker(
        healthy_core() + healthy_addon() + lifecycle_container(), mounts,
        tools={"python3": CommandResult(0, json.dumps(LIFECYCLE_OK) + "\n", "")},
    )
    docker.inspect_code = inspect_code
    report = doctor.run_checks(
        stack["config"], stack["repo"], run=docker, probes=probes(), now=NOW)
    return result(report, "lifecycle"), docker


OWN = "paperless-paperless-1"
LIFECYCLE = "papaia-papaia-lifecycle-1"


def test_the_service_that_is_declared_and_has_the_list_passes_with_the_health_line(stack):
    found, docker = _lifecycle(stack, {
        OWN: [_volume(LIST, rw=False)],
        LIFECYCLE: [_volume(LIST, "/var/lib/papaia-revocations", rw=True)],
    })
    assert found.status == doctor.PASS, found.summary
    assert "last reconciliation" in found.summary
    assert "revocation_mounts" not in found.details
    # One `docker inspect` for every container of the core and the add-ons.
    inspects = [c for c in docker.calls if c[:2] == ["docker", "inspect"]
                and any("{{json .Mounts}}" in a for a in c)]
    assert len(inspects) == 1 and OWN in inspects[0] and "paperless-paperless-db-1" in inspects[0]


def test_an_add_on_that_writes_the_list_through_a_mount_the_gate_cannot_see_fails(stack):
    # `name: ${LIST_VOLUME}` in the compose file: the gate sees the text, Compose the volume.
    found, _ = _lifecycle(stack, {OWN: [_volume(LIST, rw=True)]})
    assert found.status == doctor.FAIL
    assert "paperless-paperless-1 can write the volume papaia-revocations" in found.summary
    assert found.details["revocation_mounts"][0]["status"] == "fail"
    # The health line stays with the finding.
    assert found.details["last_reconcile_age_seconds"] == 1200


def test_a_declared_service_that_was_never_recreated_warns(stack):
    found, _ = _lifecycle(stack, {OWN: []})
    assert found.status == doctor.WARN
    assert "papaia-ctl addon start paperless" in found.summary


def test_a_service_that_reads_the_list_without_declaring_it_warns(stack):
    found, _ = _lifecycle(stack, {OWN: [_volume(LIST, rw=False)]}, declare=None)
    assert found.status == doctor.WARN
    assert "without naming its service" in found.summary


def test_a_core_service_that_writes_the_state_volume_fails(stack):
    found, _ = _lifecycle(stack, {"papaia-keycloak-1": [_volume(STATE, rw=True)]},
                          declare=None)
    assert found.status == doctor.FAIL and "papaia-keycloak-1" in found.summary


def test_an_unreadable_inspect_warns_instead_of_passing(stack):
    found, _ = _lifecycle(stack, {OWN: [_volume(LIST, rw=False)]}, declare=("paperless",),
                          inspect_code=1)
    assert found.status == doctor.WARN
    assert "the mounts of " in found.summary and "could not be read" in found.summary
    assert OWN not in found.summary.split("could not be read")[0].split("the mounts of ")[-1]


def test_the_check_still_skips_while_the_profile_is_off(stack):
    _declare(stack, ["paperless"])
    docker = MountDocker(healthy_core() + healthy_addon(), {OWN: [_volume(LIST, rw=True)]})
    report = doctor.run_checks(
        stack["config"], stack["repo"], run=docker, probes=probes(), now=NOW)
    assert result(report, "lifecycle").status == doctor.SKIP
    assert not [c for c in docker.calls if any("{{json .Mounts}}" in a for a in c)]


# ── the add-on check ────────────────────────────────────────────────────────

CORE = compat.CoreTarget(None, None, None)


def _manifest(entries: list[dict] | None, **extra) -> dict:
    manifest = {"name": "alpha", "version": "1.0.0", **extra}
    if entries is not None:
        manifest["exposes"] = entries
    return manifest


def _entry(entry_id: str, kind: str, identity: list[str]) -> dict:
    return {"id": entry_id, "kind": kind, "identity": identity}


def test_person_entries_are_the_tool_servers_and_interfaces_that_accept_persons():
    manifest = _manifest([
        _entry("alpha.mcp", "mcp", ["person", "service"]),
        _entry("alpha.api", "rest", ["person"]),
        _entry("alpha.jobs", "mcp", ["service"]),
        _entry("alpha.ui", "ui", ["person"]),
        _entry("alpha.me", "me", ["person"]),
        "junk",
    ])
    assert revocations.person_entries(manifest) == ["alpha.mcp", "alpha.api"]
    assert revocations.person_entries({"exposes": "x"}) == []
    assert revocations.person_entries({}) == []


@pytest.fixture(autouse=True)
def _entries_are_not_the_subject(monkeypatch):
    """The kit schema wants whole entries (operations, audience, titles); the warning looks at
    `kind` and `identity` only."""
    monkeypatch.setattr(compat.exposes, "check", lambda section, where: None)
    monkeypatch.setattr(compat.exposes, "check_key_tools", lambda *args: None)


def _warnings(manifest: dict) -> list[str]:
    result = compat.evaluate_addon("alpha", manifest, CORE)
    assert result.status != compat.STATUS_ERROR, result.reason
    return [w for w in result.warnings if "declares no `revocations:`" in w]


def test_an_add_on_with_a_person_entry_and_no_declaration_is_warned():
    (warning,) = _warnings(_manifest([_entry("alpha.mcp", "mcp", ["person"])]))
    assert "alpha.mcp" in warning and "its server then checks tokens without" in warning


def test_the_declaration_ends_the_warning():
    manifest = _manifest([_entry("alpha.mcp", "mcp", ["person"])], revocations=["alpha-mcp"])
    assert _warnings(manifest) == []


def test_an_add_on_without_a_person_server_is_not_warned():
    assert _warnings(_manifest(None)) == []
    assert _warnings(_manifest([_entry("alpha.jobs", "mcp", ["service"])])) == []
