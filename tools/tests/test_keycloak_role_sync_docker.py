"""The Keycloak role sync against a Keycloak of the pinned version (ADR 0003, #749).

The unit tests of lib/keycloak_role_sync.py answer the Admin REST API from memory. This
test runs `sync_roles` as `papaia-ctl start` does, with the repo's realm template, against
the image of src/infra/keycloak/docker-compose.yml in development mode:

- Keycloak refuses an update of a built-in `realm-management` role (HTTP 403), also an
  unchanged one by the master admin: what the fake of the unit tests answers as well;
- a fresh realm: the sync completes, and a second run writes nothing;
- a realm as an earlier release left it, without any mark and without some members;
- members taken out of `papaia-admin` by hand, a client role and a realm role, stay out;
- the realm sync leaves the list of client roles on `papaia-admin` alone.

Needs Docker; skipped without it. Starts one container, published on the loopback address
only; its name starts with the project of PAPAIA_ROLE_SYNC_TEST_PROJECT (see live_names.py).
"""

from __future__ import annotations

import json
import re
import secrets
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import live_names
import pytest
import yaml

from lib import keycloak_role_sync as kcs
from lib import memory_profile
from lib import realm_sync as rs
from tests.test_realm_sync import _flow
from tests.test_realm_sync import _plan as module_plan

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "src" / "infra" / "keycloak" / "docker-compose.yml"
TEMPLATE = REPO / "src" / "infra" / "keycloak" / "realm-import" / "papaia-realm.json.template"
PROJECT = live_names.project("role-sync-test", "PAPAIA_ROLE_SYNC_TEST_PROJECT")
ADMIN = "/papaia/roles/papaia-admin"
RIGHTS = {
    "manage-users",
    "view-users",
    "query-users",
    "view-realm",
    "manage-realm",
    "query-clients",
    "view-clients",
}
RECORDED = {f"realm-management/{right}" for right in RIGHTS}


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


pytestmark = pytest.mark.skipif(not _docker_available(), reason="Docker is not available")


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=300, check=check
    )


class Keycloak:
    """One throwaway Keycloak and the calls of its master admin."""

    def __init__(self) -> None:
        self.port = live_names.port("PAPAIA_ROLE_SYNC_TEST_PORT")
        self.url = f"http://127.0.0.1:{self.port}"
        self.password = secrets.token_hex(16)
        self.container = f"{PROJECT}-keycloak"

    def start(self) -> None:
        service = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["keycloak"]
        _docker("run", "-d", "--name", self.container,
                "--label", f"com.docker.compose.project={PROJECT}",
                "-p", f"127.0.0.1:{self.port}:8080",
                "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin",
                "-e", f"KC_BOOTSTRAP_ADMIN_PASSWORD={self.password}",
                "-e", "JAVA_OPTS_KC_HEAP=-Xms64m -Xmx512m",
                service["image"], "start-dev")  # fmt: skip
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"{self.url}/realms/master", timeout=5):  # noqa: S310
                    return
            except OSError:
                time.sleep(2)
        logs = _docker("logs", self.container, check=False)
        raise AssertionError(f"Keycloak did not start: {(logs.stdout + logs.stderr)[-4000:]}")

    def stop(self) -> None:
        _docker("rm", "-f", "-v", self.container, check=False)

    def call(self, method: str, path: str, body=None):
        request = urllib.request.Request(
            f"{self.url}/admin/realms{path}",
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers={
                "Authorization": f"Bearer {kcs._get_admin_token(self.url, None, self.password)}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - loopback
            raw = response.read()
            return json.loads(raw) if raw else None

    def right(self, name: str) -> dict:
        """A `realm-management` role of the realm."""
        [client] = self.call("GET", "/papaia/clients?clientId=realm-management")
        return self.call("GET", f"/papaia/clients/{client['id']}/roles/{name}")

    def members(self) -> tuple[set[str], set[str]]:
        """The realm roles and the client roles in the composite `papaia-admin`."""
        reps = self.call("GET", f"{ADMIN}/composites")
        return (
            {r["name"] for r in reps if not r["clientRole"]},
            {r["name"] for r in reps if r["clientRole"]},
        )

    def recorded(self) -> set[str]:
        """The client roles the sync recorded on `papaia-admin`."""
        values = self.call("GET", ADMIN)["attributes"].get(kcs.ADMIN_CLIENT_ROLES, [])
        assert len(values) == len(set(values)), values
        return set(values)

    def marked(self) -> set[str]:
        roles = self.call("GET", "/papaia/roles?briefRepresentation=false")
        return {r["name"] for r in roles if kcs.admin_marked(r)}


@pytest.fixture(scope="module")
def keycloak():
    instance = Keycloak()
    try:
        instance.start()
        yield instance
    finally:
        instance.stop()


class Installation:
    """The realm of a fresh installation and the role sync of `papaia-ctl start`."""

    def __init__(self, keycloak: Keycloak, config: Path, monkeypatch) -> None:
        self.keycloak = keycloak
        self.config = config
        self.writes: list[tuple[str, str]] = []
        # The rendered template: `setup` fills in a secret per client.
        raw = re.sub(
            r"\$\{env\.[^}]+\}",
            lambda _: secrets.token_hex(16),
            TEMPLATE.read_text(encoding="utf-8"),
        )
        self.realm = json.loads(raw)
        # As lib/render_core.py leaves it with the profile `memory` off.
        memory_profile.without_chat_mappers(self.realm)
        rendered = config / "infra" / "keycloak" / "realm-import" / "papaia-realm.json"
        rendered.parent.mkdir(parents=True)
        rendered.write_text(json.dumps(self.realm), encoding="utf-8")

        api = kcs._api

        def recording(base_url, ctx, token, method, path, body=None):
            if method != "GET":
                self.writes.append((method, path))
            return api(base_url, ctx, token, method, path, body)

        monkeypatch.setattr(kcs, "_api", recording)
        # The container answers on plain HTTP, the stack's Keycloak behind its own TLS.
        monkeypatch.setattr(kcs, "_admin_connection", lambda root, config: (keycloak.url, None))

    def sync(self) -> list[tuple[str, str]]:
        """One run of the role sync; returns what it wrote."""
        self.writes.clear()
        tree = {
            "": {"AUTH_PROVIDER": "internal_keycloak"},
            "infra/keycloak": {"KC_ADMIN_PASSWORD": self.keycloak.password},
        }
        assert kcs.sync_roles(tree, config_dir=self.config) is True
        return list(self.writes)


@pytest.fixture
def installation(keycloak: Keycloak, tmp_path: Path, monkeypatch):
    inst = Installation(keycloak, tmp_path, monkeypatch)
    try:
        keycloak.call("DELETE", "/papaia")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    # What `--import-realm` creates on the first start of an installation.
    keycloak.call("POST", "", inst.realm)
    return inst


def _realm_members(realm: dict) -> set[str]:
    [admin] = [r for r in realm["roles"]["realm"] if r["name"] == "papaia-admin"]
    assert set(admin["composites"]["client"]) == {"realm-management"}
    assert set(admin["composites"]["client"]["realm-management"]) == RIGHTS
    return set(admin["composites"]["realm"])


def test_keycloak_refuses_an_update_of_a_realm_management_role(installation):
    keycloak = installation.keycloak
    role = keycloak.right("manage-users")
    with pytest.raises(urllib.error.HTTPError) as refused:
        keycloak.call("PUT", f"/papaia/clients/{role['containerId']}/roles/manage-users", role)
    assert refused.value.code == 403


def test_a_fresh_realm_is_synced_and_the_second_run_writes_nothing(installation, capsys):
    keycloak = installation.keycloak
    before = keycloak.call("GET", ADMIN)
    keycloak.call("PUT", ADMIN, dict(before, attributes={"operator.note": ["kept", "both"]}))
    members = keycloak.members()
    realm_members = _realm_members(installation.realm)
    assert members == (realm_members, RIGHTS)

    installation.sync()
    assert "Keycloak role sync complete" in capsys.readouterr().out
    assert keycloak.recorded() == RECORDED
    assert keycloak.marked() == realm_members
    after = keycloak.call("GET", ADMIN)
    assert sorted(after["attributes"].pop("operator.note")) == ["both", "kept"]
    assert list(after["attributes"]) == [kcs.ADMIN_CLIENT_ROLES]
    assert after["description"] == before["description"] and after["composite"] is True
    assert keycloak.members() == members

    assert installation.sync() == []


def test_a_realm_of_an_earlier_release_gets_the_missing_members_and_the_marks(installation, capsys):
    # An installation from before the marks, and from before the manager needed the
    # `*-clients` rights: some members are missing, none was taken out by hand.
    keycloak = installation.keycloak
    missing = [keycloak.right("view-clients"), keycloak.right("query-clients")]
    missing.append(keycloak.call("GET", "/papaia/roles/qdrant-admin"))
    keycloak.call("DELETE", f"{ADMIN}/composites", missing)
    # A member the operator added: kept, and not recorded as one of the template's.
    keycloak.call("POST", f"{ADMIN}/composites", [keycloak.right("view-events")])
    assert keycloak.recorded() == set() and keycloak.marked() == set()

    writes = installation.sync()
    realm_members = _realm_members(installation.realm)
    assert keycloak.members() == (realm_members, RIGHTS | {"view-events"})
    assert keycloak.recorded() == RECORDED
    assert keycloak.marked() == realm_members
    assert "taken out of papaia-admin by hand" not in capsys.readouterr().out
    # The members first, the record of them afterwards.
    on_admin = [w for w in writes if w[1].startswith("/roles/papaia-admin")]
    assert on_admin == [
        ("POST", "/roles/papaia-admin/composites"),
        ("PUT", "/roles/papaia-admin"),
    ]
    assert installation.sync() == []


def test_members_taken_out_by_hand_stay_out(installation, capsys):
    keycloak = installation.keycloak
    installation.sync()
    removed = [keycloak.right("manage-realm"), keycloak.call("GET", "/papaia/roles/npm-admin")]
    keycloak.call("DELETE", f"{ADMIN}/composites", removed)
    capsys.readouterr()

    for _ in range(2):
        assert installation.sync() == []
        out = capsys.readouterr().out
        assert "note: realm-management/manage-realm was taken out of papaia-admin by hand" in out
        assert "note: npm-admin was taken out of papaia-admin by hand" in out
    realm_members = _realm_members(installation.realm)
    assert keycloak.members() == (realm_members - {"npm-admin"}, RIGHTS - {"manage-realm"})

    # Added back by hand: members again, and kept without another write.
    keycloak.call("POST", f"{ADMIN}/composites", removed)
    assert installation.sync() == []
    assert "by hand" not in capsys.readouterr().out
    assert keycloak.members() == (realm_members, RIGHTS)


def test_the_realm_sync_keeps_the_recorded_client_roles(installation):
    keycloak = installation.keycloak
    installation.sync()
    plan = module_plan([_flow()])
    token = rs.sync_token(keycloak.url, None, keycloak.password, secrets.token_hex(24))
    api = rs.AdminApi(keycloak.url, None, token)
    rs.reconcile(api.call, plan, apply=True)
    assert "flow-admin" in keycloak.members()[0] and "flow-admin" in keycloak.marked()
    assert keycloak.recorded() == RECORDED

    # `realm sync --check`: no deviation, neither for the recorded rights nor for one
    # that was taken out by hand.
    assert rs.reconcile(api.call, plan, apply=False) == []
    keycloak.call("DELETE", f"{ADMIN}/composites", [keycloak.right("manage-realm")])
    assert rs.reconcile(api.call, plan, apply=False) == []
    rs.reconcile(api.call, plan, apply=True)
    assert "manage-realm" not in keycloak.members()[1]
    assert installation.sync() == []


def test_a_memory_switched_off_leaves_no_mapper_and_the_two_syncs_agree(installation):
    keycloak = installation.keycloak
    installation.sync()
    [chat] = keycloak.call("GET", "/papaia/clients?clientId=librechat")
    mappers = f"/papaia/clients/{chat['id']}/protocol-mappers/models"

    def held() -> set[str]:
        return {m["name"] for m in keycloak.call("GET", mappers)} & set(
            memory_profile.CHAT_MAPPERS)

    template = json.loads(re.sub(r"\$\{env\.[^}]+\}", "x", TEMPLATE.read_text(encoding="utf-8")))
    [client] = [c for c in template["clients"] if c["clientId"] == "librechat"]
    for mapper in client["protocolMappers"]:
        if mapper["name"] in memory_profile.CHAT_MAPPERS:
            keycloak.call("POST", mappers, mapper)
    assert held() == set(memory_profile.CHAT_MAPPERS)

    token = rs.sync_token(keycloak.url, None, keycloak.password, secrets.token_hex(24))
    api = rs.AdminApi(keycloak.url, None, token)
    rs.reconcile(api.call, module_plan([_flow()]), apply=True)
    assert held() == set()
    assert installation.sync() == [] and held() == set()
