from __future__ import annotations

import json

import pytest

from lib import common, npm_provision, status
from lib.status import CommandResult

# conftest.py replaces the module's function for every test; the real one is read here.
REAL_PUBLISHED_BY = npm_provision._published_by


@pytest.mark.parametrize(
    "url,expected",
    [
        # Clean subdomain URLs — should create an NPM entry
        ("https://auth.papaia.example.com", True),
        ("https://chat.papaia.example.com", True),
        ("https://llmproxy.papaia.example.com", True),
        ("http://llmproxy.papaia.example.com", True),
        # Port-based URLs — direct access, no NPM entry
        ("https://papaia.example.com:8200", False),
        ("http://papaia.example.com:8100", False),
        ("https://papaia.example.com:443", False),
        # Local / internal addresses — no NPM entry
        ("http://host.docker.internal:8000", False),
        ("http://localhost:3080", False),
        ("http://127.0.0.1:4000", False),
        # Edge cases
        ("", False),
        ("not-a-url", False),
    ],
)
def test_is_subdomain_url(url, expected):
    assert npm_provision._is_subdomain_url(url) is expected


def test_provision_noop_when_not_internal_nginx():
    """provision_npm_hosts returns True immediately without any network calls
    when REVERSE_PROXY_PROVIDER is not 'internal_nginx'."""
    for provider in ("external_proxy", "no_proxy", ""):
        tree = {"": {"REVERSE_PROXY_PROVIDER": provider}}
        # If it tries to make HTTP calls it would raise ConnectionRefusedError;
        # returning True proves it skipped them.
        assert npm_provision.provision_npm_hosts(tree) is True


def _tree(npm_password: str) -> dict[str, dict[str, str]]:
    """Minimal env tree with the bundled proxy selected. The NPM credentials
    live in the nginx module's own .env, not the root one."""
    return {
        "": {
            "REVERSE_PROXY_PROVIDER": "internal_nginx",
            "COMPOSE_PROFILES": "keycloak,nginx,librechat,litellm",
        },
        "infra/nginx": {
            "NPM_ADMIN_EMAIL": "admin@papaia.local",
            "NPM_ADMIN_PASSWORD": npm_password,
            "NPM_API_LOCAL_PORT": "8181",
        },
    }


def test_provision_raises_when_password_missing():
    with pytest.raises(RuntimeError, match="NPM_ADMIN_PASSWORD"):
        npm_provision.provision_npm_hosts(_tree(""))


def test_provision_raises_when_password_is_placeholder():
    with pytest.raises(RuntimeError, match="NPM_ADMIN_PASSWORD"):
        npm_provision.provision_npm_hosts(_tree("GENERATE_NPM_ADMIN_PASSWORD"))


def test_provision_raises_when_nginx_node_absent():
    """A tree without the nginx node at all must fail loudly rather than
    silently authenticate with an empty password."""
    tree = {"": {"REVERSE_PROXY_PROVIDER": "internal_nginx", "COMPOSE_PROFILES": "nginx"}}
    with pytest.raises(RuntimeError, match="NPM_ADMIN_PASSWORD"):
        npm_provision.provision_npm_hosts(tree)


def test_provision_returns_false_on_timeout(monkeypatch, capsys):
    """provision_npm_hosts returns False and prints a stderr message when NPM
    does not become ready within the timeout — no exception is raised."""

    def _fake_wait(base_url: str, timeout: int = 60) -> None:
        raise TimeoutError(f"NPM API at {base_url} did not become ready within {timeout}s")

    monkeypatch.setattr(npm_provision, "_wait_for_npm", _fake_wait)
    result = npm_provision.provision_npm_hosts(_tree("correct-password"))
    assert result is False
    captured = capsys.readouterr()
    assert "NPM" in captured.err


def test_the_identity_provider_host_refuses_the_admin_api():
    """Keycloak's admin API is never routed through the edge (CORE-007b); the admin steps
    reach it on the stack network."""
    body = npm_provision.core_host_body("auth.example.org", "keycloak", 8443, "https", False, True)
    advanced = body["advanced_config"]
    assert npm_provision.IDP_ADMIN_BLOCK in advanced
    assert "return 403;" in advanced and "^/admin(/|$)" in advanced
    assert "proxy_ssl_verify off;" in advanced


@pytest.mark.parametrize("service", ["librechat", "litellm", "papaia-manager"])
def test_other_core_hosts_carry_no_admin_block(service):
    body = npm_provision.core_host_body("x.example.org", service, 8000, "http", True, True)
    assert npm_provision.IDP_ADMIN_BLOCK not in (body.get("advanced_config") or "")


def _idp_tree() -> dict[str, dict[str, str]]:
    tree = _tree("correct-password")
    tree[""].update({"COMPOSE_PROFILES": "keycloak,nginx", "AUTH_HOST": "https://auth.example.org"})
    return tree


def _provision_with_hosts(monkeypatch, hosts: list[dict]) -> list[tuple[str, object, dict]]:
    """Run provision_npm_hosts against a fake NPM API holding `hosts`; the writes made."""
    writes: list[tuple[str, object, dict]] = []
    monkeypatch.setattr(npm_provision, "_wait_for_npm", lambda base_url, timeout=60: None)
    monkeypatch.setattr(npm_provision, "_get_token", lambda base_url, email, password: "t")
    monkeypatch.setattr(npm_provision, "_list_proxy_hosts", lambda base_url, token: hosts)
    monkeypatch.setattr(
        npm_provision, "_put_proxy_host",
        lambda base_url, token, host_id, body: writes.append(("PUT", host_id, body)),
    )
    monkeypatch.setattr(
        npm_provision, "_post_proxy_host",
        lambda base_url, token, body: writes.append(("POST", None, body)),
    )
    assert npm_provision.provision_npm_hosts(_idp_tree()) is True
    return writes


def _operator_idp_host(**fields) -> dict:
    """The identity provider's host as an operator left it in the NPM UI: a certificate,
    forced SSL, HSTS and an extra location of their own."""
    wanted = npm_provision.core_host_body(
        "auth.example.org", "keycloak", 8443, "https", False, False
    )
    return {
        **wanted,
        "id": 7,
        "certificate_id": 3,
        "ssl_forced": True,
        "hsts_enabled": True,
        "http2_support": True,
        "locations": [{"path": "/health", "forward_host": "keycloak", "forward_port": 9000}],
        **fields,
    }


def test_the_identity_provider_host_keeps_the_operators_certificate_and_settings(monkeypatch):
    assert _provision_with_hosts(monkeypatch, [_operator_idp_host()]) == []


def test_a_drifted_identity_provider_host_gets_back_only_the_fields_setup_owns(monkeypatch):
    host = _operator_idp_host(advanced_config="", forward_host="elsewhere")
    writes = _provision_with_hosts(monkeypatch, [host])
    assert len(writes) == 1
    method, host_id, body = writes[0]
    assert (method, host_id) == ("PUT", 7)
    assert npm_provision.IDP_ADMIN_BLOCK in body["advanced_config"]
    assert body["forward_host"] == "keycloak" and body["forward_port"] == 8443
    # Nothing the operator owns is sent back, so NPM keeps it.
    for key in ("certificate_id", "ssl_forced", "hsts_enabled", "http2_support", "locations"):
        assert key not in body


def test_a_core_host_without_a_name_is_removed_with_a_row_papaia_audit_takes(
    monkeypatch, tmp_path
):
    """The proxy host of a profile that is off, with no domain name left: its row names it
    `host-<id>` (an object id allows no space). The suite's outbox check (conftest.py,
    audit_row_check.py) runs papaia-audit's ingest check over the row."""
    from lib import audit_outbox, realm_sync

    config = tmp_path / "config"
    config.mkdir()
    deleted: list[int] = []
    hosts = [{"id": 7, "forward_host": "librechat", "forward_port": 3080, "domain_names": []}]
    monkeypatch.setattr(npm_provision, "_list_proxy_hosts", lambda base_url, token: hosts)
    monkeypatch.setattr(npm_provision, "_delete_proxy_host",
                        lambda base_url, token, host_id: deleted.append(host_id))  # fmt: skip

    assert npm_provision._inactive_core_hosts("http://npm", "t", config, {"keycloak"}, set())

    assert deleted == [7]
    line = realm_sync.audit_path(config).read_bytes().splitlines()[-1]
    row = json.loads(line)
    assert row["object_ref"] == {"type": "proxy_host", "id": "host-7"}
    assert not audit_outbox.legacy_row("papaia-ctl", line)


# ── the proxy manager belongs to this installation ──────────────────────────


def _ps_line(name: str, project: str, service: str, ports: str) -> str:
    return "\t".join((name, project, service, ports))


def test_the_containers_that_publish_a_port_are_read_from_docker_ps(monkeypatch):
    seen: list[list[str]] = []
    output = "\n".join(
        (
            _ps_line("papaia-nginx-proxy-manager-1", "papaia", "nginx-proxy-manager",
                     "0.0.0.0:80->80/tcp, 127.0.0.1:8181->81/tcp"),
            _ps_line("other-npm-1", "other", "nginx-proxy-manager", "127.0.0.1:8181->81/tcp"),
            _ps_line("range-1", "range", "x",
                     "0.0.0.0:8180-8182->8180-8182/tcp, :::8180-8182->8180-8182/tcp"),
            _ps_line("close-1", "close", "x", "127.0.0.1:18181->81/tcp"),
            _ps_line("unpublished-1", "papaia", "keycloak", "8443/tcp"),
            _ps_line("by-hand", "", "", "127.0.0.1:8181->81/tcp"),
        )
    )  # fmt: skip

    def run(cmd, timeout):
        seen.append(list(cmd))
        return CommandResult(0, output + "\n", "")

    monkeypatch.setattr(status, "run_command", run)

    holders = REAL_PUBLISHED_BY("8181")
    assert [h.name for h in holders] == [
        "papaia-nginx-proxy-manager-1", "other-npm-1", "range-1", "by-hand",
    ]  # fmt: skip
    assert holders[1] == npm_provision.PortHolder("other-npm-1", "other", "nginx-proxy-manager")
    assert seen[0][:2] == ["docker", "ps"]
    assert REAL_PUBLISHED_BY("not-a-port") is None


def test_a_docker_that_cannot_be_asked_leaves_the_holders_unknown(monkeypatch):
    monkeypatch.setattr(status, "run_command", lambda cmd, timeout: CommandResult(127, "", "gone"))
    assert REAL_PUBLISHED_BY("8181") is None


def _holders(monkeypatch, *holders: npm_provision.PortHolder | None):
    found = list(holders) if holders and holders[0] is not None else None
    monkeypatch.setattr(npm_provision, "_published_by", lambda port: found)


OWN = npm_provision.PortHolder("papaia-nginx-proxy-manager-1", "papaia", "nginx-proxy-manager")
OTHER = npm_provision.PortHolder("itest-nginx-proxy-manager-1", "itest", "nginx-proxy-manager")


def test_the_proxy_manager_of_this_installation_is_accepted(monkeypatch):
    monkeypatch.setattr(common, "in_container", lambda: False)
    _holders(monkeypatch, OWN)
    assert npm_provision.own_proxy_problem({}, {"NPM_API_LOCAL_PORT": "8181"}) is None
    _holders(monkeypatch, OTHER)
    root = {"COMPOSE_PROJECT_NAME": "itest"}
    assert npm_provision.own_proxy_problem(root, {"NPM_API_LOCAL_PORT": "8181"}) is None


def test_another_installations_proxy_manager_is_refused_with_its_port_and_project(monkeypatch):
    monkeypatch.setattr(common, "in_container", lambda: False)
    _holders(monkeypatch, OWN)
    problem = npm_provision.own_proxy_problem(
        {"COMPOSE_PROJECT_NAME": "second"}, {"NPM_API_LOCAL_PORT": "8181"}
    )
    assert problem is not None
    assert "8181" in problem and "project 'papaia'" in problem
    assert "Compose project 'second'" in problem
    assert "NPM_API_LOCAL_PORT in infra/nginx/.env" in problem


def test_a_container_of_this_project_that_is_not_the_proxy_manager_is_refused(monkeypatch):
    monkeypatch.setattr(common, "in_container", lambda: False)
    _holders(monkeypatch, npm_provision.PortHolder("papaia-other-1", "papaia", "something"))
    assert npm_provision.own_proxy_problem({}, {"NPM_API_LOCAL_PORT": "8181"}) is not None


def test_nothing_is_refused_when_nothing_is_known_against_the_proxy_manager(monkeypatch):
    monkeypatch.setattr(common, "in_container", lambda: False)
    nginx = {"NPM_API_LOCAL_PORT": "8181"}
    _holders(monkeypatch, None)  # Docker cannot be asked
    assert npm_provision.own_proxy_problem({}, nginx) is None
    monkeypatch.setattr(npm_provision, "_published_by", lambda port: [])  # no container
    assert npm_provision.own_proxy_problem({}, nginx) is None
    # In a container the proxy manager is the service on the stack's network.
    monkeypatch.setattr(common, "in_container", lambda: True)
    monkeypatch.setattr(npm_provision, "_published_by", lambda port: pytest.fail("asked docker"))
    assert npm_provision.own_proxy_problem({}, nginx) is None


def _no_contact(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the NPM API was contacted")

    for name in ("_wait_for_npm", "_get_token", "_list_proxy_hosts", "_post_proxy_host",
                 "_put_proxy_host", "_delete_proxy_host"):  # fmt: skip
        monkeypatch.setattr(npm_provision, name, refuse)


@pytest.mark.parametrize(
    "holders", [(None,), (), (OTHER,)], ids=["docker-unknown", "nobody", "other-installation"]
)
def test_a_start_without_the_nginx_profile_does_not_contact_another_npm(
    monkeypatch, capsys, holders
):
    monkeypatch.setattr(common, "in_container", lambda: False)
    _holders(monkeypatch, *holders)
    if not holders:
        monkeypatch.setattr(npm_provision, "_published_by", lambda port: [])
    _no_contact(monkeypatch)
    tree = _tree("correct-password")
    tree[""]["COMPOSE_PROJECT_NAME"] = "papaia"
    assert npm_provision.provision_npm_hosts(tree, started={"litellm", "localai"}) is True
    assert "the nginx profile is not part of this start" in capsys.readouterr().out


@pytest.mark.parametrize("in_container", [False, True], ids=["host", "container"])
def test_a_module_started_alone_still_reaches_the_own_proxy_manager(monkeypatch, in_container):
    """`start --profiles=<module>` (the manager switching a module on) does not name nginx;
    the module's host is provisioned on the installation's own running proxy manager."""
    monkeypatch.setattr(common, "in_container", lambda: in_container)
    _holders(monkeypatch, OWN)
    asked: list[str] = []
    monkeypatch.setattr(
        npm_provision, "_wait_for_npm", lambda base_url, timeout=60: asked.append(base_url)
    )
    monkeypatch.setattr(npm_provision, "_get_token", lambda *args: (_ for _ in ()).throw(KeyError))
    with pytest.raises(KeyError):
        npm_provision.provision_npm_hosts(_tree("pw"), started={"rag"})
    assert asked, "the proxy manager was asked"


def test_a_start_that_names_the_nginx_profile_provisions(monkeypatch):
    asked: list[str] = []
    monkeypatch.setattr(
        npm_provision, "_wait_for_npm", lambda base_url, timeout=60: asked.append(base_url)
    )
    monkeypatch.setattr(npm_provision, "_get_token", lambda *args: (_ for _ in ()).throw(KeyError))
    with pytest.raises(KeyError):
        npm_provision.provision_npm_hosts(_tree("pw"), started={"nginx", "litellm"})
    assert asked, "the proxy manager was asked"


def test_another_installations_proxy_manager_is_not_logged_in_to(monkeypatch, capsys):
    monkeypatch.setattr(common, "in_container", lambda: False)
    monkeypatch.setattr(npm_provision, "_wait_for_npm", lambda base_url, timeout=60: None)
    _holders(monkeypatch, OTHER)
    monkeypatch.setattr(
        npm_provision, "_get_token", lambda *args: pytest.fail("logged in to a foreign NPM")
    )
    tree = _tree("pw")
    tree[""]["COMPOSE_PROJECT_NAME"] = "papaia"

    assert npm_provision.provision_npm_hosts(tree) is False
    err = capsys.readouterr().err
    assert "8181" in err and "project 'itest'" in err and "Nothing was provisioned" in err


def test_the_identity_provider_host_is_not_written_to_another_installations_proxy_manager(
    monkeypatch, capsys, tmp_path
):
    monkeypatch.setattr(common, "in_container", lambda: False)
    _holders(monkeypatch, OTHER)
    _no_contact(monkeypatch)
    tree = _idp_tree()
    tree[""]["PAPAIA_HOST"] = "papaia.example.org"
    assert npm_provision.correct_idp_host(tree, tmp_path) is False
    assert "project 'itest'" in capsys.readouterr().err
