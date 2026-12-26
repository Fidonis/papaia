"""Signing secrets of event deliveries between add-ons (addon_api 23, lib/events.py).

A provider declares `events.send` for an own `exposes` entry with events, a consumer
`events.receive` for an own entry with an address. The core keeps one secret per provider
entry and consumer under `security/events/<entry>/<consumer>/secret` (made once, 0600 in
0700 folders) and renders it, with the receiver's address, into both bundles; it removes
what no delivery uses, audits both without the value, and `papaia-ctl events list` shows
what is provisioned.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from lib import cli, common, compat, events
from tests.test_catalog import ROOT_ENV, _write_env
from tests.test_offered_network import _core

REPO = Path(__file__).resolve().parents[2]
URL = "http://link-receiver:8080/links/docs-files/events"

_OPERATION = {
    "name": "start_run",
    "version": 1,
    "title": {"de": "Lauf starten", "en": "Start run"},
    "description": {"de": "Startet einen Lauf.", "en": "Starts a run."},
    "via": "rest",
    "method": "POST",
    "path": "/runs/{flow_id}",
    "effect": "write",
    "retry": "at_most_once",
    "input_schema": {
        "type": "object", "required": ["flow_id"], "properties": {"flow_id": {"type": "string"}},
    },
    "output_schema": {"type": "object"},
    "data_class_max": "confidential",
    "resource": {"type": "flow", "id_field": "flow_id"},
    "rights_check": "server",
}

_EVENT = {
    "name": "document.added",
    "version": 1,
    "title": {"de": "Dokument abgelegt", "en": "Document added"},
    "payload_schema": {"type": "object"},
    "data_class_max": "internal",
}


def _entry(entry_id: str, service: str, port: int, *, with_events: bool) -> dict:
    body = {
        "id": entry_id,
        "kind": "rest",
        "title": {"de": entry_id, "en": entry_id},
        "address": {"service": service, "port": port, "scheme": "http", "path": "/api"},
        "audience": f"mcp-{entry_id.split('.')[0]}",
        "identity": ["service"],
        "operations": [copy.deepcopy(_OPERATION)],
        "storage": {"personal_data": False},
    }
    if with_events:
        body["events"] = [copy.deepcopy(_EVENT)]
    return body


def _provider(name: str = "docs", **send: str) -> dict:
    return {
        "name": name,
        "version": "1.0.0",
        "requires": {"addon_api": [23]},
        "exposes": [_entry(f"{name}.files", f"{name}-api", 8000, with_events=True)],
        "events": {"send": [{
            "entry": f"{name}.files",
            "url_env": "DOCS_EVENTS_TARGET_URL",
            "secret_env": "DOCS_EVENTS_SECRET",
            **send,
        }]},
    }


def _consumer(name: str = "flow", **receive: object) -> dict:
    return {
        "name": name,
        "version": "1.0.0",
        "requires": {"addon_api": [23]},
        "exposes": [_entry(f"{name}.links", "link-receiver" if name == "flow" else f"{name}-in",
                           8080, with_events=False)],
        "events": {"receive": {
            "entry": f"{name}.links",
            "path": "/links/{entry_slug}/events",
            "secret_env_prefix": "FLOW_EVENT_SECRET_",
            **{k: v for k, v in receive.items() if v is not None},
        }},
    } if receive.get("entry", "") is not None else _without_entry(name, receive)


def _without_entry(name: str, receive: dict) -> dict:
    manifest = _consumer(name)
    del manifest["events"]["receive"]["entry"]
    manifest["events"]["receive"].update({k: v for k, v in receive.items() if v is not None})
    return manifest


def _compose(manifest: dict) -> dict:
    services = {e["address"]["service"]: {"image": "busybox"}
                for e in manifest.get("exposes", []) if "address" in e}
    # A receiver's own service outside its exposes entries (events.receive.address), on
    # the network the add-on offers its senders.
    services["link-in"] = {"image": "busybox", "container_name": "papaia-link-in",
                           "networks": ["offer"]}
    return {"services": services, "networks": {
        "offer": {"name": f"${{PAPAIA_PROJECT:-papaia}}-{manifest['name']}-modules",
                  "internal": True},
    }}


def _docking(provider: dict, consumer: str = "flow") -> dict:
    """The provider docks optionally onto the network the consumer offers."""
    provider["networks"] = {"join_addons": [{
        "addon": consumer, "services": ["docs-api"], "optional": True,
        "network": f"${{PAPAIA_PROJECT:-papaia}}-{consumer}-modules",
    }]}
    return provider


def _register(config_dir: Path, tmp_path: Path, *addons: tuple[dict, bool]) -> None:
    """Write each (manifest, active) as an add-on and register exactly these."""
    entries = []
    for manifest, active in addons:
        path = tmp_path / "addons" / manifest["name"]
        path.mkdir(parents=True, exist_ok=True)
        (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
        (path / "docker-compose.yml").write_text(
            yaml.safe_dump(_compose(manifest)), encoding="utf-8"
        )
        bundle = config_dir / "addons" / manifest["name"] / ".env"
        if not bundle.exists():
            _write_env(bundle, {"KEEP": "1"})
        entries.append({"name": manifest["name"], "path": str(path), "active": active})
    (config_dir / "deployment.yaml").write_text(
        yaml.safe_dump({"addons": entries}), encoding="utf-8"
    )


@pytest.fixture
def config(tmp_path: Path) -> Path:
    config_dir = tmp_path / "papaia-config"
    # Without the profile rag: its ingester is a sender of its own, next to the add-ons.
    _write_env(config_dir / ".env", {**ROOT_ENV, "COMPOSE_PROFILES": "litellm"})
    return config_dir


@pytest.fixture
def rag_on(config: Path) -> None:
    _write_env(config / ".env", {**ROOT_ENV, "COMPOSE_PROFILES": "rag"})


def _bundle(config_dir: Path, name: str) -> dict[str, str]:
    return common.parse_env_file(config_dir / "addons" / name / ".env")


def _secret(config_dir: Path) -> str:
    return (config_dir / events.secret_ref("docs.files", "flow")).read_text(encoding="ascii")


def _audit(config_dir: Path) -> list[dict]:
    path = config_dir / "audit" / "papaia-ctl.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _secret_events(config_dir: Path) -> list[str]:
    return [row["event"] for row in _audit(config_dir) if row["event"].startswith("event_secret")]


# ── declarations ──────────────────────────────────────────────────────────────


def test_both_sides_are_read_from_the_manifest():
    sends, receive = events.declarations(_provider(), "docs")
    assert sends == [events.Send("docs", "docs.files", "DOCS_EVENTS_TARGET_URL",
                                 "DOCS_EVENTS_SECRET")]
    assert receive is None
    sends, receive = events.declarations(_consumer(), "flow")
    assert sends == []
    assert receive == events.Receive("flow", "flow.links", "/links/{entry_slug}/events",
                                     "FLOW_EVENT_SECRET_")
    assert events.declarations({"name": "x"}, "x") == ([], None)


def _without_events(manifest: dict) -> dict:
    manifest["exposes"][0].pop("events")
    return manifest


def _without_address(manifest: dict) -> dict:
    manifest["exposes"][0].pop("address")
    return manifest


@pytest.mark.parametrize(
    ("manifest", "fragment"),
    [
        ({"name": "docs", "events": []}, "must be a mapping"),
        ({"name": "docs", "events": {}}, "must declare `send` or `receive`"),
        ({"name": "docs", "events": {"emit": []}}, "unknown field(s): emit"),
        (_provider(entry="docs.other"), "must name an exposes entry of 'docs'"),
        (_without_events(_provider()), "declares no events"),
        (_provider(url_env="PAPAIA_PROJECT"), "is a key the core owns"),
        (_provider(url_env="DOCS_EVENTS_SECRET"),
         "secret_env DOCS_EVENTS_SECRET is also events.send[0].url_env"),
        (_provider(url_env="docs_url"), "must be an environment variable name"),
        ({**_provider(), "events": {"send": [{**_provider()["events"]["send"][0], "x": 1}]}},
         "events.send[0] has unknown field(s): x"),
        ({**_provider(), "events": {"send": _provider()["events"]["send"] * 2}},
         "is listed twice"),
        (_consumer(entry="flow.other"), "must name an exposes entry of 'flow'"),
        (_without_address(_consumer()), "has no address"),
        (_consumer(path="links/{entry}"), "must be an absolute path"),
        (_consumer(path="/links/{secret}"), "may use only"),
        (_consumer(path="/links/{entry"), "unbalanced placeholder"),
        (_consumer(secret_env_prefix="flow_"), "upper-case prefix ending in `_`"),
        (_consumer(secret_env_prefix="PAPAIA_"), "covers a key the core owns"),
        (_consumer(address={"service": "link-in", "port": 8446}),
         "needs exactly one of `entry` and `address`"),
        (_consumer(entry=None), "needs exactly one of `entry` and `address`"),
        (_consumer(entry=None, address={"service": "link-in", "port": 0}),
         "events.receive.address.port must be 1 to 65535"),
        (_consumer(entry=None, address={"service": "link-in", "port": 1, "scheme": "ftp"}),
         "scheme must be http or https"),
        (_consumer(entry=None, address={"service": "link-in", "port": 1, "host": "x"}),
         "has unknown field(s): host"),
        (_consumer(secrets_env="flow_secrets"), "secrets_env must be an environment variable"),
        (_consumer(secrets_env="FLOW_EVENT_SECRET_ALL"), "starts with secret_env_prefix"),
    ],
)
def test_a_malformed_declaration_is_refused(manifest, fragment):
    name = manifest["name"]
    with pytest.raises(events.EventsError) as raised:
        events.declarations(manifest, name)
    assert fragment in str(raised.value)
    result = compat.evaluate_addon(name, manifest, _core((1, 23)))
    assert result.status == compat.STATUS_ERROR
    # An entry without an address is already a malformed exposes section.
    assert result.axis == (
        compat.EXPOSES_AXIS if fragment == "has no address" else compat.EVENTS_AXIS
    )
    assert compat.gate([result], mode=compat.MODE_WARN, force=True) == 2


def test_the_key_is_a_generation_feature():
    assert compat.GENERATION_FEATURES["events"] == 23
    assert 23 in compat.ADDON_API_GENERATIONS
    assert ("events", 23) in compat.manifest_generation_features(_provider())


def test_a_core_below_the_generation_refuses_the_key():
    result = compat.evaluate_addon("docs", _provider(), _core((1, 22)))
    assert result.status == compat.STATUS_INCOMPATIBLE
    assert "missing generation 23" in result.reason


def test_a_valid_declaration_passes_the_gate():
    for manifest in (_provider(), _consumer()):
        result = compat.evaluate_addon(manifest["name"], manifest, _core((1, 23)))
        assert result.status == compat.STATUS_OK, result.reason


def test_entry_keys_and_the_receiver_address():
    assert events.entry_key("paperless.documents") == "PAPERLESS_DOCUMENTS"
    assert events.entry_key("a-b.c_d") == "A_B_C_D"
    receive = events.Receive("flow", "flow.links", "/in/{provider}/{entry}/{entry_slug}", "F_")
    assert events._receiver_url("https://flow-in:8443/api", receive, "docs", "docs.files") == (
        "https://flow-in:8443/in/docs/docs.files/docs-files"
    )


def test_the_slug_replaces_dots_and_underscores_like_the_receiver():
    # Flow's link name (platform_catalog.link_name) has `-` for `.` and `_`; its receiver
    # refuses an event whose source is not that name (Fidonis/papaia#975).
    assert events.entry_slug("qdrant.ingest") == "qdrant-ingest"
    assert events.entry_slug("demo_doc.events") == "demo-doc-events"
    assert events.event_source("demo_doc.events") == "urn:papaia:addon:demo-doc-events"
    receive = events.Receive("flow", "flow.links", "/links/{entry_slug}/events", "F_")
    assert (
        events._receiver_url("https://flow-in:8443/api", receive, "demo", "demo_doc.events")
        == "https://flow-in:8443/links/demo-doc-events/events"
    )


# ── render ────────────────────────────────────────────────────────────────────


def test_without_declarations_nothing_is_written(config, tmp_path):
    _register(config, tmp_path, ({"name": "plain", "version": "1.0.0"}, True))
    before = (config / "addons" / "plain" / ".env").read_bytes()

    assert events.render(config, REPO) == []

    assert not (config / "security" / "events").exists()
    assert (config / "addons" / "plain" / ".env").read_bytes() == before
    assert _secret_events(config) == []


def test_both_bundles_get_the_secret_and_the_provider_the_address(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))

    assert events.render(config, REPO, operation="start") == ["docs", "flow"]

    secret = _secret(config)
    assert len(secret) == 44 and len(base64.b64decode(secret)) == 32
    assert _bundle(config, "docs") == {
        "KEEP": "1", "DOCS_EVENTS_TARGET_URL": URL, "DOCS_EVENTS_SECRET": secret,
    }
    assert _bundle(config, "flow") == {"KEEP": "1", "FLOW_EVENT_SECRET_DOCS_FILES": secret}
    err = capsys.readouterr().err
    assert "'docs' changed" in err and "'flow' changed" in err
    assert "papaia-ctl addon start docs" in err
    assert secret not in err


def test_the_secret_is_private_and_the_bundles_stay_owner_only(config, tmp_path):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO)

    root = config / "security" / "events"
    for directory in (root, root / "docs.files", root / "docs.files" / "flow"):
        assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(root / "docs.files" / "flow" / "secret").st_mode) == 0o600
    for name in ("docs", "flow"):
        assert stat.S_IMODE(os.stat(config / "addons" / name / ".env").st_mode) == 0o600


def test_the_secret_is_sticky(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO)
    first = _secret(config)
    capsys.readouterr()

    assert events.render(config, REPO) == []

    assert _secret(config) == first
    assert "changed" not in capsys.readouterr().err
    assert _secret_events(config) == ["event_secret_created"]


def test_the_add_on_that_starts_gets_no_note(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))

    events.render(config, REPO, operation="addon-start", starting={"docs"})

    err = capsys.readouterr().err
    assert "'docs' changed" not in err and "'flow' changed" in err


def test_creation_and_removal_are_audited_without_the_value(config, tmp_path):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO, operation="addon")
    secret = _secret(config)
    _register(config, tmp_path, (_provider(), True))
    events.render(config, REPO, operation="addon")

    rows = [r for r in _audit(config) if r["event"].startswith("event_secret")]
    assert [(r["event"], r["effect"], r["operation"]) for r in rows] == [
        ("event_secret_created", "write", "addon"),
        ("event_secret_removed", "delete", "addon"),
    ]
    assert rows[0]["detail"] == {"provider": "docs", "entry": "docs.files", "consumer": "flow"}
    assert rows[1]["detail"] == {"entry": "docs.files", "consumer": "flow"}
    assert secret not in (config / "audit" / "papaia-ctl.jsonl").read_text(encoding="utf-8")


def test_a_consumer_that_goes_away_takes_the_secret_with_it(config, tmp_path):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO)

    _register(config, tmp_path, (_provider(), True))
    assert events.render(config, REPO) == ["docs"]

    assert not (config / "security" / "events" / "docs.files").exists()
    assert _bundle(config, "docs") == {
        "KEEP": "1", "DOCS_EVENTS_TARGET_URL": "", "DOCS_EVENTS_SECRET": "",
    }


def test_a_switched_off_consumer_loses_its_key(config, tmp_path):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO)

    _register(config, tmp_path, (_provider(), True), (_consumer(), False))
    events.render(config, REPO)

    assert _bundle(config, "flow") == {"KEEP": "1"}
    assert _bundle(config, "docs")["DOCS_EVENTS_SECRET"] == ""
    assert events.stored(config) == []


def test_a_switched_off_provider_loses_its_keys_and_the_consumer_its_key(config, tmp_path):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO)

    _register(config, tmp_path, (_provider(), False), (_consumer(), True))
    assert events.render(config, REPO) == ["flow"]

    assert _bundle(config, "docs") == {
        "KEEP": "1", "DOCS_EVENTS_TARGET_URL": "", "DOCS_EVENTS_SECRET": "",
    }
    assert _bundle(config, "flow") == {"KEEP": "1"}
    assert events.stored(config) == []


def test_a_receiver_may_name_its_own_service_instead_of_an_entry(config, tmp_path, capsys):
    consumer = _consumer(entry=None, address={"service": "link-in", "port": 8446})
    _register(config, tmp_path, (_docking(_provider()), True), (consumer, True))

    events.render(config, REPO)

    assert _bundle(config, "docs")["DOCS_EVENTS_TARGET_URL"] == (
        "http://papaia-link-in:8446/links/docs-files/events"
    )
    assert "FLOW_EVENT_SECRET_DOCS_FILES" in _bundle(config, "flow")
    assert "cannot reach" not in capsys.readouterr().err
    doc = events.listing(config, REPO)
    assert doc["problems"] == []
    assert doc["deliveries"][0]["url"] == "http://papaia-link-in:8446/links/docs-files/events"


def test_a_receiver_service_out_of_the_providers_reach_is_a_warning(config, tmp_path, capsys):
    consumer = _consumer(entry=None, address={"service": "link-in", "port": 8446})
    _register(config, tmp_path, (_provider(), True), (consumer, True))

    events.render(config, REPO)
    assert "FLOW_EVENT_SECRET_DOCS_FILES" in _bundle(config, "flow")

    doc = events.listing(config, REPO)
    (problem,) = doc["problems"]
    assert "'docs' joins no network of 'flow' its service 'link-in' is on" in problem
    assert _list(config, "--check") == 1
    assert "WARNING: entry 'docs.files' of 'docs':" in capsys.readouterr().err


def test_the_gate_refuses_an_address_that_is_no_own_service(tmp_path):
    consumer = _consumer(entry=None, address={"service": "elsewhere", "port": 8446})
    path = tmp_path / "flow"
    path.mkdir()
    (path / "docker-compose.yml").write_text(yaml.safe_dump(_compose(consumer)),
                                             encoding="utf-8")
    result = compat.evaluate_addon("flow", consumer, _core((1, 23)), addon_path=path)
    assert result.status == compat.STATUS_ERROR
    assert result.axis == compat.EVENTS_AXIS
    assert "'elsewhere' is no service of the add-on's docker-compose.yml" in result.reason
    own = _consumer(entry=None, address={"service": "link-in", "port": 8446})
    assert compat.evaluate_addon("flow", own, _core((1, 23)), addon_path=path).status != (
        compat.STATUS_ERROR
    )


def test_a_receiver_service_that_does_not_exist_is_no_delivery(config, tmp_path, capsys):
    consumer = _consumer(entry=None, address={"service": "nowhere", "port": 8446})
    _register(config, tmp_path, (_provider(), True), (consumer, True))

    events.render(config, REPO)

    assert events.stored(config) == []
    assert "no service 'nowhere'" in capsys.readouterr().err
    # Not silent: events list --check names it (as under kritis, where the receiver's
    # service has no certificate name and so no address).
    (problem,) = events.listing(config, REPO)["problems"]
    assert "no service 'nowhere'" in problem and problem.endswith("no delivery")


def test_a_second_receiver_gets_nothing_and_is_named(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True),
              (_consumer("zeta"), True))

    events.render(config, REPO)

    assert events.stored(config) == [("docs.files", "flow")]
    assert _bundle(config, "zeta") == {"KEEP": "1"}
    err = capsys.readouterr().err
    assert "several add-ons receive events (flow, zeta); only 'flow' gets them" in err


def test_an_add_on_does_not_deliver_to_itself(config, tmp_path):
    both = _provider()
    both["exposes"].append(_entry("docs.in", "docs-in", 8080, with_events=False))
    both["events"]["receive"] = {
        "entry": "docs.in", "path": "/in", "secret_env_prefix": "DOCS_IN_SECRET_",
    }
    _register(config, tmp_path, (both, True))

    events.render(config, REPO)

    assert events.stored(config) == []
    assert _bundle(config, "docs")["DOCS_EVENTS_TARGET_URL"] == ""


def test_without_a_catalog_nothing_changes(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO)
    first = _secret(config)
    env = common.parse_env_file(config / ".env")
    env.pop("OIDC_TOKEN_URL")
    _write_env(config / ".env", env)
    capsys.readouterr()

    assert events.render(config, REPO) == []

    assert "WARNING: event delivery: the platform catalog cannot be built" in (
        capsys.readouterr().err
    )
    assert _secret(config) == first
    assert _bundle(config, "flow")["FLOW_EVENT_SECRET_DOCS_FILES"] == first


def test_an_invalid_secret_file_is_never_passed_on(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO)
    (config / events.secret_ref("docs.files", "flow")).write_text("not-a-secret\n")
    capsys.readouterr()

    events.render(config, REPO)

    err = capsys.readouterr().err
    assert "does not hold a valid secret" in err
    assert _bundle(config, "docs")["DOCS_EVENTS_SECRET"] == ""
    assert "FLOW_EVENT_SECRET_DOCS_FILES" not in _bundle(config, "flow")
    assert "not-a-secret" not in json.dumps(_bundle(config, "docs"))


def test_a_symlinked_secret_is_refused(config, tmp_path):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO)
    path = config / events.secret_ref("docs.files", "flow")
    target = tmp_path / "elsewhere"
    target.write_text(path.read_text())
    path.unlink()
    path.symlink_to(target)

    with pytest.raises(events.EventsError, match="not a secret file"):
        events.read_secret(config, "docs.files", "flow")


def test_a_malformed_declaration_is_left_out_with_a_note(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True),
              (_consumer("bad", secret_env_prefix="lower_"), True))

    events.render(config, REPO)

    assert events.stored(config) == [("docs.files", "flow")]
    assert "addon 'bad':" in capsys.readouterr().err


def test_update_env_keeps_other_lines_and_drops_by_prefix(tmp_path):
    path = tmp_path / ".env"
    path.write_text("# comment\nKEEP=1\nF_OLD=x\nA=old\nA=dup\n", encoding="utf-8")

    assert events.update_env(path, {"A": "new", "F_NEW": "y"}, drop_prefix="F_") is True
    assert path.read_text(encoding="utf-8") == "# comment\nKEEP=1\nA=new\n\nF_NEW=y\n"
    assert events.update_env(path, {"A": "new", "F_NEW": "y"}, drop_prefix="F_") is False


# ── papaia-ctl events list ────────────────────────────────────────────────────


def _list(config_dir: Path, *args: str) -> int:
    return cli.main(["--repo-root", str(REPO), "--config-dir", str(config_dir),
                     "events-list", *args])


def test_the_listing_shows_the_delivery_and_never_the_value(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO)
    secret = _secret(config)
    capsys.readouterr()

    assert _list(config, "--json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["deliveries"] == [{
        "provider": "docs", "entry": "docs.files", "events": ["document.added@1"],
        "consumer": "flow", "url": URL, "secret": "security/events/docs.files/flow/secret",
        "secret_age_days": 0, "previous_not_after": None, "state": "ok",
    }]
    assert doc["problems"] == []

    assert _list(config, "--check") == 0
    out = capsys.readouterr().out
    assert "docs.files (docs) -> flow  [ok]  secret age 0 d" in out
    assert f"target: {URL}" in out
    assert secret not in out


def test_the_check_reports_a_missing_and_a_stale_secret(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    stale = config / "security" / "events" / "old.entry" / "gone"
    stale.mkdir(parents=True)

    assert _list(config, "--check") == 1

    captured = capsys.readouterr()
    assert "docs.files -> flow: secret missing" in captured.err
    assert "old.entry -> gone: secret stale" in captured.err
    assert "[missing]" in captured.out and "[stale]" in captured.out
    # Read only: the listing made nothing.
    assert not (config / events.secret_ref("docs.files", "flow")).exists()
    assert stale.is_dir()


def test_the_listing_without_deliveries(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True))

    assert _list(config, "--check") == 0

    assert "No event deliveries" in capsys.readouterr().out


# ── papaia-ctl events rotate ──────────────────────────────────────────────────

NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)


def test_rotate_gives_the_provider_the_new_and_the_consumer_both(config, tmp_path):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO, now=NOW)
    old = _secret(config)

    delivery, not_after = events.rotate(config, REPO, "docs.files", "flow", overlap_hours=6,
                                        now=NOW)

    new = _secret(config)
    assert new != old and delivery.provider == "docs"
    assert not_after == NOW + timedelta(hours=6)
    assert _bundle(config, "docs")["DOCS_EVENTS_SECRET"] == new
    assert _bundle(config, "flow") == {
        "KEEP": "1",
        "FLOW_EVENT_SECRET_DOCS_FILES": new,
        "FLOW_EVENT_SECRET_DOCS_FILES_PREVIOUS": old,
        "FLOW_EVENT_SECRET_DOCS_FILES_PREVIOUS_NOT_AFTER": "2026-12-13T18:00:00Z",
    }
    folder = config / "security" / "events" / "docs.files" / "flow"
    for name in ("secret", "previous", "previous-not-after"):
        assert stat.S_IMODE(os.stat(folder / name).st_mode) == 0o600


def test_the_old_secret_goes_after_the_window(config, tmp_path):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO, now=NOW)
    events.rotate(config, REPO, "docs.files", "flow", overlap_hours=6, now=NOW)

    events.render(config, REPO, now=NOW + timedelta(hours=5))
    assert "FLOW_EVENT_SECRET_DOCS_FILES_PREVIOUS" in _bundle(config, "flow")

    events.render(config, REPO, now=NOW + timedelta(hours=6))
    assert set(_bundle(config, "flow")) == {"KEEP", "FLOW_EVENT_SECRET_DOCS_FILES"}
    folder = config / "security" / "events" / "docs.files" / "flow"
    assert sorted(path.name for path in folder.iterdir()) == ["secret"]


def test_rotate_is_audited_without_a_value(config, tmp_path):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO, now=NOW)
    old = _secret(config)
    events.rotate(config, REPO, "docs.files", "flow", overlap_hours=6, now=NOW,
                  correlation="1b4e28ba-2fa1-41d2-883f-0016d3cca427")
    events.render(config, REPO, now=NOW + timedelta(hours=7))

    assert _secret_events(config) == [
        "event_secret_created", "event_secret_rotated", "event_secret_previous_removed",
    ]
    rotated = [r for r in _audit(config) if r["event"] == "event_secret_rotated"][0]
    assert rotated["effect"] == "write"
    assert rotated["detail"] == {"provider": "docs", "entry": "docs.files", "consumer": "flow",
                                 "previous_not_after": "2026-12-13T18:00:00Z"}
    text = (config / "audit" / "papaia-ctl.jsonl").read_text(encoding="utf-8")
    assert old not in text and _secret(config) not in text


@pytest.mark.parametrize(
    ("entry", "consumer", "hours", "fragment"),
    [
        ("docs.files", "zeta", 24, "no event delivery docs.files -> zeta"),
        ("docs.other", "flow", 24, "no event delivery docs.other -> flow"),
        ("docs.files", "flow", 0, "the overlap must be 1 to 336 hours"),
        ("docs.files", "flow", 337, "the overlap must be 1 to 336 hours"),
    ],
)
def test_rotate_refuses(config, tmp_path, entry, consumer, hours, fragment):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO, now=NOW)
    before = _secret(config)

    with pytest.raises(events.EventsError, match=fragment):
        events.rotate(config, REPO, entry, consumer, overlap_hours=hours, now=NOW)

    assert _secret(config) == before


def test_rotate_needs_a_secret_to_replace(config, tmp_path):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))

    with pytest.raises(events.EventsError, match="does not exist yet"):
        events.rotate(config, REPO, "docs.files", "flow", now=NOW)


def test_the_cli_names_the_start_order_and_the_listing_the_window(config, tmp_path, capsys):
    _register(config, tmp_path, (_provider(), True), (_consumer(), True))
    events.render(config, REPO)
    capsys.readouterr()

    assert cli.main(["--repo-root", str(REPO), "--config-dir", str(config), "events-rotate",
                     "--entry=docs.files", "--consumer=flow", "--overlap-hours=2"]) == 0
    out = capsys.readouterr().out
    assert "'papaia-ctl addon start flow', then 'papaia-ctl addon start docs'" in out

    assert _list(config, "--json") == 0
    row = json.loads(capsys.readouterr().out)["deliveries"][0]
    assert row["previous_not_after"] is not None and row["state"] == "ok"

    assert cli.main(["--repo-root", str(REPO), "--config-dir", str(config), "events-rotate",
                     "--entry=docs.files", "--consumer=nobody"]) == 2
    assert "no event delivery" in capsys.readouterr().err


# ── one key with every secret (events.receive.secrets_env) ───────────────────


def test_a_secret_with_a_separator_of_the_one_key_is_never_passed_on(config, tmp_path, capsys):
    consumer = _consumer(secrets_env="FLOW_EVENT_SECRETS")
    _register(config, tmp_path, (_provider(), True), (consumer, True))
    events.render(config, REPO)
    path = config / events.secret_ref("docs.files", "flow")
    path.write_text("a" * 20 + ";x:" + "b" * 20 + "=", encoding="ascii")

    events.render(config, REPO)

    assert _bundle(config, "flow")["FLOW_EVENT_SECRETS"] == ""
    assert _bundle(config, "docs")["DOCS_EVENTS_SECRET"] == ""
    err = capsys.readouterr().err
    assert "WARNING: event delivery:" in err and ";x:" not in err
    out = events.format_listing(events.listing(config, REPO))
    assert "[invalid]" in out and ";x:" not in out


def test_one_key_carries_every_secret_and_the_window(config, tmp_path):
    consumer = _consumer(secrets_env="FLOW_EVENT_SECRETS")
    _register(config, tmp_path, (_provider(), True), (consumer, True))
    events.render(config, REPO, now=NOW)
    old = _secret(config)
    assert _bundle(config, "flow")["FLOW_EVENT_SECRETS"] == f"docs-files:{old}"

    events.rotate(config, REPO, "docs.files", "flow", overlap_hours=6, now=NOW)
    new = _secret(config)
    until = int((NOW + timedelta(hours=6)).timestamp())
    assert _bundle(config, "flow")["FLOW_EVENT_SECRETS"] == f"docs-files:{new}:{old}:{until}"

    events.render(config, REPO, now=NOW + timedelta(hours=6))
    assert _bundle(config, "flow")["FLOW_EVENT_SECRETS"] == f"docs-files:{new}"


def test_the_key_is_emptied_without_a_delivery(config, tmp_path):
    consumer = _consumer(secrets_env="FLOW_EVENT_SECRETS")
    _register(config, tmp_path, (_provider(), True), (consumer, True))
    events.render(config, REPO)

    _register(config, tmp_path, (_provider(), False), (consumer, True))
    events.render(config, REPO)
    assert _bundle(config, "flow")["FLOW_EVENT_SECRETS"] == ""

    _register(config, tmp_path, (_provider(), True), (consumer, False))
    events.render(config, REPO)
    assert _bundle(config, "flow")["FLOW_EVENT_SECRETS"] == ""


# ── a core profile as provider (Fidonis/papaia#867) ──────────────────────────────


def _core_catalog(monkeypatch, scheme: str = "https") -> None:
    """The catalog once the ingester's entry is declared: qdrant.ingest of core:rag with
    events, and the receiving entry of Flow."""
    from lib import catalog

    doc = {"services": [
        {"id": "qdrant.ingest", "provider": "core:rag", "events": [
            {"name": n, "version": 1} for n in
            ("document.added", "document.updated", "document.removed")]},
        {"id": "flow.links", "provider": "flow",
         "address": f"{scheme}://link-receiver:8080/api"},
    ]}
    monkeypatch.setattr(catalog, "build", lambda config_dir, repo_root: doc)
    monkeypatch.setattr(events, "_declares_events", lambda repo_root, core: True)


def _rag_env(config_dir: Path) -> dict[str, str]:
    return common.parse_env_file(config_dir / "ai" / "rag" / ".env")


@pytest.mark.usefixtures("rag_on")
def test_the_pinned_rag_profile_sends_the_events_of_the_ingester(config, tmp_path):
    _write_env(config / "ai" / "rag" / ".env", {"QI_API_TOKEN": "x"})
    _register(config, tmp_path, (_consumer(), True))
    active, idle = events.core_sends(config, REPO)
    assert [c.send.entry for c in active] == ["qdrant.ingest"] and idle == []

    assert events.render(config, REPO) == ["core:rag", "flow"]

    env = _rag_env(config)
    secret = (config / events.secret_ref("qdrant.ingest", "flow")).read_text(encoding="ascii")
    assert env["QI_API_TOKEN"] == "x" and env["QI_EVENTS_SECRET"] == secret
    assert env["QI_EVENTS_TARGET_URL"].endswith("/links/qdrant-ingest/events")
    assert env["QI_EVENTS_SOURCE"] == "urn:papaia:addon:qdrant-ingest"


def test_without_the_profile_rag_the_env_file_of_the_ingester_stays(config, tmp_path):
    _write_env(config / "ai" / "rag" / ".env", {"QI_API_TOKEN": "x"})
    before = (config / "ai" / "rag" / ".env").read_bytes()
    _register(config, tmp_path, (_consumer(), True))
    active, idle = events.core_sends(config, REPO)
    assert active == [] and [c.send.entry for c in idle] == ["qdrant.ingest"]
    assert events.render(config, REPO) == []
    assert (config / "ai" / "rag" / ".env").read_bytes() == before


@pytest.mark.usefixtures("rag_on")
def test_without_a_receiver_the_env_file_of_the_ingester_gets_no_key(config, capsys):
    _write_env(config / "ai" / "rag" / ".env", {"QI_API_TOKEN": "x"})
    before = (config / "ai" / "rag" / ".env").read_bytes()

    assert events.render(config, REPO) == []

    assert (config / "ai" / "rag" / ".env").read_bytes() == before
    assert "NOTE" not in capsys.readouterr().err


@pytest.mark.usefixtures("rag_on")
def test_a_receiver_that_goes_away_empties_the_ingesters_keys(config, tmp_path, monkeypatch):
    _register(config, tmp_path, (_consumer(), True))
    _core_catalog(monkeypatch)
    events.render(config, REPO)
    _register(config, tmp_path, (_consumer(), False))

    assert "core:rag" in events.render(config, REPO)

    assert set(_rag_env(config).values()) == {""}


@pytest.mark.usefixtures("rag_on")
def test_the_ingester_gets_address_secret_source_and_ca(config, tmp_path, monkeypatch, capsys):
    _write_env(config / "ai" / "rag" / ".env", {"QI_API_TOKEN": "x"})
    _register(config, tmp_path, (_consumer(), True))
    _core_catalog(monkeypatch)

    assert events.render(config, REPO, operation="start") == ["core:rag", "flow"]

    secret = (config / events.secret_ref("qdrant.ingest", "flow")).read_text(encoding="ascii")
    assert len(base64.b64decode(secret)) == 32
    assert _rag_env(config) == {
        "QI_API_TOKEN": "x",
        "QI_EVENTS_TARGET_URL": "https://link-receiver:8080/links/qdrant-ingest/events",
        "QI_EVENTS_SECRET": secret,
        "QI_EVENTS_SOURCE": "urn:papaia:addon:qdrant-ingest",
        "QI_EVENTS_CA_FILE": "/certs/trust/ca-bundle.pem",
    }
    assert _bundle(config, "flow") == {"KEEP": "1", "FLOW_EVENT_SECRET_QDRANT_INGEST": secret}
    err = capsys.readouterr().err
    assert "'core:rag' changed" in err and "('papaia-ctl start')" in err
    assert secret not in err


@pytest.mark.usefixtures("rag_on")
def test_the_source_is_the_link_the_receiver_derives_from_the_entry(
    config, tmp_path, monkeypatch
):
    """Flow's receiver derives the link `qdrant-ingest` from the entry and refuses a
    structured CloudEvent with another source (`wrong_source`, CORE-P09): the source is
    `urn:papaia:addon:<entry slug>`, the slug of the receiver's path."""
    _register(config, tmp_path, (_consumer(), True))
    _core_catalog(monkeypatch)
    events.render(config, REPO)
    env = _rag_env(config)
    slug = env["QI_EVENTS_TARGET_URL"].rsplit("/links/", 1)[1].split("/")[0]
    assert env["QI_EVENTS_SOURCE"] == f"urn:papaia:addon:{slug}" == events.event_source(
        "qdrant.ingest"
    )


@pytest.mark.usefixtures("rag_on")
def test_an_http_receiver_gets_no_ca_file(config, tmp_path, monkeypatch):
    _register(config, tmp_path, (_consumer(), True))
    _core_catalog(monkeypatch, scheme="http")
    events.render(config, REPO)
    assert _rag_env(config)["QI_EVENTS_CA_FILE"] == ""


@pytest.mark.usefixtures("rag_on")
def test_switching_the_profile_off_empties_the_ingesters_keys(config, tmp_path, monkeypatch):
    _register(config, tmp_path, (_consumer(), True))
    _core_catalog(monkeypatch)
    events.render(config, REPO)
    _write_env(config / ".env", {**ROOT_ENV, "COMPOSE_PROFILES": "litellm"})

    events.render(config, REPO)

    assert set(_rag_env(config).values()) == {""}
    assert not events.stored(config)
    assert "FLOW_EVENT_SECRET_QDRANT_INGEST" not in _bundle(config, "flow")
