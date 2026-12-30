"""The names the core adds to the kit's register until the kit lists them
(lib/names_supplement.py): what the file may hold, that every reader sees it, and that it
goes with the kit release that carries the names."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

from lib import client_bounds, exposes, kit_names
from lib import name_layers as nl
from lib import names_supplement as ns
from lib import realm_sync as rs

REPO = Path(__file__).resolve().parents[2]
DOCUMENT = json.loads(ns.PATH.read_text(encoding="utf-8"))
SNAPSHOT = json.loads(rs.REGISTER_PATH.read_text(encoding="utf-8"))
AUDIENCE = "papaia-messenger-me"
SCOPE = "aud-papaia-messenger-me"
ROLE = {"name": "messenger-x", "kind": "role", "owner": ns.OWNER}
GONE = (
    "the vendored kit release lists the names of papaia-messenger: remove "
    "lib/names_supplement.json, lib/names_supplement.py and its callers"
)


def _with(**changes) -> dict:
    return {**copy.deepcopy(DOCUMENT), **changes}


def _entries(*extra: dict) -> dict:
    return _with(entries=[*DOCUMENT["entries"], *extra])


def test_the_supplement_goes_with_the_kit_release_that_lists_the_names():
    assert not ns.superseded(SNAPSHOT), GONE
    schema = json.loads((exposes.SCHEMA_DIR / exposes.EXPOSES_SCHEMA).read_text("utf-8"))
    assert not set(ns.SUPPLEMENT.purposes) & set(schema["$defs"]["DelegationPurpose"]["enum"]), GONE
    assert not ns.ROLE_MODULES & nl.ROLE_MODULES, GONE
    # A newer kit without the names is looked at again, not taken over in silence.
    assert ns.SUPPLEMENT.kit == SNAPSHOT["source"]["version"]


@pytest.mark.skipif(sys.version_info < (3, 12), reason="papaia-kit needs Python 3.12")
def test_the_vendored_kit_does_not_list_the_names_and_would_build_the_same_scope():
    from papaia_kit import names

    for entry in ns.SUPPLEMENT.entries:
        assert names.lookup(entry["name"], entry["kind"]) is None, GONE
    for row in ns.SUPPLEMENT.scopes:
        assert names.exchange_scope(row["audience"]) == row["scope"]


@pytest.mark.parametrize(
    "document",
    [
        _with(owner="papaia-studio"),
        _with(role_module="flow"),
        _with(format="papaia.names-supplement/2"),
        _with(more=1),
        _with(delegation_purposes=["flow.run"]),
        _with(exchange_scopes=[]),
        _with(exchange_scopes=[{"audience": AUDIENCE, "scope": "aud-flow"}]),
        _entries({"name": "aud-flow", "kind": "scope", "owner": ns.OWNER}),
        _entries({"name": "aud-papaia-messenger-x", "kind": "scope", "owner": ns.OWNER}),
        _entries({"name": "papaia-messenger-x", "kind": "client", "owner": "papaia-flow"}),
        _entries({"name": "papaia-other", "kind": "client", "owner": ns.OWNER}),
        _entries({"name": "papaia-messenger", "kind": "client", "owner": ns.OWNER}),
        _entries({"name": "flow-admin", "kind": "role", "owner": ns.OWNER}),
        _entries({"name": "papaia-admin", "kind": "role", "owner": ns.OWNER}),
        _entries({"name": "svc-flow-control", "kind": "service-account", "owner": ns.OWNER}),
        _entries({"name": "mcp-messenger", "kind": "audience", "owner": ns.OWNER}),
        _entries({"name": "papaia-messenger-net", "kind": "network", "owner": ns.OWNER}),
        _entries({**ROLE, "token_exchange": True}),
        _entries({**ROLE, "modules": ["acme"]}),
        _entries(DOCUMENT["entries"][0]),
    ],
)
def test_the_file_names_nothing_but_names_of_its_one_add_on(document):
    with pytest.raises(ns.InvalidSupplement):
        ns.parse(document)


def test_the_supplement_only_adds():
    extended = ns.extend(SNAPSHOT)
    count = len(SNAPSHOT["entries"])
    assert extended["entries"][:count] == SNAPSHOT["entries"]
    assert extended["entries"][count:] == DOCUMENT["entries"]
    assert (extended["builtin"], extended["removed"]) == (SNAPSHOT["builtin"], SNAPSHOT["removed"])
    assert SNAPSHOT == json.loads(rs.REGISTER_PATH.read_text(encoding="utf-8"))


def _supplement_with_scope(scope: str) -> ns.Supplement:
    """A supplement that agrees with itself on `scope` for its audience."""
    entries = [{**e, "name": scope} if e["kind"] == "scope" else e for e in DOCUMENT["entries"]]
    rows = [{"audience": AUDIENCE, "scope": scope}]
    return ns.parse(_with(entries=entries, exchange_scopes=rows))


@pytest.mark.parametrize("scope", ["aud-other", "aud-papaia-messenger-ui", "messenger-scope"])
def test_a_scope_that_is_not_the_one_of_its_audience_is_refused(monkeypatch, scope):
    """The form comes from the snapshot of the kit, not from the file."""
    monkeypatch.setattr(ns, "SUPPLEMENT", _supplement_with_scope(scope))
    with pytest.raises(ns.InvalidSupplement, match="is not the exchange scope"):
        ns.extend(SNAPSHOT)


def test_a_scope_of_the_kit_cannot_be_taken(monkeypatch):
    """`aud-flow` is a name of the snapshot, so the snapshot counts alone."""
    monkeypatch.setattr(ns, "SUPPLEMENT", _supplement_with_scope("aud-flow"))
    assert ns.extend(SNAPSHOT) == SNAPSHOT


def test_a_register_without_exchange_scopes_is_not_extended():
    with pytest.raises(ns.InvalidSupplement):
        ns.extend({k: v for k, v in SNAPSHOT.items() if k != "exchange_scopes"})


@pytest.mark.parametrize(
    ("section", "row"),
    [
        ("entries", {"name": "messenger-admin", "kind": "role", "owner": "papaia-studio"}),
        ("entries", {"name": "messenger-other", "kind": "role", "owner": ns.OWNER}),
        ("removed", {"name": "papaia-messenger-gate", "successor": "messenger-gate"}),
        ("builtin", {"name": "papaia-messenger-ui", "kind": "client"}),
    ],
)
def test_a_register_that_knows_the_names_counts_alone(section, row):
    register = {**SNAPSHOT, section: [*SNAPSHOT[section], row]}
    assert ns.extend(register) == register


def test_every_reader_of_the_register_sees_the_names():
    register = rs.load_register()
    assert register.clients["papaia-messenger-gate"].token_exchange
    assert not register.clients["papaia-messenger-ui"].token_exchange
    assert register.audience(AUDIENCE).owner == ns.OWNER
    assert register.service_accounts["svc-messenger-connect"].declarers == (ns.OWNER,)
    assert register.exchange_scope(AUDIENCE) == kit_names.exchange_scope(AUDIENCE) == SCOPE
    platform = nl.platform()
    assert all(platform.lists(e["name"], e["kind"]) for e in DOCUMENT["entries"])
    assert {"messenger", ns.OWNER} <= platform.modules
    known = client_bounds.bounds(REPO)
    assert {"messenger", ns.OWNER} <= known.modules
    assert "papaia-messenger-gate" in known.register.clients


def test_the_purposes_are_those_of_the_holder_in_the_realm_sync():
    own = {p for p in rs.PURPOSES if p.startswith("messenger.")}
    assert own == set(ns.SUPPLEMENT.purposes)
    assert rs.HOLDERS[ns.ROLE_MODULE] == (ns.OWNER, "papaia-messenger-gate")


def _section(purpose: str) -> list[dict]:
    text = {"de": "Bereich", "en": "Area"}
    return [{
        "id": "messenger.me", "kind": "me", "title": text, "description": text,
        "address": {"service": "messenger-core", "port": 8080, "path": "/api/v2/me"},
        "audience": AUDIENCE, "identity": ["person"],
        "delegation": {"purposes": [purpose], "max_idle_days": 30, "max_age_days": 180},
    }]


def test_the_schema_takes_the_purpose_and_no_other_new_one():
    exposes.check(_section("messenger.start"), "papaia-messenger")
    exposes.check(_section("flow.run"), "papaia-flow")
    for purpose in ("messenger.read", "studio.run"):
        with pytest.raises(exposes.ExposesError, match="purposes"):
            exposes.check(_section(purpose), "papaia-messenger")


@pytest.mark.parametrize("module", ["acme", "papaia-flow", "papaia-messenger-extra"])
def test_no_other_module_takes_a_name_of_the_supplement(module):
    for declared in (
        {"id": "x.ui", "kind": "ui", "roles": [{"name": "messenger-admin"}]},
        {"id": "x.me", "kind": "me", "identity": ["person"], "audience": AUDIENCE},
    ):
        register = rs.load_register()
        if "audience" in declared:
            assert rs.audience_claim_refusal(register, module, AUDIENCE, {ns.OWNER})
        else:
            with pytest.raises(rs.RealmSyncError, match="belongs to papaia-messenger"):
                rs.build_plan(register, [rs.Module(module, [declared], {})], [])


def test_an_unknown_name_of_the_platform_is_still_refused():
    module = rs.Module(
        "papaia-other", [{"id": "o.ui", "kind": "ui", "roles": [{"name": "other-user"}]}], {}
    )
    with pytest.raises(rs.RealmSyncError, match="not a registered role"):
        rs.build_plan(rs.load_register(), [module], [])
    platform = nl.platform()
    for namespace in ("papaia-other", "papaia-messenger", "messenger", "messenger-acme"):
        assert nl.namespace_failure(namespace, platform)
    with pytest.raises(kit_names.UnknownAudience):
        kit_names.exchange_scope("papaia-messenger-other")
