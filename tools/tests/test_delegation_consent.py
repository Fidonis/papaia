"""The question a person answers when she gives an add-on a delegation: the manifest key
`delegation_consent` (generation 35).

The realm sync switches "Consent required" on at the client that holds the add-on's
delegations, gives it the optional scope `<module>:delegation.consent` and keeps the add-on's
sentence among the messages of the realm. `test_delegation_consent_live.py` shows that
Keycloak asks with it.
"""

from __future__ import annotations

import pytest

from lib import compat
from lib import delegation_consent as consent
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_realm_sync import DELEGATION, _flow, _plan, _run, _studio

SCOPE, HOLDER = "flow:delegation.consent", "flow-engine"
TEXTS = {
    "de": "Abläufe laufen in Ihrem Namen weiter, wenn Sie nicht da sind.",
    "en": "Workflows go on in your name while you're away.",
}
KEY = "papaia.delegation.flow"


def _asking(texts: object = None, **extra) -> rs.Module:
    module = _flow(**{"delegation": DELEGATION, **extra})
    module.delegation_consent = TEXTS if texts is None else texts
    return module


def _names(realm: FakeRealm) -> set[str]:
    return {s["name"] for s in realm.call("GET", "/client-scopes")}


def _has(realm: FakeRealm, client_id: str) -> bool:
    return any(SCOPE in realm.scope_names(client_id, kind) for kind in ("default", "optional"))


def test_the_holder_asks_with_the_sentence_and_no_other_client_has_the_scope():
    realm = FakeRealm()
    _run(realm, _plan([_asking(), _studio()]))
    assert realm.by_client_id(HOLDER)["consentRequired"] is True
    scope = realm.scope_by_name(SCOPE)
    assert scope["attributes"]["display.on.consent.screen"] == "true"
    assert scope["attributes"]["consent.screen.text"] == f"${{{KEY}}}"
    # The add-on reads in the token answer that its client is set up to ask.
    assert scope["attributes"]["include.in.token.scope"] == "true"
    assert not scope.get("protocolMappers")
    assert SCOPE in realm.scope_names(HOLDER, "optional")
    assert SCOPE not in realm.scope_names(HOLDER, "default")
    for client in realm.clients.values():
        if client["clientId"] != HOLDER:
            assert not _has(realm, client["clientId"]), client["clientId"]
            assert client.get("consentRequired") is not True, client["clientId"]
    # Keycloak reads two quotes as one.
    assert realm.texts["de"][KEY] == TEXTS["de"]
    assert realm.texts["en"][KEY] == TEXTS["en"].replace("'", "''")


def test_a_second_sync_changes_nothing():
    realm = FakeRealm()
    _run(realm, _plan([_asking()]))
    assert _run(realm, _plan([_asking()])) == []


def test_without_the_key_nothing_is_asked_and_a_switch_set_by_hand_stays():
    realm = FakeRealm()
    plan = _plan([_flow(delegation=DELEGATION)])
    _run(realm, plan)
    assert realm.by_client_id(HOLDER).get("consentRequired") is not True
    assert SCOPE not in _names(realm)
    realm.by_client_id(HOLDER)["consentRequired"] = True
    assert _run(realm, plan) == []
    assert realm.by_client_id(HOLDER)["consentRequired"] is True


def test_what_was_changed_by_hand_comes_back():
    realm = FakeRealm()
    _run(realm, _plan([_asking()]))
    realm.by_client_id(HOLDER)["consentRequired"] = False
    realm.texts["de"][KEY] = "Alles wie immer."
    realm.scope_by_name(SCOPE)["attributes"]["display.on.consent.screen"] = "false"
    _run(realm, _plan([_asking()]))
    assert realm.by_client_id(HOLDER)["consentRequired"] is True
    assert realm.texts["de"][KEY] == TEXTS["de"]
    assert realm.scope_by_name(SCOPE)["attributes"]["display.on.consent.screen"] == "true"


def test_scope_and_sentence_go_with_the_declaration_and_the_switch_stays():
    realm = FakeRealm()
    _run(realm, _plan([_asking()]))
    realm.texts["de"]["loginTitle"] = "text of the operator"
    _run(realm, _plan([_flow(delegation=DELEGATION)]))
    assert SCOPE not in _names(realm) and not _has(realm, HOLDER)
    assert realm.texts == {"de": {"loginTitle": "text of the operator"}, "en": {}}
    assert realm.by_client_id(HOLDER)["consentRequired"] is True


NAME_KEY, TITLE = "papaia.client.flow", {"de": "Abläufe", "en": "Anna's workflows"}


def _titled(title: object = None) -> rs.Module:
    module = _asking()
    module.title = TITLE if title is None else title
    return module


def test_the_page_names_the_client_as_a_person_calls_the_addon():
    realm = FakeRealm()
    _run(realm, _plan([_titled(), _studio()]))
    assert realm.by_client_id(HOLDER)["name"] == f"${{{NAME_KEY}}}"
    assert realm.texts["de"][NAME_KEY] == TITLE["de"]
    assert realm.texts["en"][NAME_KEY] == TITLE["en"].replace("'", "''")
    others = [c for c in realm.clients.values() if c["clientId"] != HOLDER]
    assert not any(consent.is_name_reference(c.get("name")) for c in others)
    assert _run(realm, _plan([_titled(), _studio()])) == []


def test_an_existing_client_gets_the_name_and_an_operators_name_stays():
    realm = FakeRealm()
    _run(realm, _plan([_asking()]))
    assert not realm.by_client_id(HOLDER).get("name")
    _run(realm, _plan([_titled()]))
    assert realm.by_client_id(HOLDER)["name"] == f"${{{NAME_KEY}}}"
    realm.by_client_id(HOLDER)["name"] = "Our workflows"
    assert _run(realm, _plan([_titled()])) == []
    _run(realm, _plan([_flow(delegation=DELEGATION)]))
    assert realm.by_client_id(HOLDER)["name"] == "Our workflows"


def test_the_name_goes_with_the_declaration():
    realm = FakeRealm()
    _run(realm, _plan([_titled()]))
    _run(realm, _plan([_flow(delegation=DELEGATION)]))
    # No reference to a text that is gone: the page would show it as it is.
    assert realm.by_client_id(HOLDER)["name"] == ""
    assert realm.texts == {"de": {}, "en": {}}


@pytest.mark.parametrize(
    "title",
    ["Flow", {"de": "Abläufe"}, {**TITLE, "en": " "}, {**TITLE, "en": "x" * 61},
     {**TITLE, "en": "<b>Flow</b>"}, {**TITLE, "en": "{0}"}],
)
def test_a_title_that_cannot_be_shown_leaves_the_client_id(title):
    realm = FakeRealm()
    _run(realm, _plan([_titled(title)]))
    assert not realm.by_client_id(HOLDER).get("name")
    assert NAME_KEY not in realm.texts["de"]


def test_another_client_loses_the_scope():
    realm = FakeRealm()
    _run(realm, _plan([_asking(), _studio()]))
    scope_id = realm.scope_by_name(SCOPE)["id"]
    foreign = realm.by_client_id("admin-cli")["id"]
    realm.call("PUT", f"/clients/{foreign}/optional-client-scopes/{scope_id}")
    realm.default_optional.append(scope_id)
    _run(realm, _plan([_asking(), _studio()]))
    assert not _has(realm, "admin-cli") and scope_id not in realm.default_optional


def test_an_addon_without_a_delegation_asks_nobody():
    module = _flow()
    module.delegation_consent = TEXTS
    realm = FakeRealm()
    with pytest.raises(rs.RealmSyncError, match="declares no delegation"):
        _run(realm, _plan([module]))
    assert realm.writes == []


REFUSED = [
    "text",
    {"de": TEXTS["de"]},
    {**TEXTS, "fr": "Une phrase de plus."},
    {**TEXTS, "de": "kurz"},
    {**TEXTS, "de": "x" * 201},
    {**TEXTS, "de": " mit Rand am Anfang"},
    {**TEXTS, "de": "Zwei\nZeilen im Text"},
    {**TEXTS, "de": "Klicken Sie <b>hier</b> bitte"},
    {**TEXTS, "de": "Mehr unter https://example.org"},
    {**TEXTS, "de": "Platzhalter {0} im Text"},
    {**TEXTS, "de": "von rechts ‮ nach links"},
    {**TEXTS, "de": 5},
]


@pytest.mark.parametrize("texts", REFUSED, ids=range(len(REFUSED)))
def test_a_text_that_is_no_plain_sentence_is_refused(texts):
    with pytest.raises(rs.RealmSyncError, match="delegation_consent"):
        _plan([_asking(texts)])


def _manifest(**extra) -> dict:
    return {
        "name": "papaia-flow",
        "exposes": [{"id": "flow.ui", "kind": "ui", "delegation": DELEGATION}],
        consent.KEY: TEXTS,
        **extra,
    }


def test_the_manifest_is_checked_before_the_installation():
    consent.check_manifest(_manifest(), "papaia-flow")
    consent.check_manifest({"name": "papaia-flow"}, "papaia-flow")
    with pytest.raises(consent.DelegationConsentError, match="declares a delegation"):
        consent.check_manifest(_manifest(exposes=[{"id": "flow.ui", "kind": "ui"}]), "papaia-flow")
    with pytest.raises(consent.DelegationConsentError, match="delegation_consent.de"):
        consent.check_manifest(_manifest(**{consent.KEY: {"en": TEXTS["en"]}}), "papaia-flow")


def test_the_key_needs_generation_35():
    assert ("delegation_consent", 35) in compat.manifest_generation_features(
        {consent.KEY: TEXTS}
    )


OFFLINE = "offlineAccessScopeConsentText"
WORDS = {k for texts in consent.SCOPE_TEXTS.values() for k in texts}


def _places(realm: FakeRealm) -> dict[str, str | None]:
    names = (SCOPE, *consent.SCOPE_ORDER)
    return {n: realm.scope_by_name(n)["attributes"].get(consent.ORDER) for n in names}


def test_the_other_lines_have_plain_words_and_a_place_below_the_sentence():
    realm = FakeRealm()
    _run(realm, _plan([_asking()]))
    for language in consent.LANGUAGES:
        assert consent.SCOPE_TEXTS[language].items() <= realm.texts[language].items()
    assert list(_places(realm).values()) == ["1", "2", "3", "4", "5"]
    assert _run(realm, _plan([_asking()])) == []


def test_the_words_and_places_of_an_operator_stay():
    realm = FakeRealm()
    realm.texts["de"] = {OFFLINE: "Auch nachts."}
    realm.scope_by_name("email")["attributes"][consent.ORDER] = "9"
    _run(realm, _plan([_asking()]))
    assert realm.texts["de"][OFFLINE] == "Auch nachts."
    assert realm.texts["en"][OFFLINE] == consent.SCOPE_TEXTS["en"][OFFLINE]
    assert _places(realm)["email"] == "9"
    realm.texts["en"][OFFLINE] = "At night, too."
    assert _run(realm, _plan([_asking()])) == []
    _run(realm, _plan([_flow(delegation=DELEGATION)]))
    assert realm.texts == {"de": {OFFLINE: "Auch nachts."}, "en": {OFFLINE: "At night, too."}}


def test_without_an_addon_that_asks_no_text_of_keycloak_is_touched():
    realm = FakeRealm()
    _run(realm, _plan([_flow(delegation=DELEGATION)]))
    assert not WORDS & {k for texts in realm.texts.values() for k in texts}
    assert not any(
        realm.scope_by_name(n)["attributes"].get(consent.ORDER) for n in consent.SCOPE_ORDER
    )
