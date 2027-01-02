"""The consent of a person for a delegation against a throwaway Keycloak of the pinned version.

Same throwaway Keycloak as tests/test_realm_sync_live.py (PAPAIA_TEST_KEYCLOAK_URL,
PAPAIA_TEST_KEYCLOAK_ADMIN_PASSWORD); without both the tests are skipped. They replace the
realm `papaia` of that Keycloak, so never point them at an installation.

An add-on that declares `delegation_consent` is planned and applied; a browser then signs a
synthetic person in at the client that holds its delegations.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import html
import json
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request

import pytest

from lib import delegation_consent as consent
from lib import realm_hardening as rh
from lib import realm_sync as rs
from tests.test_client_addresses import ENGINE, HOST, HOSTS
from tests.test_client_addresses import _flow as _with_addresses
from tests.test_delegation_consent import HOLDER, SCOPE, TEXTS, TITLE
from tests.test_realm_hardening_live import _NoRedirect, _s256
from tests.test_realm_sync import DELEGATION, REGISTER
from tests.test_realm_sync_live import (  # noqa: F401
    PASSWORD,
    URL,
    _admin,
    _client,
    _put_client,
    pytestmark,
)

PERSON = "consent-person"
CALLBACK = f"{HOST}/engine/test-run/callback"
# What a browser of a person sends by itself; no request names a language besides it.
LANGUAGE = {"de": "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7", "en": "en-US,en;q=0.9"}


@pytest.fixture(scope="module")
def realm():
    try:
        _admin("DELETE", "/papaia")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    # A realm as Keycloak makes it: the languages of its pages are the work of the sync.
    _admin("POST", "", {"realm": "papaia", "enabled": True})
    password = secrets.token_urlsafe(18)
    _admin("POST", "/papaia/users", {
        "username": PERSON, "enabled": True, "email": f"{PERSON}@example.org",
        "emailVerified": True, "firstName": "Consent", "lastName": "Person",
        "credentials": [{"type": "password", "value": password, "temporary": False}],
    })
    token = rs.sync_token(URL, None, PASSWORD, secrets.token_hex(24))
    return rs.AdminApi(URL, None, token), password


def _plan(*, asking: bool) -> rs.Plan:
    module = _with_addresses([ENGINE])
    module.exposes = [dict(module.exposes[0], delegation=DELEGATION), *module.exposes[1:]]
    module.delegation_consent = TEXTS if asking else None
    module.title = TITLE
    plan = rs.build_plan(REGISTER, [module], [])
    plan.hardening = rh.with_declared(rh.load(HOSTS), plan.client_addresses)
    return plan


def _read(page: str) -> str:
    """What a person reads on it, on one line."""
    body = re.sub(r"(?s)<(script|style)\b.*?</\1>", " ", page[page.index("<body"):])
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", body)).split())


class _Browser:
    """One browser: its language, its cookies, and the forms it is shown."""

    def __init__(self, password: str, language: str = LANGUAGE["de"]) -> None:
        self.password, self.cookies, self.language = password, {}, language
        self.opener = urllib.request.build_opener(_NoRedirect)

    def _load(self, url: str, form: dict | None = None) -> tuple[str, str]:
        """(the page, "") or ("", the address the browser is sent to)."""
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        request = urllib.request.Request(urllib.parse.urljoin(URL, url), data=data)
        request.add_header("Accept-Language", self.language)
        request.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in self.cookies.items()))
        try:
            answer = self.opener.open(request, timeout=10)
        except urllib.error.HTTPError as exc:
            answer = exc
        with answer:
            for cookie in answer.headers.get_all("Set-Cookie") or []:
                name, value = cookie.split(";", 1)[0].split("=", 1)
                self.cookies[name] = value
            return answer.read().decode(), answer.headers.get("Location") or ""

    def grant(
        self,
        prompt: str,
        *,
        yes: bool = True,
        scope: str = SCOPE,
        challenge: str = "",
    ) -> tuple[list[str], str]:
        """What she was asked for, page by page, and the address at the end."""
        query = {
            "client_id": HOLDER, "redirect_uri": CALLBACK, "response_type": "code",
            "scope": f"openid offline_access {scope}".strip(), "prompt": prompt,
            "max_age": "300", "code_challenge": challenge or _s256(),
            "code_challenge_method": "S256",
        }
        page, to = self._load(
            f"{URL}/realms/papaia/protocol/openid-connect/auth?{urllib.parse.urlencode(query)}"
        )
        asked: list[str] = []
        for _ in range(8):
            if to.startswith(CALLBACK):
                return asked, to
            if to:
                page, to = self._load(to)
                continue
            action = html.unescape(re.search(r'<form[^>]*action="([^"]+)"', page)[1])
            if 'name="password"' in page:
                asked.append("password")
                form = {"username": PERSON, "password": self.password}
            else:
                assert 'name="accept"' in page
                asked.append(_read(page))
                form = {"accept": "Yes"} if yes else {"cancel": "No"}
            page, to = self._load(action, form)
        raise AssertionError("no end of pages")


def test_the_person_is_asked_each_time_with_the_sentence_of_the_addon(realm):
    api, password = realm
    plan = _plan(asking=True)
    assert rs.reconcile(api.call, plan, apply=True)
    assert rs.reconcile(api.call, plan, apply=True) == []
    browser = _Browser(password)

    (first, page), to = browser.grant("login consent", yes=False)
    assert first == "password" and TEXTS["de"] in page
    assert "error=access_denied" in to and "code=" not in to

    for language in ("de", "en"):
        (first, page), to = _Browser(password, LANGUAGE[language]).grant("login consent")
        assert first == "password" and TEXTS[language] in page, language
        assert TITLE[language] in page and HOLDER not in page, language
        assert "code=" in to and "error" not in to

    # Once she agreed, `prompt=login` alone asks for the password only.
    asked, to = browser.grant("login")
    assert asked == ["password"] and "code=" in to


def test_a_realm_that_was_not_set_up_refuses_the_scope_before_any_sign_in(realm):
    """How an add-on tells, without a person, that nobody would be asked."""
    api, password = realm
    rs.reconcile(api.call, _plan(asking=False), apply=True)
    asked, to = _Browser(password).grant("none")
    assert asked == [] and "error=invalid_scope" in to
    rs.reconcile(api.call, _plan(asking=True), apply=True)
    asked, to = _Browser(password).grant("none")
    assert asked == [] and "error=login_required" in to


def test_the_switch_set_by_hand_survives_a_sync_without_the_key(realm):
    api, password = realm
    plan = _plan(asking=False)
    rs.reconcile(api.call, plan, apply=True)
    _put_client(_client(HOLDER), consentRequired=True)
    assert rs.reconcile(api.call, plan, apply=True) == []
    assert _client(HOLDER)["consentRequired"] is True
    asked, to = _Browser(password).grant("login consent", scope="")
    assert len(asked) == 2 and TEXTS["de"] not in asked[1] and "code=" in to
    assert consent.text_key(SCOPE) not in (api.call("GET", "/localization/de") or {})


def _token(**form: str) -> tuple[int, dict]:
    """An answer of the token endpoint to the holder."""
    client = _client(HOLDER)
    secret = _admin("GET", f"/papaia/clients/{client['id']}/client-secret")["value"]
    data = urllib.parse.urlencode({"client_id": HOLDER, "client_secret": secret, **form}).encode()
    try:
        answer = urllib.request.urlopen(
            f"{URL}/realms/papaia/protocol/openid-connect/token", data=data, timeout=10
        )
    except urllib.error.HTTPError as exc:
        answer = exc
    with answer:
        return answer.status, json.loads(answer.read())


def _delegation(browser: _Browser, prompt: str, scope: str) -> dict:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    _, to = browser.grant(prompt, scope=scope, challenge=challenge)
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(to).query)["code"][0]
    status, tokens = _token(
        grant_type="authorization_code", code=code, redirect_uri=CALLBACK, code_verifier=verifier
    )
    assert status == 200, tokens
    return tokens


def test_what_becomes_of_a_delegation_from_before_the_question(realm):
    """An add-on that already holds delegations declares the sentence with an update."""
    api, password = realm
    user = _admin("GET", f"/papaia/users?username={PERSON}&exact=true")[0]["id"]
    with contextlib.suppress(urllib.error.HTTPError):
        _admin("DELETE", f"/papaia/users/{user}/consents/{HOLDER}")
    before = _plan(asking=False)
    rs.reconcile(api.call, before, apply=True)
    _put_client(_client(HOLDER), consentRequired=False)
    held = _delegation(_Browser(password), "login", "")
    status, held = _token(grant_type="refresh_token", refresh_token=held["refresh_token"])
    assert status == 200, held

    rs.reconcile(api.call, _plan(asking=True), apply=True)
    status, said = _token(grant_type="refresh_token", refresh_token=held["refresh_token"])
    # Keycloak 26.7.0 wants the stored consent at each renewal, and there is none. Add-ons tell
    # this end from a fault of the setup by the sentence, so a new wording has to show here.
    assert (status, said["error"]) == (400, "invalid_scope"), said
    assert said["error_description"] == "Client no longer has requested consent from user"

    # A new one, with the question, is renewed as ever.
    new = _delegation(_Browser(password), "login consent", SCOPE)
    assert SCOPE in new["scope"].split()
    for _ in range(2):
        status, new = _token(grant_type="refresh_token", refresh_token=new["refresh_token"])
        assert status == 200, new
    # The person takes her consent back at the identity provider: it ends.
    _admin("DELETE", f"/papaia/users/{user}/consents/{HOLDER}")
    status, said = _token(grant_type="refresh_token", refresh_token=new["refresh_token"])
    assert (status, said["error"]) == (400, "invalid_grant")


def test_the_page_says_the_other_scopes_in_plain_words_below_the_sentence(realm):
    api, password = realm
    rs.reconcile(api.call, _plan(asking=True), apply=True)
    for language in ("de", "en"):
        (_, page), _ = _Browser(password, LANGUAGE[language]).grant("login consent")
        words = consent.SCOPE_TEXTS[language]
        scopes = ("offlineAccess", "email", "profile", "roles")
        lines = [TEXTS[language], *(words[f"{scope}ScopeConsentText"] for scope in scopes)]
        assert " ".join(lines) in " ".join(page.split()), language
