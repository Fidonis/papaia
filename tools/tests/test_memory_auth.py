"""Who papaia-memory believes (src/infra/memory/papaia_memory/auth.py)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src" / "infra" / "memory"))

from memory_tokens import ISSUER, Realm, b64  # noqa: E402
from papaia_memory.auth import (  # noqa: E402
    GRACE_SECONDS,
    Forbidden,
    KeySet,
    Tokens,
    Unauthenticated,
)

GATEWAY = "g" * 43
NOW = 1_800_000_000


@pytest.fixture(scope="module")
def realm(tmp_path_factory) -> Realm:
    return Realm(tmp_path_factory.mktemp("realm"))


class Clock:
    now = float(NOW)

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def tokens(realm, clock) -> Tokens:
    return Tokens(ISSUER, KeySet(lambda: realm.jwks), GATEWAY, clock)


def test_the_two_callers_are_told_apart(realm, tokens):
    person = tokens.me("Bearer " + realm.token(now=NOW))
    assert (person.sub, person.fresh(NOW + 299), person.fresh(NOW + 301)) == (
        "anna-0001", True, False)
    request = tokens.context("Bearer " + realm.chat(now=NOW), GATEWAY)
    assert (request.person.sub, request.module, request.expired) == ("anna-0001", "chat", False)
    work = tokens.context("Bearer " + realm.chat(now=NOW, azp="papaia-work"), GATEWAY)
    assert work.module == "work"
    with pytest.raises(Unauthenticated):  # its sign-in token, whatever it opens
        tokens.context("Bearer " + realm.chat(now=NOW, azp="papaia-work", aud=[
            "account", "papaia-memory"]), GATEWAY)
    # The token of the chat, which every tool server receives, never opens Mein Bereich.
    with pytest.raises(Unauthenticated):
        tokens.me("Bearer " + realm.chat(now=NOW))
    with pytest.raises(Unauthenticated):
        tokens.context("Bearer " + realm.token(now=NOW), GATEWAY)


@pytest.mark.parametrize("key", [None, "", "g" * 42, "g" * 44, "G" * 43, "ä"])
def test_a_token_without_the_key_of_the_gateway_opens_nothing(realm, tokens, key):
    with pytest.raises(Unauthenticated):
        tokens.context("Bearer " + realm.chat(now=NOW), key)


BAD_CLAIMS = [
    {"iss": "https://keycloak.test/realms/other"}, {"iss": ISSUER + "/"},
    {"aud": "papaia-prefs"}, {"aud": []}, {"aud": None}, {"aud": {"papaia-memory": 1}},
    {"azp": "librechat2"}, {"azp": None}, {"azp": ["librechat"]},
    {"typ": "ID"}, {"typ": "Refresh"}, {"sid": None},
    {"sub": ""}, {"sub": "a b"}, {"sub": "a\n"}, {"sub": None}, {"sub": "x" * 256}, {"sub": 5},
    {"exp": NOW}, {"exp": str(NOW + 99)}, {"exp": float(NOW + 99)}, {"exp": True},
    {"iat": NOW + 61}, {"nbf": NOW + 61},
]


@pytest.mark.parametrize("claims", BAD_CLAIMS, ids=str)
def test_a_wrong_claim_is_refused_on_both_ways(realm, tokens, claims):
    with pytest.raises(Unauthenticated):
        tokens.me("Bearer " + realm.token(now=NOW, **claims))
    with pytest.raises(Unauthenticated):
        tokens.context("Bearer " + realm.chat(**{"now": NOW, **claims}), GATEWAY)


@pytest.mark.parametrize("name", ["iss", "sub", "aud", "azp", "typ", "sid", "iat", "exp"])
def test_a_missing_claim_is_refused(realm, tokens, name):
    with pytest.raises(Unauthenticated):
        tokens.me("Bearer " + realm.token(now=NOW, drop=(name,)))


def test_mein_bereich_takes_only_a_token_for_this_service_alone(realm, tokens):
    with pytest.raises(Unauthenticated):
        tokens.me("Bearer " + realm.token(now=NOW, aud=["papaia-memory", "papaia-prefs"]))


def test_the_manager_needs_the_role_and_opens_no_personal_memory(realm, tokens):
    def token(**claims):
        return "Bearer " + realm.token(**{"now": NOW, "azp": "papaia-manager", **claims})

    for claims in ({"roles": ["memory-editor"]}, {"realm_access": {"roles": ["memory-editor"]}}):
        assert tokens.editor(token(**claims)).sub == "anna-0001"
        with pytest.raises(Unauthenticated):
            tokens.me(token(**claims))
        with pytest.raises(Unauthenticated):
            tokens.editor(token(**claims, azp="papaia-me"))
    for claims in ({}, {"roles": ["papaia-admin"]}, {"roles": "memory-editor"},
                   {"realm_access": ["memory-editor"]}, {"roles": ["memory-editor2"]}):
        with pytest.raises(Forbidden):
            tokens.editor(token(**claims))


def test_groups_are_taken_as_text_only(realm, tokens):
    person = tokens.me("Bearer " + realm.token(now=NOW, memory_groups=["/a", 5, None, "/b"]))
    assert person.groups == ("/a", "/b")
    assert tokens.me("Bearer " + realm.token(now=NOW, memory_groups="/a")).groups == ()


def test_forged_signatures_are_refused(realm, tokens, tmp_path):
    good = realm.token(now=NOW)
    head, body, signature = good.split(".")
    raw = json.loads(base64.urlsafe_b64decode(body + "=="))
    other = b64(json.dumps({**raw, "sub": "ben-0002"}).encode())
    none = b64(json.dumps({"alg": "none", "kid": "realm-1"}).encode())
    hs = b64(json.dumps({"alg": "HS256", "kid": "realm-1"}).encode())
    public = base64.urlsafe_b64decode(realm.jwks["keys"][0]["n"] + "==")
    mac = b64(hmac.new(public, f"{hs}.{body}".encode(), hashlib.sha256).digest())
    foreign = Realm(tmp_path, "realm-1")
    for forged in (
        f"{head}.{other}.{signature}", f"{none}.{body}.", f"{none}.{body}.AA", f"{hs}.{body}.{mac}",
        f"{head}.{body}.{b64(bytes(256))}", f"{head}.{body}.{b64(bytes([255]) * 256)}",
        f"{head}.{body}", good + ".x", good + "\n", "",
        foreign.token(now=NOW), realm.token(now=NOW, header={"kid": "realm-2"}),
        realm.token(now=NOW, header={"crit": ["exp"]}), realm.token(now=NOW, header={"kid": 1}),
        realm.token(now=NOW, padding="x" * 9000),
    ):
        with pytest.raises(Unauthenticated):
            tokens.me("Bearer " + forged)
    for header in (None, "", good, "Basic " + good):
        with pytest.raises(Unauthenticated):
            tokens.me(header)
    assert tokens.me("Bearer " + good).sub == "anna-0001"


def test_a_token_seen_valid_carries_a_long_run_and_no_other_does(realm, tokens, clock):
    seen, unseen = "Bearer " + realm.chat(now=NOW), "Bearer " + realm.chat(now=NOW, sid="s2")
    tokens.context(seen, GATEWAY)
    clock.now = NOW + 240 + GRACE_SECONDS
    late = tokens.context(seen, GATEWAY)
    assert (late.person.sub, late.expired) == ("anna-0001", True)
    with pytest.raises(Unauthenticated):
        tokens.context(unseen, GATEWAY)
    clock.now += 1
    with pytest.raises(Unauthenticated):
        tokens.context(seen, GATEWAY)


def test_an_expired_token_never_opens_mein_bereich(realm, tokens, clock):
    token = "Bearer " + realm.token(now=NOW)
    tokens.me(token)
    clock.now = NOW + 240
    with pytest.raises(Unauthenticated):
        tokens.me(token)


def test_a_refused_token_is_not_remembered(realm, tokens, clock):
    token = "Bearer " + realm.chat(now=NOW)
    with pytest.raises(Unauthenticated):
        tokens.context(token, "wrong")
    clock.now = NOW + 300
    with pytest.raises(Unauthenticated):
        tokens.context(token, GATEWAY)


def test_forged_key_ids_do_not_flood_the_realm(realm):
    calls, clock = [], Clock()

    def fetch():
        calls.append(1)
        return realm.jwks

    keys = KeySet(fetch, clock=clock)
    for i in range(50):
        assert keys.get(f"forged-{i}") is None
    assert len(calls) == 1 and keys.get("realm-1")
    clock.now += 31
    keys.get("forged")
    assert len(calls) == 2


def test_an_outage_of_the_realm_keeps_the_known_keys(realm):
    clock, answers = Clock(), [realm.jwks]

    def fetch():
        if answers:
            return answers.pop()
        raise OSError

    keys = KeySet(fetch, clock=clock)
    assert keys.get("realm-1")
    clock.now += 4000
    assert keys.get("realm-1")


def test_weak_and_foreign_keys_are_left_out(realm, tmp_path):
    weak = Realm(tmp_path, "weak", bits=1024).jwks["keys"][0]
    good = realm.jwks["keys"][0]
    keys = KeySet(lambda: {"keys": [weak, {**good, "kid": "enc", "use": "enc"},
                                    {**good, "kid": "ps", "alg": "PS256"}, 5, good]})
    assert keys.get("realm-1")
    assert [keys.get(kid) for kid in ("weak", "enc", "ps")] == [None] * 3


def test_a_short_gateway_key_stops_the_service(realm):
    with pytest.raises(ValueError):
        Tokens(ISSUER, KeySet(lambda: realm.jwks), "short")


def test_the_first_requests_after_a_start_wait_for_the_same_keys(realm):
    """Two at once: the second once got 401 while the first still fetched."""
    asked, go = [], threading.Event()

    def fetch():
        asked.append(1)
        go.wait(5)
        return realm.jwks

    keys = KeySet(fetch)
    with ThreadPoolExecutor(4) as pool:
        found = [pool.submit(keys.get, realm.kid) for _ in range(4)]
        time.sleep(0.2)
        go.set()
        assert all(f.result(timeout=5) for f in found)
    assert len(asked) == 1


def test_a_known_key_never_waits_for_the_realm(realm):
    clock, slow = [0.0], threading.Event()
    answers = iter([lambda: realm.jwks, lambda: slow.wait(3) and realm.jwks or realm.jwks])
    keys = KeySet(lambda: next(answers)(), clock=lambda: clock[0])
    assert keys.get(realm.kid)
    clock[0] = 100.0
    with ThreadPoolExecutor(1) as pool:
        forged = pool.submit(keys.get, "forged")
        time.sleep(0.1)
        started = time.monotonic()
        assert keys.get(realm.kid) and time.monotonic() - started < 0.5
        slow.set()
        assert forged.result(timeout=5) is None
