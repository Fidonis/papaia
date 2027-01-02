"""What a person is asked at the identity provider when she gives a delegation: the manifest
key `delegation_consent`.

An add-on that holds delegations (`exposes[].delegation`) can have the identity provider ask
the person for consent, after the sign-in and with a sentence of the add-on:

    delegation_consent:
      de: "Abläufe laufen in Ihrem Namen weiter, wenn Sie nicht da sind."
      en: "Workflows go on in your name while you are away."

`papaia-ctl realm sync` then sets "Consent required" on the client that holds the add-on's
delegations and gives it the optional scope `<module>:delegation.consent`
(`flow:delegation.consent` for `papaia-flow`), whose text on the consent page is the sentence
in the language of the page. The scope adds nothing else to a token, no audience, role or
claim. The scope in the token answer shows that the client is set up to ask, so the add-on can
refuse a delegation without it. Whether the page appeared this time depends on `prompt=consent`
in the request, which the add-on has to protect itself. Every other client loses the scope.

The add-on asks for it with `scope=... <module>:delegation.consent` and, to have the person
asked each time and not the first time only, `prompt=login consent`. A core that did not set it
up answers `invalid_scope`.

An add-on that already holds delegations and declares the sentence with an update loses them:
Keycloak wants a stored consent at each renewal from then on, and nobody gave one. It answers
400 `invalid_scope` ("Client no longer has requested consent from user", measured with 26.7.0),
not `invalid_grant`. The add-on has to take that as the end and ask its persons once more.

The title of the page names the client. So that a person reads a name she knows, the client
gets the title of the add-on's area in Mein Bereich (`personal_settings.title`) in the language
of the page, `papaia.client.<module>` among the messages of the realm. Without such a title
Keycloak shows the client id, and a name an operator gave the client stays.

The add-on names the sentence only, never the client or the scope. An add-on that holds no
delegations is refused, and so is a text that is not one plain sentence in both languages.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

KEY = "delegation_consent"
LANGUAGES = ("de", "en")
MIN_LENGTH, MAX_LENGTH = 10, 200
SUFFIX = ":delegation.consent"
TEXT_KEY_PREFIX = "papaia.delegation."
NAME_KEY_PREFIX = "papaia.client."
MAX_NAME_LENGTH = 60
_PREFIX = "papaia-"
# A page of the identity provider shows the text as it is. No braces: they are placeholders
# of its message format. No links, no markup, no control or direction-changing characters.
_TEXT_RE = re.compile(
    "[^\\x00-\\x1f\\x7f<>{}\\u2028\\u2029\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2069\\ufeff]*"
)
_LINK_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://|[Ww]{3}\.|javascript:|\]\(", re.IGNORECASE)


def _message(text: str) -> str:
    """The text as a message of the identity provider, whose format reads a single quote as
    the begin of a quotation and two as one quote."""
    return text.replace("'", "''")


def _plain(text: str) -> bool:
    return bool(_TEXT_RE.fullmatch(text)) and not _LINK_RE.search(text)


class DelegationConsentError(ValueError):
    """A declaration that is refused; the message names the field and the reason."""


@dataclass(frozen=True)
class Consent:
    """The scope a delegation holder gets, and its text per language."""

    scope: str
    text_key: str
    texts: dict[str, str]

    def messages(self, language: str) -> dict[str, str]:
        return {self.text_key: _message(self.texts[language])}


@dataclass(frozen=True)
class ClientName:
    """What the consent page calls the client that holds the delegations, per language."""

    key: str
    texts: dict[str, str]

    @property
    def reference(self) -> str:
        """The client's `name`, which Keycloak replaces by the message of that key."""
        return f"${{{self.key}}}"

    def messages(self, language: str) -> dict[str, str]:
        return {self.key: _message(self.texts[language])}


def client_name(title: object, module: str) -> ClientName | None:
    """The name from the title of the add-on's area in Mein Bereich. None for a title that is
    missing or no plain text in both languages: it is no reason to refuse the delegation."""
    if not isinstance(title, dict):
        return None
    texts = {}
    for language in LANGUAGES:
        text = title.get(language)
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_NAME_LENGTH:
            return None
        if not _plain(text):
            return None
        texts[language] = text.strip()
    return ClientName(NAME_KEY_PREFIX + module.removeprefix(_PREFIX), texts)


def is_name_reference(name: object) -> bool:
    return isinstance(name, str) and name.startswith("${" + NAME_KEY_PREFIX)


def scope_name(module: str) -> str:
    return module.removeprefix(_PREFIX) + SUFFIX


def is_consent_scope(name: str) -> bool:
    return name.endswith(SUFFIX) and name != SUFFIX


def text_key(scope: str) -> str:
    """The key of the text of a consent scope among the messages of the realm."""
    return TEXT_KEY_PREFIX + scope.removesuffix(SUFFIX)


def parse(value: object, module: str) -> Consent:
    if not isinstance(value, dict):
        raise DelegationConsentError(f"{KEY} must be a mapping with a text in de and en")
    unknown = sorted(str(k) for k in set(value) - set(LANGUAGES))
    if unknown:
        raise DelegationConsentError(f"{KEY}: unknown field {', '.join(unknown)[:200]}")
    texts = {}
    for language in LANGUAGES:
        text = value.get(language)
        if not isinstance(text, str) or text != text.strip():
            raise DelegationConsentError(f"{KEY}.{language} must be a text without outer blanks")
        if not MIN_LENGTH <= len(text) <= MAX_LENGTH:
            raise DelegationConsentError(
                f"{KEY}.{language} must have {MIN_LENGTH} to {MAX_LENGTH} characters"
            )
        if not _plain(text):
            raise DelegationConsentError(
                f"{KEY}.{language} must be plain text in one line, without markup, braces or links"
            )
        texts[language] = text
    scope = scope_name(module)
    return Consent(scope, text_key(scope), texts)


def check_manifest(manifest: dict, name: str) -> None:
    """The declaration of an add-on's manifest; without the key there is nothing to check.
    Whether the module may hold delegations at all is checked where `exposes` is read."""
    if manifest.get(KEY) is None:
        return
    declared = manifest.get("name")
    parse(manifest[KEY], declared if isinstance(declared, str) and declared else name)
    exposes = manifest.get("exposes")
    if not any(
        isinstance(entry, dict) and entry.get("delegation") is not None
        for entry in (exposes if isinstance(exposes, list) else ())
    ):
        raise DelegationConsentError(f"{KEY}: no entry of exposes declares a delegation")


# Keycloak's own texts of the scopes every such client has, in words a person understands.
# The keys are Keycloak's, so they hold for every client of the realm that asks for consent:
# each line has to be true on its own, without the sentence of an add-on above it.
# Whoever changes these words later has to list the former ones here and replace them in the
# sync: it keeps any text it finds, so it takes an old word of ours for an operator's.
SCOPE_TEXTS = {
    "de": {
        "offlineAccessScopeConsentText": "Zugriff auch dann, wenn Sie nicht angemeldet sind",
        "emailScopeConsentText": "Ihre E-Mail-Adresse",
        "profileScopeConsentText": "Ihr Name und weitere Angaben aus Ihrem Profil",
        "rolesScopeConsentText": "Ihre Rollen in papaia",
    },
    "en": {
        "offlineAccessScopeConsentText": "Access also while you are not signed in",
        "emailScopeConsentText": "Your email address",
        "profileScopeConsentText": "Your name and other details of your profile",
        "rolesScopeConsentText": "Your roles in papaia",
    },
}
# The attribute by which Keycloak orders the lines: the sentence of the add-on is the first.
ORDER = "gui.order"
SENTENCE_ORDER = "1"
SCOPE_ORDER = {"offline_access": "2", "email": "3", "profile": "4", "roles": "5"}
