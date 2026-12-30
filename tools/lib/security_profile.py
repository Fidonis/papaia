"""The security profile of an installation: the one definition (ADR 0022).

`PAPAIA_SECURITY_PROFILE` in the root `.env` takes one of two values. This module is the
only place in the core that names the variable, its values and what each value means;
every other part of papaia-ctl (realm hardening, the delegation lifetime, the platform
PKI, the service catalog) asks it, and modules read the same variable from the root
`.env` instead of carrying a switch of their own.

| Setting                                  | `standard`           | `kritis`              |
|------------------------------------------|----------------------|-----------------------|
| Realm `sslRequired`                      | `external`           | `all`                 |
| Configured public hosts                  | http or https        | https only            |
| Offline sessions: idle / max age (days)  | default 90 / 180, up | default and upper     |
|                                          | to 365 / 365         | bound 7 / 30          |
| TLS between containers                   | ends at the reverse  | as `standard`, and    |
|                                          | proxy; the audit     | Flow, the assistant,  |
|                                          | ingest uses mutual   | the messenger, Me,    |
|                                          | TLS with its own CA  | the workplace and the |
|                                          |                      | connection registry   |
|                                          |                      | are reached over TLS  |
|                                          |                      | of the platform CA; a |
|                                          |                      | plain upstream of     |
|                                          |                      | them is refused at    |
|                                          |                      | render                |
| Platform certificates                    | issued for every     | issued for every      |
|                                          | `pki:` request       | `pki:` request        |
| Add-on without a `pki:` request          | allowed              | refused               |
| Admin console window at the edge         | up to the operator's | refused               |
|                                          | maximum (default 0:  |                       |
|                                          | off)                 |                       |
| Web search preselected in a new chat     | yes, while its       | no, unless the        |
| (model specs, `chat.default_tools`)      | profile is on        | operator sets it      |
| `doctor overlay_drift`: a key of your    | warns                | fails                 |
| files conflicts with the standard or     |                      |                       |
| names what the standard lost             |                      |                       |

The table says what the core enforces today. Under `kritis` an add-on cannot run without
certificates of the platform PKI. The proxy and the catalog reach the module services
named in lib/module_tls.py over TLS; whether another add-on uses its certificates on its
links is up to the add-on.

The same table is in docs/configuration.md; `TABLE` below is what both are checked against.
"""

from __future__ import annotations

from dataclasses import dataclass

KEY = "PAPAIA_SECURITY_PROFILE"
DEFAULT = "standard"


@dataclass(frozen=True)
class Profile:
    name: str
    # Keycloak's sslRequired for the papaia realm.
    ssl_required: str
    # Every configured public host must be https.
    https_only: bool
    # Defaults of offline sessions (the delegation lifetime), in days.
    offline_idle_days: int
    offline_max_days: int
    # Upper bounds of the delegation lifetime the administration may set, in days.
    offline_idle_limit: int
    offline_max_limit: int
    # An add-on must declare a `pki:` request to be installed or started.
    addon_pki_required: bool
    # The proxy and the catalog reach the module services over TLS (lib/module_tls.py).
    module_tls: bool
    # The edge may serve Keycloak's admin console for a short window (lib/idp_console.py).
    idp_console_window: bool
    # `doctor overlay_drift` fails, not warns, for a conflicting or orphaned key of the
    # operator's overlay and override files (lib/overlay_drift.py, ADR 0039).
    overlay_drift_fails: bool
    # The default of chat.default_tools holds web search (lib/chat_tools.py). Queries the
    # model builds from a chat leave the installation; an explicit setting still decides.
    chat_web_search_default: bool
    # `work.web_search_default` while the operator set none (lib/work_settings.py): web
    # search on in a new conversation of the workplace.
    work_web_search_default: bool


PROFILES = {
    "standard": Profile(
        name="standard",
        ssl_required="external",
        https_only=False,
        offline_idle_days=90,
        offline_max_days=180,
        offline_idle_limit=365,
        offline_max_limit=365,
        addon_pki_required=False,
        module_tls=False,
        idp_console_window=True,
        overlay_drift_fails=False,
        chat_web_search_default=True,
        work_web_search_default=True,
    ),
    "kritis": Profile(
        name="kritis",
        ssl_required="all",
        https_only=True,
        offline_idle_days=7,
        offline_max_days=30,
        offline_idle_limit=7,
        offline_max_limit=30,
        addon_pki_required=True,
        module_tls=True,
        idp_console_window=False,
        overlay_drift_fails=True,
        chat_web_search_default=False,
        work_web_search_default=False,
    ),
}

# Rows of the table in docs/configuration.md: (setting, standard, kritis).
TABLE = (
    ("Realm `sslRequired`", "`external`", "`all`"),
    ("Configured public hosts", "http or https", "https only"),
    (
        "Offline sessions, idle / max age (days)",
        "default 90 / 180, up to 365 / 365",
        "default and upper bound 7 / 30",
    ),
    (
        "TLS between containers",
        "ends at the reverse proxy; the audit ingest uses mutual TLS with its own CA",
        "as `standard`, and Flow, the assistant, the messenger, Me, the workplace and the"
        " connection registry are reached over TLS of the platform CA; a plain upstream of them is"
        " refused at render",
    ),
    ("Platform certificates", "issued for every `pki:` request", "issued for every `pki:` request"),
    ("Add-on without a `pki:` request", "allowed", "refused"),
    (
        "Admin console window at the edge (`papaia-ctl keycloak-console`)",
        "up to `KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES` (default 0: off)",
        "refused",
    ),
    (
        "A key of the overlay or override files conflicts with the standard or names what"
        " the standard lost (`papaia-ctl doctor overlay_drift`)",
        "warns",
        "fails",
    ),
    (
        "Web search preselected in a new chat (model specs, `chat.default_tools`)",
        "by default, while its profile is on",
        "only if the operator sets it",
    ),
    (
        "Web search on in a new conversation of the workplace (`work.web_search_default`)",
        "by default",
        "only if the operator sets it",
    ),
)


class ProfileError(ValueError):
    """`PAPAIA_SECURITY_PROFILE` holds a value that is not a profile."""


def name_of(env: dict) -> str:
    """The profile name in `env` (the root `.env`), validated. Empty means `standard`."""
    raw = str(env.get(KEY) or "").strip().strip("'\"")
    profile = raw or DEFAULT
    if profile not in PROFILES:
        raise ProfileError(f"{KEY}={raw!r}: must be standard or kritis")
    return profile


def load(env: dict) -> Profile:
    """The profile of the installation whose root `.env` is `env`."""
    return PROFILES[name_of(env)]
