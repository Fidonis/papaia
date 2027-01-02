"""The platform catalog: `$PAPAIA_CONFIG_DIR/platform/services.json` and `groups.json`.

`papaia-ctl catalog render` (and every `setup`, `start` and `addon` operation, which
render the configuration) writes the catalog from the `exposes:` declarations of the
installed add-ons and of the active core profiles (`exposes.yaml` next to the profile's
compose file), plus the core's own pages for persons (CORE_PAGES: Mein Bereich and the
manager). Format and rules come from papaia-kit, whose schemas are vendored under
tools/schemas/kit:

- `services.json` (`papaia.platform-services/1`): one entry per declared surface with
  `provider`, `version`, `state` (`running`/`stopped`, set by `addon start|stop`),
  `trust`, the resolved internal `address`, the public address of each interface and a
  `content_hash` (SHA-256 over the RFC 8785 form of the entry). Installed add-ons stay in
  the catalog while stopped; add-ons that are not installed are absent. Fields that
  serve the core alone (`service_accounts`, `storage`, `requires`, ...) stay out: the
  catalog is mounted into every consuming module. On top: `identity`, `branding`,
  `approvals` (the four-eyes rule), `platform_notices`, the model aliases with the data
  class of their route (lib/model_routes.py) and
  `delegations`, the delegation lifetime in effect (delegation_lifetime; holders compute
  expiry dates from it). An operation carries the lower of its declared `data_class_max`
  and the operator's confirmed ceilings for it (lib/class_ceiling.py); each entry lowered
  that way has a platform notice `class-ceiling.<id>`, and each lowered operation and event
  names the declared class as `data_class_declared`. That field and the `widgets` of the
  entries are left out while a reader of an older kit is installed (NO_WIDGETS_PROFILES,
  OLD_READER_ADDONS).
- `azp` of an entry with an `audience`: the approved callers, the clients of the pairings
  with that audience that the realm sync counts (`realm_sync.counted_pairings`: confirmed,
  a self-approved write pairing only while approvals.four_eyes is off) and assigns (the
  plan of the installation, `realm_sync.installation_plan`: both sides installed), sorted,
  at most 100 (Fidonis/papaia#880). Rendered from the pairings, never from a manifest
  (the `exposes` schema has no such field); an audience without such a pairing has no
  `azp`. With an external identity provider the same plan is the rule: the confirmed
  pairings whose sides are both installed. `pairing approve`, `pairing revoke` and the
  realm sync render the catalog again, so the field follows the pairings without an
  add-on operation. A pairings file the realm sync refuses renders no `azp` (warning).
- `groups.json` (`papaia.platform-groups/1`): the realm's groups with `id`, `path`,
  `display_name` and `technical` only, written by `realm sync` from the identity
  provider; no member lists, no personal data.

Both files are written atomically (temporary file, rename), mode 0644 in a 0755
directory, because modules mount `platform/` read-only and read it under their own uid.
The catalog is the only writer's view and is checked against the schema before it is
written; a declaration or a result that does not pass leaves the files unchanged. A
file is rewritten only when its content changed, and every write leaves one
`papaia.audit/1` row. The catalog is an offer, not a permission.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import yaml

from . import (
    common,
    compat,
    delegation_lifetime,
    deployment,
    exposes,
    hosted_model,
    model_routes,
    module_tls,
    schema_check,
    security_profile,
    semver,
    suite,
)

logger = logging.getLogger(__name__)

CATALOG_DIR = "platform"
SERVICES_FILE = "services.json"
GROUPS_FILE = "groups.json"
LOGO_FILE = "brand-logo"
SERVICES_FORMAT = "papaia.platform-services/1"
GROUPS_FORMAT = "papaia.platform-groups/1"
MAX_BYTES = 1024 * 1024

# Core profiles that declare catalog entries: profile -> directory holding its
# exposes.yaml and the docker-compose.yml its `address.service` names.
CORE_PROFILES: dict[str, str] = {
    "rag": "src/ai/rag",
    "librechat-websearch": "src/ai/mcp-firecrawl",
    "web-search-mcp": "src/ai/websearch",
    "sandbox": "src/ai/sandbox",
    "connect": "src/infra/connect",
    "work": "src/infra/work",
    "memory": "src/infra/memory",
    # The knowledge map's tool server for persons (audience mcp-knowledge-map).
    "knowledge-map": "src/ai/knowledge-map",
    # papaia-manager's service routes for other modules (`rag.uploads`, audience
    # papaia-manager-api; Fidonis/papaia#881).
    "manager": "src/manager",
}
# Core profiles whose pinned reader of the catalog is a vendored kit before 0.4.0, which
# refuses the whole file when it meets a field of that release (`widgets` of an entry,
# `data_class_declared` of an operation or event): profile -> the image. While one of them
# is on, neither is written. An entry goes with the image pin that reads them.
# No profile is held back now; the mechanism stays for the next one.
NO_WIDGETS_PROFILES: dict[str, str] = {}
# Add-ons with such a reader: name -> the first version of the add-on that reads the fields
# of kit 0.4.0, None while no version does. An active add-on below it holds both fields
# back as well.
OLD_READER_ADDONS: dict[str, str | None] = {
    "papaia-assist": "0.2.0",
    "papaia-data": None,
    "papaia-flow": "0.2.0",
    "papaia-studio": "0.3.0",
}
# Pages of the core, listed by the core itself while their profile is on: profile -> file
# holding the `ui` entry in the catalog's own form (`papaia.platform-services/1`, without
# the fields the core sets). No module declares them: they pass no exposes check and give
# the realm sync nothing. Their `visible_for_roles` only says who finds them in a module
# switcher: nobody is left out of Mein Bereich (`[]`), the manager names the roles it
# admits. Mein Bereich's exposes.yaml with `prefs` stays the realm sync's.
CORE_PAGES: dict[str, str] = {
    "me": "src/infra/me/catalog.yaml",
    "manager": "src/manager/catalog.yaml",
}
PAGE_FIELDS = frozenset({"id", "kind", "title", "identity", "ui"})
# The addresses of the core's own web interfaces a `ui` item names by `host_key`: the
# key `<HOST_KEY>_HOST` the item looks up -> the root .env key of the address.
CORE_HOST_KEYS: dict[str, str] = {
    "WORK_HOST": "WORK_PUBLIC_URL",
    "ME_HOST": "ME_PUBLIC_URL",
    "MANAGER_HOST": "MANAGER_PUBLIC_URL",
}

BRANDING_OVERLAY = "overlay/platform/branding.yaml"
LOGO_OVERLAY = "overlay/platform/brand-logo"
DEFAULT_BRAND_NAME = "papAIa"
# The line under the product name while the operator names no installation of their own.
DEFAULT_BRAND_SUFFIX = "by Fidonis GmbH"
# The four-eyes rule of the installation (E-18): `four_eyes: "on"|"off"`, written by
# `papaia-ctl settings`. Without the file `off`; in profile kritis always `on`.
APPROVALS_OVERLAY = "overlay/platform/approvals.yaml"
FOUR_EYES_VALUES = ("on", "off")
FOUR_EYES_DEFAULT = "off"
FOUR_EYES_FIXED_PROFILE = "kritis"
# Modules serve the logo from their own origin (/_kit/brand/logo), so only raster images:
# an SVG could carry script that would run in that origin.
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SIGNATURE = b"\xff\xd8\xff"

RUNNING = "running"
STOPPED = "stopped"
STATES = (RUNNING, STOPPED)

TEST_MODE_NOTICE = {
    "id": "test-mode",
    "level": "warning",
    "text": {
        "de": "Testbetrieb mit externem Modell.",
        "en": "Test mode with an external model.",
    },
}

TEXT_LIMIT = 200  # characters per language of a catalog text
WIDGET_REFRESH_SECONDS = 300  # of a widget that declares no `refresh` (exposes.v1)
AZP_MAX = 100  # approved callers per entry (schema platform-services.v1)
WRITER = "papaia-ctl/catalog"
GROUP_PAGE = 100


class CatalogError(Exception):
    """The catalog cannot be rendered; the files stay as they were."""


# ─────────────────────────────────────────────────────────────────────────
# canonical form (RFC 8785) and content hash
# ─────────────────────────────────────────────────────────────────────────

_EXACT_INT = 2**53


def canonical_json(value: object) -> bytes:
    """The RFC 8785 (JSON Canonicalization Scheme) form of `value` as UTF-8."""
    out: list[str] = []
    _canonical(value, out)
    try:
        return "".join(out).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("a string with a lone surrogate has no canonical form") from exc


def content_hash(entry: dict) -> str:
    """`sha256:<hex>` over the canonical form of `entry` without `content_hash`."""
    body = {key: value for key, value in entry.items() if key != "content_hash"}
    return "sha256:" + hashlib.sha256(canonical_json(body)).hexdigest()


def _canonical(value: object, out: list[str]) -> None:
    if value is None or isinstance(value, bool):
        out.append({None: "null", True: "true", False: "false"}[value])
    elif isinstance(value, int):
        if abs(value) > _EXACT_INT and int(float(value)) != value:
            raise ValueError("an integer outside the exact range of a double")
        out.append(str(value) if abs(value) <= _EXACT_INT else _double(float(value)))
    elif isinstance(value, float):
        out.append(_double(value))
    elif isinstance(value, str):
        # json.dumps escapes exactly what RFC 8785 escapes: quote, backslash and the
        # control characters (\b \t \n \f \r short, the others as lower-case \u00xx).
        out.append(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise ValueError("object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        out.append("{")
        for index, key in enumerate(keys):
            out.append(("," if index else "") + json.dumps(key, ensure_ascii=False) + ":")
            _canonical(value[key], out)
        out.append("}")
    elif isinstance(value, list):
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _canonical(item, out)
        out.append("]")
    else:
        raise ValueError(f"{type(value).__name__} has no JSON form")


def _double(value: float) -> str:
    """ECMAScript Number::toString (ECMA-262 7.1.12.1), as RFC 8785 prescribes."""
    if not math.isfinite(value):
        raise ValueError("NaN and infinities have no JSON form")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    # repr is the shortest digit string that round-trips, the digits ECMAScript uses.
    _, digit_tuple, exponent = Decimal(repr(abs(value))).as_tuple()
    assert isinstance(exponent, int)
    raw = "".join(str(d) for d in digit_tuple)
    digits = raw.rstrip("0")
    exponent += len(raw) - len(digits)
    k, n = len(digits), exponent + len(digits)
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        text = "0." + "0" * -n + digits
    else:
        e = n - 1
        mantissa = digits[0] + ("." + digits[1:] if k > 1 else "")
        text = f"{mantissa}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + text


# ─────────────────────────────────────────────────────────────────────────
# sources: core profiles and installed add-ons
# ─────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Source:
    """One `exposes:` section and what the core adds to its entries."""

    provider: str  # add-on name or core:<profile>
    version: str
    trust: str
    state: str
    section: list
    compose: Path
    host_env: dict  # where `<HOST_KEY>_HOST` is looked up, most specific first
    pki: object = None  # the module's `pki:` block (lib/module_tls.py)
    # Why an add-on is withheld (lib/provenance.py): set only on the sources
    # `installation_sources(include_withheld=True)` adds.
    withheld: str = ""
    remedy: str = ""  # and what the operator does about it


def _profiles(env: dict[str, str]) -> set[str]:
    return {p.strip() for p in env.get("COMPOSE_PROFILES", "").split(",") if p.strip()}


def _core_host_env(env: dict[str, str]) -> dict[str, str]:
    """The root .env with the addresses of the core's web interfaces under their host keys."""
    derived = {key: env.get(source, "") for key, source in CORE_HOST_KEYS.items()}
    return {**env, **{k: v for k, v in derived.items() if v and not env.get(k)}}


def _served_entries(exposes: list, host_env: dict[str, str], where: str) -> list:
    """The entries of a core profile whose `ui` items have a public https address. The
    workplace is reached only by its host name; while it has none (no proxy, or plain
    http), its `ui` entry stays out of the catalog, with a note, and its other entries
    stay in."""
    kept = []
    for entry in exposes:
        items = entry.get("ui") if isinstance(entry, dict) else None
        if items:
            try:
                for number, item in enumerate(items):
                    _public_url(item["host_key"], item["path"], host_env, f"{where}/ui/{number}")
            except (CatalogError, KeyError, TypeError) as exc:
                logger.warning("%s: left out of the catalog: %s", where, exc)
                continue
        kept.append(entry)
    return kept


def _core_sources(
    repo_root: Path, env: dict[str, str], version: str, *, served_only: bool = True
) -> list[Source]:
    """The core profiles' sources; `served_only` leaves out a `ui` entry without a public
    address (an installation), the repository keeps every entry."""
    sources = []
    active = _profiles(env)
    host_env = _core_host_env(env)
    for profile, directory in CORE_PROFILES.items():
        path = repo_root / directory / "exposes.yaml"
        if profile not in active or not path.is_file():
            continue
        where = f"core:{profile}"
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise CatalogError(f"{where}: {path} is not valid YAML: {exc}") from None
        if not isinstance(doc, dict) or set(doc) != {"exposes"}:
            raise CatalogError(f"{where}: {path} must hold exactly the key exposes")
        exposes = doc["exposes"]
        if served_only and isinstance(exposes, list):
            exposes = _served_entries(exposes, host_env, where)
        sources.append(
            Source(where, version, "platform", RUNNING, exposes,
                   repo_root / directory / "docker-compose.yml", host_env,
                   _core_pki(repo_root / directory / "pki.yaml", where))
        )
    return sources


def _core_pki(path: Path, where: str) -> object:
    """The `pki:` block of a core profile's pki.yaml, None without the file."""
    if not path.is_file():
        return None
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise CatalogError(f"{where}: {path} is not valid YAML: {exc}") from None
    return doc.get("pki") if isinstance(doc, dict) else None


def _page(path: Path, where: str) -> dict:
    """The `page:` of a core page file (CORE_PAGES): one `ui` entry with PAGE_FIELDS."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise CatalogError(f"{where}: {path} is not valid YAML: {exc}") from None
    page = doc.get("page") if isinstance(doc, dict) and set(doc) == {"page"} else None
    if (
        not isinstance(page, dict)
        or set(page) != PAGE_FIELDS
        or page["kind"] != "ui"
        or not isinstance(page["ui"], list)
        or not page["ui"]
        or not all(isinstance(item, dict) for item in page["ui"])
    ):
        raise CatalogError(
            f"{where}: {path} must hold exactly the key page, a ui entry with the fields "
            f"{', '.join(sorted(PAGE_FIELDS))}"
        )
    return page


def _core_pages(repo_root: Path, env: dict[str, str], version: str) -> list[dict]:
    """The catalog entries of the core's pages (CORE_PAGES) whose profile is on. A page is
    reached only by its host name: while it has no public https address (no proxy, or
    plain http) it stays out of the catalog, with a note."""
    entries = []
    active = _profiles(env)
    host_env = _core_host_env(env)
    for profile, relative in CORE_PAGES.items():
        path = repo_root / relative
        if profile not in active or not path.is_file():
            continue
        where = f"core:{profile}"
        page = _page(path, where)
        if profile == "manager" and env.get("AUTH_PROVIDER", "internal_keycloak") != (
            "internal_keycloak"
        ):
            # Accounts are managed in the identity provider: the manager serves no page
            # for them, so no module may link one.
            for item in page["ui"]:
                item["targets"].pop("users", None)
        try:
            for number, item in enumerate(page["ui"]):
                _public_url(item["host_key"], item["path"], host_env, f"{where}/ui/{number}")
        except (CatalogError, KeyError, TypeError) as exc:
            logger.warning("%s: left out of the catalog: %s", where, exc)
            continue
        source = Source(where, version, "platform", RUNNING, [page], path, host_env)
        try:
            entries.append(_entry(source, 0, page, {}))
        except (KeyError, TypeError) as exc:
            raise CatalogError(f"{where}: {path}: page lacks or misshapes {exc}") from None
    return entries


def _trust(
    name: str,
    version: str,
    matrix: dict | None,
    core_version: str | None,
    proven: bool = False,
) -> str:
    """`platform` only for a module of the suite: named in the compatibility matrix of
    this core with a version in the cell of its suite (or the one before), and `proven`:
    its files are those of a release of the suite (lib/provenance.py). Every other add-on
    is `addon`. Never declared by the add-on itself."""
    if not proven:
        return "addon"
    if matrix is None or core_version is None or name not in matrix["components"]:
        return "addon"
    row, before = suite.matrix_rows(matrix, core_version)
    for candidate in (row, before):
        cell = (candidate or {}).get("versions", {}).get(name)
        try:
            if cell and semver.satisfies(version, cell):
                return "platform"
        except ValueError:
            return "addon"
    return "addon"


def _addon_sources(
    config_dir: Path,
    repo_root: Path,
    env: dict[str, str],
    core_version: str | None,
    deployed: dict | None,
    include_withheld: bool = False,
) -> list[Source]:
    try:
        matrix = suite.load_matrix(repo_root)
    except suite.SuiteError as exc:
        raise CatalogError(str(exc)) from None
    sources = []
    if deployed is None:
        deployed = deployment.load(config_dir)
    for entry in deployment.active_addons(deployed):
        name = entry.get("name")
        addon_path = deployment.resolve_addon_path(entry, repo_root)
        manifest, error = deployment.load_addon_manifest(addon_path)
        if manifest is None:
            raise CatalogError(f"{name}: {error}")
        if manifest.get("exposes") is None and not include_withheld:
            continue
        from . import provenance  # it imports the realm sync and the render path

        found = provenance.verdict(str(name), addon_path, repo_root, config_dir, env)
        if found.refused and not include_withheld:
            # Before any check of its section: nothing it declares counts, and nothing it
            # declares stops the render. The realm sync leaves it out as well.
            logger.warning(
                "%s: left out of the catalog: %s; see 'papaia-ctl doctor addon_files'",
                name, found.reason,
            )
            continue
        if manifest.get("exposes") is None and not found.refused:
            continue
        version = str(manifest.get("version") or entry.get("version") or "unversioned")
        bundle = common.parse_env_file(config_dir / "addons" / str(name) / ".env")
        sources.append(
            Source(
                str(name),
                version,
                _trust(str(name), version, matrix, core_version, found.proven),
                RUNNING if entry.get("state") == RUNNING else STOPPED,
                manifest.get("exposes") or [],
                addon_path / "docker-compose.yml",
                addon_host_env(manifest, env, bundle),
                manifest.get("pki"),
                found.reason if found.refused else "",
                provenance.remedy(found) if found.refused else "",
            )
        )
    return sources


def _set(value: str) -> bool:
    """A value someone set, not one of the templates' placeholders."""
    return bool(value) and not (
        common.marks_generated_secret(value) or value.startswith(("CHANGE_ME", "REPLACE_WITH_"))
    )


def addon_host_env(manifest: dict, root: dict[str, str], bundle: dict[str, str]) -> dict:
    """Where an add-on's `<HOST_KEY>_HOST` is looked up: a value set in its own `.env`, then
    one set in the root `.env`, then the address the core gives each of its web interfaces
    (`<host key>.<domain>`, lib/ingress.py), so the hosts the core names itself need no key.
    A placeholder such as CHANGE_ME counts as not set."""
    from . import ingress  # ingress imports gen_override, which imports the render path

    try:
        derived = ingress.addon_host_env(manifest, root)
    except ingress.IngressError:
        derived = {}
    root_set = {k: v for k, v in root.items() if _set(v)}
    bundle_set = {k: v for k, v in bundle.items() if _set(v)}
    host_env = {**derived, **root_set, **bundle_set}
    # Last: the add-on's own public URL (`<NAME>_PUBLIC_URL` in its `.env`, https only) for
    # the one host key of its user interfaces nothing else gives an https address.
    own = bundle_set.get(_own_public_url_key(manifest), "")
    if _https_address(own):
        missing = {
            _host_variable(key)
            for key in _ui_host_keys(manifest)
            if not _https_address(host_env.get(_host_variable(key), ""))
        }
        if len(missing) == 1:
            host_env[missing.pop()] = own
    return host_env


def _own_public_url_key(manifest: dict) -> str:
    """`<NAME>_PUBLIC_URL`: the add-on's own public URL by the manifest's `name`."""
    return str(manifest.get("name") or "").upper().replace("-", "_") + "_PUBLIC_URL"


def _ui_host_keys(manifest: dict) -> set[str]:
    """The host keys of the add-on's `ui` items (the section is checked later)."""
    keys: set[str] = set()
    section = manifest.get("exposes")
    for entry in section if isinstance(section, list) else []:
        items = entry.get("ui") if isinstance(entry, dict) else None
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and isinstance(item.get("host_key"), str):
                keys.add(item["host_key"])
    return keys


# ─────────────────────────────────────────────────────────────────────────
# entries
# ─────────────────────────────────────────────────────────────────────────


def _text(value: dict) -> dict:
    """Both languages: a missing one falls back to the other (exposes.v1, plain text);
    a text longer than the catalog allows is shortened with an ellipsis."""

    def fit(text: str) -> str:
        return text if len(text) <= TEXT_LIMIT else text[: TEXT_LIMIT - 1] + "…"

    de, en = value.get("de", value.get("en")), value.get("en", value.get("de"))
    return {"de": fit(de), "en": fit(en)}


def _compose_services(path: Path, where: str) -> dict:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise CatalogError(f"{where}: {path} not found") from None
    except yaml.YAMLError as exc:
        raise CatalogError(f"{where}: {path} is not valid YAML: {exc}") from None
    services = (doc or {}).get("services") if isinstance(doc, dict) else None
    return services if isinstance(services, dict) else {}


def _aliases(body: dict) -> tuple[str, ...]:
    """The network aliases of one compose service, in file order."""
    networks = body.get("networks")
    found: list[str] = []
    if isinstance(networks, dict):
        for value in networks.values():
            aliases = (value or {}).get("aliases") if isinstance(value, dict) else None
            for alias in aliases if isinstance(aliases, list) else ():
                if isinstance(alias, str) and "$" not in alias and alias not in found:
                    found.append(alias)
    return tuple(found)


def _address(declared: dict, services: dict, where: str, tls: dict | None = None) -> str:
    """The internal address of an entry. With `tls` (service -> server certificate
    names, lib/module_tls.py) always https, under a name the certificate covers."""
    service = declared["service"]
    if service not in services:
        raise CatalogError(
            f"{where}/address/service: no service '{service}' in the module's docker-compose.yml"
        )
    body = services[service] or {}
    container = body.get("container_name")
    # The container name is the stable DNS name; a templated one is not known here, the
    # service name resolves on every network the service joins.
    host = container if isinstance(container, str) and "$" not in container else service
    scheme = declared.get("scheme", "http")
    if tls is not None:
        candidates = (host, *(a for a in _aliases(body) if a != host))
        try:
            host = module_tls.tls_host(tls, service, candidates, f"{where}/address")
        except module_tls.ModuleTlsError as exc:
            raise CatalogError(str(exc)) from None
        scheme = "https"
    path = declared.get("path", "/")
    return f"{scheme}://{host}:{declared['port']}{path}"


def module_service_address(
    config_dir: Path, repo_root: Path, provider: str, declared: dict, where: str
) -> str:
    """The internal address of a service of a module in the catalog, written as for an
    `exposes` entry (`declared`: service, port, scheme, path): its container name, and
    under module TLS https with a name its certificate covers. CatalogError when the
    module is not in the catalog or has no such service."""
    env = common.parse_env_file(Path(config_dir) / ".env")
    module_tls_on = security_profile.PROFILES[profile_name(env)].module_tls
    for source in installation_sources(config_dir, repo_root):
        if source.provider == provider:
            services = _compose_services(source.compose, provider)
            tls = _tls_names(source) if module_tls_on else None
            return _address(declared, services, where, tls)
    raise CatalogError(f"{where}: '{provider}' declares no exposes entry in the catalog")


def _host_variable(host_key: str) -> str:
    return host_key.upper().replace("-", "_") + "_HOST"


def _https_address(value: str) -> bool:
    """A public https address: scheme https, a host name, no credentials, query or fragment."""
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:  # such as an unclosed bracket: no address, like a missing one
        return False
    return (
        parts.scheme == "https"
        and bool(parts.hostname)
        and parts.username is None
        and parts.password is None
        and not parts.query
        and not parts.fragment
    )


def _public_url(host_key: str, path: str, host_env: dict, where: str) -> str:
    variable = _host_variable(host_key)
    base = host_env.get(variable, "")
    if not _https_address(base):
        raise CatalogError(
            f"{where}/host_key: no public https address for host key '{host_key}' "
            f"(set {variable} in the root .env or the add-on's .env, or the add-on's own "
            "https <NAME>_PUBLIC_URL in its .env; the core names it itself only for an "
            "integration.nginx entry served by https host name)"
        )
    parts = urllib.parse.urlsplit(base)
    return f"https://{parts.netloc}{parts.path.rstrip('/')}{path}"


def _unserved(source: Source, index: int, declared: dict) -> str | None:
    """Why the checked entry `declared` cannot be listed: a `ui` item without a public
    https address; None when every item has one."""
    for number, item in enumerate(declared.get("ui") or []):
        where = f"{source.provider}: exposes/{index}/ui/{number}"
        try:
            _public_url(item["host_key"], item["path"], source.host_env, where)
        except CatalogError as exc:
            return str(exc)
    return None


def _operation(operation: dict) -> dict:
    result = {k: v for k, v in operation.items() if k != "description"}
    result["title"] = _text(operation["title"])
    return result


def _ui(item: dict, host_env: dict, where: str) -> dict:
    result: dict = {"id": item["id"], "title": _text(item["title"])}
    for key in ("summary", "example"):
        if key in item:
            result[key] = _text(item[key])
    for key in ("icon", "order", "host_key", "path"):
        result[key] = item[key]
    result["public_url"] = _public_url(item["host_key"], item["path"], host_env, where)
    result["visible_for_roles"] = list(item["visible_for_roles"])
    for key in ("targets", "admin_url"):
        if key in item:
            result[key] = item[key]
    result["opens_in"] = item.get("opens_in", "same_tab")
    return result


def _widget(widget: dict) -> dict:
    """One widget as the catalog carries it: `input` and `refresh` filled with their defaults
    and both languages of the title, so a reader needs no defaults of its own."""
    result = {
        "id": widget["id"],
        "title": _text(widget["title"]),
        "operation": widget["operation"],
        "input": widget.get("input", {}),
        "content_type": widget["content_type"],
        "refresh": widget.get("refresh", WIDGET_REFRESH_SECONDS),
        "visible_for_roles": list(widget["visible_for_roles"]),
    }
    if "link_target" in widget:
        result["link_target"] = widget["link_target"]
    return result


def _offered(
    declared: dict, index: int, faults: dict[tuple[int, int], str], provider: str
) -> dict:
    """`declared` with only the widgets a start page may offer; each one left out is named
    in a warning. Without any widget left the entry carries no `widgets`."""
    kept = []
    for number, widget in enumerate(declared.get("widgets") or ()):
        reason = faults.get((index, number))
        if reason is None:
            kept.append(widget)
        else:
            logger.warning("%s: widget left out of the catalog: %s", provider, reason)
    rest = {key: value for key, value in declared.items() if key != "widgets"}
    return {**rest, "widgets": kept} if kept else rest


def _without_widgets(entries: dict[str, dict], readers: list[str]) -> None:
    """Leave every widget out while one of `readers` (_old_readers) is installed: it would
    refuse the whole catalog, not the widget."""
    carrying = sorted(entry_id for entry_id, entry in entries.items() if "widgets" in entry)
    if not readers or not carrying:
        return
    for entry_id in carrying:
        del entries[entry_id]["widgets"]
        entries[entry_id]["content_hash"] = content_hash(entries[entry_id])
    logger.warning(
        "widgets left out of the catalog (%s): %s refuses a catalog that carries them",
        ", ".join(carrying),
        ", ".join(readers),
    )


def _old_readers(
    config_dir: Path, repo_root: Path, env: dict[str, str], deployed: dict | None
) -> list[str]:
    """The readers installed here that would refuse the whole catalog for a field of kit
    0.4.0 (`widgets`, `data_class_declared`), as the warnings name them: the server of a
    core profile that is on, and an active add-on."""
    held = [
        f"{NO_WIDGETS_PROFILES[profile]} (profile {profile})"
        for profile in sorted(NO_WIDGETS_PROFILES.keys() & common.cluster_profiles(env))
    ]
    if deployed is None:
        deployed = deployment.load(config_dir)
    for addon in deployment.active_addons(deployed):
        name = str(addon.get("name") or "")
        if name not in OLD_READER_ADDONS:
            continue
        path = deployment.resolve_addon_path(addon, repo_root)
        manifest, _ = deployment.load_addon_manifest(path)
        version = str((manifest or {}).get("version") or addon.get("version") or "")
        first = OLD_READER_ADDONS[name]
        if first is None or not _at_least(version, first):
            held.append(f"add-on {name} {version}".rstrip())
    return held


def _at_least(version: str, first: str) -> bool:
    """False for a version that cannot be compared and for a pre-release: the fields
    stay out when in doubt."""
    try:
        return semver.satisfies(version, f">={first}")
    except ValueError:
        return False


def _entry(
    source: Source, index: int, declared: dict, services: dict, tls: dict | None = None
) -> dict:
    where = f"{source.provider}: exposes/{index}"
    entry: dict = {
        "id": declared["id"],
        "provider": source.provider,
        "version": source.version,
        "kind": declared["kind"],
        "state": source.state,
        "trust": source.trust,
        "title": _text(declared["title"]),
    }
    if "description" in declared:
        entry["description"] = _text(declared["description"])
    if "address" in declared:
        entry["address"] = _address(declared["address"], services, where, tls)
    for key in ("audience", "identity"):
        if key in declared:
            entry[key] = declared[key]
    if "operations" in declared:
        entry["operations"] = [_operation(op) for op in declared["operations"]]
    if "events" in declared:
        entry["events"] = [dict(ev, title=_text(ev["title"])) for ev in declared["events"]]
    if "ui" in declared:
        entry["ui"] = [
            _ui(item, source.host_env, f"{where}/ui/{number}")
            for number, item in enumerate(declared["ui"])
        ]
    if "widgets" in declared:
        entry["widgets"] = [_widget(widget) for widget in declared["widgets"]]
    for key in ("downstream", "standard_operations"):
        if key in declared:
            entry[key] = declared[key]
    if "roles" in declared:
        entry["roles"] = [
            {"name": r["name"], "title": _text(r["title"])}
            | ({"description": _text(r["description"])} if "description" in r else {})
            for r in declared["roles"]
        ]
    entry["content_hash"] = content_hash(entry)
    return entry


# ─────────────────────────────────────────────────────────────────────────
# the document
# ─────────────────────────────────────────────────────────────────────────


def _stamp(now: datetime | None) -> str:
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def logo_problem(data: bytes) -> str | None:
    """Why `data` cannot be the brand logo, or None: a PNG, JPEG or WebP image of at most
    MAX_BYTES."""
    if not data:
        return "the logo file is empty"
    if len(data) > MAX_BYTES:
        return f"the logo is larger than {MAX_BYTES} bytes"
    webp = data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if webp or data.startswith((PNG_SIGNATURE, JPEG_SIGNATURE)):
        return None
    return "the logo must be a PNG, JPEG or WebP image"


def profile_name(env: dict[str, str]) -> str:
    """The security profile (security_profile.name_of). CatalogError for a value that is
    no profile: the four-eyes rule depends on it, so a misspelt `kritis` is never read as
    standard; the render stops and the previous catalog stays."""
    try:
        return security_profile.name_of(env)
    except security_profile.ProfileError as exc:
        raise CatalogError(str(exc)) from None


def stored_four_eyes(config_dir: Path) -> str | None:
    """The value of `approvals.yaml`, or None without the file. Raises CatalogError for a
    file that is not exactly `four_eyes: "on"` or `"off"`; YAML reads an unquoted on/off
    as a boolean, which is refused rather than guessed."""
    path = config_dir / APPROVALS_OVERLAY
    if not path.is_file():
        return None
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise CatalogError(f"{APPROVALS_OVERLAY} cannot be read: {exc}") from None
    if not isinstance(doc, dict) or set(doc) != {"four_eyes"}:
        raise CatalogError(f"{APPROVALS_OVERLAY}: must hold exactly the key four_eyes")
    value = doc["four_eyes"]
    if type(value) is not str or value not in FOUR_EYES_VALUES:
        raise CatalogError(
            f'{APPROVALS_OVERLAY}: four_eyes must be the quoted text "on" or "off"'
        )
    return value


def four_eyes_in_effect(profile: str, stored: str | None) -> str:
    """The rule the catalog publishes: always `on` in profile kritis, else the stored
    value or the default `off`."""
    if profile == FOUR_EYES_FIXED_PROFILE:
        return "on"
    return stored or FOUR_EYES_DEFAULT


def branding_overlay(config_dir: Path) -> dict:
    """The operator overlay `overlay/platform/branding.yaml` as written (fields `name`,
    `suffix`, `contact`), unchecked; an empty mapping without the file."""
    path = config_dir / BRANDING_OVERLAY
    if not path.is_file():
        return {}
    try:
        overlay = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise CatalogError(f"{BRANDING_OVERLAY} is not valid YAML: {exc}") from None
    if overlay is None:
        return {}
    if not isinstance(overlay, dict) or "logo_sha256" in overlay:
        raise CatalogError(
            f"{BRANDING_OVERLAY}: must be a mapping of name, suffix and contact "
            "(the core sets logo_sha256 from the logo file)"
        )
    return overlay


def current_branding(config_dir: Path) -> dict:
    """The `branding` block of the catalog (see _branding)."""
    return _branding(config_dir)[0]


def installation_name(config_dir: Path) -> str:
    """The name of the installation: `name` of the brand overlay, else the product
    name. The mail relay sends every mail under it (PLT-78)."""
    return current_branding(config_dir)["name"]


def _branding(config_dir: Path) -> tuple[dict, bytes | None]:
    """The brand from the operator overlay (`overlay/platform/branding.yaml`, fields
    `name`, `suffix`, `contact`) and the logo file next to it; the core sets
    `logo_sha256`. Without a name the product name, and under it the maker's line
    unless the overlay sets a suffix of its own."""
    overlay = branding_overlay(config_dir)
    branding: dict = {"name": DEFAULT_BRAND_NAME}
    if not (overlay or {}).get("name"):
        branding["suffix"] = DEFAULT_BRAND_SUFFIX
    if overlay:
        branding = {**branding, **overlay}
        try:
            schema_check.validate(
                branding, exposes.load_schema(exposes.SERVICES_SCHEMA), "#/$defs/Branding"
            )
        except schema_check.SchemaError as exc:
            raise CatalogError(f"{BRANDING_OVERLAY}: {exc}") from None
    logo_path = config_dir / LOGO_OVERLAY
    logo = None
    if logo_path.is_file():
        if logo_path.stat().st_size > MAX_BYTES:
            raise CatalogError(f"{LOGO_OVERLAY} is larger than {MAX_BYTES} bytes")
        logo = logo_path.read_bytes()
        problem = logo_problem(logo)
        if problem is not None:
            raise CatalogError(f"{LOGO_OVERLAY}: {problem}")
        branding = {**branding, "logo_sha256": hashlib.sha256(logo).hexdigest()}
    return branding, logo


def skip_reason(config_dir: Path, repo_root: Path) -> str | None:
    """Why this installation has no catalog, or None when it has one: the core serves
    no contract generation with `exposes:` (7), or no identity provider with a public
    https issuer is configured yet (OIDC_ISSUER in the root .env); without one no
    catalog is valid."""
    window = compat.resolve_addon_api_window(repo_root)
    if window is None or window[1] < compat.GENERATION_FEATURES["exposes"]:
        return "the core serves no contract generation with exposes (7)"
    issuer = common.parse_env_file(config_dir / ".env").get("OIDC_ISSUER", "")
    if not issuer:
        return "OIDC_ISSUER is not set in the root .env"
    if not issuer.startswith("https://"):
        # Modules check `iss` against the catalog, and the contract allows only an
        # https issuer; an installation signing in over plain http gets no catalog.
        return "OIDC_ISSUER is not an https address"
    return None


def repository_sources(repo_root: Path) -> list[Source]:
    """The `exposes:` sections of every core profile of this checkout, active or not."""
    env = {"COMPOSE_PROFILES": ",".join(CORE_PROFILES)}
    return _core_sources(repo_root, env, "repository", served_only=False)


def installation_sources(
    config_dir: Path,
    repo_root: Path,
    *,
    deployed: dict | None = None,
    include_withheld: bool = False,
) -> list[Source]:
    """The `exposes:` sections of this installation: the active core profiles and the
    installed add-ons, unchecked (callers run exposes.check). A withheld add-on
    (lib/provenance.py) is not among them. `include_withheld` adds it, marked and with trust
    `addon`, for what has to know every add-on that may hold personal data: the requests of
    persons and the data protection package."""
    env = common.parse_env_file(config_dir / ".env")
    core = compat.resolve_core_target(repo_root)
    version = core.platform_version or "unversioned"
    return _core_sources(repo_root, env, version) + _addon_sources(
        config_dir, repo_root, env, core.platform_version, deployed, include_withheld
    )


def build(
    config_dir: Path,
    repo_root: Path,
    now: datetime | None = None,
    *,
    deployed: dict | None = None,
) -> dict | None:
    """The catalog document, or None when the installation has none (skip_reason).
    `deployed` stands in for deployment.yaml: the registration an add-on verb is about
    to save, checked before it is saved (check)."""
    if skip_reason(config_dir, repo_root) is not None:
        return None
    env = common.parse_env_file(config_dir / ".env")
    for key in ("OIDC_TOKEN_URL", "OIDC_JWKS_URL"):
        if not env.get(key):
            raise CatalogError(f"{key} is not set in the root .env")
    core = compat.resolve_core_target(repo_root)
    sources = installation_sources(config_dir, repo_root, deployed=deployed)
    # Fails closed: no catalog (and so no four-eyes value) from an unknown profile.
    profile = profile_name(env)
    module_tls_on = security_profile.PROFILES[profile].module_tls

    entries: dict[str, dict] = {}
    modules = module_names(
        repo_root, deployment.load(config_dir) if deployed is None else deployed
    )
    from . import realm_sync as rs  # it imports the render path

    register = rs.reading_register(config_dir)
    for source in sources:
        try:
            exposes.check(source.section, source.provider)
        except exposes.ExposesError as exc:
            raise CatalogError(str(exc)) from None
        # An add-on serves only audiences of its own (naming register owner).
        refused = (
            [] if source.provider.startswith("core:")
            else audience_refusals(source.provider, source.section, modules, register)
        )
        if refused:
            raise CatalogError(f"{source.provider}: {'; '.join(refused)}")
        services = _compose_services(source.compose, source.provider)
        tls = _tls_names(source) if module_tls_on else None
        faults = exposes.widget_faults(source.section)
        for index, declared in enumerate(source.section):
            if declared["id"] in entries:
                raise CatalogError(
                    f"catalog id '{declared['id']}' is declared by "
                    f"{entries[declared['id']]['provider']} and {source.provider}"
                )
            # A user interface without a public address leaves its entry out, with a
            # note: one add-on's missing host never stops the render (#721).
            reason = _unserved(source, index, declared)
            if reason is not None:
                logger.warning("%s: left out of the catalog: %s", source.provider, reason)
                continue
            offered = _offered(declared, index, faults, source.provider)
            entries[declared["id"]] = _entry(source, index, offered, services, tls)
    for page in _core_pages(repo_root, env, core.platform_version or "unversioned"):
        if page["id"] in entries:
            raise CatalogError(
                f"catalog id '{page['id']}' is declared by {entries[page['id']]['provider']} "
                f"and {page['provider']}"
            )
        entries[page["id"]] = page
    old_readers = _old_readers(config_dir, repo_root, env, deployed)
    _without_widgets(entries, old_readers)
    if deployed is None:
        # Only for the installation as saved: an add-on verb's check builds a registration
        # that is not saved yet, and the pairings follow the saved one.
        _apply_azp(config_dir, repo_root, entries)
    notices = [TEST_MODE_NOTICE] if hosted_model.enabled(env) else []
    notices += _apply_ceilings(config_dir, entries, old_readers)

    assert core.addon_api is not None  # skip_reason
    branding, _ = _branding(config_dir)
    four_eyes = four_eyes_in_effect(profile, stored_four_eyes(config_dir))
    try:
        # Both values always (kit platform-services 2.6): a partial block is filled per
        # field by the reader and may then contradict itself.
        delegations = delegation_lifetime.catalog_block(config_dir, env)
    except delegation_lifetime.LifetimeError as exc:
        raise CatalogError(f"delegation lifetime: {exc}") from None
    try:
        models = model_routes.catalog_models(config_dir, repo_root)
    except model_routes.ModelRoutesError as exc:
        raise CatalogError(f"model routes: {exc}") from None
    return {
        "format": SERVICES_FORMAT,
        "generated_at": _stamp(now),
        "addon_api": core.addon_api[1],
        "security_profile": profile,
        "identity": {
            "issuer": env["OIDC_ISSUER"],
            "token_endpoint_internal": env["OIDC_TOKEN_URL"],
            "jwks_uri_internal": env["OIDC_JWKS_URL"],
        },
        "services": [entries[key] for key in sorted(entries)],
        "models": models,
        "branding": branding,
        "approvals": {"four_eyes": four_eyes},
        "platform_notices": notices,
        "delegations": delegations,
    }


def approved_callers(
    config_dir: Path, repo_root: Path, doc: dict | None = None
) -> dict[str, list[str]]:
    """{audience: clients}: the clients of the pairings the realm sync counts and assigns
    for each audience, with the platform's own pairings, sorted. `doc`: the catalog
    being built (the audiences an opt-in of the chat relay may name come from it).
    RealmSyncError for a declaration or pairings file the realm sync refuses."""
    from . import (  # they reach this module
        addon_azp,
        audit_report_account,
        envtree,
        me_area,
        rag_manager_access,
    )
    from . import realm_sync as rs

    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    # The catalog only reads `azp` here; refusing a shared audience is the realm
    # sync's part, so a declaration it refuses does not stop the catalog.
    plan, pairings = rs.installation_plan(
        tree, config_dir, repo_root, catalog_doc=doc, person_policies=False
    )
    counted = (
        pairings
        + audit_report_account.platform_pairings(tree)
        + me_area.platform_pairings(tree)
        + rag_manager_access.platform_pairings(tree)
    )
    found: dict[str, list[str]] = {}
    for audience in sorted({p.audience for p in counted if p.confirmed} | set(plan.service_grants)):
        clients = sorted(addon_azp.released(plan, counted, audience))
        if clients:
            found[audience] = clients
    return found


def _apply_azp(config_dir: Path, repo_root: Path, entries: dict[str, dict]) -> None:
    """Set `azp` of every entry with an audience from approved_callers. A pairings file
    or declaration the realm sync refuses leaves every entry without `azp`: the catalog
    still renders, and the realm sync names the fault."""
    from . import realm_sync as rs  # it imports the render path

    if not any(entry.get("audience") for entry in entries.values()):
        return
    try:
        callers = approved_callers(
            config_dir, repo_root, {"services": list(entries.values())}
        )
    except (rs.RealmSyncError, CatalogError, OSError, ValueError, yaml.YAMLError) as exc:
        logger.warning("approved callers (azp) not rendered: %s", exc)
        return
    for entry in entries.values():
        clients = callers.get(entry.get("audience") or "")
        if not clients:
            continue
        if len(clients) > AZP_MAX:
            logger.warning(
                "entry '%s': %d approved callers, the catalog lists the first %d",
                entry["id"], len(clients), AZP_MAX,
            )
        # Beside `audience`, as the schema lists it; the hash covers the new field.
        fields = {k: v for k, v in entry.items() if k not in ("azp", "content_hash")}
        entry.clear()
        for key, value in fields.items():
            entry[key] = value
            if key == "audience":
                entry["azp"] = clients[:AZP_MAX]
        entry["content_hash"] = content_hash(entry)


def _apply_ceilings(
    config_dir: Path, entries: dict[str, dict], old_readers: list[str]
) -> list[dict]:
    """Lower the classes of `entries` to the operator's confirmed ceilings (never raise
    one) and return the notices of the entries lowered. What is lowered also names the
    declared class, unless one of `old_readers` would refuse the catalog for it."""
    from . import class_ceiling

    try:
        ceilings = class_ceiling.load(config_dir)
    except class_ceiling.CeilingError as exc:
        raise CatalogError(f"data class ceilings: {exc}") from None
    try:
        profile = profile_name(common.parse_env_file(config_dir / ".env"))
        self_approval = four_eyes_in_effect(profile, stored_four_eyes(config_dir)) == "off"
    except (CatalogError, OSError):
        self_approval = False  # an unreadable setting keeps the second person
    notices = []
    lowered = class_ceiling.apply(
        entries, ceilings, self_approval=self_approval, mark=not old_readers
    )
    for entry_id in lowered:
        entries[entry_id]["content_hash"] = content_hash(entries[entry_id])
        notices.append(class_ceiling.notice(entry_id))
    if lowered and old_readers:
        logger.warning(
            "data_class_declared left out of the catalog (%s): %s refuses a catalog "
            "that carries it; the lowered class applies",
            ", ".join(lowered),
            ", ".join(old_readers),
        )
    return notices


def _tls_names(source: Source) -> dict | None:
    """Service -> server certificate names of a module service under `kritis`
    (lib/module_tls.py); None for a provider it does not cover."""
    if not module_tls.covers_provider(source.provider):
        return None
    core = source.provider.startswith("core:")
    module = "core" if core else source.provider
    try:
        return module_tls.server_names(
            source.pki, module, f"{source.provider}: pki", addon=not core
        )
    except module_tls.ModuleTlsError as exc:
        raise CatalogError(str(exc)) from None


def _check_document(doc: dict) -> None:
    try:
        schema_check.validate(doc, exposes.load_schema(exposes.SERVICES_SCHEMA))
    except schema_check.SchemaError as exc:
        parts = exc.path.split("/")
        if len(parts) > 2 and parts[1] == "services":
            entry = doc["services"][int(parts[2])]
            where = "/".join(parts[3:])
            raise CatalogError(
                f"{entry['provider']}: entry '{entry['id']}' cannot be rendered: "
                f"{where or '/'}: {exc.reason}"
            ) from None
        raise CatalogError(f"{SERVICES_FILE}: {exc}") from None


# ─────────────────────────────────────────────────────────────────────────
# files
# ─────────────────────────────────────────────────────────────────────────


def platform_dir(config_dir: Path, *, create: bool = True) -> Path:
    path = config_dir / CATALOG_DIR
    if create:
        common.ensure_dir(path)
        os.chmod(path, 0o755)  # modules read it under their own uid
    return path


def _write(path: Path, data: bytes) -> None:
    """Write beside the file and rename it into place, so a module reads the old or the
    new file, never a part; modules mount the directory, so the new inode is seen."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), 0o644)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _read_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _serialize(doc: dict) -> bytes:
    data = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(data) > MAX_BYTES:
        raise CatalogError(f"{SERVICES_FILE} would be larger than {MAX_BYTES} bytes")
    return data


def _without_stamp(doc: object) -> object:
    if isinstance(doc, dict):
        return {k: v for k, v in doc.items() if k != "generated_at"}
    return doc


def _change(name: str, action: str, operation: str, effect: str = "write"):
    from . import realm_sync as rs  # it imports the render path

    return rs.Change("file", f"{CATALOG_DIR}/{name}", action, operation, effect=effect)


def _audit_log(config_dir: Path):
    """An open audit log, before anything is written: an outbox that cannot be appended
    to stops the render (realm_sync.AuditLog)."""
    from . import realm_sync as rs  # it imports the render path

    try:
        return rs.AuditLog(rs.audit_path(config_dir), rs.new_correlation_id(), writer=WRITER)
    except (rs.RealmSyncError, OSError) as exc:
        raise CatalogError(f"the audit outbox cannot be written: {exc}") from None


def write_platform_file(
    config_dir: Path, name: str, data: bytes, action: str, operation: str
) -> None:
    """Write another file of `platform/` the way the catalog writes its own: atomically,
    readable for the modules, with one audit row."""
    path = platform_dir(config_dir) / name
    with _audit_log(config_dir) as audit:
        change = _change(name, action, operation)
        try:
            _write(path, data)
        except OSError:
            audit.write(change, "error", "io", host=True)
            raise
        audit.write(change, "allowed", host=True)


def check(config_dir: Path, repo_root: Path, deployed: dict) -> None:
    """Raise CatalogError if the installation `deployed` describes would have no valid
    catalog; write nothing. Some declarations are only wrong next to the others (an id
    another module declares, an address service missing from compose), so an add-on verb
    checks the whole prospective installation before it saves deployment.yaml: once saved,
    every render would fail. A UI surface without a public host is left out, not refused."""
    doc = build(config_dir, repo_root, deployed=deployed)
    if doc is not None:
        _check_document(doc)
        _serialize(doc)


def _core_compose_names(repo_root: Path, profiles: set[str]) -> set[str]:
    """Service and container names of the core services of the active profiles (a
    service without profiles always runs)."""
    names: set[str] = set()
    root = repo_root / "src" / "docker-compose.yml"
    if not root.is_file():
        return names
    for path in compat.compose_files(root):
        if not path.is_file():
            continue
        for service, body in _compose_services(path, "core").items():
            body = body or {}
            wanted = set(body.get("profiles") or ())
            if wanted and not wanted & profiles:
                continue
            names.add(str(service))
            container = body.get("container_name")
            if isinstance(container, str) and "$" not in container:
                names.add(container)
    return names


def _addon_compose_names(path: Path, where: str) -> set[str]:
    names: set[str] = set()
    if not path.is_file():
        return names  # an add-on without compose file runs no server
    for service, body in _compose_services(path, where).items():
        names.add(str(service))
        container = (body or {}).get("container_name")
        if isinstance(container, str) and "$" not in container:
            names.add(container)
    return names


def module_names(repo_root: Path, deployed: dict | None) -> set[str]:
    """The names that stand for modules: the active add-ons of `deployed` and the
    components of the suite matrix of the checkout (lib/suite.py)."""
    names = {
        str(e["name"]) for e in deployment.active_addons(deployed or {}) if e.get("name")
    }
    try:
        matrix = suite.load_matrix(repo_root)
    except suite.SuiteError:
        matrix = None
    if matrix:
        names.update(str(c) for c in matrix["components"])
    return names


def audience_refusals(
    provider: str, section: object, modules: set[str], register=None
) -> list[str]:
    """Why add-on `provider` may not serve the audiences its `exposes` names
    (`realm_sync.audience_claim_refusal`): an audience the core owns or another module
    owns in the naming register. Empty when every audience is its own."""
    from . import realm_sync as rs  # it imports the render path

    if register is None:
        register = rs.load_register()
    found = []
    for declared in section if isinstance(section, list) else ():
        if not isinstance(declared, dict):
            continue
        reason = rs.audience_claim_refusal(
            register, provider, declared.get("audience"), modules - {provider}
        )
        if reason is not None and reason not in found:
            found.append(reason)
    return found


def _unchecked_audiences(provider: str, section: object, register) -> list[str]:
    """While the names of installed add-ons cannot be used, nobody knows whose an audience
    outside the platform register is: no add-on takes one."""
    named = {
        e["audience"] for e in (section if isinstance(section, list) else ())
        if isinstance(e, dict) and isinstance(e.get("audience"), str)
    }
    return [
        f"{provider}: audience '{audience}' cannot be checked: {register.degraded}"
        for audience in sorted(named - register.audiences)
    ]


def conflicts(config_dir: Path, repo_root: Path, deployed: dict, name: str) -> list[str]:
    """What add-on `name` would duplicate in the installation `deployed` describes: a
    catalog `id` another provider declares, an audience another service serves or that
    the naming register gives the core or another module (`audience_refusals`), a
    service or container name another provider (core profile or add-on) already uses.
    Two servers under one address are never valid (PLT-54), so `addon install|start`
    refuse them whatever the catalog's other preconditions (identity provider, contract
    generation). Only conflicts that involve `name` are reported. Empty when there is
    none."""
    env = common.parse_env_file(config_dir / ".env")
    profiles = _profiles(env) | {
        str(p) for p in ((deployed.get("core") or {}).get("profiles") or [])
    }
    ids: dict[str, str] = {}
    audiences: dict[str, tuple[str, str]] = {}
    owners: dict[str, str] = {
        service: "core" for service in _core_compose_names(repo_root, profiles)
    }
    found: list[str] = []

    def claim_exposes(provider: str, section: object) -> None:
        if not isinstance(section, list):
            return
        for declared in section:
            if not isinstance(declared, dict):
                continue
            catalog_id = declared.get("id")
            if isinstance(catalog_id, str):
                other = ids.setdefault(catalog_id, provider)
                if other != provider and name in (other, provider):
                    found.append(f"catalog id '{catalog_id}' is declared by {other} and {provider}")
            audience = declared.get("audience")
            address = declared.get("address")
            service = address.get("service") if isinstance(address, dict) else None
            if isinstance(audience, str):
                server = (provider, str(service or ""))
                other_server = audiences.setdefault(audience, server)
                if other_server != server and name in (other_server[0], provider):
                    found.append(
                        f"audience '{audience}' is served by {_server(other_server)} and "
                        f"{_server(server)}"
                    )

    for profile, directory in CORE_PROFILES.items():
        path = repo_root / directory / "exposes.yaml"
        if profile in profiles and path.is_file():
            try:
                doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            except yaml.YAMLError:
                continue  # the render names it; the add-on is not the cause
            if isinstance(doc, dict):
                claim_exposes(f"core:{profile}", doc.get("exposes"))
    for profile, relative in CORE_PAGES.items():
        if profile in profiles and (repo_root / relative).is_file():
            try:
                page = _page(repo_root / relative, f"core:{profile}")
            except CatalogError:
                continue  # the render names it; the add-on is not the cause
            claim_exposes(f"core:{profile}", [page])
    for entry in deployment.active_addons(deployed):
        provider = str(entry.get("name") or "")
        addon_path = deployment.resolve_addon_path(entry, repo_root)
        manifest, _ = deployment.load_addon_manifest(addon_path)
        if not provider or manifest is None:
            continue
        claim_exposes(provider, manifest.get("exposes"))
        if provider == name:
            from . import realm_sync as rs  # it imports the render path

            register = rs.reading_register(config_dir)
            found.extend(
                f"{provider}: {reason}" for reason in audience_refusals(
                    provider, manifest.get("exposes"), module_names(repo_root, deployed),
                    register,
                )
            )
            if register.degraded:
                found.extend(_unchecked_audiences(provider, manifest.get("exposes"), register))
        for service in sorted(_addon_compose_names(addon_path / "docker-compose.yml", provider)):
            other = owners.setdefault(service, provider)
            if other != provider and name in (other, provider):
                label = "the core" if other == "core" else other
                found.append(f"service name '{service}' is used by {label} and {provider}")
    return found


def _server(server: tuple[str, str]) -> str:
    provider, service = server
    return f"{provider}/{service}" if service else provider


def _audit_test_grants(config_dir: Path, repo_root: Path, doc: dict) -> None:
    """One audit row per render for what the catalog offers only because the root `.env`
    lists the add-on as an unverified test add-on (lib/provenance.py)."""
    from . import provenance  # it imports the realm sync and the render path

    env = common.parse_env_file(config_dir / ".env")
    listed = provenance.test_addons(env) & {e["provider"] for e in doc["services"]}
    if listed:
        found = provenance.installed(config_dir, repo_root, env)
        provenance.audit_test_grants(
            config_dir, sorted(n for n in listed if n in found and found[n].test)
        )


def render(config_dir: Path, repo_root: Path, now: datetime | None = None) -> bool:
    """Render `platform/services.json` (and an empty `groups.json` until `realm sync`
    writes the groups). Returns True when services.json was written. Raises
    CatalogError, leaving every file unchanged, for a declaration or result that does
    not pass the checks."""
    doc = build(config_dir, repo_root, now)
    if doc is None:
        logger.warning("platform catalog not rendered: %s", skip_reason(config_dir, repo_root))
        return False
    _check_document(doc)
    data = _serialize(doc)
    _, logo = _branding(config_dir)

    platform = platform_dir(config_dir)
    # Every file written here is one audit row, made on the host without a token.
    writes: list[tuple[object, Callable[[], object]]] = []
    logo_path = platform / LOGO_FILE
    if logo is None:
        if logo_path.exists() or logo_path.is_symlink():
            writes.append((
                _change(LOGO_FILE, "brand logo removed", "brand_logo_delete", "delete"),
                lambda: logo_path.unlink(missing_ok=True),
            ))
    elif not logo_path.is_file() or logo_path.read_bytes() != logo:
        writes.append((
            _change(LOGO_FILE, "brand logo written", "brand_logo_write"),
            lambda: _write(logo_path, logo),
        ))
    if not (platform / GROUPS_FILE).is_file():
        # Modules mount the file before the first realm sync writes the groups.
        writes.append((
            _change(GROUPS_FILE, "empty group list written", "platform_groups.write"),
            lambda: write_groups(config_dir, [], now=now),
        ))
    path = platform / SERVICES_FILE
    services_changed = _without_stamp(_read_json(path)) != _without_stamp(doc)
    if services_changed:
        writes.append((
            _change(
                SERVICES_FILE,
                f"platform catalog written ({len(doc['services'])} entries)",
                "services_write",
            ),
            lambda: _write(path, data),
        ))
    if doc["services"]:
        _audit_test_grants(config_dir, repo_root, doc)
    if not writes:
        return False
    with _audit_log(config_dir) as audit:
        for change, write in writes:
            try:
                write()
            except OSError:
                audit.write(change, "error", "io", host=True)
                raise
            audit.write(change, "allowed", host=True)
    return services_changed


# ─────────────────────────────────────────────────────────────────────────
# groups.json
# ─────────────────────────────────────────────────────────────────────────


def _attribute(group: dict, name: str) -> str | None:
    values = (group.get("attributes") or {}).get(name)
    if isinstance(values, list) and values and isinstance(values[0], str) and values[0]:
        return values[0]
    return None


def _group_row(group: dict) -> dict:
    name = group.get("name") if isinstance(group.get("name"), str) else ""
    de = _attribute(group, "papaia.display_name.de") or name
    en = _attribute(group, "papaia.display_name.en") or name
    return {
        "id": group.get("id"),
        "path": group.get("path"),
        "display_name": _text({"de": de, "en": en}),
        "technical": _attribute(group, "papaia.technical") == "true",
    }


def groups_from_realm(call, page: int = GROUP_PAGE) -> list[dict]:
    """The realm's groups as rows of groups.json, sorted by path. `call` is the Admin
    API of the realm (read with the rights papaia-ctl has on the host). Only `id`,
    `path`, the display name and the `papaia.technical` attribute are taken; members,
    other attributes and role mappings are never read into the rows. A group whose id
    or path the format cannot carry is left out and noted."""
    schema = exposes.load_schema(exposes.GROUPS_SCHEMA)
    rows: list[dict] = []

    def level(parent: str | None) -> None:
        first = 0
        while True:
            query = f"briefRepresentation=false&first={first}&max={page}"
            path = (
                f"/groups?{query}"
                if parent is None
                else f"/groups/{urllib.parse.quote(parent, safe='')}/children?{query}"
            )
            batch = call("GET", path) or []
            for group in batch:
                if not isinstance(group, dict):
                    continue
                row = _group_row(group)
                try:
                    schema_check.validate(row, schema, "#/$defs/Group")
                except schema_check.SchemaError as exc:
                    print(f"  note: a group ({exc}) is not in the group list", flush=True)
                    continue
                rows.append(row)
                if len(rows) > 5000:
                    raise CatalogError("the realm has more than 5000 groups")
                if group.get("subGroupCount", 1):
                    level(row["id"])
            if len(batch) < page:
                return
            first += page

    level(None)
    rows.sort(key=lambda r: r["path"])
    ids = [r["id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise CatalogError("the realm reports a group id twice")
    return rows


def current_groups(config_dir: Path) -> list | None:
    doc = _read_json(platform_dir(config_dir, create=False) / GROUPS_FILE)
    return doc.get("groups") if isinstance(doc, dict) else None


def write_groups(config_dir: Path, groups: list[dict], now: datetime | None = None) -> bool:
    """Write groups.json when the groups differ from the file; returns True if written."""
    if current_groups(config_dir) == groups:
        return False
    doc = {"format": GROUPS_FORMAT, "generated_at": _stamp(now), "groups": groups}
    try:
        schema_check.validate(doc, exposes.load_schema(exposes.GROUPS_SCHEMA))
    except schema_check.SchemaError as exc:
        raise CatalogError(f"{GROUPS_FILE}: {exc}") from None
    _write(platform_dir(config_dir) / GROUPS_FILE, _serialize(doc))
    return True
