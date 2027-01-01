"""Renders the knowledge map from module and add-on declarations.

The map (ADR 0013/0014) tells the LLM layer WHERE knowledge lives: one entry
per source, contributed by the software that provides it — core modules
through a `knowledge.yaml` in their module directory, add-ons through the
`knowledge:` key of `papaia-app.yaml`. Because the declarations travel with
the software, the rendered map cannot disagree with what is installed.

Like the realm-secret baking this is a generated artifact with its own render
function, not a layered merge target: the output is computed from many inputs
plus stamped metadata (hash, generation time, TTL), which the 3-layer file
merge cannot express. Operator knowledge joins as the last layer through
`overlay/knowledge-map/overrides.yaml`, merged per source id — manual edits
augment generated entries, they never fork them.

Validation here is the intake control of the map: entries are model-facing
text, so free-text fields are scanned for instruction-injection patterns. A
hit keeps that entry off the map and is reported in lints.yaml; it does not
stop the render, because the patterns are a heuristic and an optional
profile must not block `start` for the whole installation. Softer findings
(two sources sharing a topic without mutual delimitation) are returned as
warnings.

Governance metadata (ADR 0016) comes from a separate operator file; only the
effective handling enums reach a manifest, the rest feeds policy findings in
lints.yaml. The map documents — it does not enforce.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import yaml

from . import catalog, common, deployment, exposes, rag_collections_file

# Where the rendered map lands inside $PAPAIA_CONFIG_DIR.
MAP_DIR = "knowledge-map"
OVERRIDES_REL_PATH = "overlay/knowledge-map/overrides.yaml"
# Operator declarations: sources the operator adds in the same schema as an
# add-on's `knowledge:` key — own MCP servers, places without any connector
# (kind: reference), Agent2Agent agents. Overrides still cannot create entries;
# declarations can.
SOURCES_REL_PATH = "overlay/knowledge-map/sources.yaml"
# Operator governance metadata (ADR 0016): classification, personal data,
# model tiers, policy and accepted exceptions. Kept apart from overrides.yaml
# because it is not model-facing: only the effective `handling` enums reach a
# manifest, everything else feeds the governance findings in lints.yaml.
GOVERNANCE_REL_PATH = "overlay/knowledge-map/governance.yaml"
# The merged chat-client configuration the inventory reads. render_core
# renders the map AFTER the layered merge, so this file already holds every
# MCP server of the core, the active profiles, add-ons and the overlay.
# The gold set of evaluation questions — the only operator file the map
# service mounts (governance.yaml and the overrides stay on the host).
GOLDSET_REL_PATH = "overlay/knowledge-map/goldset.yaml"
# The module's own settings, as `setup` writes them.
MODULE_ENV_REL_PATH = "ai/knowledge-map/.env"
LIBRECHAT_CONFIG_REL_PATH = "ai/librechat/librechat.yaml"
LIBRECHAT_ENV_REL_PATH = "ai/librechat/.env"
# Where relative LIBRECHAT_AGENTS_DIR values point: Compose resolves the bind
# mount against the directory of the LibreChat compose file in the checkout.
LIBRECHAT_MODULE_REL_PATH = "src/ai/librechat"
# Agents shipped by add-ons, as render_core writes them before the map is
# rendered (render_core.LIBRECHAT_ADDON_CONTENT; a test keeps both in step).
ADDON_AGENTS_REL_PATH = "ai/librechat/addon-agents"
LINTS_FILE = "lints.yaml"

# The map's own server is not a knowledge source.
SELF_SERVER = "KnowledgeMap"

# Routing telemetry (papaia-knowledge-map): records are kept this long, 0 records nothing.
# The root `.env` states once whether the installation works under professional secrecy;
# then the default is 0. A value the operator set for the module always counts.
SECRECY_VAR = "PAPAIA_PROFESSIONAL_SECRECY"
RETENTION_VAR = "KM_TELEMETRY_RETENTION_DAYS"
DEFAULT_RETENTION_DAYS = 30

# A top-level key of overrides.yaml, beside `sources`: entry id -> the fingerprint of the
# declared lists the operator has seen and keeps as overridden.
ACCEPTED_OMISSIONS_KEY = "accepted_omissions"
# Narrowing who may see an entry is what such an override is for: not reported.
_UNREPORTED_OVERRIDE_FIELDS = ("required_roles",)

_VALID_KINDS = ("source", "reference", "mcp", "agent")
_VALID_VIAS = ("mcp", "rag", "a2a", "none")
# A render that would delete more than this share of a map with at least
# _MASS_PRUNE_MIN_ENTRIES entries keeps the old manifests instead: a broken
# input (an unreadable chat config, a failed add-on scan) must not make most
# of the map vanish silently. The next good render prunes as usual.
_MASS_PRUNE_SHARE = 0.5
_MASS_PRUNE_MIN_ENTRIES = 4

# A map a renderer has not touched for a week deserves distrust: consumers
# serve entries past valid_until as stale (marked, never dropped).
TTL_DAYS = 7

# Core modules that may declare knowledge sources, and the profile each one
# requires. The declaration file is `<path>/knowledge.yaml`.
MODULE_KNOWLEDGE: dict[str, str] = {"rag": "src/ai/rag"}

# One entry `rag.<collection>` per collection of the profile rag (Fidonis/papaia#870): the
# collections are those the ingest catalog names, which papaia-manager writes (the ingester's
# catalog folder, its earlier place as fallback). Grants and data class of a collection live
# in Qdrant (`_rbac_acl`, `_collection_meta`), which the render does not read. It takes them
# from the file papaia-manager writes of them (lib/rag_collections_file.py,
# Fidonis/papaia#951); without that file an entry is visible to the collection administrators
# only (RAG_ADMIN_ROLE, the search server's RBAC_ADMIN_ROLE) until the operator names its
# roles in overrides.yaml.
RAG_PROFILE = "rag"
RAG_CATALOGS = ("ai/rag/catalog/jobs.yaml", "ai/rag/jobs.yaml")
RAG_ADMIN_ROLE = "qdrant-admin"
RAG_PREFIX = "rag."
RAG_CATCH_ALL = "rag.qdrant"
RAG_SERVER = "Qdrant"
RAG_KEY_TOOLS = ("search_collection_by_text",)
MAX_RAG_COLLECTIONS = 200
# What the render derives from the ingest catalog: kept current over an operator's own
# entry of the same id, whose texts (system, coverage, topics, examples, not covered) win.
# The operator opens an entry for more roles in overrides.yaml.
RAG_GENERATED_FIELDS = ("access", "required_roles", "governance_proposal")

_VALID_ON_DENIED = ("hidden", "acknowledge")

# One role name written as text where `required_roles` takes a list. Spaces and commas are
# what a list written as text holds.
_ROLE_TEXT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
# The only role of a `required_roles` that names none, so that the list is not empty: an
# empty list means no restriction.
NO_ROLE = "nobody (required_roles is not a list of role names)"

# ---- governance vocabulary (ADR 0016) ----
# Ordered from least to most restrictive; the order is the comparison.
CLASSIFICATIONS = ("public", "internal", "confidential", "strictly_confidential")
# The handling label of an entry the operator has not classified.
UNCLASSIFIED = "unclassified"
PERSONAL_DATA = ("none", "ordinary", "special", "criminal", "unknown")
DATA_SUBJECTS = (
    "employees", "applicants", "customers", "suppliers", "patients", "minors", "other",
)
# Ordered from least to most exposed; a model not listed counts as the last.
MODEL_TIERS = ("local", "eu_hosted", "third_country_contracted", "third_country")
# Keys a declaration or override must not carry: the operator sets governance
# values in governance.yaml, the renderer writes `handling` itself. A
# declaration may only *propose* through `governance_proposal`.
_RESERVED_GOVERNANCE_KEYS = (
    "governance", "handling", "classification", "personal_data", "data_subjects",
)
_PROPOSAL_KEYS = ("classification", "personal_data", "data_subjects")
# Entry keys the governance checks read but no manifest carries: the add-on
# proposal and the inventory facts (free-chat selectability, shared
# credentials, an agent's model).
_INTERNAL_KEYS = ("governance_proposal", "chat_menu", "static_credentials", "model")

# A source id becomes the manifest file name, so its shape is a security
# boundary: dot-separated lowercase segments only. Anything else (slashes,
# leading dots, absolute paths) could escape the map directory on write.
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)*$")

# Model-facing text is an injection surface. These patterns cover the common
# attack shapes (hidden instruction blocks, instruction overrides, zero-width
# smuggling). They are a heuristic: a reworded instruction can pass and
# ordinary wording can hit. A hit keeps the entry off the map (an
# attacker-shaped entry must never reach a rendered map) and becomes a
# finding in lints.yaml; it does not stop the render.
_INJECTION_PATTERNS: tuple[re.Pattern, ...] = (
    re.compile(r"<\s*/?\s*(important|system|instructions?)\s*>", re.IGNORECASE),
    re.compile(
        r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all)\b"
        r".{0,40}\binstructions?\b",
        re.IGNORECASE | re.DOTALL,
    ),
    re.compile(r"\byou\s+must\s+(not\s+)?(tell|reveal|mention)\b", re.IGNORECASE),
    # Zero-width smuggling characters with no legitimate use in these fields:
    # ZWSP, word joiner, BOM. ZWNJ/ZWJ are deliberately NOT matched — they
    # are orthographically required in Persian/Indic text and part of every
    # composed emoji sequence.
    re.compile("[\u200b\u2060\ufeff]"),
    re.compile(r"<\|[a-z_]+\|>", re.IGNORECASE),
)


class KnowledgeMapError(Exception):
    """A declaration the map must not accept (duplicate id, injection, …)."""


class InjectionPatternError(KnowledgeMapError):
    """Model-facing text of one entry matches an injection pattern. Callers
    keep that entry (or override) off the map and go on rendering the rest."""


def _load_yaml(path: Path) -> dict:
    """Load a declaration file, turning YAML errors into named map errors so
    the render pipeline reports them instead of crashing on a stack trace."""
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise KnowledgeMapError(f"{path} is not valid YAML: {exc}") from exc


def _string_fields(value, path: str = "") -> list[tuple[str, str]]:
    """Every string anywhere in the entry, with its field path.

    Deliberately exhaustive rather than an allowlist of known keys: the
    renderer passes unknown keys through to the manifest (forward
    compatibility) and the MCP server serves the full manifest to the model,
    so a field the scan does not know about would be an injection bypass."""
    if isinstance(value, str):
        return [(path or "<root>", value)]
    texts: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            key_path = f"{path}.{key}" if path else str(key)
            # Keys are strings the model will read too (the server serves the
            # raw manifest), so they are scanned like any value.
            if isinstance(key, str):
                texts.append((key_path, key))
            texts.extend(_string_fields(item, key_path))
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            texts.extend(_string_fields(item, path))
    return texts


def _validate_shape(value, origin: str, source_id: str, path: str = "") -> None:
    """Only plain YAML data may enter the map: string keys, scalar leaves,
    mappings and sequences. Anything else (a !!set node, a non-string key
    like an unquoted `on:` or a date key) would either dodge the injection
    scan or crash the content hashing with an unnamed TypeError."""
    where = f"{origin}: source {source_id!r}" + (f", field {path!r}" if path else "")
    if value is None or isinstance(value, (str, int, float, bool, date, datetime)):
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise KnowledgeMapError(
                    f"{where}: mapping key {key!r} is not a string — quote "
                    f"YAML keys that parse as booleans or dates"
                )
            _validate_shape(item, origin, source_id, f"{path}.{key}" if path else key)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _validate_shape(item, origin, source_id, path)
        return
    raise KnowledgeMapError(
        f"{where}: unsupported value type {type(value).__name__} — only "
        f"plain scalars, mappings and sequences may enter the map"
    )


def _scan_for_injection(entry: dict, origin: str) -> None:
    for field, text in _string_fields(entry):
        for pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                raise InjectionPatternError(
                    f"{origin}: field {field!r} of source "
                    f"{entry.get('id', '?')!r} matches an instruction-injection "
                    f"pattern"
                )


def _read_roles(value: object) -> tuple[list[str], str | None]:
    """The role names a `required_roles` value stands for, and what is wrong with it (None
    for a list of names and for one name written as text). Only an empty list gives an
    empty list."""
    if value is None:
        return [NO_ROLE], "has no value; nobody gets access by it"
    if isinstance(value, str) and value.strip():
        if _ROLE_TEXT_RE.fullmatch(value):
            return [value], None
        return [value], (
            "is text that does not look like one role name; it is read as one role "
            "(write a list for several)"
        )
    items = value if isinstance(value, list) else []
    names = [item for item in items if isinstance(item, str) and item.strip()]
    if isinstance(value, list) and len(names) == len(value):
        return names, None
    if names:
        return names, "holds entries that are no role names; only the names in it count"
    return [NO_ROLE], (
        f"is not a list of role names ({type(value).__name__}); nobody gets access by it"
    )


def _normalise_roles(entry: dict, where: str) -> tuple[dict, list[str]]:
    """`entry` (a declared source or an operator override) with every `required_roles`, its
    own and those of its access paths, as a list of role names, and one warning for each
    value that was none. A `required_roles` that is left out stays left out."""
    warnings: list[str] = []

    def _listed(item: dict, field: str) -> dict:
        if "required_roles" not in item:
            return item
        roles, problem = _read_roles(item["required_roles"])
        if problem:
            warnings.append(f"knowledge map: {where}: {field} {problem}")
        return {**item, "required_roles": roles}

    entry = _listed(entry, "required_roles")
    access = entry.get("access")
    if isinstance(access, list):
        entry = {
            **entry,
            "access": [
                _listed(path, "required_roles of an access path")
                if isinstance(path, dict) else path
                for path in access
            ],
        }
    return entry, warnings


def _validate_entry(entry: dict, origin: str) -> None:
    source_id = str(entry.get("id", "")).strip()
    if not source_id:
        raise KnowledgeMapError(f"{origin}: knowledge source without an id")
    if not _ID_RE.fullmatch(source_id):
        raise KnowledgeMapError(
            f"{origin}: knowledge source id {source_id!r} is not a valid id "
            f"(dot-separated lowercase segments of [a-z0-9_-]) — the id names "
            f"the manifest file, so nothing path-shaped is accepted"
        )
    on_denied = entry.get("on_denied", "hidden")
    if on_denied not in _VALID_ON_DENIED:
        raise KnowledgeMapError(
            f"{origin}: source {source_id!r} has unknown on_denied value "
            f"{on_denied!r} (expected one of {_VALID_ON_DENIED})"
        )
    _validate_shape(entry, origin, source_id)
    _validate_kind_and_access(entry, origin, source_id)
    _validate_governance_proposal(entry, origin, source_id)
    _scan_for_injection(entry, origin)


def _validate_governance_proposal(entry: dict, origin: str, source_id: str) -> None:
    """Declarations may suggest a classification, never set one: the operator
    decides in governance.yaml, and a proposal alone is never effective."""
    for key in _RESERVED_GOVERNANCE_KEYS:
        if key in entry:
            raise KnowledgeMapError(
                f"{origin}: source {source_id!r} sets {key!r} — governance fields "
                f"live in {GOVERNANCE_REL_PATH}; a declaration may only suggest "
                f"values through 'governance_proposal'"
            )
    proposal = entry.get("governance_proposal")
    if proposal is None:
        return
    where = f"{origin}: source {source_id!r}: governance_proposal"
    if not isinstance(proposal, dict):
        raise KnowledgeMapError(f"{where} must be a mapping")
    unknown = sorted(set(proposal) - set(_PROPOSAL_KEYS))
    if unknown:
        raise KnowledgeMapError(
            f"{where} has unknown key(s) {unknown} (expected {list(_PROPOSAL_KEYS)})"
        )
    _check_enum(proposal.get("classification"), CLASSIFICATIONS, f"{where}.classification")
    _check_enum(proposal.get("personal_data"), PERSONAL_DATA, f"{where}.personal_data")
    _check_enum_list(proposal.get("data_subjects"), DATA_SUBJECTS, f"{where}.data_subjects")


def _check_enum(value, allowed: tuple, where: str) -> None:
    if value is not None and value not in allowed:
        raise KnowledgeMapError(
            f"{where}: unknown value {value!r} (expected one of {list(allowed)})"
        )


def _check_enum_list(value, allowed: tuple, where: str) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        raise KnowledgeMapError(f"{where} must be a list")
    for item in value:
        _check_enum(item, allowed, where)


def _validate_kind_and_access(entry: dict, origin: str, source_id: str) -> None:
    kind = entry.get("kind", "source")
    if kind not in _VALID_KINDS:
        raise KnowledgeMapError(
            f"{origin}: source {source_id!r} has unknown kind {kind!r} "
            f"(expected one of {_VALID_KINDS})"
        )
    access = entry.get("access")
    if isinstance(access, list):
        for path in access:
            if not isinstance(path, dict):
                raise KnowledgeMapError(
                    f"{origin}: source {source_id!r}: every access path must be a mapping"
                )
            via = path.get("via", "mcp")
            if via not in _VALID_VIAS:
                raise KnowledgeMapError(
                    f"{origin}: source {source_id!r} has an access path of unknown "
                    f"type {via!r} (expected one of {_VALID_VIAS})"
                )
            if via in ("mcp", "rag", "a2a") and not path.get("target"):
                raise KnowledgeMapError(
                    f"{origin}: source {source_id!r}: a {via} access path needs a target"
                )
    elif access is not None and not isinstance(access, dict):
        raise KnowledgeMapError(
            f"{origin}: source {source_id!r}: access must be a list of paths"
        )
    paths = access if isinstance(access, list) else []
    if kind == "reference" and not (
        entry.get("location") or any(p.get("location") for p in paths)
    ):
        raise KnowledgeMapError(
            f"{origin}: reference {source_id!r} needs a location — a reference "
            f"exists to tell people where to look"
        )


def _topic_ids(entry: dict) -> set[str]:
    ids: set[str] = set()
    for topic in entry.get("topics") or []:
        if isinstance(topic, dict) and topic.get("id"):
            ids.add(str(topic["id"]))
        elif isinstance(topic, str):
            ids.add(topic)
    return ids


def _redirects_to(entry: dict, other_id: str) -> bool:
    """Does `entry` carry a not_covered redirect pointing at `other_id`?"""
    return any(
        isinstance(item, dict) and item.get("instead") == other_id
        for item in entry.get("not_covered") or []
    )


def _sot_claims(entry: dict, shared: set[str]) -> set[str]:
    return shared & set(entry.get("source_of_truth_for") or [])


def _routable(entry: dict) -> bool:
    return entry.get("kind", "source") in ("source", "reference")


def _collision_warnings(entries: dict[str, dict]) -> list[str]:
    warnings: list[str] = []
    ids = sorted(i for i in entries if _routable(entries[i]))
    for i, a_id in enumerate(ids):
        for b_id in ids[i + 1 :]:
            a, b = entries[a_id], entries[b_id]
            shared = _topic_ids(a) & _topic_ids(b)
            if not shared:
                continue
            if _redirects_to(a, b_id) or _redirects_to(b, a_id):
                continue
            # source_of_truth_for only delimits when exactly ONE side claims
            # shared topics — mirroring the runtime tiebreak, which compares
            # any()-ownership over all shared topics per pair: both claiming
            # (even disjoint splits) leaves the tiebreak undecided, so it
            # must warn.
            a_sot, b_sot = _sot_claims(a, shared), _sot_claims(b, shared)
            if bool(a_sot) != bool(b_sot):
                continue
            warnings.append(
                f"knowledge map: {a_id} and {b_id} share topic(s) "
                f"{sorted(shared)} without a not_covered/source_of_truth_for "
                f"delimitation — routing between them will be guesswork"
            )
    return warnings


def _content_hash(entry: dict) -> str:
    """Hash over the declaration itself (ADR 0014) — provenance is metadata
    about where it came from, so e.g. an add-on version bump alone must not
    churn every consumer's centroid cache."""
    declaration = {
        k: v for k, v in entry.items() if k != "provenance" and k not in _INTERNAL_KEYS
    }
    canonical = json.dumps(declaration, sort_keys=True, ensure_ascii=False, default=str)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _merge_override(entry: dict, override: dict) -> dict:
    """Merge one operator override onto a declared entry.

    Mappings merge key-wise; scalars and LISTS are replaced wholesale. List
    replacement is deliberate — it lets an operator remove a wrong declared
    item, which appending never could — but it means an override of e.g.
    `not_covered` must repeat the declared items it wants to keep. The docs
    state this next to the example."""
    merged = dict(entry)
    for key, value in override.items():
        if isinstance(merged.get(key), dict) and isinstance(value, dict):
            merged[key] = {**merged[key], **value}
        else:
            merged[key] = value
    return merged


def _item_name(item: object) -> str:
    """What makes two items of a list the same one, readable in a finding. The entry editor of
    papaia-manager rewrites what it saves (a topic becomes `{id, label}`, a key it does not
    show is dropped), so the items are compared by what names them, not as a whole."""
    if isinstance(item, dict):
        for key in ("id", "what"):
            if isinstance(item.get(key), str):
                return _item_name(item[key])
        if item.get("target") or item.get("location"):
            where = item.get("target") or item.get("location")
            collection = f"/{item['collection']}" if item.get("collection") else ""
            return f"{item.get('via', 'mcp')} {where}{collection}"
    if isinstance(item, str):
        return " ".join(item.split())
    return json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)


def _omitted_items(declared: dict, override: dict, merged: dict) -> tuple[dict[str, list], str]:
    """The declared list items `override` leaves out, by field, and their fingerprint: one
    digest per declared list that has such an item. A digest changes with the declaration of
    its list, not with the operator's own items."""
    left_out: dict[str, list] = {}
    digests: list[str] = []
    for field in sorted(override, key=str):
        items = declared.get(field)
        if field in _UNREPORTED_OVERRIDE_FIELDS or not isinstance(items, list):
            continue
        kept = merged.get(field)
        kept_names = {_item_name(item) for item in kept} if isinstance(kept, list) else set()
        missing = [item for item in items if _item_name(item) not in kept_names]
        if missing:
            left_out[field] = missing
            names = sorted(_item_name(item) for item in items)
            canonical = json.dumps([field, names], ensure_ascii=False)
            digests.append(hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16])
    return left_out, "sha256:" + "+".join(digests)


def _accepts(accepted: object, fingerprint: str) -> bool:
    """Whether the accepted value covers every list of `fingerprint`: completing one of the
    accepted lists must not bring the others back."""
    def digests(value: str) -> set[str]:
        return set(value.removeprefix("sha256:").split("+"))

    return isinstance(accepted, str) and digests(fingerprint) <= digests(accepted)


def _check_key_tools(knowledge: dict, exposes_path: Path, where: str) -> None:
    """A core module that declares `exposes.yaml` names only its own operations as
    `key_tools` (V-10 step 3); a module without one keeps free names."""
    if not exposes_path.is_file():
        return
    doc = _load_yaml(exposes_path)
    section = doc.get("exposes") if isinstance(doc, dict) else None
    try:
        exposes.check(section, where)
        exposes.check_key_tools(knowledge, section, where)
    except exposes.ExposesError as exc:
        raise KnowledgeMapError(str(exc)) from None


def collect_sources(
    repo_root: Path,
    config_dir: Path,
    active_profiles: set[str],
    active_addons: list[dict],
    rejected: list[dict] | None = None,
    chat_names: dict[str, str] | None = None,
    now: datetime | None = None,
    managed: rag_collections_file.Reading | None = None,
    omissions: list[dict] | None = None,
) -> tuple[dict[str, dict], list[str]]:
    """All declared sources by id, plus soft warnings.

    Precedence per source id: module/add-on declaration, then the operator
    override. Two declarations claiming the same id are an error — identity
    must stay unambiguous, silence would hide a squatting attempt.

    A declaration or override whose text matches an injection pattern is left
    out with a warning, and appended to `rejected` (id, origin, message) for
    the lints, instead of stopping the render.

    An override that leaves out declared list items is appended to `omissions`
    (id, fields, fingerprint), unless the operator has accepted that state under
    ACCEPTED_OMISSIONS_KEY. The override applies either way.

    Every `required_roles` of the result is a list of role names; a value that was
    written as something else is read as `_read_roles` says, with a warning.

    `chat_names` (catalog id -> chat server, chat_server_names): a path that
    names a server by its catalog id is read as naming that chat server, so the
    inventory, the role inheritance and the checks see one name per server;
    the render writes the catalog id again."""
    names = chat_names or {}
    entries: dict[str, dict] = {}
    origins: dict[str, str] = {}
    rejection_warnings: list[str] = []
    role_warnings: dict[str, list[str]] = {}  # source id -> what its declaration got wrong

    def _reject(source_id: str, origin: str, message: str) -> None:
        rejection_warnings.append(f"knowledge map: {message}")
        if rejected is not None:
            rejected.append({"id": source_id, "origin": origin, "message": message})

    def _add(sources: list, origin: str) -> None:
        for raw in sources or []:
            if not isinstance(raw, dict):
                raise KnowledgeMapError(f"{origin}: knowledge source must be a mapping")
            entry, found = _normalise_roles(dict(raw), f"{origin}: source {raw.get('id', '?')!r}")
            try:
                _validate_entry(entry, origin)
            except InjectionPatternError as exc:
                _reject(str(entry.get("id", "?")), origin,
                        f"{exc}; the entry is left off the map")
                continue
            source_id = str(entry["id"])
            if source_id in entries:
                raise KnowledgeMapError(
                    f"duplicate knowledge source id {source_id!r} "
                    f"({origins[source_id]} vs {origin})"
                )
            role_warnings[source_id] = found
            entry = rename_servers(entry, names)
            entry["provenance"] = {"declared_by": origin}
            entries[source_id] = entry
            origins[source_id] = origin

    for profile, module_path in MODULE_KNOWLEDGE.items():
        if profile not in active_profiles:
            continue
        knowledge_path = repo_root / module_path / "knowledge.yaml"
        if not knowledge_path.is_file():
            continue
        data = _load_yaml(knowledge_path)
        if not isinstance(data, dict):
            raise KnowledgeMapError(
                f"{knowledge_path}: expected a mapping with a 'sources' key, "
                f"got {type(data).__name__}"
            )
        _check_key_tools(data, repo_root / module_path / "exposes.yaml", f"core:{profile}")
        _add(data.get("sources") or [], f"module:{profile}")

    for addon in active_addons:
        # Resolved exactly as every other reader of the add-on layer resolves
        # it; a malformed manifest becomes a named error, not a stack trace.
        addon_path = deployment.resolve_addon_path(addon, repo_root)
        if not (addon_path / "papaia-app.yaml").is_file():
            continue
        manifest, reason = deployment.load_addon_manifest(addon_path)
        if manifest is None:
            raise KnowledgeMapError(reason)
        knowledge = manifest.get("knowledge") or {}
        if not isinstance(knowledge, dict):
            raise KnowledgeMapError(
                f"{addon_path / 'papaia-app.yaml'}: 'knowledge' must be a "
                f"mapping with a 'sources' key, got {type(knowledge).__name__}"
            )
        if manifest.get("exposes") is not None:
            try:
                exposes.check(manifest["exposes"], str(manifest.get("name", addon_path.name)))
                exposes.check_key_tools(
                    knowledge, manifest["exposes"], str(manifest.get("name", addon_path.name))
                )
            except exposes.ExposesError as exc:
                raise KnowledgeMapError(str(exc)) from None
        _add(
            knowledge.get("sources") or [],
            f"addon:{manifest.get('name', addon_path.name)}"
            f"@{manifest.get('version', '?')}",
        )

    operator_path = config_dir / SOURCES_REL_PATH
    if operator_path.is_file():
        data = _load_yaml(operator_path)
        if not isinstance(data, dict) or not isinstance(data.get("sources") or [], list):
            raise KnowledgeMapError(
                f"{SOURCES_REL_PATH}: expected a mapping with a 'sources' list"
            )
        _add(data.get("sources") or [], "operator")

    if RAG_PROFILE in active_profiles:
        collections, collection_warnings = rag_collection_sources(config_dir, now, managed)
        rejection_warnings.extend(collection_warnings)
        for generated in [c for c in collections if c["id"] in entries]:
            source_id = generated["id"]
            if origins[source_id] != "operator":
                rejection_warnings.append(
                    f"knowledge map: {source_id} is declared already "
                    f"({origins[source_id]}); the entry of the collection is left out"
                )
                continue
            # The operator's own entry for the collection (papaia-manager saves a drafted
            # one under this id): its texts stay, the fields the render derives from the
            # ingest catalog stay current.
            merged = {k: v for k, v in entries[source_id].items() if k != "provenance"}
            written_for = _collections_named(merged)
            merged.update({k: generated[k] for k in RAG_GENERATED_FIELDS})
            # The roles the entry wrote are replaced, so what was wrong with them is not said.
            role_warnings.pop(source_id, None)
            # The class comes from the manager's file alone, and only while that counts.
            merged.pop("data_class", None)
            if written_for - _collections_named(generated):
                # The texts were written for another collection than the one now under this
                # id (renamed, replaced, or a second name that gives the same id): neither
                # its readers nor its class may open them.
                merged["required_roles"] = [RAG_ADMIN_ROLE]
                rejection_warnings.append(
                    f"knowledge map: the operator's entry {source_id} names another "
                    f"collection than the one now under this id; it is visible to "
                    f"{RAG_ADMIN_ROLE} only"
                )
            elif "data_class" in generated:
                merged["data_class"] = generated["data_class"]
            merged = rename_servers(merged, names)
            _validate_entry(merged, f"module:{RAG_PROFILE}+operator")
            merged["provenance"] = {"declared_by": f"module:{RAG_PROFILE}",
                                    "operator_text": True}
            entries[source_id] = merged
            origins[source_id] = f"module:{RAG_PROFILE}"
        _add([c for c in collections if c["id"] not in entries], f"module:{RAG_PROFILE}")

    inventory_warnings = _add_inventory(config_dir, repo_root, entries)

    override_warnings: list[str] = list(inventory_warnings)
    overridden_fields: dict[str, set[str]] = {}
    overrides_path = config_dir / OVERRIDES_REL_PATH
    if overrides_path.is_file():
        overrides = _load_yaml(overrides_path)
        if not isinstance(overrides, dict) or not isinstance(
            overrides.get("sources") or {}, dict
        ):
            raise KnowledgeMapError(
                f"{OVERRIDES_REL_PATH}: expected a mapping of the form "
                f"'sources: {{<id>: {{<field>: <value>}}}}'"
            )
        if "governance" in overrides:
            raise KnowledgeMapError(
                f"{OVERRIDES_REL_PATH}: governance fields live in "
                f"{GOVERNANCE_REL_PATH}, not in the overrides"
            )
        accepted = overrides.get(ACCEPTED_OMISSIONS_KEY) or {}
        if not isinstance(accepted, dict):
            override_warnings.append(
                f"{OVERRIDES_REL_PATH}: {ACCEPTED_OMISSIONS_KEY} is not a mapping of entry "
                f"ids to fingerprints; ignored"
            )
            accepted = {}
        for source_id, override in (overrides.get("sources") or {}).items():
            if source_id not in entries:
                # A warning, not an error: a typo or a left-behind override
                # for a removed add-on must not block rendering the entire
                # installation. Overrides still cannot introduce sources —
                # the entry simply does not exist.
                override_warnings.append(
                    f"{OVERRIDES_REL_PATH}: override for unknown source "
                    f"{source_id!r} ignored — overrides augment declared "
                    f"entries, they cannot introduce sources (stale after an "
                    f"add-on removal? remove the override)"
                )
                continue
            if not isinstance(override, dict):
                raise KnowledgeMapError(
                    f"{OVERRIDES_REL_PATH}: override for {source_id!r} must be a mapping"
                )
            if "governance_proposal" in override:
                raise KnowledgeMapError(
                    f"{OVERRIDES_REL_PATH}: override for {source_id!r} sets "
                    f"'governance_proposal' — proposals come from the declaration; "
                    f"the operator's values live in {GOVERNANCE_REL_PATH}"
                )
            if "id" in override and str(override["id"]) != source_id:
                # The id is the entry's identity AND its manifest file name;
                # rewriting it would bypass the duplicate-id check here and
                # explode as a duplicate at serve time instead.
                raise KnowledgeMapError(
                    f"{OVERRIDES_REL_PATH}: override for {source_id!r} must "
                    f"not change the id (found {override['id']!r})"
                )
            where = f"{OVERRIDES_REL_PATH}:{source_id}"
            found = []
            if "required_roles" in override and override["required_roles"] is None:
                override = {k: v for k, v in override.items() if k != "required_roles"}
                found.append(
                    f"knowledge map: {where}: required_roles has no value; the override "
                    "does not change the roles"
                )
            override, read = _normalise_roles(override, where)
            merged = rename_servers(_merge_override(entries[source_id], override), names)
            try:
                _validate_entry(merged, where)
            except InjectionPatternError as exc:
                # The declared entry stays as it was; only the override goes.
                _reject(source_id, where, f"{exc}; the override is ignored")
                continue
            override_warnings.extend(found + read)
            declared = entries[source_id]
            if omissions is not None and not _is_inventoried(declared):
                left_out, fingerprint = _omitted_items(declared, override, merged)
                if left_out and not _accepts(accepted.get(source_id), fingerprint):
                    omissions.append(
                        {"id": source_id, "fields": left_out, "fingerprint": fingerprint}
                    )
            merged.setdefault("provenance", {})["overridden"] = True
            entries[source_id] = merged
            overridden_fields[source_id] = set(override)

    _inherit_inventory_roles(entries, overridden_fields)
    declared_warnings = [warning for found in role_warnings.values() for warning in found]
    return entries, (
        rejection_warnings + declared_warnings + override_warnings + _collision_warnings(entries)
    )


def _rag_jobs(config_dir: Path) -> tuple[list[dict], dict, str | None]:
    """The jobs and defaults of the ingest catalog, and a warning when it cannot be read.
    No catalog is no warning: a fresh installation has no jobs yet."""
    for rel in RAG_CATALOGS:
        path = config_dir / rel
        if not path.is_file():
            continue
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            return [], {}, f"knowledge map: {rel} cannot be read ({exc.__class__.__name__})"
        if not isinstance(doc, dict):
            return [], {}, f"knowledge map: {rel} is not a mapping"
        jobs = doc.get("jobs") if isinstance(doc.get("jobs"), list) else []
        defaults = doc.get("defaults") if isinstance(doc.get("defaults"), dict) else {}
        return [job for job in jobs if isinstance(job, dict)], defaults, None
    return [], {}, None


def _collections_named(entry: dict) -> set[str]:
    """The collections the access paths of an entry name, whatever their `via`: a path
    written by hand may leave it out."""
    access = entry.get("access")
    return {
        str(path["collection"])
        for path in (access if isinstance(access, list) else [access])
        if isinstance(path, dict) and path.get("collection")
    }


def _rag_schedule(job: dict, defaults: dict) -> str | None:
    """`cron <expr>` or `every <interval>` of an enabled job, None for a manual one."""
    if job.get("enabled", True) is False:
        return None
    base = defaults.get("schedule") if isinstance(defaults.get("schedule"), dict) else {}
    own = job.get("schedule") if isinstance(job.get("schedule"), dict) else {}
    merged = {**base, **own}
    for key in ("cron", "every"):
        value = merged.get(key)
        if isinstance(value, str) and value.strip():
            return f"{key} {value.strip()}"
    return None


def rag_collection_sources(
    config_dir: Path,
    now: datetime | None = None,
    managed: rag_collections_file.Reading | None = None,
) -> tuple[list[dict], list[str]]:
    """One knowledge source `rag.<collection>` per collection the ingest catalog names, with
    the collection on its access path and the freshness of the jobs that fill it. A
    collection whose id would collide with another (the same slug, or the catch-all
    `rag.qdrant`) is left out with a warning.

    What the manager's file knows of a collection (lib/rag_collections_file.py, judged as of
    *now*) adds its data class, the roles that may read it to the administrators' role, and
    the last successful ingest run. *managed* is that file where the caller has read it."""
    jobs, defaults, problem = _rag_jobs(Path(config_dir))
    warnings = [problem] if problem else []
    if managed is None:
        managed = rag_collections_file.read(Path(config_dir), now)
    if managed.problem:
        warnings.append(
            f"knowledge map: {rag_collections_file.REL_PATH} {managed.problem}; the entries "
            f"of the collections are visible to {RAG_ADMIN_ROLE} only"
        )
    by_collection: dict[str, list[tuple[str, str | None]]] = {}
    for job in jobs:
        target = job.get("target")
        name = target.get("collection") if isinstance(target, dict) else None
        if not isinstance(name, str) or not name.strip() or len(name) > 255:
            continue
        by_collection.setdefault(name, []).append(
            (str(job.get("id", "?")), _rag_schedule(job, defaults))
        )
    if len(by_collection) > MAX_RAG_COLLECTIONS:
        warnings.append(
            f"knowledge map: the ingest catalog names {len(by_collection)} collections; "
            f"only the first {MAX_RAG_COLLECTIONS} by name get an entry"
        )
    sources: list[dict] = []
    seen: dict[str, str] = {}
    for name in sorted(by_collection)[:MAX_RAG_COLLECTIONS]:
        source_id = RAG_PREFIX + _slug(name)
        if source_id == RAG_CATCH_ALL or source_id in seen:
            other = seen.get(source_id, "the vector search as a whole")
            warnings.append(
                f"knowledge map: the collection {name!r} would be {source_id}, like "
                f"{other}; it gets no entry of its own"
            )
            continue
        seen[source_id] = repr(name)
        known = managed.collections.get(name)
        if known is not None:
            # Role names are the one free text of the file; they pass the same scan as
            # every other text of the map.
            try:
                _scan_for_injection(
                    {"id": source_id, "required_roles": list(known.read_roles)},
                    rag_collections_file.REL_PATH,
                )
            except InjectionPatternError as exc:
                warnings.append(f"knowledge map: {exc}; its values are left off the map")
                known = None
        schedules = [f"{job} ({when})" for job, when in by_collection[name] if when]
        as_of = "as of the last ingest run"
        if known is not None and known.last_success_at is not None:
            as_of = (
                "as of the last successful ingest run at "
                f"{known.last_success_at:%Y-%m-%d %H:%M} UTC"
            )
        freshness = as_of + (
            f"; refreshed by {', '.join(schedules)}" if schedules
            else "; no job refreshes it on a schedule"
        )
        readers = known.read_roles if known is not None else ()
        source = {
            "id": source_id,
            "system": f"Document collection {name}",
            "coverage": (
                f"The documents ingested into the vector collection {name!r}. Good for "
                "questions answered by these documents; the search returns only what the "
                "asking person may read."
            ),
            "access": [{
                "via": "rag",
                "target": RAG_SERVER,
                "collection": name,
                "key_tools": list(RAG_KEY_TOOLS),
                "best_for": f"semantic search in the collection {name}",
                "freshness": freshness,
            }],
            # Never empty: the map shows an entry without roles to everyone.
            "required_roles": sorted({RAG_ADMIN_ROLE, *readers}),
            "governance_proposal": {"classification": "internal", "personal_data": "unknown"},
        }
        if known is not None:
            # The class of the platform's scale. It is no governance label: what the
            # operator confirms stays in governance.yaml.
            source["data_class"] = known.data_class
        sources.append(source)
    return sources, warnings


def _is_inventoried(entry: dict) -> bool:
    return str((entry.get("provenance") or {}).get("declared_by", "")).startswith("inventory:")


def _role_list(value) -> list[str]:
    return [str(r) for r in value] if isinstance(value, list) else []


def _paths_into(entries: dict[str, dict]) -> dict[str, list[tuple[str, list[str]]]]:
    """Server name -> (declared entry id, roles seeing that entry over the
    path) for every mcp/rag path of a declared source or reference. A path
    narrows: where it names its own roles, those decide who reaches the
    server over it; otherwise the entry's roles do. Empty means open."""
    into: dict[str, list[tuple[str, list[str]]]] = {}
    for entry_id, entry in entries.items():
        if _is_inventoried(entry) or entry.get("kind", "source") not in ("source", "reference"):
            continue
        entry_roles = _role_list(entry.get("required_roles"))
        for path in _entry_paths(entry):
            if path.get("via", "mcp") in ("mcp", "rag") and path.get("target"):
                roles = _role_list(path.get("required_roles")) or entry_roles
                into.setdefault(str(path["target"]), []).append((entry_id, roles))
    return into


def _union_roles(grants: list[list[str]]) -> list[str]:
    """Visible to everyone who may see any of the grants; one open grant (no
    roles) opens the result."""
    if not grants or any(not roles for roles in grants):
        return []
    return sorted({role for roles in grants for role in roles})


def _inherit_inventory_roles(
    entries: dict[str, dict], overridden_fields: dict[str, set[str]]
) -> None:
    """Inventory must not undo hidden sources: a server entry that IS the
    access path of a role-restricted source, or an agent reaching only such
    sources, would otherwise reveal them to everyone. Each inventoried entry
    inherits the union of the roles that may see what it reaches (open as
    soon as one of them is open); an operator override of the field wins.
    Undeclared servers reach nothing declared and stay open."""
    into = _paths_into(entries)
    for entry_id, entry in entries.items():
        if not _is_inventoried(entry):
            continue
        kept = overridden_fields.get(entry_id, set())
        if entry.get("kind") == "mcp":
            paths = _entry_paths(entry)
            server = str(paths[0].get("target")) if paths else ""
            grants = into.get(server, [])
            if not grants:
                continue
            if "required_roles" not in kept:
                entry["required_roles"] = _union_roles([roles for _, roles in grants])
            if "on_denied" not in kept:
                # Acknowledging the server is fine only when every source
                # behind it may be acknowledged.
                acknowledge = all(
                    entries[e].get("on_denied", "hidden") == "acknowledge" for e, _ in grants
                )
                entry["on_denied"] = "acknowledge" if acknowledge else "hidden"
        elif entry.get("kind") == "agent" and "required_roles" not in kept:
            grants = [
                roles
                for server in entry.get("uses") or []
                for _, roles in into.get(str(server), [])
            ]
            entry["required_roles"] = _union_roles(grants)



def _slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9_-]+", "-", name.lower()).strip("-")
    return slug or "unnamed"


def _declared_targets(entries: dict[str, dict]) -> set[str]:
    """MCP server names some declared entry reaches — over an mcp or rag
    path, or the v0.1 single-path fields."""
    targets: set[str] = set()
    for entry in entries.values():
        access = entry.get("access")
        if isinstance(access, list):
            targets.update(
                str(p["target"]) for p in access
                if isinstance(p, dict) and p.get("via", "mcp") in ("mcp", "rag") and p.get("target")
            )
        elif isinstance(access, dict) and access.get("mcp_server"):
            targets.add(str(access["mcp_server"]))
        if entry.get("mcp_server"):
            targets.add(str(entry["mcp_server"]))
    return targets


def librechat_servers(config_dir: Path) -> dict[str, dict] | None:
    """MCP servers of the merged chat-client configuration; None when the
    file cannot be read (then nothing is inventoried and no path is judged
    dead — an unreadable input must not look like an empty installation)."""
    path = config_dir / LIBRECHAT_CONFIG_REL_PATH
    if not path.is_file():
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError:
        return None
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return {}
    return {str(k): v if isinstance(v, dict) else {} for k, v in servers.items()}


# ---- catalog ids (papaia-knowledge-map 0.3.0) ----
#
# From 0.3.0 on the map server takes its inventory of connected MCP servers from
# the platform catalog (platform/services.json) and ignores the rendered
# `kind: mcp` manifests while the catalog exists. A declared entry describes a
# catalog server only when one of its `mcp` or `rag` paths names the entry's
# catalog id as `target`; only then does the server check the path's key tools
# against the operations the entry declares and hide the server from callers
# who may not see the entry. Declarations name chat servers by their LibreChat
# name (`Qdrant`, a module's audience), so the render writes the catalog id
# wherever such a name identifies exactly one catalog entry. Everything before
# the write (inventory, role inheritance, the checks) works on the chat names.

_PATH_VIAS = ("mcp", "rag")


def load_catalog(config_dir: Path, repo_root: Path) -> tuple[dict | None, list[str]]:
    """The platform catalog document the render writes next to the map, None when the
    installation has none (catalog.skip_reason) or it cannot be built (with a warning;
    the catalog render names the error)."""
    try:
        return catalog.build(config_dir, repo_root), []
    except catalog.CatalogError as exc:
        return None, [
            f"knowledge map: the platform catalog cannot be built ({exc}); access paths "
            f"keep their chat server names"
        ]


def _fragment_servers(directory: Path) -> list[str]:
    """The server names of a module's own LibreChat fragment."""
    path = directory / "integration" / LIBRECHAT_CONFIG_REL_PATH
    if not path.is_file():
        return []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return []
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    return [str(name) for name in servers] if isinstance(servers, dict) else []


def _provider_dir(provider: str, repo_root: Path, active_addons: list[dict]) -> Path | None:
    if provider.startswith("core:"):
        directory = catalog.CORE_PROFILES.get(provider.removeprefix("core:"))
        return repo_root / directory if directory else None
    for addon in active_addons:
        if addon.get("name") == provider:
            return deployment.resolve_addon_path(addon, repo_root)
    return None


def _same_address(url: object, address: object) -> bool:
    return (
        isinstance(url, str)
        and isinstance(address, str)
        and bool(address)
        and url.strip().rstrip("/") == address.rstrip("/")
    )


# Catalog entries whose server the chat calls at another internal address than the one the
# catalog names: entry id -> the chat's address. The catalog names the TLS bridges of the
# search server and of the ingester for the modules; the chat calls both servers directly
# (docs/rag.md, ADR 0048 decision 14).
CHAT_ADDRESSES: dict[str, str] = {
    "qdrant.collections": "http://qdrant-mcp:8000/mcp",
    "qdrant.ingest": "http://qdrant-ingest:8300/mcp",
}


def catalog_aliases(
    doc: dict | None,
    servers: dict[str, dict] | None,
    repo_root: Path,
    active_addons: list[dict],
) -> tuple[dict[str, str], list[str]]:
    """Name -> catalog id of a `kind: mcp` entry of the catalog document `doc`, for each
    name that identifies exactly one entry, plus warnings about names that do not. A
    name is

    - the catalog id itself (it always names its own entry);
    - the entry's audience: the chat names the server of a catalog entry after it
      (lib/chat_servers.py, and the relay's entries of add-ons outside the suite);
    - a server of the merged chat configuration (`servers`) whose `url` is the entry's
      internal address, or the chat's own address of it (CHAT_ADDRESSES; the shipped
      fragment of a core profile: `Qdrant`);
    - the one server of a module's own LibreChat fragment where the module declares
      exactly one `kind: mcp` entry (a fragment that points at a public address).

    Without a catalog nothing is renamed."""
    if not doc:
        return {}, []
    entries = [e for e in doc.get("services") or [] if e.get("kind") == "mcp"]
    ids = {str(e["id"]) for e in entries}
    candidates: dict[str, set[str]] = {}

    def add(name: object, entry_id: str) -> None:
        if isinstance(name, str) and name:
            candidates.setdefault(name, set()).add(entry_id)

    by_provider: dict[str, list[str]] = {}
    for entry in entries:
        entry_id = str(entry["id"])
        add(entry.get("audience"), entry_id)
        by_provider.setdefault(str(entry.get("provider")), []).append(entry_id)
        for name, cfg in (servers or {}).items():
            if _same_address(cfg.get("url"), entry.get("address")) or _same_address(
                cfg.get("url"), CHAT_ADDRESSES.get(entry_id)
            ):
                add(name, entry_id)
    for provider, provided in by_provider.items():
        if len(provided) != 1:
            continue
        directory = _provider_dir(provider, repo_root, active_addons)
        names = _fragment_servers(directory) if directory is not None else []
        if len(names) == 1:
            add(names[0], provided[0])
    aliases = {entry_id: entry_id for entry_id in ids}
    warnings = []
    for name, found in sorted(candidates.items()):
        if name in ids:
            continue
        if len(found) == 1:
            aliases[name] = next(iter(found))
        else:
            warnings.append(
                f"knowledge map: {name!r} names the catalog entries {', '.join(sorted(found))}; "
                f"an access path to it keeps that name"
            )
    return aliases, warnings


def chat_server_names(aliases: dict[str, str], servers: dict[str, dict] | None) -> dict[str, str]:
    """Catalog id -> the one server of the merged chat configuration that names it. A
    declaration may name either; the render's checks compare with chat server names."""
    found: dict[str, set[str]] = {}
    for name in servers or {}:
        entry_id = aliases.get(name)
        if entry_id is not None and entry_id != name:
            found.setdefault(entry_id, set()).add(name)
    return {entry_id: next(iter(names)) for entry_id, names in found.items() if len(names) == 1}


def _rename(value: object, names: dict[str, str]) -> object:
    return names.get(value, value) if isinstance(value, str) else value


def rename_servers(entry: dict, names: dict[str, str]) -> dict:
    """`entry` with the `target` of each `mcp` and `rag` path (also the v0.1 single-path
    `mcp_server`) and the servers listed under `uses` renamed by `names`. A rendered
    server entry (`kind: mcp` of the inventory) is left as it is."""
    if not names or entry.get("kind") == "mcp":
        return entry
    renamed = dict(entry)
    access = entry.get("access")
    if isinstance(access, list):
        renamed["access"] = [
            {**path, "target": _rename(path.get("target"), names)}
            if isinstance(path, dict) and path.get("via", "mcp") in _PATH_VIAS
            and "target" in path
            else path
            for path in access
        ]
    elif isinstance(access, dict) and "mcp_server" in access:
        renamed["access"] = {**access, "mcp_server": _rename(access["mcp_server"], names)}
    if "mcp_server" in entry:
        renamed["mcp_server"] = _rename(entry["mcp_server"], names)
    if isinstance(entry.get("uses"), list):
        renamed["uses"] = [_rename(server, names) for server in entry["uses"]]
    return renamed


def with_catalog_targets(entry: dict, aliases: dict[str, str]) -> dict:
    """`entry` as the server gets it: its paths' targets and its `uses` named by their
    catalog id where `aliases` knows the name (catalog_aliases). A rendered server
    entry is left as it is: the server ignores it while the catalog exists."""
    return rename_servers(entry, aliases)


def catalog_lint(entries: dict[str, dict], doc: dict | None, aliases: dict[str, str]) -> list[dict]:
    """With a catalog: the `mcp` and `rag` paths of declared entries the map server cannot
    tie to a catalog entry, and the key tools it drops because the entry does not
    declare them (`via: tools` operations)."""
    if not doc:
        return []
    operations = {
        str(e["id"]): {
            str(op.get("name"))
            for op in e.get("operations") or []
            if isinstance(op, dict) and op.get("via") == "tools"
        }
        for e in doc.get("services") or []
        if e.get("kind") == "mcp"
    }
    findings: list[dict] = []
    for source_id in sorted(entries):
        entry = entries[source_id]
        if _is_inventoried(entry) or entry.get("kind", "source") not in ("source", "reference"):
            continue
        for path in _entry_paths(entry):
            target = path.get("target")
            if path.get("via", "mcp") not in _PATH_VIAS or not target:
                continue
            resolved = aliases.get(str(target))
            if resolved is None:
                findings.append(_finding(
                    "medium", "target_not_in_catalog", source_id,
                    f"{source_id} reaches {target!r}, which names no MCP server of the "
                    f"platform catalog: the map server keeps the path as written, checks "
                    f"none of its key tools and does not count it as a description of a "
                    f"catalog server (such a server is listed as undeclared, for everyone)",
                    "quality",
                ))
                continue
            dropped = sorted(
                str(tool) for tool in path.get("key_tools") or []
                if str(tool) not in operations.get(resolved, set())
            )
            if dropped:
                findings.append(_finding(
                    "medium", "key_tools_not_in_catalog", source_id,
                    f"{source_id} names tools {', '.join(dropped)} that the catalog entry "
                    f"{resolved} does not declare; the map does not recommend them",
                    "quality",
                ))
    return findings


def _agents_dir(config_dir: Path, repo_root: Path) -> Path | None:
    env = common.parse_env_file(config_dir / LIBRECHAT_ENV_REL_PATH)
    raw = (env.get("LIBRECHAT_AGENTS_DIR") or "").strip()
    if not raw:
        return None
    path = Path(raw)
    # Relative paths resolve like the compose bind mount does: against the
    # directory of the LibreChat compose file in the checkout.
    return path if path.is_absolute() else repo_root / LIBRECHAT_MODULE_REL_PATH / path


def _inventory_id(prefix: str, name: str, entries: dict[str, dict]) -> str:
    """`<prefix>.<slug>` for an inventoried entry. A declared entry with that
    id wins (the caller warns). Another inventoried entry with the same slug
    (`Docs Hub` and `docs-hub`) gets a numbered id instead of being dropped, so
    the map still knows every connected server and agent."""
    base = f"{prefix}.{_slug(name)}"
    if base not in entries or not _is_inventoried(entries[base]):
        return base
    number = 2
    while f"{base}-{number}" in entries:
        number += 1
    return f"{base}-{number}"


def _inventory_entry(entry: dict, entries: dict[str, dict], origin: str) -> str | None:
    """Add one inventoried entry; returns a warning instead of raising — an
    odd description in someone's chat config must not block the render."""
    source_id = entry["id"]
    if source_id in entries:
        return (
            f"knowledge map: inventory entry {source_id!r} collides with a "
            f"declared id; the declaration wins"
        )
    try:
        _validate_entry(entry, origin)
    except KnowledgeMapError as exc:
        # Keep the entry without its free text: knowing that the server
        # exists is what prevents a wrong abstention.
        stripped = {k: v for k, v in entry.items() if k not in ("coverage",)}
        try:
            _validate_entry(stripped, origin)
        except KnowledgeMapError:
            return f"knowledge map: inventory entry {source_id!r} skipped: {exc}"
        entry = stripped
    entry["provenance"] = {"declared_by": origin}
    entries[source_id] = entry
    return None


_CREDENTIAL_HEADER_RE = re.compile(r"authorization|api[-_]?key|token", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\{\{\s*([A-Za-z0-9_]+)\s*\}\}")


def _is_static_value(value, user_vars: set[str]) -> bool:
    """A credential value shared by every user of the server: not empty and
    not resolved per user (a `{{LIBRECHAT_...}}` placeholder, or a
    `{{VAR}}` the server declares under customUserVars)."""
    text = str(value or "").strip()
    if not text or "{{LIBRECHAT_" in text:
        return False
    return not any(name in user_vars for name in _PLACEHOLDER_RE.findall(text))


def _has_static_credentials(cfg: dict) -> bool:
    """Does the server authenticate with a credential that is the same for
    every caller? Then the target system no longer sees who asks."""
    user_vars = cfg.get("customUserVars")
    user_vars = set(user_vars) if isinstance(user_vars, dict) else set()
    headers = cfg.get("headers")
    if isinstance(headers, dict):
        for key, value in headers.items():
            if _CREDENTIAL_HEADER_RE.search(str(key)) and _is_static_value(value, user_vars):
                return True
    api_key = cfg.get("apiKey")
    if isinstance(api_key, dict):
        # LibreChat: source "user" means every user enters an own key.
        if api_key.get("source", "admin") != "user" and _is_static_value(
            api_key.get("key"), user_vars
        ):
            return True
    elif isinstance(api_key, str) and _is_static_value(api_key, user_vars):
        return True
    return False


def _credential(cfg: dict) -> str:
    """How the chat signs in at a server: `shared` (one credential for every caller), `person`
    (one of the person who asks: their token, their own key or their own OAuth sign-in), or
    `not_determined` where the configuration names neither in a place read here."""
    if _has_static_credentials(cfg):
        return "shared"
    headers = cfg.get("headers")
    if isinstance(headers, dict) and any(
        _CREDENTIAL_HEADER_RE.search(str(key)) and str(value or "").strip()
        for key, value in headers.items()
    ):
        return "person"
    api_key = cfg.get("apiKey")
    if isinstance(api_key, dict):
        if api_key.get("source") == "user" or str(api_key.get("key") or "").strip():
            return "person"
    elif isinstance(api_key, str) and api_key.strip():
        return "person"
    if cfg.get("requiresOAuth") is True or isinstance(cfg.get("oauth"), dict):
        return "person"
    return "not_determined"


def _add_inventory(config_dir: Path, repo_root: Path, entries: dict[str, dict]) -> list[str]:
    """Every connected MCP server and every provisioned chat agent (from
    LIBRECHAT_AGENTS_DIR and from add-ons) becomes an entry, so the map knows
    everything a caller could reach — otherwise its 'not available' would be a
    lie whenever an undeclared server exists."""
    warnings: list[str] = []
    servers = librechat_servers(config_dir)
    declared = _declared_targets(entries)
    for name, cfg in sorted((servers or {}).items()):
        if name == SELF_SERVER:
            continue
        description = " ".join(str(cfg.get("description") or "").split())
        entry = {
            "id": _inventory_id("mcp", name, entries),
            "kind": "mcp",
            "system": str(cfg.get("title") or name),
            "coverage": description[:500],
            "undeclared": name not in declared,
            "access": [{"via": "mcp", "target": name}],
            # Selectable in free chat with any model unless chatMenu: false.
            "chat_menu": cfg.get("chatMenu", True) is not False,
            # Only whether a shared credential is configured — never its value.
            "static_credentials": _has_static_credentials(cfg),
        }
        warning = _inventory_entry(entry, entries, "inventory:librechat")
        if warning:
            warnings.append(warning)

    agent_dirs = (
        (_agents_dir(config_dir, repo_root), "inventory:librechat-agents"),
        (config_dir / ADDON_AGENTS_REL_PATH, "inventory:librechat-addon-agents"),
    )
    for agents_dir, origin in agent_dirs:
        if agents_dir is None or not agents_dir.is_dir():
            continue
        for path in sorted(agents_dir.glob("*.y*ml")):
            try:
                data = _load_yaml(path)
            except KnowledgeMapError as exc:
                warnings.append(f"knowledge map: agent file skipped: {exc}")
                continue
            if not isinstance(data, dict) or not data.get("id"):
                continue
            uses = [str(m) for m in data.get("mcpServers") or [] if str(m) != SELF_SERVER]
            entry = {
                "id": _inventory_id("agent", str(data["id"]), entries),
                "kind": "agent",
                "system": str(data.get("name") or data["id"]),
                "coverage": " ".join(str(data.get("description") or "").split())[:500],
                "uses": uses,
                "access": [],
            }
            if data.get("model"):
                entry["model"] = {
                    "provider": str(data.get("provider") or "") or None,
                    "name": str(data["model"]),
                }
            warning = _inventory_entry(entry, entries, origin)
            if warning:
                warnings.append(warning)
    return warnings


def lint(
    entries: dict[str, dict],
    servers: dict[str, dict] | None,
    catalog_ids: frozenset[str] = frozenset(),
) -> list[dict]:
    """Findings that weaken the map, for the management view. Severity is
    about the effect on answers: `high` can produce a wrong answer. A path
    whose target is a catalog id (`catalog_ids`) is not dead: the map server
    reaches the server through the catalog."""
    findings: list[dict] = []

    def add(severity: str, code: str, target: str | None, message: str) -> None:
        findings.append(_finding(severity, code, target, message, "quality"))

    ids = set(entries)
    for source_id in sorted(entries):
        entry = entries[source_id]
        kind = entry.get("kind", "source")
        if kind == "mcp" and entry.get("undeclared"):
            add("high", "undeclared_server", source_id,
                f"{entry.get('system')} is connected but describes no knowledge; "
                f"abstentions may be wrong")
        if kind in ("source", "reference"):
            if not entry.get("not_covered") and kind == "source":
                add("medium", "missing_negative_knowledge", source_id,
                    f"{entry.get('system')} declares nothing it does NOT cover")
            if not entry.get("example_queries"):
                add("low", "missing_examples", source_id,
                    f"{entry.get('system')} has no example questions")
        for item in entry.get("not_covered") or []:
            target = item.get("instead") if isinstance(item, dict) else None
            if target and target not in ids:
                add("medium", "dangling_reference", source_id,
                    f"{source_id} redirects to unknown entry {target!r}")
        for dep in entry.get("depends_on") or []:
            if dep not in ids:
                add("medium", "dangling_reference", source_id,
                    f"{source_id} depends on unknown entry {dep!r}")
        access = entry.get("access")
        if servers and isinstance(access, list) and kind != "mcp":
            for path in access:
                if (
                    isinstance(path, dict)
                    and path.get("via", "mcp") in ("mcp", "rag")
                    and path.get("target") not in servers
                    and path.get("target") not in catalog_ids
                ):
                    add("high", "dead_access_path", source_id,
                        f"{source_id} points at MCP server {path.get('target')!r}, "
                        f"which is not connected")
    for warning in _collision_warnings(entries):
        add("medium", "shared_topic_undelimited", None, warning.removeprefix("knowledge map: "))
    return findings


def _finding(
    severity: str,
    code: str,
    target: str | None,
    message: str,
    category: str,
    fix: str | None = None,
) -> dict:
    """One lints.yaml finding. `origin` tells the management view which
    component produced it (the manager adds its own live checks); governance
    findings carry a concrete `fix` — the map never changes anything itself."""
    finding = {
        "severity": severity,
        "code": code,
        "target": target,
        "message": message,
        "origin": "render",
        "category": category,
    }
    if fix is not None:
        finding["fix"] = fix
    return finding


# ---- governance metadata and policy findings (ADR 0016) ----
#
# The map documents; it does not enforce. Data access is enforced by the
# target systems (with the user's token), model use by LiteLLM teams/keys and
# the agents' model bindings. These findings name where the wiring and the
# operator's declared handling disagree, each with a concrete fix.

GOVERNANCE_FINDINGS = (
    "classification_open",
    "classification_downgraded",
    "personal_data_unknown",
    "personal_data_without_ropa",
    "open_confidential",
    "special_data_broad_access",
    "rag_copy_sensitive",
    "embedding_model_policy",
    "agent_model_policy",
    "unclassified_model_in_use",
    "confidential_in_free_chat",
    "mcp_static_credentials",
    "a2a_external",
)
# Live checks of the management interface against the model gateway; an
# exception in governance.yaml may name them too.
MANAGER_FINDINGS = ("model_tier_contradiction", "unclassified_model")
# The bundled classification reminder has no single subject to accept.
_EXCEPTABLE_FINDINGS = tuple(
    code for code in GOVERNANCE_FINDINGS + MANAGER_FINDINGS if code != "classification_open"
)

DEFAULT_GOVERNANCE_POLICY: dict = {
    "allowed_tiers": {
        "public": ["local", "eu_hosted", "third_country_contracted", "third_country"],
        "internal": ["local", "eu_hosted", "third_country_contracted"],
        "confidential": ["local", "eu_hosted"],
        "strictly_confidential": ["local"],
    },
    "personal_data_tiers": {"special": ["local"], "criminal": ["local"]},
    "broad_roles": ["user"],
    "embedding_model": "nomic-embed-text",
}

_SENSITIVE_PERSONAL_DATA = ("special", "criminal")
# Host suffixes of names that resolve only inside an installation's network.
# The same list as the manager's model check (papaia-manager, knowledge_map_governance).
_INTERNAL_SUFFIXES = (
    ".local", ".internal", ".lan", ".home.arpa", ".localdomain", ".localhost"
)
_RECORDED_PERSONAL_DATA = ("ordinary", "special", "criminal")

# field -> checker kind; see _check_field.
_SOURCE_FIELDS = {
    "owner": "str",
    "classification": ("enum", CLASSIFICATIONS),
    "personal_data": ("enum", PERSONAL_DATA),
    "data_subjects": ("enum_list", DATA_SUBJECTS),
    "ropa_ref": "str",
}
# `operator`: who runs the model (a company or a team, not a person).
_MODEL_FIELDS = {"tier": ("enum", MODEL_TIERS), "role": "str", "operator": "str"}
_EXCEPTION_FIELDS = {
    "finding": ("enum", _EXCEPTABLE_FINDINGS),
    "subject": "str",
    "expires": "date",
    "reason": "str",
    "risk_ref": "str",
    "accepted_by_role": "str",
}
_EXCEPTION_REQUIRED = ("finding", "subject", "expires")
_POLICY_KEYS = tuple(DEFAULT_GOVERNANCE_POLICY)
_GOVERNANCE_TOP_KEYS = ("sources", "models", "policy", "exceptions")


def _gov_error(where: str, message: str) -> KnowledgeMapError:
    return KnowledgeMapError(f"{GOVERNANCE_REL_PATH}: {where}: {message}")


def _as_date(value, where: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        raise _gov_error(where, f"{value!r} is not a date (YYYY-MM-DD)") from None


def _check_field(value, kind, where: str):
    """Validate one governance value and return its normalised form; a null
    value means 'not set' and is returned as None."""
    if value is None:
        return None
    if kind == "str":
        if not isinstance(value, (str, int, float)) or isinstance(value, bool):
            raise _gov_error(where, "must be a string")
        return str(value)
    if kind == "date":
        return _as_date(value, where)
    if kind == "list_str":
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise _gov_error(where, "must be a list of strings")
        return list(value)
    if kind[0] == "enum":
        if value not in kind[1]:
            raise _gov_error(where, f"unknown value {value!r} (expected one of {list(kind[1])})")
        return value
    # enum_list
    if not isinstance(value, list):
        raise _gov_error(where, "must be a list")
    for item in value:
        if item not in kind[1]:
            raise _gov_error(where, f"unknown value {item!r} (expected one of {list(kind[1])})")
    return list(value)


def _check_record(record, fields: dict, where: str, unknown: list[str]) -> dict:
    if not isinstance(record, dict):
        raise _gov_error(where, "must be a mapping")
    result = {}
    for key, value in record.items():
        if key not in fields:
            unknown.append(f"{where}.{key}")
            continue
        result[key] = _check_field(value, fields[key], f"{where}.{key}")
    return result


def load_governance(config_dir: Path) -> dict:
    """The operator's governance.yaml, validated and with the policy defaults
    filled in. Shape errors are render errors; unknown keys are collected in
    `unknown_keys` and reported as low findings (forward compatibility)."""
    path = config_dir / GOVERNANCE_REL_PATH
    data = _load_yaml(path) if path.is_file() else {}
    if not isinstance(data, dict):
        raise _gov_error("<root>", f"expected a mapping, got {type(data).__name__}")
    unknown: list[str] = [key for key in data if key not in _GOVERNANCE_TOP_KEYS]

    sources_raw = data.get("sources") or {}
    if not isinstance(sources_raw, dict):
        raise _gov_error("sources", "must be a mapping keyed by entry id")
    sources = {
        str(key): _check_record(value or {}, _SOURCE_FIELDS, f"sources.{key}", unknown)
        for key, value in sources_raw.items()
    }

    models_raw = data.get("models") or {}
    if not isinstance(models_raw, dict):
        raise _gov_error("models", "must be a mapping keyed by model name")
    models = {}
    for name, value in models_raw.items():
        record = _check_record(value or {}, _MODEL_FIELDS, f"models.{name}", unknown)
        if not record.get("tier"):
            raise _gov_error(f"models.{name}", f"needs a tier (one of {list(MODEL_TIERS)})")
        models[str(name)] = record

    policy = _load_policy(data.get("policy"), unknown)

    exceptions_raw = data.get("exceptions") or []
    if not isinstance(exceptions_raw, list):
        raise _gov_error("exceptions", "must be a list")
    exceptions = []
    for index, value in enumerate(exceptions_raw):
        where = f"exceptions[{index}]"
        record = _check_record(value, _EXCEPTION_FIELDS, where, unknown)
        missing = [key for key in _EXCEPTION_REQUIRED if not record.get(key)]
        if missing:
            # Accepted risk is always time-boxed and always about one thing.
            raise _gov_error(where, f"missing {missing} — every exception names "
                             f"the finding, its subject and an expiry date")
        exceptions.append(record)

    return {
        "sources": sources,
        "models": models,
        "policy": policy,
        "exceptions": exceptions,
        "unknown_keys": unknown,
    }


def _load_policy(raw, unknown: list[str]) -> dict:
    policy = json.loads(json.dumps(DEFAULT_GOVERNANCE_POLICY))
    if raw is None:
        return policy
    if not isinstance(raw, dict):
        raise _gov_error("policy", "must be a mapping")
    for key, value in raw.items():
        where = f"policy.{key}"
        if key not in _POLICY_KEYS:
            unknown.append(where)
            continue
        if key in ("allowed_tiers", "personal_data_tiers"):
            allowed_keys = CLASSIFICATIONS if key == "allowed_tiers" else PERSONAL_DATA
            if not isinstance(value, dict):
                raise _gov_error(where, "must be a mapping")
            for sub, tiers in value.items():
                if sub not in allowed_keys:
                    raise _gov_error(
                        f"{where}.{sub}", f"unknown key (expected one of {list(allowed_keys)})"
                    )
                policy[key][sub] = _check_field(
                    tiers, ("enum_list", MODEL_TIERS), f"{where}.{sub}"
                ) or []
        elif key == "broad_roles":
            policy[key] = _check_field(value, "list_str", where) or []
        else:  # embedding_model
            policy[key] = _check_field(value, "str", where)
    return policy


def effective_handling(entry_id: str, governance: dict) -> dict:
    """What a manifest may say about an entry: enum values only, and only
    what the operator confirmed."""
    record = governance["sources"].get(entry_id) or {}
    return {
        "classification": record.get("classification") or UNCLASSIFIED,
        "personal_data": record.get("personal_data") or "unknown",
    }


def _rank(classification: str) -> int:
    return CLASSIFICATIONS.index(classification)


def _entry_paths(entry: dict) -> list[dict]:
    """The entry's access paths, the v0.1 single-path fields included."""
    access = entry.get("access")
    paths = [p for p in access if isinstance(p, dict)] if isinstance(access, list) else []
    if isinstance(access, dict) and access.get("mcp_server"):
        paths.append({"via": "mcp", "target": access["mcp_server"]})
    if entry.get("mcp_server"):
        paths.append({"via": "mcp", "target": entry["mcp_server"]})
    return paths


def _has_rag_path(entry: dict) -> bool:
    return any(p.get("via") == "rag" for p in _entry_paths(entry))


def _model_name(entry: dict) -> str | None:
    model = entry.get("model")
    if isinstance(model, dict):
        model = model.get("name")
    return str(model) if model else None


def _is_internal_host(host: str) -> bool:
    """Private, loopback or link-local addresses, bare service names and the
    usual internal suffixes count as internal; everything else leaves the
    installation."""
    host = host.strip("[]").lower()
    if not host:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host or host.endswith(_INTERNAL_SUFFIXES)
    return address.is_private or address.is_loopback or address.is_link_local


def _a2a_hosts(entry: dict) -> list[str]:
    hosts = []
    for path in _entry_paths(entry):
        if path.get("via") != "a2a" or not path.get("target"):
            continue
        target = str(path["target"])
        parsed = urlparse(target if "://" in target else f"//{target}")
        hosts.append(parsed.hostname or target)
    return hosts


class _GovernanceView:
    """Effective governance values per entry, as the findings evaluate them."""

    def __init__(self, entries: dict[str, dict], governance: dict):
        self.entries = entries
        self.gov = governance
        self.policy = governance["policy"]
        self.broad = set(self.policy["broad_roles"])
        self.reach = self._reached_by_server()

    def record(self, entry_id: str) -> dict:
        return self.gov["sources"].get(entry_id) or {}

    def proposal(self, entry_id: str) -> dict:
        proposal = self.entries[entry_id].get("governance_proposal")
        return proposal if isinstance(proposal, dict) else {}

    def classification(self, entry_id: str) -> str:
        """The class the checks use. The operator's value wins; an
        unconfirmed proposal counts but never below internal, so an add-on
        cannot declare itself public; nothing at all counts as confidential."""
        operator = self.record(entry_id).get("classification")
        if operator:
            return operator
        proposed = self.proposal(entry_id).get("classification")
        if proposed:
            return CLASSIFICATIONS[max(_rank(proposed), _rank("internal"))]
        return "confidential"

    def personal_data(self, entry_id: str) -> str:
        return self.record(entry_id).get("personal_data") or "unknown"

    def open_roles(self, roles) -> bool:
        """Practically everyone can see it: no roles, or a broad role."""
        roles = [str(r) for r in roles or []]
        return not roles or any(r in self.broad for r in roles)

    def tier(self, model: str) -> str:
        # Fail-closed: a model nobody classified counts as the most exposed.
        return (self.gov["models"].get(model) or {}).get("tier") or MODEL_TIERS[-1]

    def allowed_tiers(self, classification: str, personal_data: str) -> list[str]:
        allowed = self.policy["allowed_tiers"].get(classification, [])
        pd_tiers = self.policy["personal_data_tiers"].get(personal_data)
        return [t for t in allowed if pd_tiers is None or t in pd_tiers]

    def allows(self, tier: str, entry_id: str) -> bool:
        allowed = self.allowed_tiers(self.classification(entry_id), self.personal_data(entry_id))
        return tier in allowed

    def sensitive(self, entry_id: str) -> bool:
        return (
            _rank(self.classification(entry_id)) >= _rank("confidential")
            or self.personal_data(entry_id) in _SENSITIVE_PERSONAL_DATA
        )

    def undeclared_server(self, entry_id: str) -> bool:
        entry = self.entries[entry_id]
        return entry.get("kind") == "mcp" and bool(entry.get("undeclared"))

    def _reached_by_server(self) -> dict[str, list[tuple[str, str]]]:
        """MCP server name -> (entry id, via) of the entries reachable over it.
        Declared sources speak for the server they sit behind; the server's
        own entry counts when nothing declared describes it (undeclared,
        evaluated fail-closed) or when the operator has a record for it."""
        reach: dict[str, set[tuple[str, str]]] = {}
        for entry_id, entry in self.entries.items():
            kind = entry.get("kind", "source")
            if kind == "agent":
                continue
            if (
                kind == "mcp"
                and entry_id not in self.gov["sources"]
                and not entry.get("undeclared")
            ):
                continue
            for path in _entry_paths(entry):
                via = path.get("via", "mcp")
                if via in ("mcp", "rag") and path.get("target"):
                    reach.setdefault(str(path["target"]), set()).add((entry_id, via))
        return {server: sorted(pairs) for server, pairs in reach.items()}

    def entries_behind(self, server: str) -> list[str]:
        return sorted({entry_id for entry_id, _ in self.reach.get(server, [])})

    def agent_model(self, entry: dict) -> dict | None:
        model = entry.get("model")
        if isinstance(model, dict) and model.get("name"):
            return {"provider": model.get("provider"), "name": str(model["name"])}
        if isinstance(model, str) and model:
            return {"provider": None, "name": model}
        return None

    def agent_rows(self, entry: dict, tier: str | None) -> list[dict]:
        pairs = sorted({
            pair for server in entry.get("uses") or [] for pair in self.reach.get(str(server), [])
        })
        return [
            {
                "entry": entry_id,
                "classification": self.classification(entry_id),
                "personal_data": self.personal_data(entry_id),
                "via": via,
                "allowed": None if tier is None else self.allows(tier, entry_id),
            }
            for entry_id, via in pairs
        ]

    def agents(self) -> dict[str, dict]:
        """Per agent: its model, the model's tier and what it reaches — the
        table the management view shows instead of recomputing it."""
        table = {}
        for entry_id in sorted(self.entries):
            entry = self.entries[entry_id]
            if entry.get("kind") != "agent":
                continue
            model = self.agent_model(entry)
            tier = self.tier(model["name"]) if model else None
            rows = self.agent_rows(entry, tier)
            if model is None:
                result = "not_assessable"
            elif model["name"] not in self.gov["models"] or not all(r["allowed"] for r in rows):
                result = "attention"
            else:
                result = "ok"
            declared = self.gov["models"].get(model["name"], {}) if model else {}
            table[entry_id] = {
                "model": model,
                "tier": tier,
                "tier_declared": bool(model and model["name"] in self.gov["models"]),
                **({"operator": declared["operator"]} if declared.get("operator") else {}),
                "result": result,
                "reached": rows,
            }
        return table


def governance_lint(
    entries: dict[str, dict], governance: dict, today: date
) -> list[dict]:
    """Governance findings for lints.yaml, exceptions applied."""
    view = _GovernanceView(entries, governance)
    findings: list[dict] = []

    def add(
        severity: str, code: str, target: str | None, message: str, fix: str, params: dict
    ) -> None:
        finding = _finding(severity, code, target, message, "governance", fix)
        finding["params"] = params
        findings.append(finding)

    for key in governance["unknown_keys"]:
        add("low", "governance_unknown_key", key,
            f"{GOVERNANCE_REL_PATH}: unknown key {key!r} ignored",
            f"remove {key!r} from {GOVERNANCE_REL_PATH}", {"key": key})
    for entry_id in sorted(set(governance["sources"]) - set(entries)):
        add("low", "governance_unknown_entry", entry_id,
            f"{GOVERNANCE_REL_PATH} describes {entry_id!r}, which is not on the map",
            f"remove sources.{entry_id} from {GOVERNANCE_REL_PATH} or fix the id",
            {"entry": entry_id})

    _classification_findings(view, findings, add)
    for entry_id in sorted(entries):
        _entry_findings(view, entry_id, add)
    _rag_findings(view, add)
    _server_findings(view, add)
    _agent_findings(view, add)
    _model_findings(view, add)
    _a2a_findings(view, add)
    return _apply_exceptions(findings, governance["exceptions"], today)


def _classification_findings(view: _GovernanceView, findings: list[dict], add) -> None:
    open_ids = [
        entry_id for entry_id in sorted(view.entries)
        if (
            view.entries[entry_id].get("kind", "source") in ("source", "reference")
            or view.undeclared_server(entry_id)
        )
        and not view.record(entry_id).get("classification")
    ]
    if not open_ids:
        return
    # One bundled reminder instead of one finding per entry.
    proposed = [i for i in open_ids if view.proposal(i).get("classification")]
    add("medium", "classification_open", None,
        f"{len(open_ids)} entries not yet classified"
        + (f", {len(proposed)} with an add-on proposal" if proposed else ""),
        "confirm the add-on proposals or set a classification in "
        f"{GOVERNANCE_REL_PATH} for: {', '.join(open_ids)}",
        {"count": len(open_ids), "proposed_count": len(proposed), "entries": open_ids})
    findings[-1]["subjects"] = open_ids


def _entry_findings(view: _GovernanceView, entry_id: str, add) -> None:
    entry = view.entries[entry_id]
    record = view.record(entry_id)
    name = entry.get("system") or entry_id
    pd = view.personal_data(entry_id)
    pd_fix = f"set sources.{entry_id}.personal_data in {GOVERNANCE_REL_PATH}"
    if view.undeclared_server(entry_id):
        if pd == "unknown":
            add("medium", "personal_data_unknown", entry_id,
                f"{name} is connected but undeclared; whether it reaches personal data "
                f"is not documented", pd_fix, {"entry": entry_id, "rag": False})
        return
    if entry.get("kind", "source") not in ("source", "reference"):
        return
    proposal = view.proposal(entry_id)
    cls = view.classification(entry_id)

    operator_class = record.get("classification")
    proposed_class = proposal.get("classification")
    if operator_class and proposed_class and _rank(operator_class) < _rank(proposed_class):
        add("high", "classification_downgraded", entry_id,
            f"{name}: classified {operator_class!r}, below the add-on's "
            f"suggestion {proposed_class!r}",
            f"set sources.{entry_id}.classification to {proposed_class} in "
            f"{GOVERNANCE_REL_PATH}, or record an exception with the reason",
            {"entry": entry_id, "classification": operator_class,
             "proposed": proposed_class})
    if pd == "unknown":
        has_rag = _has_rag_path(entry)
        add("high" if has_rag else "medium", "personal_data_unknown", entry_id,
            f"{name}: whether it holds personal data is not documented"
            + (" (its content is copied into the vector index)" if has_rag else ""),
            pd_fix, {"entry": entry_id, "rag": has_rag})
    # Record-of-processing references are checked only once the operator uses
    # them at all; an installation that keeps its record elsewhere stays quiet.
    if any(r.get("ropa_ref") for r in view.gov["sources"].values()) and not record.get(
        "ropa_ref"
    ):
        fix = f"set sources.{entry_id}.ropa_ref in {GOVERNANCE_REL_PATH}"
        if record.get("personal_data") in _RECORDED_PERSONAL_DATA:
            add("high", "personal_data_without_ropa", entry_id,
                f"{name} holds {pd} personal data but has no record-of-processing "
                f"reference", fix,
                {"entry": entry_id, "personal_data": pd, "proposed": False})
        elif not record.get("personal_data") and (
            proposal.get("personal_data") in _RECORDED_PERSONAL_DATA
        ):
            add("medium", "personal_data_without_ropa", entry_id,
                f"{name}: the add-on suggests {proposal['personal_data']} personal "
                f"data; no record-of-processing reference", fix,
                {"entry": entry_id, "personal_data": proposal["personal_data"],
                 "proposed": True})

    if view.open_roles(entry.get("required_roles")):
        restrict = (
            f"set required_roles for {entry_id} in overrides.yaml to the roles "
            f"that need it"
        )
        if _rank(cls) >= _rank("confidential"):
            add("high", "open_confidential", entry_id,
                f"{name} ({cls}"
                + (", not yet classified" if not operator_class else "")
                + ") is visible without required roles or to a broad role",
                restrict + (", or classify it if it is less sensitive"
                            if not operator_class else ""),
                {"entry": entry_id, "classification": cls,
                 "classified": bool(operator_class)})
        if pd in _SENSITIVE_PERSONAL_DATA:
            add("high", "special_data_broad_access", entry_id,
                f"{name} holds {pd} personal data and is visible without required "
                f"roles or to a broad role", restrict,
                {"entry": entry_id, "personal_data": pd})


def _rag_findings(view: _GovernanceView, add) -> None:
    embedding = view.policy["embedding_model"]
    for entry_id in sorted(view.entries):
        entry = view.entries[entry_id]
        if not _has_rag_path(entry):
            continue
        name = entry.get("system") or entry_id
        cls = view.classification(entry_id)
        pd = view.personal_data(entry_id)
        keep_out = (
            f"take {entry_id} out of the vector index, or restrict its collection "
            f"to the roles of the source and re-ingest after deletions"
        )
        params = {"entry": entry_id, "classification": cls, "personal_data": pd}
        if cls == "strictly_confidential" or pd in _SENSITIVE_PERSONAL_DATA:
            add("high", "rag_copy_sensitive", entry_id,
                f"{name}: the vector index holds a copy of {cls}"
                f"{' / ' + pd + ' personal data' if pd in _SENSITIVE_PERSONAL_DATA else ''} "
                f"content that bypasses the source's rights and deletions", keep_out, params)
        elif cls == "confidential":
            add("medium", "rag_copy_sensitive", entry_id,
                f"{name}: the vector index holds a copy of confidential content that "
                f"bypasses the source's rights and deletions", keep_out, params)
        if embedding:
            tier = view.tier(embedding)
            allowed = view.allowed_tiers(cls, pd)
            if tier not in allowed:
                add("high", "embedding_model_policy", entry_id,
                    f"{name}: the embedding model {embedding!r} (tier {tier}) is not "
                    f"allowed for {cls} content"
                    + (f" with {pd} personal data" if pd != "unknown" else ""),
                    f"set policy.embedding_model to a model of tier {allowed or ['none']}, "
                    f"or take {entry_id} out of the vector index",
                    {**params, "model": embedding, "tier": tier, "allowed_tiers": allowed})


def _server_findings(view: _GovernanceView, add) -> None:
    for entry_id in sorted(view.entries):
        entry = view.entries[entry_id]
        if entry.get("kind") != "mcp":
            continue
        paths = _entry_paths(entry)
        server = str(paths[0].get("target")) if paths else ""
        reached = view.entries_behind(server)
        name = entry.get("system") or server
        if entry.get("chat_menu", True) is not False:
            sensitive = [e for e in reached if view.sensitive(e)]
            if sensitive:
                add("medium", "confidential_in_free_chat", entry_id,
                    f"{name} reaches {', '.join(sensitive)} and can be selected in "
                    f"free chat with any model",
                    f"set chatMenu: false for {server} in librechat.yaml and use it "
                    f"through agents whose model the policy allows",
                    {"entry": entry_id, "server": server, "entries": sensitive})
        if entry.get("static_credentials"):
            exposed = [
                e for e in reached
                if _rank(view.classification(e)) >= _rank("internal")
                or view.personal_data(e) != "none"
            ]
            if exposed:
                add("high", "mcp_static_credentials", entry_id,
                    f"{name} uses a shared credential to reach {', '.join(exposed)}; "
                    f"the target system no longer sees which user asks",
                    f"switch the {server} MCP server to the user's token "
                    f"({{{{LIBRECHAT_OPENID_ACCESS_TOKEN}}}}) instead of a shared credential",
                    {"entry": entry_id, "server": server, "entries": exposed})


def _agent_findings(view: _GovernanceView, add) -> None:
    for entry_id, agent in view.agents().items():
        model = agent["model"]
        blocked = sorted({r["entry"] for r in agent["reached"] if r["allowed"] is False})
        if not model or not blocked:
            continue
        allowed = sorted(
            set(MODEL_TIERS).intersection(*(
                view.allowed_tiers(view.classification(e), view.personal_data(e))
                for e in blocked
            )),
            key=MODEL_TIERS.index,
        )
        add("high", "agent_model_policy", entry_id,
            f"{view.entries[entry_id].get('system') or entry_id} uses model "
            f"{model['name']!r} (tier {agent['tier']}), which the policy does not "
            f"allow for {', '.join(blocked)}",
            f"switch {entry_id} to a model of tier {allowed or ['none']} and "
            f"restrict its LiteLLM team/key to such models",
            {"agent": entry_id, "model": model["name"], "tier": agent["tier"],
             "entries": blocked, "allowed_tiers": allowed})


def _model_findings(view: _GovernanceView, add) -> None:
    """One finding per model without a tier, naming every use of it."""
    usage: dict[str, dict[str, list[str]]] = {}
    for entry_id, agent in view.agents().items():
        if agent["model"]:
            usage.setdefault(agent["model"]["name"], {"agents": [], "rag": []})[
                "agents"
            ].append(entry_id)
    embedding = view.policy["embedding_model"]
    rag_entries = [e for e in sorted(view.entries) if _has_rag_path(view.entries[e])]
    if embedding and rag_entries:
        usage.setdefault(embedding, {"agents": [], "rag": []})["rag"] = rag_entries
    for model, used in sorted(usage.items()):
        if model in view.gov["models"]:
            continue
        uses = []
        if used["rag"]:
            uses.append(f"embedding for {', '.join(used['rag'])}")
        if used["agents"]:
            uses.append(f"used by {', '.join(used['agents'])}")
        add("high", "unclassified_model_in_use", model,
            f"model {model!r} has no tier (counted as third_country); {'; '.join(uses)}",
            f"add models.{model}: {{tier: <tier>}} to {GOVERNANCE_REL_PATH}",
            {"model": model, "agents": used["agents"], "embedding_for": used["rag"]})


def _a2a_findings(view: _GovernanceView, add) -> None:
    for entry_id in sorted(view.entries):
        if entry_id in view.gov["sources"]:
            continue
        external = sorted({h for h in _a2a_hosts(view.entries[entry_id])
                           if not _is_internal_host(h)})
        for host in external:
            add("medium", "a2a_external", entry_id,
                f"{view.entries[entry_id].get('system') or entry_id} delegates to the "
                f"external agent at {host}; what it receives is not documented",
                f"check what {host} receives and under which contract, then record "
                f"sources.{entry_id} (classification, personal_data) in "
                f"{GOVERNANCE_REL_PATH}",
                {"entry": entry_id, "host": host})


def _apply_exceptions(findings: list[dict], exceptions: list[dict], today: date) -> list[dict]:
    """An active exception (until and including its `expires` day) marks its
    finding as accepted risk — it stays in the list, flagged. From the day
    after, the finding returns unmarked and `exception_expired` asks for the
    acceptance to be renewed or removed."""
    result = list(findings)
    active = {}
    for exc in exceptions:
        key = (exc["finding"], exc["subject"])
        if today <= exc["expires"]:
            active[key] = exc
            continue
        finding = _finding(
            "medium", "exception_expired", exc["subject"],
            f"the accepted exception for {exc['finding']} on {exc['subject']} "
            f"expired on {exc['expires'].isoformat()}",
            "governance",
            f"fix the {exc['finding']} finding, or renew the exception in "
            f"{GOVERNANCE_REL_PATH} with a new expires date",
        )
        finding["params"] = {
            "finding": exc["finding"], "subject": exc["subject"],
            "expires": exc["expires"].isoformat(),
        }
        result.append(finding)
    for finding in result:
        exc = active.get((finding["code"], finding["target"]))
        if exc:
            finding["exception"] = {
                key: (value.isoformat() if isinstance(value, date) else value)
                for key, value in exc.items()
                if key in ("expires", "reason", "risk_ref", "accepted_by_role")
                and value is not None
            }
    return result


def server_facts(
    servers: dict[str, dict],
    aliases: dict[str, str],
    entries: dict[str, dict],
    governance: dict,
) -> dict[str, dict]:
    """Per tool server of the chat, for lints.yaml: how it signs in, whether free chat offers
    it and which entries it reaches, keyed by the name the manifests give the server (its
    catalog id where it has one). Two chat servers of one catalog entry share a record that
    states the weaker facts. Never a credential value, a header or an address."""
    view = _GovernanceView(entries, governance)
    server_entries: dict[str, list[str]] = {}
    for entry_id, entry in entries.items():
        if entry.get("kind") == "mcp" and _is_inventoried(entry):
            for path in _entry_paths(entry):
                server_entries.setdefault(str(path.get("target")), []).append(entry_id)
    grouped: dict[str, list[str]] = {}
    for name in sorted(servers):
        if name != SELF_SERVER:
            grouped.setdefault(aliases.get(name, name), []).append(name)
    facts: dict[str, dict] = {}
    for key, names in sorted(grouped.items()):
        credentials = {_credential(servers[name]) for name in names}
        if len(credentials) > 1:
            credentials = {"shared" if "shared" in credentials else "not_determined"}
        reached = {e for name in [key, *names] for e in view.entries_behind(name)}
        facts[key] = {
            "chat_servers": names,
            "server_entries": sorted({e for name in names for e in server_entries.get(name, [])}),
            "credential": credentials.pop(),
            "free_chat": any(servers[name].get("chatMenu", True) is not False for name in names),
            "entries": sorted(reached),
        }
    return facts


def _env_value(env: dict[str, str], key: str) -> str:
    """A value as Compose reads it: `export` may stand before the key, and a comment behind
    the value, or in its place, is none of it."""
    value = env.get(key, env.get(f"export {key}", ""))
    if value.startswith("#"):
        return ""
    return value.split(" #", 1)[0].strip().strip("'\"")


def telemetry_retention(config_dir: Path) -> dict:
    """How long the map server keeps routing telemetry and why: `retention_days` (None where
    the operator's value is no number of days) and `source`: `explicit` (the variable is set),
    `professional_secrecy` (the installation declares it, so 0) or `default`."""
    root = common.parse_env_file(config_dir / ".env")
    secrecy = _env_value(root, SECRECY_VAR).lower()
    if secrecy not in ("", "true", "false"):
        # A typing error must not read as "not bound by secrecy".
        raise KnowledgeMapError(f"{SECRECY_VAR}={secrecy!r}: must be true or false")
    module = common.parse_env_file(config_dir / MODULE_ENV_REL_PATH)
    # The root `.env` wins over the module's, as in the Compose call.
    explicit = _env_value(root, RETENTION_VAR) or _env_value(module, RETENTION_VAR)
    if explicit:
        days = int(explicit) if explicit.isdecimal() else None
        return {"retention_days": days, "source": "explicit"}
    if secrecy == "true":
        return {"retention_days": 0, "source": "professional_secrecy"}
    return {"retention_days": DEFAULT_RETENTION_DAYS, "source": "default"}


def render(
    config_dir: Path,
    repo_root: Path,
    active_profiles: set[str],
    active_addons: list[dict],
    now: datetime | None = None,
    today: date | None = None,
) -> list[str]:
    """Write index.yaml and manifests/, prune removed sources, return warnings.

    Runs only while the knowledge-map profile is active (the caller gates), so
    a lean installation renders nothing new. `today` dates the governance
    exception expiry check (injectable for tests).

    With a platform catalog the manifests name the servers of their access
    paths by catalog id (catalog_aliases), as papaia-knowledge-map 0.3.0
    expects; lints.yaml names the paths it cannot tie to the catalog."""
    servers = librechat_servers(config_dir)
    # The catalog ids the served manifests name (papaia-knowledge-map 0.3.0).
    catalog_doc, catalog_warnings = load_catalog(config_dir, repo_root)
    aliases, alias_warnings = catalog_aliases(catalog_doc, servers, repo_root, active_addons)
    rejected: list[dict] = []
    omissions: list[dict] = []
    # Read before anything is written: a setting it refuses leaves the map as it was.
    telemetry = telemetry_retention(config_dir)
    # Read once: what lints.yaml records below is what the entries were made of.
    managed = (
        rag_collections_file.read(config_dir, now) if RAG_PROFILE in active_profiles else None
    )
    entries, warnings = collect_sources(
        repo_root, config_dir, active_profiles, active_addons, rejected=rejected,
        chat_names=chat_server_names(aliases, servers), now=now, managed=managed,
        omissions=omissions,
    )
    warnings = catalog_warnings + alias_warnings + warnings
    governance = load_governance(config_dir)
    today = today if today is not None else date.today()

    stamp = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    generated_at = stamp.isoformat()
    valid_until = (stamp + timedelta(days=TTL_DAYS)).isoformat()

    map_dir = config_dir / MAP_DIR
    manifest_dir = map_dir / "manifests"
    common.ensure_dir(manifest_dir)
    common.share_tree(map_dir)  # the service runs as an account of its own
    # Snapshot BEFORE writing: the mass-prune guard compares against the map
    # as it was, not as this render leaves it.
    existing_before = {f.name for f in manifest_dir.glob("*.yaml")}
    # The operator directory holds the files the management interface edits;
    # of them the service mounts only the gold set. Create both so the bind
    # mount never makes Docker create a root-owned directory in its place.
    common.ensure_dir(config_dir / "overlay" / MAP_DIR)
    goldset = config_dir / GOLDSET_REL_PATH
    if not goldset.is_file():
        common.atomic_write(goldset, "questions: []\n")

    index_sources = []
    for source_id in sorted(entries):
        served = with_catalog_targets(entries[source_id], aliases)
        entry = dict(served)
        # Manifests are model-facing: of the governance data only the
        # effective handling enums travel — never proposals, owners or
        # references, nor the inventory facts the checks use (ADR 0016).
        for key in _INTERNAL_KEYS:
            entry.pop(key, None)
        entry["handling"] = effective_handling(source_id, governance)
        entry["content_hash"] = _content_hash(served)
        entry["generated_at"] = generated_at
        entry["valid_until"] = valid_until
        common.atomic_write(
            manifest_dir / f"{source_id}.yaml",
            yaml.safe_dump(entry, sort_keys=False, allow_unicode=True),
        )
        index_sources.append(_index_row(source_id, entry))

    # Prune manifests of sources no longer declared: a removed add-on must
    # take its map entry with it, or the map routes into a void. A render that
    # would remove most of a populated map is distrusted instead (see
    # _MASS_PRUNE_SHARE): it keeps the old manifests and says so.
    declared = {f"{source_id}.yaml" for source_id in entries}
    vanished = sorted(existing_before - declared)
    mass_prune = (
        len(existing_before) >= _MASS_PRUNE_MIN_ENTRIES
        and len(vanished) > len(existing_before) * _MASS_PRUNE_SHARE
    )
    if mass_prune and _read_prune_marker(map_dir) != vanished:
        warnings.append(
            f"knowledge map: this render would remove {len(vanished)} of "
            f"{len(existing_before)} entries — kept them; check the add-on and "
            f"chat configuration. If the removal is intended, render again (the "
            f"next setup, start or addon command does): an identical result "
            f"prunes."
        )
        _write_prune_marker(map_dir, vanished)
        # The kept manifests stay servable, so the index lists them too.
        for name in vanished:
            kept = _read_manifest(manifest_dir / name)
            if kept is not None:
                index_sources.append(_index_row(name.removesuffix(".yaml"), kept))
        index_sources.sort(key=lambda row: row["id"])
    else:
        for name in vanished:
            (manifest_dir / name).unlink(missing_ok=True)
        _write_prune_marker(map_dir, [])

    common.atomic_write(
        map_dir / LINTS_FILE,
        yaml.safe_dump(
            {
                "generated_at": generated_at,
                "findings": lint(entries, servers, frozenset(aliases.values()))
                + catalog_lint(entries, catalog_doc, aliases)
                + _omission_findings(omissions)
                + _rejection_findings(rejected)
                + governance_lint(entries, governance, today),
                "warnings": warnings,
                # Add-on suggestions for the management view ("suggested by
                # add-on"); never effective and never in a manifest.
                "proposals": {
                    source_id: entries[source_id]["governance_proposal"]
                    for source_id in sorted(entries)
                    if isinstance(entries[source_id].get("governance_proposal"), dict)
                },
                # Computed here so the management view displays instead of
                # re-implementing the rules: the effective policy (defaults
                # filled in), which codes an exception may name, and per
                # agent its model, tier and what it reaches.
                "policy": governance["policy"],
                "exceptable": list(_EXCEPTABLE_FINDINGS),
                "agents": _GovernanceView(entries, governance).agents(),
                # Left out while the chat configuration cannot be read: no servers and
                # unknown servers are different answers.
                **(
                    {"servers": server_facts(servers, aliases, entries, governance)}
                    if servers is not None else {}
                ),
                "telemetry": telemetry,
                # What this render took from the manager's collections file: the manager
                # compares it with the file to tell whether the map is due for a render.
                **(
                    {"rag_collections": rag_collections_file.record(managed)}
                    if managed else {}
                ),
            },
            sort_keys=False,
            allow_unicode=True,
        ),
    )
    common.atomic_write(
        map_dir / "index.yaml",
        yaml.safe_dump(
            {"generated_at": generated_at, "sources": index_sources},
            sort_keys=False,
            allow_unicode=True,
        ),
    )
    return warnings


def _index_row(source_id: str, entry: dict) -> dict:
    """One compact index.yaml row of a manifest."""
    first_hint = None
    not_covered = entry.get("not_covered") or []
    if not_covered and isinstance(not_covered[0], dict):
        first_hint = {
            "what": not_covered[0].get("what"),
            "instead": not_covered[0].get("instead"),
        }
    return {
        # `or` instead of dict defaults: an explicit YAML null must
        # not become None / the literal string "None" in the index.
        "id": source_id,
        "kind": entry.get("kind") or "source",
        "system": entry.get("system") or source_id,
        "coverage": str(entry.get("coverage") or "").split("\n")[0][:200],
        "topics": [
            (t.get("label") or t.get("id") or "") if isinstance(t, dict) else t
            for t in entry.get("topics") or []
        ],
        "not_covered_hint": first_hint,
    }


def _read_manifest(path: Path) -> dict | None:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None
    return data if isinstance(data, dict) else None


def _omission_findings(omissions: list[dict]) -> list[dict]:
    """One finding per entry whose override leaves out declared list items. The message says
    how to accept the state: the management view shows no fix for quality findings."""
    findings: list[dict] = []
    for item in sorted(omissions, key=lambda item: item["id"]):
        listed = "; ".join(
            f"{field}: " + ", ".join(f"'{_item_name(value)}'" for value in values)
            for field, values in sorted(item["fields"].items())
        )
        # YAML the operator can paste as it stands.
        pair = f"{item['id']}: {item['fingerprint']}"
        accept = f"`{ACCEPTED_OMISSIONS_KEY}: {{{pair}}}`"
        finding = _finding(
            "low", "override_omits_declared", item["id"],
            f"{item['id']}: the override leaves out declared items ({listed}). Add them to "
            f"the list in {OVERRIDES_REL_PATH}, or keep it as it is: add {accept} to that file, "
            f"or the pair to its {ACCEPTED_OMISSIONS_KEY} mapping.",
            "quality",
        )
        finding["params"] = {
            "entry": item["id"],
            "left_out": item["fields"],
            "fingerprint": item["fingerprint"],
        }
        findings.append(finding)
    return findings


def _rejection_findings(rejected: list[dict]) -> list[dict]:
    """Entries or overrides kept off the map because their text matched an
    injection pattern. `high`: the map no longer knows that source, so its
    answers about it can be wrong."""
    return [
        _finding("high", "injection_pattern", item["id"], item["message"], "quality")
        for item in rejected
    ]


_PRUNE_MARKER = ".pending-prune"


def _read_prune_marker(map_dir: Path) -> list[str] | None:
    marker = map_dir / _PRUNE_MARKER
    if not marker.is_file():
        return None
    return [line for line in marker.read_text(encoding="utf-8").splitlines() if line]


def _write_prune_marker(map_dir: Path, names: list[str]) -> None:
    """Remember a withheld mass prune. When the very next render withholds
    the same set again, the change is deliberate (an operator removed most
    add-ons) and goes through."""
    marker = map_dir / _PRUNE_MARKER
    if not names:
        if marker.exists():
            marker.unlink()
        return
    common.atomic_write(marker, "\n".join(names) + "\n")
