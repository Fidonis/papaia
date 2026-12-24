"""The uses of the model gateway's master key are fixed (ADR 0031, amendment 1).

The class guard of the gateway spares every call made with the master key: such a call
carries no module declaration, so its content class is not judged. Each place that receives
the key or calls the gateway with it is listed here with its reason. A new one fails until
it is listed here and in the ADR, so it joins as a decision and never unnoticed.
"""

from __future__ import annotations

from pathlib import Path

from lib import model_gateway, secrets

REPO = Path(__file__).resolve().parents[2]
ADR = (
    REPO
    / "docs"
    / "adr"
    / "0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md"
)
KEY = "LITELLM_MASTER_KEY"
CANONICAL = ("ai/litellm", KEY)

# The services that receive the key as a setting of their own, and why.
HANDED_ON = {
    ("ai/librechat", "LITELLM_API_KEY"): "the chat's model calls; no key of its own yet (M-02)",
    ("ai/jinaai", "LITELLM_API_KEY"): "the chat's reranker; rerank is not on a module key",
    ("ai/knowledge-map", "KM_EMBEDDING_API_KEY"): "embeddings of the knowledge map",
}

# The files of the shipped code that name the key outside a comment, each on one line, and
# why.
NAMED_IN = {
    "src/ai/litellm/.env.example": "the key itself",
    "tools/lib/secrets.py": "its fan-out to the settings above",
    "tools/lib/model_gateway.py": "key management, inside the gateway container",
    "tools/lib/doctor.py": "the doctor's probe, inside the gateway container",
    "tools/lib/replay_access.py": "the copy for papaia-replay's deletions",
    "src/ai/litellm/docker-compose.yml": "the bearer of the gateway's metrics scrape",
}

# Where the shipped code lives; tests and fixtures are not shipped and only name the key.
_SCANNED = ("src", "tools")
_NOT_SHIPPED = {"tests", "node_modules", "__pycache__", ".venv"}
_TEXT_ONLY = {".md", ".po", ".pot"}


def _code_lines(text: str) -> list[str]:
    """The lines of a file that are not a whole-line comment (`#` or `//`)."""
    return [line for line in text.splitlines() if not line.lstrip().startswith(("#", "//"))]


def _files_naming_the_key() -> dict[str, int]:
    found: dict[str, int] = {}
    for top in _SCANNED:
        for path in sorted((REPO / top).rglob("*")):
            relative = path.relative_to(REPO)
            if not path.is_file() or _NOT_SHIPPED & set(relative.parts):
                continue
            if path.suffix in _TEXT_ONLY:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if KEY not in text:
                continue
            count = sum(KEY in line for line in _code_lines(text))
            if count:
                found[relative.as_posix()] = count
    return found


# Settings amendment 1 listed that have a module key since amendment 2.
LEFT = {
    ("ai/rag", "QDRANT_MCP_EMBEDDING_API_KEY"): "papaia-rag-search",
    ("ai/rag", "QI_EMBEDDING_API_KEY"): "papaia-rag-ingest",
}


def _amendment(number: int = 1) -> str:
    text = ADR.read_text(encoding="utf-8")
    parts = text.split(f"\n## Amendment {number} (", 1)
    assert len(parts) == 2, f"ADR 0031 has no amendment {number}"
    return parts[1].split("\n## ", 1)[0]


def test_the_settings_that_left_the_list_have_module_keys_and_amendment_2_says_so():
    amendment = _amendment(2)
    aliases = secrets.SECRET_ALIASES[CANONICAL]
    for (directory, setting), module in LEFT.items():
        assert (directory, setting) not in aliases
        assert model_gateway.CORE_MODULES[module][2:4] == (directory, setting)
        assert f"`{setting}`" in amendment and f"`{module}`" in amendment, setting
    assert secrets.GATEWAY_MASTER_KEY == CANONICAL


def test_the_key_reaches_only_the_listed_settings():
    aliases = secrets.SECRET_ALIASES[CANONICAL]
    assert sorted(aliases) == sorted(HANDED_ON), (
        "a service receives the gateway's master key: list it with its reason here and in "
        "ADR 0031 amendment 1, or give it a key of its own"
    )
    # Every other alias names the key of another service, never this one.
    for canonical, others in secrets.SECRET_ALIASES.items():
        if canonical != CANONICAL:
            assert CANONICAL not in others


def test_the_shipped_code_names_the_key_only_where_listed():
    assert _files_naming_the_key() == dict.fromkeys(NAMED_IN, 1), (
        "the shipped code names the gateway's master key in a new place: list it with its "
        "reason here and in ADR 0031 amendment 1, or use a module key"
    )


def test_the_scan_sees_a_use_and_skips_a_comment():
    text = f"# {KEY} only explained here\nkey = environ['{KEY}']\n  // {KEY}\n"
    assert sum(KEY in line for line in _code_lines(text)) == 1


def test_the_adr_names_every_use_with_its_reason():
    amendment = _amendment()
    for directory, setting in HANDED_ON:
        assert f"`{setting}`" in amendment and f"`{directory}`" in amendment, setting
    for name in NAMED_IN:
        assert f"`{name}`" in amendment, name
    # The chat stays outside the rule only while it runs, and the operator decides its
    # content; papaia-work calls with a module key of its own.
    for fact in ("M-02", "`librechat`", "operator", "papaia-work", "module key of its own"):
        assert fact in amendment, fact
