"""The services that call a model read the address of the model gateway.

A base address is set only when the pinned image reads the variable that holds it. Under
another name the setting has no effect and the client library in the image keeps the address
it was built with. So each service that is handed a key of the gateway is listed here with
the variable its image reads, checked against the source of that image. A new service, or an
address under another name, fails until it is listed; a moved image is checked live for the
file search of the chat (test_chat_file_search_docker.py).
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import yaml

from lib import common, model_gateway, secrets

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "src"
# The neutral name every consumer dials (lib/gateway_address.py).
GATEWAY = "model-gateway"

# compose directory, service -> the variable its image reads the base address from.
ADDRESS = {
    ("ai/librechat", "librechat-ragapi"): "RAG_OPENAI_BASEURL",
    ("ai/jinaai", "jina-reranker-api"): "RERANKER_BASE_URL",
    ("ai/knowledge-map", "knowledge-map-mcp"): "KM_EMBEDDING_API_URL",
    ("ai/rag", "qdrant-mcp"): "EMBEDDING_API_URL",
    ("ai/rag", "qdrant-ingest"): "QI_EMBEDDING_API_URL",
    ("infra/work", "papaia-work-bff"): "WORK_LITELLM_URL",
}
# Services with the key whose addresses are in a configuration file, checked below.
CONFIGURED = {("ai/librechat", "librechat")}
# The gateway itself and the scrape of its metrics.
GATEWAY_SERVICES = {("ai/litellm", "litellm"), ("ai/litellm", "litellm-prometheus")}
# Read by the image, shipped empty (no model, no request); the operator may set them.
OPTIONAL = {
    ("services/firecrawl", "firecrawl"): {"OPENAI_BASE_URL", "OLLAMA_BASE_URL"},
}

_ADDRESS_NAME = re.compile(r"(OPENAI_|OLLAMA_|LLM_|EMBED|RERANK)[A-Z_]*(URL|BASE|ENDPOINT|HOST)")
# The innermost reference first, so that `${A:-${B:-value}}` resolves like Compose does it.
_REFERENCE = re.compile(r"\$\{([A-Z0-9_]+)(?::?-([^${}]*))?\}")


def _services() -> dict[tuple[str, str], dict]:
    found = {}
    for path in sorted(SRC.rglob("docker-compose.yml")):
        where = path.parent.relative_to(SRC).as_posix()
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name, service in (document.get("services") or {}).items():
            found[(where, name)] = service
    return found


SERVICES = _services()


def _environment(where: str, name: str) -> dict[str, str]:
    """The environment block, with the values a fresh `.env` gives its references."""
    shipped = common.parse_env_file(SRC / where / ".env.example")
    return {
        key: _resolved(str(value), shipped)
        for key, value in (SERVICES[(where, name)].get("environment") or {}).items()
    }


def _resolved(value: str, shipped: dict[str, str]) -> str:
    found = 1
    while found:
        value, found = _REFERENCE.subn(lambda m: shipped.get(m[1]) or m[2] or "", value)
    return value


def _gateway_keys() -> set[tuple[str, str]]:
    keys = {("ai/litellm", "LITELLM_MASTER_KEY")}
    # The module keys of the core modules (the workplace, the RAG servers).
    keys |= {(node, var) for _profile, _dir, node, var, _svc in model_gateway.CORE_MODULES.values()}
    return keys | set(secrets.SECRET_ALIASES[("ai/litellm", "LITELLM_MASTER_KEY")])


def _holds_a_gateway_key(where: str, service: dict) -> bool:
    names = {key for directory, key in _gateway_keys() if directory == where}
    if service.get("env_file"):  # the whole `.env` of the directory, its key included
        return bool(names)
    values = " ".join(str(value) for value in (service.get("environment") or {}).values())
    return any(match[1] in names for match in _REFERENCE.finditer(values))


def _inside(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "http" and parts.hostname == GATEWAY and parts.port == 4000


@pytest.mark.parametrize(("service", "variable"), sorted(ADDRESS.items()))
def test_the_address_the_image_reads_is_the_gateway(service, variable):
    environment = _environment(*service)
    assert _inside(environment.get(variable, "")), (service, variable, environment.get(variable))


@pytest.mark.parametrize(("service", "variable"), sorted(ADDRESS.items()))
def test_the_address_follows_the_setting_of_the_installation(service, variable):
    """A node of a distributed installation sets it (lib/topology.py)."""
    where, name = service
    value = str(SERVICES[(where, name)]["environment"][variable])
    elsewhere = _resolved(value, {"PAPAIA_MODEL_GATEWAY_URL": "http://elsewhere:4000"})
    assert urlsplit(elsewhere).hostname == "elsewhere", (service, variable, value)


def test_every_service_with_a_gateway_key_is_listed():
    holders = {key for key, service in SERVICES.items() if _holds_a_gateway_key(key[0], service)}
    assert holders == set(ADDRESS) | CONFIGURED | GATEWAY_SERVICES, (
        "a service receives a key of the model gateway: list the variable its image reads "
        "the base address from, after a look at the source of the pinned image"
    )


def test_no_address_is_set_under_another_name():
    for (where, name), service in SERVICES.items():
        known = {ADDRESS.get((where, name))} | OPTIONAL.get((where, name), set())
        found = {key for key in service.get("environment") or {} if _ADDRESS_NAME.search(key)}
        assert found <= known, (where, name, sorted(found - known))


@pytest.mark.parametrize("service", sorted(OPTIONAL))
def test_an_optional_address_is_shipped_empty(service):
    environment = _environment(*service)
    for variable in OPTIONAL[service]:
        assert environment[variable] == ""


def test_the_chat_names_the_gateway_in_its_configuration():
    chat = yaml.safe_load((SRC / "ai/librechat/librechat.yaml").read_text(encoding="utf-8"))
    urls = [endpoint["baseURL"] for endpoint in chat["endpoints"]["custom"]]
    fragment = SRC / "ai/voice/integration/ai/librechat/librechat.yaml"
    speech = yaml.safe_load(fragment.read_text(encoding="utf-8"))["speech"]
    for kind in ("stt", "tts"):
        urls += [engine["url"] for engine in speech[kind].values() if "url" in engine]
    assert len(urls) >= 3 and all(_inside(url) for url in urls), urls


def test_the_file_search_sends_text_to_the_gateway():
    # Token ids belong to a tokenizer the local embedding models do not share, and the image
    # would have to download its table.
    environment = _environment("ai/librechat", "librechat-ragapi")
    assert environment["RAG_CHECK_EMBEDDING_CTX_LENGTH"] == "false"
