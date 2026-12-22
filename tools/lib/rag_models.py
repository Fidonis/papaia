"""The embedding models the RAG collections name, against the embedding routes of the gateway.

Every collection of the profile rag records the model its vectors were made with in the
meta collection (`EMBEDDING_META_COLLECTION`, one point per collection with the payload
`collection`, `embedding_model`, `vector_dimension`). The search server embeds a query and
the ingester a document with exactly that model name. Their module keys hold only the
embedding routes of the rendered gateway configuration (ADR 0031 amendment 2), so a
collection whose model is no such route can no longer be searched or filled: a model added
in LiteLLM's Admin UI, or an overlay entry without `model_info.mode: embedding`
(Fidonis/papaia#915).

`doctor rag` fails for such a collection. The preflight of `upgrade` stops for it when the
upgrade itself would take the route away: the installed gateway configuration serves the model
and the target's does not. A collection whose model had no route before is a warning only, the
upgrade changes nothing for it. The preflight is the code of the installed release run against
the target's tree, so the upgrade from 1.14 does not make this check; the change manifest of
1.15.0 says what to do. The models
are read inside the running search server's container with its interpreter: Qdrant's
api-key stays in that container's environment and is never part of a command line, an
output or a log. Only the collection and model names come back.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

import yaml

from . import common, model_gateway, model_routes, rag_images, status, topology

SEARCH_SERVICE = rag_images.SEARCH_SERVICE
RAG_PROFILE = "rag"
DOC = "docs/rag.md#embedding-models-at-the-upgrade"
READ_TIMEOUT_SECONDS = 90.0
PAGE_SIZE = 256
MAX_PAGES = 64
MAX_NAME = 256
SHOWN_COLLECTIONS = 5

Runner = Callable[[Sequence[str], float], status.CommandResult]

# Runs inside the search server's container (python -I, standard library only). QDRANT_URL
# and QDRANT_JWT_SECRET (Qdrant's api-key, see src/ai/rag/docker-compose.yml) are read from
# the container's environment; no proxy is used, so the key goes to Qdrant and nowhere
# else. It pages through the meta collection and prints one JSON line: the pairs
# [collection, model], or one fixed word for a failure, never a body or a traceback. A meta
# collection that does not exist yet means that no collection was filled. Only pairs of a
# collection that exists are printed: one deleted in Qdrant itself leaves its record behind.
_META_SCRIPT = (
    "import json,os,urllib.error,urllib.parse,urllib.request\n"
    "def out(**k):\n"
    "    print(json.dumps(k)); raise SystemExit(0)\n"
    "o=urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
    "u=os.environ.get('QDRANT_URL','').rstrip('/')\n"
    "c=os.environ.get('EMBEDDING_META_COLLECTION') or '_collection_meta'\n"
    "if not u.startswith(('http://','https://')): out(error='config')\n"
    "h={'api-key':os.environ.get('QDRANT_JWT_SECRET',''),'Content-Type':'application/json'}\n"
    "p=u+'/collections/'+urllib.parse.quote(c,safe='')+'/points/scroll'\n"
    "found=[]\n"
    "n=None\n"
    "for i in range(MAX_PAGES):\n"
    "    b={'limit':PAGE_SIZE,'with_payload':['collection','embedding_model'],"
    "'with_vector':False}\n"
    "    if n is not None: b['offset']=n\n"
    "    q=urllib.request.Request(p,data=json.dumps(b).encode(),headers=h,method='POST')\n"
    "    try:\n"
    "        with o.open(q,timeout=20) as r: d=json.loads(r.read(8388608))\n"
    "    except urllib.error.HTTPError as e:\n"
    "        if e.code==404 and i==0: out(collections=[])\n"
    "        out(error='http',code=e.code)\n"
    "    except (OSError,ValueError): out(error='unreachable')\n"
    "    r=d.get('result') if isinstance(d,dict) else None\n"
    "    if not isinstance(r,dict) or not isinstance(r.get('points'),list): out(error='answer')\n"
    "    for x in r['points']:\n"
    "        y=x.get('payload') if isinstance(x,dict) else None\n"
    "        if isinstance(y,dict) and isinstance(y.get('collection'),str)"
    " and isinstance(y.get('embedding_model'),str):\n"
    "            found.append([y['collection'],y['embedding_model']])\n"
    "    n=r.get('next_page_offset')\n"
    "    if n is None: break\n"
    "else: out(error='too_many')\n"
    "q=urllib.request.Request(u+'/collections',headers=h)\n"
    "try:\n"
    "    with o.open(q,timeout=20) as r: d=json.loads(r.read(8388608))\n"
    "except urllib.error.HTTPError as e: out(error='http',code=e.code)\n"
    "except (OSError,ValueError): out(error='unreachable')\n"
    "r=d.get('result') if isinstance(d,dict) else None\n"
    "if not isinstance(r,dict) or not isinstance(r.get('collections'),list):"
    " out(error='answer')\n"
    "k={str(x.get('name')) for x in r['collections'] if isinstance(x,dict)}\n"
    "out(collections=[y for y in found if y[0] in k])\n"
).replace("MAX_PAGES", str(MAX_PAGES)).replace("PAGE_SIZE", str(PAGE_SIZE))

_ERRORS = {
    "config": "the search server has no QDRANT_URL",
    "unreachable": "Qdrant did not answer the search server",
    "answer": "Qdrant's answer was not understood",
    "too_many": f"the meta collection holds more than {MAX_PAGES * PAGE_SIZE} entries",
}


def shown(value: str) -> str:
    """A name from the meta collection, safe to print: printable characters only, bounded."""
    text = "".join(ch for ch in value if ch.isprintable())
    return text if len(text) <= 80 else text[:77] + "..."


def read_argv(container: str) -> list[str]:
    """The command that reads the meta collection inside `container`; it holds no secret."""
    return ["docker", "exec", container, "python", "-I", "-c", _META_SCRIPT]


def read_collection_models(container: str, run: Runner) -> tuple[dict[str, str] | None, str]:
    """(collection -> embedding model, "") as the meta collection records them, or (None,
    reason) when they cannot be read."""
    done = run(read_argv(container), READ_TIMEOUT_SECONDS)
    if done.returncode != 0:
        return None, f"docker exec into {SEARCH_SERVICE} failed (exit {done.returncode})"
    try:
        answer = json.loads(status.first_line(done.stdout or ""))
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        return None, f"{SEARCH_SERVICE} gave no answer"
    error = answer.get("error")
    if error is not None:
        if error == "http":
            code = answer.get("code")
            code = code if isinstance(code, int) and not isinstance(code, bool) else 0
            return None, f"Qdrant answered with HTTP {code}"
        return None, _ERRORS.get(str(error), f"{SEARCH_SERVICE} gave no answer")
    pairs = answer.get("collections")
    if set(answer) != {"collections"} or not isinstance(pairs, list):
        return None, f"{SEARCH_SERVICE} gave no answer"
    found: dict[str, str] = {}
    for pair in pairs:
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or not all(isinstance(p, str) and 0 < len(p) <= MAX_NAME for p in pair)
        ):
            return None, f"{SEARCH_SERVICE} gave no answer"
        found[pair[0]] = pair[1]
    return found, ""


def unrouted(models: dict[str, str], routes: Iterable[str]) -> dict[str, list[str]]:
    """model -> its collections, for every model a collection names that is no route."""
    known = set(routes)
    missing: dict[str, list[str]] = {}
    for collection, model in sorted(models.items()):
        if model not in known:
            missing.setdefault(model, []).append(collection)
    return dict(sorted(missing.items()))


def _collections(names: list[str]) -> str:
    listed = ", ".join(shown(n) for n in names[:SHOWN_COLLECTIONS])
    more = len(names) - SHOWN_COLLECTIONS
    noun = "collection" if len(names) == 1 else "collections"
    return f"{noun} {listed}" + (f" and {more} more" if more > 0 else "")


def unrouted_message(missing: dict[str, list[str]], where: str) -> str:
    """The finding for `missing` (unrouted()); `where` names the gateway configuration."""
    models = "; ".join(
        f"{shown(model)} ({_collections(names)})" for model, names in missing.items()
    )
    many = len(missing) > 1
    return (
        f"the RAG collections embed with {'models' if many else 'a model'} that "
        f"{'are' if many else 'is'} no embedding route of {where}: {models}. The search "
        "server and the ingester embed with module keys that hold the embedding routes "
        "only, so these collections can no longer be searched or filled. Add each model to "
        "$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml under the same name with "
        f"model_info.mode: embedding ({DOC})"
    )


def already_unrouted_message(missing: dict[str, list[str]]) -> str:
    """The upgrade's warning for `missing` (unrouted()): models the installed gateway
    configuration routes no embeddings to either."""
    models = "; ".join(
        f"{shown(model)} ({_collections(names)})" for model, names in missing.items()
    )
    many = len(missing) > 1
    return (
        f"the RAG collections embed with {'models' if many else 'a model'} that "
        f"{'were' if many else 'was'} no embedding route before this upgrade either: "
        f"{models}. This does not stop the upgrade; these collections stay unsearchable and "
        "unfilled until the route exists. To repair, add each model to "
        "$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml "
        "under the same name with model_info.mode: embedding (a model server outside the "
        "stack over https only), then run 'papaia-ctl start' and 'papaia-ctl doctor rag' "
        f"({DOC})"
    )


def unread_message(reason: str) -> str:
    """The warning when the models of the collections cannot be read."""
    return (
        f"the embedding models of the RAG collections could not be read ({reason}), so it "
        "is not checked that each is an embedding route of the gateway configuration; "
        f"check them by hand ({DOC})"
    )


# ── upgrade ────────────────────────────────────────────────────────────────


def installed_routes(config_dir: Path) -> tuple[list[str] | None, str]:
    """(embedding routes the RAG services have before the upgrade, "") or (None, why that is
    not known and what settles it). Known from the rendered gateway configuration of the
    installed release, and only while the services hold module keys: the gateway's master
    key, which they held up to 1.14, also reaches models that are in no configuration.
    `start` takes that key away, so the overlay entries have to come before it."""
    config_dir = Path(config_dir)
    if any(model_gateway.holds_master_key(config_dir, m) for m in model_gateway.ROUTE_NEEDS):
        return None, (
            "the RAG services still hold the gateway's master key, so these collections may "
            "work today. 'papaia-ctl start' replaces that key with module keys for the "
            "embedding routes only: add the overlay entries first, then run "
            "'papaia-ctl start' and repeat the upgrade"
        )
    try:
        return model_routes.embedding_aliases(model_routes.load_rendered(config_dir)), ""
    except model_routes.ModelRoutesError as exc:
        return None, f"{exc}. 'papaia-ctl start' renders that file; repeat the upgrade after it"


def search_container(config_dir: Path, run: Runner) -> str | None:
    """The running search server's container of this host, None when there is none."""
    project = status.compose_project(Path(config_dir))
    done = run(
        [
            "docker", "ps", "-q",
            "--filter", f"label=com.docker.compose.project={project}",
            "--filter", f"label=com.docker.compose.service={SEARCH_SERVICE}",
            "--filter", "status=running",
        ],
        status.DOCKER_TIMEOUT_SECONDS,
    )  # fmt: skip
    ids = (done.stdout or "").split() if done.returncode == 0 else []
    return ids[0] if len(ids) == 1 else None


def upgrade_findings(
    config_dir: Path, litellm_text: str | None, *, run: Runner | None = None
) -> tuple[list[str], list[str]]:
    """(findings, warnings) of the upgrade's preflight: every collection's model is an
    embedding route of the target release's gateway configuration, `litellm_text` (the dry
    render of `ai/litellm/config.yaml`, None when it was refused or is not rendered). A model
    without such a route is a finding when the installed configuration routes it or when that
    is not known (installed_routes), and a warning when it had no route before either.

    Skipped without the profiles rag and litellm and when the render was refused (that
    refusal is a finding of its own). A distributed installation and a search server that
    does not run or cannot read Qdrant give a warning: a stopped stack must still upgrade."""
    profiles = common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env"))
    if RAG_PROFILE not in profiles or model_routes.PROFILE not in profiles:
        return [], []
    if litellm_text is None:
        return [], []
    try:
        routes = model_routes.embedding_aliases(yaml.safe_load(litellm_text))
    except (yaml.YAMLError, model_routes.ModelRoutesError):
        return [], []
    if topology.is_distributed(Path(config_dir)):
        return [], [
            "the embedding models of the RAG collections are not checked on a distributed "
            "installation; check by hand that each is an embedding route of the target "
            f"release ({DOC})"
        ]
    run = run or status.run_command
    container = search_container(Path(config_dir), run)
    if container is None:
        return [], [unread_message(f"{SEARCH_SERVICE} does not run")]
    models, reason = read_collection_models(container, run)
    if models is None:
        return [], [unread_message(reason)]
    missing = unrouted(models, routes)
    if not missing:
        return [], []
    target = "the target release's gateway configuration"
    before, unknown = installed_routes(Path(config_dir))
    if before is None:
        return [
            f"{unrouted_message(missing, target)}. Whether this was so before the upgrade "
            f"is not known: {unknown}"
        ], []
    lost = {m: names for m, names in missing.items() if m in before}
    old = {m: names for m, names in missing.items() if m not in before}
    findings = [unrouted_message(lost, target)] if lost else []
    warnings = [already_unrouted_message(old)] if old else []
    return findings, warnings
