"""The paths of the core services for `papaia-ctl person export|erase` (security 1.14
no. 2a, RE-64, RE-100): chat, model gateway and identity provider hold personal data
without a module contract, so the core brings one export and one erasure path for each.
The operator never reaches into a database; lib/person.py runs these paths in the order
of an erasure and checks, audits and journals every answer.

* `core-chat` (LibreChat's database): a `mongosh` script on stdin of `docker exec` in
  the chat database container. The script creates a role and a login for this one call
  (read only for an export, find and remove for an erasure, on the chat's collections
  alone), does its work signed in with that login and drops both in `finally`. The
  password is made here, lives in memory and on the script's stdin only. The person's
  chat accounts are found by the OIDC id (`openidId` = `sub`); everything filed under
  them goes with them, the accounts last. The answer holds the account ids and the mail
  address of the accounts (for the gateway and the reconciliation) and, for an export,
  the documents. An erasure asks `lookup` first, which answers ids and addresses alone:
  lib/person.py writes them down before anything is deleted (lib/person_chat_ids.py).
* `model-gateway` (LiteLLM): the management API inside the gateway's container
  (lib/model_gateway.py, two more routes: `GET /customer/info`, `POST /customer/delete`).
  Usage is kept per end user; an end user is whatever id a caller sent, here the `sub`,
  the chat account id or the mail. The export keeps the usage sum (`spend`) and nothing
  else of the answer. The erase removes the end-user records only: the per-request usage
  rows and the daily sums under the chat account id stay (MN-17), and lib/person.py names
  them as not included. While the profile `agentgateway` is on, the same path covers the
  request log of that gateway (lib/model_usage.py): `psql` inside `agentgateway-db` reads,
  deletes and counts the rows that carry a pseudonym of one of the ids, all of them
  metadata of one request. Both stores have to answer.
* `identity` (Keycloak): papaia-lifecycle's `person` command through `docker exec`, so
  the request runs as `svc-papaia-lifecycle`, the one account that holds the rights to
  end sessions and delete persons (no further account gets them). `revoke` disables the
  account, ends its sessions and removes its consents; `delete` removes it. The running
  papaia-lifecycle journals both from the admin events (`account_disable`,
  `account_delete`) and keeps the tombstone.

* `knowledge-base` (the search server of the profile rag, Fidonis/papaia#866): the
  person's own collection `personal-<SHA-256 of sub>` and the grants that name her as
  `user:<sub>`, read and removed in Qdrant directly by a script run with the search
  server's interpreter inside its container (`python -I`, standard library), as
  lib/rag_models.py reads the meta collection: Qdrant's api-key stays in that container's
  environment. The export holds the documents put back together from their pieces and the
  grants; the erase drops the collection, its entry in the meta collection and those
  grants, as `erase_personal_data` of qdrant-mcp-rbac 0.7.0 does. Documents of shared
  collections are not touched: they belong to the source the ingester reads. The erasure
  is entered in the journal `knowledge-base`, which `start` applies again after a restore
  (lib/knowledge_journal.py).

Every operation also has `check`, the reconciliation after an erasure: the number of
documents, end users and accounts that still name the person by `sub`, chat account or
mail. Answers are counts and ids, never content, except the documents of an export.
"""

from __future__ import annotations

import json
import re
import secrets
import urllib.parse
from collections.abc import Callable
from pathlib import Path

from . import common, model_gateway, model_usage, status

CHAT = "core-chat"
GATEWAY = "model-gateway"
IDENTITY = "identity"
KNOWLEDGE = "knowledge-base"
SERVICES = (IDENTITY, CHAT, GATEWAY, KNOWLEDGE)
OPERATIONS = {
    CHAT: ("lookup", "export", "erase", "check"),
    GATEWAY: ("export", "erase", "check"),
    IDENTITY: ("export", "revoke", "delete", "check"),
    KNOWLEDGE: ("export", "erase", "check"),
}
TITLES = {CHAT: "Chat", GATEWAY: "Modellzugang (Nutzung)", IDENTITY: "Anmeldedienst",
          KNOWLEDGE: "Wissensbasis (eigene Dokumente)"}
CATALOG_IDS = {CHAT: "core.chat", GATEWAY: "core.model-gateway", IDENTITY: "core.identity",
               KNOWLEDGE: "core.rag"}

CHAT_SERVICE = "librechat-mongodb"
CHAT_DATABASE = "LibreChat"
CHAT_MARKER = "PAPAIA_PERSON_CHAT "
# Collection and the field that names the account, as papaia-replay erases them
# (src/infra/replay/replay.py CHAT_OBJECTS); the accounts (`users`) go last.
CHAT_OBJECTS: tuple[tuple[str, str], ...] = (
    ("conversations", "user"),
    ("messages", "user"),
    ("files", "user"),
    ("presets", "user"),
    ("prompts", "author"),
    ("promptgroups", "author"),
    ("sharedlinks", "user"),
    ("conversationtags", "user"),
    ("toolcalls", "user"),
    ("memoryentries", "userId"),
    ("pluginauths", "userId"),
    ("keys", "userId"),
    ("balances", "user"),
    ("transactions", "user"),
    ("tokens", "userId"),
    ("sessions", "user"),
)
# Sign-in material of the account, not data about the person: erased, never exported.
CHAT_NOT_EXPORTED = ("pluginauths", "keys", "tokens", "sessions")
CHAT_ACCOUNT_FIELDS = ("name", "username", "email", "provider", "role", "createdAt",
                       "updatedAt")
MAX_ACCOUNTS = 16

LIFECYCLE_SERVICE = "papaia-lifecycle"
LIFECYCLE_COMMAND = (
    "python3", "-I", "/opt/papaia-lifecycle/lifecycle.py", "person",
    "--keycloak-url=https://keycloak:8443",
    "--ca-file=/etc/papaia-lifecycle/local-ca.crt",
    "--account-dir=/run/papaia-lifecycle/account",
)

EXEC_TIMEOUT_SECONDS = 900
DOCKER_TIMEOUT_SECONDS = 30
MAX_ANSWER_BYTES = 100 * 1024 * 1024

_KEYCLOAK_ID_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
_ACCOUNT_RE = re.compile(r"[0-9a-f]{24}")
_COUNT_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_MAIL_RE = re.compile(r"[^@\s\x00-\x1f\x7f]{1,64}@[^@\s\x00-\x1f\x7f]{1,255}")

Runner = Callable[[list[str], "str | None", int], object]


class CoreError(Exception):
    """A backend did not answer, refused, or answered outside its shape. The message is a
    short code; it never names the person."""


# ── answers ──────────────────────────────────────────────────────────────────

_SHAPES = {
    (CHAT, "lookup"): {"accounts", "mails"},
    (CHAT, "export"): {"accounts", "mails", "data"},
    (CHAT, "erase"): {"accounts", "mails", "counts"},
    (GATEWAY, "export"): {"data"},
    (IDENTITY, "export"): {"found", "mails", "data"},
    (IDENTITY, "revoke"): {"found", "mails", "counts"},
    (KNOWLEDGE, "export"): {"data"},
}


def check_answer(service: str, operation: str, doc: object) -> dict:
    """The answer of one path in its shape, or CoreError("invalid_answer")."""
    fields = _SHAPES.get((service, operation), {"counts"})
    if not isinstance(doc, dict) or set(doc) != fields:
        raise CoreError("invalid_answer")
    if "found" in doc and not isinstance(doc["found"], bool):
        raise CoreError("invalid_answer")
    if "data" in doc and not isinstance(doc["data"], dict):
        raise CoreError("invalid_answer")
    accounts = doc.get("accounts", [])
    if not isinstance(accounts, list) or len(accounts) > MAX_ACCOUNTS or not all(
        isinstance(a, str) and _ACCOUNT_RE.fullmatch(a) for a in accounts
    ):
        raise CoreError("invalid_answer")
    mails = doc.get("mails", [])
    if not isinstance(mails, list) or len(mails) > MAX_ACCOUNTS or not all(
        isinstance(m, str) and _MAIL_RE.fullmatch(m) for m in mails
    ):
        raise CoreError("invalid_answer")
    counts = doc.get("counts", {})
    if not isinstance(counts, dict) or len(counts) > 32 or not all(
        isinstance(k, str) and _COUNT_RE.fullmatch(k) and type(v) is int and 0 <= v <= 2**53
        for k, v in counts.items()
    ):
        raise CoreError("invalid_answer")
    return doc


# ── the paths ────────────────────────────────────────────────────────────────


def chat_script(operation: str, request: dict, user: str, password: str) -> str:
    """The mongosh script of one chat call. Its first line is the request as JSON; the
    login of this call is created, used and dropped inside it."""
    actions = ["find", "remove"] if operation == "erase" else ["find"]
    req = {
        "operation": operation,
        "sub": request["sub"],
        "mails": list(request.get("mails", [])),
        "accounts": list(request.get("accounts", [])),
        "database": CHAT_DATABASE,
        "objects": [list(o) for o in CHAT_OBJECTS],
        "export": [list(o) for o in CHAT_OBJECTS if o[0] not in CHAT_NOT_EXPORTED],
        "account_fields": {name: 1 for name in CHAT_ACCOUNT_FIELDS},
        "max_accounts": MAX_ACCOUNTS,
        "actions": actions,
        "login": {"user": user, "password": password},
    }
    return (
        f"const req = {json.dumps(req, sort_keys=True)};\n"
        "const adm = db.getSiblingDB('admin');\n"
        "const names = req.objects.map(o => o[0]).concat(['users']);\n"
        "const privileges = names.map(c => ({resource: {db: req.database, collection: c},"
        " actions: req.actions}));\n"
        "let out = null;\n"
        "try {\n"
        "  adm.createRole({role: req.login.user, privileges: privileges, roles: []});\n"
        "  adm.createUser({user: req.login.user, pwd: req.login.password,"
        " roles: [{role: req.login.user, db: 'admin'}], mechanisms: ['SCRAM-SHA-256']});\n"
        "  const conn = new Mongo('mongodb://' + encodeURIComponent(req.login.user) + ':'"
        " + encodeURIComponent(req.login.password) + '@127.0.0.1:27017/' + req.database"
        " + '?authSource=admin&authMechanism=SCRAM-SHA-256');\n"
        "  const ldb = conn.getDB(req.database);\n"
        "  const found = ldb.getCollection('users').find({openidId: req.sub},"
        " {_id: 1, email: 1}).limit(req.max_accounts + 1).toArray();\n"
        "  if (found.length > req.max_accounts) throw new Error('too many accounts');\n"
        "  const ids = found.map(a => a._id);\n"
        "  const hex = ids.map(i => i.toHexString());\n"
        "  const known = req.accounts.map(h => ObjectId(h));\n"
        "  // LibreChat files some objects under the id as a string, others as an object id.\n"
        "  const refs = ids.concat(known, hex, req.accounts);\n"
        "  const mails = [...new Set(found.map(a => a.email)"
        ".filter(m => typeof m === 'string' && m.length > 0))];\n"
        "  const by = (f) => ({[f]: {$in: refs}});\n"
        "  if (req.operation === 'lookup') {\n"
        "    out = {accounts: hex, mails: mails};\n"
        "  } else if (req.operation === 'export') {\n"
        "    const data = {accounts: ldb.getCollection('users').find({_id: {$in: ids}},"
        " req.account_fields).toArray()};\n"
        "    for (const [c, f] of req.export) data[c] = ldb.getCollection(c).find(by(f))"
        ".toArray();\n"
        "    out = {accounts: hex, mails: mails, data: data};\n"
        "  } else if (req.operation === 'erase') {\n"
        "    const counts = {};\n"
        "    for (const [c, f] of req.objects) counts['chat_' + c] = ldb.getCollection(c)"
        ".deleteMany(by(f)).deletedCount;\n"
        "    counts.chat_accounts = ldb.getCollection('users').deleteMany({_id: {$in: ids}})"
        ".deletedCount;\n"
        "    out = {accounts: hex, mails: mails, counts: counts};\n"
        "  } else {\n"
        "    const counts = {};\n"
        "    for (const [c, f] of req.objects) counts['chat_' + c] = ldb.getCollection(c)"
        ".countDocuments(by(f));\n"
        "    counts.chat_accounts = ldb.getCollection('users').countDocuments({$or: ["
        "{openidId: req.sub}, {_id: {$in: ids.concat(known)}}, {email: {$in: req.mails}}]});\n"
        "    out = {counts: counts};\n"
        "  }\n"
        "  conn.close();\n"
        "} finally {\n"
        "  try { adm.dropUser(req.login.user); } catch (e) { print('drop login failed'); }\n"
        "  try { adm.dropRole(req.login.user); } catch (e) { print('drop role failed'); }\n"
        "}\n"
        f"print('{CHAT_MARKER}' + EJSON.stringify(out, {{relaxed: true}}));\n"
    )


# The answer line: the marker at the start of a line, after the prompts mongosh prints
# for the piped lines (`admin> `, `rs0 [direct: primary] admin> `, `... ` for a continued
# statement, any number of them; never a quote or a brace),
# and one JSON object to the end of the line. An echo of the piped script never matches:
# there a prompt is followed by the statement, and the marker in `print(...)` by a quote.
_CHAT_ANSWER_RE = re.compile(
    r"^(?:[^>\"'{}]{1,64}> |\.\.\. )*" + re.escape(CHAT_MARKER) + r"(\{.*\})\s*$"
)


def chat_answer(stdout: str) -> dict:
    """The chat path's answer in what mongosh printed. mongosh echoes the piped script,
    which holds the password: only the answer line is read, nothing of the output is
    printed or kept. Exactly one answer line, or CoreError."""
    found = [m for m in map(_CHAT_ANSWER_RE.match, stdout.splitlines()) if m]
    if len(found) != 1 or len(found[0].group(1)) > MAX_ANSWER_BYTES:
        raise CoreError("backend_failed")
    try:
        doc = json.loads(found[0].group(1))
    except ValueError:
        raise CoreError("invalid_answer") from None
    if not isinstance(doc, dict):
        raise CoreError("invalid_answer")
    return doc


# ── knowledge base ───────────────────────────────────────────────────────────

KNOWLEDGE_SERVICE = "qdrant-mcp"
KNOWLEDGE_PAGE = 256
KNOWLEDGE_MAX_PAGES = 400

# Runs inside the search server's container (python -I, standard library only) with the
# request on stdin: {"operation", "sub"}. QDRANT_URL and QDRANT_JWT_SECRET (Qdrant's
# api-key) and the names of the meta and grant collections come from the container's
# environment; no proxy is used. It prints one JSON line: the answer, or {"error": word}.
# The collection name is the one qdrant-mcp-rbac 0.7.0 derives (src/auth/personal.py).
# The first part is shared with the script of the erasure journal (lib/knowledge_journal.py).
KNOWLEDGE_PRELUDE = r"""
import hashlib,json,os,sys,urllib.error,urllib.parse,urllib.request
def out(**k):
    print(json.dumps(k,ensure_ascii=False)); raise SystemExit(0)
try: req=json.loads(sys.stdin.read(REQUEST))
except ValueError: out(error='request')
o=urllib.request.build_opener(urllib.request.ProxyHandler({}))
u=os.environ.get('QDRANT_URL','').rstrip('/')
if not u.startswith(('http://','https://')): out(error='config')
meta=os.environ.get('EMBEDDING_META_COLLECTION') or '_collection_meta'
acl=os.environ.get('RBAC_ACL_COLLECTION') or '_rbac_acl'
h={'api-key':os.environ.get('QDRANT_JWT_SECRET',''),'Content-Type':'application/json'}
def personal(sub): return 'personal-'+hashlib.sha256(sub.encode('utf-8')).hexdigest()
def call(method,path,body=None,missing=None):
    q=urllib.request.Request(u+path,data=None if body is None else json.dumps(body).encode(),
                             headers=h,method=method)
    try:
        with o.open(q,timeout=60) as r: d=json.loads(r.read(67108864))
    except urllib.error.HTTPError as e:
        if e.code==404 and missing is not None: return missing
        out(error='http',code=e.code)
    except (OSError,ValueError): out(error='unreachable')
    r=d.get('result') if isinstance(d,dict) else None
    if r is None: out(error='answer')
    return r
def c(n): return '/collections/'+urllib.parse.quote(n,safe='')
def match(key,value): return {'key':key,'match':{'value':value}}
def scroll(n,flt,fields,pages=PAGES):
    found=[]; nxt=None
    for i in range(pages):
        b={'limit':PAGE,'with_payload':fields,'with_vector':False}
        if flt is not None: b['filter']=flt
        if nxt is not None: b['offset']=nxt
        r=call('POST',c(n)+'/points/scroll',b,missing={'points':[]})
        if not isinstance(r,dict) or not isinstance(r.get('points'),list): out(error='answer')
        found+=[x for x in r['points'] if isinstance(x,dict)]
        nxt=r.get('next_page_offset')
        if nxt is None: return found
    out(error='too_many')
def payloads(n,flt,fields): return [x.get('payload') or {} for x in scroll(n,flt,fields)]
def count(n,flt=None):
    b={'exact':True}
    if flt is not None: b['filter']=flt
    r=call('POST',c(n)+'/points/count',b,missing={'count':0})
    v=r.get('count') if isinstance(r,dict) else None
    if not isinstance(v,int): out(error='answer')
    return v
def exists(n): return bool((call('GET',c(n)+'/exists') or {}).get('exists'))
"""


def knowledge_script(body: str, *, request_bytes: int = 65536) -> str:
    """The shared part with `body`, as `python -I -c` takes it."""
    prelude = KNOWLEDGE_PRELUDE.replace("PAGES", str(KNOWLEDGE_MAX_PAGES))
    prelude = prelude.replace("PAGE", str(KNOWLEDGE_PAGE))
    return prelude.replace("REQUEST", str(request_bytes)) + body


KNOWLEDGE_SCRIPT = knowledge_script(r"""
op,sub=req.get('operation'),req.get('sub')
if op not in ('export','erase','check') or not isinstance(sub,str) or not sub.strip():
    out(error='request')
name=personal(sub)
holder='user:'+sub
mine={'must':[match('owner_sub',sub)]}
grants={'must':[match('role',holder)]}
# Everything the erasure removes, apart from the collection: its meta entry, the grants
# that name the person and any grant on the collection (the server writes none).
entry={'must':[match('collection',name)]}
removed={'should':[match('role',holder),match('collection',name)]}
there=exists(name)
if op=='check':
    out(counts={'personal_collection':int(there),
                'personal_points':count(name,mine) if there else 0,
                'personal_meta':count(meta,entry),'personal_grants':count(acl,removed)})
if op=='export':
    docs={}
    if there:
        for p in payloads(name,mine,['document_id','chunk_index','char_start','text','title',
                                     'metadata','added_at']):
            d=docs.setdefault(str(p.get('document_id')),
                              {'document_id':p.get('document_id'),'title':p.get('title'),
                               'metadata':p.get('metadata'),'added_at':p.get('added_at'),
                               'pieces':[]})
            d['pieces'].append(p)
    documents=[]
    for key in sorted(docs):
        d=docs[key]
        pieces=sorted((p['char_start'] if isinstance(p.get('char_start'),int) else 0,
                       p['text'] if isinstance(p.get('text'),str) else '') for p in d.pop('pieces'))
        parts=[]; covered=0
        for s,piece in pieces:
            if s+len(piece)<=covered: continue
            parts.append(piece[max(0,covered-s):]); covered=s+len(piece)
        d['text']=''.join(parts); documents.append(d)
    held=[{'collection':g.get('collection'),'access':g.get('access')}
          for g in payloads(acl,grants,['collection','access'])]
    out(data={'collection':name,'exists':there,'documents':documents,'grants':held})
points=count(name,mine) if there else 0
if there: call('DELETE',c(name))
call('POST',c(meta)+'/points/delete?wait=true',{'filter':entry},missing={})
gone=count(acl,removed)
call('POST',c(acl)+'/points/delete?wait=true',{'filter':removed},missing={})
# Counts are reported as erased only once Qdrant holds none of it any more.
if exists(name) is not False: out(error='left')
if count(meta,entry) or count(acl,removed): out(error='left')
out(counts={'personal_collection':int(there),'personal_points':points,'personal_grants':gone})
""")


def knowledge_answer(stdout: str) -> dict:
    """The one JSON line of the knowledge-base script, or CoreError."""
    lines = (stdout or "").strip().splitlines()
    try:
        doc = json.loads(lines[-1]) if lines else None
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        raise CoreError("invalid_answer")
    if "error" in doc:
        raise CoreError("backend_failed")
    return doc


def _run(argv: list[str], stdin: str | None, timeout: int):
    """`docker` with literal programs and the containers of this installation, the data
    on stdin, no shell (librechat_history.run_with_input)."""
    from . import librechat_history

    return librechat_history.run_with_input(argv, stdin, float(timeout))


class DockerCore:
    """The four paths on this host, each through `docker exec` of its own container."""

    def __init__(self, config_dir: Path, repo_root: Path, *, runner: Runner | None = None):
        self.config_dir, self.repo_root = Path(config_dir), Path(repo_root)
        self.runner = runner or _run

    def call(self, service: str, operation: str, request: dict) -> dict:
        if operation not in OPERATIONS.get(service, ()):
            raise CoreError("unknown_operation")
        if service == CHAT:
            doc = self._chat(operation, request)
        elif service == GATEWAY:
            doc = self._gateway(operation, request)
        elif service == KNOWLEDGE:
            doc = self._knowledge(operation, request)
        else:
            doc = self._identity(operation, request)
        return check_answer(service, operation, doc)

    def _container(self, service: str) -> str:
        project = status.compose_project(self.config_dir)
        done = self.runner(
            ["docker", "ps", "-q",
             "--filter", f"label=com.docker.compose.project={project}",
             "--filter", f"label=com.docker.compose.service={service}",
             "--filter", "status=running"],
            None, DOCKER_TIMEOUT_SECONDS,
        )  # fmt: skip
        ids = (done.stdout or "").split() if done.returncode == 0 else []
        if len(ids) != 1:
            raise CoreError("not_running")
        return ids[0]

    def _chat(self, operation: str, request: dict) -> dict:
        container = self._container(CHAT_SERVICE)
        user = f"papaia-person-{secrets.token_hex(8)}"
        script = chat_script(operation, request, user, secrets.token_urlsafe(32))
        done = self.runner(
            ["docker", "exec", "-i", container, "mongosh", "--quiet", "--norc",
             "mongodb://127.0.0.1:27017/admin"],
            script, EXEC_TIMEOUT_SECONDS,
        )  # fmt: skip
        if done.returncode != 0:
            raise CoreError("backend_failed")
        return chat_answer(done.stdout or "")

    def _gateway(self, operation: str, request: dict) -> dict:
        """Both gateways keep usage: LiteLLM (also when the installation names no profile,
        as before there was a second one) and agentgateway."""
        profiles = common.cluster_profiles(common.parse_env_file(self.config_dir / ".env"))
        second = model_usage.PROFILE in profiles
        doc: dict = {"data": {}} if operation == "export" else {"counts": {}}
        key = "data" if operation == "export" else "counts"
        # Both are asked even when one fails: what can be erased now is erased now.
        failed: list[CoreError] = []
        paths = []
        if second:
            paths.append(self._usage)
        elif operation == "erase" and (
            self.config_dir / model_usage.PSEUDONYM_KEY_FILE
        ).is_file():
            try:
                self._usage_note(request)
            except CoreError as exc:
                failed.append(exc)
        if "litellm" in profiles or not second:
            paths.append(self._litellm)
        for path in paths:
            try:
                doc[key] |= path(operation, request)[key]
            except CoreError as exc:
                failed.append(exc)
        if failed:
            raise failed[0]
        return doc

    def _usage_ids(self, request: dict) -> tuple[str, list[str]]:
        """(the pseudonym of the person's `sub`, the pseudonyms of the request's ids)."""
        usage_key = model_usage.read_key(self.config_dir)
        return (model_usage.pseudonym(usage_key, request["ids"][0]),
                model_usage.pseudonyms(usage_key, request["ids"]))

    def _usage_names(self, request: dict) -> tuple[str, list[str]]:
        """The same, with every pseudonym an earlier erasure of the person noted."""
        subject, names = self._usage_ids(request)
        return subject, sorted({*names, *model_usage.noted(self.config_dir, subject)})

    def _usage_note(self, request: dict) -> None:
        try:
            model_usage.note(self.config_dir, *self._usage_names(request))
        except (model_usage.ModelUsageError, OSError):
            raise CoreError("backend_failed") from None

    def _usage(self, operation: str, request: dict) -> dict:
        unnoted = None
        if operation == "erase":
            # Noted before the deletion, so that one that fails or is interrupted is done
            # by agentgateway-db-maintenance; the note stays for rows a restore brings back.
            try:
                self._usage_note(request)
            except CoreError as exc:
                unnoted = exc
        try:
            # An erasure that cannot be noted still deletes under the ids it was given.
            names = (self._usage_ids if unnoted else self._usage_names)(request)[1]
            sql = model_usage.person_sql(operation, names)
            done = self.runner(
                model_usage.psql_command(self._container(model_usage.DB_SERVICE)),
                sql, EXEC_TIMEOUT_SECONDS,
            )
            if done.returncode != 0:
                raise CoreError("backend_failed")
            count, rows = model_usage.person_answer(operation, done.stdout or "")
        except (model_usage.ModelUsageError, OSError):
            raise CoreError("backend_failed") from None
        if unnoted:
            raise unnoted
        if operation == "export":
            return {"data": {"requests": rows}}
        return {"counts": {"gateway_usage_rows": count}}

    def _litellm(self, operation: str, request: dict) -> dict:
        try:
            admin = model_gateway.connect(self.config_dir, runner=self.runner)
            found: list[tuple[str, dict]] = []
            for end_user in request["ids"]:
                status_code, body = admin.call(
                    "GET", "/customer/info?" + urllib.parse.urlencode({"end_user_id": end_user})
                )
                if status_code == 200 and isinstance(body, dict):
                    found.append((end_user, body))
                elif status_code not in (400, 404):
                    raise CoreError("backend_failed")
            if operation == "erase" and found:
                status_code, _ = admin.call(
                    "POST", "/customer/delete", {"user_ids": [u for u, _ in found]}
                )
                if status_code != 200:
                    raise CoreError("backend_failed")
        except model_gateway.ModelGatewayError:
            raise CoreError("backend_failed") from None
        if operation != "export":
            return {"counts": {"gateway_end_users": len(found)}}
        rows = []
        for end_user, body in found:
            spend = body.get("spend", 0)
            if isinstance(spend, bool) or not isinstance(spend, (int, float)):
                raise CoreError("invalid_answer")
            rows.append({"end_user_id": end_user, "spend": spend})
        return {"data": {"end_users": rows}}

    def _knowledge(self, operation: str, request: dict) -> dict:
        return self.in_search_server(
            KNOWLEDGE_SCRIPT, {"operation": operation, "sub": request["sub"]})

    def in_search_server(self, script: str, request: dict) -> dict:
        """`script` in the running search server, the request on its standard input."""
        container = self._container(KNOWLEDGE_SERVICE)
        done = self.runner(
            ["docker", "exec", "-i", container, "python", "-I", "-c", script],
            json.dumps(request),
            EXEC_TIMEOUT_SECONDS,
        )
        if done.returncode != 0:
            raise CoreError("backend_failed")
        return knowledge_answer(done.stdout or "")

    def _identity(self, operation: str, request: dict) -> dict:
        if not _KEYCLOAK_ID_RE.fullmatch(request["sub"]):
            # Not an id of the identity provider: there is no account to look at.
            if operation in ("export", "revoke"):
                empty: dict = {"found": False, "mails": []}
                return empty | ({"data": {"account": None}} if operation == "export"
                                else {"counts": {}})
            return {"counts": {"identity_accounts": 0}}
        container = self._container(LIFECYCLE_SERVICE)
        done = self.runner(
            ["docker", "exec", "-i", container, *LIFECYCLE_COMMAND],
            json.dumps({"operation": operation, "sub": request["sub"]}),
            EXEC_TIMEOUT_SECONDS,
        )
        lines = (done.stdout or "").strip().splitlines()
        if done.returncode != 0 or not lines:
            raise CoreError("backend_failed")
        try:
            return json.loads(lines[-1])
        except ValueError:
            raise CoreError("invalid_answer") from None
