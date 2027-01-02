"""The erasure journal `knowledge-base` of the search server (profile `rag`,
lib/core_journal.py KNOWLEDGE, Fidonis/papaia#1090): what `papaia-ctl person erase` removed
there, applied again after a restore brought it back.

The journal names persons by `subject_ref` (HMAC of the sub under `security/erasure-hmac`)
alone, and the key stays on the host. A script in a one-off container of the search server
names the subjects Qdrant holds data of, the host matches them with the journal, and a
second run of the script removes what the matched persons had before their erasure:

* the documents of their personal collection added up to the time of the entry, also one
  without a time. A document added later stays;
* where none stays: the collection, its meta entry and the grants that name the person;
* personal collections that hold no document and that no grant names: whose they were
  cannot be told, and the first document creates one again.

The subs pass between host and container on standard input and standard output alone; no
message or audit row names them. Docker keeps the output of the one-off container in its log
until the container is removed (`--rm`).
"""

from __future__ import annotations

import hmac
import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from . import core_journal, erasure_journal, erasure_mirror, erasure_verify, person, person_core

NAME = core_journal.KNOWLEDGE.name
KIND = "erase_subject"
# A journal of erasures; the request grows with the persons Qdrant holds data of.
REQUEST_BYTES = 64 * 1024 * 1024

_BODY = r"""
import datetime,re
op=req.get('operation')
if op not in ('holders','replay','residue'): out(error='request')
def names():
    r=call('GET','/collections')
    l=r.get('collections') if isinstance(r,dict) else None
    if not isinstance(l,list): out(error='answer')
    return sorted(n for n in (x.get('name') for x in l if isinstance(x,dict))
                  if isinstance(n,str) and re.fullmatch('personal-[0-9a-f]{64}',n))
def when(value):
    try: d=datetime.datetime.fromisoformat(str(value).replace('Z','+00:00'))
    except ValueError: return None
    return d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)
if op=='holders':
    found={p['role'][5:] for p in payloads(acl,None,['role'])
           if isinstance(p.get('role'),str) and p['role'].startswith('user:')}
    for n in names():
        r=call('POST',c(n)+'/points/scroll',
               {'limit':1,'with_payload':['owner_sub'],'with_vector':False},missing={'points':[]})
        for x in r.get('points') or []:
            sub=(x.get('payload') or {}).get('owner_sub')
            if isinstance(sub,str): found.add(sub)
    out(subs=sorted(found))
todo=[]
for item in req.get('erased') or []:
    sub,before=item.get('sub'),when(item.get('before'))
    if not isinstance(sub,str) or not sub.strip() or before is None: out(error='request')
    todo.append((sub,before))
def added(n,before):
    old=[]; later=0
    for x in scroll(n,None,['added_at'],1000000):
        at=when((x.get('payload') or {}).get('added_at'))
        if at is None or at<=before: old.append(x.get('id'))
        else: later+=1
    return old,later
counts={'persons':0,'points':0,'collections':0,'grants':0,'empty':0}
for sub,before in todo:
    name=personal(sub); holder='user:'+sub
    entry={'must':[match('collection',name)]}
    removed={'should':[match('role',holder),match('collection',name)]}
    there=exists(name)
    old,later=added(name,before) if there else ([],0)
    drop=not later
    metas=count(meta,entry) if drop else 0
    grants=count(acl,removed) if drop else 0
    if not (old or (drop and (there or metas or grants))): continue
    counts['persons']+=1; counts['points']+=len(old)
    counts['collections']+=int(drop and there); counts['grants']+=grants
    if op=='residue': continue
    if drop:
        if there: call('DELETE',c(name))
        call('POST',c(meta)+'/points/delete?wait=true',{'filter':entry},missing={})
        call('POST',c(acl)+'/points/delete?wait=true',{'filter':removed},missing={})
        if exists(name) or count(meta,entry) or count(acl,removed): out(error='left')
    else:
        for i in range(0,len(old),BATCH):
            call('POST',c(name)+'/points/delete?wait=true',{'points':old[i:i+BATCH]})
        if added(name,before)[0]: out(error='left')
if op=='replay':
    for n in names():
        entry={'must':[match('collection',n)]}
        if count(n) or count(acl,entry): continue
        call('DELETE',c(n))
        call('POST',c(meta)+'/points/delete?wait=true',{'filter':entry},missing={})
        if exists(n) or count(meta,entry): out(error='left')
        counts['empty']+=1
out(counts=counts)
"""

SCRIPT = person_core.knowledge_script(
    _BODY.replace("BATCH", str(person_core.KNOWLEDGE_PAGE)), request_bytes=REQUEST_BYTES)


class KnowledgeJournalError(Exception):
    """The journal cannot be read or applied; what is due stays due."""


def erased(config_dir: Path) -> dict[str, str]:
    """{subject_ref: time of its latest entry}: the backup target, the mirror and what this
    host could not hand to the target yet."""
    config_dir = Path(config_dir)
    try:
        target, mirror, _notes = erasure_verify.journal_folders(config_dir)
        gone = erasure_journal.missing_journal(target, NAME)
        if gone is not None:
            raise KnowledgeJournalError(gone)
        entries = erasure_verify.entries(NAME, target, mirror)
        local = config_dir / person._CORE_JOURNAL_LOCAL
        if (local / f"{NAME}.jsonl").is_file():
            entries += erasure_mirror._read(NAME, local, "local copy")
    except (erasure_verify.VerifyError, erasure_mirror.MirrorError,
            erasure_journal.ErasureJournalError, OSError) as exc:  # fmt: skip
        raise KnowledgeJournalError(str(exc)) from None
    latest: dict[str, str] = {}
    for entry in entries:
        ref, at = entry.subject_ref, str(entry.at)
        if str(entry.kind) == KIND and (ref not in latest or _time(at) > _time(latest[ref])):
            latest[ref] = at
    return latest


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def answer(stdout: str) -> dict:
    """The one JSON line of the script; KnowledgeJournalError with its word otherwise."""
    lines = (stdout or "").strip().splitlines()
    try:
        document = json.loads(lines[-1]) if lines else None
    except ValueError:
        document = None
    if not isinstance(document, dict):
        raise KnowledgeJournalError("the search server gave no answer")
    if "error" in document:
        raise KnowledgeJournalError(f"the search server answered: {str(document['error'])[:40]}")
    return document


def holders_request(config_dir: Path) -> dict | None:
    """The first step, None when the journal holds nothing to apply."""
    return {"operation": "holders"} if erased(config_dir) else None


def matched(config_dir: Path, repo_root: Path, holders: dict, operation: str = "replay") -> dict:
    """The second step: the subjects among `holders` that the journal names."""
    subs = holders.get("subs")
    if not isinstance(subs, list) or not all(isinstance(sub, str) for sub in subs):
        raise KnowledgeJournalError("the search server named no list of subjects")
    gone = erased(config_dir)
    try:
        key = erasure_verify.read_key(Path(config_dir), Path(repo_root))
    except erasure_verify.VerifyError as exc:
        raise KnowledgeJournalError(str(exc)) from None
    todo = []
    for sub in subs:
        ref = hmac.new(key, sub.encode("utf-8", "surrogatepass"), "sha256").hexdigest()
        if ref in gone:
            todo.append({"sub": sub, "before": gone[ref]})
    return {"operation": operation, "erased": todo}


def _counts(document: dict) -> dict[str, int]:
    counts = document.get("counts")
    names = ("persons", "points", "collections", "grants", "empty")
    if not isinstance(counts, dict) or not all(
            type(counts.get(name)) is int and counts[name] >= 0 for name in names):
        raise KnowledgeJournalError("the search server reported no counts")
    return {name: counts[name] for name in names}


def replayed_row(stdout: str, correlation_id: str) -> str:
    """The row `erasure_replayed` that lib/module_actions.py reads, from the output of the
    second step; empty output: the journal held nothing to apply."""
    counts = _counts(answer(stdout)) if stdout.strip() else {"persons": 0}
    return json.dumps({
        "event": "erasure_replayed", "correlation_id": correlation_id, "result": "allowed",
        "detail": {"by_kind": {KIND: counts.pop("persons")}, **counts},
    }, sort_keys=True)


def left_behind(config_dir: Path, repo_root: Path, run: Callable[[str, dict], dict]) -> int:
    """How many erased persons still have something in the search server that the replay
    would remove (`person verify-erasures`). `run(script, request)` runs the script there."""
    if not erased(config_dir):
        return 0
    holders = run(SCRIPT, {"operation": "holders"})
    request = matched(config_dir, repo_root, holders, operation="residue")
    return _counts(run(SCRIPT, request))["persons"]
