"""Change manifests of the core and the add-ons (ADR 0039, `papaia.change-manifest/1`).

A release ships `changes/<x.y.z>.yaml` (the core at the repository root, an add-on next to
its `papaia-app.yaml`) with what it needs from the operator beyond its migrations: things
to read (`info`), features to opt into (`optional_feature`), steps no migration can take
(`required_action`) and known gaps (`known_gap`). `tools/schemas/change-manifest.v1.json`
describes the format; `load_manifest` checks the same rules here, because the runtime has
no JSON schema library.

`upgrade` collects in stage 0 the entries of every file with `installed < version <=
target` (the bound of `migrations.pending`) for the core and for every add-on it moves,
asks for the answers before restore point R0 (`walk`), hands them to a pending file and
records them once R0 is taken (`record`): one `papaia.audit/1` row per answer and one
record in `$PAPAIA_CONFIG_DIR/changes/answers.json`, which is part of every restore point,
so a rollback to R0 also returns to the answers of the old version.
"""

from __future__ import annotations

import functools
import json
import os
import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import common, images, semver

FORMAT = "papaia.change-manifest/1"
ANSWERS_FORMAT = "papaia.upgrade-answers/1"
RECORD_FORMAT = "papaia.change-answers/1"
PENDING_FORMAT = "papaia.change-pending/1"
LISTING_FORMAT = "papaia.change-listing/1"
CHANGES_DIR = "changes"
RECORD_PATH = Path("changes") / "answers.json"
CORE = "core"
MAX_MANIFEST_BYTES = 256 * 1024
MAX_ANSWERS_BYTES = 64 * 1024
MAX_ENTRIES = 64
DEFAULT_TIMEOUT = 300

INFO, OPTIONAL, REQUIRED, GAP = "info", "optional_feature", "required_action", "known_gap"
KINDS = (INFO, OPTIONAL, REQUIRED, GAP)
ACK, YES, NO = "ack", "yes", "no"
OPEN, DONE, AUTOMATIC = "open", "done", "automatic"
FINAL = frozenset({ACK, YES, NO, DONE, AUTOMATIC})

_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,79}$")
_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_CTL_ARG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:=/,@+-]{0,127}$")
_MIGRATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_TOP_KEYS = {"format", "component", "version", "entries"}
_ENTRY_KEYS = {"id", "kind", "title", "explanation", "applies_to", "since", "until",
               "migration", "verify", "check", "answer", "sets", "automatic", "after_lock",
               "steps"}
_APPLIES_KEYS = {"profiles", "addons", "security_profile", "topology", "env"}
_SECURITY_PROFILES = ("standard", "kritis")
_TOPOLOGIES = ("single", "distributed")


class ManifestError(ValueError):
    """A change manifest, an answer file or the answers record that does not hold."""


@dataclass(frozen=True)
class Entry:
    component: str
    version: str
    id: str
    kind: str
    title: str
    explanation: str
    applies_to: dict = field(default_factory=dict)
    since: str = ""
    until: str = ""
    migration: str = ""
    verify: dict | None = None
    check: dict | None = None
    sets: dict = field(default_factory=dict)
    automatic: bool = False
    after_lock: bool = False
    steps: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        """The key of the answer file and of the record: `<component>/<entry id>`."""
        return f"{self.component}/{self.id}"


# ── loading ────────────────────────────────────────────────────────────────


def _read_limited(path: Path, limit: int, label: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(limit + 1)
    except OSError as exc:
        raise ManifestError(f"{label} {path} is not readable: {exc}") from None
    if len(raw) > limit:
        raise ManifestError(f"{label} {path} is larger than {limit // 1024} KiB")
    return raw


def _text(value: Any, where: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ManifestError(f"{where}: a text of 1 to {limit} characters expected")
    return value


def _names(value: Any, where: str, *, allowed: tuple[str, ...] | None = None) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ManifestError(f"{where}: a non-empty list expected")
    for item in value:
        if allowed is not None:
            if item not in allowed:
                raise ManifestError(f"{where}: {item!r} is not one of {', '.join(allowed)}")
        elif not isinstance(item, str) or not _NAME_RE.match(item):
            raise ManifestError(f"{where}: {item!r} is not a valid name")
    return [str(item) for item in value]


def _env(value: Any, where: str) -> dict[str, str]:
    if not isinstance(value, dict) or not value:
        raise ManifestError(f"{where}: a non-empty mapping of KEY: value expected")
    for key, item in value.items():
        if not isinstance(key, str) or not _ENV_KEY_RE.match(key):
            raise ManifestError(f"{where}: {key!r} is not an upper-case .env key")
        if not isinstance(item, str) or len(item) > 256 or "\n" in item or "\r" in item:
            raise ManifestError(f"{where}.{key}: a one-line text of at most 256 characters "
                                "expected (quote values such as \"on\")")
    return {str(k): str(v) for k, v in value.items()}


def _version(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _VERSION_RE.match(value):
        raise ManifestError(f"{where}: a version X.Y.Z expected")
    return value


def _applies(value: Any, where: str) -> dict:
    if not isinstance(value, dict):
        raise ManifestError(f"{where}: a mapping expected")
    unknown = sorted(str(k) for k in value if k not in _APPLIES_KEYS)
    if unknown:
        raise ManifestError(f"{where}: unknown key(s) {', '.join(unknown)}")
    out: dict[str, Any] = {}
    for key in ("profiles", "addons"):
        if key in value:
            out[key] = _names(value[key], f"{where}.{key}")
    if "security_profile" in value:
        out["security_profile"] = _names(value["security_profile"],
                                         f"{where}.security_profile",
                                         allowed=_SECURITY_PROFILES)
    if "topology" in value:
        out["topology"] = _names(value["topology"], f"{where}.topology", allowed=_TOPOLOGIES)
    if "env" in value:
        out["env"] = _env(value["env"], f"{where}.env")
    return out


def _command(value: Any, where: str, component: str) -> dict:
    if not isinstance(value, dict) or set(value) - {"ctl", "action", "timeout"}:
        raise ManifestError(f"{where}: a mapping with ctl or action (and timeout) expected")
    if ("ctl" in value) == ("action" in value):
        raise ManifestError(f"{where}: exactly one of ctl and action expected")
    out: dict[str, Any] = {}
    if "ctl" in value:
        args = value["ctl"]
        if (not isinstance(args, list) or not 1 <= len(args) <= 16
                or not all(isinstance(a, str) and _CTL_ARG_RE.match(a) for a in args)):
            raise ManifestError(f"{where}.ctl: 1 to 16 papaia-ctl arguments expected "
                                "(letters, digits and ._:=/,@+- only; no shell)")
        out["ctl"] = [str(a) for a in args]
    else:
        action = value["action"]
        if component == CORE:
            raise ManifestError(f"{where}.action: the core declares no actions; use ctl")
        if not isinstance(action, str) or not _NAME_RE.match(action):
            raise ManifestError(f"{where}.action: an action name of the add-on expected")
        out["action"] = action
    timeout = value.get("timeout", DEFAULT_TIMEOUT)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 3600:
        raise ManifestError(f"{where}.timeout: whole seconds from 1 to 3600 expected")
    out["timeout"] = timeout
    return out


def _entry(raw: Any, where: str, component: str, version: str) -> Entry:
    if not isinstance(raw, dict):
        raise ManifestError(f"{where}: a mapping expected")
    unknown = sorted(str(k) for k in raw if k not in _ENTRY_KEYS)
    if unknown:
        raise ManifestError(f"{where}: unknown key(s) {', '.join(unknown)}")
    entry_id = raw.get("id")
    if not isinstance(entry_id, str) or not _ID_RE.match(entry_id):
        raise ManifestError(f"{where}.id: lower-case letters, digits, '.' and '-' expected")
    where = f"{where} ({entry_id})"
    kind = raw.get("kind")
    if kind not in KINDS:
        raise ManifestError(f"{where}.kind: one of {', '.join(KINDS)} expected")
    title = _text(raw.get("title"), f"{where}.title", 120)
    explanation = _text(raw.get("explanation"), f"{where}.explanation", 2000)
    applies = _applies(raw["applies_to"], f"{where}.applies_to") if "applies_to" in raw else {}
    since = _version(raw["since"], f"{where}.since") if "since" in raw else version
    until = _version(raw["until"], f"{where}.until") if "until" in raw else ""
    if semver.compare(since, version) > 0:
        raise ManifestError(f"{where}.since: later than the file's version {version}")
    if semver.compare(since, version) < 0 and kind != GAP:
        raise ManifestError(f"{where}.since: only a known_gap may name an earlier version")
    if until and semver.compare(until, since) <= 0:
        raise ManifestError(f"{where}.until: must be later than since ({since})")

    per_kind = {"sets", "answer"} if kind == OPTIONAL else set()
    if kind == REQUIRED:
        per_kind |= {"automatic", "after_lock", "steps", "verify", "migration"}
    if kind == GAP:
        per_kind.add("check")
    misplaced = sorted(k for k in ("sets", "answer", "automatic", "after_lock", "steps",
                                   "verify", "migration", "check")
                       if k in raw and k not in per_kind)
    if misplaced:
        raise ManifestError(f"{where}: {', '.join(misplaced)} does not belong to kind {kind}")

    sets: dict[str, Any] = {}
    if kind == OPTIONAL:
        if "sets" not in raw or not isinstance(raw["sets"], dict) or not raw["sets"]:
            raise ManifestError(f"{where}.sets: an optional_feature names what a yes changes")
        if set(raw["sets"]) - {"env", "profiles"}:
            raise ManifestError(f"{where}.sets: only env and profiles (no commands)")
        if "env" in raw["sets"]:
            sets["env"] = _env(raw["sets"]["env"], f"{where}.sets.env")
        if "profiles" in raw["sets"]:
            if component != CORE:
                raise ManifestError(f"{where}.sets.profiles: only the core adds profiles")
            sets["profiles"] = _names(raw["sets"]["profiles"], f"{where}.sets.profiles")
        if "answer" in raw:
            answer = raw["answer"]
            if (not isinstance(answer, dict) or set(answer) - {"key", "default"}
                    or not isinstance(answer.get("key"), str)
                    or not _NAME_RE.match(answer["key"])
                    or answer.get("default", NO) != NO):
                raise ManifestError(f"{where}.answer: {{key: name, default: \"no\"}} "
                                    "expected; an optional feature stays off without a yes")

    automatic = after_lock = False
    steps: tuple[str, ...] = ()
    verify = check = None
    migration = ""
    if kind == REQUIRED:
        automatic = raw.get("automatic")
        if not isinstance(automatic, bool):
            raise ManifestError(f"{where}.automatic: true or false expected")
        after_lock = raw.get("after_lock", False)
        if not isinstance(after_lock, bool):
            raise ManifestError(f"{where}.after_lock: true or false expected")
        if "steps" in raw:
            if (not isinstance(raw["steps"], list) or not 1 <= len(raw["steps"]) <= 20):
                raise ManifestError(f"{where}.steps: 1 to 20 steps expected")
            steps = tuple(_text(s, f"{where}.steps[{i}]", 500)
                          for i, s in enumerate(raw["steps"]))
        if "verify" in raw:
            verify = _command(raw["verify"], f"{where}.verify", component)
        if "migration" in raw:
            if not isinstance(raw["migration"], str) or not _MIGRATION_RE.match(raw["migration"]):
                raise ManifestError(f"{where}.migration: a migration id expected")
            migration = raw["migration"]
        if not automatic and (not steps or verify is None):
            raise ManifestError(f"{where}: a manual required_action needs steps and verify")
        if automatic and component == CORE and not migration:
            raise ManifestError(f"{where}.migration: an automatic action of the core names "
                                "the migration that does it")
    if kind == GAP:
        if "check" not in raw:
            raise ManifestError(f"{where}.check: a known_gap names the check that finds it")
        check = _command(raw["check"], f"{where}.check", component)

    return Entry(component=component, version=version, id=entry_id, kind=kind, title=title,
                 explanation=explanation, applies_to=applies, since=since, until=until,
                 migration=migration, verify=verify, check=check, sets=sets,
                 automatic=automatic, after_lock=after_lock, steps=steps)


def load_manifest(path: Path, component: str | None = None) -> list[Entry]:
    """The entries of one change manifest, checked. Raises ManifestError naming the file
    and the position (`entries[N] (id).key`) of the first rule it breaks."""
    path = Path(path)
    raw = _read_limited(path, MAX_MANIFEST_BYTES, "The change manifest")
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ManifestError(f"{path}: not valid YAML: {exc}") from None
    try:
        if not isinstance(doc, dict):
            raise ManifestError("a mapping expected")
        unknown = sorted(str(k) for k in doc if k not in _TOP_KEYS)
        if unknown:
            raise ManifestError(f"unknown key(s) {', '.join(unknown)}")
        if doc.get("format") != FORMAT:
            raise ManifestError(f"format: {FORMAT} expected")
        name = doc.get("component")
        if not isinstance(name, str) or not _NAME_RE.match(name):
            raise ManifestError("component: \"core\" or an add-on name expected")
        if component is not None and name != component:
            raise ManifestError(f"component: {component} expected, not {name}")
        version = _version(doc.get("version"), "version")
        if path.name != f"{version}.yaml":
            raise ManifestError(f"version: {version} does not match the file name")
        entries = doc.get("entries")
        if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ENTRIES:
            raise ManifestError(f"entries: 1 to {MAX_ENTRIES} entries expected")
        out = [_entry(item, f"entries[{i}]", name, version) for i, item in enumerate(entries)]
        seen: set[str] = set()
        for entry in out:
            if entry.id in seen:
                raise ManifestError(f"id {entry.id} appears twice")
            seen.add(entry.id)
    except ManifestError as exc:
        raise ManifestError(f"{path}: {exc}") from None
    return out


def load_dir(directory: Path, component: str) -> list[Entry]:
    """Every entry of the change manifests in `directory` (`changes/`), oldest release
    first. An id is used once per component across all its files, never again."""
    directory = Path(directory)
    if not directory.is_dir():
        return []
    files: list[tuple[str, Path]] = []
    for path in directory.iterdir():
        if path.suffix != ".yaml" or not path.is_file():
            continue
        stem = path.name[: -len(".yaml")]
        if not _VERSION_RE.match(stem):
            raise ManifestError(f"{path}: the name of a change manifest is <x.y.z>.yaml")
        files.append((stem, path))
    files.sort(key=functools.cmp_to_key(lambda a, b: semver.compare(a[0], b[0])))
    entries: list[Entry] = []
    first: dict[str, str] = {}
    for version, path in files:
        for entry in load_manifest(path, component):
            if entry.id in first:
                raise ManifestError(f"{path}: id {entry.id} was used before in "
                                    f"{first[entry.id]}.yaml; an id is never reused")
            first[entry.id] = version
            entries.append(entry)
    return entries


# ── collecting ─────────────────────────────────────────────────────────────


@dataclass
class Context:
    """What `applies_to` is matched against: the installation as it is."""
    profiles: frozenset[str] = frozenset()
    addons: frozenset[str] = frozenset()
    security_profile: str = "standard"
    topology: str = "single"
    env: dict[str, dict[str, str]] = field(default_factory=dict)


@dataclass(frozen=True)
class Source:
    """One component the upgrade moves: its entries and the two versions."""
    component: str
    entries: tuple[Entry, ...]
    installed: str
    target: str


def _static_match(entry: Entry, ctx: Context) -> bool:
    cond = entry.applies_to
    if "profiles" in cond and not ctx.profiles & set(cond["profiles"]):
        return False
    if "addons" in cond and not ctx.addons & set(cond["addons"]):
        return False
    if "security_profile" in cond and ctx.security_profile not in cond["security_profile"]:
        return False
    return not ("topology" in cond and ctx.topology not in cond["topology"])


def env_match(entry: Entry, ctx: Context, extra: dict[str, dict[str, str]] | None = None) -> bool:
    """The `env` condition on the component's .env, with what the answers of this run set."""
    wanted = entry.applies_to.get("env")
    if not wanted:
        return True
    env = {**ctx.env.get(entry.component, {}), **(extra or {}).get(entry.component, {})}
    return all(env.get(key) == value for key, value in wanted.items())


def collect(sources: list[Source], ctx: Context, recorded: dict | None = None) -> list[Entry]:
    """The entries to walk through, in order: per source (core first, then the modules in
    stage order) the files with `installed < version <= target`, in file order, minus
    those whose `applies_to` (but `env`, checked while walking) does not match, whose
    `until <= target`, or which the record already holds with a final answer."""
    record = (recorded or {}).get("components") or {}
    out: list[Entry] = []
    for source in sources:
        done = record.get(source.component) or {}
        for entry in source.entries:
            if semver.compare(entry.version, source.installed) <= 0:
                continue
            if semver.compare(entry.version, source.target) > 0:
                continue
            if entry.until and semver.compare(entry.until, source.target) <= 0:
                continue
            if not _static_match(entry, ctx):
                continue
            if (done.get(entry.id) or {}).get("answer") in FINAL:
                continue
            out.append(entry)
    return out


# ── answers ────────────────────────────────────────────────────────────────


def load_answers(path: Path, known: set[str]) -> dict[str, str]:
    """An answer file `papaia.upgrade-answers/1`: a mapping with `format` and keys
    `<component>/<entry id>`, at most 64 KiB, as `setup --answers` reads its file. A key
    that names no entry of the manifests involved is refused (an entry of an earlier
    release is known, so one file serves a jump over several releases)."""
    raw = _read_limited(Path(path), MAX_ANSWERS_BYTES, "The answer file")
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ManifestError(f"The answer file {path} is not valid YAML: {exc}") from None
    if not isinstance(doc, dict) or doc.get("format") != ANSWERS_FORMAT:
        raise ManifestError(f"The answer file {path} must be a mapping with format: "
                            f"{ANSWERS_FORMAT}")
    unknown = sorted(str(k) for k in doc if k != "format" and k not in known)
    if unknown:
        raise ManifestError(f"The answer file {path} has unknown key(s) {', '.join(unknown)}; "
                            "keys are <component>/<entry id> of a change manifest")
    values: dict[str, str] = {}
    for key, value in doc.items():
        if key == "format":
            continue
        if isinstance(value, bool):
            value = YES if value else NO
        if not isinstance(value, str):
            raise ManifestError(f"The answer file {path}: {key} must be a text")
        values[str(key)] = value.strip().lower()
    return values


def choices(entry: Entry) -> tuple[str, ...]:
    """The answers an entry takes in stage 0; none for a required action, which is done by
    its migration (automatic) or once its verify passes."""
    if entry.kind == OPTIONAL:
        return (YES, NO)
    if entry.kind in (INFO, GAP):
        return (ACK,)
    return ()


@dataclass(frozen=True)
class Decision:
    entry: Entry
    answer: str


Ask = Callable[[Entry], str | None]
Say = Callable[[str], None]


def walk(entries: list[Entry], ctx: Context, provided: dict[str, str] | None, *,
         interactive: bool, assume_yes: bool, ask: Ask, say: Say) -> list[Decision]:
    """The answers, in the order of `entries`. A value of the answer file that is not valid
    is asked again on a terminal; without one every key that failed is named at once. A
    missing answer to an optional feature is its default `no`; a missing `ack` is asked on
    a terminal, given by `assume_yes` (-y) and otherwise a failure. A required action is not
    answered here: it is recorded `automatic` or `open`."""
    provided = dict(provided or {})
    extra: dict[str, dict[str, str]] = {}
    decisions: list[Decision] = []
    failures: list[str] = []
    for entry in entries:
        if not env_match(entry, ctx, extra):
            continue
        allowed = choices(entry)
        value = provided.get(entry.key)
        if not allowed:
            if value is not None:
                failures.append(f"{entry.key}: a required action is not answered; it is done "
                                "by its migration or once its verify passes")
                continue
            decisions.append(Decision(entry, AUTOMATIC if entry.automatic else OPEN))
            continue
        if value is not None and value not in allowed:
            if not interactive:
                failures.append(f"{entry.key}: {value!r} is not one of {', '.join(allowed)}")
                continue
            say(f"{entry.key}: {value!r} is not one of {', '.join(allowed)}. Only this "
                "entry is asked again.")
            value = None
        if value is None:
            if entry.kind == OPTIONAL and not interactive:
                value = NO
            elif entry.kind != OPTIONAL and assume_yes:
                value = ACK
            elif interactive:
                while value is None:
                    reply = ask(entry)
                    if reply is None:
                        raise ManifestError(f"No answer for {entry.key}. Nothing has been "
                                            "changed.")
                    reply = reply.strip().lower() or (NO if entry.kind == OPTIONAL else "")
                    if reply in allowed:
                        value = reply
                    else:
                        say(f"Please answer {' or '.join(allowed)}.")
            else:
                failures.append(f"{entry.key}: needs 'ack' (answer file, or -y)")
                continue
        if value == YES:
            extra.setdefault(entry.component, {}).update(entry.sets.get("env", {}))
        decisions.append(Decision(entry, value))
    if failures:
        raise ManifestError("The change manifests need these answers:\n  "
                            + "\n  ".join(failures))
    return decisions


def describe(entry: Entry) -> list[str]:
    """The lines that show an entry: title, explanation, what it needs."""
    label = {INFO: "info", OPTIONAL: "optional feature", REQUIRED: "required action",
             GAP: "known gap"}[entry.kind]
    lines = [f"[{entry.key}] {label}: {entry.title} ({entry.component} {entry.version})",
             f"    {' '.join(entry.explanation.split())}"]
    if entry.applies_to.get("env"):
        cond = ", ".join(f"{k}={v}" for k, v in entry.applies_to["env"].items())
        lines.append(f"    Applies when {cond}.")
    if entry.kind == OPTIONAL:
        sets = [f"{k}={v}" for k, v in entry.sets.get("env", {}).items()]
        sets += [f"profile {p}" for p in entry.sets.get("profiles", [])]
        lines.append(f"    A yes sets {', '.join(sets)}. Default: no.")
    if entry.kind == REQUIRED:
        if entry.automatic:
            lines.append("    Done by the upgrade" + (f" (migration {entry.migration})."
                                                      if entry.migration else "."))
        for number, step in enumerate(entry.steps, 1):
            lines.append(f"    {number}. {step}")
    for name, command in (("Verify", entry.verify), ("Check", entry.check)):
        if command:
            lines.append(f"    {name}: {command_text(entry, command)}")
    return lines


def command_text(entry: Entry, command: dict) -> str:
    if "ctl" in command:
        return "papaia-ctl " + " ".join(command["ctl"])
    return f"papaia-ctl addon run {entry.component} {command['action']}"


def listing(entries: list[Entry], targets: dict[str, str], stop: str | None) -> dict:
    """`upgrade --dry-run --json`: the entries a run would walk through, with their
    defaults and verify/check commands, and why an answer file would stop it (or None)."""
    def command(entry: Entry, value: dict | None) -> str | None:
        return command_text(entry, value) if value else None

    return {
        "format": LISTING_FORMAT, "targets": targets, "would_stop": stop,
        "entries": [{
            "key": e.key, "component": e.component, "id": e.id, "version": e.version,
            "kind": e.kind, "title": e.title, "explanation": " ".join(e.explanation.split()),
            "applies_to": e.applies_to, "default": NO if e.kind == OPTIONAL else None,
            "sets": e.sets, "automatic": e.automatic, "after_lock": e.after_lock,
            "migration": e.migration or None, "steps": list(e.steps),
            "verify": command(e, e.verify), "check": command(e, e.check),
        } for e in entries],
    }


# ── handing over and recording ─────────────────────────────────────────────


def write_pending(path: Path, decisions: list[Decision], targets: dict[str, str],
                  drift: dict | None = None) -> None:
    """The decisions of stage 0, for `record` once R0 is taken (file 0600). `drift` is what
    stage 0 decided about the overlay and override files (lib/overlay_upgrade.py)."""
    doc = {"format": PENDING_FORMAT, "targets": targets,
           "decisions": [{"component": d.entry.component, "id": d.entry.id,
                          "kind": d.entry.kind, "version": d.entry.version,
                          "answer": d.answer, "sets": d.entry.sets if d.answer == YES else {}}
                         for d in decisions]}
    if drift:
        doc["drift"] = drift
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def read_pending(path: Path) -> dict:
    try:
        doc = json.loads(Path(path).read_text("utf-8"))
    except (OSError, ValueError) as exc:
        raise ManifestError(f"{path}: the decisions of stage 0 are not readable: {exc}") from None
    if not isinstance(doc, dict) or doc.get("format") != PENDING_FORMAT \
            or not isinstance(doc.get("decisions"), list):
        raise ManifestError(f"{path}: not a {PENDING_FORMAT} file")
    return doc


def load_record(config_dir: Path) -> dict:
    """`$PAPAIA_CONFIG_DIR/changes/answers.json`, or an empty record."""
    path = Path(config_dir) / RECORD_PATH
    if not path.is_file():
        return {"format": RECORD_FORMAT, "components": {}}
    try:
        doc = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError) as exc:
        raise ManifestError(f"{path}: not readable: {exc}") from None
    if not isinstance(doc, dict) or doc.get("format") != RECORD_FORMAT \
            or not isinstance(doc.get("components"), dict):
        raise ManifestError(f"{path}: not a {RECORD_FORMAT} file")
    return doc


def _save_record(config_dir: Path, doc: dict) -> Path:
    path = Path(config_dir) / RECORD_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    common.atomic_write(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return path


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def audit_row(component: str, entry_id: str, kind: str, answer: str, *,
              upgrade_id: str | None, version: str, verify: str | None,
              correlation: str | None) -> dict:
    """The `papaia.audit/1` row of one answer (event `upgrade_change`)."""
    row = images._row(f"upgrade.change.{kind}", "upgrade_change",
                      {"upgrade_id": upgrade_id, "component": component, "entry": entry_id,
                       "version": version, "answer": answer, "verify": verify}, correlation)
    if verify == "failed":
        row["result"] = "failed"
    return row


def _apply_sets(config_dir: Path, component: str, sets: dict) -> None:
    """A yes, through the .env writer `setup` and `addon upgrade` use: the core's root
    .env (and COMPOSE_PROFILES), or the add-on's bundle .env."""
    env_path = (Path(config_dir) / ".env" if component == CORE
                else Path(config_dir) / "addons" / component / ".env")
    values = dict(sets.get("env") or {})
    if sets.get("profiles"):
        current = common.parse_env_file(env_path).get("COMPOSE_PROFILES", "")
        profiles = [p for p in current.split(",") if p.strip()]
        profiles += [p for p in sets["profiles"] if p not in profiles]
        values["COMPOSE_PROFILES"] = ",".join(profiles)
    if not values:
        return
    if not env_path.is_file():
        raise ManifestError(f"{env_path}: the .env a yes of {component} changes is missing")
    common.write_env_file(env_path, values)


def record(config_dir: Path, pending: dict, *, upgrade_id: str | None,
           correlation: str | None) -> list[str]:
    """Write the decisions of stage 0: apply every yes, then one record per entry in
    `changes/answers.json` and one audit row each. Returns the keys of the open required
    actions."""
    doc = load_record(config_dir)
    components = doc["components"]
    open_keys: list[str] = []
    rows: list[dict] = []
    for item in pending["decisions"]:
        component, entry_id = str(item["component"]), str(item["id"])
        answer = str(item["answer"])
        if answer == YES and item.get("sets"):
            _apply_sets(config_dir, component, item["sets"])
        components.setdefault(component, {})[entry_id] = {
            "answer": answer, "kind": item["kind"], "version": item["version"],
            "time": _now(), "verify": None, "verified_at": None}
        if answer == OPEN:
            open_keys.append(f"{component}/{entry_id}")
        rows.append(audit_row(component, entry_id, str(item["kind"]), answer,
                              upgrade_id=upgrade_id, version=str(item["version"]),
                              verify=None, correlation=correlation))
    if rows:
        _save_record(config_dir, doc)
        for row in rows:
            images.append_audit(config_dir, row)
    return open_keys


# ── verify and check ───────────────────────────────────────────────────────


def run_command(entry: Entry, command: dict, ctl: Path) -> str:
    """Run a verify or check without a shell: `passed` (exit 0), `failed` (exit 1 or a
    timeout) or `error` (anything else). The output is not kept: a check may name
    persons."""
    args = (list(command["ctl"]) if "ctl" in command
            else ["addon", "run", entry.component, command["action"]])
    try:
        done = subprocess.run([str(ctl), *args], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=command.get("timeout", DEFAULT_TIMEOUT), check=False)
    except subprocess.TimeoutExpired:
        return "failed"
    except OSError:
        return "error"
    return {0: "passed", 1: "failed"}.get(done.returncode, "error")


def stage_of(component: str) -> str:
    """The upgrade stage that brings the new code of `component`: `core` for the core,
    the module stage of an add-on, `finish` for an add-on without one."""
    from . import upgrade_stages

    if component == CORE:
        return "core"
    return upgrade_stages._stage_of(component) or upgrade_stages.FINAL_STAGE


def due_before(component: str, stage: str) -> bool:
    """Whether the actions of `component` are due before `stage` runs: once the stage
    that brings its new code is over. Before `finish` every action is due."""
    from . import upgrade_stages

    order = upgrade_stages.STAGES
    return stage == upgrade_stages.FINAL_STAGE \
        or order.index(stage_of(component)) < order.index(stage)


def settle(config_dir: Path, entries: dict[str, Entry], ctl: Path, *,
           correlation: str | None, applied: set[str] | None = None,
           after_lock: bool = True, before_stage: str | None = None
           ) -> list[tuple[str, str]]:
    """Settle what the record holds as due, one audit row each:

    - an `automatic` action is `done` once its migration is in the ledger `applied` (the
      core's; an add-on's runs in its `addon upgrade`) and its verify, if any, passes;
      otherwise it becomes `open`. Skipped when `applied` is None.
    - an `open` action runs its verify and is `done` when it passes; with `after_lock`
      False, actions marked `after_lock` are left for after the write lock.

    With `before_stage`, only the actions of components due before that stage.
    Returns (key, result) per action looked at, `unknown` when its manifest is not
    found."""
    doc = load_record(config_dir)
    results: list[tuple[str, str]] = []
    changed = False
    for component, items in sorted(doc["components"].items()):
        if before_stage is not None and not due_before(component, before_stage):
            continue
        for entry_id, item in sorted(items.items()):
            if item.get("answer") not in (OPEN, AUTOMATIC):
                continue
            key = f"{component}/{entry_id}"
            entry = entries.get(key)
            if entry is None or (not entry.automatic and entry.verify is None):
                results.append((key, "unknown"))
                continue
            if entry.automatic and applied is None:
                continue
            if entry.after_lock and not after_lock:
                continue
            if entry.automatic and component == CORE and entry.migration \
                    and entry.migration not in (applied or set()):
                result = "failed"
            elif entry.verify is not None:
                result = run_command(entry, entry.verify, ctl)
            else:
                result = "passed"
            item["verify"], item["verified_at"] = result, _now()
            item["answer"] = DONE if result == "passed" else OPEN
            changed = True
            images.append_audit(config_dir, audit_row(
                component, entry_id, REQUIRED, item["answer"], upgrade_id=None,
                version=str(item.get("version")), verify=result, correlation=correlation))
            results.append((key, result))
    if changed:
        _save_record(config_dir, doc)
    return results


def verify_open(config_dir: Path, entries: dict[str, Entry], ctl: Path, *,
                correlation: str | None) -> list[tuple[str, str]]:
    """`upgrade --verify-changes`: the verify of every open required action."""
    return settle(config_dir, entries, ctl, correlation=correlation)


def blocking(config_dir: Path, entries: dict[str, Entry],
             before_stage: str | None = None) -> list[str]:
    """The open required actions the write lock waits for: all but `after_lock` ones (an
    action whose manifest is not found counts as waited for); with `before_stage`, only
    those of components due before that stage."""
    return [key for key in open_actions(config_dir)
            if (key not in entries or not entries[key].after_lock)
            and (before_stage is None or due_before(key.split("/", 1)[0], before_stage))]


def open_actions(config_dir: Path) -> list[str]:
    """The keys of the required actions the record holds as open."""
    doc = load_record(config_dir)
    return sorted(f"{component}/{entry_id}"
                  for component, items in doc["components"].items()
                  for entry_id, item in items.items() if item.get("answer") == OPEN)


def known_gaps(entries: list[Entry], installed: str, ctx: Context) -> list[Entry]:
    """The known gaps of `entries` the installed version has: `since <= installed` and,
    with `until`, `installed < until`, and `applies_to` matching."""
    return [e for e in entries
            if e.kind == GAP and semver.compare(e.since, installed) <= 0
            and (not e.until or semver.compare(installed, e.until) < 0)
            and _static_match(e, ctx) and env_match(e, ctx)]


# ── the installation ───────────────────────────────────────────────────────


def installation_context(config_dir: Path, topology_mode: str | None = None) -> Context:
    """`applies_to` is matched against the installation as it is: the profiles and the
    security profile of the root .env, the active add-ons, the topology, and per component
    its .env (the core's root .env, an add-on's bundle .env)."""
    from . import deployment, security_profile, topology  # local: deployment imports compat

    config_dir = Path(config_dir)
    root_env = common.parse_env_file(config_dir / ".env")
    deployed = deployment.load(config_dir) or {}
    names = [str(a["name"]) for a in deployment.active_addons(deployed) if a.get("name")]
    try:
        security = security_profile.name_of(root_env)
    except security_profile.ProfileError:
        security = "standard"
    if topology_mode is None:
        try:
            topology_mode = topology.load(deployed).mode
        except topology.TopologyError:
            topology_mode = "single"
    env = {CORE: root_env}
    for name in names:
        env[name] = common.parse_env_file(config_dir / "addons" / name / ".env")
    profiles = frozenset(p.strip() for p in root_env.get("COMPOSE_PROFILES", "").split(",")
                         if p.strip())
    return Context(profiles=profiles, addons=frozenset(names), security_profile=security,
                   topology=str(topology_mode), env=env)


def _stage_rank(name: str) -> int:
    from . import upgrade_stages

    addons = [addon for _, addon in upgrade_stages.MODULE_STAGES]
    return addons.index(name) if name in addons else len(addons)


def registered_addon(config_dir: Path, installed_root: Path, name: str) -> tuple[str, Path]:
    """The version and directory of add-on `name` as registered, or ManifestError."""
    from . import deployment

    deployed = deployment.load(Path(config_dir)) or {}
    entry = next((a for a in deployed.get("addons") or [] if a.get("name") == name), None)
    if entry is None:
        raise ManifestError(f"add-on {name} is not registered")
    path = deployment.resolve_addon_path(entry, Path(installed_root))
    manifest, error = deployment.load_addon_manifest(path)
    if not isinstance(manifest, dict):
        raise ManifestError(f"add-on {name}: {error or 'papaia-app.yaml is not a mapping'}")
    return str(manifest.get("version") or ""), path


def build_sources(config_dir: Path, target_root: Path, installed_root: Path, current: str,
                  target: str, addon_paths: dict[str, Path]) -> tuple[list[Source], set[str]]:
    """The core (its manifests in the target tree) and every add-on the upgrade moves with
    --addon-path (installed: its registered manifest; target: the one in DIR), in stage
    order; and every key of their manifests, which an answer file may name."""
    from . import deployment

    sources = [Source(CORE, tuple(load_dir(Path(target_root) / CHANGES_DIR, CORE)),
                      current, target)]
    for name in sorted(addon_paths, key=lambda n: (_stage_rank(n), n)):
        installed, _ = registered_addon(config_dir, installed_root, name)
        manifest, error = deployment.load_addon_manifest(Path(addon_paths[name]))
        if not isinstance(manifest, dict):
            raise ManifestError(f"--addon-path {name}: {error or 'papaia-app.yaml'}")
        to = str(manifest.get("version") or "")
        if not _VERSION_RE.match(installed) or not _VERSION_RE.match(to):
            # Not SemVer: no bound to collect between, so nothing is collected.
            continue
        sources.append(Source(name, tuple(load_dir(Path(addon_paths[name]) / CHANGES_DIR,
                                                   name)), installed, to))
    known = {e.key for s in sources for e in s.entries}
    return sources, known


def installed_entries(config_dir: Path, repo_root: Path) -> dict[str, Entry]:
    """Every entry of the installed core and of the registered add-ons, by key: what the
    verify of an open action and the known gaps of `doctor` are looked up in."""
    from . import deployment

    entries = {e.key: e for e in load_dir(Path(repo_root) / CHANGES_DIR, CORE)}
    deployed = deployment.load(Path(config_dir)) or {}
    for addon in deployment.active_addons(deployed):
        name = str(addon.get("name") or "")
        if not _NAME_RE.match(name):
            continue
        path = deployment.resolve_addon_path(addon, Path(repo_root))
        entries.update({e.key: e for e in load_dir(path / CHANGES_DIR, name)})
    return entries


def installed_core_version(config_dir: Path, repo_root: Path) -> str:
    from . import upgrade

    return upgrade.resolve_current_version(Path(config_dir), Path(repo_root))
