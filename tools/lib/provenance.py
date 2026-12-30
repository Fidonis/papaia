"""Which add-ons carry a name of the suite.

Names of the suite (`qdrant`, `paperless`, `papaia-flow`, ...) carry more than a label: the
audiences reserved for the module (`AUDIENCE_ADDONS` in lib/realm_sync.py), the names the
register keeps for it and, for a module of the compatibility matrix, `trust: platform`. An
add-on carries such a name on one of two grounds.

**Files of a release.** A signed bill of materials of this core's suite, or of the suite
before it (core N accepts suites N and N-1), lists the repository that ships the add-on with
a commit: the add-on repository (role `addon`, the add-on in `<name>/`) or, for an add-on
with a repository of its own, that repository (role `module`, named like the add-on, the
add-on in `deploy/papaia-addon/`). The add-on directory holds the files of that directory at
that commit, each with its content, and no other file. The files of a commit are listed in
`compat/addon-files.yaml` of the core checkout, by path and SHA-256 (`tools/addon_files.py`
writes the list from `git archive`). So the check needs no Git and works where an add-on
runs from a copy without one: the snapshots of the manager, the core's own catalog copies, a
bundle carried into a closed network.

**Files the operator confirmed.** An add-on with a repository of its own that no verified
bill of materials lists (OWN_REPOSITORY_ADDONS) carries its name on exactly the files the
operator confirmed with `--accept-unlisted-images` of `addon install`, `addon upgrade` or
`upgrade`. The confirmation is kept in `security/addon-files-confirmed.json`, written to the
audit log, and ends with the next changed file. It gives the names, never `trust: platform`.
Once a verified bill lists the repository, only the files of that release count.

What the core and the add-on themselves write there does not count: `.env` files other
than `.env.example` (`start` copies the add-on's `.env` next to its Compose file) and the
directories the release's own Compose file mounts writable (Paperless keeps its documents
in `data/`); one the installed `.env` moves counts unless it is a folder below `data/`, and
one below `integration/` always does (`_data_folders`). Neither do the executable bit, which
a Windows folder mounted into Linux does not keep, and the files a desktop leaves in every
folder it shows (DESKTOP_FILES). A link is never a file of a release.

An add-on with a name of the suite on neither ground is withheld: it stays installed, but
the catalog and the realm sync leave it out, so it has no audience, no clients and no
trust. Personal data requests and the records of processing keep it. The names of the core,
the manager and the core's profiles are never an add-on's.

**Test installations.** The root `.env` may list add-ons in `PAPAIA_UNVERIFIED_SUITE_ADDONS`
(comma separated): one that is on neither ground carries its name all the same, as if a
release shipped it. Every render that gives it something writes an audit row, `addon
install`, `addon upgrade` and `addon rollback` warn as well, and under the `kritis` security
profile the add-ons it names are withheld. On a pre-release core a command given
`--test-trust-anchor` reads the core's own bill of materials with that anchor (ADR 0030).
"""

from __future__ import annotations

import json
import re
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType

import yaml

from . import (
    addon_names,
    common,
    deployment,
    images,
    prerelease_anchor,
    realm_sync,
    security_profile,
    semver,
    suite,
)
from . import catalog_fetch as cf
from . import name_layers as nl

# Add-ons with a repository of their own. While no verified bill of materials lists it,
# the operator confirms their files.
OWN_REPOSITORY_ADDONS = frozenset(
    {
        "papaia-studio", "papaia-data", "papaia-flow", "papaia-assist", "papaia-knowledge-map",
        "papaia-messenger",
    }
)
# The add-on repository of a bill of materials carries its add-ons in `<name>/`; a module
# repository named like an add-on carries it in MODULE_ADDON_PATH.
ADDON_REPO_ROLE = "addon"
MODULE_REPO_ROLE = "module"
MODULE_ADDON_PATH = "deploy/papaia-addon"
TEST_KEY = "PAPAIA_UNVERIFIED_SUITE_ADDONS"
# The options of lib.cli that hand over `--test-trust-anchor` of the running command.
ANCHOR_OPTION = "--addon-test-anchor"
ANCHOR_CORRELATION_OPTION = "--addon-test-anchor-correlation"
# The audit events of what the test list lets through: an install, upgrade or rollback, and
# a render of the catalog that offers the add-on.
TEST_EVENT = "unverified_suite_addon_installed"
TEST_GRANT_EVENT = "unverified_suite_addon_offered"

# What Finder and Explorer leave in every folder they show; no add-on ships or reads it.
DESKTOP_FILES = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})

CONFIRMED_PATH = Path("security") / "addon-files-confirmed.json"
CONFIRMED_SCHEMA = "papaia.addon-files-confirmed/1"
CONFIRMED_EVENT = "addon_files_confirmed"
FORGOTTEN_EVENT = "addon_files_forgotten"
CONFIRM_FLAG = "--accept-unlisted-images"
# How many versions of an add-on stay confirmed, so that `addon rollback` can go back.
MAX_CONFIRMED = 5

LIST_PATH = Path("compat") / "addon-files.yaml"
LIST_SCHEMA = "papaia.addon-files/1"
MAX_LIST_BYTES = 1024 * 1024
_BOM_NAME = re.compile(r"suite-(\d+\.\d+\.\d+)\.yaml")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
# How many of the paths that differ a message names.
_NAMED = 3


class ProvenanceError(Exception):
    """The provenance of an add-on cannot be established."""


class CoreFaultError(ProvenanceError):
    """It cannot be established because of the core's own checkout: a bill of materials that
    does not verify, or a list without the files."""


@dataclass(frozen=True)
class Verdict:
    """Whether an add-on may carry its name of the suite."""

    name: str
    # The name is one a release of the suite ships as an add-on (or never as an add-on).
    reserved: bool
    # The add-on may carry the name: not reserved, or its files are those of a release
    # of the suite or confirmed by the operator, or the test list names it.
    genuine: bool
    reason: str
    repository: str | None = None
    commit: str | None = None
    suite: str | None = None
    test: bool = False
    # An add-on with a repository of its own that no verified bill of materials lists: the
    # operator may confirm its files, and `confirmed` says they did.
    unlisted: bool = False
    confirmed: bool = False
    # A bill of materials does not verify, or the list has no entry for a commit one names:
    # the add-on's files may be right, so nobody is told to change them.
    core_fault: bool = False
    # The files that differ from the release closest to the add-on, for `doctor`.
    files: tuple[str, ...] = ()

    @property
    def refused(self) -> bool:
        return self.reserved and not self.genuine

    @property
    def proven(self) -> bool:
        """A release of the suite (or the test list) vouches for the add-on: the only
        ground for `trust: platform`."""
        return self.reserved and self.genuine and not self.confirmed


# ─── which names are judged ──────────────────────────────────────────────


def platform_parts() -> frozenset[str]:
    """Names of the core, the manager and the core's profiles: never an add-on's."""
    return frozenset({"manager", *realm_sync.CORE_OWNERS})


def suite_addons() -> frozenset[str]:
    """Names a release of the suite ships as an add-on. Every other reserved name is one no
    add-on can have (`reserved_names`)."""
    return OWN_REPOSITORY_ADDONS.union(*realm_sync.AUDIENCE_ADDONS.values())


@lru_cache(maxsize=4)
def _register_modules(path: Path) -> frozenset[str]:
    """Every owner and declarer of the platform register in `path`."""
    register = realm_sync.load_register(path)
    return frozenset(register.owners | register.declarers)


def reserved_names(repo_root: Path) -> frozenset[str]:
    """Names a release of the suite ships as an add-on, or never as an add-on: the
    components of the matrix, the add-ons that serve a reserved audience, the owners and
    declarers of the naming register (the names of the image repositories among them) and the
    parts of the platform, without the add-ons that have a repository of their own. The names
    of the add-ons an installation confirmed (ADR 0049) are not among them."""
    try:
        matrix = suite.load_matrix(Path(repo_root))
    except suite.SuiteError:
        matrix = None
    names = {str(c) for c in (matrix or {}).get("components") or []} | platform_parts()
    names |= _register_modules(addon_names.register_path(repo_root))
    for addons in realm_sync.AUDIENCE_ADDONS.values():
        names.update(addons)
    return frozenset(names - OWN_REPOSITORY_ADDONS)


# ─── releases ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Release:
    suite: str
    repository: str
    role: str
    commit: str

    def ships(self, name: str) -> bool:
        if self.role == ADDON_REPO_ROLE:
            return name not in OWN_REPOSITORY_ADDONS
        return self.role == MODULE_REPO_ROLE and self.repository == name


def suites(repo_root: Path) -> list[str]:
    """The suites whose bill of materials is in this checkout and that belong to this
    core's row of the compatibility matrix or to the row before it, newest first. A patch
    release of the core has a bill of materials of its own in the row of its minor."""
    root = Path(repo_root)
    try:
        matrix = suite.load_matrix(root)
        version = images.core_version(root)
        own = images.suite_version(version)
    except (suite.SuiteError, images.ImageError):
        return []
    if matrix is None:
        return []
    rows = [row for row in suite.matrix_rows(matrix, version) if row is not None]
    found = [m[1] for p in (root / "compat").iterdir() if (m := _BOM_NAME.fullmatch(p.name))]
    return sorted(
        (
            v
            for v in found
            if semver.compare(v, own) <= 0
            and any(semver.satisfies(v, row["core"]) for row in rows)
        ),
        key=lambda v: semver.parse_version(v).triple,
        reverse=True,
    )


@dataclass(frozen=True)
class TestAnchor:
    """`--test-trust-anchor` of the one command this process belongs to (ADR 0030)."""

    __test__ = False  # not a test class of pytest

    anchor: prerelease_anchor.Anchor
    config_dir: Path
    correlation: str | None


# Set by the command line of this process only (use_test_anchor), never read from an
# environment variable or a file.
_TEST_ANCHOR: TestAnchor | None = None
# The bill of materials the anchor verified in this process, or why it did not: one check,
# one audit row, however many add-ons are judged.
_ANCHORED: dict[Path, dict | str] = {}


def use_test_anchor(
    repo_root: Path, config_dir: Path, key_file: str | None, correlation: str | None = None
) -> None:
    """Judge the add-ons of this process with the test trust anchor in `key_file`. A
    release core refuses it (prerelease_anchor.AnchorError) before the key is read. None
    ends it."""
    global _TEST_ANCHOR
    _ANCHORED.clear()
    _TEST_ANCHOR = None
    if key_file is not None:
        anchor = prerelease_anchor.open_anchor(repo_root, key_file)
        _TEST_ANCHOR = TestAnchor(anchor, Path(config_dir), correlation)


def test_anchor_arguments() -> tuple[Path, list[str]] | None:
    """The key file and the options that hand the anchor of this process to another run of
    lib.cli for the same command (the one-shot container of the admin steps)."""
    if _TEST_ANCHOR is None:
        return None
    path = _TEST_ANCHOR.anchor.path.resolve()
    options = [f"{ANCHOR_OPTION}={path}"]
    if _TEST_ANCHOR.correlation:
        options.append(f"{ANCHOR_CORRELATION_OPTION}={_TEST_ANCHOR.correlation}")
    return path, options


def _anchored_bill(root: Path) -> dict:
    """The core's own bill of materials under the test trust anchor of this process.
    SuiteError when it does not hold; under `kritis` the anchor vouches for no add-on."""
    held = _TEST_ANCHOR
    assert held is not None
    if root not in _ANCHORED:
        try:
            if _kritis(root_env(held.config_dir)):
                raise prerelease_anchor.AnchorError(
                    f"{prerelease_anchor.FLAG} vouches for no add-on under the kritis "
                    "security profile"
                )
            _ANCHORED[root] = prerelease_anchor.verified_bom(
                root, held.config_dir, held.anchor, "addon-provenance", held.correlation
            )
        except (prerelease_anchor.AnchorError, ProvenanceError, OSError) as exc:
            _ANCHORED[root] = str(exc)
    found = _ANCHORED[root]
    if isinstance(found, str):
        raise suite.SuiteError(found)
    return found


@lru_cache(maxsize=8)
def _verified_bill(data: bytes, signature: bytes, key: bytes, name: str) -> tuple[Release, ...]:
    """What the bill of materials `data` of suite `name` lists, once `signature` holds under
    the release key `key`. Kept by these bytes, never by a path or a time: the caller reads
    the files on every call. A bill that does not verify is not kept."""
    doc = suite.verify_bom_bytes(data, signature, key, None, "delivery", name)
    return tuple(listed_releases(name, doc))


def bills(repo_root: Path) -> tuple[list[Release], dict[str, str]]:
    """The add-on and module repositories the verified bills of materials of `suites`
    list, and the bills that do not verify (suite -> why): these list nothing."""
    root = Path(repo_root)
    key_path = root / suite.RELEASE_KEY_PATH
    found: list[Release] = []
    unverified: dict[str, str] = {}
    try:
        own = images.suite_version(images.core_version(root)) if _TEST_ANCHOR else None
    except images.ImageError:
        own = None
    for name in suites(root):
        path = images.bom_path(root, name)
        sig = Path(f"{path}.sig")
        try:
            if name == own:
                found += listed_releases(name, _anchored_bill(root))
            elif not key_path.is_file():
                raise suite.SuiteError(f"{suite.RELEASE_KEY_PATH} is missing")
            else:
                found += _verified_bill(
                    suite._read_limited(path, suite.MAX_BOM_BYTES, "bill of materials"),
                    suite._read_limited(sig, suite.MAX_SIGNATURE_BYTES, "signature"),
                    suite._read_limited(key_path, suite.MAX_KEY_BYTES, "public key"), name,
                )
        except suite.SuiteError as exc:
            unverified[name] = str(exc)
    return found, unverified


def listed_releases(name: str, doc: dict) -> list[Release]:
    """The add-on and module repositories the bill of materials `doc` of suite `name`
    lists. Whether the bill is signed is the caller's question."""
    return [
        Release(name, str(repo["name"]), str(repo["role"]), str(repo["commit"]))
        for repo in doc["repos"]
        if repo["role"] in (ADDON_REPO_ROLE, MODULE_REPO_ROLE)
    ]


def releases(repo_root: Path) -> list[Release]:
    """The repositories the verified bills of materials list (`bills`)."""
    return bills(repo_root)[0]


def load_list(repo_root: Path) -> Mapping[tuple[str, str], Mapping[str, Mapping[str, str]]]:
    """compat/addon-files.yaml: (repository, commit) -> add-on -> path -> SHA-256. The
    file is part of the checkout like this code; what it says counts only for a commit a
    signed bill of materials names. Read on every call; no caller can change it."""
    path = Path(repo_root) / LIST_PATH
    try:
        return _parsed_list(suite._read_limited(path, MAX_LIST_BYTES, "list of add-on files"))
    except suite.SuiteError as exc:
        raise CoreFaultError(f"{LIST_PATH} cannot be read: {exc}") from None


@lru_cache(maxsize=8)
def _parsed_list(raw: bytes) -> Mapping[tuple[str, str], Mapping[str, Mapping[str, str]]]:
    try:
        doc = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise CoreFaultError(f"{LIST_PATH} cannot be read: {exc}") from None
    if not isinstance(doc, dict) or doc.get("schema") != LIST_SCHEMA:
        raise CoreFaultError(f"{LIST_PATH}: not a {LIST_SCHEMA} document")
    found = {}
    try:
        for release in doc["releases"]:
            repository, commit, addons = (
                release["repository"], release["commit"], release["addons"]
            )
            if (
                set(release) != {"repository", "version", "commit", "addons"}
                or not _COMMIT.fullmatch(commit)
                or (repository, commit) in found
            ):
                raise ValueError(f"release {repository} {commit}")
            for name, files in addons.items():
                if not files or not all(_DIGEST.fullmatch(d) for d in files.values()):
                    raise ValueError(f"{repository} {commit}: {name}")
            found[(repository, commit)] = MappingProxyType(
                {name: MappingProxyType(files) for name, files in addons.items()})
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise CoreFaultError(f"{LIST_PATH}: malformed entry: {exc}") from None
    return MappingProxyType(found)


# ─── the verdict ─────────────────────────────────────────────────────────


def _data_folders(root: Path, config_dir: Path, name: str) -> frozenset[str]:
    """The directories below the add-on whose content is its data: those its Compose file
    mounts writable with the defaults it ships, and one the installed `.env` names instead
    where that is a folder below `data/`, written `./data/<name>` and reached through no
    link. Never one at or below `integration/`, which the core reads."""
    shipped, installed = addon_names.writable_folders(root, config_dir, name)
    found = set(shipped)
    for path, written in installed.items():
        parts = path.split("/")
        # The path has every link resolved: only one without a link is still as written.
        if len(parts) > 1 and parts[0] == "data" and written.rstrip("/") == f"./{path}":
            found.add(path)
    return frozenset(p for p in found if p.split("/")[0].lower() != "integration")


def _files(addon_path: Path, config_dir: Path, name: str) -> dict[str, str]:
    """path -> SHA-256 of what lies in the add-on directory, without what the core and the
    add-on write there (`_data_folders`, lib/addon_names.py `shipped_files`) and without
    DESKTOP_FILES. A link has the digest `link`, whatever its name."""
    root = Path(addon_path).resolve()
    folders = _data_folders(root, config_dir, name)
    try:
        entries = addon_names.shipped_files(root, folders)
    except (addon_names.NamesError, OSError) as exc:
        raise ProvenanceError(str(exc)) from None
    return {
        e.path: "link" if e.mode == cf.LINK else e.digest
        for e in entries
        if e.mode == cf.LINK or e.path.rsplit("/", 1)[-1] not in DESKTOP_FILES
    }


def _difference(expected: dict[str, str], found: dict[str, str]) -> list[tuple[str, list[str]]]:
    """How `found` differs from the files of a release: (what, paths), empty when it does
    not."""
    parts = (
        ("changed", {p for p in expected.keys() & found.keys() if expected[p] != found[p]}),
        ("missing", expected.keys() - found.keys()),
        ("not part of it", found.keys() - expected.keys()),
    )
    return [(what, sorted(paths)) for what, paths in parts if paths]


def _named(difference: list[tuple[str, list[str]]]) -> str:
    parts = []
    for what, paths in difference:
        named = ", ".join(repr(p) for p in paths[:_NAMED])
        more = f" and {len(paths) - _NAMED} more" if len(paths) > _NAMED else ""
        parts.append(f"{what}: {named}{more}")
    return "; ".join(parts)


def _kritis(env: dict[str, str]) -> bool:
    try:
        return security_profile.name_of(env) == "kritis"
    except security_profile.ProfileError as exc:
        raise ProvenanceError(str(exc)) from None


def test_addons(env: dict[str, str]) -> frozenset[str]:
    """The add-ons the operator lists as unverified test add-ons."""
    return frozenset(n.strip() for n in env.get(TEST_KEY, "").split(",") if n.strip())


test_addons.__test__ = False  # not a test of pytest
test_anchor_arguments.__test__ = False


def verdict(
    name: str, addon_path: Path, repo_root: Path, config_dir: Path, env: dict[str, str]
) -> Verdict:
    """Whether the add-on `name` in `addon_path` may carry its name of the suite. `env`:
    the root `.env`. Reads only; what a verdict gives is written to the audit log where it
    is given."""
    if name in platform_parts():
        return Verdict(name, True, False, f"'{name}' is the core or a module of the core")
    if name not in OWN_REPOSITORY_ADDONS and name not in reserved_names(repo_root):
        return Verdict(name, False, True, "not a name of the suite")
    listed_for_test = name in test_addons(env)
    if listed_for_test:
        try:
            refused = _kritis(env) and (
                f"{TEST_KEY} names it, which the kritis security profile refuses"
            )
        except ProvenanceError as exc:
            refused = str(exc)
        if refused:
            return Verdict(name, True, False, refused)
    try:
        found = _judge(name, addon_path, repo_root, config_dir)
    except ProvenanceError as exc:
        found = Verdict(
            name, True, False, str(exc), core_fault=isinstance(exc, CoreFaultError)
        )
    if found.refused and listed_for_test:
        return Verdict(
            name, True, True, f"listed in {TEST_KEY} (test installation)", test=True
        )
    return found


def _judge(name: str, addon_path: Path, repo_root: Path, config_dir: Path) -> Verdict:
    """The verdict without the test list. ProvenanceError when it cannot be reached."""
    listed, unverified = bills(repo_root)
    candidates = [r for r in listed if r.ships(name)]
    # Named, so that a bill nobody can verify is not taken for one that lists nothing.
    broken = "".join(
        f"; the bill of materials of suite {suite_name} does not verify: {why}"
        for suite_name, why in unverified.items()
    )
    if not candidates:
        if name not in OWN_REPOSITORY_ADDONS:
            raise CoreFaultError(
                f"no verified bill of materials of this suite lists add-ons{broken}"
            )
        return _unlisted(name, addon_path, config_dir, broken)
    contents = load_list(repo_root)
    found = _files(addon_path, config_dir, name)
    problems: list[str] = []
    nearest: list[str] | None = None
    core_fault = bool(broken)
    for release in candidates:
        label = f"{release.repository} {release.commit[:12]} (suite {release.suite})"
        addons = contents.get((release.repository, release.commit))
        if addons is None:
            core_fault = True
            problems.append(
                f"{label}: {LIST_PATH} has no entry for it, although the bill of materials "
                "names it. That is a fault of this core release, not of the add-on: report "
                "it, and do not change the add-on"
            )
            continue
        if name not in addons:
            problems.append(f"{label}: no add-on of that name")
            continue
        difference = _difference(addons[name], found)
        if not difference:
            return Verdict(
                name, True, True, f"{release.repository} of suite {release.suite}",
                release.repository, release.commit, release.suite,
            )
        problems.append(f"{label}: {_named(difference)}")
        differing = [path for _, paths in difference for path in paths]
        if nearest is None or len(differing) < len(nearest):
            nearest = differing
    return Verdict(
        name, True, False,
        f"the files in {addon_path} are those of no release of the suite "
        f"({'; '.join(dict.fromkeys(problems))}){broken}",
        core_fault=core_fault, files=tuple(nearest or ()),
    )


# ─── the operator's confirmation ─────────────────────────────────────────


def _unlisted(name: str, addon_path: Path, config_dir: Path, broken: str) -> Verdict:
    """The verdict on an add-on with a repository of its own that no verified bill of
    materials lists: it carries its name on the files the operator confirmed."""
    digest = files_digest(name, addon_path, config_dir)
    known = _confirmations(config_dir).get(name) or []
    if any(entry["files"] == digest for entry in known):
        return Verdict(
            name, True, True, "its files are confirmed by the operator", unlisted=True,
            confirmed=True,
        )
    changed = "have changed since the operator confirmed them" if known else (
        "are not confirmed by the operator"
    )
    return Verdict(
        name, True, False,
        f"no verified bill of materials lists its repository, and the files in {addon_path} "
        f"{changed}{broken}",
        unlisted=True, core_fault=bool(broken),
    )


def files_digest(name: str, addon_path: Path, config_dir: Path) -> str:
    """`sha256:<hex>` over the paths and contents `_files` finds."""
    found = _files(addon_path, config_dir, name)
    entries = [cf.Entry(path, cf.FILE, digest) for path, digest in found.items()]
    try:
        return cf.tree_digest(entries)
    except UnicodeError:
        raise ProvenanceError("a file name of the add-on is not valid UTF-8") from None


def confirmation_refusal(name: str, addon_path: Path, config_dir: Path) -> str | None:
    """Why the files of the add-on cannot be confirmed: a link, or something the add-on is
    read from that the digest does not cover."""
    root = Path(addon_path).resolve()
    links = sorted(p for p, d in _files(root, config_dir, name).items() if d == "link")
    if links:
        return f"it holds a link ({', '.join(links[:_NAMED])}); a confirmation covers files only"
    manifest, error = deployment.load_addon_manifest(root)
    if manifest is None:
        return str(error)
    uncovered = addon_names.uncovered(root, config_dir, name, manifest)
    if uncovered:
        return uncovered
    try:
        compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return f"docker-compose.yml cannot be read: {exc}"
    used = sorted(item for item in DESKTOP_FILES if item in compose)
    if used:
        return f"docker-compose.yml names {', '.join(used)}, which a confirmation does not cover"
    return None


def remedy(verdict: Verdict) -> str:
    """How a withheld add-on gets its name back, for the operator."""
    name = verdict.name
    core = (
        "a bill of materials or the list of the files in the core's own checkout is at fault: "
        f"leave the files of {name} as they are, check that the checkout is the unchanged "
        "release ('papaia-ctl suite verify --bom=FILE' checks a bill), and report the fault "
        "if it is"
    )
    if verdict.unlisted:
        confirm = f"if you trust the files as they are: {confirmation_command(name)}"
        return f"{core}; or, {confirm}" if verdict.core_fault else confirm
    if name not in suite_addons():
        return (
            f"no release ships an add-on named {name}: uninstall it and install your own "
            "add-on under a name of its own"
        )
    if verdict.core_fault:
        return core
    text = (
        f"{name}: put the files back as the release has them (one it does not have goes out "
        f"of the add-on's folder), or 'papaia-ctl addon upgrade {name} --path=DIR' with DIR "
        "the add-on of a release of the suite"
    )
    if "retention.yaml" in verdict.files:
        text += (
            "; a retention table of your own belongs outside the add-on's folder, named in "
            "PAPERLESS_RETENTION_TABLE_FILE of its .env"
        )
    return text


def confirmation_command(name: str, addon_path: Path | None = None) -> str:
    path = "" if addon_path is None else f" --path={addon_path}"
    return f"papaia-ctl addon install {name}{path} {CONFIRM_FLAG}"


def _confirmations(config_dir: Path) -> dict[str, list[dict]]:
    """Add-on -> what the operator confirmed, oldest first."""
    try:
        raw = nl.read_state(Path(config_dir), Path(config_dir) / CONFIRMED_PATH)
        doc = {"schema": CONFIRMED_SCHEMA, "addons": {}} if raw is None else json.loads(raw)
        addons = doc["addons"]
        sound = (
            set(doc) == {"schema", "addons"}
            and doc["schema"] == CONFIRMED_SCHEMA
            and all(
                name in OWN_REPOSITORY_ADDONS
                and all(
                    set(entry) == {"files", "confirmed_at", "operator"}
                    and re.fullmatch(r"sha256:[0-9a-f]{64}", entry["files"])
                    for entry in entries
                )
                for name, entries in addons.items()
            )
        )
    except (nl.StateError, OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ProvenanceError(f"{CONFIRMED_PATH} cannot be read: {exc}") from None
    if not sound:
        raise ProvenanceError(f"{CONFIRMED_PATH} is not a {CONFIRMED_SCHEMA} document")
    return addons


def _save_confirmations(config_dir: Path, addons: dict[str, list[dict]]) -> None:
    nl.write_state(
        Path(config_dir), Path(config_dir) / CONFIRMED_PATH,
        {"schema": CONFIRMED_SCHEMA, "addons": addons},
    )


def confirm(
    name: str, addon_path: Path, config_dir: Path, command: str, correlation: str | None,
    *, shown: str | None = None,
) -> str:
    """Record that the operator confirmed exactly these files for `name`, with an audit row
    before the record counts; returns their digest. `shown`: the digest the operator was
    shown when the files were checked; other files are not confirmed. ProvenanceError when
    that cannot be done, and nothing is confirmed then."""
    if name not in OWN_REPOSITORY_ADDONS:
        raise ProvenanceError(f"'{name}' has no repository of its own to confirm")
    refusal = confirmation_refusal(name, addon_path, config_dir)
    if refusal:
        raise ProvenanceError(refusal)
    digest = files_digest(name, addon_path, config_dir)
    if shown is not None and digest != shown:
        raise ProvenanceError(
            f"its files in {addon_path} are not those that were checked and shown "
            f"({shown or 'none were'}; now {digest}). Look at them and run the command again"
        )
    try:
        with nl.lock(Path(config_dir)):
            addons = _confirmations(config_dir)
            kept = [e for e in addons.get(name, []) if e["files"] != digest]
            operator = images.confirming_user()
            images.append_audit(config_dir, images._row(
                command, CONFIRMED_EVENT,
                {"addon": name, "path": str(addon_path), "files": digest,
                 "operator": operator},
                correlation,
            ))
            entry = {
                "files": digest,
                "confirmed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "operator": operator,
            }
            addons[name] = [*kept, entry][-MAX_CONFIRMED:]
            _save_confirmations(config_dir, addons)
    except (nl.StateError, nl.LockHeld, images.ImageError, OSError) as exc:
        raise ProvenanceError(str(exc)) from None
    return digest


def forget(name: str, config_dir: Path, command: str, correlation: str | None) -> bool:
    """Drop what was confirmed for `name`, with an audit row; False when there was
    nothing."""
    if name not in OWN_REPOSITORY_ADDONS or not (Path(config_dir) / CONFIRMED_PATH).exists():
        return False
    try:
        with nl.lock(Path(config_dir)):
            addons = _confirmations(config_dir)
            dropped = addons.pop(name, None)
            if not dropped:
                return False
            _save_confirmations(config_dir, addons)
            images.append_audit(config_dir, images._row(
                command, FORGOTTEN_EVENT,
                {"addon": name, "files": [e["files"] for e in dropped],
                 "operator": images.confirming_user()},
                correlation,
            ))
    except (nl.StateError, nl.LockHeld, images.ImageError, OSError) as exc:
        raise ProvenanceError(str(exc)) from None
    return True


# ─── the installation ────────────────────────────────────────────────────


def installed(
    config_dir: Path, repo_root: Path, env: dict[str, str] | None = None,
    deployed: dict | None = None,
) -> dict[str, Verdict]:
    """The verdict on every active add-on."""
    env = root_env(config_dir) if env is None else env
    deployed = deployment.load(config_dir) if deployed is None else deployed
    return {
        entry["name"]: verdict(
            entry["name"], deployment.resolve_addon_path(entry, repo_root), repo_root,
            config_dir, env,
        )
        for entry in deployment.active_addons(deployed or {})
        if isinstance(entry.get("name"), str)
    }


def audit_test_grants(config_dir: Path, names: list[str]) -> None:
    """One audit row for the add-ons the test list has the catalog offer in this render. A
    journal that cannot be written is reported."""
    if not names:
        return
    print(
        f"WARNING: {', '.join(names)}: not verified against a release of the suite; "
        f"{TEST_KEY} lists it (test installation).",
        file=sys.stderr,
    )
    try:
        images.append_audit(config_dir, images._row(
            "addon-provenance", TEST_GRANT_EVENT,
            {"addons": names, "key": TEST_KEY, "operator": images.confirming_user()}, None,
        ))
    except OSError as exc:
        print(f"WARNING: the audit journal cannot be written: {exc}", file=sys.stderr)


def root_env(config_dir: Path) -> dict[str, str]:
    return common.parse_env_file(Path(config_dir) / ".env")
