"""The variables of the knowledge map server (core profile `knowledge-map`, ADR 0013).

Which environment variables `knowledge-map-mcp` reads is not written down by hand:
`src/ai/knowledge-map/service-env.json` is generated from the source of the pinned
image,

    python -m lib.knowledge_map_env generate --source <papaia-knowledge-map checkout> \\
        --image <name:tag@sha256:...>

and records the image with its source commit next to every name the server reads (each
string literal of `src/**/*.py` outside `src/tests/` that is an `OIDC_*`, `AUTHZ_*`,
`KM_*` or `MCP_*` variable name, or `LOG_LEVEL`). `check` (also `python -m
lib.knowledge_map_env check`, and the test suite in CI) passes only when

- `knowledge-map-mcp` runs exactly the listed image;
- every listed name is set in its `environment:`, or is on `DEFAULTS` (the image's
  default is kept, with the reason), or is on `NEVER_SET` (with the reason);
- no name of `NEVER_SET` is set, neither in the service nor in the module's
  `.env.example`, and neither are the settings of earlier releases the core dropped
  (`DROPPED`);
- the service sets only names the image reads (or `RUNTIME_READS`);
- `DEFAULTS` and `NEVER_SET` name only names the image still reads.

Every problem is one line that names the service or file and the variable.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path

import yaml

from . import common, me_profile

FORMAT = "papaia.knowledge-map-service-env/1"
REPOSITORY = "papaia-knowledge-map"
SERVICE = "knowledge-map-mcp"

COMPOSE_REL = Path("src/ai/knowledge-map/docker-compose.yml")
ENV_EXAMPLE_REL = Path("src/ai/knowledge-map/.env.example")
ENV_LIST_REL = Path("src/ai/knowledge-map/service-env.json")
PACKAGE_REL = Path("src")
TESTS_REL = Path("src/tests")

# Read by the HTTP client of the server (httpx honours it for the trust store), not by
# the package: the local CA of the issuer's address. Cleared under external OIDC.
RUNTIME_READS = ("SSL_CERT_FILE",)

# Names the server reads that the core leaves unset on purpose: the image's default
# applies. Each one with the reason; the check refuses a default for a name the image no
# longer reads, and a name that is both set and listed here.
DEFAULTS: dict[str, str] = {
    "AUTHZ_UPSTREAM_ORIGINS": (
        "only a chain holder (papaia-data) has an upstream origin, and the azp allow list "
        "of the map never releases one (tools/lib/knowledge_map_access.py), so the "
        "image's empty mapping is the right one"
    ),
    "KM_DEFAULT_K": (
        "4 results per lookup, the size the navigator prompt and docs/knowledge-map.md "
        "assume; a caller may ask for more up to KM_MAX_K"
    ),
    "KM_MAX_K": (
        "8 results at most, the cap the map's tools document; a larger list only grows "
        "the model's context"
    ),
    "KM_REFINE_MIN_OCCURRENCES": (
        "a refinement candidate needs 5 occurrences before the management page shows it, "
        "the guardrail of the server's refinement design"
    ),
    "KM_REFINE_MIN_PROFILES": (
        "a refinement candidate needs 3 distinct role profiles, so one person's habits "
        "never become a suggestion"
    ),
    "KM_REFINE_MAX_LEARNED_EXAMPLES": (
        "at most 10 learned example questions per source, the server's cap against a "
        "map that drifts towards its own telemetry"
    ),
}

# Names the server must never get. Both are settings of 0.2.0 the image now refuses to
# start with, so a deployment never runs with weaker checks than it expects.
NEVER_SET: dict[str, str] = {
    "OIDC_ALLOWED_AZP": (
        "no longer read: the released clients come from the azp allow list "
        "(AUTHZ_ALLOWLIST_FILE); the image refuses to start while it is set"
    ),
    "OIDC_ROLES_CLAIM": (
        "no longer read: roles come from the flat claim `roles`; the image refuses to "
        "start with any other value"
    ),
}

# Settings of earlier releases of the core that no service reads any more. `setup` drops
# them from ai/knowledge-map/.env (resolve._REMOVED_KEYS) and names a set value.
DROPPED = ("KM_EXTRA_AUDIENCES", "KM_ALLOWED_AZP")

PINNED_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9./_-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_READ_NAME_RE = re.compile(r"^((OIDC|AUTHZ|KM|MCP)_[A-Z0-9_]{1,60}|LOG_LEVEL)$")
_MAX_SOURCE_BYTES = 512 * 1024
_MAX_FILES = 256


class KnowledgeMapEnvError(ValueError):
    """A source, list or compose file that cannot be read as the profile expects."""


# ── generate ─────────────────────────────────────────────────────────────────


def _names_in(path: Path) -> set[str]:
    if path.stat().st_size > _MAX_SOURCE_BYTES:
        raise KnowledgeMapEnvError(f"{path}: larger than {_MAX_SOURCE_BYTES} bytes")
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and _READ_NAME_RE.fullmatch(node.value)
    }


def generate(source: Path, *, image: str, commit: str) -> dict:
    """The variable list of the server image from a papaia-knowledge-map checkout."""
    if not PINNED_IMAGE_RE.fullmatch(image):
        raise KnowledgeMapEnvError(
            f"image {image!r} is not pinned by digest (name:tag@sha256:...)"
        )
    if not _COMMIT_RE.fullmatch(commit):
        raise KnowledgeMapEnvError("commit must be a full 40-character hash")
    package = Path(source) / PACKAGE_REL
    tests = Path(source) / TESTS_REL
    if not (package / "config.py").is_file():
        raise KnowledgeMapEnvError(f"{source}: no server package {PACKAGE_REL} (config.py)")
    files = sorted(p for p in package.rglob("*.py") if tests not in p.parents)
    if not files or len(files) > _MAX_FILES:
        raise KnowledgeMapEnvError(f"{package}: expected 1 to {_MAX_FILES} Python files")
    names: set[str] = set()
    for path in files:
        names |= _names_in(path)
    return {
        "format": FORMAT,
        "image": image,
        "source": {"repository": REPOSITORY, "commit": commit},
        "reads": sorted(names),
        "runtime": list(RUNTIME_READS),
    }


# ── check ────────────────────────────────────────────────────────────────────


def _load_list(path: Path) -> dict:
    try:
        listed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise KnowledgeMapEnvError(f"{path}: not readable: {exc}") from exc
    if not isinstance(listed, dict) or listed.get("format") != FORMAT:
        raise KnowledgeMapEnvError(f"{path}: format is not {FORMAT}")
    if set(listed) != {"format", "image", "source", "reads", "runtime"}:
        raise KnowledgeMapEnvError(
            f"{path}: fields must be format, image, source, reads, runtime"
        )
    reads = listed["reads"]
    if not isinstance(reads, list) or not all(
        isinstance(n, str) and _READ_NAME_RE.fullmatch(n) for n in reads
    ):
        raise KnowledgeMapEnvError(f"{path}: reads must be a list of variable names")
    if listed["runtime"] != list(RUNTIME_READS):
        raise KnowledgeMapEnvError(f"{path}: runtime must be {list(RUNTIME_READS)}")
    source = listed["source"]
    if (
        not isinstance(source, dict)
        or set(source) != {"repository", "commit"}
        or source.get("repository") != REPOSITORY
        or not _COMMIT_RE.fullmatch(str(source.get("commit", "")))
    ):
        raise KnowledgeMapEnvError(f"{path}: source must name {REPOSITORY} and a full commit")
    return listed


def check(repo_root: Path) -> list[str]:
    """Every difference between the profile and the variable list, one line each."""
    root = Path(repo_root)
    try:
        doc = yaml.safe_load((root / COMPOSE_REL).read_text(encoding="utf-8")) or {}
        listed = _load_list(root / ENV_LIST_REL)
    except (OSError, yaml.YAMLError, KnowledgeMapEnvError) as exc:
        return [str(exc)]
    problems: list[str] = []
    image = listed["image"]
    if not isinstance(image, str) or not PINNED_IMAGE_RE.fullmatch(image):
        problems.append(f"{ENV_LIST_REL}: image {image!r} is not pinned by digest")
    reads = set(listed["reads"])
    known = reads | set(RUNTIME_READS)
    service = (doc.get("services") or {}).get(SERVICE)
    environment: set[str] = set()
    if not isinstance(service, dict):
        problems.append(f"{COMPOSE_REL}: service {SERVICE} is missing")
    else:
        if service.get("image") != image:
            problems.append(
                f"{SERVICE}: image {service.get('image')} is not the listed image {image}"
            )
        if "env_file" in service:
            problems.append(f"{SERVICE}: env_file is not allowed; values come through environment")
        values = service.get("environment") or {}
        if not isinstance(values, dict):
            problems.append(f"{SERVICE}: environment must be a mapping")
        else:
            environment = set(values)
    problems += [
        f"{SERVICE}: {v} is not read by the image" for v in sorted(environment - known)
    ]
    for v in sorted(environment & set(NEVER_SET)):
        problems.append(f"{SERVICE}: {v} must never be set: {NEVER_SET[v]}")
    for v in sorted(reads - environment - set(DEFAULTS) - set(NEVER_SET)):
        problems.append(
            f"{SERVICE}: {v} is read by the image but neither set nor kept at its default "
            f"with a reason (lib/knowledge_map_env.py DEFAULTS)"
        )
    for v in sorted(environment & set(DEFAULTS)):
        problems.append(f"{SERVICE}: {v} is set and on the default list; decide for one")
    for v in sorted((set(DEFAULTS) | set(NEVER_SET)) - reads):
        problems.append(f"lib/knowledge_map_env.py: {v} is no longer read by the image")
    example = common.parse_env_file(root / ENV_EXAMPLE_REL)
    for v in sorted((set(NEVER_SET) | set(DROPPED)) & set(example)):
        problems.append(f"{ENV_EXAMPLE_REL}: {v} must not be offered")
    text = (root / COMPOSE_REL).read_text(encoding="utf-8")
    for v in DROPPED:
        if v in text:
            problems.append(f"{COMPOSE_REL}: {v} is no longer read by any service")
    return problems


# ── command line ─────────────────────────────────────────────────────────────


def _commit_of(source: Path) -> str:
    """The checked-out commit of the source, read as for the Mein Bereich list."""
    try:
        return me_profile._commit_of(source)
    except me_profile.MeProfileError as exc:
        raise KnowledgeMapEnvError(str(exc)) from None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lib.knowledge_map_env")
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate", help="write src/ai/knowledge-map/service-env.json")
    gen.add_argument(
        "--source", type=Path, required=True, help="papaia-knowledge-map checkout"
    )
    gen.add_argument("--image", required=True, help="name:tag@sha256:<digest> of that source")
    gen.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    chk = sub.add_parser("check", help="compare the profile with the list")
    chk.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args(argv)

    if args.command == "generate":
        try:
            listed = generate(args.source, image=args.image, commit=_commit_of(args.source))
        except KnowledgeMapEnvError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        common.atomic_write(args.repo / ENV_LIST_REL, json.dumps(listed, indent=2) + "\n")
        return 0
    problems = check(args.repo)
    for line in problems:
        print(line, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
