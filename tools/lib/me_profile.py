"""The core profile `me`: Mein Bereich (`me-web`) and the preference store (`prefs`, `prefs-db`).

Both services run from one pinned image of papaia-me (ADR 0020). Which environment
variables they read is not written down twice: `src/infra/me/service-env.json` is
generated from the configuration modules of the image's source,

    python -m lib.me_profile generate --source <papaia-me checkout> --image <name:tag@sha256:...>

and `check` (also `python -m lib.me_profile check`, and the test suite in CI) passes only
when

- the compose file has exactly `me-web`, `prefs` and `prefs-db` on the profile `me`,
  `me-web` and `prefs` on the listed image, every image pinned by digest;
- no service publishes a host port (architecture A-02: only the edge does);
- the `environment:` of `me-web` and `prefs` holds exactly the names the service reads:
  every listed name, one name of each alias group, the names the HTTP client of the image
  honours (`RUNTIME_READS`), and nothing else; no `env_file:`;
- the profile's `.env.example` documents exactly the variables the compose file
  interpolates that the root `src/.env.example` does not hold, and the generated values
  papaia-ctl hands over as file secrets (`FILE_SECRETS`);
- the names a service gets only while another profile is on as well (`with_profiles`,
  set by a generated override, `HANDED_OVER`) are listed as such and are not in the
  compose file: the paths of me-web's client certificate for the connection registry
  (lib/me_connect.py);
- every channel name in the operator's `PREFS_DISABLED_CHANNELS` and `PREFS_DEFAULT_CHANNEL`
  (the compose default and `.env.example`) is a channel of the store: `channels` of `prefs`
  in the list, read from `CHANNELS` of the source's `src/prefs/model.py`; none twice.

`mail_env` derives the settings of `prefs` for the test message by mail (ME-07-A8, KE-25):
setup and every start write them into `infra/me/.env`; the operator sets none of them.

Every problem is one line that names the service or file and the variable.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import common, me_connect, smtp

PROFILE = "me"
SERVICES = ("me-web", "prefs")
DATABASE = "prefs-db"
DB_NETWORK = "papaia-prefs-db-net"
FORMAT = "papaia.me-service-env/1"

COMPOSE_REL = Path("src/infra/me/docker-compose.yml")
ENV_EXAMPLE_REL = Path("src/infra/me/.env.example")
ENV_LIST_REL = Path("src/infra/me/service-env.json")
ROOT_ENV_EXAMPLE_REL = Path("src/.env.example")

# Configuration module of each service in the papaia-me source.
SOURCES = {"me-web": Path("src/app/config.py"), "prefs": Path("src/prefs/config.py")}
# The notification channels of the store (`CHANNELS`, a tuple of string literals).
CHANNELS_SOURCE = Path("src/prefs/model.py")
# The variables of `prefs` that name channels, and whether they hold a comma list.
CHANNEL_SETTINGS = {"PREFS_DISABLED_CHANNELS": True, "PREFS_DEFAULT_CHANNEL": False}
# Read by the HTTP client of both services (httpx honours it for the trust store), not by
# the configuration module: the local CA of the realm's internal address.
RUNTIME_READS = ("SSL_CERT_FILE",)
# Generated values of `.env.example` the compose file does not interpolate: papaia-ctl
# writes each to a file secret before every start (render_core.ensure_me_secrets).
FILE_SECRETS = {"PREFS_DB_PASSWORD": Path("infra/me/secrets/prefs-db-password")}
# Names a service gets only while another profile is on as well, from an override the core
# generates, never from the compose file: service -> profile -> names.
HANDED_OVER: dict[str, dict[str, tuple[str, ...]]] = {
    "me-web": {me_connect.CONNECT_PROFILE: tuple(sorted(me_connect.ME_ENV))},
    "prefs": {},
}

# The test message by mail (ME-07-A8, MF-12, KE-25): prefs hands it to the platform's relay
# (smtp.RELAY_HOST, plain SMTP inside papaia-net, no login). The port is the relay's fixed
# one and set in the compose file; these four are derived by setup and `start` into
# infra/me/.env (`mail_env`), all empty while the relay or the profile is off.
MAIL_DERIVED = (
    "PREFS_SMTP_HOST",
    "PREFS_MAIL_FROM",
    "PREFS_INSTALLATION_NAME",
    "PREFS_NOTIFICATIONS_URL",
)
# Me's page "Benachrichtigungen", below ME_PUBLIC_URL.
NOTIFICATIONS_PATH = "/notifications"
# The sender name prefs accepts (papaia-me PrefsSettings, the kit's mail template).
MAX_INSTALLATION_NAME = 60
# The values are written unquoted into infra/me/.env, which Compose reads back: these
# characters would change meaning on the way (`$` interpolation, ` #` comment, quoting).
_ENV_UNSAFE = set("#$\"'\\`")

PINNED_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9./_-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
# `${NAME}`, `${NAME:-x}`, `${NAME-x}`, `${NAME:?x}`, `${NAME?x}`; `$$` is a literal dollar.
_INTERPOLATION_RE = re.compile(r"(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[:?-][^}]*)?\}")
# Helpers of the configuration modules whose arguments are variable names. `opt` takes
# alternatives (the first set one wins), the others take one name and a default.
_ALTERNATIVES = "opt"
_SINGLE = ("req", "get", "path")
_MAX_SOURCE_BYTES = 256 * 1024


class MeProfileError(ValueError):
    """A source, list or compose file that cannot be read as the profile expects."""


# ── generate ─────────────────────────────────────────────────────────────────


def _name(node: ast.expr, where: str) -> str:
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        raise MeProfileError(f"{where}: a variable name must be a string literal")
    if not _NAME_RE.fullmatch(node.value):
        raise MeProfileError(f"{where}: {node.value!r} is not a variable name")
    return node.value


def _reads(path: Path) -> tuple[list[str], list[list[str]]]:
    """(names, alias groups) the `from_env` methods of one configuration module read."""
    if not path.is_file() or path.stat().st_size > _MAX_SOURCE_BYTES:
        raise MeProfileError(f"{path}: not a readable configuration module")
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    groups: list[list[str]] = []
    found = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name != "from_env":
            continue
        found = True
        for call in ast.walk(node):
            # A helper forwarding its own parameter (`e.get(name, "")`) names nothing.
            if not isinstance(call, ast.Call) or not call.args:
                continue
            if isinstance(call.args[0], ast.Name):
                continue
            func = call.func
            where = f"{path.name}:{call.lineno}"
            if isinstance(func, ast.Name) and func.id == _ALTERNATIVES:
                group = [_name(arg, where) for arg in call.args]
                if len(group) == 1:
                    names.add(group[0])
                elif group not in groups:
                    groups.append(group)
            elif (isinstance(func, ast.Name) and func.id in _SINGLE) or (
                isinstance(func, ast.Attribute) and func.attr == "get"
            ):
                names.add(_name(call.args[0], where))
    if not found:
        raise MeProfileError(f"{path}: no from_env method")
    grouped = {name for group in groups for name in group}
    return sorted(names - grouped), sorted(groups)


def _channels(path: Path) -> list[str]:
    """The literal tuple `CHANNELS = (...)` of the store's model module."""
    if not path.is_file() or path.stat().st_size > _MAX_SOURCE_BYTES:
        raise MeProfileError(f"{path}: not a readable model module")
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and [getattr(t, "id", None) for t in node.targets] == ["CHANNELS"]
        ):
            value = node.value
            if isinstance(value, (ast.Tuple, ast.List)) and all(
                isinstance(e, ast.Constant) and isinstance(e.value, str) for e in value.elts
            ):
                names = [e.value for e in value.elts]
                if names and len(set(names)) == len(names) and all(
                    re.fullmatch(r"[a-z][a-z_]{0,31}", n) for n in names
                ):
                    return names
            break
    raise MeProfileError(f"{path}: no literal CHANNELS tuple of channel names")


def generate(source: Path, *, image: str, commit: str) -> dict:
    """The variable list of both services from a papaia-me checkout at `commit`."""
    if not PINNED_IMAGE_RE.fullmatch(image):
        raise MeProfileError(f"image {image!r} is not pinned by digest (name:tag@sha256:...)")
    if not _COMMIT_RE.fullmatch(commit):
        raise MeProfileError("commit must be a full 40-character hash")
    services = {}
    for service, rel in SOURCES.items():
        reads, groups = _reads(source / rel)
        handed = HANDED_OVER[service]
        apart = {name for names in handed.values() for name in names}
        services[service] = {
            "reads": [name for name in reads if name not in apart],
            "one_of": groups,
            "runtime": list(RUNTIME_READS),
            "with_profiles": {profile: list(names) for profile, names in handed.items()},
        }
    services["prefs"]["channels"] = _channels(source / CHANNELS_SOURCE)
    return {
        "format": FORMAT,
        "image": image,
        "source": {"repository": "papaia-me", "commit": commit},
        "services": services,
    }


# ── check ────────────────────────────────────────────────────────────────────


def expected_names(listed: dict, present: set[str]) -> set[str]:
    """The names a service's `environment:` must hold: the listed and runtime names, and
    of each alias group the one name `present` sets (the first one when it sets none, so
    a missing group is reported under that name)."""
    required = set(listed.get("reads", [])) | set(listed.get("runtime", []))
    for group in listed.get("one_of", []):
        if required.intersection(group):
            continue
        chosen = [name for name in group if name in present]
        required.add(chosen[0] if len(chosen) == 1 else group[0])
    return required


def interpolated(compose_path: Path) -> set[str]:
    """Every variable a compose file takes from the interpolation scope: `${NAME}` outside
    comments, and the source of each `secrets.<name>.environment`."""
    text = compose_path.read_text(encoding="utf-8")
    lines = (line for line in text.splitlines() if not line.lstrip().startswith("#"))
    names = {match.group(1) for line in lines for match in _INTERPOLATION_RE.finditer(line)}
    secrets = (yaml.safe_load(text) or {}).get("secrets") or {}
    names.update(
        spec["environment"]
        for spec in secrets.values()
        if isinstance(spec, dict) and isinstance(spec.get("environment"), str)
    )
    return names


def _load_list(path: Path) -> dict:
    try:
        listed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MeProfileError(f"{path}: not readable: {exc}") from exc
    if not isinstance(listed, dict) or listed.get("format") != FORMAT:
        raise MeProfileError(f"{path}: format is not {FORMAT}")
    services = listed.get("services")
    if not isinstance(services, dict) or set(services) != set(SERVICES):
        raise MeProfileError(f"{path}: services must be exactly {', '.join(SERVICES)}")
    return listed


def _service_problems(name: str, service: dict, listed: dict) -> list[str]:
    problems = []
    environment = service.get("environment") or {}
    if not isinstance(environment, dict):
        return [f"{name}: environment must be a mapping"]
    if "env_file" in service:
        problems.append(f"{name}: env_file is not allowed; values come through environment")
    handed = {
        v: profile for profile, names in (listed.get("with_profiles") or {}).items() for v in names
    }
    wanted = {profile: list(names) for profile, names in HANDED_OVER.get(name, {}).items()}
    if (listed.get("with_profiles") or {}) != wanted:
        problems.append(f"{name}: with_profiles must be {json.dumps(wanted, sort_keys=True)}")
    for v in sorted(set(environment) & set(handed)):
        problems.append(f"{name}: {v} is set by the override of the profile {handed[v]} only")
    present = set(environment) - set(handed)
    expected = expected_names(listed, present)
    problems += [
        f"{name}: {v} is read by the service but missing" for v in sorted(expected - present)
    ]
    groups = {v: group for group in listed.get("one_of", []) for v in group}
    for v in sorted(present - expected):
        if v in groups:
            problems.append(f"{name}: {v} is a second name of {', '.join(groups[v])}; set one")
        else:
            problems.append(f"{name}: {v} is not read by the service")
    return problems


def check(repo_root: Path) -> list[str]:
    """Every difference between the profile and the variable list, one line each."""
    compose_path = repo_root / COMPOSE_REL
    try:
        doc = yaml.safe_load(compose_path.read_text(encoding="utf-8")) or {}
        listed = _load_list(repo_root / ENV_LIST_REL)
    except (OSError, yaml.YAMLError, MeProfileError) as exc:
        return [str(exc)]
    services = doc.get("services") or {}
    problems: list[str] = []
    if set(services) != {*SERVICES, DATABASE}:
        wanted = ", ".join((*SERVICES, DATABASE))
        problems.append(f"{COMPOSE_REL}: services must be exactly {wanted}")
    for name, service in services.items():
        service = service or {}
        if service.get("profiles") != [PROFILE]:
            problems.append(f"{name}: profiles must be [{PROFILE}]")
        if service.get("ports") or service.get("network_mode") == "host":
            problems.append(f"{name}: publishes a host port; only the edge proxy does")
        image = str(service.get("image", ""))
        if not PINNED_IMAGE_RE.fullmatch(image):
            problems.append(f"{name}: image {image!r} is not pinned by digest")
        elif name in SERVICES and image != listed.get("image"):
            problems.append(f"{name}: image {image} is not the listed image {listed.get('image')}")
    for name in SERVICES:
        if name in services:
            problems += _service_problems(name, services[name] or {}, listed["services"][name])

    root = set(common.parse_env_file(repo_root / ROOT_ENV_EXAMPLE_REL))
    example_values = common.parse_env_file(repo_root / ENV_EXAMPLE_REL)
    example = set(example_values)
    prefs_env = (services.get("prefs") or {}).get("environment") or {}
    problems += _channel_problems(listed["services"]["prefs"], prefs_env, example_values)
    own = (interpolated(compose_path) - root) | set(FILE_SECRETS)
    problems += [
        f"{ENV_EXAMPLE_REL}: {v} is interpolated but not documented" for v in sorted(own - example)
    ]
    problems += [
        f"{ENV_EXAMPLE_REL}: {v} is not interpolated by the profile" for v in sorted(example - own)
    ]
    return problems


def _compose_default(value: object) -> str | None:
    """The default of `${NAME:-default}` / `${NAME-default}`, or the literal value."""
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}", value)
    if match:
        return match.group(1)
    return None if "${" in value else value


def _channel_problems(listed: dict, environment: dict, example: dict[str, str]) -> list[str]:
    channels = listed.get("channels")
    if not isinstance(channels, list) or not channels:
        return [f"{ENV_LIST_REL}: prefs has no channels; generate the list again"]
    problems = []
    for name, is_list in CHANNEL_SETTINGS.items():
        for where, raw in (
            ("prefs", _compose_default(environment.get(name))),
            (str(ENV_EXAMPLE_REL), example.get(name)),
        ):
            if raw is None or (is_list and not raw.strip()):
                continue
            values = [v.strip() for v in raw.split(",")] if is_list else [raw.strip()]
            unknown = [v for v in values if v not in channels]
            if unknown:
                problems.append(
                    f"{where}: {name} names {', '.join(unknown)}, not a channel of the store "
                    f"({', '.join(channels)})"
                )
            twice = sorted({v for v in values if values.count(v) > 1})
            if twice:
                problems.append(f"{where}: {name} names {', '.join(twice)} more than once")
    return problems


# ── the mail settings of prefs ───────────────────────────────────────────────


def _sender(relay: dict[str, str]) -> str:
    address = relay.get(smtp.KEY_FROM, "").strip()
    domains = {
        d.strip().lower() for d in re.split(r"[\s,]+", relay.get(smtp.KEY_SENDER_DOMAINS, ""))
    } - {""}
    try:
        address = smtp.validate_address(address)
    except smtp.SmtpConfigError:
        raise MeProfileError(
            f"PREFS_MAIL_FROM: the relay's sender address ({smtp.KEY_FROM} in "
            f"{smtp.MODULE_DIR}/.env) is not a plain mail address; run 'papaia-ctl setup "
            "--smtp-from=<address>'"
        ) from None
    if address.rsplit("@", 1)[1].lower() not in domains:
        raise MeProfileError(
            f"PREFS_MAIL_FROM: {address} is not in the relay's sender domains "
            f"({smtp.KEY_SENDER_DOMAINS}: {', '.join(sorted(domains)) or 'none'}); the relay "
            "would refuse the mail. Run 'papaia-ctl setup --smtp-from=<address>' again"
        )
    return address


def _installation(name: str) -> str:
    if not (
        name.strip()
        and len(name) <= MAX_INSTALLATION_NAME
        and name.isprintable()
        and not _ENV_UNSAFE.intersection(name)
    ):
        raise MeProfileError(
            f"PREFS_INSTALLATION_NAME: the name of the installation must be one line of 1 to "
            f"{MAX_INSTALLATION_NAME} characters without # $ quotes or backslash; change "
            "`name` in overlay/platform/branding.yaml"
        )
    # Stored trimmed: the env file reads values back trimmed (a start that compared the raw
    # name would rewrite the file every time), and the relay trims the name it sends under.
    return name.strip()


def _notifications_url(public_url: str) -> str:
    """The https link to Me's page "Benachrichtigungen", or "" while Mein Bereich has no
    https address (plain http behind no proxy, or none at all). Mein Bereich is a mandatory
    component, so that is no reason to stop: prefs (papaia-me 0.2.0 on) then starts with
    the mail channel off for the reason `no_address`, and nobody can choose it. An https
    address that is no plain link raises MeProfileError."""
    base = public_url.strip().rstrip("/")
    if urlsplit(base).scheme != "https":
        return ""
    url = base + NOTIFICATIONS_PATH
    parts = urlsplit(url)
    if (
        not parts.hostname
        or parts.query
        or parts.fragment
        or not url.isprintable()
        or any(ch.isspace() for ch in url)
        or _ENV_UNSAFE.intersection(url)
    ):
        raise MeProfileError(
            f"PREFS_NOTIFICATIONS_URL: the link to the page \"Benachrichtigungen\" is no plain "
            f"https link: ME_PUBLIC_URL is {public_url.strip()!r}; set it to "
            "https://<host>[:port] with 'papaia-ctl setup'"
        )
    return url


def account_url(value: str) -> str:
    """ME_ACCOUNT_URL as `setup --me-account-url` stores it: "" (Mein Bereich links
    `<issuer>/account`, the account console of a Keycloak realm) or a plain https link."""
    url = value.strip()
    if not url:
        return ""
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.fragment
        or not url.isprintable()
        or any(ch.isspace() for ch in url)
        or _ENV_UNSAFE.intersection(url)
    ):
        raise MeProfileError(
            f"ME_ACCOUNT_URL: the account page of the sign-in service must be a plain https "
            f"link without # $ quotes or backslash, not {url!r}"
        )
    return url


def account_url_warning(root: dict[str, str], me: dict[str, str]) -> str | None:
    """Why the account link of Mein Bereich leads nowhere, or None. With an external
    identity provider and no ME_ACCOUNT_URL, Mein Bereich links `<issuer>/account`, which
    only a Keycloak realm serves."""
    if root.get("AUTH_PROVIDER", "internal_keycloak") != "external_oidc":
        return None
    if me.get("ME_ACCOUNT_URL", "").strip():
        return None
    issuer = root.get("OIDC_ISSUER", "").strip().rstrip("/")
    if "/realms/" in urlsplit(issuer).path:
        return None
    return (
        f"Mein Bereich links the account page {issuer or '<issuer>'}/account, which only a "
        "Keycloak realm serves; name the account page of the identity provider with "
        "'papaia-ctl setup --me-account-url=https://...'"
    )


def mail_env(
    *, profiles: set[str], public_url: str, relay: dict[str, str], installation_name: str
) -> dict[str, str]:
    """The settings of prefs for the test message by mail (MAIL_DERIVED).

    With the profiles `me` and `smtp` on: the relay's name, its sender address (which must
    lie in the relay's sender domains), the name of the installation (the one the relay
    writes into From) and the https link to Me's page "Benachrichtigungen" (empty while
    Mein Bereich has no https address: the mail channel is then off for the reason
    `no_address`). Otherwise all empty: without a host, prefs answers the mail test with
    "unavailable". A value prefs would refuse raises MeProfileError naming the variable,
    so the start stops before `up` instead of prefs restarting in a loop."""
    if not {PROFILE, smtp.PROFILE} <= profiles:
        return dict.fromkeys(MAIL_DERIVED, "")
    return {
        "PREFS_SMTP_HOST": smtp.RELAY_HOST,
        "PREFS_MAIL_FROM": _sender(relay),
        "PREFS_INSTALLATION_NAME": _installation(installation_name),
        "PREFS_NOTIFICATIONS_URL": _notifications_url(public_url),
    }


# ── command line ─────────────────────────────────────────────────────────────


def _commit_of(source: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(source), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise MeProfileError(f"{source}: not a git checkout")
    return result.stdout.strip()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lib.me_profile")
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate", help="write src/infra/me/service-env.json")
    gen.add_argument("--source", type=Path, required=True, help="papaia-me checkout")
    gen.add_argument("--image", required=True, help="name:tag@sha256:<digest> of that source")
    gen.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    chk = sub.add_parser("check", help="compare the profile with the list")
    chk.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args(argv)

    if args.command == "generate":
        try:
            listed = generate(args.source, image=args.image, commit=_commit_of(args.source))
        except MeProfileError as exc:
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
