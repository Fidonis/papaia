"""A short, recorded window in which the edge serves Keycloak's admin console (ADR 0038).

Behind the bundled proxy the identity provider's host answers every path below `/admin`
with 403 (BE-06, `IDP_ADMIN_BLOCK` in lib/npm_provision.py). `papaia-ctl keycloak-console
open` lifts that for one window with an end time:

- The window is the file `infra/keycloak/console-window.json` in the configuration
  directory: its end, its start, the person, the reason and a correlation id.
- lib/npm_provision.py writes the host's advanced configuration from it: the 403 block
  without a window, otherwise a block that the proxy checks against the end time on every
  request (OpenResty's `ngx_lua`). The window therefore ends at its end time even when
  nothing runs, papaia-manager included.
- `start` and `npm-provision` keep a running window. They remove an expired one, an
  unreadable one and one the installation no longer allows (`effective_until`).
- Windows are off until the operator sets `KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES` in the root
  `.env` (1 to 120). They are refused under a security profile that forbids them
  (`kritis`, lib/security_profile.py), with another identity provider or proxy than the
  bundled ones and on a distributed installation.
- Each open, close, refusal and removal is one `papaia.audit/1` row (event
  `idp_console_window`) in the host's audit journal `audit/papaia-ctl.jsonl`.

The window opens a door, not an account: signing in to the console stays with Keycloak.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from . import common, images, security_profile, topology

MAX_KEY = "KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES"
UPPER_BOUND = 120
WINDOW_FILE = Path("infra") / "keycloak" / "console-window.json"
EVENT = "idp_console_window"
OPERATION = "keycloak-console"
REASON_MAX = 200

# Exit codes of `papaia-ctl keycloak-console`: refused by the installation's rules or the
# arguments, and the proxy that could not be corrected.
REFUSED = 2
FAILED = 1

_PERSON_RE = re.compile(r"\A[A-Za-z0-9._@:+-]{1,128}\Z")
_MARK_OPEN = "# >>> papaia: Keycloak admin console window (managed by papaia-ctl, do not edit)"
_MARK_CLOSE = "# <<< papaia"


class ConsoleError(Exception):
    """A request the command refuses; the text says why."""


@dataclass(frozen=True)
class Window:
    until: int
    opened: int
    by: str
    reason: str
    correlation_id: str

    def as_status(self) -> dict:
        return {
            "until": _stamp(self.until),
            "opened": _stamp(self.opened),
            "by": self.by,
            "reason": self.reason,
            "correlation_id": self.correlation_id,
        }


def _stamp(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


# ── the block the proxy enforces ─────────────────────────────────────────────


def admin_block(until: int) -> str:
    """The advanced configuration that replaces the 403 block during a window: the proxy
    forwards `/admin` like every other path until `until` (seconds since the epoch) and
    answers 403 from then on, without anyone correcting the host. The check runs in the
    access phase of every location of the host, on the decoded and normalised URI, the
    one the 403 block's `location` matches."""
    if isinstance(until, bool) or not isinstance(until, int) or until <= 0:
        raise ValueError("the end of a window is a positive number of seconds")
    admin = 'ngx.re.find(ngx.var.uri, [[^/admin(/|$)]], "jo")'
    return (
        f"{_MARK_OPEN}\n"
        f"# The window ends at {_stamp(until)}.\n"
        "access_by_lua_block {\n"
        f"    if ngx.time() >= {until} and {admin} then\n"
        "        return ngx.exit(403)\n"
        "    end\n"
        "}\n"
        f"{_MARK_CLOSE}\n"
    )


# ── the installation's rules ─────────────────────────────────────────────────


def max_minutes(root: dict[str, str]) -> int:
    """`KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES` of the root `.env`: 0 (no windows, the default)
    up to UPPER_BOUND. ConsoleError for anything else."""
    raw = str(root.get(MAX_KEY) or "").strip().strip("'\"")
    if not raw:
        return 0
    if not raw.isdigit() or int(raw) > UPPER_BOUND:
        raise ConsoleError(f"{MAX_KEY}={raw!r}: a whole number of minutes from 0 to {UPPER_BOUND}")
    return int(raw)


def refusal(root: dict[str, str], config_dir: Path) -> str | None:
    """Why this installation has no windows, or None when it allows them."""
    if (root.get("AUTH_PROVIDER") or "internal_keycloak") != "internal_keycloak":
        return "the identity provider is not the bundled Keycloak"
    provider = root.get("REVERSE_PROXY_PROVIDER") or "internal_nginx"
    if provider == "no_proxy":
        return "with direct port access the edge does not refuse /admin"
    if provider != "internal_nginx":
        return "another proxy than the bundled one serves the edge; it must not route /admin"
    profiles = common.cluster_profiles(root)
    if "keycloak" not in profiles or "nginx" not in profiles:
        return "Keycloak and the bundled proxy are not both part of the installation"
    try:
        profile = security_profile.load(root)
    except security_profile.ProfileError as exc:
        return str(exc)
    if not profile.idp_console_window:
        return f"the security profile {profile.name} refuses the window"
    if topology.is_distributed(config_dir):
        return "not available in a distributed installation yet"
    try:
        allowed = max_minutes(root)
    except ConsoleError as exc:
        return str(exc)
    if allowed == 0:
        return f"windows are off ({MAX_KEY} is 0)"
    return None


# ── the window file ──────────────────────────────────────────────────────────


def window_path(config_dir: Path) -> Path:
    return Path(config_dir) / WINDOW_FILE


def read_window(config_dir: Path) -> Window | None:
    """The recorded window; None without one. ValueError for a file that is not one."""
    path = window_path(config_dir)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError("not an object")
    until, opened = doc.get("until"), doc.get("opened")
    by, reason, correlation = doc.get("by"), doc.get("reason"), doc.get("correlation_id")
    for number in (until, opened):
        if isinstance(number, bool) or not isinstance(number, int) or number <= 0:
            raise ValueError("until and opened are seconds since the epoch")
    if not (isinstance(by, str) and _PERSON_RE.match(by)):
        raise ValueError("by is not a person")
    if not isinstance(reason, str) or not reason:
        raise ValueError("reason is missing")
    if not isinstance(correlation, str):
        raise ValueError("correlation_id is missing")
    return Window(until, opened, by, reason, images.correlation_id(correlation))


def _write_window(config_dir: Path, window: Window) -> None:
    path = window_path(config_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (json.dumps(asdict(window), indent=2) + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _remove_window(config_dir: Path) -> bool:
    try:
        window_path(config_dir).unlink()
    except FileNotFoundError:
        return False
    return True


# ── audit ────────────────────────────────────────────────────────────────────


def audit_row(
    action: str,
    *,
    by: str | None,
    result: str = "allowed",
    reason: str | None = None,
    until: int | None = None,
    note: str | None = None,
    correlation: str | None = None,
) -> dict:
    """The `papaia.audit/1` row of one step. `by` is the person who asked; without one the
    step was taken by papaia-ctl itself (an expired window removed by `start`)."""
    now = time.time()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int(now % 1 * 1000):03d}Z"
    detail: dict = {"action": action}
    if by is not None:
        detail["by"] = by
    if reason is not None:
        detail["reason"] = reason
    if until is not None:
        detail["until"] = _stamp(until)
    if note is not None:
        detail["note"] = note
    return {
        "format": "papaia.audit/1",
        "time": stamp,
        "correlation_id": images.correlation_id(correlation),
        "writer": "papaia-ctl",
        "role": "papaia-admin" if by is not None else "operator",
        "sub": by,
        "identity_kind": "host",
        "azp": None,
        "catalog_id": None,
        "operation": f"{OPERATION}.{action}",
        "effect": "configure",
        "result": result,
        "error_code": None if result == "allowed" else "refused",
        "event": EVENT,
        "detail": detail,
    }


def _append(config_dir: Path, row: dict) -> None:
    try:
        images.append_audit(Path(config_dir), row)
    except OSError as exc:
        print(f"WARNING: audit row not written: {exc}", file=sys.stderr, flush=True)


# ── what the proxy is given ──────────────────────────────────────────────────


def effective_until(
    root: dict[str, str], config_dir: Path, *, now: float | None = None
) -> int | None:
    """The end of the window the proxy serves now, or None for the 403 block. Removes, with
    an audit row each, a window that ended, a file that cannot be read and a window the
    installation no longer allows (the maximum set back to 0, another security profile)."""
    current = time.time() if now is None else now
    try:
        window = read_window(config_dir)
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        if _remove_window(config_dir):
            note = f"unreadable window file: {exc}"
            _append(config_dir, audit_row("removed", by=None, note=note))
        return None
    if window is None:
        return None
    why = refusal(root, config_dir)
    if why is not None:
        _remove_window(config_dir)
        _append(config_dir, audit_row(
            "revoked", by=None, until=window.until, note=why, correlation=window.correlation_id,
        ))  # fmt: skip
        return None
    if current >= window.until:
        _remove_window(config_dir)
        _append(config_dir, audit_row(
            "expired", by=None, until=window.until, correlation=window.correlation_id,
        ))  # fmt: skip
        return None
    return window.until


# ── the command ──────────────────────────────────────────────────────────────


def status(root: dict[str, str], config_dir: Path, *, now: float | None = None) -> dict:
    """What `keycloak-console status` prints: whether windows are allowed, the maximum and
    the window, without changing anything."""
    current = time.time() if now is None else now
    why = refusal(root, config_dir)
    try:
        allowed = max_minutes(root)
    except ConsoleError:
        allowed = 0
    doc: dict = {
        "available": why is None,
        "refusal": why,
        "max_minutes": allowed if why is None else 0,
        "open": False,
        "window": None,
    }
    try:
        window = read_window(config_dir)
    except (ValueError, OSError, UnicodeDecodeError):
        doc["note"] = "the window file cannot be read; the next start removes it"
        return doc
    if window is not None:
        doc["window"] = window.as_status()
        doc["open"] = why is None and current < window.until
        if not doc["open"]:
            doc["note"] = "the window has ended or is no longer allowed; the next start removes it"
    return doc


def _person(requested_by: str | None) -> str:
    if requested_by is None:
        return images.confirming_user()
    if not _PERSON_RE.match(requested_by):
        raise ConsoleError("--requested-by: letters, digits and . _ @ : + - only, at most 128")
    return requested_by


def _clean_reason(reason: str | None) -> str:
    text = " ".join((reason or "").split())
    if not text:
        raise ConsoleError("--reason is required: say why the console is opened")
    if len(text) > REASON_MAX:
        raise ConsoleError(f"--reason: at most {REASON_MAX} characters")
    return text


Apply = Callable[[], bool]


def open_window(
    root: dict[str, str],
    config_dir: Path,
    *,
    minutes: int,
    reason: str | None,
    requested_by: str | None,
    apply: Apply,
    now: float | None = None,
) -> Window:
    """Record a window of `minutes` and correct the proxy host with `apply`. An open window
    is replaced: the new end counts from now, with the new reason. ConsoleError for a
    refusal; RuntimeError when the proxy could not be corrected (the file is removed
    again, so no window is recorded that the proxy does not serve)."""
    by = _person(requested_by)
    why = refusal(root, config_dir)
    if why is None:
        allowed = max_minutes(root)
        if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= allowed:
            why = f"--minutes: a whole number from 1 to {allowed}"
    if why is None:
        try:
            text = _clean_reason(reason)
        except ConsoleError as exc:
            why = str(exc)
    if why is not None:
        _append(config_dir, audit_row("open", by=by, result="denied", note=why))
        raise ConsoleError(why)
    start = int(time.time() if now is None else now)
    window = Window(start + minutes * 60, start, by, text, images.correlation_id(None))
    _write_window(config_dir, window)
    if not apply():
        _remove_window(config_dir)
        _append(config_dir, audit_row(
            "open", by=by, result="failed", reason=text, until=window.until,
            note="the proxy host could not be corrected", correlation=window.correlation_id,
        ))  # fmt: skip
        raise RuntimeError("the proxy host could not be corrected; no window is open")
    _append(config_dir, audit_row(
        "open", by=by, reason=text, until=window.until, correlation=window.correlation_id,
    ))  # fmt: skip
    return window


def close_window(
    config_dir: Path, *, requested_by: str | None, apply: Apply
) -> Window | None:
    """End the window now and correct the proxy host; the window that was recorded, if
    any. RuntimeError when the proxy could not be corrected (the file is gone either way,
    so the next start writes the 403 block)."""
    by = _person(requested_by)
    try:
        window = read_window(config_dir)
    except (ValueError, OSError, UnicodeDecodeError):
        window = None
    _remove_window(config_dir)
    correlation = window.correlation_id if window is not None else None
    if not apply():
        _append(config_dir, audit_row(
            "close", by=by, result="failed", note="the proxy host could not be corrected",
            correlation=correlation,
        ))  # fmt: skip
        raise RuntimeError("the proxy host could not be corrected; run 'papaia-ctl npm-provision'")
    _append(config_dir, audit_row(
        "close", by=by, until=window.until if window is not None else None,
        note=None if window is not None else "no window was open", correlation=correlation,
    ))  # fmt: skip
    return window


def main(
    action: str,
    tree: dict[str, dict[str, str]],
    config_dir: Path,
    *,
    minutes: int | None = None,
    reason: str | None = None,
    requested_by: str | None = None,
) -> int:
    """`papaia-ctl keycloak-console open|close|status`."""
    from . import npm_provision

    root = {**tree.get("", {}), **common.parse_env_file(Path(config_dir) / ".env")}

    def apply() -> bool:
        return npm_provision.correct_idp_host(tree, Path(config_dir))

    try:
        if action == "status":
            print(json.dumps(status(root, Path(config_dir)), indent=2))
            return 0
        if action == "open":
            window = open_window(
                root, Path(config_dir), minutes=minutes if minutes is not None else 0,
                reason=reason, requested_by=requested_by, apply=apply,
            )  # fmt: skip
            print(
                f"The admin console is open until {_stamp(window.until)} "
                f"(at the edge under /admin of the Keycloak host).",
                flush=True,
            )
            return 0
        if action == "close":
            window = close_window(Path(config_dir), requested_by=requested_by, apply=apply)
            print(
                "The admin console is closed." if window is not None
                else "No window was open; the admin console stays closed.",
                flush=True,
            )
            return 0
    except ConsoleError as exc:
        print(f"Refused: {exc}", file=sys.stderr, flush=True)
        return REFUSED
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return FAILED
    print(f"ERROR: unknown action {action!r}", file=sys.stderr, flush=True)
    return REFUSED
