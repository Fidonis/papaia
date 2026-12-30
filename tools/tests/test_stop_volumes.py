"""`papaia-ctl stop --clean-up --volumes --profiles=...`: deleting the data of an optional module.

Docker is replaced by a function that logs its calls, so what is checked is exactly which
`docker compose` command runs and which requests are refused before any runs. `down --volumes`
removes the containers' anonymous volumes with them (a Redis or Postgres image declares one),
which is why it has to be the same call that removes the containers.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from lib import modules

TOOLS = Path(__file__).resolve().parents[1]
LIFECYCLE = TOOLS / "lib" / "sh" / "lifecycle.sh"
CTL = TOOLS / "papaia-ctl"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not available")

_HARNESS = """
set -euo pipefail
DEFAULT_CONFIG_DIR="@DEFAULT@"
REPO_ROOT="@REPO@"
COMPOSE_FILE="@REPO@/src/docker-compose.yml"
error() { echo "ERROR: $*" >&2; }
info() { :; }
success() { echo "OK $*"; }
warn() { :; }
usage() { echo USAGE; }
# The native LocalAI hook of `stop` is covered by test_ctl_localai_launchd.py.
py_cli() { :; }
_addon_compose_all() { echo "addons $*" >> "@LOG@"; }
docker() {
    echo "docker COMPOSE_PROFILES=${COMPOSE_PROFILES:-} $*" >> "@LOG@"
    case " $* " in *" config "*) echo "service" ;; esac
}
source "@LIFECYCLE@"
"""


def _stop(tmp_path: Path, *args: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    assert BASH is not None
    log = tmp_path / "docker.log"
    log.write_text("", encoding="utf-8")
    harness = (
        _HARNESS.replace("@DEFAULT@", (tmp_path / "config").as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@LOG@", log.as_posix())
        .replace("@LIFECYCLE@", LIFECYCLE.as_posix())
    )
    quoted = " ".join(f"'{a}'" for a in args)
    done = subprocess.run(
        [BASH, "-c", f"{harness}\ncmd_stop {quoted}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    calls = log.read_text(encoding="utf-8").splitlines()
    # What there is to delete is looked up before and after (test_purge_volumes.py).
    return done, [c for c in calls if " config --services" not in c and " volume ls " not in c]


def test_the_deletable_profiles_are_the_profiles_of_the_optional_modules() -> None:
    """`module-purge --data` follows a `stop --volumes` of the module's profile (the manager's
    Modules tab runs both), so a module whose profile is missing here cannot have its data
    deleted at all. A mandatory component (Mein Bereich) is always on: its data stays."""
    line = next(
        ln
        for ln in LIFECYCLE.read_text(encoding="utf-8").splitlines()
        if ln.startswith("_VOLUME_DELETE_PROFILES=")
    )
    shell = set(line.split("=", 1)[1].strip('"').split())
    # Web search brings two profiles of its own with it (docs/web-search.md).
    derived = {"web-search-mcp", "librechat-websearch"}
    assert shell == derived | {m.profile for m in modules.MODULES.values() if not m.mandatory}


@pytest.mark.parametrize(
    "profile",
    ["localai", "rag", "smtp", "voice", "knowledge-map", "connect"],
)
def test_volumes_are_deleted_with_the_containers_of_exactly_the_named_profile(
    tmp_path: Path, profile: str
) -> None:
    done, calls = _stop(tmp_path, "--clean-up", "--volumes", f"--profiles={profile}")

    assert done.returncode == 0, done.stderr
    assert len(calls) == 1
    assert calls[0].startswith(f"docker COMPOSE_PROFILES={profile} compose -f ")
    assert calls[0].endswith(" down --volumes")


@pytest.mark.parametrize("profile", ["web-search", "librechat-websearch"])
def test_deleting_web_search_takes_every_profile_of_it(tmp_path: Path, profile: str) -> None:
    done, calls = _stop(tmp_path, "--clean-up", "--volumes", f"--profiles={profile}")

    assert done.returncode == 0, done.stderr
    named = calls[0].split()[1].removeprefix("COMPOSE_PROFILES=").split(",")
    assert sorted(named) == ["librechat-websearch", "web-search", "web-search-mcp"]
    assert calls[0].endswith(" down --volumes")


def test_without_volumes_the_data_is_kept(tmp_path: Path) -> None:
    done, calls = _stop(tmp_path, "--clean-up", "--profiles=rag")

    assert done.returncode == 0, done.stderr
    assert calls[0].startswith("docker COMPOSE_PROFILES=rag compose")
    assert calls[0].endswith(" down")
    assert "--volumes" not in calls[0]


def test_several_optional_profiles_may_be_named_together(tmp_path: Path) -> None:
    done, calls = _stop(tmp_path, "--clean-up", "--volumes", "--profiles=localai,rag")

    assert done.returncode == 0, done.stderr
    assert calls[0].startswith("docker COMPOSE_PROFILES=localai,rag compose")


@pytest.mark.parametrize(
    "args",
    [
        ("--volumes",),
        ("--volumes", "--profiles=rag"),
        ("--clean-up", "--volumes"),
        ("--clean-up", "--volumes", "--profiles="),
    ],
)
def test_volumes_without_clean_up_and_profiles_is_refused_before_docker_runs(
    tmp_path: Path, args: tuple[str, ...]
) -> None:
    done, calls = _stop(tmp_path, *args)

    assert done.returncode == 2
    assert "--volumes needs --clean-up and --profiles" in done.stderr
    assert calls == []


@pytest.mark.parametrize(
    "profiles",
    [
        "manager", "keycloak", "nginx", "oauth2-proxy", "rag,keycloak", "litellm,keycloak",
        "me", "rag,me", "x",
    ],
)  # fmt: skip
def test_only_the_optional_modules_may_have_their_volumes_deleted(
    tmp_path: Path, profiles: str
) -> None:
    done, calls = _stop(tmp_path, "--clean-up", "--volumes", f"--profiles={profiles}")

    assert done.returncode == 2
    assert "limited to the optional modules" in done.stderr
    assert calls == []


def test_the_profiles_are_resolved_before_anything_is_deleted(tmp_path: Path) -> None:
    done, _ = _stop(tmp_path, "--clean-up", "--volumes", "--profiles=rag")

    log = (tmp_path / "docker.log").read_text(encoding="utf-8").splitlines()
    assert " config --services" in log[0]
    assert done.returncode == 0


def test_the_header_and_the_dispatcher_know_the_flag() -> None:
    header = CTL.read_text(encoding="utf-8")
    assert "[--clean-up [--volumes]]" in header
    assert "--volumes) volumes=1" in LIFECYCLE.read_text(encoding="utf-8")
