"""An add-on whose compose files do not load must not take the core stack down with it.

`docker compose stop|down|ps` act on what exists. When the add-on's files do not load -- its
`.env` is missing, so a `${VAR:?}` of its compose file is unset -- Compose falls back to a
project named by COMPOSE_PROJECT_NAME alone, which it copies from the `--env-file` files when
the environment does not set it, and `-p` is not used (cmd/compose/compose.go, projectOrName
and setEnvWithDotEnv). The root `.env` passed to every add-on call names the core stack, so
`addon uninstall --purge-data` would remove every container, network and volume of the core.

`docker` is replaced by a function that follows that rule: it notes which project a call
acts on. What is checked is that no call of an add-on acts on the core's project.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
ADDON_SH = TOOLS / "lib" / "sh" / "addon.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not available")

_HARNESS = """
set -euo pipefail
CONFIG_DIR="@CONFIG@"
REPO_ROOT="@REPO@"
info() { :; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
py_cli() { [ "$1" = addon-project ] && { @PROJECT@; }; return 0; }
_topology_mode() { echo single; }
# Compose's choice of project, reduced to what matters here. The add-on's compose file
# needs ADDON_SECRET (`${ADDON_SECRET:?}`): it loads only when an env file or the
# environment sets it.
docker() {
    [ "$1" = compose ] || return 0
    shift
    local project="" files=0 verb="" f value loads=0 name
    local -a env_files=()
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -p) project="$2"; shift 2 ;;
            -f) files=1; shift 2 ;;
            --env-file) env_files+=("$2"); shift 2 ;;
            *) verb="$1"; shift; break ;;
        esac
    done
    [ -n "${ADDON_SECRET:-}" ] && loads=1
    for f in ${env_files[@]+"${env_files[@]}"}; do
        grep -q '^ADDON_SECRET=.' "$f" && loads=1
    done
    if [ "$verb" = config ]; then
        echo "config loads=$loads" >> "@LOG@"
        [ "$loads" = 1 ]
        return
    fi
    name="$project"
    if [ "$files" = 1 ] && [ "$loads" = 0 ]; then
        # setEnvWithDotEnv: COMPOSE_* of the env files, unless the environment has it.
        if [ -n "${COMPOSE_PROJECT_NAME+x}" ]; then
            name="$COMPOSE_PROJECT_NAME"
        else
            name=""
            for f in ${env_files[@]+"${env_files[@]}"}; do
                value="$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' "$f" | tail -n 1)"
                [ -n "$value" ] && name="$value"
            done
        fi
        [ -n "$name" ] || { echo "load error" >&2; return 1; }
    fi
    echo "$verb acts on $name${*:+ $*}" >> "@LOG@"
    # The core is up; the add-on was never started.
    [ "$verb" = ps ] && [ "$name" = papaia ] && echo core-container-id
    return 0
}
source "@ADDON@"
@EXPORT@
"""


def _run(
    tmp_path: Path, body: str, *, project: str = "echo n8n", export: str = ""
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    assert BASH is not None
    log = tmp_path / "docker.log"
    log.write_text("", encoding="utf-8")
    harness = (
        _HARNESS.replace("@CONFIG@", (tmp_path / "config").as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@LOG@", log.as_posix())
        .replace("@ADDON@", ADDON_SH.as_posix())
        .replace("@PROJECT@", project)
        .replace("@EXPORT@", export)
    )
    done = subprocess.run(
        [BASH, "-c", f"{harness}\n{body}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return done, log.read_text(encoding="utf-8").splitlines()


def _addon(tmp_path: Path, *, env: bool) -> Path:
    path = tmp_path / "addons" / "n8n"
    path.mkdir(parents=True)
    (path / "docker-compose.yml").write_text(
        "services:\n  app:\n    image: x\n    environment:\n      S: ${ADDON_SECRET:?}\n",
        encoding="utf-8",
    )
    if env:
        (path / ".env").write_text("ADDON_SECRET=s3cret\n", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / ".env").write_text(
        "COMPOSE_PROJECT_NAME=papaia\nPAPAIA_PROJECT=papaia\n", encoding="utf-8"
    )
    return path


@pytest.mark.parametrize("extra", ["stop", "down", "down -v", "ps -q"])
@pytest.mark.parametrize(
    "export", ["", "export COMPOSE_PROJECT_NAME=papaia"], ids=["root-env", "exported"]
)
def test_files_that_do_not_load_never_reach_the_core(
    tmp_path: Path, extra: str, export: str
) -> None:
    addon = _addon(tmp_path, env=False)
    verb, *args = extra.split()

    done, calls = _run(
        tmp_path, f"_addon_compose {verb} n8n '{addon.as_posix()}' {' '.join(args)}",
        export=export,
    )

    assert done.returncode == 0, done.stderr
    assert [c for c in calls if " acts on " in c] == [" ".join([verb, "acts on n8n", *args])]
    assert not any(" acts on papaia" in c for c in calls), calls
    assert "do not load" in done.stderr


def test_uninstall_with_purge_data_of_an_addon_never_started_keeps_the_core(
    tmp_path: Path,
) -> None:
    """An add-on installed but never started has no .env; --purge-data adds -v."""
    addon = _addon(tmp_path, env=False)

    done, calls = _run(tmp_path, f"_addon_compose down n8n '{addon.as_posix()}' -v")

    assert done.returncode == 0, done.stderr
    assert "down acts on n8n -v" in calls, calls
    assert not any(" acts on papaia" in c for c in calls), calls


def test_a_broken_addon_does_not_count_as_running_because_the_core_runs(
    tmp_path: Path,
) -> None:
    addon = _addon(tmp_path, env=False)

    done, calls = _run(
        tmp_path, f"_addon_running n8n '{addon.as_posix()}' && echo RUNNING || echo STOPPED"
    )

    assert done.stdout.strip().splitlines()[-1] == "STOPPED", (done.stdout, calls)


def test_files_that_load_are_used_as_before(tmp_path: Path) -> None:
    addon = _addon(tmp_path, env=True)

    done, calls = _run(tmp_path, f"_addon_compose down n8n '{addon.as_posix()}' -v")

    assert done.returncode == 0, done.stderr
    assert calls == ["config loads=1", "down acts on n8n -v"]
    assert "do not load" not in done.stderr


def test_an_addon_under_the_core_project_is_refused(tmp_path: Path) -> None:
    addon = _addon(tmp_path, env=True)

    done, calls = _run(
        tmp_path, f"_addon_compose down n8n '{addon.as_posix()}' -v", project="echo papaia"
    )

    assert done.returncode == 1
    assert calls == []
    assert "is the core's" in done.stderr


def test_the_core_project_defaults_to_papaia(tmp_path: Path) -> None:
    addon = _addon(tmp_path, env=True)
    (tmp_path / "src" / ".env").write_text("PAPAIA_PROJECT=papaia\n", encoding="utf-8")

    done, calls = _run(
        tmp_path, f"_addon_compose stop n8n '{addon.as_posix()}'", project="echo papaia"
    )

    assert done.returncode == 1
    assert calls == []
