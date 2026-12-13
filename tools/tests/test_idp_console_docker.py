"""The window block of the admin console in the bundled proxy's own image (ADR 0038).

`lib/idp_console.admin_block` puts an `access_by_lua_block` into the advanced configuration of
the identity provider's proxy host. This test loads it, at server level as NPM places the
advanced field, into the OpenResty of the pinned Nginx Proxy Manager image, behind a
`location /` that answers every request, and checks:

- the configuration is accepted (`nginx -t`);
- while the window runs, `/admin` and every path below it are forwarded, also when spelled
  with a dot segment or a percent-encoded letter;
- once the end time has passed, the same paths answer 403 without a reload or any other
  step, while `/adminx` and the realm paths are still forwarded.

Needs Docker; skipped without it. Runs one container without a network; the container's
name starts with the project of PAPAIA_IDP_CONSOLE_TEST_PROJECT (see live_names.py).
"""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path

import live_names
import pytest
import yaml

from lib import idp_console

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "src" / "infra" / "nginx" / "docker-compose.yml"
PROJECT = live_names.project("idp-console-test", "PAPAIA_IDP_CONSOLE_TEST_PROJECT")
# Seconds the window stays open after the block is written: enough for the container to
# start and answer the first round, short enough to wait for its end.
OPEN_SECONDS = 25

ADMIN_PATHS = ("/admin", "/admin/", "/admin/master/console/", "/x/../admin/", "/%61dmin/")
OTHER_PATHS = ("/adminx", "/realms/papaia/", "/")


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


pytestmark = pytest.mark.skipif(not _docker_available(), reason="Docker is not available")


def _npm_image() -> str:
    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    return compose["services"]["nginx-proxy-manager"]["image"]


_CONF = """user root;
worker_processes 1;
error_log /tmp/idp/error.log warn;
pid /tmp/idp/nginx.pid;
events {}
http {
    access_log off;
    server {
        listen 18080;
%s
        location / {
            content_by_lua_block { ngx.say("forwarded ", ngx.var.uri) }
        }
    }
}
"""

# Starts OpenResty with the configuration, asks every path once while the window runs,
# waits for its end (the container's own clock) and asks again. One line per answer:
# "<round> <path> <status>".
_SCRIPT = """set -eu
mkdir -p /tmp/idp /var/log/nginx /var/cache/nginx
cp /conf/nginx.conf /tmp/idp/nginx.conf
nginx -t -p /tmp/idp -c /tmp/idp/nginx.conf 2>&1 | sed 's/^/config /'
nginx -p /tmp/idp -c /tmp/idp/nginx.conf
sleep 1
ask() {
    for p in $PATHS; do
        code=$(curl -s --path-as-is -o /dev/null -w '%{http_code}' "http://127.0.0.1:18080$p" \
            || echo ERR)
        echo "$1 $p $code"
    done
}
ask open
echo "open-ended-at $(date +%s) $UNTIL"
while [ "$(date +%s)" -lt "$UNTIL" ]; do sleep 1; done
sleep 1
ask closed
nginx -p /tmp/idp -c /tmp/idp/nginx.conf -s stop
"""


def test_the_window_forwards_admin_until_its_end_and_refuses_it_afterwards(tmp_path):
    until = int(time.time()) + OPEN_SECONDS
    block = "\n".join(
        "        " + line if line else line
        for line in idp_console.admin_block(until).splitlines()
    )
    conf_dir = tmp_path / "conf"
    conf_dir.mkdir()
    (conf_dir / "nginx.conf").write_text(_CONF % block, encoding="utf-8")
    paths = " ".join((*ADMIN_PATHS, *OTHER_PATHS))
    result = subprocess.run(
        [
            "docker", "run", "--rm", "--name", f"{PROJECT}-openresty", "--network", "none",
            "--entrypoint", "sh", "-e", f"UNTIL={until}", "-e", f"PATHS={paths}",
            "-v", f"{conf_dir}:/conf:ro", _npm_image(), "-c", _SCRIPT,
        ],
        capture_output=True, text=True, timeout=300, check=False,
    )  # fmt: skip
    assert result.returncode == 0, result.stdout + result.stderr
    lines = result.stdout.splitlines()
    assert any("syntax is ok" in line for line in lines if line.startswith("config")), lines

    answers = {
        (parts[0], parts[1]): parts[2]
        for parts in (line.split() for line in lines)
        if len(parts) == 3 and parts[0] in ("open", "closed")
    }
    [ended] = [line.split() for line in lines if line.startswith("open-ended-at")]
    # The first round must have been asked before the end, or it proves nothing.
    assert int(ended[1]) < until, f"the container started too late: {ended}"

    for path in ADMIN_PATHS:
        assert answers[("open", path)] == "200", (path, lines)
        assert answers[("closed", path)] == "403", (path, lines)
    for path in OTHER_PATHS:
        assert answers[("open", path)] == "200", (path, lines)
        assert answers[("closed", path)] == "200", (path, lines)
