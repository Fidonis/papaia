"""The patch for streamed answers whose first part names no role (#1115).

`stream-role.js` is loaded with `--require` before LibreChat's server and changes one line
of the chat's converter as it is loaded. The tests run it with `node` over a stand-in for
that converter; the entrypoint runs with a stand-in for `node` and `npm`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
LIBRECHAT = REPO / "src" / "ai" / "librechat"
PATCH = LIBRECHAT / "patches" / "stream-role.js"
ENTRYPOINT = LIBRECHAT / "patches" / "entrypoint.sh"


def _node_has_hooks() -> bool:
    if shutil.which("node") is None:
        return False
    probe = "process.exit(typeof require('module').registerHooks === 'function' ? 0 : 1)"
    return subprocess.run(["node", "-e", probe], timeout=60).returncode == 0


needs_node = pytest.mark.skipif(
    not _node_has_hooks(), reason="node with module.registerHooks (22.15 or later) is not installed"
)

# The line of the converter as the pinned image has it.
LINE = "const role = delta.role ?? defaultRole;"
CONVERTER = f"""
const convert = ({{ delta, defaultRole }}) => {{
  {LINE}
  return role === undefined ? "none" : role;
}};
"""


def _library(root: Path, source: str = CONVERTER) -> Path:
    """A copy of the library below `root`, in both module formats."""
    folder = root / "node_modules" / "@langchain" / "provider" / "dist" / "converters"
    folder.mkdir(parents=True)
    (folder / "completions.cjs").write_text(source + "exports.convert = convert;\n")
    (folder / "completions.js").write_text(source + "export { convert };\n")
    (folder.parents[1] / "package.json").write_text('{"name": "stand-in", "type": "module"}')
    return folder


def _convert(folder: Path, delta: str, *, patched: bool = True) -> tuple[list[str], str]:
    """What both module formats make of `delta`, and what was written to the log."""
    script = folder.parents[1] / "run.cjs"
    script.write_text(
        "(async () => {\n"
        "  const a = require('./dist/converters/completions.cjs');\n"
        "  const b = await import('./dist/converters/completions.js');\n"
        f"  for (const m of [a, b]) console.log(m.convert({delta}));\n"
        "})();\n"
    )
    command = ["node", *(["--require", str(PATCH)] if patched else []), str(script)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=True)
    return result.stdout.split(), result.stderr


@needs_node
def test_without_the_patch_a_delta_without_a_role_has_none(tmp_path):
    assert _convert(_library(tmp_path), "{ delta: {} }", patched=False)[0] == ["none", "none"]


@needs_node
def test_a_delta_without_a_role_is_the_assistants(tmp_path):
    found, log = _convert(_library(tmp_path), "{ delta: {} }")
    assert found == ["assistant", "assistant"]
    assert "[stream-role]" not in log


@needs_node
@pytest.mark.parametrize(
    ("delta", "role"),
    [
        ("{ delta: { role: 'tool' } }", "tool"),
        ("{ delta: {}, defaultRole: 'user' }", "user"),
        ("{ delta: { role: 'tool' }, defaultRole: 'user' }", "tool"),
    ],
)
def test_a_role_the_stream_or_the_caller_names_stays(tmp_path, delta, role):
    assert _convert(_library(tmp_path), delta)[0] == [role, role]


@needs_node
def test_every_copy_of_the_library_is_changed(tmp_path):
    outer = _library(tmp_path)
    inner = _library(tmp_path / "node_modules" / "other")
    for folder in (outer, inner):
        assert _convert(folder, "{ delta: {} }")[0] == ["assistant", "assistant"]


@needs_node
def test_another_form_of_the_converter_is_left_alone_and_named(tmp_path):
    other = CONVERTER.replace(LINE, "const role = pick(delta, defaultRole);").replace(
        "const convert", "const pick = () => 'as shipped';\nconst convert", 1
    )
    folder = _library(tmp_path, other.replace("return role", "return 'x' && role"))
    script_delta = "{ delta: {} }"
    found, log = _convert(folder, script_delta)
    assert found == ["as", "shipped", "as", "shipped"]
    assert log.count("[stream-role]") == 2
    assert "completions.cjs" in log and "completions.js " in log


# ─── how it is loaded ────────────────────────────────────────────────────


def _start(tmp_path: Path, *, patch: bool = True, options: str | None = None) -> list[str]:
    """Run the entrypoint with stand-ins; `<program>|<NODE_OPTIONS>` per call."""
    app = tmp_path / "app"
    (app / "patches").mkdir(parents=True)
    if patch:
        (app / "patches" / "stream-role.js").write_text("")
    log = tmp_path / "calls"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("node", "npm"):
        tool = bin_dir / name
        tool.write_text(f'#!/bin/sh\necho "{name} $*|${{NODE_OPTIONS:-}}" >> "{log}"\n')
        tool.chmod(0o755)
    script = tmp_path / "entrypoint.sh"
    script.write_text(ENTRYPOINT.read_text(encoding="utf-8").replace("/app", str(app)))
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
    env.pop("NODE_OPTIONS", None)
    if options is not None:
        env["NODE_OPTIONS"] = options
    subprocess.run(["/bin/sh", str(script)], env=env, timeout=60, check=True)
    return log.read_text().replace(str(app), "/app").splitlines()


def test_only_the_server_loads_the_patch(tmp_path):
    *before, server = _start(tmp_path)
    assert server == "npm run backend|--require /app/patches/stream-role.js"
    assert before and all(call.endswith("|") for call in before)


def test_the_options_of_an_operator_stay(tmp_path):
    *_, server = _start(tmp_path, options="--max-old-space-size=4096")
    assert server.endswith("|--require /app/patches/stream-role.js --max-old-space-size=4096")


def test_the_server_starts_without_the_file(tmp_path):
    assert _start(tmp_path, patch=False)[-1] == "npm run backend|"


def test_the_compose_file_mounts_the_patch():
    service = yaml.safe_load((LIBRECHAT / "docker-compose.yml").read_text(encoding="utf-8"))[
        "services"
    ]["librechat"]
    assert {
        "type": "bind",
        "source": "./patches/stream-role.js",
        "target": "/app/patches/stream-role.js",
    } in service["volumes"]
