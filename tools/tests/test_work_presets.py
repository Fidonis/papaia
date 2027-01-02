"""Workplace presets of add-ons and the operator (Fidonis/papaia#955): `work.presets` of a
manifest and `overlay/platform/presets/` become `platform/presets.json`. `addon install`
and `addon upgrade` refuse presets that do not pass; the render only leaves them out."""

from __future__ import annotations

import argparse
import json
import os
import shutil
from pathlib import Path

import pytest
import yaml
from test_addon import ADDON_PAPERLESS, _check_args, _name_args, _setup
from test_catalog import FIXTURES, REPO, _install

from lib import catalog, cli, cli_addon, compat, schema_check, topology, work_presets

PRESET = {
    "version": "1",
    "description": {"de": "Liest Notizen.", "en": "Reads notes."},
    "instructions": {"de": "Lies die Notizen.", "en": "Read the notes."},
    "tools": [],
}
TITLE = {"de": "Notizen", "en": "Notes"}


def _operator(config_dir: Path, filename: str, **fields) -> Path:
    path = config_dir / work_presets.OPERATOR_DIR / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    preset = {**PRESET, "id": "operator.notes", "title": TITLE, **fields}
    path.write_text(yaml.safe_dump(preset), encoding="utf-8")
    return path


def _declare(addon_path: Path, presets: dict[str, dict]) -> Path:
    """`work.presets` of the add-on in `addon_path`: one entry and one file per id."""
    path = addon_path / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    entries = []
    for preset_id, content in presets.items():
        file = f"work/presets/{preset_id}.yaml"
        (addon_path / "work" / "presets").mkdir(parents=True, exist_ok=True)
        (addon_path / file).write_text(yaml.safe_dump(content), encoding="utf-8")
        entries.append({"id": preset_id, "title": TITLE, "file": file})
    manifest["work"] = {"work_api": 1, "presets": entries}
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return addon_path


def _probe(tmp_path: Path, presets: dict[str, dict], profiles: str = "") -> Path:
    """An installation with the probe add-on (MCP entry `probe.echo`) declaring `presets`."""
    config_dir = _install(tmp_path, profiles, [("addon-probe", "probe", "running")])
    _declare(tmp_path / "addons" / "addon-probe", presets)
    return config_dir


def _rendered(config_dir: Path) -> list[dict]:
    path = config_dir / catalog.CATALOG_DIR / work_presets.PRESETS_FILE
    document = json.loads(path.read_text(encoding="utf-8"))
    schema = json.loads(work_presets.SCHEMA_FILE.read_text(encoding="utf-8"))
    schema_check.validate(document, schema)
    return document["presets"]


def _ids(config_dir: Path) -> list[str]:
    return [preset["id"] for preset in _rendered(config_dir)]


def _paperless(tmp_path: Path, presets: dict[str, dict]) -> Path:
    target = tmp_path / "addon-with-presets"
    shutil.copytree(ADDON_PAPERLESS, target)
    return _declare(target, presets)


def _install_args(config_dir: Path, repo_root: Path, path: Path) -> argparse.Namespace:
    return argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name="paperless",
        path=str(path), version=None, force=False,
    )


def test_the_schema_uses_only_implemented_keywords():
    schema_check.check_supported(json.loads(work_presets.SCHEMA_FILE.read_text(encoding="utf-8")))


# ── add-on: install, remove, uninstall ────────────────────────────────────


def test_install_provides_the_preset_and_remove_and_uninstall_take_it_away(
    tmp_path, repo_root, config_dir
):
    _setup(repo_root, config_dir)
    addon = _paperless(tmp_path, {"paperless.notes": PRESET})

    assert cli_addon.cmd_addon_install(_install_args(config_dir, repo_root, addon)) == 0
    (preset,) = _rendered(config_dir)
    assert preset == {
        "id": "paperless.notes",
        "version": "1",
        "source": {"type": "addon", "name": "paperless"},
        "title": TITLE,
        **{k: PRESET[k] for k in ("description", "instructions", "tools")},
    }

    assert cli_addon.cmd_addon_remove(_name_args(config_dir, repo_root)) == 0
    assert _ids(config_dir) == []

    assert cli_addon.cmd_addon_install(_install_args(config_dir, repo_root, addon)) == 0
    assert _ids(config_dir) == ["paperless.notes"]
    assert cli_addon.cmd_addon_uninstall(_name_args(config_dir, repo_root)) == 0
    assert _ids(config_dir) == []


def test_an_installation_without_presets_gets_no_file(tmp_path, repo_root, config_dir):
    _setup(repo_root, config_dir)

    assert cli_addon.cmd_addon_install(_install_args(config_dir, repo_root, ADDON_PAPERLESS)) == 0

    assert not (config_dir / "platform" / work_presets.PRESETS_FILE).exists()


@pytest.mark.parametrize(
    ("presets", "message"),
    [
        ({"paperless.notes": {**PRESET, "tools": ["paperless.nothing"]}},
         "tool 'paperless.nothing' is no MCP entry"),
        ({"operator.notes": PRESET}, "'operator.' is reserved"),
        ({"paperless.notes": {**PRESET, "version": 2}}, "put the number in quotes"),
    ],
)
def test_an_install_with_a_preset_that_does_not_pass_changes_nothing(
    tmp_path, repo_root, config_dir, capsys, presets, message
):
    _setup(repo_root, config_dir)
    addon = _paperless(tmp_path, presets)
    before = (config_dir / "deployment.yaml").read_bytes()

    assert cli_addon.cmd_addon_install(_install_args(config_dir, repo_root, addon)) == 2

    assert message in capsys.readouterr().err
    assert (config_dir / "deployment.yaml").read_bytes() == before
    assert not (config_dir / "addons" / "paperless").exists()


# ── ids and tools across the installation ─────────────────────────────────


@pytest.fixture
def core_tool(tmp_path: Path, monkeypatch) -> str:
    """A core profile `probe-core` that declares the MCP entry `probe-core.echo`."""
    directory = tmp_path / "core-probe"
    directory.mkdir()
    section = yaml.safe_load((FIXTURES / "addon-probe" / "papaia-app.yaml").read_text())["exposes"]
    section[0].update(id="probe-core.echo", audience="mcp-probe-core")
    (directory / "exposes.yaml").write_text(yaml.safe_dump({"exposes": section}))
    monkeypatch.setitem(catalog.CORE_PROFILES, "probe-core", str(directory))
    return "probe-core.echo"


def _second_addon(tmp_path: Path, presets: dict[str, dict]) -> tuple[Path, dict]:
    path = tmp_path / "second"
    shutil.copytree(FIXTURES / "addon-probe", path)
    manifest = yaml.safe_load((path / "papaia-app.yaml").read_text(encoding="utf-8"))
    manifest.update(name="second", exposes=[])
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    _declare(path, presets)
    return path, yaml.safe_load((path / "papaia-app.yaml").read_text(encoding="utf-8"))


def _faults(config_dir: Path, name: str, path: Path, manifest: dict) -> tuple[list, list]:
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    return work_presets.install_faults(config_dir, REPO, name, path, manifest, deployed)


def test_an_id_another_add_on_uses_is_refused_and_the_own_one_is_not(tmp_path):
    config_dir = _probe(tmp_path, {"probe.notes": PRESET})
    path, manifest = _second_addon(tmp_path, {"probe.notes": PRESET})

    faults, _ = _faults(config_dir, "second", path, manifest)

    assert faults == [
        "add-on 'second': work/presets/probe.notes.yaml: id 'probe.notes' is already used "
        "by add-on 'probe': work/presets/probe.notes.yaml"
    ]
    # The registered version of the add-on itself does not count, as in an upgrade.
    probe = tmp_path / "addons" / "addon-probe"
    own = yaml.safe_load((probe / "papaia-app.yaml").read_text(encoding="utf-8"))
    assert _faults(config_dir, "probe", probe, own) == ([], [])


def test_an_add_on_that_uses_an_id_twice_is_refused(tmp_path):
    config_dir = _install(tmp_path, "", [])
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump({"addons": []}))
    path, manifest = _second_addon(tmp_path, {"second.notes": PRESET})
    manifest["work"]["presets"] *= 2

    faults, _ = _faults(config_dir, "second", path, manifest)

    assert len(faults) == 1 and "id 'second.notes' is already used" in faults[0]


def test_tools_of_an_installed_and_a_core_entry_are_accepted(tmp_path, core_tool):
    config_dir = _probe(tmp_path, {})
    path, manifest = _second_addon(
        tmp_path, {"second.notes": {**PRESET, "tools": ["probe.echo", core_tool]}}
    )

    faults, notes = _faults(config_dir, "second", path, manifest)

    assert faults == []
    assert len(notes) == 1 and "hidden until the profile 'probe-core' is on" in notes[0]


def test_an_upgrade_to_a_version_with_an_unknown_tool_is_refused(tmp_path, capsys):
    config_dir = _probe(tmp_path, {"probe.notes": PRESET})
    new = tmp_path / "v2" / "addon-probe"
    shutil.copytree(tmp_path / "addons" / "addon-probe", new)
    _declare(new, {"probe.notes": {**PRESET, "version": "2", "tools": ["gone.tool"]}})
    args = argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(REPO), name="probe", path=str(new)
    )

    assert cli_addon._upgrade_candidate(args) is None

    assert "tool 'gone.tool' is no MCP entry" in capsys.readouterr().err


# ── the operator ──────────────────────────────────────────────────────────


def test_a_preset_of_the_operator_reaches_the_workplace_without_an_add_on(tmp_path):
    config_dir = _install(tmp_path, "", [])
    _operator(config_dir, "notes.yaml", model="standard", roles=["work-user"],
              examples={"en": ["What is in my notes?"]})

    assert work_presets.render(config_dir, REPO) == []

    (preset,) = _rendered(config_dir)
    assert preset["source"] == {"type": "operator"}
    assert (preset["model"], preset["roles"]) == ("standard", ["work-user"])
    assert preset["examples"] == {"en": ["What is in my notes?"]}


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"id": "notes.operator"}, "id: must start with 'operator.'"),
        ({"id": "operator"}, "id: does not match"),
        ({"title": {"fr": "Notes"}}, "title/fr: unknown field"),
        ({"title": {"en": "x" * 121}}, "title/en: must have at most 120"),
        ({"description": {}}, "description: must have at least 1"),
        ({"instructions": {"en": "  "}}, "instructions/en: does not match"),
        ({"instructions": {"en": "x" * 20001}}, "instructions/en: must have at most"),
        ({"instructions": {"en": "\ud800"}}, "no JSON form"),
        ({"tools": [f"tool.{n}" for n in range(21)]}, "tools: must have at most 20"),
        ({"roles": ["Work User"]}, "roles/0: does not match"),
        ({"examples": {"en": ["x"] * 7}}, "examples/en: must have at most 6"),
        ({"version": "1" * 41}, "version: must have at most 40"),
        ({"source": {"type": "addon", "name": "x"}}, "unknown field(s): source"),
    ],
)
def test_a_faulty_preset_of_the_operator_is_left_out_with_the_reason(tmp_path, fields, message):
    config_dir = _install(tmp_path, "", [])
    _operator(config_dir, "good.yaml", id="operator.good")
    _operator(config_dir, "notes.yaml", **fields)

    (fault,) = work_presets.render(config_dir, REPO)

    assert fault.operator and message in fault.message
    assert fault.message.startswith("overlay/platform/presets/notes.yaml: ")
    assert _ids(config_dir) == ["operator.good"]


def test_a_preset_file_too_large_or_no_yaml_is_left_out(tmp_path):
    config_dir = _install(tmp_path, "", [])
    directory = _operator(config_dir, "large.yaml").parent
    (directory / "large.yaml").write_text("#" * work_presets.MAX_SOURCE_BYTES + "\nid: x\n")
    (directory / "broken.yaml").write_text("id: [\n")

    messages = [fault.message for fault in work_presets.render(config_dir, REPO)]

    assert any("broken.yaml: cannot be read" in m for m in messages)
    assert any("large.yaml: larger than" in m for m in messages)


def _operator_text(config_dir: Path, old: str, new: str) -> None:
    """A preset of the operator with a line that `yaml.safe_dump` cannot produce."""
    path = _operator(config_dir, "notes.yaml")
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


@pytest.mark.parametrize("tagged", ["!!bool foo", "!!timestamp foo", '!!int ""'])
def test_a_tag_the_yaml_reader_cannot_convert_never_fails_the_render(tmp_path, tagged):
    config_dir = _install(tmp_path, "", [])
    _operator(config_dir, "good.yaml", id="operator.good")
    _operator_text(config_dir, "version: '1'", f"version: {tagged}")

    (fault,) = work_presets.render(config_dir, REPO)

    assert "notes.yaml: cannot be read" in fault.message
    assert _ids(config_dir) == ["operator.good"]


@pytest.mark.parametrize("tools", ["&self [*self]", "[&a [x, x], &b [*a, *a], [*b, *b]]"])
def test_yaml_aliases_are_refused_before_they_grow(tmp_path, tools):
    config_dir = _install(tmp_path, "", [])
    _operator_text(config_dir, "tools: []", f"tools: {tools}")

    (fault,) = work_presets.render(config_dir, REPO)

    assert fault.message.endswith("YAML aliases are not allowed")


@pytest.mark.parametrize("field", ["title", "description", "instructions", "examples"])
@pytest.mark.parametrize("text", ["\x00", "Notes\x00"])
def test_a_text_with_a_nul_is_left_out(tmp_path, field, text):
    """The workplace removes NUL and then refuses the whole file over an empty text."""
    config_dir = _install(tmp_path, "", [])
    _operator(config_dir, "notes.yaml", **{field: {"en": [text] if field == "examples" else text}})

    (fault,) = work_presets.render(config_dir, REPO)

    assert f"{field}/en" in fault.message and "does not match" in fault.message


def test_a_text_may_hold_line_breaks_and_surrounding_space(tmp_path):
    config_dir = _install(tmp_path, "", [])
    _operator(config_dir, "notes.yaml", instructions={"en": "\n  Read.\n\nThen answer.\n"})

    assert work_presets.render(config_dir, REPO) == []


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this system")
def test_a_fifo_in_the_operator_folder_does_not_block_the_render(tmp_path):
    config_dir = _install(tmp_path, "", [])
    _operator(config_dir, "good.yaml", id="operator.good")
    os.mkfifo(config_dir / work_presets.OPERATOR_DIR / "pipe.yaml")

    (fault,) = work_presets.render(config_dir, REPO)

    assert "pipe.yaml: not a regular file" in fault.message


def test_presets_beyond_the_limits_are_left_out(tmp_path, monkeypatch):
    monkeypatch.setattr(work_presets, "MAX_PRESETS", 1)
    config_dir = _probe(tmp_path, {"probe.notes": PRESET})
    _operator(config_dir, "notes.yaml")

    (fault,) = work_presets.render(config_dir, REPO)

    assert "beyond 1 presets" in fault.message
    assert _ids(config_dir) == ["operator.notes"]


def test_a_file_that_is_a_loop_of_links_is_refused_whatever_the_python(tmp_path):
    config_dir = _probe(tmp_path, {})
    path, manifest = _second_addon(tmp_path, {})
    (path / "loop.yaml").symlink_to(path / "loop.yaml")
    manifest["work"]["presets"] = [{"id": "second.a", "title": TITLE, "file": "loop.yaml"}]

    faults, _ = _faults(config_dir, "second", path, manifest)

    assert len(faults) == 1 and "'file' cannot be followed" in faults[0]


def test_a_file_path_that_leaves_the_add_on_is_refused(tmp_path):
    config_dir = _probe(tmp_path, {})
    path, manifest = _second_addon(tmp_path, {})
    (tmp_path / "outside.yaml").write_text(yaml.safe_dump(PRESET), encoding="utf-8")
    (path / "link.yaml").symlink_to(tmp_path / "outside.yaml")
    manifest["work"]["presets"] = [
        {"id": "second.a", "title": TITLE, "file": "../outside.yaml"},
        {"id": "second.b", "title": TITLE, "file": "link.yaml"},
        {"id": "second.c", "title": TITLE, "file": str(tmp_path / "outside.yaml")},
        {"id": "second.d", "title": TITLE},
        {"id": "second.e", "title": TITLE, "file": "a\0b"},
    ]

    faults, _ = _faults(config_dir, "second", path, manifest)

    assert len(faults) == 5
    assert all("leaves the add-on directory" in fault for fault in faults[:2])
    assert "must be a path relative" in faults[2]
    assert "exactly id, title and file" in faults[3]
    assert "'file' cannot be followed" in faults[4] or "file not found" in faults[4]


@pytest.mark.parametrize(
    ("entries", "message"),
    [
        ([{"id": "second.a", "title": TITLE, "file": ["x"]}], "title and file (a path)"),
        ([{}] * (work_presets.MAX_PRESETS + 1), "more than 200 entries"),
    ],
)
def test_a_manifest_declaration_is_checked_before_it_is_followed(tmp_path, entries, message):
    manifest = {"work": {"presets": entries}}

    presets, (fault,) = work_presets.from_manifest("second", tmp_path, manifest)

    assert presets == [] and message in fault.message


def test_the_catalog_names_the_link_target_of_a_preset():
    """Links of other modules (`work:preset:<key>`) go to this page of papaia-work."""
    declared = yaml.safe_load((REPO / "src" / "infra" / "work" / "exposes.yaml").read_text("utf-8"))
    (item,) = declared["exposes"][0]["ui"]

    assert item["targets"]["preset"] == {"pattern": "/presets/{id}"}


# ── the render never fails ────────────────────────────────────────────────


def test_a_tool_that_goes_away_hides_the_preset_until_it_returns(tmp_path, caplog):
    config_dir = _probe(tmp_path, {}, profiles="")
    _operator(config_dir, "notes.yaml", tools=["probe.echo"])
    assert work_presets.render(config_dir, REPO) == []
    deployed = (config_dir / "deployment.yaml").read_text(encoding="utf-8")

    (config_dir / "deployment.yaml").write_text(yaml.safe_dump({"addons": []}))
    (fault,) = work_presets.render(config_dir, REPO)

    assert "declares the MCP entry 'probe.echo'" in fault.message
    assert "preset left out: overlay/platform/presets/notes.yaml" in caplog.text
    assert _ids(config_dir) == []
    (config_dir / "deployment.yaml").write_text(deployed, encoding="utf-8")
    assert work_presets.render(config_dir, REPO) == []
    assert _ids(config_dir) == ["operator.notes"]


def test_a_core_tool_needs_its_profile(tmp_path, core_tool):
    off = _install(tmp_path / "off", "", [])
    on = _install(tmp_path / "on", "probe-core", [])
    for config_dir in (off, on):
        _operator(config_dir, "web.yaml", tools=[core_tool])

    assert len(work_presets.render(off, REPO)) == 1
    assert work_presets.render(on, REPO) == []
    assert _ids(on) == ["operator.notes"]


def test_two_registered_add_ons_with_one_id_keep_the_first(tmp_path):
    config_dir = _probe(tmp_path, {"probe.notes": PRESET})
    path, _ = _second_addon(tmp_path, {"probe.notes": PRESET})
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    deployed["addons"].append({"name": "second", "path": str(path), "active": True})
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(deployed))

    (fault,) = work_presets.render(config_dir, REPO)

    assert fault.addon == "second" and "already used" in fault.message
    assert [p["source"]["name"] for p in _rendered(config_dir)] == ["probe"]


def test_an_unchanged_file_is_not_written_again_and_each_write_is_audited(tmp_path):
    config_dir = _probe(tmp_path, {"probe.notes": PRESET})
    target = config_dir / "platform" / work_presets.PRESETS_FILE

    work_presets.render(config_dir, REPO)
    inode = target.stat().st_ino
    work_presets.render(config_dir, REPO)

    assert target.stat().st_ino == inode
    rows = [
        json.loads(line)
        for line in (config_dir / "audit" / "outbox" / "papaia-ctl.jsonl").read_text().splitlines()
    ]
    assert [(r["operation"], r["object_ref"]["id"]) for r in rows] == [
        ("catalog.presets_write", "platform/presets.json")
    ]


def test_catalog_render_fails_for_a_preset_of_the_operator_alone(tmp_path, capsys):
    config_dir = _probe(tmp_path, {"probe.notes": {**PRESET, "tools": ["gone.tool"]}})
    argv = ["--config-dir", str(config_dir), "--repo-root", str(REPO), "catalog-render"]

    assert cli.main([*argv, "--require-presets"]) == 0

    _operator(config_dir, "notes.yaml", tools=["gone.tool"])
    assert cli.main([*argv, "--require-presets"]) == 3
    assert "overlay/platform/presets was left out" in capsys.readouterr().err
    # A render on behalf of another command (`delegations lifetime`) only warns.
    assert cli.main(argv) == 0
    lifecycle = (REPO / "tools" / "lib" / "sh" / "lifecycle.sh").read_text(encoding="utf-8")
    assert "py_cli catalog-render --require-presets" in lifecycle


def test_addon_check_names_a_preset_that_is_left_out(tmp_path, repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)
    addon = _paperless(tmp_path, {"paperless.notes": PRESET})
    assert cli_addon.cmd_addon_install(_install_args(config_dir, repo_root, addon)) == 0
    _declare(addon, {"paperless.notes": {**PRESET, "tools": ["gone.tool"]}})
    capsys.readouterr()

    assert cli_addon.cmd_addon_check(_check_args(config_dir, repo_root)) == 0

    assert "preset left out" in capsys.readouterr().out


# ── distributed installations and older cores ─────────────────────────────


def test_an_add_on_on_another_node_than_the_workplace_provides_its_preset(tmp_path):
    """The workplace runs on the controller only, which renders the file from the manifests
    of all add-ons, wherever they are placed."""
    assert "work" in topology.CONTROLLER_ONLY
    config_dir = _probe(tmp_path, {"probe.notes": PRESET}, profiles="work")
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    deployed["topology"] = {
        "mode": "distributed",
        "controller": "hub",
        "nodes": {
            "hub": {"address": "10.0.0.1", "executor": "local"},
            "edge": {"address": "10.0.0.2"},
        },
    }
    deployed["addons"][0]["node"] = "edge"
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(deployed))

    assert work_presets.render(config_dir, REPO) == []

    assert _ids(config_dir) == ["probe.notes"]


@pytest.mark.parametrize("requires", [[7], [30], [30, 31]])
def test_an_add_on_with_presets_installs_on_an_older_core(requires):
    manifest = yaml.safe_load((FIXTURES / "addon-probe" / "papaia-app.yaml").read_text())
    manifest["requires"] = {"addon_api": requires}
    manifest["work"] = {"presets": [{"id": "probe.notes", "title": TITLE, "file": "x.yaml"}]}
    older = compat.CoreTarget(addon_api=(1, 30))

    result = compat.evaluate_addon("probe", manifest, older)

    assert result.status == compat.STATUS_OK
    assert compat.manifest_generation_features(manifest) == [("exposes", 7)]
