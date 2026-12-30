"""Start page widgets of catalog entries (`exposes[].widgets[]`, Fidonis/papaia#938): the
catalog carries them with their defaults, and only as views of a reading operation of their
own entry. A widget that is none is left out of the catalog of an installation and refused
with a new version of its add-on."""

from __future__ import annotations

import argparse
import datetime
import shutil

import pytest
import yaml
from test_catalog import (
    FIXTURES,
    NOW,
    REPO,
    _install,
    _install_args,
    _schema,
    _services,
    _unchanged_after,
)

from lib import catalog, cli_addon, compat, exposes, schema_check

WIDGET = {
    "id": "latest",
    "title": {"de": "Neueste Notizen", "en": "Latest notes"},
    "operation": "echo",
    "input": {"text": "latest"},
    "content_type": "list",
    "visible_for_roles": ["probe-user"],
}
FULL_WIDGET = {
    **WIDGET,
    "id": "open",
    "content_type": "count",
    "refresh": 600,
    "link_target": {"module": "probe", "target": "inbox", "item_target": "note"},
}


def _section(widgets: list[dict]) -> list[dict]:
    section = yaml.safe_load((FIXTURES / "addon-probe" / "papaia-app.yaml").read_text())["exposes"]
    section[0]["widgets"] = widgets
    return section


def _with_widgets(tmp_path, widgets: list[dict] | None):
    """A configuration directory with the probe add-on declaring `widgets`."""
    config_dir = _install(tmp_path, "", [("addon-probe", "probe", "running")])
    path = tmp_path / "addons" / "addon-probe" / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    if widgets is not None:
        manifest["exposes"][0]["widgets"] = widgets
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return config_dir


def _entry(config_dir, entry_id: str = "probe.echo") -> dict:
    assert catalog.render(config_dir, REPO, now=NOW) is True
    document = _services(config_dir)
    schema_check.validate(document, _schema("platform-services.v1.schema.json"))
    (entry,) = [e for e in document["services"] if e["id"] == entry_id]
    return entry


def test_the_widgets_of_an_add_on_are_in_the_catalog(tmp_path):
    entry = _entry(_with_widgets(tmp_path, [WIDGET, FULL_WIDGET]))

    first, second = entry["widgets"]
    assert first == {**WIDGET, "refresh": 300}
    assert second == FULL_WIDGET
    assert entry["content_hash"] == catalog.content_hash(entry)


def test_the_core_fills_what_a_widget_leaves_out(tmp_path):
    minimal = {k: v for k, v in WIDGET.items() if k != "input"}
    minimal["title"] = {"de": "Neueste Notizen"}

    (widget,) = _entry(_with_widgets(tmp_path, [minimal]))["widgets"]

    assert widget["input"] == {}
    assert widget["refresh"] == 300
    assert widget["title"] == {"de": "Neueste Notizen", "en": "Neueste Notizen"}


def test_an_entry_without_widgets_is_rendered_without_the_field(tmp_path):
    plain = _entry(_with_widgets(tmp_path / "plain", None))
    widgets = _entry(_with_widgets(tmp_path / "widgets", [WIDGET]))

    assert "widgets" not in plain
    ignored = ("widgets", "content_hash")
    assert {k: v for k, v in widgets.items() if k not in ignored} == {
        k: v for k, v in plain.items() if k != "content_hash"
    }


def test_a_changed_widget_changes_the_content_hash(tmp_path):
    first = _entry(_with_widgets(tmp_path / "first", [WIDGET]))
    same = _entry(_with_widgets(tmp_path / "same", [WIDGET]))
    changed = _entry(_with_widgets(tmp_path / "changed", [{**WIDGET, "input": {"text": "new"}}]))

    assert first["content_hash"] == same["content_hash"]
    assert first["content_hash"] != changed["content_hash"]


def test_the_widgets_of_a_core_profile_are_in_the_catalog(tmp_path, monkeypatch):
    profile = tmp_path / "core-probe"
    profile.mkdir()
    (profile / "exposes.yaml").write_text(
        yaml.safe_dump({"exposes": _section([WIDGET])}), encoding="utf-8"
    )
    (profile / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {"probe-mcp": {"image": "probe"}}}), encoding="utf-8"
    )
    monkeypatch.setitem(catalog.CORE_PROFILES, "probe-core", str(profile))
    config_dir = _install(tmp_path, "probe-core", [])

    entry = _entry(config_dir)

    assert entry["provider"] == "core:probe-core"
    assert entry["widgets"] == [{**WIDGET, "refresh": 300}]


FAULTS = [
    ([{**WIDGET, "operation": "write_note"}], "widgets/0/operation"),
    ([{**WIDGET, "operation": "check_access"}], "widgets/0/operation"),
    ([{**WIDGET, "operation": "missing"}], "widgets/0/operation"),
    ([WIDGET, {**WIDGET, "content_type": "count"}], "widgets/1/id"),
    ([{**WIDGET, "visible_for_roles": ["probe-admin"]}], "widgets/0/visible_for_roles"),
    ([{**WIDGET, "input": {"since": datetime.date(2026, 1, 1)}}], "widgets/0/input"),
    ([{**WIDGET, "input": {"ratio": float("nan")}}], "widgets/0/input"),
    ([{**WIDGET, "input": {1: "one"}}], "widgets/0/input"),
]


@pytest.mark.parametrize(("widgets", "where"), FAULTS)
def test_a_faulty_widget_is_named_and_does_not_refuse_the_section(widgets, where):
    section = _section(widgets)

    exposes.check(section, "probe")
    ((entry, number), reason), = exposes.widget_faults(section).items()

    assert reason.startswith(f"exposes/{entry}/{where}: ")
    assert where.split("/")[1] == str(number)


def test_an_operation_that_also_writes_is_no_view():
    section = _section([{**WIDGET, "operation": "write_note"}])
    (write,) = [op for op in section[0]["operations"] if op["name"] == "write_note"]
    section[0]["operations"].append({**write, "effect": "read"})

    assert list(exposes.widget_faults(section)) == [(0, 0)]


@pytest.mark.parametrize(("widgets", "where"), FAULTS)
def test_a_faulty_widget_is_left_out_of_the_catalog_with_a_warning(
    tmp_path, caplog, widgets, where
):
    entry = _entry(_with_widgets(tmp_path, widgets))

    kept = widgets[: int(where.split("/")[1])]
    assert [w["id"] for w in entry.get("widgets", [])] == [w["id"] for w in kept]
    assert ("widgets" in entry) is bool(kept)
    assert f"probe: widget left out of the catalog: exposes/0/{where}: " in caplog.text
    assert entry["content_hash"] == catalog.content_hash(entry)


def test_an_entry_that_serves_no_person_declares_no_widget():
    section = _section([WIDGET])
    section[0]["identity"] = ["service"]
    del section[0]["standard_operations"]

    with pytest.raises(exposes.ExposesError):
        exposes.check(section, "probe")


def test_the_add_on_check_warns_about_a_faulty_widget():
    manifest = yaml.safe_load((FIXTURES / "addon-probe" / "papaia-app.yaml").read_text())
    manifest["exposes"] = _section([{**WIDGET, "operation": "write_note"}])

    result = compat.evaluate_addon("probe", manifest, compat.resolve_core_target(REPO))

    assert result.status == compat.STATUS_OK
    assert any("exposes/0/widgets/0/operation" in warning for warning in result.warnings)


def _faulty_copy(tmp_path, directory: str):
    """The probe add-on with a widget on a writing operation, in `directory`."""
    path = tmp_path / directory / "addon-probe"
    shutil.copytree(FIXTURES / "addon-probe", path)
    manifest = yaml.safe_load((path / "papaia-app.yaml").read_text(encoding="utf-8"))
    manifest["exposes"][0]["widgets"] = [{**WIDGET, "operation": "write_note"}]
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return path


def test_a_new_install_with_a_faulty_widget_is_refused(tmp_path, capsys):
    config_dir = _install(tmp_path, "rag", [])
    catalog.render(config_dir, REPO, now=NOW)
    path = _faulty_copy(tmp_path, "new")

    def run() -> None:
        assert cli_addon.cmd_addon_install(_install_args(config_dir, "probe", path)) == 2

    _unchanged_after(config_dir, run)
    assert "ERROR: addon 'probe': exposes/0/widgets/0/operation" in capsys.readouterr().err
    assert not (config_dir / "addons" / "probe").exists()


def test_an_upgrade_to_a_version_with_a_faulty_widget_is_refused(tmp_path, capsys):
    config_dir = _install(tmp_path, "", [("addon-probe", "probe", "running")])
    args = argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(REPO), name="probe",
        path=str(_faulty_copy(tmp_path, "v2")),
    )

    assert cli_addon._upgrade_candidate(args) is None
    assert "widgets/0/operation" in capsys.readouterr().err


def test_no_widget_is_rendered_while_a_core_profile_has_an_old_reader(
    tmp_path, caplog, monkeypatch
):
    monkeypatch.setitem(catalog.NO_WIDGETS_PROFILES, "knowledge-map", "papaia-knowledge-map 0.3.1")
    plain = _entry(_with_widgets(tmp_path / "plain", None))
    config_dir = _with_widgets(tmp_path / "map", [WIDGET])
    env = config_dir / ".env"
    env.write_text(
        env.read_text(encoding="utf-8").replace(
            "COMPOSE_PROFILES=", "COMPOSE_PROFILES=knowledge-map"
        ),
        encoding="utf-8",
    )

    entry = _entry(config_dir)

    assert entry == plain
    assert "widgets left out of the catalog (probe.echo)" in caplog.text


def test_the_knowledge_map_holds_no_widget_back():
    """The pinned map reads a kit with `widgets` (papaia-knowledge-map 0.4.0 and later), so no
    profile is held back. A pin below that needs the profile in NO_WIDGETS_PROFILES again."""
    compose = yaml.safe_load(
        (REPO / "src" / "ai" / "knowledge-map" / "docker-compose.yml").read_text(encoding="utf-8")
    )
    (image,) = {
        service["image"]
        for service in compose["services"].values()
        if "papaia-knowledge-map:" in service.get("image", "")
    }
    tag = image.split("@")[0].rsplit(":", 1)[1]
    assert tuple(int(n) for n in tag.split(".")) >= (0, 4, 0)
    assert "knowledge-map" not in catalog.NO_WIDGETS_PROFILES
