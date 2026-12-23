"""Start page widgets of catalog entries (`exposes[].widgets[]`, Fidonis/papaia#938): the
catalog carries them with their defaults, and only as views of a reading operation of their
own entry."""

from __future__ import annotations

import pytest
import yaml
from test_catalog import FIXTURES, NOW, REPO, _install, _schema, _services

from lib import catalog, exposes, schema_check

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


@pytest.mark.parametrize(
    ("widgets", "where"),
    [
        ([{**WIDGET, "operation": "write_note"}], "widgets/0/operation"),
        ([{**WIDGET, "operation": "check_access"}], "widgets/0/operation"),
        ([{**WIDGET, "operation": "missing"}], "widgets/0/operation"),
        ([WIDGET, {**WIDGET, "content_type": "count"}], "widgets/1/id"),
        ([{**WIDGET, "visible_for_roles": ["probe-admin"]}], "widgets/0/visible_for_roles"),
    ],
)
def test_a_widget_that_is_no_view_of_a_reading_operation_is_refused(widgets, where):
    with pytest.raises(exposes.ExposesError) as err:
        exposes.check(_section(widgets), "probe")
    assert f"probe: exposes/0/{where}: " in str(err.value)


def test_an_entry_that_serves_no_person_declares_no_widget():
    section = _section([WIDGET])
    section[0]["identity"] = ["service"]
    del section[0]["standard_operations"]

    with pytest.raises(exposes.ExposesError):
        exposes.check(section, "probe")


def test_a_refused_widget_leaves_the_catalog_as_it_was(tmp_path):
    config_dir = _with_widgets(tmp_path, [{**WIDGET, "operation": "write_note"}])

    with pytest.raises(catalog.CatalogError, match="widgets/0/operation"):
        catalog.render(config_dir, REPO, now=NOW)
    assert not (config_dir / "platform" / "services.json").exists()
