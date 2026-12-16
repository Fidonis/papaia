"""The catalog stays readable for a module that vendors a kit older than 0.4.0.

Kit 0.4.0 adds `widgets` (entries) and `data_class_declared` (operations and events) to
`papaia.platform-services/1`. A reader of an older kit refuses the whole catalog when it
meets a field it does not know, so the core writes neither until every module of a suite
reads the catalog with kit 0.4.0 or later.
"""

from __future__ import annotations

import json

import yaml
from test_catalog import NOW, REPO, _install, _schema, _services
from test_class_ceiling import _row, _write

from lib import catalog, exposes, schema_check

WIDGET = {
    "id": "latest",
    "title": {"de": "Neueste Notizen", "en": "Latest notes"},
    "operation": "echo",
    "input": {"text": "latest"},
    "content_type": "list",
    "visible_for_roles": ["probe-user"],
}


def _with_a_widget(tmp_path):
    config_dir = _install(tmp_path, "", [("addon-probe", "probe", "running")])
    path = tmp_path / "addons" / "addon-probe" / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    manifest["exposes"][0]["widgets"] = [WIDGET]
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    exposes.check(manifest["exposes"], "probe")
    return config_dir


def test_widgets_of_a_manifest_are_accepted_and_left_out_of_the_catalog(tmp_path):
    config_dir = _with_a_widget(tmp_path)

    assert catalog.render(config_dir, REPO, now=NOW) is True

    (entry,) = [e for e in _services(config_dir)["services"] if e["id"] == "probe.echo"]
    assert "widgets" not in entry
    schema_check.validate(_services(config_dir), _schema("platform-services.v1.schema.json"))


def test_a_lowered_data_class_does_not_add_the_declared_one(tmp_path):
    config_dir = _with_a_widget(tmp_path)
    ceiling = {"entry": "probe.echo", "class": "public"}
    _write(config_dir, _row(**ceiling, state="confirmed", confirmed_by="host:bert"))

    assert catalog.render(config_dir, REPO, now=NOW) is True

    (entry,) = [e for e in _services(config_dir)["services"] if e["id"] == "probe.echo"]
    assert {op["data_class_max"] for op in entry["operations"]} == {"public"}
    assert "data_class_declared" not in json.dumps(_services(config_dir))
