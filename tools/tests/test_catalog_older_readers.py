"""What the catalog carries with respect to readers of an older kit.

Kit 0.4.0 adds `widgets` (entries) and `data_class_declared` (operations and events) to
`papaia.platform-services/1`, and a reader of an older kit refuses the whole catalog when it
meets a field it does not know. Widgets are written, except while a profile is on whose
pinned server is such a reader (catalog.NO_WIDGETS_PROFILES, test_catalog_widgets.py), and a
catalog without a declared widget does not change. `data_class_declared` is not written.
"""

from __future__ import annotations

import json

from test_catalog import NOW, REPO, _services
from test_catalog_widgets import WIDGET, _with_widgets
from test_class_ceiling import _row, _write

from lib import catalog


def test_a_lowered_data_class_does_not_add_the_declared_one(tmp_path):
    config_dir = _with_widgets(tmp_path, [WIDGET])
    ceiling = {"entry": "probe.echo", "class": "public"}
    _write(config_dir, _row(**ceiling, state="confirmed", confirmed_by="host:bert"))

    assert catalog.render(config_dir, REPO, now=NOW) is True

    (entry,) = [e for e in _services(config_dir)["services"] if e["id"] == "probe.echo"]
    assert {op["data_class_max"] for op in entry["operations"]} == {"public"}
    assert "data_class_declared" not in json.dumps(_services(config_dir))
