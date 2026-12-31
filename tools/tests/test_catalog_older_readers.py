"""What the catalog carries with respect to readers of an older kit.

Kit 0.4.0 adds `widgets` (entries) and `data_class_declared` (operations and events) to
`papaia.platform-services/1`, and a reader of an older kit refuses the whole catalog when it
meets a field it does not know. Widgets are written, except while a profile is on whose
pinned server is such a reader (catalog.NO_WIDGETS_PROFILES, test_catalog_widgets.py) or an
active add-on is one (catalog.OLD_READER_ADDONS), and a catalog without a declared widget
does not change. `data_class_declared` is written for what an operator's ceiling lowered,
except while such a profile or add-on is installed. The lowered class applies either way.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from test_catalog import NOW, REPO, _services
from test_catalog_widgets import WIDGET, _with_widgets
from test_class_ceiling import _row, _write

from lib import catalog, common, deployment


def _lowered(config_dir: Path, deployed: dict | None = None) -> dict:
    """The catalog's `probe.echo` under a confirmed ceiling."""
    ceiling = {"entry": "probe.echo", "class": "public"}
    _write(config_dir, _row(**ceiling, state="confirmed", confirmed_by="host:bert"))
    if deployed is None:
        assert catalog.render(config_dir, REPO, now=NOW) is True
        document = _services(config_dir)
    else:
        document = catalog.build(config_dir, REPO, now=NOW, deployed=deployed)
    (entry,) = [e for e in document["services"] if e["id"] == "probe.echo"]
    assert {op["data_class_max"] for op in entry["operations"]} == {"public"}
    stripped = {k: v for k, v in entry.items() if k != "content_hash"}
    assert entry["content_hash"] == catalog.content_hash(stripped)
    return entry


def _marks(entry: dict) -> dict[str, str | None]:
    return {op["name"]: op.get("data_class_declared") for op in entry["operations"]}


def _install(tmp_path: Path, config_dir: Path, name: str, version: str) -> None:
    """Register a second add-on, without a catalog entry of its own."""
    path = tmp_path / "addons" / name
    path.mkdir(parents=True)
    manifest = {"name": name, "version": version}
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (path / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    deployed = deployment.load(config_dir)
    deployed["addons"].append({"name": name, "path": str(path), "active": True})
    deployment.save(config_dir, deployed)


def _to_be_marked(tmp_path: Path) -> dict[str, str | None]:
    """What the mark of each probe operation is under a ceiling of `public`: the class the
    probe declares, none for one it declares public already."""
    config_dir = _with_widgets(tmp_path / "plain", [WIDGET])
    assert catalog.render(config_dir, REPO, now=NOW) is True
    (entry,) = [e for e in _services(config_dir)["services"] if e["id"] == "probe.echo"]
    assert "data_class_declared" not in str(entry)
    marks = {op["name"]: op["data_class_max"] for op in entry["operations"]}
    assert set(marks.values()) != {"public"}
    return {name: None if declared == "public" else declared
            for name, declared in marks.items()}


def test_a_lowered_class_names_the_declared_one(tmp_path):
    marks = _to_be_marked(tmp_path)

    entry = _lowered(_with_widgets(tmp_path / "ceiling", [WIDGET]))

    assert _marks(entry) == marks


def test_the_declared_class_stays_out_while_an_old_profile_is_on(tmp_path, caplog, monkeypatch):
    monkeypatch.setitem(catalog.NO_WIDGETS_PROFILES, "knowledge-map", "papaia-knowledge-map 0.3.1")
    config_dir = _with_widgets(tmp_path, [WIDGET])
    env = config_dir / ".env"
    profiles = common.parse_env_file(env).get("COMPOSE_PROFILES", "")
    env.write_text(
        env.read_text(encoding="utf-8")
        + f"\nCOMPOSE_PROFILES={profiles},knowledge-map\n",
        encoding="utf-8",
    )
    assert "knowledge-map" in common.cluster_profiles(common.parse_env_file(env))

    entry = _lowered(config_dir)

    assert set(_marks(entry).values()) == {None}
    assert "data_class_declared left out of the catalog" in caplog.text


@pytest.mark.parametrize(
    ("name", "version", "marked"),
    [
        ("papaia-assist", "0.1.0", False),
        ("papaia-assist", "0.2.0", True),
        ("papaia-data", "0.1.0", False),
        ("papaia-data", "9.0.0", False),
        ("papaia-studio", "0.2.0", False),
        ("papaia-studio", "0.3.0", True),
        ("papaia-flow", "0.1.0", False),
        ("papaia-flow", "0.2.0-rc.1", False),
        ("papaia-flow", "0.2.0", True),
        ("papaia-flow", "main", False),
        ("some-addon", "0.1.0", True),
    ],
)
def test_an_installed_addon_with_an_old_reader_holds_the_declared_class_back(
    tmp_path, name, version, marked
):
    marks = _to_be_marked(tmp_path)
    config_dir = _with_widgets(tmp_path / "ceiling", [WIDGET])
    _install(tmp_path, config_dir, name, version)

    entry = _lowered(config_dir)

    assert _marks(entry) == (marks if marked else dict.fromkeys(marks))


def test_the_check_before_an_addon_install_sees_the_new_reader(tmp_path):
    config_dir = _with_widgets(tmp_path, [WIDGET])
    saved = deployment.load(config_dir)
    _install(tmp_path, config_dir, "papaia-assist", "0.1.0")
    about_to_be_saved = deployment.load(config_dir)
    deployment.save(config_dir, saved)

    entry = _lowered(config_dir, deployed=about_to_be_saved)

    assert set(_marks(entry).values()) == {None}
    assert "widgets" not in entry


def _rendered(config_dir: Path) -> dict:
    assert catalog.render(config_dir, REPO, now=NOW) is True
    (entry,) = [e for e in _services(config_dir)["services"] if e["id"] == "probe.echo"]
    return entry


@pytest.mark.parametrize(
    ("name", "version", "shown"),
    [
        ("papaia-assist", "0.1.0", False),
        ("papaia-assist", "0.2.0", True),
        ("papaia-data", "0.1.0", False),
        ("papaia-studio", "0.2.0", False),
        ("papaia-studio", "0.3.0", True),
        ("papaia-flow", "0.1.0", False),
        ("papaia-flow", "0.2.0", True),
        ("papaia-flow", "main", False),
        ("some-addon", "0.1.0", True),
    ],
)
def test_an_installed_addon_with_an_old_reader_holds_the_widgets_back(
    tmp_path, caplog, name, version, shown
):
    plain = _rendered(_with_widgets(tmp_path / "plain", None))
    config_dir = _with_widgets(tmp_path / "widgets", [WIDGET])
    _install(tmp_path, config_dir, name, version)

    entry = _rendered(config_dir)

    if shown:
        assert [widget["id"] for widget in entry["widgets"]] == ["latest"]
        assert "widgets left out" not in caplog.text
    else:
        assert entry == plain  # the same content, and so the same hash, as without a widget
        assert (
            f"widgets left out of the catalog (probe.echo): add-on {name} {version} refuses"
            in caplog.text
        )


def test_an_old_reader_that_is_not_active_takes_no_widget_away(tmp_path):
    config_dir = _with_widgets(tmp_path, [WIDGET])
    _install(tmp_path, config_dir, "papaia-data", "0.1.0")
    assert "widgets" not in _rendered(config_dir)
    deployed = deployment.load(config_dir)
    for addon in deployed["addons"]:
        if addon["name"] == "papaia-data":
            addon["active"] = False
    deployment.save(config_dir, deployed)

    assert "widgets" in _rendered(config_dir)


def test_every_old_reader_is_named_once(tmp_path, caplog, monkeypatch):
    monkeypatch.setitem(catalog.NO_WIDGETS_PROFILES, "knowledge-map", "papaia-knowledge-map 0.3.1")
    config_dir = _with_widgets(tmp_path, [WIDGET])
    env = config_dir / ".env"
    env.write_text(
        env.read_text(encoding="utf-8").replace(
            "COMPOSE_PROFILES=", "COMPOSE_PROFILES=knowledge-map"
        ),
        encoding="utf-8",
    )
    _install(tmp_path, config_dir, "papaia-data", "0.1.0")

    assert "widgets" not in _rendered(config_dir)

    assert (
        "widgets left out of the catalog (probe.echo): papaia-knowledge-map 0.3.1 "
        "(profile knowledge-map), add-on papaia-data 0.1.0 refuses" in caplog.text
    )
    assert caplog.text.count("widgets left out of the catalog") == 1
