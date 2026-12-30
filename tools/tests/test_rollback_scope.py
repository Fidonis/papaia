"""What `papaia-ctl rollback` takes down: the Compose projects of exactly this installation
(lib/rollback_scope.py). The command itself is in test_rollback_cli.py."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import erasure_targetless
from lib import rollback_scope as rs


def _config(tmp_path: Path, env: str, addons: list[dict] | None = None) -> Path:
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(env, encoding="utf-8")
    (config / "deployment.yaml").write_text(
        yaml.safe_dump({"addons": addons or []}), encoding="utf-8")
    return config


def test_the_core_project_is_the_configured_one(tmp_path):
    config = _config(tmp_path, "COMPOSE_PROJECT_NAME=kunde\n")
    assert rs.core_project(config, {"core_project": "kunde"}) == "kunde"
    assert rs.core_project(config, {}) == "kunde"


def test_a_cut_off_env_leaves_the_project_of_the_restore_point(tmp_path):
    config = _config(tmp_path, "DOMAIN=example.test\nCOMPOSE_PRO")
    assert rs.core_project(config, {"core_project": "kunde"}) == "kunde"


@pytest.mark.parametrize("env, recorded", [
    ("", None),                                        # never a default
    ("COMPOSE_PROJECT_NAME=kunde\n", "papaia"),        # two answers
    ("COMPOSE_PROJECT_NAME=Not A Name\n", None),
])
def test_an_unknown_project_is_refused(tmp_path, env, recorded):
    with pytest.raises(rs.ScopeError):
        rs.core_project(_config(tmp_path, env), {"core_project": recorded})


def test_every_active_add_on_with_whether_the_restore_point_holds_it(tmp_path):
    config = _config(tmp_path, "COMPOSE_PROJECT_NAME=kunde\n", [
        {"name": "papaia-data", "path": "../data", "project": "papaia-data", "active": True},
        # Installed by an early core: the project is the name of its folder.
        {"name": "docs", "path": "../docs-folder", "active": True},
        {"name": "gone", "path": "../gone", "project": "gone", "active": False},
        # Its project is another add-on's by now, or cannot be told.
        {"name": "former", "path": "../former", "project": "papaia-data", "active": False},
        {"name": "unknown", "active": False},
    ])
    found = rs.scope(config, tmp_path / "papaia", {"core_project": "kunde",
                                                   "addons": ["papaia-data"]})
    assert found == rs.Scope("kunde", (
        rs.Addon("papaia-data", "papaia-data", True), rs.Addon("docs", "docs-folder", False)),
        removed=(("gone", "gone"),))


def test_the_add_ons_a_restore_point_does_not_hold(tmp_path):
    config = _config(tmp_path, "COMPOSE_PROJECT_NAME=kunde\n", [
        {"name": "flow", "path": "../flow", "project": "flow", "active": True},
        {"name": "papaia-data", "path": "../data", "project": "papaia-data", "active": True},
        {"name": "gone", "path": "../gone", "project": "gone", "active": False},
        # Removed since the point, which brings it back.
        {"name": "back", "path": "../back", "project": "back", "active": False},
        # The projects of the core and of an add-on the point holds are used again.
        {"name": "same", "path": "../same", "project": "kunde", "active": True},
        {"name": "twin", "path": "../twin", "project": "flow", "active": True},
    ])
    manifest = {"core_project": "kunde", "addons": ["flow", "back"]}
    assert rs.unheld(config, tmp_path / "papaia", manifest) == [
        ("papaia-data", "papaia-data"), ("gone", "gone")]


@pytest.mark.parametrize("text", ["addons: [", "addons: 1\n", "addons: [{active: true}]\n"])
def test_a_deployment_that_cannot_be_read_is_never_no_add_ons(tmp_path, text):
    config = _config(tmp_path, "COMPOSE_PROJECT_NAME=kunde\n")
    (config / "deployment.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(rs.ScopeError):
        rs.scope(config, tmp_path, {"addons": []})


def test_a_restore_point_that_lists_no_add_ons_at_all_is_refused(tmp_path):
    with pytest.raises(rs.ScopeError, match="does not say which add-ons"):
        rs.scope(_config(tmp_path, "COMPOSE_PROJECT_NAME=kunde\n"), tmp_path, {})


ENV = "COMPOSE_PROJECT_NAME=kunde\nDOCKER_NETWORK=kunde-net\n"


@pytest.mark.parametrize("present, written", [
    (None, True),
    ("", True),
    ("COMPOSE_PROJECT_NAME=kunde\n", True),
    (ENV.replace("NAME=kunde", "NAME=other"), True),
    # Whole and this installation's: left as the containers were started with.
    (ENV + "OLDER=1\n", False),
])
def test_the_env_of_the_checkout_is_repaired_only_when_it_is_not_whole(
    tmp_path, present, written
):
    config = _config(tmp_path, ENV)
    target = tmp_path / "papaia" / "src" / ".env"
    target.parent.mkdir(parents=True)
    if present is not None:
        target.write_text(present, encoding="utf-8")
    assert rs.repair_checkout_env(config, tmp_path / "papaia", "kunde") is written
    assert target.read_text(encoding="utf-8") == (ENV if written else present)


def test_a_configuration_cut_off_still_gives_an_env_with_the_project(tmp_path):
    config = _config(tmp_path, "DOCKER_NETWORK=kunde-net\nCOMPOSE_PRO")
    target = tmp_path / "papaia" / "src" / ".env"
    target.parent.mkdir(parents=True)
    assert rs.repair_checkout_env(config, tmp_path / "papaia", "kunde")
    assert target.read_text(encoding="utf-8").endswith("\nCOMPOSE_PROJECT_NAME=kunde\n")


def _repo(tmp_path: Path, files: dict[str, dict]) -> Path:
    for name, document in files.items():
        path = tmp_path / "papaia" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(document), encoding="utf-8")
    return tmp_path / "papaia"


def _show(files: dict[str, str]):
    return lambda name: files[name].encode() if name in files else None


ROOT = "src/docker-compose.yml"


def test_the_volumes_of_a_release_are_read_with_every_form_of_include():
    files = {
        ROOT: "include:\n- ./infra/a/docker-compose.yml\n- path: ./infra/b/docker-compose.yml\n"
              "- path: [ai/c.yml, ./ai/d.yml]\nvolumes: {top: null}\n",
        "src/infra/a/docker-compose.yml": "volumes: {a: {name: '${PROJECT:-x}-a'}}\n",
        "src/infra/b/docker-compose.yml": "services: {}\n",
        "src/ai/c.yml": "volumes: {c: {}}\n",
        "src/ai/d.yml": "volumes: {d: {}}\n",
    }
    assert rs.declared_volumes(_show(files)) == {"top", "a", "c", "d"}


@pytest.mark.parametrize("files", [
    {},
    {ROOT: "include: [./gone.yml]\n"},
    {ROOT: "include: [./a.yml]\n", "src/a.yml": "volumes: [\n"},
    {ROOT: "include: [./a.yml]\n", "src/a.yml": ""},
])
def test_a_compose_file_that_cannot_be_read_is_never_no_volumes(files):
    with pytest.raises(rs.ScopeError):
        rs.declared_volumes(_show(files))


def test_only_the_volumes_neither_side_knows_are_dropped(tmp_path):
    repo = _repo(tmp_path, {
        ROOT: {"include": ["./a.yml"], "services": {}},
        "src/a.yml": {"services": {"s": {"labels": {"de.fidonis.erasure.volume": "copy"}}}},
    })
    listing = "\n".join("\t".join(row) for row in (
        ("kunde_new", "kunde", "new", ""),
        ("spelled-out-new", "kunde", "fixed", ""),
        ("kunde_old", "kunde", "old", ""),
        ("kunde-revocations", "kunde", "papaia-revocations", ""),
        ("kunde_held", "kunde", "held", ""),
        ("kunde_left-out", "kunde", "left-out", ""),
        ("kunde_work-erasure", "kunde", "work-erasure", ""),
        ("kunde_copy", "kunde", "copy", ""),
        ("kunde_labelled", "kunde", "labelled", "x"),
        ("kunde_by-hand", "kunde", "", ""),
        ("restored", "", "", ""),
        ("kunde_new2", "kunde2", "new2", ""),
    ))
    manifest = {"artifacts": [{"target": "kunde_held"}],
                "excluded": [{"volume": "kunde_left-out"}]}
    found = rs.new_volumes(listing + "\n", "kunde", manifest, repo, {"old", "papaia-revocations"})
    assert found == rs.NewVolumes(
        drop=("kunde_new", "spelled-out-new"),
        keep=("kunde_copy", "kunde_labelled", "kunde_work-erasure"))
    assert rs.new_volumes("\n", "kunde", manifest, repo, set()) == rs.NewVolumes((), ())


# ── the volumes of the add-ons R0 does not hold ─────────────────────────────


def _addon_volumes(tmp_path: Path, volumes: dict[str, str], *, compose: dict | None = None,
                   journal=None, manifest: dict | None = None) -> dict[str, tuple[str, str]]:
    """name -> (kind, detail) for `flow` and `twin`, which R0 does not hold, next to `wiki`,
    which it does, and `old`, which was removed."""
    addons = {
        "flow": compose or {"volumes": {"db": {}, "erasure": {}}},
        "twin": {"volumes": {"db": {}}},
        "wiki": {"volumes": {"db": {}, "shared": {"name": "flow_shared"}}},
        "old": {"volumes": {"db": {}}},
    }
    config = _config(tmp_path, "COMPOSE_PROJECT_NAME=kunde\n", [
        {"name": name, "path": f"../{name}", "project": name, "active": name != "old"}
        for name in addons])
    repo = tmp_path / "papaia"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {}, "volumes": {"qdrant": {}}}), encoding="utf-8")
    for name, document in addons.items():
        (tmp_path / name).mkdir()
        (tmp_path / name / "docker-compose.yml").write_text(
            yaml.safe_dump({"services": {}, **document}), encoding="utf-8")
    listing = "".join(f"{label}\t{name}\n" for name, label in volumes.items())
    rows = rs.addon_volumes(
        config, repo, {"core_project": "kunde", "addons": ["wiki"], **(manifest or {})}, listing,
        journal or (lambda name: None))
    return {row.name if row.name != "-" else row.addon: (row.kind, row.detail) for row in rows}


def test_only_the_volumes_of_the_add_ons_without_a_restore_point_go(tmp_path):
    found = _addon_volumes(tmp_path, {
        "flow_db": "", "twin_db": "twin",          # with and without the label of Compose
        "wiki_db": "", "old_db": "", "old_x": "old", "kunde_qdrant": "", "kunde_db": "kunde",
        "other_flow_db": "", "unrelated": "",
    })
    # With the label it has now, which it must still have when it is deleted.
    assert found == {"flow_db": ("DROP", ""), "twin_db": ("DROP", "twin")}


def test_a_volume_somebody_else_may_own_stays_and_is_named(tmp_path):
    found = _addon_volumes(tmp_path, {
        "flow_db": "other", "flow_shared": "", "flow_erasure": "", "flow_left": ""},
        compose={"volumes": {"db": {}, "shared": {}, "erasure": {}}},
        manifest={"artifacts": [{"target": "flow_erasure"}]})
    assert {name: kind for name, (kind, _why) in found.items()} == {
        "flow_db": "KEEP", "flow_shared": "KEEP", "flow_erasure": "KEEP", "flow_left": "KEEP"}
    assert "Compose project other" in found["flow_db"][1]
    assert "add-on wiki uses it" in found["flow_shared"][1]
    assert "restore point names it" in found["flow_erasure"][1]


@pytest.mark.parametrize("key", [("erasure", "flow_erasure"), ("erasure", "")])
@pytest.mark.parametrize("label", ["", "flow"])
def test_the_copy_of_an_erasure_journal_stays(tmp_path, key, label):
    found = _addon_volumes(
        tmp_path, {"flow_db": "", "flow_erasure": label},
        journal=lambda name: erasure_targetless.Volumes(keep=key) if name == "flow" else None)
    assert found == {"flow_db": ("DROP", ""), "flow_erasure": ("JOURNAL", label)}


def test_a_copy_that_cannot_be_told_apart_keeps_every_volume(tmp_path):
    found = _addon_volumes(
        tmp_path, {"flow_db": "", "flow_erasure": "flow", "twin_db": ""},
        journal=lambda name: erasure_targetless.Volumes(problem="no such key")
        if name == "flow" else None)
    assert {name: kind for name, (kind, _why) in found.items()} == {
        "flow_db": "KEEP", "flow_erasure": "KEEP", "twin_db": "DROP"}


def test_one_add_on_that_cannot_be_told_does_not_hide_the_others(tmp_path):
    found = _addon_volumes(tmp_path, {"flow_db": "", "twin_db": ""},
                           compose={"volumes": {"db": {"name": "${X:?}"}}})
    assert found["flow"][0] == "UNKNOWN" and "cannot be told" in found["flow"][1]
    assert found["twin_db"] == ("DROP", "")
