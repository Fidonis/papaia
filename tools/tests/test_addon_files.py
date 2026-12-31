"""The list of the files of the suite's add-ons (compat/addon-files.yaml, addon_files.py)."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest
import yaml

import addon_files
from lib import provenance, suite

REPO_ROOT = Path(__file__).resolve().parents[2]
COMMIT = "c" * 40


def _tar(files: dict[str, bytes], commit: str | None = COMMIT, link: str | None = None):
    out = io.BytesIO()
    headers = {"comment": commit} if commit else {}
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT,
                      pax_headers=headers) as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo(link)
            info.type, info.linkname = tarfile.SYMTYPE, "x"
            archive.addfile(info)
    out.seek(0)
    return out


def test_the_list_covers_every_add_on_of_the_bills_of_materials():
    """Release gate 10: a release of the suite whose add-ons are not listed would have the
    core refuse them."""
    listed = provenance.load_list(REPO_ROOT)
    releases = provenance.releases(REPO_ROOT)
    assert releases
    for release in releases:
        own = release.repository in provenance.OWN_REPOSITORY_ADDONS
        if release.role == provenance.MODULE_REPO_ROLE and not own:
            continue  # a module of a core profile (papaia-me, papaia-work): no add-on
        assert (release.repository, release.commit) in listed, release


def test_the_list_holds_nothing_no_bill_of_materials_names():
    named = {(r.repository, r.commit) for r in provenance.releases(REPO_ROOT)}
    bills = {p.name for p in (REPO_ROOT / "compat").glob("suite-*.yaml")}
    if f"suite-{(REPO_ROOT / 'VERSION').read_text().strip()}.yaml" not in bills:
        pytest.skip("the bill of materials of this release is not made yet")
    assert set(provenance.load_list(REPO_ROOT)) <= named


def test_the_list_is_as_the_tool_writes_it():
    text = (REPO_ROOT / provenance.LIST_PATH).read_text(encoding="utf-8")
    for release in yaml.safe_load(text)["releases"]:
        again = addon_files.updated(
            text, release["repository"], release["version"], release["commit"],
            release["addons"],
        )
        assert again == text


def test_an_archive_gives_the_add_ons_of_the_suite_and_nothing_else():
    commit, addons = addon_files.read_archive(
        _tar({
            "README.md": b"x",
            "qdrant/papaia-app.yaml": b"name: qdrant\n",
            "qdrant/.env.example": b"A=1\n",
            "n8n/papaia-app.yaml": b"name: n8n\n",
        }),
        "papaia-addons",
        REPO_ROOT,
    )
    assert commit == COMMIT
    assert {name: sorted(files) for name, files in addons.items()} == {
        "qdrant": [".env.example", "papaia-app.yaml"]
    }


def test_a_module_repository_gives_its_add_on_folder():
    _, addons = addon_files.read_archive(
        _tar({"src.py": b"x", "deploy/papaia-addon/papaia-app.yaml": b"name: papaia-flow\n"}),
        "papaia-flow",
        REPO_ROOT,
    )
    assert {name: sorted(files) for name, files in addons.items()} == {
        "papaia-flow": ["papaia-app.yaml"]
    }


@pytest.mark.parametrize(
    ("archive", "says"),
    [
        (lambda: _tar({"qdrant/papaia-app.yaml": b"x"}, commit=None), "names no commit"),
        (lambda: _tar({"qdrant/papaia-app.yaml": b"a\r\n"}), "CRLF"),
        (lambda: _tar({"qdrant/papaia-app.yaml": b"x", "qdrant/.env": b"A=1"}), "no .env file"),
        (lambda: _tar({"qdrant/papaia-app.yaml": b"x"}, link="qdrant/l"), "neither a file"),
        (lambda: _tar({"n8n/papaia-app.yaml": b"x"}), "no add-on of the suite"),
    ],
    ids=["no-commit", "crlf", "env-file", "link", "none"],
)
def test_an_archive_that_is_no_release_is_refused(archive, says):
    with pytest.raises(addon_files.ListError, match=says):
        addon_files.read_archive(archive(), "papaia-addons", REPO_ROOT)


PREVIOUS = "b" * 40
SHIPPED = ("espocrm", "paperless", "paperless-connect", "qdrant", "qdrant-connect",
           "qdrant-ingest")
FLOW = "9" * 40


@pytest.fixture
def candidate(tmp_path):
    """A core checkout before the signature: a matrix with the suites 9.0.0 (released, its bill
    in the checkout) and 9.1.0, whose row moves `qdrant` and brings Flow, and the list."""
    compat = tmp_path / "compat"
    compat.mkdir()
    matrix = yaml.safe_load((REPO_ROOT / suite.MATRIX_PATH).read_text(encoding="utf-8"))
    last = matrix["suites"][-1]

    def row(version: str, core: str, **versions) -> dict:
        return {**last, "suite": version, "core": core, "versions": versions}

    matrix["suites"] += [
        row("9.0.0", ">=9.0.0,<9.1.0", manager=">=1.0.0,<2.0.0", qdrant=">=3.0.0,<4.0.0"),
        row("9.1.0", ">=9.1.0,<9.2.0", manager=">=1.0.0,<2.0.0", qdrant=">=4.0.0,<5.0.0",
            **{"papaia-flow": ">=0.3.0,<0.4.0"}),
    ]
    (tmp_path / suite.MATRIX_PATH).write_text(yaml.safe_dump(matrix), encoding="utf-8")
    files = {"papaia-app.yaml": "1" * 64}
    text = None
    for repository, version, commit, names in (
        ("papaia-addons", "1.7.0", PREVIOUS, SHIPPED),
        ("papaia-addons", "1.8.0", COMMIT, SHIPPED),
        ("papaia-flow", "0.3.0", FLOW, ("papaia-flow",)),
    ):
        text = addon_files.updated(
            text, repository, version, commit, {name: files for name in names})
    (tmp_path / provenance.LIST_PATH).write_text(text, encoding="utf-8")
    _bill(tmp_path, "9.0.0", ("papaia-addons", "addon", "1.7.0", PREVIOUS))
    _kit(tmp_path, "9.0.0")
    return tmp_path


def _kit(root: Path, version: str, *modules: str) -> None:
    """compat/suite-kit.yaml of suite `version`: its repositories have no commit."""
    names = ["papaia", "papaia-manager", "papaia-me", "papaia-addons", *modules]
    (root / addon_files.KIT_PATH).write_text(yaml.safe_dump(
        {"suite": version, "repos": [{"name": n, "role": "module"} for n in names]}),
        encoding="utf-8")


ADDONS = ("papaia-addons", "addon", "1.8.0", COMMIT)
MODULE = ("papaia-flow", "module", "0.3.0", FLOW)


def _bill(root: Path, version: str, *repos: tuple[str, str, str, str]) -> Path:
    """An unsigned bill of materials of suite `version`."""
    others = [("papaia-manager", "manager", "1.5.0", "d" * 40),
              ("papaia", "core", version, "e" * 40)]
    path = root / "compat" / f"suite-{version}.yaml"
    path.write_text(yaml.safe_dump({"suite": version, "repos": [
        {"name": n, "role": r, "version": v, "commit": c}
        for n, r, v, c in [*repos, *others]]}), encoding="utf-8")
    return path


def _check(root: Path, version: str, *repos) -> int:
    return addon_files.main([f"--check={_bill(root, version, *repos)}", f"--repo-root={root}"])


def test_the_check_before_the_signature_passes_a_bill_that_fits_row_and_list(candidate, capsys):
    assert _check(candidate, "9.1.0", ADDONS, MODULE) == 0
    # What was compared, for the person who signs.
    said = capsys.readouterr().out
    assert f"papaia-addons 1.8.0 {COMMIT}" in said and f"papaia-flow 0.3.0 {FLOW}" in said
    # A patch of the suite is judged by the row of its minor.
    assert _check(candidate, "9.1.1", ADDONS, MODULE) == 0, capsys.readouterr().err


@pytest.mark.parametrize(("version", "repos", "says"), [
    ("9.2.0", (ADDONS, MODULE), "has no row for suite 9.2.0"),
    ("9.1.0", (ADDONS,), "papaia-flow: the row of suite 9.1.0 names it"),
    ("9.1.0", (MODULE,), "names no add-on repository"),
    ("9.1.0", (ADDONS, (*MODULE[:3], "f" * 40)), f"papaia-flow {'f' * 40}: no entry"),
    ("9.1.0", ((*ADDONS[:3], "f" * 40), MODULE), f"papaia-addons {'f' * 40}: no entry"),
    ("9.1.0", ((*ADDONS[:3], PREVIOUS), MODULE), "the entry is that of version 1.7.0"),
    ("9.1.0", ((*ADDONS[:2], "1.7.0", PREVIOUS), MODULE),
     "the commit suite 9.0.0 delivered, although the row of suite 9.1.0 moves qdrant"),
    ("9.1.0", (ADDONS, (*MODULE[:2], "0.2.0", FLOW)), "papaia-flow 0.2.0 is outside"),
], ids=["no-row", "module-not-in-bill", "no-add-ons", "module-not-listed", "commit-not-listed",
        "older-commit-new-version", "older-release", "outside-the-row"])
def test_the_check_before_the_signature_is_red(candidate, capsys, version, repos, says):
    assert _check(candidate, version, *repos) == 1
    assert says in capsys.readouterr().err


def test_a_module_the_kit_file_of_the_suite_names_is_in_the_row_and_the_bill(candidate, capsys):
    _kit(candidate, "9.1.0", "papaia-flow")
    assert _check(candidate, "9.1.0", ADDONS, MODULE) == 0, capsys.readouterr().err
    assert _check(candidate, "9.1.1", ADDONS, MODULE) == 0, capsys.readouterr().err
    _kit(candidate, "9.1.0", "papaia-flow", "papaia-studio")
    assert _check(candidate, "9.1.0", ADDONS, MODULE) == 1
    assert "papaia-studio: compat/suite-kit.yaml names it, the row of suite 9.1.0 does not" in (
        capsys.readouterr().err)
    # A file of another suite says nothing about this one.
    _kit(candidate, "9.0.0", "papaia-studio")
    assert _check(candidate, "9.1.0", ADDONS, MODULE) == 0, capsys.readouterr().err


@pytest.mark.parametrize("name", ["qdrant-ingest", "paperless-connect"])
def test_the_check_names_an_add_on_the_row_does_not_name(candidate, capsys, name):
    path = candidate / provenance.LIST_PATH
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    del next(r for r in doc["releases"] if r["commit"] == COMMIT)["addons"][name]
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert _check(candidate, "9.1.0", ADDONS, MODULE) == 1
    assert f"papaia-addons {COMMIT}: the entry lacks add-on {name}" in capsys.readouterr().err


def test_the_check_names_an_add_on_of_the_row_the_entry_lacks(candidate, capsys):
    path = candidate / provenance.LIST_PATH
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    entry = next(r for r in doc["releases"] if r["commit"] == COMMIT)
    entry["addons"] = {"paperless": entry["addons"]["qdrant"]}
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert _check(candidate, "9.1.0", ADDONS, MODULE) == 1
    assert f"papaia-addons {COMMIT}: the entry lacks add-on qdrant" in capsys.readouterr().err


def test_a_suite_that_moves_no_add_on_may_deliver_the_same_release(candidate, capsys):
    path = candidate / suite.MATRIX_PATH
    matrix = yaml.safe_load(path.read_text(encoding="utf-8"))
    matrix["suites"][-1]["versions"]["qdrant"] = ">=3.0.0,<4.0.0"
    path.write_text(yaml.safe_dump(matrix), encoding="utf-8")
    old = ("papaia-addons", "addon", "1.7.0", PREVIOUS)
    assert _check(candidate, "9.1.0", old, MODULE) == 0, capsys.readouterr().err


def test_a_bill_that_cannot_be_read_ends_with_two(candidate):
    broken = candidate / "broken.yaml"
    for text in ("suite: x\n", "[", ""):
        broken.write_text(text, encoding="utf-8")
        assert addon_files.main([f"--check={broken}", f"--repo-root={candidate}"]) == 2


def test_the_released_bill_of_this_checkout_passes_the_check():
    bill = REPO_ROOT / "compat" / "suite-1.15.0.yaml"
    assert addon_files.main([f"--check={bill}"]) == 0
