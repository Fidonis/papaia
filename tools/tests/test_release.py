"""The release 1.16.2: version, manager, Me and workplace pins, modules, start check and notes.

The core is the release of suite 1.16.2, no candidate: it accepts no test trust anchor
(ADR 0030). Its compose files pin the manager, Me, the workplace and the connection registry
of that suite, its matrix row and kit file name the same modules, the start check verifies the
pinned manager against a signed bill of materials of suite 1.16.2, and the architecture
document, the README and the changelog name the same versions (PLT-37-A4). A patch release keeps
the compatibility of its line: core 1.16.2 belongs to the matrix row and the kit file of suite
1.16.0 (ROW), its bill of materials is suite 1.16.2. Studio, Flow and the assistant vendor kit
0.6.0 and are part of the suite; Data stays out as it stayed out of the suites 1.12.0 to
1.15.0.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from test_images import FakeRegistry, _bom, _core, _image, _new_keypair

from lib import images, release_day, release_version, semver, suite

REPO = Path(__file__).resolve().parents[2]
RELEASE = "1.16.2"
SUITE = "1.16.2"
# The matrix row and the kit file the patch release keeps.
ROW = "1.16.0"
# The patch release before this one.
PATCH_BEFORE = "1.16.1"
RELEASE_MANAGER = "1.14.1"
# The row before: core 1.16.2 accepts the suites 1.16.0 and 1.15.0.
BEFORE = "1.15.0"
# The last row before 1.16.0 that names Studio, Data, Flow and the assistant.
LAST_LISTED = "1.11.0"
MANAGER = "ghcr.io/fidonis/papaia-manager"
ME = "ghcr.io/fidonis/papaia-me"
# Modules the core pins in its own profiles, and the modules that join again as add-ons.
CORE_MODULES = {"papaia-me", "papaia-work"}
JOINING = {"papaia-studio", "papaia-flow", "papaia-assist"}
MODULES = CORE_MODULES | JOINING
LEFT_OUT = {"papaia-data"}
OWN_IMAGES = ("papaia-audit", "papaia-chat-relay", "papaia-docker-gate", "papaia-egress",
              "papaia-extract", "papaia-lifecycle", "papaia-memory", "papaia-people",
              "papaia-replay", "papaia-websearch")
# Published module images the release pins by their release digest; the changelog entry
# names each of them.
PUBLISHED = ("papaia-me", "papaia-work-bff", "papaia-work-web")


def _service_image(rel: str, service: str) -> str:
    doc = yaml.safe_load((REPO / rel).read_text("utf-8"))
    return doc["services"][service]["image"]


def _manager_pin() -> str:
    return _service_image("src/manager/docker-compose.yml", "papaia-manager")


def _manager_version() -> str:
    tag = images.parse_ref(_manager_pin()).tag
    assert tag is not None
    return tag


def test_the_core_is_the_release_of_suite_1_16_2():
    version = images.core_version(REPO)

    assert version == RELEASE
    assert not images.is_candidate(version)
    assert not semver.parse_version(version).prerelease
    assert images.suite_version(version) == SUITE
    assert images.bom_path(REPO, version) == REPO / "compat" / f"suite-{SUITE}.yaml"


def test_the_tag_v1_16_2_passes_the_release_version_check():
    """The job release-version of the tag run (.github/workflows/images.yml) accepts it."""
    assert release_version.check(REPO, f"v{RELEASE}") == RELEASE


def test_the_manager_is_pinned_by_digest_in_the_range_of_suite_1_16_0():
    pin = _manager_pin()
    ref = images.parse_ref(pin)
    row, _ = suite.matrix_rows(suite.load_matrix(REPO), RELEASE)

    assert images.pin_problem(pin) is None
    assert ref.registry == "ghcr.io" and ref.repository == "fidonis/papaia-manager"
    assert row is not None and row["suite"] == ROW and row["status"] == "released"
    assert _manager_version() == RELEASE_MANAGER
    assert semver.satisfies(_manager_version(), row["versions"]["manager"])
    assert not semver.parse_version(_manager_version()).prerelease


def test_me_is_pinned_by_digest_in_the_range_of_suite_1_16_0():
    pin = _service_image("src/infra/me/docker-compose.yml", "me-web")
    ref = images.parse_ref(pin)
    row, _ = suite.matrix_rows(suite.load_matrix(REPO), RELEASE)

    assert images.pin_problem(pin) is None
    assert f"{ref.registry}/{ref.repository}" == ME and ref.tag is not None
    assert row is not None and semver.satisfies(ref.tag, row["versions"]["papaia-me"])
    assert not semver.parse_version(ref.tag).prerelease


def test_the_workplace_is_pinned_by_digest_in_the_range_of_suite_1_16_0():
    row, _ = suite.matrix_rows(suite.load_matrix(REPO), RELEASE)
    tags = set()
    for service, name in (("work-web", "papaia-work-web"), ("papaia-work-bff", "papaia-work-bff")):
        pin = _service_image("src/infra/work/docker-compose.yml", service)
        ref = images.parse_ref(pin)
        assert images.pin_problem(pin) is None
        assert ref.repository == f"fidonis/{name}" and ref.tag is not None
        assert row is not None and semver.satisfies(ref.tag, row["versions"]["papaia-work"])
        assert not semver.parse_version(ref.tag).prerelease
        tags.add(ref.tag)
    # work-web serves the front end whose files work-bff links: one release for both.
    assert len(tags) == 1


def test_no_image_waits_for_the_release_day():
    assert release_day.load(REPO) == []


def test_the_row_and_the_kit_file_of_suite_1_16_0_name_the_modules():
    row, before = suite.matrix_rows(suite.load_matrix(REPO), RELEASE)
    kit = yaml.safe_load((REPO / "compat" / "suite-kit.yaml").read_text("utf-8"))

    assert row is not None and row["suite"] == ROW and row["addon_api"]["current"] == 32
    assert MODULES <= set(row["versions"])
    assert kit["suite"] == ROW
    assert {r["name"] for r in kit["repos"] if r["role"] == "module"} == MODULES
    assert before is not None and before["suite"] == BEFORE
    assert CORE_MODULES <= set(before["versions"])
    assert "espocrm" in row["versions"] and "espocrm" in before["versions"]


def test_studio_flow_and_the_assistant_join_again_and_data_stays_out():
    """The row of core 1.16.0 names Studio, Flow and the assistant, the row before does not. So
    `upgrade` refuses an active papaia-studio 0.2.0, papaia-flow 0.1.0 or papaia-assist 0.1.0: it
    is removed before the upgrade and installed anew after it (docs/deployment.md, "Studio, Flow
    and the assistant on the way to 1.16.0"). Data is named by neither row; `addon check` judges an
    installed one by the add-on contract alone and notes that the matrix lists no version."""
    matrix = suite.load_matrix(REPO)
    row, before = suite.matrix_rows(matrix, RELEASE)
    (last,) = [r for r in matrix["suites"] if r["suite"] == LAST_LISTED]

    assert row is not None and before is not None
    assert JOINING | LEFT_OUT <= set(matrix["components"])
    assert JOINING.isdisjoint(before["versions"])
    assert LEFT_OUT.isdisjoint(row["versions"])
    assert LEFT_OUT.isdisjoint(before["versions"])
    assert JOINING | LEFT_OUT <= set(last["versions"])
    for name, earlier in (("papaia-studio", "0.2.0"), ("papaia-flow", "0.1.0"),
                          ("papaia-assist", "0.1.0")):
        assert not semver.satisfies(earlier, row["versions"][name])


def _release_core(tmp_path: Path, keypair: tuple[Path, str], manager: str) -> Path:
    """A release checkout whose signed bill of materials of suite 1.16.2 lists
    `manager` (a pinned reference) as the image of the manager."""
    ref = images.parse_ref(manager)
    bom = _bom(keypair[1], [], version=SUITE)
    entry = _image(MANAGER, ref.tag or "", ref.digest or "")
    (row,) = [r for r in bom["repos"] if r["role"] == "manager"]
    row.update(version=ref.tag, tag=f"v{ref.tag}", containers=1, images=[entry])
    bom["totals"] = {"containers": 1, "images": 1}
    root = _core(tmp_path, keypair, bom=bom, version=SUITE)
    (root / "VERSION").write_text(f"{RELEASE}\n", encoding="utf-8")
    return root


def test_the_start_check_accepts_the_pinned_manager_under_suite_1_16_2(tmp_path):
    keypair = _new_keypair(tmp_path)
    pin = _manager_pin()
    ref = images.parse_ref(pin)
    root = _release_core(tmp_path, keypair, pin)
    registry = FakeRegistry()
    registry.add_signature(ref.registry, ref.repository, ref.digest, keypair[0], tmp_path)

    bom = images.load_trusted_bom(root)

    assert bom["suite"] == SUITE
    (manager,) = [r for r in bom["repos"] if r["role"] == "manager"]
    row, _ = suite.matrix_rows(suite.load_matrix(REPO), RELEASE)
    assert semver.satisfies(manager["version"], row["versions"]["manager"])
    assert images.verify_images([pin], bom, registry=registry) == []


def test_the_start_check_refuses_a_manager_the_bill_of_materials_does_not_list(tmp_path):
    keypair = _new_keypair(tmp_path)
    old = f"{MANAGER}:1.7.0@sha256:{'9' * 64}"
    root = _release_core(tmp_path, keypair, old)
    pin = _manager_pin()
    ref = images.parse_ref(pin)
    registry = FakeRegistry()
    registry.add_signature(ref.registry, ref.repository, ref.digest, keypair[0], tmp_path)

    problems = images.verify_images([pin], images.load_trusted_bom(root), registry=registry)

    assert [p.ref for p in problems] == [pin]


def _architecture_field(name: str) -> str:
    text = (REPO / "docs/architecture.md").read_text("utf-8")
    match = re.search(rf"^\| \*\*{re.escape(name)}\*\* \| (.+?) \|$", text, re.M)
    assert match, f"docs/architecture.md has no field {name}"
    return match.group(1)


def test_the_architecture_document_names_the_release_and_its_manager():
    assert _architecture_field("Version") == RELEASE
    assert _architecture_field("Manager") == f"papaia-manager {RELEASE_MANAGER}"
    assert _architecture_field("Status") == f"Active — describes the {RELEASE} release as built"


def test_the_readme_names_the_release():
    text = (REPO / "README.md").read_text("utf-8")

    assert f"This is the **{RELEASE}** release:" in text
    assert "release candidate of" not in text


@pytest.fixture(scope="module")
def changelog_entry() -> str:
    text = (REPO / "CHANGELOG.md").read_text("utf-8")
    match = re.search(rf"^## \[{re.escape(RELEASE)}\] - \d{{4}}-\d{{2}}-\d{{2}}$(.*?)^## \[",
                      text, re.M | re.S)
    assert match, f"CHANGELOG.md has no entry for {RELEASE}"
    return match.group(1)


def test_the_changelog_has_an_entry_for_the_release(changelog_entry):
    assert f"papaia-manager {RELEASE_MANAGER}" in changelog_entry
    for name in OWN_IMAGES + PUBLISHED:
        assert name in changelog_entry
    for name in sorted(MODULES | LEFT_OUT):
        assert name in changelog_entry
    assert "tools/check-image-pins" in changelog_entry
    assert f"compat/suite-{SUITE}.yaml" in changelog_entry


def test_the_release_entry_follows_unreleased_and_no_candidate_is_listed():
    """The candidate was never published; the changelog mirrors the published releases."""
    text = (REPO / "CHANGELOG.md").read_text("utf-8")
    headings = re.findall(r"^## \[([^\]]+)\]", text, re.M)

    assert headings[:3] == ["Unreleased", RELEASE, PATCH_BEFORE]
    assert not any("-rc." in heading for heading in headings)
