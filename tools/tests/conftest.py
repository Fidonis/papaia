from __future__ import annotations

import shutil
from pathlib import Path

import audit_row_check
import pytest
import runtime_helpers
from stack_helpers import build_stack

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _no_audit_delivery(monkeypatch):
    """No command of a test delivers papaia-ctl's outbox at its end
    (lib/audit_delivery.py); test_audit_delivery.py turns it on where it is the point."""
    monkeypatch.setenv("PAPAIA_CTL_NO_AUDIT_DELIVERY", "1")


@pytest.fixture(autouse=True)
def _generated_overrides_carry_the_marker(monkeypatch):
    """Every Compose override papaia-ctl writes into `overrides/` or `overrides/addons/`
    starts with common.GENERATED_MARKER (ADR 0039). A generator that writes through
    `common.atomic_write` without the helper fails the test that exercises it; the files
    an operator adds by hand are never written through it."""
    from lib import common, overlay_drift

    real = common.atomic_write

    def checked(path, content, *, mode=common.SHARED_FILE_MODE):
        path = Path(path)
        folder = path.parent.parts[-2:]
        generated = (
            path.name.startswith("docker-compose.")
            and path.name.endswith(".override.yml")
            and (folder[-1:] == ("overrides",) or folder == ("overrides", "addons"))
        )
        assert not generated or common.is_generated_override(content), (
            f"{path.name} is written without the marker line (common.generated_override_text)"
        )
        # The check of an earlier release's files (lib/overlay_drift.py, legacy_generated)
        # must know the name too: a file at a name a generator writes is never the operator's.
        assert not generated or overlay_drift.legacy_generated(
            path.name, addons_folder=folder == ("overrides", "addons"), registered=None
        ), f"{path.name} is a generator's name that overlay_drift.legacy_generated does not know"
        real(path, content, mode=mode)

    monkeypatch.setattr(common, "atomic_write", checked)


@pytest.fixture(autouse=True)
def _suite_addons_come_from_a_release(request: pytest.FixtureRequest, monkeypatch):
    """The fixtures install add-ons named like modules of the suite (`qdrant`, `paperless`,
    `probe`) from trees no signed bill of materials names. Every test but those marked
    `real_provenance` takes them as files of a release (lib/provenance.py);
    test_provenance.py checks the rule itself."""
    if request.node.get_closest_marker("real_provenance") is not None:
        return
    from lib import provenance

    real = provenance.verdict

    def proven(name, addon_path, repo_root, config_dir, env):
        found = real(name, addon_path, repo_root, config_dir, env)
        if name in provenance.platform_parts():
            return found
        if found.reserved or name in provenance.OWN_REPOSITORY_ADDONS:
            return provenance.Verdict(name, True, True, "a release (test fixture)")
        return found

    monkeypatch.setattr(provenance, "verdict", proven)


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "real_provenance: the test judges add-ons named like modules of the suite by their "
        "files, as an installation does (lib/provenance.py)",
    )
    config.addinivalue_line(
        "markers",
        "refused_audit_rows: the test leaves papaia.audit/1 rows papaia-audit refuses on "
        "purpose (audit_row_check.py)",
    )
    config.addinivalue_line(
        "markers",
        "old_journal_lines: the test leaves lines in the host's audit journal that are not "
        "papaia.host-journal/1 on purpose, as a core before it wrote them (audit_row_check.py)",
    )


@pytest.fixture(autouse=True)
def _audit_rows_follow_the_schema(request: pytest.FixtureRequest):
    """Every papaia.audit/1 row a test leaves below its tmp_path is one papaia-audit takes
    (audit_row_check.py): a writer of the core with a value outside the schema fails the
    test that exercises it, not a host's ingest. Every line it leaves in a host audit
    journal is papaia.host-journal/1."""
    root = None
    if "tmp_path" in request.fixturenames:
        root = request.getfixturevalue("tmp_path")
    yield
    if root is None or request.node.get_closest_marker("refused_audit_rows") is not None:
        return
    rep = getattr(request.node, "rep_call", None)
    if rep is not None and rep.failed:
        return
    files = audit_row_check.jsonl_files(root)
    refused = audit_row_check.refused_rows(root, files)
    assert not refused, "audit rows papaia-audit would refuse:\n" + "\n".join(refused[:20])
    if request.node.get_closest_marker("old_journal_lines") is None:
        off = audit_row_check.journal_lines_off_format(root, files)
        assert not off, ("lines of the host's audit journal outside papaia.host-journal/1:\n"
                         + "\n".join(off[:20]))


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo):
    report = yield
    if report.when == "call":
        item.rep_call = report  # type: ignore[attr-defined]
    return report


@pytest.fixture
def repo_root(tmp_path: Path) -> Path:
    """A synthetic repo root (mirroring src/ + tools/deployment.template.yaml
    + CHANGELOG.md) copied into a tmp dir per test, so tests can freely
    write into it without mutating the checked-in fixture or the real repo."""
    dest = tmp_path / "repo"
    shutil.copytree(FIXTURES_DIR / "repo", dest)
    return dest


@pytest.fixture
def config_dir(tmp_path: Path) -> Path:
    return tmp_path / "papaia-config"


@pytest.fixture
def stack(tmp_path: Path) -> dict[str, Path]:
    """A synthetic checkout with core fragments, a config dir and one active
    add-on; see stack_helpers.build_stack."""
    return build_stack(tmp_path)


@pytest.fixture(autouse=True)
def _no_real_launchd(monkeypatch: pytest.MonkeyPatch) -> None:
    """`setup`, `start` and `stop` remove a launchd job of the native LocalAI when they find
    its plist below the user's home. On a Mac with such a job a test must not reach the real
    launchctl: tests that exercise launchd patch this back and pass a fake runner."""
    from lib import localai_native

    monkeypatch.setattr(
        localai_native, "launchd_host", lambda: (False, "launchd is not used in tests")
    )


@pytest.fixture(autouse=True)
def _no_real_docker_for_the_npm_owner(monkeypatch: pytest.MonkeyPatch) -> None:
    """The NPM provisioning asks `docker ps` which container publishes NPM_API_LOCAL_PORT.
    A test must not depend on the containers of the machine it runs on (a developer's own
    stack publishes 8181): without a statement of its own, Docker cannot be asked."""
    from lib import npm_provision

    monkeypatch.setattr(npm_provision, "_published_by", lambda port: None)


@pytest.fixture(scope="session")
def ctl_wheelhouse(request: pytest.FixtureRequest, tmp_path_factory) -> Path:
    """The wheels of tools/runtime.lock for this platform, downloaded once by hash."""
    cache = getattr(request.config, "cache", None)
    folder = Path(cache.mkdir("ctl-runtime")) if cache else tmp_path_factory.mktemp("ctl")
    return runtime_helpers.wheelhouse(folder)


@pytest.fixture(scope="session", autouse=True)
def _ctl_runtime(ctl_wheelhouse: Path) -> None:
    """tools/papaia-ctl runs lib.cli from tools/.runtime/current only; give this checkout the
    environment `papaia-ctl setup` would build (reused when it is already there)."""
    runtime_helpers.ensure_checkout_runtime(ctl_wheelhouse)
