"""Vulnerability gate of the own images (lib/image_scan.py, security/exceptions.yaml).

The CI job `images` builds every own image, scans each platform of the built digest
with Trivy and runs this gate over the report:

- a critical or high finding with a fix fails; a finding without a fix passes and is
  listed in no-fix.txt and the step summary;
- for an own image a critical finding with a fix always fails, a high one passes only
  with an unexpired, dated entry in security/exceptions.yaml;
- for a third-party image only a digest-scoped entry of at most 14 days waives a
  finding with a fix;
- an image the core pins but does not build (image-scan.yml) is gated when the project
  publishes it (ghcr.io/fidonis/), like a third-party image with entries scoped to the
  digest that never name CRITICAL, and only counted otherwise;
- an expired entry fails, and so does an exception file with an unknown field.

Trivy is replaced by a recording runner here; the CI job runs the pinned image.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

from lib import image_scan, own_images

TOOLS = Path(__file__).resolve().parents[1]
REPO = TOOLS.parent
FIXTURES = Path(__file__).parent / "fixtures" / "trivy"
TODAY = date(2026, 11, 22)
DIGEST = "sha256:" + "1" * 64
PREFIX = "localhost:5000/unpublished/"
ARTIFACT = f"{PREFIX}ghcr.io/fidonis/papaia-egress@{DIGEST}"


def _vuln(vid: str, package: str, severity: str, fixed: str | None = "1.1",
          **extra) -> dict:
    """A finding; `fixed=None` is a finding without a fix."""
    vuln = {"VulnerabilityID": vid, "PkgName": package, "Severity": severity,
            "InstalledVersion": "1.0", **extra}
    if fixed is not None:
        vuln["FixedVersion"] = fixed
    return vuln


def _report(path: Path, vulns: list[dict], artifact: str = ARTIFACT) -> Path:
    doc = {
        "SchemaVersion": 2,
        "ArtifactName": artifact,
        "ArtifactType": "container_image",
        "Results": [
            {"Target": "debian 13.2", "Class": "os-pkgs", "Type": "debian",
             "Vulnerabilities": vulns},
            {"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg"},
        ],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _entry(**overrides) -> dict:
    entry = {
        "id": "CVE-2026-1001",
        "package": "libexample",
        "severity": "HIGH",
        "reason": "The service never loads the affected library code path.",
        "expires": TODAY + timedelta(days=30),
        "approved_by": "security officer",
    }
    entry.update(overrides)
    return entry


def _exceptions(path: Path, entries: list[dict], **top) -> Path:
    doc = {"version": 1, "exceptions": entries, **top}
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _gate(tmp_path: Path, vulns: list[dict], entries: list[dict]) -> list[str]:
    accepted = image_scan.load_exceptions(_exceptions(tmp_path / "exc.yaml", entries), TODAY)
    artifact, findings = image_scan.read_report(_report(tmp_path / "r.json", vulns))
    assert artifact == ARTIFACT
    return image_scan.gate(findings, accepted, TODAY)


# ── the gate ─────────────────────────────────────────────────────────────────


def test_a_seeded_critical_vulnerability_fails_the_gate(tmp_path: Path):
    problems = _gate(tmp_path, [_vuln("CVE-2026-1001", "libexample", "CRITICAL")], [])

    assert len(problems) == 1
    assert "CRITICAL CVE-2026-1001 in libexample" in problems[0]


def test_a_critical_finding_fails_even_when_an_entry_names_it(tmp_path: Path):
    # An entry for a critical finding cannot be written (see the refusals below), so
    # an entry for the same id and package as HIGH does not let it through either.
    problems = _gate(tmp_path, [_vuln("CVE-2026-1001", "libexample", "CRITICAL")], [_entry()])

    assert len(problems) == 1 and "CRITICAL" in problems[0]


def test_a_high_finding_fails_without_an_entry(tmp_path: Path):
    problems = _gate(tmp_path, [_vuln("CVE-2026-1001", "libexample", "HIGH")], [])

    assert len(problems) == 1
    assert "HIGH CVE-2026-1001 in libexample" in problems[0]
    assert "security/exceptions.yaml" in problems[0]


def test_a_high_finding_passes_with_an_unexpired_entry(tmp_path: Path):
    assert _gate(tmp_path, [_vuln("CVE-2026-1001", "libexample", "HIGH")], [_entry()]) == []


def test_an_entry_may_name_the_source_package(tmp_path: Path):
    vuln = _vuln("CVE-2026-1001", "libexample1", "HIGH", SrcName="libexample")

    assert _gate(tmp_path, [vuln], [_entry()]) == []


def test_an_entry_for_another_package_does_not_cover_the_finding(tmp_path: Path):
    problems = _gate(tmp_path, [_vuln("CVE-2026-1001", "other", "HIGH")], [_entry()])

    assert len(problems) == 1


def test_an_expired_high_exception_fails(tmp_path: Path):
    expired = _entry(expires=TODAY - timedelta(days=1))

    problems = _gate(tmp_path, [_vuln("CVE-2026-1001", "libexample", "HIGH")], [expired])

    assert any("HIGH CVE-2026-1001 in libexample" in p for p in problems)
    assert any("expired on" in p for p in problems)


def test_an_expired_entry_fails_even_when_no_finding_needs_it(tmp_path: Path):
    expired = _entry(expires=TODAY - timedelta(days=1))

    problems = _gate(tmp_path, [], [expired])

    assert len(problems) == 1 and "expired on" in problems[0]


def test_an_entry_expiring_today_still_holds(tmp_path: Path):
    entry = _entry(expires=TODAY)

    assert _gate(tmp_path, [_vuln("CVE-2026-1001", "libexample", "HIGH")], [entry]) == []


def test_medium_low_and_unknown_findings_do_not_fail(tmp_path: Path):
    vulns = [_vuln("CVE-2026-1", "a", "MEDIUM"), _vuln("CVE-2026-2", "b", "LOW"),
             _vuln("CVE-2026-3", "c", "UNKNOWN")]

    assert _gate(tmp_path, vulns, []) == []


# ── the exception file ───────────────────────────────────────────────────────


def test_an_exception_file_with_an_unknown_field_is_refused(tmp_path: Path):
    path = _exceptions(tmp_path / "exc.yaml", [_entry(ticket="SEC-1")])

    with pytest.raises(image_scan.ScanError, match="ticket"):
        image_scan.load_exceptions(path, TODAY)


def test_an_unknown_top_level_field_is_refused(tmp_path: Path):
    path = _exceptions(tmp_path / "exc.yaml", [], owner="someone")

    with pytest.raises(image_scan.ScanError, match="owner"):
        image_scan.load_exceptions(path, TODAY)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"severity": "CRITICAL"}, "severity"),
        ({"id": "not-an-id"}, "id"),
        ({"package": ""}, "package"),
        ({"reason": "short"}, "reason"),
        ({"approved_by": ""}, "approved_by"),
        ({"expires": "someday"}, "expires"),
        ({"expires": TODAY + timedelta(days=91)}, "90 days"),
    ],
)
def test_invalid_entries_are_refused(tmp_path: Path, overrides: dict, message: str):
    path = _exceptions(tmp_path / "exc.yaml", [_entry(**overrides)])

    with pytest.raises(image_scan.ScanError, match=message):
        image_scan.load_exceptions(path, TODAY)


def test_a_missing_field_and_a_duplicate_entry_are_refused(tmp_path: Path):
    entry = _entry()
    del entry["approved_by"]
    with pytest.raises(image_scan.ScanError, match="approved_by"):
        image_scan.load_exceptions(_exceptions(tmp_path / "a.yaml", [entry]), TODAY)

    with pytest.raises(image_scan.ScanError, match="twice"):
        image_scan.load_exceptions(_exceptions(tmp_path / "b.yaml", [_entry(), _entry()]), TODAY)


def test_a_wrong_version_is_refused(tmp_path: Path):
    path = tmp_path / "exc.yaml"
    path.write_text("version: 2\nexceptions: []\n", encoding="utf-8")

    with pytest.raises(image_scan.ScanError, match="version"):
        image_scan.load_exceptions(path, TODAY)


def test_the_shipped_exception_file_is_valid_and_unexpired():
    # Read as `scan-images check` reads it: an entry scoped to a digest must name an
    # image the checkout pins, which only the checkout's own pins can tell.
    accepted = image_scan.load_exceptions(
        REPO / image_scan.EXCEPTIONS_PATH,
        date.today(),
        image_scan.pinned_keys(REPO),
        image_scan.own_image_names(REPO),
    )

    assert image_scan.expired(accepted, date.today()) == []


# ── the report ───────────────────────────────────────────────────────────────


def test_a_report_without_the_trivy_schema_is_refused(tmp_path: Path):
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"SchemaVersion": 1, "ArtifactName": ARTIFACT}), encoding="utf-8")
    with pytest.raises(image_scan.ScanError, match="SchemaVersion"):
        image_scan.read_report(path)

    path.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": ARTIFACT,
                                "Results": [{"Target": "x", "Vulnerabilities": [
                                    {"VulnerabilityID": "CVE-1", "PkgName": "a",
                                     "Severity": "SEVERE"}]}]}), encoding="utf-8")
    with pytest.raises(image_scan.ScanError, match="Severity"):
        image_scan.read_report(path)


def test_the_seeded_fixture_is_a_critical_and_a_high_finding_with_a_fix():
    artifact, findings = image_scan.read_report(FIXTURES / "seeded-critical.json")

    assert artifact.startswith(PREFIX + "ghcr.io/fidonis/papaia-egress@sha256:")
    assert [f.severity for f in findings] == ["CRITICAL", "HIGH"]
    assert all(f.fixed for f in findings)


def test_the_seeded_no_fix_fixture_is_a_critical_and_a_high_finding_without_a_fix():
    artifact, findings = image_scan.read_report(FIXTURES / "seeded-no-fix.json")

    assert artifact.startswith(PREFIX + "ghcr.io/fidonis/papaia-egress@sha256:")
    assert [f.severity for f in findings] == ["CRITICAL", "HIGH"]
    assert not any(f.fixed for f in findings)


def test_the_report_keeps_the_installed_and_the_fixed_version(tmp_path: Path):
    path = _report(tmp_path / "r.json", [
        _vuln("CVE-2026-1", "a", "HIGH", fixed="1.2"),
        _vuln("CVE-2026-2", "b", "HIGH", fixed=None),
        _vuln("CVE-2026-3", "c", "HIGH", fixed=""),
    ])

    _, findings = image_scan.read_report(path)

    assert [(f.installed, f.fixed) for f in findings] == [("1.0", "1.2"), ("1.0", ""),
                                                          ("1.0", "")]


@pytest.mark.parametrize("field", ["PkgName", "InstalledVersion", "VulnerabilityID"])
def test_a_report_field_with_a_line_break_is_refused(tmp_path: Path, field: str):
    vuln = _vuln("CVE-2026-1", "a", "HIGH")
    vuln[field] = vuln[field] + "\nFAIL: forged"
    path = _report(tmp_path / "r.json", [vuln])

    with pytest.raises(image_scan.ScanError, match=field):
        image_scan.read_report(path)


# ── command line (the CI steps) ──────────────────────────────────────────────


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "lib.image_scan", "--repo-root", str(REPO), *args],
        cwd=TOOLS, capture_output=True, text=True, check=False,
    )


def test_the_cli_gate_fails_the_seeded_critical_report():
    artifact, _ = image_scan.read_report(FIXTURES / "seeded-critical.json")

    done = _cli("gate", "--report", str(FIXTURES / "seeded-critical.json"),
                "--artifact", artifact)

    assert done.returncode == 1, done.stderr
    assert "CVE-2099-0001" in done.stderr


def test_the_cli_gate_refuses_a_report_of_another_digest():
    done = _cli("gate", "--report", str(FIXTURES / "seeded-critical.json"),
                "--artifact", f"{PREFIX}ghcr.io/fidonis/papaia-egress@sha256:{'9' * 64}")

    assert done.returncode == 2
    assert "not of" in done.stderr


def test_the_cli_refuses_an_exception_file_with_an_unknown_field(tmp_path: Path):
    path = _exceptions(tmp_path / "exc.yaml", [_entry(expires=date.today(), ticket="x")])

    done = _cli("check", "--exceptions", str(path))

    assert done.returncode == 2
    assert "ticket" in done.stderr


def test_the_cli_check_fails_an_expired_entry(tmp_path: Path):
    path = _exceptions(tmp_path / "exc.yaml",
                       [_entry(expires=date.today() - timedelta(days=1))])

    done = _cli("check", "--exceptions", str(path))

    assert done.returncode == 1
    assert "expired on" in done.stderr


def test_the_cli_check_passes_the_shipped_file():
    done = _cli("check")

    assert done.returncode == 0, done.stderr


# ── scan: every platform of every built digest ───────────────────────────────


class FakeTrivy:
    """Records the docker commands and writes the report Trivy would write."""

    def __init__(self, vulns: dict[str, list[dict]] | None = None, artifact: str | None = None,
                 fail: bool = False):
        self.calls: list[list[str]] = []
        self.vulns = vulns or {}
        self.artifact = artifact
        self.fail = fail

    def __call__(self, cmd, env=None):
        self.calls.append(cmd)
        if self.fail:
            return subprocess.CompletedProcess(cmd, 1, "", "registry unreachable")
        mounts = dict(cmd[i + 1].split(":", 1)[::-1] for i, part in enumerate(cmd)
                      if part == "-v")
        out = Path(mounts["/out:rw"])
        target = Path(cmd[cmd.index("--output") + 1].replace("/out", str(out), 1))
        if cmd[cmd.index(image_scan.TRIVY_IMAGE) + 1] == "image":
            platform = cmd[cmd.index("--platform") + 1]
            ref = cmd[-1]
            _report(target, self.vulns.get(platform, []), self.artifact or ref)
        else:
            target.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6"}),
                              encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")


def _builds(tmp_path: Path) -> Path:
    path = tmp_path / "builds.json"
    own_images.write_builds(path, PREFIX, [
        {"name": "ghcr.io/fidonis/papaia-egress", "tag": "1.10.0", "digest": DIGEST,
         "revision": "a" * 40},
        {"name": "ghcr.io/fidonis/papaia-audit", "tag": "1.10.0",
         "digest": "sha256:" + "2" * 64, "revision": "b" * 40},
    ])
    return path


def test_scan_scans_both_platforms_of_each_built_digest_and_writes_sboms(tmp_path: Path):
    run = FakeTrivy()
    out = tmp_path / "out"
    exc = _exceptions(tmp_path / "exc.yaml", [])

    problems = image_scan.scan(_builds(tmp_path), exc, out, tmp_path / "cache", TODAY, run=run)

    assert problems == []
    scans = [c for c in run.calls if c[c.index(image_scan.TRIVY_IMAGE) + 1] == "image"]
    assert sorted((c[c.index("--platform") + 1], c[-1]) for c in scans) == sorted([
        ("linux/amd64", ARTIFACT), ("linux/arm64", ARTIFACT),
        ("linux/amd64", f"{PREFIX}ghcr.io/fidonis/papaia-audit@sha256:{'2' * 64}"),
        ("linux/arm64", f"{PREFIX}ghcr.io/fidonis/papaia-audit@sha256:{'2' * 64}"),
    ])
    for cmd in run.calls:
        assert cmd[:3] == ["docker", "run", "--rm"]
        assert image_scan.TRIVY_IMAGE in cmd
        assert "--cap-drop" in cmd and "ALL" in cmd
    for cmd in scans:
        # The digest is scanned, never a tag that could move.
        assert "@sha256:" in cmd[-1]
        assert "--list-all-pkgs" in cmd and cmd[cmd.index("--scanners") + 1] == "vuln"
    for name in ("papaia-egress", "papaia-audit"):
        for arch in ("amd64", "arm64"):
            assert (out / f"{name}-{arch}.trivy.json").is_file()
            sbom = json.loads((out / f"{name}-{arch}.cdx.json").read_text(encoding="utf-8"))
            assert sbom["bomFormat"] == "CycloneDX"


def test_scan_fails_on_a_critical_finding_of_one_platform(tmp_path: Path):
    run = FakeTrivy({"linux/arm64": [_vuln("CVE-2026-7", "zlib", "CRITICAL")]})

    problems = image_scan.scan(_builds(tmp_path), _exceptions(tmp_path / "exc.yaml", []),
                               tmp_path / "out", tmp_path / "cache", TODAY, run=run)

    assert len(problems) == 2  # both images carry the finding on arm64
    assert all("linux/arm64" in p and "CRITICAL CVE-2026-7 in zlib" in p for p in problems)


def test_scan_refuses_a_report_of_another_artifact(tmp_path: Path):
    run = FakeTrivy(artifact=f"{PREFIX}ghcr.io/fidonis/papaia-egress:1.10.0")

    with pytest.raises(image_scan.ScanError, match="not of"):
        image_scan.scan(_builds(tmp_path), _exceptions(tmp_path / "exc.yaml", []),
                        tmp_path / "out", tmp_path / "cache", TODAY, run=run)


def test_scan_stops_when_trivy_fails(tmp_path: Path):
    with pytest.raises(image_scan.ScanError, match="registry unreachable"):
        image_scan.scan(_builds(tmp_path), _exceptions(tmp_path / "exc.yaml", []),
                        tmp_path / "out", tmp_path / "cache", TODAY, run=FakeTrivy(fail=True))


def test_scan_reports_an_expired_entry_once(tmp_path: Path):
    exc = _exceptions(tmp_path / "exc.yaml", [_entry(expires=TODAY - timedelta(days=3))])

    problems = image_scan.scan(_builds(tmp_path), exc, tmp_path / "out", tmp_path / "cache",
                               TODAY, run=FakeTrivy())

    assert len(problems) == 1 and "expired on" in problems[0]


def test_the_trivy_image_is_pinned_by_tag_and_digest():
    name, _, digest = image_scan.TRIVY_IMAGE.partition("@")
    assert name.startswith("aquasec/trivy:0.") and digest.startswith("sha256:")
    assert len(digest) == len("sha256:") + 64



# ── rule E: findings with a fix block, findings without a fix are reported ───


def test_only_unfixed_high_and_critical_findings_and_no_entry_give_no_problem(tmp_path: Path):
    vulns = [_vuln("CVE-2026-1", "ncurses-base", "CRITICAL", fixed=None),
             _vuln("CVE-2026-2", "libssl3", "HIGH", fixed=None),
             _vuln("CVE-2026-3", "libsqlite3-0", "HIGH", fixed="")]

    assert _gate(tmp_path, vulns, []) == []


def test_a_high_finding_with_a_fix_and_no_entry_fails(tmp_path: Path):
    problems = _gate(tmp_path, [_vuln("CVE-2026-1001", "libexample", "HIGH", fixed="1.1")], [])

    assert len(problems) == 1 and "HIGH CVE-2026-1001 in libexample" in problems[0]
    assert "fixed in 1.1" in problems[0]


def test_a_critical_finding_with_a_fix_fails_even_with_an_own_entry(tmp_path: Path):
    problems = _gate(tmp_path, [_vuln("CVE-2026-1001", "libexample", "CRITICAL", fixed="1.1")],
                     [_entry()])

    assert len(problems) == 1 and "CRITICAL CVE-2026-1001 in libexample" in problems[0]


def test_an_entry_that_covers_only_a_finding_without_a_fix_fails(tmp_path: Path):
    # Such entries are removed; the report lists the finding instead.
    problems = _gate(tmp_path, [_vuln("CVE-2026-1001", "libexample", "HIGH", fixed=None)],
                     [_entry()])

    assert len(problems) == 1
    assert "covers only findings without a fix" in problems[0]


def test_an_entry_awaiting_the_countersignature_waives_nothing(tmp_path: Path):
    problems = _gate(tmp_path, [_vuln("CVE-2026-1001", "libexample", "HIGH")],
                     [_entry(approved_by="pending (security officer)")])

    assert len(problems) == 1 and "not countersigned" in problems[0]


def test_evaluate_counts_failing_excepted_without_fix_and_other(tmp_path: Path):
    accepted = image_scan.load_exceptions(_exceptions(tmp_path / "e.yaml", [_entry()]), TODAY)
    _, findings = image_scan.read_report(_report(tmp_path / "r.json", [
        _vuln("CVE-2026-1001", "libexample", "HIGH"),          # excepted
        _vuln("CVE-2026-1002", "zlib1g", "CRITICAL"),          # failing
        _vuln("CVE-2026-1003", "ncurses-base", "HIGH", fixed=None),  # without fix
        _vuln("CVE-2026-1004", "libc6", "MEDIUM"),             # other
    ]))

    verdict = image_scan.evaluate(ARTIFACT, findings, accepted, TODAY, own=True)

    assert (len(verdict.problems), verdict.excepted, len(verdict.no_fix), verdict.other) == (
        1, 1, 1, 1)
    assert verdict.no_fix[0].id == "CVE-2026-1003"


def test_a_no_fix_line_names_image_platform_id_package_version_and_severity(tmp_path: Path):
    _, findings = image_scan.read_report(_report(tmp_path / "r.json", [
        _vuln("CVE-2026-1003", "ncurses-base", "HIGH", fixed=None)]))

    line = image_scan.no_fix_line(ARTIFACT, "linux/arm64", findings[0])

    assert line.split("\t") == [ARTIFACT, "linux/arm64", "CVE-2026-1003", "ncurses-base",
                                "1.0", "HIGH"]


# ── third-party images: digest-scoped entries of at most 14 days ─────────────

PG = "docker.io/library/postgres"
PG_DIGEST = "sha256:" + "a" * 64
PG_ARTIFACT = f"postgres:16.16@{PG_DIGEST}"


def _pinned() -> frozenset[str]:
    return frozenset({image_scan.pin_key(f"{PG}:16.16@{PG_DIGEST}")})


def _third(**overrides) -> dict:
    entry = {
        "image": f"{PG}@{PG_DIGEST}",
        "id": "CVE-2026-124851",
        "package": "libzstd1",
        "severity": "HIGH",
        "reason": "Debian ships the fix; the upstream image is not rebuilt yet.",
        "added": TODAY - timedelta(days=2),
        "expires": TODAY - timedelta(days=2) + timedelta(days=14),
        "approved_by": "security officer",
    }
    entry.update(overrides)
    return entry


def _gate_third(tmp_path: Path, vulns: list[dict], entries: list[dict],
                artifact: str = PG_ARTIFACT, pinned=None) -> list[str]:
    pinned = _pinned() if pinned is None else pinned
    accepted = image_scan.load_exceptions(_exceptions(tmp_path / "exc.yaml", entries), TODAY,
                                          pinned=pinned)
    name, findings = image_scan.read_report(_report(tmp_path / "r.json", vulns, artifact))
    return image_scan.gate(findings, accepted, TODAY, artifact=name, own=False)


def test_a_14_day_entry_with_the_scanned_digest_waives_exactly_that_finding(tmp_path: Path):
    vulns = [_vuln("CVE-2026-124851", "libzstd1", "HIGH"),
             _vuln("CVE-2026-85091", "zlib1g", "HIGH")]

    problems = _gate_third(tmp_path, vulns, [_third()])

    assert len(problems) == 1 and "CVE-2026-85091 in zlib1g" in problems[0]


def test_a_third_party_entry_may_cover_a_critical_finding_with_a_fix(tmp_path: Path):
    vulns = [_vuln("CVE-2026-124851", "libzstd1", "CRITICAL")]

    assert _gate_third(tmp_path, vulns, [_third(severity="CRITICAL")]) == []


def test_a_third_party_entry_of_another_severity_waives_nothing(tmp_path: Path):
    vulns = [_vuln("CVE-2026-124851", "libzstd1", "CRITICAL")]

    assert len(_gate_third(tmp_path, vulns, [_third()])) == 1


def test_a_third_party_entry_of_15_days_is_refused(tmp_path: Path):
    entry = _third(expires=TODAY - timedelta(days=2) + timedelta(days=15))

    with pytest.raises(image_scan.ScanError, match="14 days"):
        _gate_third(tmp_path, [], [entry])


def test_a_dated_entry_without_a_digest_is_refused(tmp_path: Path):
    entry = _third()
    del entry["image"]
    with pytest.raises(image_scan.ScanError, match="added"):
        _gate_third(tmp_path, [], [entry])

    with pytest.raises(image_scan.ScanError, match="digest"):
        _gate_third(tmp_path, [], [_third(image=f"{PG}:16.16")])


def test_a_third_party_entry_without_added_is_refused(tmp_path: Path):
    entry = _third()
    del entry["added"]

    with pytest.raises(image_scan.ScanError, match="added"):
        _gate_third(tmp_path, [], [entry])


def test_a_third_party_entry_added_in_the_future_is_refused(tmp_path: Path):
    entry = _third(added=TODAY + timedelta(days=1), expires=TODAY + timedelta(days=5))

    with pytest.raises(image_scan.ScanError, match="added"):
        _gate_third(tmp_path, [], [entry])


def test_a_third_party_entry_for_a_digest_no_longer_pinned_is_refused(tmp_path: Path):
    with pytest.raises(image_scan.ScanError, match="no longer pinned"):
        _gate_third(tmp_path, [], [_third()], pinned=frozenset())


def test_a_third_party_entry_for_an_own_image_is_refused(tmp_path: Path):
    own = f"ghcr.io/fidonis/papaia-egress@{DIGEST}"
    pinned = frozenset({image_scan.pin_key(f"ghcr.io/fidonis/papaia-egress:1.10.0@{DIGEST}")})

    with pytest.raises(image_scan.ScanError, match="own image"):
        image_scan.load_exceptions(_exceptions(tmp_path / "e.yaml", [_third(image=own)]),
                                   TODAY, pinned=pinned,
                                   own_names=("ghcr.io/fidonis/papaia-egress",))


def test_a_third_party_entry_for_another_digest_waives_nothing(tmp_path: Path):
    other = f"postgres:16.16@sha256:{'b' * 64}"
    vulns = [_vuln("CVE-2026-124851", "libzstd1", "HIGH")]

    problems = _gate_third(tmp_path, vulns, [_third()], artifact=other)

    assert len(problems) == 1 and "CVE-2026-124851 in libzstd1" in problems[0]


def test_an_own_entry_does_not_waive_a_finding_of_a_third_party_image(tmp_path: Path):
    vulns = [_vuln("CVE-2026-1001", "libexample", "HIGH")]

    problems = _gate_third(tmp_path, vulns, [_entry()])

    assert any("CVE-2026-1001 in libexample" in p for p in problems)


def test_a_third_party_entry_does_not_waive_a_finding_of_an_own_image(tmp_path: Path):
    accepted = image_scan.load_exceptions(_exceptions(tmp_path / "e.yaml", [_third()]), TODAY,
                                          pinned=_pinned())
    _, findings = image_scan.read_report(_report(tmp_path / "r.json", [
        _vuln("CVE-2026-124851", "libzstd1", "HIGH")]))

    assert len(image_scan.gate(findings, accepted, TODAY, artifact=ARTIFACT, own=True)) == 1


def test_an_expired_third_party_entry_fails_the_run(tmp_path: Path):
    entry = _third(added=TODAY - timedelta(days=15), expires=TODAY - timedelta(days=1))
    vulns = [_vuln("CVE-2026-124851", "libzstd1", "HIGH")]

    problems = _gate_third(tmp_path, vulns, [entry])

    assert any("expired on" in p for p in problems)
    assert any("CVE-2026-124851 in libzstd1" in p for p in problems)


def test_a_third_party_entry_covering_only_a_finding_without_a_fix_fails(tmp_path: Path):
    vulns = [_vuln("CVE-2026-124851", "libzstd1", "HIGH", fixed=None)]

    problems = _gate_third(tmp_path, vulns, [_third()])

    assert len(problems) == 1 and "covers only findings without a fix" in problems[0]


def test_the_same_finding_may_be_listed_for_two_digests(tmp_path: Path):
    second = f"{PG}@sha256:{'b' * 64}"
    pinned = _pinned() | {image_scan.pin_key(f"{PG}:16.17@sha256:{'b' * 64}")}

    accepted = image_scan.load_exceptions(
        _exceptions(tmp_path / "e.yaml", [_third(), _third(image=second)]), TODAY,
        pinned=pinned)

    assert len(accepted) == 2


def test_the_pins_of_the_checkout_are_the_pin_keys():
    pinned = image_scan.pinned_keys(REPO)

    assert pinned and all("@sha256:" in key for key in pinned)


# ── command line: report files and step summary ──────────────────────────────


def test_the_cli_gate_names_both_seeded_fixable_findings():
    artifact, _ = image_scan.read_report(FIXTURES / "seeded-critical.json")

    done = _cli("gate", "--report", str(FIXTURES / "seeded-critical.json"),
                "--artifact", artifact)

    assert done.returncode == 1, done.stderr
    for text in ("CVE-2099-0001", "seeded-critical-package", "CVE-2099-0002",
                 "seeded-high-package"):
        assert text in done.stderr


def test_the_cli_gate_passes_the_seeded_no_fix_report_and_lists_it(tmp_path: Path):
    artifact, _ = image_scan.read_report(FIXTURES / "seeded-no-fix.json")
    no_fix = tmp_path / "no-fix.txt"
    summary = tmp_path / "summary.md"

    done = _cli("gate", "--report", str(FIXTURES / "seeded-no-fix.json"), "--artifact", artifact,
                "--platform", "linux/amd64", "--no-fix", str(no_fix), "--summary", str(summary))

    assert done.returncode == 0, done.stderr
    lines = no_fix.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    for vid in ("CVE-2099-0003", "CVE-2099-0004"):
        assert sum(vid in line for line in lines) == 1
        assert vid in done.stdout
    assert "| failing | excepted | without fix |" in summary.read_text(encoding="utf-8")
    assert "Seeded" not in summary.read_text(encoding="utf-8"), "titles are not printed"


def test_the_cli_gate_refuses_an_invalid_platform(tmp_path: Path):
    artifact, _ = image_scan.read_report(FIXTURES / "seeded-no-fix.json")

    done = _cli("gate", "--report", str(FIXTURES / "seeded-no-fix.json"), "--artifact", artifact,
                "--platform", "linux/amd64\nFAIL")

    assert done.returncode == 2


def test_scan_writes_the_no_fix_list_and_the_counts_of_every_image(tmp_path: Path):
    run = FakeTrivy({"linux/arm64": [_vuln("CVE-2026-7", "ncurses-base", "CRITICAL",
                                           fixed=None),
                                     _vuln("CVE-2026-8", "libc6", "LOW")]})
    out = tmp_path / "out"
    summary = tmp_path / "summary.md"

    problems = image_scan.scan(_builds(tmp_path), _exceptions(tmp_path / "exc.yaml", []), out,
                               tmp_path / "cache", TODAY, run=run, summary=summary)

    assert problems == []
    lines = (out / "no-fix.txt").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2  # both images on arm64
    assert all("\tlinux/arm64\tCVE-2026-7\tncurses-base\t1.0\tCRITICAL" in line
               for line in lines)
    text = summary.read_text(encoding="utf-8")
    assert text.count("| linux/") == 4
    assert f"| {ARTIFACT} | linux/arm64 | 0 | 0 | 1 | 1 |" in text


def test_scan_writes_an_empty_no_fix_list_when_every_finding_has_a_fix(tmp_path: Path):
    out = tmp_path / "out"

    image_scan.scan(_builds(tmp_path), _exceptions(tmp_path / "exc.yaml", []), out,
                    tmp_path / "cache", TODAY, run=FakeTrivy())

    assert (out / "no-fix.txt").read_text(encoding="utf-8") == ""


def test_scan_fails_an_entry_that_covers_only_findings_without_a_fix(tmp_path: Path):
    run = FakeTrivy({"linux/arm64": [_vuln("CVE-2026-1001", "libexample", "HIGH",
                                           fixed=None)]})

    problems = image_scan.scan(_builds(tmp_path), _exceptions(tmp_path / "exc.yaml", [_entry()]),
                               tmp_path / "out", tmp_path / "cache", TODAY, run=run)

    assert len(problems) == 1 and "covers only findings without a fix" in problems[0]


# ── pinned images the core does not build (image-scan.yml) ───────────────────

PUB = "ghcr.io/fidonis/papaia-me"
PUB_DIGEST = "sha256:" + "3" * 64
PUB_ARTIFACT = f"{PUB}:0.3.0@{PUB_DIGEST}"
PUB_SOURCE = "https://github.com/Fidonis/papaia-me"
UPSTREAM_ARTIFACT = f"docker.io/library/redis:8.8.0@sha256:{'4' * 64}"


def _pub_pinned() -> frozenset[str]:
    return frozenset({image_scan.pin_key(PUB_ARTIFACT)})


def _labelled_report(path: Path, vulns: list[dict], artifact: str,
                     source: str | None = PUB_SOURCE) -> Path:
    """A report of `artifact` whose image config carries the source label."""
    _report(path, vulns, artifact)
    doc = json.loads(path.read_text(encoding="utf-8"))
    if source is not None:
        doc["Metadata"] = {"ImageConfig": {"config": {"Labels": {image_scan.SOURCE_LABEL: source}}}}
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _review(tmp_path: Path, vulns: list[dict], artifact: str = PUB_ARTIFACT,
            entries: list[dict] | None = None, source: str | None = PUB_SOURCE,
            ) -> image_scan.ImageRow:
    accepted = image_scan.load_exceptions(_exceptions(tmp_path / "exc.yaml", entries or []),
                                          TODAY, pinned=_pub_pinned() | _pinned())
    report = image_scan.load_report(_labelled_report(tmp_path / "r.json", vulns, artifact,
                                                     source))
    return image_scan.review(report, accepted, TODAY,
                             own_names=("ghcr.io/fidonis/papaia-egress",))


@pytest.mark.parametrize("artifact, published", [
    (PUB_ARTIFACT, True),
    (f"{PUB}@{PUB_DIGEST}", True),
    ("ghcr.io/fidonis/jina-reranker-api:0.1.4", True),
    (ARTIFACT, False),  # the own images of a build under a local registry prefix
    (UPSTREAM_ARTIFACT, False),
    ("ghcr.io/berriai/litellm:1.113.4", False),
    ("ghcr.io/fidonisx/papaia-me:1.0.0", False),
    ("docker.io/fidonis/papaia-me:1.0.0", False),
    ("quay.io/ghcr.io/fidonis/papaia-me:1.0.0", False),
    ("not an image", False),
])
def test_an_image_is_published_when_it_lives_under_ghcr_io_fidonis(artifact: str,
                                                                    published: bool):
    assert image_scan.is_published(artifact) is published


@pytest.mark.parametrize("label, repository", [
    ("https://github.com/Fidonis/papaia-me", "Fidonis/papaia-me"),
    ("https://github.com/Fidonis/papaia-me.git", "Fidonis/papaia-me"),
    ("https://github.com/Fidonis/papaia-work/", "Fidonis/papaia-work"),
    ("  https://github.com/Fidonis/jina-reranker-api ", "Fidonis/jina-reranker-api"),
    ("http://github.com/Fidonis/papaia-me", ""),
    ("https://gitlab.com/Fidonis/papaia-me", ""),
    ("https://github.com/Fidonis", ""),
    ("https://github.com/Fidonis/papaia-me/tree/main", ""),
    ("https://github.com/Fidonis/a|b", ""),
    ("https://github.com/Fidonis/a`b", ""),
    ("https://github.com/Fidonis/papaia-me\n- injected", ""),
    ("", ""),
    (None, ""),
    (7, ""),
])
def test_the_source_label_names_a_github_repository_or_nothing(label, repository: str):
    assert image_scan.source_repository(label) == repository


def test_the_report_keeps_the_repository_of_the_source_label(tmp_path: Path):
    report = image_scan.load_report(_labelled_report(tmp_path / "r.json", [], PUB_ARTIFACT))
    bare = image_scan.load_report(_labelled_report(tmp_path / "b.json", [], PUB_ARTIFACT, None))

    assert report.artifact == PUB_ARTIFACT and report.source == "Fidonis/papaia-me"
    assert bare.source == ""


def test_a_high_finding_with_a_fix_fails_a_published_image_and_only_counts_for_another(
        tmp_path: Path):
    """The same seeded report: a job of an image under ghcr.io/fidonis/ fails, any other
    image passes."""
    vulns = [_vuln("CVE-2026-1001", "libexample", "HIGH")]
    (tmp_path / "published").mkdir()
    (tmp_path / "other").mkdir()

    published = _review(tmp_path / "published", vulns)
    other = _review(tmp_path / "other", vulns, UPSTREAM_ARTIFACT)

    assert published.result == "fails" and published.high == 1 and published.critical == 0
    assert len(published.problems) == 1 and "HIGH CVE-2026-1001" in published.problems[0]
    assert other.result == "report only" and other.problems == () and other.high == 1


def test_a_critical_finding_with_a_fix_fails_a_published_image(tmp_path: Path):
    row = _review(tmp_path, [_vuln("CVE-2026-1001", "libexample", "CRITICAL")])

    assert row.critical == 1 and row.result == "fails"
    assert "rebuild the image in its repository" in row.problems[0]


def test_findings_without_a_fix_and_other_severities_pass_a_published_image(tmp_path: Path):
    row = _review(tmp_path, [_vuln("CVE-2026-1", "a", "CRITICAL", fixed=None),
                             _vuln("CVE-2026-2", "b", "HIGH", fixed=None),
                             _vuln("CVE-2026-3", "c", "MEDIUM"),
                             _vuln("CVE-2026-4", "d", "LOW")])

    assert row.result == "passes" and row.no_fix == 2
    assert (row.critical, row.high, row.excepted) == (0, 0, 0)


def test_a_14_day_entry_for_the_digest_waives_a_high_finding_of_a_published_image(
        tmp_path: Path):
    entry = _third(image=f"{PUB}@{PUB_DIGEST}", id="CVE-2026-1001", package="libexample")
    vulns = [_vuln("CVE-2026-1001", "libexample", "HIGH"),
             _vuln("CVE-2026-1002", "libother", "HIGH")]

    row = _review(tmp_path, vulns, entries=[entry])

    assert row.excepted == 1 and row.high == 2
    assert len(row.problems) == 1 and "CVE-2026-1002" in row.problems[0]


def test_an_entry_never_excepts_a_critical_finding_of_a_published_image(tmp_path: Path):
    entry = _third(image=f"{PUB}@{PUB_DIGEST}", id="CVE-2026-1001", package="libexample",
                   severity="CRITICAL")

    with pytest.raises(image_scan.ScanError, match="never excepted"):
        _review(tmp_path, [], entries=[entry])


def test_an_entry_of_an_own_image_does_not_waive_a_finding_of_a_published_image(
        tmp_path: Path):
    row = _review(tmp_path, [_vuln("CVE-2026-1001", "libexample", "HIGH")], entries=[_entry()])

    assert row.result == "fails" and row.excepted == 0


def test_an_entry_for_another_digest_does_not_fail_or_waive_a_published_image(tmp_path: Path):
    """The expiry and the no-fix check of one entry concern the image it names: the job of
    every other image does not fail on it (`check` reads the whole file)."""
    expired_own = _entry(expires=TODAY - timedelta(days=1))
    other_digest = _third(added=TODAY - timedelta(days=20), expires=TODAY - timedelta(days=6))
    only_no_fix = _third(image=f"{PUB}@sha256:{'5' * 64}", id="CVE-2026-1002",
                         package="libother")
    pinned = _pub_pinned() | _pinned() | {image_scan.pin_key(f"{PUB}:0.2.0@sha256:{'5' * 64}")}
    accepted = image_scan.load_exceptions(
        _exceptions(tmp_path / "exc.yaml", [expired_own, other_digest, only_no_fix]), TODAY,
        pinned=pinned)
    report = image_scan.load_report(_labelled_report(tmp_path / "r.json", [
        _vuln("CVE-2026-1002", "libother", "HIGH", fixed=None)], PUB_ARTIFACT))

    row = image_scan.review(report, accepted, TODAY)

    assert row.result == "passes"
    assert image_scan.expired(accepted, TODAY), "the file as a whole still reports them"


def test_an_expired_entry_for_the_digest_fails_the_published_image(tmp_path: Path):
    entry = _third(image=f"{PUB}@{PUB_DIGEST}", id="CVE-2026-1001", package="libexample",
                   added=TODAY - timedelta(days=15), expires=TODAY - timedelta(days=1))

    row = _review(tmp_path, [_vuln("CVE-2026-1001", "libexample", "HIGH")], entries=[entry])

    assert any("expired on" in problem for problem in row.problems)
    assert any("CVE-2026-1001 in libexample" in problem for problem in row.problems)


def test_a_core_image_in_the_list_is_gated_by_the_rules_of_an_own_image(tmp_path: Path):
    artifact = f"ghcr.io/fidonis/papaia-egress@sha256:{'6' * 64}"

    row = _review(tmp_path, [_vuln("CVE-2026-1001", "libexample", "CRITICAL")], artifact)

    assert row.result == "fails" and "rebuild on a fixed base" in row.problems[0]


# The command line of the workflow: `pinned` per image, `summary` once per run.


def _pinned_cli(tmp_path: Path, artifact: str, vulns: list[dict],
                source: str | None = PUB_SOURCE) -> subprocess.CompletedProcess[str]:
    report = _labelled_report(tmp_path / "report.json", vulns, artifact, source)
    return _cli("pinned", "--report", str(report), "--artifact", artifact)


def test_the_cli_fails_a_published_image_with_a_seeded_finding_with_a_fix(tmp_path: Path):
    done = _pinned_cli(tmp_path, PUB_ARTIFACT, [_vuln("CVE-2099-1", "seeded", "HIGH")])

    assert done.returncode == 1, done.stderr
    assert "CVE-2099-1" in done.stderr
    assert "in the repository Fidonis/papaia-me" in done.stderr
    assert "pin the new digest" in done.stderr
    assert "0 CRITICAL and 1 HIGH finding(s) with a fix" in done.stdout


def test_the_cli_passes_a_third_party_image_with_the_same_seeded_finding(tmp_path: Path):
    done = _pinned_cli(tmp_path, UPSTREAM_ARTIFACT, [_vuln("CVE-2099-1", "seeded", "HIGH"),
                                                     _vuln("CVE-2099-2", "seeded", "CRITICAL")],
                       source=None)

    assert done.returncode == 0, done.stderr
    assert "1 CRITICAL and 1 HIGH finding(s) with a fix" in done.stdout
    assert "report only" in done.stdout and "FAIL" not in done.stderr


def test_the_cli_names_a_published_image_without_a_source_label(tmp_path: Path):
    done = _pinned_cli(tmp_path, PUB_ARTIFACT, [_vuln("CVE-2099-1", "seeded", "HIGH")],
                       source=None)

    assert done.returncode == 1
    assert "carries no source label" in done.stderr


def test_the_cli_fails_the_seeded_fixtures_of_a_published_image_and_passes_the_rest(
        tmp_path: Path):
    """The self test of the workflow: the seeded report, renamed."""
    def renamed(fixture: str, artifact: str) -> subprocess.CompletedProcess[str]:
        doc = json.loads((FIXTURES / fixture).read_text(encoding="utf-8"))
        doc["ArtifactName"] = artifact
        path = tmp_path / f"{len(artifact)}-{fixture}"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return _cli("pinned", "--report", str(path), "--artifact", artifact)

    published = renamed("seeded-critical.json", PUB_ARTIFACT)
    other = renamed("seeded-critical.json", UPSTREAM_ARTIFACT)
    no_fix = renamed("seeded-no-fix.json", PUB_ARTIFACT)

    assert published.returncode == 1
    assert "CVE-2099-0001" in published.stderr and "CVE-2099-0002" in published.stderr
    assert other.returncode == 0, other.stderr
    assert no_fix.returncode == 0, no_fix.stderr


def test_the_cli_refuses_a_report_of_another_image(tmp_path: Path):
    report = _labelled_report(tmp_path / "r.json", [], PUB_ARTIFACT)

    done = _cli("pinned", "--report", str(report), "--artifact", UPSTREAM_ARTIFACT)

    assert done.returncode == 2 and "not of" in done.stderr


def _summary_inputs(tmp_path: Path) -> tuple[Path, Path]:
    """Reports of a failing and a passing published image (one without a source label),
    a third-party image with findings with a fix, and the list of the run."""
    reports = tmp_path / "reports"
    reports.mkdir()
    second = f"ghcr.io/fidonis/papaia-connect:0.1.1@sha256:{'7' * 64}"
    _labelled_report(reports / "a.json", [_vuln("CVE-2099-1", "x", "HIGH"),
                                         _vuln("CVE-2099-2", "y", "CRITICAL"),
                                         _vuln("CVE-2099-3", "z", "HIGH", fixed=None)],
                     PUB_ARTIFACT)
    _labelled_report(reports / "b.json", [], second, source=None)
    _labelled_report(reports / "c.json", [_vuln("CVE-2099-4", "w", "HIGH"),
                                         _vuln("CVE-2099-5", "v", "HIGH"),
                                         _vuln("CVE-2099-6", "u", "MEDIUM")],
                     UPSTREAM_ARTIFACT, source=None)
    (reports / "notes.txt").write_text("not a report", encoding="utf-8")
    missing = f"ghcr.io/fidonis/qdrant-ingest:1.1.3@sha256:{'8' * 64}"
    listing = tmp_path / "images.json"
    listing.write_text(json.dumps([
        {"image": PUB_ARTIFACT, "scope": "project"}, {"image": second, "scope": "project"},
        {"image": UPSTREAM_ARTIFACT, "scope": "third-party"},
        {"image": missing, "scope": "project"}]), encoding="utf-8")
    return reports, listing


def test_the_summary_has_one_line_per_image_with_its_counts(tmp_path: Path):
    reports, listing = _summary_inputs(tmp_path)
    out = tmp_path / "summary.md"

    done = _cli("summary", "--reports", str(reports), "--images", str(listing),
                "--summary", str(out))

    assert done.returncode == 0, done.stderr
    text = out.read_text(encoding="utf-8")
    rows = [line for line in text.splitlines() if line.startswith("| ghcr.io/")
            or line.startswith("| docker.io/")]
    assert len(rows) == 4
    assert f"| {PUB_ARTIFACT} | project | Fidonis/papaia-me | 1 | 1 | 0 | 1 | fails |" in rows
    assert any("papaia-connect" in row and "| project | no source label | 0 | 0 | 0 | 0 | passes |"
               in row for row in rows)
    assert f"| {UPSTREAM_ARTIFACT} | third party | - | 0 | 2 | - | 0 | report only |" in rows
    assert any("qdrant-ingest" in row and row.endswith("| no report |") for row in rows)
    assert rows[0].startswith(f"| {PUB_ARTIFACT}"), "a failing image comes first"


def test_the_summary_names_the_failing_images_and_their_repositories(tmp_path: Path):
    reports, listing = _summary_inputs(tmp_path)

    done = _cli("summary", "--reports", str(reports), "--images", str(listing))

    assert done.returncode == 0, done.stderr
    assert f"- `{PUB_ARTIFACT}`: repository `Fidonis/papaia-me`; 2 problem(s)" in done.stdout
    assert done.stdout.count("\n- `") == 1, "only a failing image is named"
    assert "No report" in done.stdout


def test_the_summary_without_a_failing_image_names_none(tmp_path: Path):
    reports = tmp_path / "reports"
    reports.mkdir()
    _labelled_report(reports / "a.json", [], PUB_ARTIFACT)

    done = _cli("summary", "--reports", str(reports))

    assert done.returncode == 0 and "Failing images" not in done.stdout
    row = f"| {PUB_ARTIFACT} | project | Fidonis/papaia-me | 0 | 0 | 0 | 0 | passes |"
    assert row in done.stdout


def test_the_summary_refuses_a_run_without_any_report(tmp_path: Path):
    (tmp_path / "reports").mkdir()

    done = _cli("summary", "--reports", str(tmp_path / "reports"))

    assert done.returncode == 2 and "no report" in done.stderr


def test_the_summary_refuses_an_invalid_report(tmp_path: Path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "a.json").write_text("{}", encoding="utf-8")

    done = _cli("summary", "--reports", str(reports))

    assert done.returncode == 2 and "SchemaVersion" in done.stderr


def test_the_summary_keeps_an_image_name_inside_its_table_cell():
    rows = [image_scan.ImageRow("evil|name`x", False, "", 0, 0, 0, 0, ())]

    text = image_scan.pinned_summary(rows, ["other|`image"])

    assert "evil|name" not in text and "other|`image" not in text
    assert text.count("\n| ") == 3  # the header and the two rows
