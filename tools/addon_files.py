"""Write the files of a released add-on into compat/addon-files.yaml.

An add-on carries a name of the suite (`qdrant`, `paperless`, `papaia-flow`, ...) only on
the files of a release of the suite (lib/provenance.py). The signed bill of materials names
the repository and the commit; this list holds the files of that commit, path and SHA-256.

The tool reads the output of `git archive` for the release tag, which carries the commit,
and runs no Git itself. Once the add-on repository and the module repositories are tagged,
and before the bill of materials of the suite is signed:

    git -C ../papaia-addons -c core.autocrlf=false archive v1.7.0 \\
        | python3 tools/addon_files.py --repository=papaia-addons --version=1.7.0
    git -C ../papaia-flow -c core.autocrlf=false archive v0.3.0 deploy/papaia-addon \\
        | python3 tools/addon_files.py --repository=papaia-flow --version=0.3.0

An entry of the same repository and version is replaced. Before the bill of materials is
signed, `--check` reads it as it is, without a signature, and compares it with the row of its
suite in compat/suite.yaml and with the list:

    python3 tools/addon_files.py --check=compat/suite-1.16.0.yaml

Exit code 1, naming each fault, when the matrix has no row for the suite, an add-on of the row
has no repository in the bill, a version lies outside its cell, the list has no entry for the
commit and version the bill names or the entry lacks an add-on (that of papaia-addons holds
every add-on it ships, also one the row does not name), or the bill still names the commit of
papaia-addons the suite before it delivered although the row moved its add-ons. Where
compat/suite-kit.yaml is of the same suite, each module it names must be in the row and in the
bill as well.

The tests compare the list with the bills of materials in `compat/`.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import tarfile
from pathlib import Path
from typing import IO

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from lib import addon_names, provenance, semver, suite  # noqa: E402

HEADER = """\
# The files of the add-ons the suite ships, by path and SHA-256, for the commits the signed
# bills of materials of this core's suite and of the suite before it name. An add-on carries
# a name of the suite only on exactly these files (tools/lib/provenance.py). Written by
# tools/addon_files.py; docs/compatibility.md says when.
"""


KIT_PATH = "compat/suite-kit.yaml"


class _Dumper(yaml.SafeDumper):
    """Indents the items of a list, as the YAML lint of this repository wants it."""

    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


class ListError(Exception):
    """The archive or the list cannot be used; nothing was written."""


def read_archive(stream: IO[bytes], repository: str, repo_root: Path) -> tuple[str, dict]:
    """(commit, add-on -> path -> SHA-256) of a `git archive` of `repository`."""
    names = provenance.reserved_names(repo_root) - provenance.platform_parts()
    own = repository in provenance.OWN_REPOSITORY_ADDONS
    addons: dict[str, dict[str, str]] = {}
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for member in archive:
            if own:
                prefix, name = f"{provenance.MODULE_ADDON_PATH}/", repository
            else:
                name = member.name.split("/", 1)[0]
                prefix = f"{name}/"
            if member.isdir() or not member.name.startswith(prefix):
                continue
            if not own and name not in names:
                continue
            path = member.name.removeprefix(prefix)
            if not member.isfile():
                raise ListError(f"{member.name}: neither a file nor a directory")
            if addon_names._env_file(path.rsplit("/", 1)[-1]):
                raise ListError(f"{member.name}: an add-on ships no .env file")
            if path.rsplit("/", 1)[-1] in provenance.DESKTOP_FILES:
                raise ListError(f"{member.name}: left by a desktop, and never compared")
            data = archive.extractfile(member).read()
            if b"\r\n" in data and b"\0" not in data:
                raise ListError(
                    f"{member.name} has CRLF line endings; archive with -c core.autocrlf=false"
                )
            addons.setdefault(name, {})[path] = hashlib.sha256(data).hexdigest()
        commit = archive.pax_headers.get("comment", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ListError("the archive names no commit; archive a tag or a commit, not a tree")
    addons = {n: files for n, files in sorted(addons.items()) if "papaia-app.yaml" in files}
    if not addons:
        raise ListError(f"no add-on of the suite in this archive of {repository}")
    return commit, {name: dict(sorted(files.items())) for name, files in addons.items()}


def updated(text: str | None, repository: str, version: str, commit: str, addons: dict) -> str:
    """The text of the list with this release in it."""
    releases = [] if text is None else yaml.safe_load(text)["releases"]
    releases = [
        r for r in releases if (r["repository"], str(r["version"])) != (repository, version)
    ]
    releases.append(
        {"repository": repository, "version": version, "commit": commit, "addons": addons}
    )
    releases.sort(key=lambda r: (r["repository"], [int(p) for p in r["version"].split(".")]))
    doc = {"schema": provenance.LIST_SCHEMA, "releases": releases}
    return HEADER + yaml.dump(doc, Dumper=_Dumper, sort_keys=False, width=200)


def _versions(repo_root: Path) -> dict[tuple[str, str], str]:
    """(repository, commit) -> the version its entry in the list gives."""
    doc = yaml.safe_load((repo_root / provenance.LIST_PATH).read_text(encoding="utf-8"))
    return {(r["repository"], r["commit"]): str(r["version"]) for r in doc["releases"]}


def _delivered(repo_root: Path, row: dict | None) -> set[str]:
    """The commits of the add-on repository in the bills of materials of the suite `row`."""
    commits = set()
    for path in (repo_root / "compat").glob("suite-[0-9]*.yaml") if row else ():
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if semver.satisfies(str(doc["suite"]), row["core"]):
            commits |= {
                r.commit for r in provenance.listed_releases(str(doc["suite"]), doc)
                if r.role == provenance.ADDON_REPO_ROLE
            }
    return commits


def _expected(repo_root: Path, row: dict) -> set[str]:
    """The add-ons with a repository of their own that compat/suite-kit.yaml names for the
    suite `row`; none where the file is of another suite."""
    path = repo_root / KIT_PATH
    if not path.is_file():
        return set()
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not semver.satisfies(str(doc["suite"]), row["core"]):
        return set()
    return {str(r["name"]) for r in doc["repos"]} & provenance.OWN_REPOSITORY_ADDONS


def missing(bom: Path, repo_root: Path) -> list[str]:
    """What is wrong with the bill of materials `bom` or the list, for the add-ons the row of
    the suite names. The bill is read without its signature, so the answer says nothing about
    who made it."""
    try:
        doc = yaml.safe_load(bom.read_text(encoding="utf-8"))
        name = str(doc["suite"])
        releases = provenance.listed_releases(name, doc)
        bill_versions = {str(r["name"]): str(r["version"]) for r in doc["repos"]}
        matrix = suite.load_matrix(repo_root)
        row, before = (None, None) if matrix is None else suite.matrix_rows(matrix, name)
        if row is None:
            return [f"{suite.MATRIX_PATH} has no row for suite {name}"]
        found = suite.bom_outside_row(doc, matrix)
        contents = provenance.load_list(repo_root)
        listed = _versions(repo_root)
        delivered = _delivered(repo_root, before)
        expected = _expected(repo_root, row)
    except (OSError, ValueError, yaml.YAMLError, KeyError, TypeError, AttributeError) as exc:
        raise ListError(f"{bom}: cannot be read as a bill of materials: {exc!r}") from None
    except (provenance.ProvenanceError, suite.SuiteError) as exc:
        raise ListError(str(exc)) from None
    addon_repos = [r for r in releases if r.role == provenance.ADDON_REPO_ROLE]
    modules = {
        r.repository: r for r in releases
        if r.role == provenance.MODULE_REPO_ROLE
        and r.repository in provenance.OWN_REPOSITORY_ADDONS
    }
    if not addon_repos:
        found.append(f"{bom} names no add-on repository")
    # The add-ons of the row: a module repository of its own, or a folder of the add-on
    # repository. The parts of the platform (manager, Me, Work, Connect) are no add-ons.
    own = [n for n in row["versions"] if n in provenance.OWN_REPOSITORY_ADDONS]
    shipped = [
        n for n in row["versions"]
        if n not in provenance.OWN_REPOSITORY_ADDONS and n not in provenance.platform_parts()
    ]
    for module in own:
        if module not in modules:
            found.append(f"{module}: the row of suite {row['suite']} names it, {bom} does not")
    for module in sorted(expected - set(own)):
        found.append(f"{module}: {KIT_PATH} names it, the row of suite {row['suite']} does not")
    # What papaia-addons ships, whether the row names it or not (qdrant-ingest,
    # paperless-connect).
    delivers = sorted({*shipped, *(provenance.suite_addons() - provenance.OWN_REPOSITORY_ADDONS)})
    for release in [*addon_repos, *modules.values()]:
        where = f"{release.repository} {release.commit}"
        addons = contents.get((release.repository, release.commit))
        if addons is None:
            found.append(f"{where}: no entry in {provenance.LIST_PATH}")
            continue
        version = bill_versions[release.repository]
        if listed[(release.repository, release.commit)] != version:
            found.append(
                f"{where}: the entry is that of version "
                f"{listed[(release.repository, release.commit)]}, {bom} names {version}"
            )
        wanted = [release.repository] if release.repository in modules else delivers
        found += [f"{where}: the entry lacks add-on {n}" for n in wanted if n not in addons]
    moved = [
        n for n in shipped if before is not None and row["versions"][n] != before["versions"].get(n)
    ]
    found += [
        f"{r.repository} {r.commit}: the commit suite {before['suite']} delivered, although "
        f"the row of suite {row['suite']} moves {', '.join(moved)}"
        for r in addon_repos if moved and r.commit in delivered
    ]
    return found


def check(bom: Path, repo_root: Path) -> int:
    try:
        found = missing(bom, repo_root)
    except ListError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    for line in found:
        print(f"FAULT: {line}", file=sys.stderr)
    if found:
        print(
            f"{bom} must not be signed: correct the bill of materials, the row in "
            f"{suite.MATRIX_PATH} or {provenance.LIST_PATH} first; no installation can verify "
            "these add-ons otherwise.",
            file=sys.stderr,
        )
        return 1
    print(f"{bom} and {provenance.LIST_PATH} hold every add-on of the suite's row:")
    doc = yaml.safe_load(bom.read_text(encoding="utf-8"))
    for repo in doc["repos"]:
        if repo["role"] == provenance.ADDON_REPO_ROLE or (
            repo["name"] in provenance.OWN_REPOSITORY_ADDONS
        ):
            print(f"  {repo['name']} {repo['version']} {repo['commit']}")
    return 0


def main(argv: list[str] | None = None, stream: IO[bytes] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--repository")
    parser.add_argument("--version")
    parser.add_argument("--check", type=Path, metavar="BOM")
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    if args.check is not None:
        if args.repository or args.version:
            parser.error("--check goes without --repository and --version")
        return check(args.check, args.repo_root)
    if not args.repository or not args.version:
        parser.error("--repository and --version are required")
    path = args.repo_root / provenance.LIST_PATH
    try:
        if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
            raise ListError(f"--version: X.Y.Z expected, got {args.version!r}")
        commit, addons = read_archive(
            stream or sys.stdin.buffer, args.repository, args.repo_root
        )
        text = path.read_text(encoding="utf-8") if path.is_file() else None
        text = updated(text, args.repository, args.version, commit, addons)
    except (ListError, tarfile.TarError, OSError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    path.write_bytes(text.encode("utf-8"))
    count = sum(len(files) for files in addons.values())
    print(f"{provenance.LIST_PATH}: {args.repository} {args.version} at {commit}, "
          f"{len(addons)} add-on(s), {count} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
