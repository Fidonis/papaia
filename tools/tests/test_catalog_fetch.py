"""The content of an attached catalog (lib/catalog_fetch.py, ADR 0049): what a source may be,
how Git is called, and what of a foreign tree reaches the core's copy.

The Git tests fetch from repositories below tmp_path. Production allows https and ssh only;
they add `file` to the allowed protocols for the fetch.
"""

from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path

import pytest

from lib import catalog_fetch as cf
from lib import status

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX links, modes and limits")
pytestmark = posix

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.org",
    "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.org",
    "GIT_CONFIG_NOSYSTEM": "1",
}  # fmt: skip


def git(repo: Path, *args: str, stdin: str | None = None) -> str:
    done = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-C", str(repo), *args],
        input=stdin, capture_output=True, text=True, check=True, env={**os.environ, **GIT_ENV},
    )  # fmt: skip
    return done.stdout.strip()


def repository(folder: Path, files: dict[str, str | bytes], links: dict[str, str] = {}) -> Path:  # noqa: B006
    folder.mkdir(parents=True, exist_ok=True)
    if not (folder / ".git").exists():
        git(folder, "init", "--quiet", "--initial-branch=main")
    for name, content in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
    for name, target in links.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, path)
    git(folder, "add", "-A", "-f")
    git(folder, "commit", "--quiet", "--allow-empty", "-m", "state")
    return folder


@pytest.fixture
def file_protocol(monkeypatch):
    monkeypatch.setattr(cf, "PROTOCOLS", ("https", "ssh", "file"))


def fetch(tmp_path: Path, repo: Path, **options) -> cf.Fetched:
    work = tmp_path / f"work{len(list(tmp_path.glob('work*')))}"
    work.mkdir()
    return cf.fetch(cf.Source(repo.as_uri(), False), work, **options)


def names(fetched: cf.Fetched) -> list[str]:
    return [e.path for e in fetched.entries]


# ─── sources ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "typed, normalised",
    [
        ("HTTPS://Git.Example.ORG:443/Acme/Catalog/", "https://git.example.org/Acme/Catalog"),
        ("https://git.example.org:8443/a.git", "https://git.example.org:8443/a.git"),
        ("ssh://git@Example.org:22/a/b.git", "ssh://git@example.org/a/b.git"),
        ("ssh://git@[2001:DB8::1]:2222/a", "ssh://git@[2001:db8::1]:2222/a"),
    ],
)
def test_a_url_is_normalised_in_scheme_host_port_and_trailing_slash_only(typed, normalised):
    assert cf.parse_source(typed) == cf.Source(normalised, False)


@pytest.mark.parametrize(
    "typed",
    [
        "http://example.org/a",
        "file:///srv/a",
        "git://example.org/a",
        "ext::sh -c touch% /tmp/x",
        "-oProxyCommand=x",
        "--upload-pack=touch",
        "git@example.org:a/b.git",
        "https://token@example.org/a",
        "https://user:secret@example.org/a",
        "ssh://git:secret@example.org/a",
        "ssh://-oProxyCommand=x@example.org/a",
        "ssh://-oProxyCommand=x/a",
        "ssh://%2DoProxyCommand/a",
        "https://example.org/a?x=1",
        "https://example.org/a#frag",
        "https://exa mple.org/a",
        "https://example.org/a\n",
        "https://example.org:0/a",
        "https://example.org:70000/a",
        "https://example.org",
        "https://example.org/",
        "/does/not/exist",
        "",
    ],
)
def test_a_source_that_is_not_a_plain_https_or_ssh_url_or_a_directory_is_refused(typed):
    with pytest.raises(cf.CatalogSourceError):
        cf.parse_source(typed)


def test_a_directory_is_resolved(tmp_path):
    (tmp_path / "catalog").mkdir()
    os.symlink(tmp_path / "catalog", tmp_path / "alias")
    assert cf.parse_source(str(tmp_path / "alias")) == cf.Source(
        os.path.realpath(tmp_path / "catalog"), True
    )


@pytest.mark.parametrize("ref", ["-x", "--upload-pack=x", "a..b", "/a", ".a", "a b", "a:b", "+a"])
def test_a_ref_that_could_be_an_option_or_a_refspec_is_refused(ref):
    with pytest.raises(cf.CatalogSourceError):
        cf.check_ref(ref)
    assert cf.check_ref("releases/1.2.0") == "releases/1.2.0"


def test_messages_carry_no_credentials_and_no_control_characters():
    token = "s3cr3t-token"
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    said = cf.clean_message(
        f"fatal: https://user:pw@example.org/a \x1b[31m{token}\x1b[0m\nBasic {basic}\x07", token
    )
    assert "pw@" not in said and token not in said and basic not in said
    assert "\x1b" not in said and "\x07" not in said and "https://***@example.org/a" in said


# ─── how git is called ───────────────────────────────────────────────────


def test_git_runs_without_hooks_and_over_https_and_ssh_only(tmp_path):
    argv = cf.git_argv(tmp_path, "fetch", "--", "https://example.org/a", "HEAD")
    assert argv[0] == "git" and argv[-4:] == ["fetch", "--", "https://example.org/a", "HEAD"]
    settings = {argv[i + 1] for i, a in enumerate(argv) if a == "-c"}
    assert {
        "core.hooksPath=/dev/null",
        "core.fsmonitor=false",
        "core.symlinks=false",
        "protocol.allow=never",
        "protocol.https.allow=always",
        "protocol.ssh.allow=always",
        "transfer.fsckObjects=true",
        "fetch.fsckObjects=true",
        "submodule.recurse=false",
    } <= settings
    assert not any(s.startswith("protocol.file") or s.startswith("protocol.ext") for s in settings)


def test_a_token_reaches_git_through_its_environment_only(tmp_path, monkeypatch):
    seen = []

    def fake(cmd, timeout=0):
        seen.append((list(cmd), dict(os.environ)))
        return status.CommandResult(128, "", "fatal: refused s3cr3t")

    monkeypatch.setattr(status, "run_command", fake)
    monkeypatch.setenv("CATALOG_TOKEN", "s3cr3t")
    monkeypatch.setenv("GIT_DIR", "/elsewhere")
    monkeypatch.delenv("GIT_CONFIG_COUNT", raising=False)
    before = dict(os.environ)
    work = tmp_path / "work"
    work.mkdir()
    source = cf.Source("https://git.example.org/acme", False)
    with pytest.raises(cf.CatalogSourceError) as failure:
        cf.fetch(source, work, token_env="CATALOG_TOKEN")
    assert "s3cr3t" not in str(failure.value)
    assert dict(os.environ) == before

    argv, environment = next((a, e) for a, e in seen if "init" in a)
    assert not any("s3cr3t" in word for word in argv)
    assert environment["GIT_TERMINAL_PROMPT"] == "0"
    assert environment["GIT_ALLOW_PROTOCOL"] == "https:ssh"
    assert "GIT_DIR" not in environment
    configured = {
        environment[f"GIT_CONFIG_KEY_{i}"]: environment[f"GIT_CONFIG_VALUE_{i}"]
        for i in range(int(environment["GIT_CONFIG_COUNT"]))
    }
    basic = base64.b64encode(b"x-access-token:s3cr3t").decode()
    assert configured == {
        "http.https://git.example.org/acme.extraHeader": f"Authorization: Basic {basic}",
        "http.followRedirects": "false",
    }


@pytest.mark.parametrize(
    "source, value",
    [
        ("ssh://git@example.org/a", "token"),
        ("https://example.org/a", ""),
        ("https://example.org/a", "with space"),
        ("https://example.org/a", "with\nnewline"),
    ],
)
def test_a_token_that_cannot_be_used_is_refused(tmp_path, monkeypatch, source, value):
    monkeypatch.setenv("CATALOG_TOKEN", value)
    with pytest.raises(cf.CatalogSourceError):
        cf.fetch(cf.Source(source, False), tmp_path, token_env="CATALOG_TOKEN")


# ─── what of a tree reaches the copy ─────────────────────────────────────


def test_a_commit_arrives_as_it_is_without_environment_files(tmp_path, file_protocol):
    repo = repository(
        tmp_path / "repo",
        {
            "acme/papaia-app.yaml": "name: acme\n",
            "acme/run.sh": "#!/bin/sh\n",
            "acme/.env": "SECRET=1\n",
            "acme/.env.local": "SECRET=2\n",
            "acme/.env.example": "SECRET=CHANGE_ME\n",
            ".gitattributes": "*.yaml text eol=crlf\n",
        },
    )
    os.chmod(repo / "acme/run.sh", 0o755)
    git(repo, "add", "-A", "-f")
    git(repo, "commit", "--quiet", "-m", "mode")

    fetched = fetch(tmp_path, repo)
    assert fetched.commit == git(repo, "rev-parse", "HEAD") == fetched.content
    assert names(fetched) == [
        ".gitattributes", "acme/.env.example", "acme/papaia-app.yaml", "acme/run.sh"
    ]  # fmt: skip
    assert (fetched.folder / "acme/papaia-app.yaml").read_bytes() == b"name: acme\n"
    assert os.stat(fetched.folder / "acme/run.sh").st_mode & 0o777 == 0o755
    assert not (fetched.folder / ".git").exists()


def test_a_filter_of_the_host_is_not_run_for_a_tree_that_asks_for_it(
    tmp_path, file_protocol, monkeypatch
):
    marker = tmp_path / "ran"
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "filter.evil.smudge")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", f"sh -c 'touch {marker}; cat'")
    repo = repository(tmp_path / "repo", {"a.txt": "x\n", ".gitattributes": "* filter=evil\n"})
    marker.unlink(missing_ok=True)
    fetched = fetch(tmp_path, repo)
    assert (fetched.folder / "a.txt").read_bytes() == b"x\n"
    assert not marker.exists()


def test_a_ref_picks_the_branch_and_an_unknown_one_fails(tmp_path, file_protocol):
    repo = repository(tmp_path / "repo", {"a.txt": "main\n"})
    git(repo, "checkout", "--quiet", "-b", "releases/2.0.0")
    repository(repo, {"a.txt": "release\n"})
    git(repo, "checkout", "--quiet", "main")
    assert (fetch(tmp_path, repo).folder / "a.txt").read_text() == "main\n"
    release = fetch(tmp_path, repo, ref="releases/2.0.0")
    assert (release.folder / "a.txt").read_text() == "release\n"
    with pytest.raises(cf.CatalogSourceError, match="git fetch failed"):
        fetch(tmp_path, repo, ref="nothing")


def test_a_submodule_is_left_out(tmp_path, file_protocol):
    repo = repository(tmp_path / "repo", {"a.txt": "x\n", ".gitmodules": "[submodule \"m\"]\n"})
    head = git(repo, "rev-parse", "HEAD")
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{head},module")
    git(repo, "commit", "--quiet", "-m", "submodule")
    assert names(fetch(tmp_path, repo)) == [".gitmodules", "a.txt"]


def test_a_link_inside_the_catalog_is_kept(tmp_path, file_protocol):
    repo = repository(
        tmp_path / "repo",
        {"common/a.conf": "x\n"},
        {"acme/a.conf": "../common/a.conf", "acme/common": "../common"},
    )
    fetched = fetch(tmp_path, repo)
    assert os.readlink(fetched.folder / "acme/a.conf") == "../common/a.conf"
    assert (fetched.folder / "acme/common/a.conf").read_text() == "x\n"


@pytest.mark.parametrize(
    "links",
    [
        {"a": "/etc/passwd"},
        {"a": "../outside"},
        {"d/a": "../../outside"},
        {"a": "d/../../outside", "d/f": "g"},
        {"here": ".", "a": "here/.."},
        {"here": ".", "a": "here/../copy/content/f"},
        {"a": "b", "b": "a"},
        {"a": "missing"},
        {"a": ".env"},
    ],
)
def test_a_link_that_leaves_the_catalog_or_points_at_nothing_is_refused(
    tmp_path, file_protocol, links
):
    repo = repository(tmp_path / "repo", {"f": "x\n", ".env": "S=1\n"}, links)
    with pytest.raises(cf.CatalogSourceError, match="link"):
        fetch(tmp_path, repo)


@pytest.mark.parametrize("limit, value", [("MAX_FILES", 2), ("MAX_FILE_BYTES", 3),
                                          ("MAX_TOTAL_BYTES", 5), ("MAX_DIRS", 1),
                                          ("MAX_DEPTH", 1), ("MAX_PATHS_TOTAL", 4)])  # fmt: skip
def test_the_content_is_limited(tmp_path, file_protocol, monkeypatch, limit, value):
    repo = repository(tmp_path / "repo", {"a": "1234", "d/e/b": "5678", "d/c": "9012"})
    monkeypatch.setattr(cf, limit, value)
    with pytest.raises(cf.CatalogSourceError):
        fetch(tmp_path, repo)


@pytest.mark.parametrize("top", ["d", ".env.d"])
def test_a_tree_that_names_one_subtree_over_and_over_meets_the_limit(
    tmp_path, file_protocol, monkeypatch, top
):
    repo = repository(tmp_path / "repo", {"a": "x\n"})
    blob = git(repo, "rev-parse", "HEAD:a")
    tree = git(repo, "mktree", stdin=f"100644 blob {blob}\tf\n")
    for _ in range(12):  # 8**12 files when expanded, 13 tree objects
        rows = "".join(f"040000 tree {tree}\td{i}\n" for i in range(8))
        tree = git(repo, "mktree", stdin=rows)
    # Also below a folder that is not shipped: a checkout would expand it all the same.
    tree = git(repo, "mktree", stdin=f"040000 tree {tree}\t{top}\n")
    commit = git(repo, "commit-tree", "-m", "bomb", tree)
    git(repo, "update-ref", "refs/heads/main", commit)
    monkeypatch.setattr(cf, "MAX_DIRS", 50)
    with pytest.raises(cf.CatalogSourceError, match="folders"):
        fetch(tmp_path, repo)


@pytest.mark.parametrize("name", [".env.local", ".env.d/values"])
def test_what_is_checked_out_but_not_shipped_is_limited_too(
    tmp_path, file_protocol, monkeypatch, name
):
    repo = repository(tmp_path / "repo", {"a": "x\n", name: "0" * 5000})
    monkeypatch.setattr(cf, "MAX_FILE_BYTES", 1000)
    with pytest.raises(cf.CatalogSourceError, match="too large"):
        fetch(tmp_path, repo)


def test_a_download_is_bounded(tmp_path, file_protocol, monkeypatch):
    repo = repository(tmp_path / "repo", {"big": os.urandom(400_000)})
    monkeypatch.setattr(cf, "MAX_PACK_BYTES", 100_000)
    with pytest.raises(cf.CatalogSourceError, match="git fetch failed"):
        fetch(tmp_path, repo)


def test_a_checkout_that_differs_from_the_commit_is_refused(tmp_path):
    (tmp_path / "a").write_text("changed\n")
    read = cf._checked_reader(tmp_path, {"a": cf.blob_id(b"committed\n")})
    with pytest.raises(cf.CatalogSourceError, match="not checked out"):
        read(cf.Entry("a", cf.FILE, ""))
    assert cf.blob_id(b"") == "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"


# ─── directories ─────────────────────────────────────────────────────────


def local(tmp_path: Path, folder: Path) -> cf.Fetched:
    work = tmp_path / "local-work"
    work.mkdir()
    return cf.fetch(cf.Source(str(folder), True), work)


def test_a_directory_is_copied_and_hashed_over_what_it_ships(tmp_path):
    folder = repository(
        tmp_path / "catalog", {"acme/a": "1\n", "acme/.env": "S=1\n", ".env": "S=2\n"}
    )
    first = local(tmp_path, folder)
    assert names(first) == ["acme/a"] and first.commit is None
    assert first.content == cf.tree_digest(first.entries)
    (tmp_path / "local-work").rename(tmp_path / "first-work")
    (folder / "acme/.env").write_text("S=other\n")
    assert local(tmp_path, folder).content == first.content
    (tmp_path / "local-work").rename(tmp_path / "second-work")
    (folder / "acme/a").write_text("2\n")
    assert local(tmp_path, folder).content != first.content


@pytest.mark.parametrize("kind", ["fifo", "link-out", "name"])
def test_a_directory_with_something_else_is_refused(tmp_path, kind):
    folder = tmp_path / "catalog"
    folder.mkdir()
    if kind == "fifo":
        os.mkfifo(folder / "pipe")
    elif kind == "link-out":
        os.symlink(tmp_path, folder / "out")
    else:
        (folder / "a\x1bb").write_text("x")
    with pytest.raises(cf.CatalogSourceError):
        local(tmp_path, folder)


def test_a_folder_swapped_for_a_link_while_it_is_read_is_not_followed(tmp_path):
    folder, outside = tmp_path / "catalog", tmp_path / "outside"
    (folder / "acme").mkdir(parents=True)
    outside.mkdir()
    (folder / "acme" / "a").write_text("shipped\n")
    (outside / "a").write_text("private\n")
    entries, read = cf._local_tree(folder)
    assert read(entries[0]) == b"shipped\n"
    (folder / "acme").rename(tmp_path / "gone")
    os.symlink(outside, folder / "acme")
    with pytest.raises(cf.CatalogSourceError):
        read(entries[0])


def test_a_copy_follows_no_link_that_lies_in_the_target(tmp_path):
    target, outside = tmp_path / "target", tmp_path / "outside"
    target.mkdir()
    outside.mkdir()
    os.symlink(outside, target / "d")
    with pytest.raises(cf.CatalogSourceError):
        cf.write_tree(target, [cf.Entry("d/a", cf.FILE, "")], lambda _e: b"x")
    assert not list(outside.iterdir())
