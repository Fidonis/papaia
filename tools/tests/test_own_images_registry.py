"""Own images through a real registry: build, push, sign, list and check at start.

A throwaway `registry` container on 127.0.0.1 stands in for the release registry, the
way a local test environment does (images under `<host>/unpublished/`, used through
PAPAIA_IMAGE_MIRROR). The images are built by `tools/build-images` from a commit of
this checkout's declared inputs, for linux/amd64 and linux/arm64; one is signed with a
throwaway key, the bill of materials is signed with the same key, and the start check
(`image-verify`) runs against the registry:

- the signed image passes;
- the same image unsigned is refused;
- the same name and tag with another digest is refused.

The build is reproducible, so the digest built here must be the one the shipped compose
file pins: a change to an input without a new pin fails here.

Needs Docker with a buildx builder that builds both platforms at once (the docker
driver with the containerd image store, or a docker-container builder) and network
access for the base images; skipped otherwise, unless PAPAIA_REQUIRE_OWN_IMAGE_BUILD=1,
which turns every such skip into a failure. The docker probes, the commands and the wait
for the registry share one deadline (`hang_guard`, PAPAIA_TEST_HANG_GUARD_SECONDS); a
probe that runs out of it is reported with its measured duration.
PAPAIA_OWN_IMAGES_TEST_PROJECT names the containers (default papaia-own-images-test),
PAPAIA_OWN_IMAGES_TEST_PORT the registry port (default: a free port).
"""

from __future__ import annotations

import io
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tarfile
import time
import urllib.request
from pathlib import Path

import hang_guard
import live_names
import pytest
import yaml
from test_images import _bom, _new_keypair, _sign_bytes
from test_own_images import (
    ALPINE_IMAGES,
    DEBIAN_ARCH_ALL,
    DEBIAN_FIXES,
    DEBIAN_IMAGES,
    alpine_fixes,
)

from lib import cli, images, own_images, suite

REPO = Path(__file__).resolve().parents[2]
PROJECT = live_names.project("own-images-test", "PAPAIA_OWN_IMAGES_TEST_PROJECT")
REGISTRY_IMAGE = (
    "registry:2.8.3@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
)
EGRESS = "ghcr.io/fidonis/papaia-egress"
LIFECYCLE = "ghcr.io/fidonis/papaia-lifecycle"
AUDIT = "ghcr.io/fidonis/papaia-audit"
MEMORY = "ghcr.io/fidonis/papaia-memory"
PEOPLE = "ghcr.io/fidonis/papaia-people"
INDEX_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)


def _required() -> bool:
    return os.environ.get("PAPAIA_REQUIRE_OWN_IMAGE_BUILD") == "1"


def _unavailable(reason: str) -> None:
    """Skip without the build, fail loudly when the build is required."""
    if _required():
        pytest.fail(f"{reason} (PAPAIA_REQUIRE_OWN_IMAGE_BUILD=1)", pytrace=False)
    pytest.skip(reason)


def _probe(*args: str) -> subprocess.CompletedProcess:
    """Run a docker probe under the hang guard. A probe that runs out of time is reported
    with its measured duration: a slow host is no reason to skip quietly."""
    limit = hang_guard.seconds()
    started = time.monotonic()
    proc = subprocess.Popen(list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, start_new_session=True)
    try:
        out, err = proc.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        _unavailable(f"'{' '.join(args)}' did not answer within {limit:g} s (measured "
                     f"{time.monotonic() - started:.1f} s); on a slow host raise "
                     f"{hang_guard.ENV}")
    return subprocess.CompletedProcess(list(args), proc.returncode, out, err)


def _docker_available() -> None:
    if shutil.which("docker") is None:
        _unavailable("Docker is not installed")
    if _probe("docker", "buildx", "version").returncode != 0:
        _unavailable("Docker buildx is not available")


def _multi_platform() -> bool:
    """Whether the current builder can build and push an index of two platforms: the
    docker driver only with the containerd image store, other drivers always."""
    inspect = _probe("docker", "buildx", "inspect")
    if inspect.returncode != 0:
        return False
    driver = next((line.split(":", 1)[1].strip() for line in inspect.stdout.splitlines()
                   if line.startswith("Driver:")), "")
    if driver != "docker":
        return True
    info = _probe("docker", "info", "--format", "{{json .DriverStatus}}")
    return "io.containerd.snapshotter" in info.stdout


@pytest.fixture(scope="module")
def docker_buildx() -> None:
    _docker_available()


def _run(*args: str, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), capture_output=True, text=True, env=env,
                          timeout=hang_guard.seconds(), check=check)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_for_registry(name: str, port: int) -> None:
    """Wait until the registry answers /v2/, under one overall deadline (the hang guard);
    a container that stopped fails at once, with its log."""
    limit = hang_guard.seconds()
    started = time.monotonic()
    while True:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/v2/", timeout=5).close()
            return
        except OSError:
            pass
        state = _run("docker", "inspect", "--format", "{{.State.Status}}", name, check=False)
        if state.returncode != 0 or state.stdout.strip() in ("exited", "dead"):
            logs = _run("docker", "logs", "--tail", "20", name, check=False)
            pytest.fail(f"the test registry stopped ({state.stdout.strip() or 'gone'}):\n"
                        f"{logs.stdout}{logs.stderr}")
        if time.monotonic() - started >= limit:
            pytest.fail(f"the test registry did not answer /v2/ within {limit:g} s; on a "
                        f"slow host raise {hang_guard.ENV}")
        time.sleep(0.5)


@pytest.fixture
def registry(docker_buildx):
    port = int(os.environ.get("PAPAIA_OWN_IMAGES_TEST_PORT") or _free_port())
    name = f"{PROJECT}-registry"
    _run("docker", "rm", "-f", "-v", name, check=False)
    try:
        _run("docker", "run", "-d", "--name", name, "-p", f"127.0.0.1:{port}:5000",
             "--read-only", "--tmpfs", "/var/lib/registry", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges:true", REGISTRY_IMAGE)
        _wait_for_registry(name, port)
        yield f"127.0.0.1:{port}/unpublished/"
    finally:
        _run("docker", "rm", "-f", "-v", name, check=False)


def _checkout(tmp_path: Path) -> Path:
    """A commit with exactly what the build reads: the declaration, the inputs, the
    license, VERSION, the signature setting and the compose files of the services."""
    root = tmp_path / "core"
    files = {own_images.DECLARATION_PATH.as_posix(), images.SIGNATURES_PATH.as_posix(),
             "VERSION", "LICENSE"}
    services = set()
    for image in own_images.load(REPO):
        files.update(image.inputs)
        services.update(image.services)
    for path in (REPO / "src").rglob("docker-compose*.yml"):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if services & set(doc.get("services") or {}):
            files.add(path.relative_to(REPO).as_posix())
    for rel in sorted(files):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, root / rel)
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org"}
    for args in (("init", "-q", "-b", "main"), ("add", "-A"), ("commit", "-q", "-m", "core")):
        _run("git", "-C", str(root), *args, env=env)
    return root


def _cosign_key(tmp_path: Path, private: Path, password: str) -> Path:
    """The throwaway P-256 key in cosign's encrypted format (cosign import-key-pair)."""
    keys = tmp_path / "keys"
    keys.mkdir()
    pkcs8 = keys / "signing.pem"
    _run("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(private), "-out", str(pkcs8))
    _run("docker", "run", "--rm", "--name", f"{PROJECT}-cosign-import", "--network", "none",
         "-e", "COSIGN_PASSWORD", "--user", f"{os.getuid()}:{os.getgid()}",
         "-v", f"{keys}:/keys", own_images.COSIGN_IMAGE, "import-key-pair",
         "--key", "/keys/signing.pem", "--output-key-prefix", "/keys/cosign",
         env={**os.environ, "COSIGN_PASSWORD": password})
    pkcs8.unlink()
    return keys / "cosign.key"


def _index(prefix: str, name: str, digest: str) -> dict:
    ref = images.parse_ref(f"{prefix}{name}@{digest}")
    request = urllib.request.Request(
        f"http://{ref.registry}/v2/{ref.repository}/manifests/{digest}",
        headers={"Accept": ", ".join(INDEX_TYPES)},
    )
    with urllib.request.urlopen(request, timeout=10) as answer:
        return json.loads(answer.read())


def _verify(root: Path, config: Path, refs: list[str]) -> int:
    listing = config / "images.txt"
    listing.write_text("\n".join(refs) + "\n", encoding="utf-8")
    return cli.main(["--repo-root", str(root), "--config-dir", str(config), "image-verify",
                     f"--images-file={listing}", "--command=start"])


def _dpkg_status(ref: str, platform: str) -> dict[str, dict[str, str]]:
    """The dpkg status of one platform of `ref` by package name, read from the image's
    file system without running it, so the foreign platform needs no emulation."""
    name = f"{PROJECT}-dpkg-{platform.rsplit('/', 1)[1]}"
    _run("docker", "rm", "-f", name, check=False)
    try:
        _run("docker", "create", "--platform", platform, "--name", name, ref)
        copied = subprocess.run(["docker", "cp", f"{name}:/var/lib/dpkg/status", "-"],
                                capture_output=True, timeout=hang_guard.seconds(), check=True)
    finally:
        _run("docker", "rm", "-f", name, check=False)
    with tarfile.open(fileobj=io.BytesIO(copied.stdout)) as archive:
        member = archive.extractfile("status")
        assert member is not None
        text = member.read().decode("utf-8")
    packages: dict[str, dict[str, str]] = {}
    for stanza in text.split("\n\n"):
        fields = dict(line.split(": ", 1) for line in stanza.splitlines()
                      if ": " in line and not line.startswith(" "))
        if "Package" in fields:
            packages[fields["Package"]] = fields
    return packages


def _at_least(ref: str, installed: str, fixed: str) -> bool:
    """dpkg's own version order, from the image on the host's platform."""
    done = _run("docker", "run", "--rm", "--name", f"{PROJECT}-dpkg-compare",
                "--network", "none", "--entrypoint", "dpkg", ref,
                "--compare-versions", installed, "ge", fixed, check=False)
    return done.returncode == 0


def _apk_installed(ref: str, platform: str) -> list[dict[str, str]]:
    """The apk database of one platform of `ref`, one entry per package record, read
    from the image's file system without running it, so the foreign platform needs no
    emulation."""
    name = f"{PROJECT}-apk-{platform.rsplit('/', 1)[1]}"
    _run("docker", "rm", "-f", name, check=False)
    try:
        _run("docker", "create", "--platform", platform, "--name", name, ref)
        copied = subprocess.run(["docker", "cp", f"{name}:/lib/apk/db/installed", "-"],
                                capture_output=True, timeout=hang_guard.seconds(), check=True)
    finally:
        _run("docker", "rm", "-f", name, check=False)
    with tarfile.open(fileobj=io.BytesIO(copied.stdout)) as archive:
        member = archive.extractfile("installed")
        assert member is not None
        text = member.read().decode("utf-8")
    records = []
    for stanza in text.split("\n\n"):
        fields = dict(line.split(":", 1) for line in stanza.splitlines()
                      if len(line) > 1 and line[1] == ":" and line[0] in "PVA")
        if "P" in fields:
            records.append(fields)
    return records


def _apk_at_least(ref: str, installed: str, fixed: str) -> bool:
    """apk's own version order (`apk version -t`), from the image on the host's platform."""
    done = _run("docker", "run", "--rm", "--name", f"{PROJECT}-apk-compare",
                "--network", "none", "--entrypoint", "apk", ref,
                "version", "-t", installed, fixed, check=False)
    return done.returncode == 0 and done.stdout.strip() in (">", "=")


def _export(ref: str, platform: str) -> bytes:
    """The file system of one platform of `ref` as a tar, without running the image, so the
    foreign platform needs no emulation."""
    name = f"{PROJECT}-files-{platform.rsplit('/', 1)[1]}"
    _run("docker", "rm", "-f", name, check=False)
    try:
        _run("docker", "create", "--platform", platform, "--name", name, ref)
        return subprocess.run(["docker", "export", name], capture_output=True,
                              timeout=hang_guard.seconds(), check=True).stdout
    finally:
        _run("docker", "rm", "-f", name, check=False)


def _image_files(data: bytes, db_members: tuple[str, ...]) -> tuple[set[str], dict[str, str]]:
    """(every path that is no directory, the text of the package database files) of an
    exported file system. A database member is a file name or, ending in `/`, a folder."""
    paths: set[str] = set()
    database: dict[str, str] = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            name = member.name.removeprefix("./").rstrip("/")
            if member.isdir():
                continue
            paths.add(name)
            if member.isfile() and any(
                name == m or (m.endswith("/") and name.startswith(m)) for m in db_members
            ):
                extracted = archive.extractfile(member)
                assert extracted is not None
                database[name] = extracted.read().decode("utf-8")
    return paths, database


def apk_owned(database: str) -> dict[str, str]:
    """Path -> package for every file the apk database (`lib/apk/db/installed`) lists."""
    owned: dict[str, str] = {}
    for record in database.split("\n\n"):
        package, folder = "", ""
        for line in record.splitlines():
            if line.startswith("P:"):
                package = line[2:]
            elif line.startswith("F:"):
                folder = line[2:]
            elif line.startswith("R:"):
                owned[f"{folder}/{line[2:]}".lstrip("/")] = package
    return owned


def dpkg_owned(lists: dict[str, str]) -> dict[str, str]:
    """Path -> package for every path the `/var/lib/dpkg/info/*.list` files name, with the
    merged /usr of the image (`/lib/x` is `usr/lib/x`)."""
    owned: dict[str, str] = {}
    for name, text in lists.items():
        package = name.rsplit("/", 1)[1].removesuffix(".list")
        for line in text.splitlines():
            path = line.strip().lstrip("/")
            if path.split("/", 1)[0] in ("bin", "sbin", "lib", "lib32", "lib64", "libx32"):
                path = f"usr/{path}"
            if path and path != ".":
                owned[path] = package
    return owned


def left_behind(base: dict[str, str], now: dict[str, str], present: set[str]) -> list[str]:
    """The files an older package version listed (`base`) that no package lists any more
    (`now`) and that the image still holds: what a COPY of the new package's files over the
    base leaves next to them when a file's name changes with its version."""
    return sorted(path for path in base if path not in now and path in present)


def _dockerfile_base(image: str, stage: str) -> str:
    """The pinned image the Dockerfile of `image` names for its stage `stage`."""
    text = (REPO / next(i.dockerfile for i in own_images.load(REPO) if i.name == image)
            ).read_text(encoding="utf-8")
    found = re.search(rf"^FROM (?:--platform=\S+ )?(\S+) AS {stage}$", text, re.MULTILINE)
    assert found, f"{image}: no stage {stage}"
    return found.group(1)


@pytest.fixture
def builder(docker_buildx):
    if not _multi_platform():
        _unavailable("the buildx builder cannot build linux/amd64 and linux/arm64 together "
                     "(docker driver without the containerd image store)")


def _memory_certificates_and_texts(present: set[str], where: str) -> None:
    """No root certificates of grpcio or certifi; the base's own, and the license texts."""
    site = "usr/local/lib/python3.12/site-packages/"
    assert not [p for p in present if p.startswith(site + "certifi")
                or p.endswith("_credentials/roots.pem")], where
    assert "etc/ssl/certs/ca-certificates.crt" in present, where
    for text in (REPO / "src" / "infra" / "memory" / "texts").iterdir():
        assert f"usr/share/licenses/papaia-memory/texts/{text.name}" in present, where


def _memory_gateway_needs_no_certifi(served: str) -> None:
    """The command `gateway` can make its HTTP clients, and gRPC and the protocol load."""
    script = ("import asyncio\nfrom papaia_memory import extproc, hook_adapter\n"
              "hooks = hook_adapter.load_hooks()\n"
              "import httpx\n"
              "httpx.AsyncClient(trust_env=False)\n"
              "async def build():\n    extproc.server(hooks, None, '127.0.0.1:0')\n"
              "asyncio.run(build())\n"
              "print('ready')\n")
    arch = _run("docker", "version", "--format", "{{.Server.Arch}}").stdout.strip()
    done = _run("docker", "run", "--rm", "--name", f"{PROJECT}-gateway", "--network", "none",
                "--platform", f"linux/{arch}", "--entrypoint", "python3", served,
                "-I", "-c", script)
    assert done.stdout.split() == ["ready"], done.stderr


def test_own_images_round_trip_through_a_registry(
    tmp_path: Path, builder, registry: str, capsys
):
    prefix = registry
    root = _checkout(tmp_path)
    builds = tmp_path / "builds.json"

    # Build every image for both platforms, twice: the same digest each time, and the
    # digest the shipped compose file pins.
    assert own_images.main(["--repo-root", str(root), "build", f"--registry={prefix}",
                            f"--out={builds}"]) == 0
    _, first = own_images.read_builds(builds)
    assert own_images.main(["--repo-root", str(root), "build", f"--registry={prefix}",
                            f"--out={builds}"]) == 0
    _, second = own_images.read_builds(builds)
    assert [b["digest"] for b in first] == [b["digest"] for b in second]
    built = {b["name"]: b for b in second}
    shipped = images.compose_services(REPO)
    for image in own_images.load(REPO):
        pinned = images.parse_ref(shipped[image.services[0]])
        assert built[image.name]["digest"] == pinned.digest, (
            f"{image.name}: the inputs build to {built[image.name]['digest']}, compose pins "
            f"{pinned.digest}; run tools/build-images build and pin"
        )
        index = _index(prefix, image.name, pinned.digest)
        assert index["mediaType"] in INDEX_TYPES
        platforms = {(m["platform"]["os"], m["platform"]["architecture"])
                     for m in index["manifests"]}
        assert platforms == {("linux", "amd64"), ("linux", "arm64")}

    # The Debian-based images carry the fixed zstd, zlib, OpenSSL, glibc and shadow on both
    # platforms.
    for name in sorted(DEBIAN_IMAGES):
        served = f"{prefix}{name}@{built[name]['digest']}"
        try:
            for arch in ("amd64", "arm64"):
                status = _dpkg_status(served, f"linux/{arch}")
                for package, fixed in DEBIAN_FIXES.items():
                    entry = status[package]
                    assert entry["Architecture"] == (
                        "all" if package in DEBIAN_ARCH_ALL else arch
                    )
                    assert entry["Status"] == "install ok installed"
                    assert _at_least(served, entry["Version"], fixed), (
                        f"{name} ({arch}): {package} {entry['Version']} is older than {fixed}"
                    )
                # The copy of the upgrade left no package half installed.
                assert all(e.get("Status") == "install ok installed" for e in status.values())
                # Only the files of the installed package versions: nothing an older
                # version listed stays behind.
                present, info = _image_files(_export(served, f"linux/{arch}"),
                                             ("var/lib/dpkg/info/",))
                _, base_info = _image_files(
                    _export(_dockerfile_base(name, "debian-base"), f"linux/{arch}"),
                    ("var/lib/dpkg/info/",))
                lists = {n: t for n, t in info.items() if n.endswith(".list")}
                base_lists = {n: t for n, t in base_info.items() if n.endswith(".list")}
                assert left_behind(dpkg_owned(base_lists), dpkg_owned(lists),
                                   present) == [], f"{name} ({arch})"
        finally:
            _run("docker", "image", "rm", served, check=False)

    # The Alpine-based images carry the fixed krb5, OpenSSL and BusyBox on both platforms.
    for name in sorted(ALPINE_IMAGES):
        served = f"{prefix}{name}@{built[name]['digest']}"
        try:
            for arch, apk_arch in (("amd64", "x86_64"), ("arm64", "aarch64")):
                records = _apk_installed(served, f"linux/{arch}")
                packages = [r["P"] for r in records]
                # The copy of the upgrade left every package listed exactly once.
                assert len(packages) == len(set(packages)), (
                    f"{name} ({arch}): packages listed twice in the apk database"
                )
                # Every package is of the platform's architecture (or of none).
                assert {r.get("A") for r in records} <= {apk_arch, "noarch"}
                installed = {r["P"]: r["V"] for r in records}
                for package, fixed in alpine_fixes(arch).items():
                    assert next(r["A"] for r in records if r["P"] == package) == apk_arch
                    assert _apk_at_least(served, installed[package], fixed), (
                        f"{name} ({arch}): {package} {installed[package]} is older than {fixed}"
                    )
                # Only the files of the installed package versions: no file of the
                # version a fix replaced stays next to the new one (an old libsqlite3.so.3.x
                # beside the new library), and no library of no package is there.
                present, db = _image_files(_export(served, f"linux/{arch}"),
                                           ("lib/apk/db/installed",))
                _, base_db = _image_files(
                    _export(_dockerfile_base(name, "alpine-base"), f"linux/{arch}"),
                    ("lib/apk/db/installed",))
                owned = apk_owned(db["lib/apk/db/installed"])
                assert left_behind(apk_owned(base_db["lib/apk/db/installed"]), owned,
                                   present) == [], f"{name} ({arch})"
                libraries = sorted(
                    p for p in present
                    if p.startswith(("lib/", "usr/lib/")) and p not in owned
                    and not p.startswith("lib/apk/db/")
                )
                assert libraries == [], f"{name} ({arch}): libraries of no package"
                if name == MEMORY:
                    _memory_certificates_and_texts(present, f"{name} ({arch})")
            if name == MEMORY:
                _memory_gateway_needs_no_certifi(served)
        finally:
            _run("docker", "image", "rm", served, check=False)

    # Sign the egress image only, with a throwaway key that also signs the bill of
    # materials; the signature goes to the release's signature repository behind the
    # mirror prefix.
    private, pem = _new_keypair(tmp_path)
    password = secrets.token_hex(16)
    key = _cosign_key(tmp_path, private, password)
    egress_only = tmp_path / "egress-build.json"
    own_images.write_builds(egress_only, prefix, [built[EGRESS]])
    env = {**os.environ, "COSIGN_PASSWORD": password}
    _, entries = own_images.read_builds(egress_only)
    own_images.sign(root, prefix, entries, key=key, env=env)

    # The bill of materials lists every own image with its digest.
    sboms = {}
    for name in built:
        sbom = tmp_path / f"{name.rsplit('/', 1)[1]}.cdx.json"
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "component": name}), "utf-8")
        sboms[name] = sbom
    listed = own_images.bom_entries(root, sboms)
    assert {(e["name"], e["digest"]) for e in listed} == {
        (name, build["digest"]) for name, build in built.items()
    }
    assert {EGRESS, LIFECYCLE, AUDIT, PEOPLE} <= set(built)
    # The bill of materials is the one of the suite the core belongs to: for a release
    # candidate (VERSION 1.10.0-rc.1) the suite it is a candidate of.
    version = images.suite_version(images.core_version(root))
    doc = _bom(pem, listed, version=version)
    (root / suite.RELEASE_KEY_PATH).write_text(pem, encoding="ascii")
    bom_file = images.bom_path(root, version)
    bom_file.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    sig_dir = tmp_path / "sig"
    sig_dir.mkdir()
    Path(f"{bom_file}.sig").write_text(_sign_bytes(private, bom_file.read_bytes(), sig_dir),
                                       encoding="ascii")
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(f"{images.MIRROR_VAR}={prefix}\n", encoding="utf-8")
    pins = images.compose_services(root)
    egress_pin = pins["papaia-egress"]
    lifecycle_pin = pins["papaia-lifecycle"]

    capsys.readouterr()
    assert _verify(root, config, [egress_pin]) == 0
    assert "verified" in capsys.readouterr().out

    assert _verify(root, config, [lifecycle_pin]) == 2
    assert "no signature" in capsys.readouterr().err

    arm64 = next(m["digest"] for m in _index(prefix, EGRESS, built[EGRESS]["digest"])["manifests"]
                 if m["platform"]["architecture"] == "arm64")
    other = egress_pin.split("@", 1)[0] + "@" + arm64
    assert _verify(root, config, [other]) == 2
    assert "digest differs" in capsys.readouterr().err

    # The image runs as a non-root user and carries its notice files.
    served = f"{prefix}{egress_pin}"
    try:
        shown = _run("docker", "run", "--rm", "--name", f"{PROJECT}-probe", "--network", "none",
                     served, "sh", "-c",
                     "id -u; ls /usr/share/licenses/papaia-egress "
                     "/usr/share/licenses/papaia-egress/texts").stdout.split()
    finally:
        _run("docker", "image", "rm", served, check=False)
    assert shown[0] != "0"
    assert {"LICENSE", "THIRD_PARTY_LICENSES.md", "Python-2.0.txt"} <= set(shown)


# ── the comparison of an image's files with its package list ────────────────


APK_BASE = """P:sqlite-libs
V:3.53.4-r0
F:usr/lib
R:libsqlite3.so.0
R:libsqlite3.so.3.53.4
F:lib/apk/db

P:busybox
V:1.37.0-r31
F:bin
R:busybox
"""
APK_NEW = """P:sqlite-libs
V:3.54.1-r1
F:usr/lib
R:libsqlite3.so.0
R:libsqlite3.so.3.54.1

P:busybox
V:1.37.0-r35
F:bin
R:busybox
"""


def test_a_file_an_older_version_left_behind_is_found():
    base, new = apk_owned(APK_BASE), apk_owned(APK_NEW)
    assert base["usr/lib/libsqlite3.so.3.53.4"] == "sqlite-libs"
    image = {"usr/lib/libsqlite3.so.0", "usr/lib/libsqlite3.so.3.54.1", "bin/busybox"}
    assert left_behind(base, new, image) == []
    # The final stage copied the new files over the base: the old library is still there.
    assert left_behind(base, new, image | {"usr/lib/libsqlite3.so.3.53.4"}) == [
        "usr/lib/libsqlite3.so.3.53.4"
    ]
    # A file a new version no longer lists, and that is gone too, is no finding.
    assert left_behind(base, new, set()) == []


def test_the_dpkg_lists_name_the_files_of_the_merged_usr():
    owned = dpkg_owned({"var/lib/dpkg/info/libc6:amd64.list": "/.\n/lib/x86_64-linux-gnu\n"
                        "/lib/x86_64-linux-gnu/libc.so.6\n/usr/bin/ldd\n"})
    assert owned == {
        "usr/lib/x86_64-linux-gnu": "libc6:amd64",
        "usr/lib/x86_64-linux-gnu/libc.so.6": "libc6:amd64",
        "usr/bin/ldd": "libc6:amd64",
    }


# ── the docker probes on a slow host ─────────────────────────────────────────


def _slow_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A `docker` on PATH that answers nothing for a minute."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "docker"
    fake.write_text("#!/bin/sh\nexec sleep 60\n", encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")


def test_a_probe_out_of_time_fails_loudly_when_the_build_is_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _slow_docker(tmp_path, monkeypatch)
    monkeypatch.setenv(hang_guard.ENV, "0.5")
    monkeypatch.setenv("PAPAIA_REQUIRE_OWN_IMAGE_BUILD", "1")
    started = time.monotonic()
    with pytest.raises(pytest.fail.Exception) as failed:
        _docker_available()
    assert time.monotonic() - started < 30
    message = str(failed.value)
    assert "'docker buildx version' did not answer within 0.5 s" in message
    assert "measured " in message and hang_guard.ENV in message
    with pytest.raises(pytest.fail.Exception, match="'docker buildx inspect' did not answer"):
        _multi_platform()


def test_a_probe_out_of_time_skips_with_its_duration_when_the_build_is_optional(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _slow_docker(tmp_path, monkeypatch)
    monkeypatch.setenv(hang_guard.ENV, "0.5")
    monkeypatch.delenv("PAPAIA_REQUIRE_OWN_IMAGE_BUILD", raising=False)
    with pytest.raises(pytest.skip.Exception, match=r"did not answer within 0\.5 s \(measured"):
        _docker_available()


def test_the_probes_wait_as_long_as_the_hang_guard(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(hang_guard.ENV, raising=False)
    assert hang_guard.seconds() == hang_guard.DEFAULT_SECONDS >= 300
    monkeypatch.setenv(hang_guard.ENV, "1200")
    assert hang_guard.seconds() == 1200
    for bad in ("0", "-5", "nan", "inf", "soon", str(hang_guard.MAX_SECONDS + 1)):
        monkeypatch.setenv(hang_guard.ENV, bad)
        with pytest.raises(ValueError, match=hang_guard.ENV):
            hang_guard.seconds()
