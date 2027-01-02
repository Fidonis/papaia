"""The key service of the connection registry with the pinned image (lib/connect_keys.py,
docs/connect-keys.md).

The service runs from the core's own compose file (read-only root file system, user of the
image, no capability, TLS 1.3 with a certificate of a test CA, a network without a route
out). Every step is the operator's command of the module, not a hand-made call:

  prepare (the placeholder the pinned registry needs to start) -> init -> unseal -> bootstrap
  -> the registry's token: encrypt and decrypt with an account id as context, HMAC and verify
  of the journal key, run by the pinned registry image itself; everything else (export, rotate,
  another key, policies) refused -> restart -> sealed -> unseal -> the same ciphertext opens ->
  bootstrap again changes nothing -> a root token from the recovery token and the shares,
  `--token-only` replaces the registry's token and revokes the old one -> renew. Also a
  signing key with a policy and a periodic token made as the registry's next release asks,
  signing before and after the restart.

Needs Docker and openssl; skipped without them. The Compose project and the address range of
the key network can be set with PAPAIA_KEYSERVICE_TEST_PROJECT and
PAPAIA_KEYSERVICE_TEST_SUBNET (a /24); only the objects the test creates are removed.
"""

from __future__ import annotations

import base64
import io
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import live_names
import pytest
import yaml

from lib import connect_keys


def _docker_available() -> bool:
    if shutil.which("docker") is None or shutil.which("openssl") is None:
        return False
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, timeout=20, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


pytestmark = pytest.mark.skipif(
    not _docker_available(), reason="Docker or openssl is not available"
)

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "src" / "infra" / "connect" / "docker-compose.yml"
PROJECT = live_names.project("keyservice-test", "PAPAIA_KEYSERVICE_TEST_PROJECT")
SUBNET = live_names.subnet("PAPAIA_KEYSERVICE_TEST_SUBNET")


def _docker(*args: str, check: bool = True, stdin: str | None = None, timeout: int = 240):
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, input=stdin, timeout=timeout,
        check=check,
    )


def _openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], capture_output=True, text=True, check=True)


def _pki(folder: Path) -> None:
    """A test CA and a server certificate for the key service, as the platform PKI gives."""
    folder.mkdir(parents=True)
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-keyout", str(folder / "ca.key"), "-out", str(folder / "ca.crt"), "-days", "2",
             "-subj", "/CN=test platform ca", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign")  # fmt: skip
    _openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-keyout", str(folder / "tls.key"), "-out", str(folder / "tls.csr"),
             "-subj", "/CN=connect-keyservice")  # fmt: skip
    (folder / "tls.ext").write_text(
        "subjectAltName=DNS:connect-keyservice\nextendedKeyUsage=serverAuth\n"
        "basicConstraints=critical,CA:FALSE\n", encoding="ascii",
    )  # fmt: skip
    _openssl("x509", "-req", "-in", str(folder / "tls.csr"), "-CA", str(folder / "ca.crt"),
             "-CAkey", str(folder / "ca.key"), "-CAcreateserial", "-days", "2",
             "-extfile", str(folder / "tls.ext"), "-out", str(folder / "tls.crt"))  # fmt: skip
    (folder / "tls.key").chmod(0o644)  # read by the image's user, any uid of the test
    folder.chmod(0o755)


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    config = tmp_path_factory.mktemp("keyservice-config")
    _pki(config / "pki" / "core" / "connect-keyservice")
    (config / ".env").write_text(
        f"COMPOSE_PROJECT_NAME={PROJECT}\nCOMPOSE_PROFILES=connect,connect-keyservice\n",
        encoding="utf-8",
    )
    subnet = config / "subnet.yml"
    subnet.write_text(
        yaml.safe_dump({"networks": {connect_keys.NETWORK: {
            "ipam": {"config": [{"subnet": str(SUBNET)}]}}}}),
        encoding="utf-8",
    )
    env = {
        **os.environ, "PAPAIA_CONFIG_DIR": str(config), "COMPOSE_PROJECT_NAME": PROJECT,
        "CONNECT_OWNER_DB_PASSWORD": "x", "CONNECT_SERVICE_DB_PASSWORD": "x",
        "OIDC_ISSUER": "https://idp.invalid/realms/x",
    }
    compose = ["docker", "compose", "-p", PROJECT, "-f", str(COMPOSE), "-f", str(subnet),
               "--profile", "connect-keyservice"]  # fmt: skip

    def run_compose(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([*compose, *args], env=env, capture_output=True, text=True,
                              timeout=300, check=False)  # fmt: skip

    started = run_compose("up", "-d", "connect-keyservice")
    try:
        assert started.returncode == 0, started.stderr
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            seen = connect_keys.probe(config, REPO)
            if seen.state != connect_keys.STATE_UNREACHABLE:
                break
            time.sleep(1)
        yield {"config": config, "compose": run_compose}
    finally:
        run_compose("down", "-v", "--remove-orphans", "-t", "5")
        _docker("volume", "rm", "-f", f"{PROJECT}_{connect_keys.TOKEN_VOLUME}", check=False)


def _shares(text: str) -> tuple[list[str], str]:
    shares = [line.split(": ", 1)[1].strip() for line in text.splitlines()
              if line.strip().startswith("share ")]  # fmt: skip
    root = next(line.split(": ", 1)[1].strip() for line in text.splitlines()
                if "initial root token" in line)  # fmt: skip
    return shares, root


def _asker(values: list[str]):
    queue = list(values)

    def ask(_prompt: str) -> str:
        return queue.pop(0) if queue else ""

    return ask


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _bao(ctx, args, token, stdin=None):
    done = ctx.bao.call(args, token=token, stdin=stdin)
    return done.returncode, done.stdout, done.stderr


def test_the_service_as_the_compose_file_declares_it(world):
    ctx = connect_keys.context(world["config"], REPO)
    container = ctx.bao.container
    info = json.loads(_docker("inspect", container).stdout)[0]
    host = info["HostConfig"]
    assert host["ReadonlyRootfs"] is True
    assert host["CapDrop"] == ["ALL"] and not host.get("CapAdd")
    assert "no-new-privileges:true" in host["SecurityOpt"]
    assert info["Config"]["User"] == "100:1000"
    assert not info["NetworkSettings"]["Ports"] or all(
        v is None for v in info["NetworkSettings"]["Ports"].values()
    ), "no port is published"
    networks = json.loads(_docker("network", "inspect", f"{PROJECT}_{connect_keys.NETWORK}").stdout)
    assert networks[0]["Internal"] is True
    assert connect_keys.status_of(ctx).state == connect_keys.STATE_UNINITIALISED
    # The healthcheck calls a store that answers healthy (TLS 1.3 only is in the configuration,
    # checked in test_connect_keys.py).
    deadline = time.monotonic() + 90
    health = ""
    while time.monotonic() < deadline and health != "healthy":
        health = _docker(
            "inspect", "--format", "{{.State.Health.Status}}", container
        ).stdout.strip()
        time.sleep(2)
    assert health == "healthy"


# The policy of the token of a service that signs with a key of its own, in the form of the
# registry's own policy for it (papaia-connect, deploy/openbao, MIT): sign with SHA-256 and
# read the public part; nothing else. The key is made without `exportable`.
_SIGN_POLICY = """
path "transit/sign/signing-key" {
  capabilities = ["update"]
  allowed_parameters = {
    "input"               = []
    "hash_algorithm"      = ["sha2-256"]
    "signature_algorithm" = ["pss", "pkcs1v15"]
    "salt_length"         = ["hash"]
    "key_version"         = []
  }
}
path "transit/keys/signing-key" {
  capabilities = ["read"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
"""


def _signing_token(ctx, root: str) -> str:
    """A key that signs, its policy and a periodic token of 24 hours, as the next release of
    the registry asks for its signing keys; made with a root token of the test's."""
    assert _bao(ctx, ["write", "sys/policies/acl/signing", "-"], root,
                json.dumps({"policy": _SIGN_POLICY}))[0] == 0  # fmt: skip
    assert _bao(ctx, ["write", "transit/keys/signing-key", "-"], root,
                json.dumps({"type": "rsa-2048"}))[0] == 0  # fmt: skip
    made = ctx.bao.call(["token", "create", "-policy=signing", "-no-default-policy", "-orphan",
                         "-period=24h", "-format=json"], token=root)  # fmt: skip
    assert made.returncode == 0, made.stderr
    return json.loads(made.stdout)["auth"]["client_token"]


def _sign(ctx, token: str, text: str) -> str | None:
    done = _bao(ctx, ["write", "-format=json", "transit/sign/signing-key", "-"], token,
                json.dumps({"input": _b64(text), "hash_algorithm": "sha2-256",
                            "signature_algorithm": "pss", "salt_length": "hash"}))  # fmt: skip
    return json.loads(done[1])["data"]["signature"] if done[0] == 0 else None


def _verified(ctx, root: str, text: str, signature: str) -> bool:
    done = _bao(ctx, ["write", "-format=json", "transit/verify/signing-key", "-"], root,
                json.dumps({"input": _b64(text), "signature": signature,
                            "hash_algorithm": "sha2-256", "signature_algorithm": "pss",
                            "salt_length": "hash"}))  # fmt: skip
    return done[0] == 0 and json.loads(done[1])["data"]["valid"] is True


def _encrypt(ctx, token, plain, context):
    done = _bao(ctx, ["write", "-format=json", "transit/encrypt/papaia-connect", "-"], token,
                json.dumps({"plaintext": _b64(plain), "context": _b64(context)}))
    assert done[0] == 0, done[2]
    return json.loads(done[1])["data"]["ciphertext"]


def _decrypt(ctx, token, ciphertext, context):
    done = _bao(ctx, ["write", "-format=json", "transit/decrypt/papaia-connect", "-"], token,
                json.dumps({"ciphertext": ciphertext, "context": _b64(context)}))
    if done[0] != 0:
        return None
    return base64.b64decode(json.loads(done[1])["data"]["plaintext"]).decode()


REGISTRY_IMAGE = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["connect"]["image"]

# What the pinned registry image does with its key provider `openbao`: the code of the image
# itself (`papaia_connect.crypto`, `journal`), the token file through its own permission check.
_REGISTRY_PROVIDER = """
import asyncio, httpx
from papaia_connect.crypto import OpenBaoTransit, open_values, seal_values
from papaia_connect.journal import OpenBaoSigner
from papaia_connect.main import _secret_file

async def main():
    token = _secret_file("/run/papaia/keys/registry.token")
    async with httpx.AsyncClient(base_url="https://connect-keyservice:8200") as http:
        keys = OpenBaoTransit(http, token=token, key="papaia-connect")
        sealed = await seal_values(keys, "acc-1", "t-1", {"password": "pw"})
        assert sealed.wrapped.startswith(b"vault:v1:"), sealed.wrapped
        assert await open_values(keys, sealed, "t-1") == {"password": "pw"}
        signer = OpenBaoSigner(http, token=token, key="papaia-connect-journal")
        mark = await signer.mac("a" * 64)
        assert await signer.check("a" * 64, mark) and not await signer.check("b" * 64, mark)
    print("registry-provider-ok")

asyncio.run(main())
"""


_REGISTRY_WITH_A_PLACEHOLDER = """
import asyncio, httpx
from papaia_connect.crypto import OpenBaoTransit, seal_values
from papaia_connect.main import _secret_file
from papaia_connect.model import RegistryError

async def main():
    token = _secret_file("/run/papaia/keys/registry.token")   # what the registry does at start
    async with httpx.AsyncClient(base_url="https://connect-keyservice:8200") as http:
        try:
            await seal_values(OpenBaoTransit(http, token=token, key="papaia-connect"),
                              "acc-1", "t-1", {"password": "pw"})
        except RegistryError as refused:
            print("fails-closed", refused.code)
            return
    raise SystemExit("a placeholder was accepted")

asyncio.run(main())
"""


def _registry_run(config: Path, script: str) -> subprocess.CompletedProcess:
    """The registry's image as the override wires it: its network, the volume with its token
    (read-only, the user of the image) and the CA file of the override."""
    (config / "certs" / "trust").mkdir(parents=True, exist_ok=True)
    pki = config / "pki" / "core" / "connect-keyservice"
    (config / "certs" / "local-ca.crt").write_text("# the local CA, not used here\n")
    shutil.copy(pki / "ca.crt", config / "certs" / "trust" / "ca-bundle.pem")
    assert connect_keys.write_trust(config) is not None
    wired = connect_keys.override(config)["services"][connect_keys.REGISTRY]
    args = ["run", "--rm", "--read-only", "--cap-drop", "ALL", "--user", "10001:10001",
            "--network", f"{PROJECT}_{connect_keys.NETWORK}",
            "--entrypoint", "/app/.venv/bin/python"]  # fmt: skip
    for volume in wired["volumes"]:
        source, rest = volume.split(":", 1)
        args += ["-v", f"{PROJECT}_{source}:{rest}" if "/" not in source else volume]
    for key, value in wired["environment"].items():
        args += ["-e", f"{key}={value}"]
    return _docker(*args, REGISTRY_IMAGE, "-c", script, check=False)


def _registry_provider_works(config: Path) -> subprocess.CompletedProcess:
    return _registry_run(config, _REGISTRY_PROVIDER)


def _encrypt(ctx, token, plain, context):
    done = _bao(ctx, ["write", "-format=json", "transit/encrypt/papaia-connect", "-"], token,
                json.dumps({"plaintext": _b64(plain), "context": _b64(context)}))
    assert done[0] == 0, done[2]
    return json.loads(done[1])["data"]["ciphertext"]


def _decrypt(ctx, token, ciphertext, context):
    done = _bao(ctx, ["write", "-format=json", "transit/decrypt/papaia-connect", "-"], token,
                json.dumps({"ciphertext": ciphertext, "context": _b64(context)}))
    if done[0] != 0:
        return None
    return base64.b64decode(json.loads(done[1])["data"]["plaintext"]).decode()


REGISTRY_IMAGE = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["connect"]["image"]

# What the pinned registry image does with its key provider `openbao`: the code of the image
# itself (`papaia_connect.crypto`, `journal`), the token file through its own permission check.
_REGISTRY_PROVIDER = """
import asyncio, httpx
from papaia_connect.crypto import OpenBaoTransit, open_values, seal_values
from papaia_connect.journal import OpenBaoSigner
from papaia_connect.main import _secret_file

async def main():
    token = _secret_file("/run/papaia/keys/registry.token")
    async with httpx.AsyncClient(base_url="https://connect-keyservice:8200") as http:
        keys = OpenBaoTransit(http, token=token, key="papaia-connect")
        sealed = await seal_values(keys, "acc-1", "t-1", {"password": "pw"})
        assert sealed.wrapped.startswith(b"vault:v1:"), sealed.wrapped
        assert await open_values(keys, sealed, "t-1") == {"password": "pw"}
        signer = OpenBaoSigner(http, token=token, key="papaia-connect-journal")
        mark = await signer.mac("a" * 64)
        assert await signer.check("a" * 64, mark) and not await signer.check("b" * 64, mark)
    print("registry-provider-ok")

asyncio.run(main())
"""


_REGISTRY_WITH_A_PLACEHOLDER = """
import asyncio, httpx
from papaia_connect.crypto import OpenBaoTransit, seal_values
from papaia_connect.main import _secret_file
from papaia_connect.model import RegistryError

async def main():
    token = _secret_file("/run/papaia/keys/registry.token")   # what the registry does at start
    async with httpx.AsyncClient(base_url="https://connect-keyservice:8200") as http:
        try:
            await seal_values(OpenBaoTransit(http, token=token, key="papaia-connect"),
                              "acc-1", "t-1", {"password": "pw"})
        except RegistryError as refused:
            print("fails-closed", refused.code)
            return
    raise SystemExit("a placeholder was accepted")

asyncio.run(main())
"""


def _registry_run(config: Path, script: str) -> subprocess.CompletedProcess:
    """The registry's image as the override wires it: its network, the volume with its token
    (read-only, the user of the image) and the CA file of the override."""
    (config / "certs" / "trust").mkdir(parents=True, exist_ok=True)
    pki = config / "pki" / "core" / "connect-keyservice"
    (config / "certs" / "local-ca.crt").write_text("# the local CA, not used here\n")
    shutil.copy(pki / "ca.crt", config / "certs" / "trust" / "ca-bundle.pem")
    assert connect_keys.write_trust(config) is not None
    wired = connect_keys.override(config)["services"][connect_keys.REGISTRY]
    args = ["run", "--rm", "--read-only", "--cap-drop", "ALL", "--user", "10001:10001",
            "--network", f"{PROJECT}_{connect_keys.NETWORK}",
            "--entrypoint", "/app/.venv/bin/python"]  # fmt: skip
    for volume in wired["volumes"]:
        source, rest = volume.split(":", 1)
        args += ["-v", f"{PROJECT}_{source}:{rest}" if "/" not in source else volume]
    for key, value in wired["environment"].items():
        args += ["-e", f"{key}={value}"]
    return _docker(*args, REGISTRY_IMAGE, "-c", script, check=False)


def _registry_provider_works(config: Path) -> subprocess.CompletedProcess:
    """The registry's image as the override wires it: its network, the volume with its token
    (read-only, the user of the image) and the CA file of the override."""
    (config / "certs" / "trust").mkdir(parents=True, exist_ok=True)
    pki = config / "pki" / "core" / "connect-keyservice"
    (config / "certs" / "local-ca.crt").write_text("# the local CA, not used here\n")
    shutil.copy(pki / "ca.crt", config / "certs" / "trust" / "ca-bundle.pem")
    assert connect_keys.write_trust(config) is not None
    wired = connect_keys.override(config)["services"][connect_keys.REGISTRY]
    args = ["run", "--rm", "--read-only", "--cap-drop", "ALL", "--user", "10001:10001",
            "--network", f"{PROJECT}_{connect_keys.NETWORK}",
            "--entrypoint", "/app/.venv/bin/python"]  # fmt: skip
    for volume in wired["volumes"]:
        source, rest = volume.split(":", 1)
        args += ["-v", f"{PROJECT}_{source}:{rest}" if "/" not in source else volume]
    for key, value in wired["environment"].items():
        args += ["-e", f"{key}={value}"]
    return _docker(*args, REGISTRY_IMAGE, "-c", _REGISTRY_PROVIDER, check=False)


def _without_the_recovery_token(world, ctx, shares, quiet) -> None:
    """The emergency path of docs/connect-keys.md, as written: the listener setting that
    allows the unauthenticated generation, a restart (a reload is not enough, tried by hand
    on 2.7.4), the shares alone, and the setting back."""
    config = world["config"]
    # closed as shipped
    closed = ctx.bao.call(["write", "sys/generate-root/attempt", "-"], stdin="{}")
    assert closed.returncode != 0 and "unsupported operation" in closed.stderr
    source = REPO / "src/infra/connect/keyservice/config/openbao.hcl"
    opened = config / "emergency-config"
    opened.mkdir()
    text = source.read_text().replace(
        'tls_min_version = "tls13"',
        'tls_min_version = "tls13"\n  disable_unauthed_generate_root_endpoints = false',
    )
    assert "disable_unauthed_generate_root_endpoints" in text
    (opened / "openbao.hcl").write_text(text)
    world["compose"]("stop", "-t", "5", "connect-keyservice")
    name = f"{PROJECT}-emergency"
    started = _docker(
        "run", "-d", "--name", name, "--network", f"{PROJECT}_{connect_keys.NETWORK}",
        "--network-alias", "connect-keyservice", "--user", "100:1000", "--read-only",
        "--tmpfs", "/tmp", "--cap-drop", "ALL", "-v", f"{PROJECT}_connect-keyservice:/openbao/file",
        "-v", f"{opened}:/openbao/config:ro",
        "-v", f"{config / 'pki/core/connect-keyservice'}:/run/papaia/tls:ro",
        "-e", "BAO_ADDR=https://connect-keyservice:8200", "-e", "BAO_CACERT=/run/papaia/tls/ca.crt",
        connect_keys.image_ref(REPO), "server", check=False,
    )  # fmt: skip
    try:
        assert started.returncode == 0, started.stderr
        bao = connect_keys.Bao(name)
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            seal = bao.call(["read", "-format=json", "sys/seal-status"])
            if seal.returncode == 0:
                break
            time.sleep(1)
        for share in shares[:3]:
            bao.call(["write", "-format=json", "sys/unseal", "-"],
                     stdin=json.dumps({"key": share}))  # fmt: skip
        begun = bao.json(["write", "-format=json", "sys/generate-root/attempt", "-"], stdin="{}")
        data = begun["data"]
        for share in shares[1:4]:
            step = bao.json(["write", "-format=json", "sys/generate-root/update", "-"],
                            stdin=json.dumps({"key": share, "nonce": data["nonce"]}))  # fmt: skip
        raw = base64.b64decode(step["data"]["encoded_token"] + "==")
        root = bytes(a ^ b for a, b in zip(raw, data["otp"].encode(), strict=False)).decode()
        looked = bao.call(["token", "lookup", "-format=json"], token=root)
        assert looked.returncode == 0 and '"root"' in looked.stdout
        assert bao.call(["token", "revoke", "-self"], token=root).returncode == 0
        # while it is open the running service says so, and the check would fail on it
        assert connect_keys.unauthed_root_open(REPO, type("C", (), {"bao": bao})()) is not None
    finally:
        _docker("rm", "-f", name, check=False)
    # the setting back: the service as shipped comes up sealed with the same store
    world["compose"]("up", "-d", "connect-keyservice")
    deadline = time.monotonic() + 60
    seen = connect_keys.probe(config, REPO)
    while seen.state == connect_keys.STATE_UNREACHABLE and time.monotonic() < deadline:
        time.sleep(1)
        seen = connect_keys.probe(config, REPO)
    assert seen.state == connect_keys.STATE_SEALED
    connect_keys.unseal(ctx, ask=_asker(shares[:3]), out=quiet)
    assert connect_keys.status_of(ctx).state == connect_keys.STATE_UNSEALED
    assert connect_keys.unauthed_root_open(REPO, ctx) is None  # closed again, as doctor sees it


def test_the_life_of_the_key_service_from_init_to_a_restart_and_a_lost_token(
    world, monkeypatch
):
    # the host of the test is no statement about its swap or a timer
    monkeypatch.setattr(connect_keys, "swap_state", lambda: ("off", "no swap"))
    monkeypatch.setattr(connect_keys, "renewal_runs", lambda _config, _now: True)
    config = world["config"]
    ctx = connect_keys.context(config, REPO)
    quiet = io.StringIO()

    # before init the registry has a token file with a placeholder: it starts, and every
    # operation that needs a key fails closed
    assert connect_keys.prepare(config, REPO) is True
    assert connect_keys.prepare(config, REPO) is False
    refused = _registry_run(config, _REGISTRY_WITH_A_PLACEHOLDER)
    assert refused.returncode == 0 and "fails-closed" in refused.stdout, refused.stderr

    # init prints the shares once, to a terminal, and never again
    with pytest.raises(connect_keys.KeyServiceError, match="terminal"):
        connect_keys.init(ctx, interactive=False)
    out = io.StringIO()
    connect_keys.init(ctx, out=out)
    shares, root = _shares(out.getvalue())
    assert len(shares) == 5
    again = io.StringIO()
    with pytest.raises(connect_keys.KeyServiceError, match="initialised already"):
        connect_keys.init(ctx, out=again)
    assert again.getvalue() == ""
    written = "".join(p.read_text() for p in config.rglob("*") if p.is_file()
                      and p.suffix in {".json", ".log", ".env", ".jsonl"})  # fmt: skip
    assert not any(share in written for share in shares) and root not in written

    # unseal: three shares, one prompt each; an unsealed store is left alone
    connect_keys.unseal(ctx, ask=_asker(shares[:3]), out=quiet)
    assert connect_keys.status_of(ctx).state == connect_keys.STATE_UNSEALED
    connect_keys.unseal(ctx, ask=_asker([]), out=quiet)

    # bootstrap with the initial root token, which it revokes
    changed = connect_keys.bootstrap(ctx, ask=_asker([root]), out=quiet)
    assert "revoked the root token" in changed
    assert connect_keys._lookup(ctx.bao, root) is None
    token = connect_keys._read_registry_token(ctx)
    assert token
    perms = _docker(
        "run", "--rm", "--network", "none", "--entrypoint", "stat",
        "-v", f"{PROJECT}_{connect_keys.TOKEN_VOLUME}:/t:ro", connect_keys.image_ref(REPO),
        "-c", "%a %u", f"/t/{connect_keys.TOKEN_NAME}",
    ).stdout.split()  # fmt: skip
    assert perms == ["400", "10001"]
    recovery = config / connect_keys.RECOVERY_DIR / connect_keys.RECOVERY_FILE
    assert recovery.stat().st_mode & 0o777 == 0o600

    # the registry's own image, wired as the override wires it, wraps and marks with it
    proved = _registry_provider_works(config)
    assert proved.returncode == 0 and "registry-provider-ok" in proved.stdout, proved.stderr

    # the registry's token does what the provider does, and nothing else
    ct = _encrypt(ctx, token, "data key", "account-1")
    assert _decrypt(ctx, token, ct, "account-1") == "data key"
    assert _decrypt(ctx, token, ct, "account-2") is None
    mac = json.loads(_bao(ctx, ["write", "-format=json",
                                "transit/hmac/papaia-connect-journal/sha2-384", "-"], token,
                          json.dumps({"input": _b64("abc")}))[1])["data"]["hmac"]
    verdict = json.loads(_bao(ctx, ["write", "-format=json",
                                    "transit/verify/papaia-connect-journal/sha2-384", "-"], token,
                              json.dumps({"input": _b64("abc"), "hmac": mac}))[1])
    assert verdict["data"]["valid"] is True
    for args in (
        ["read", "transit/export/encryption-key/papaia-connect"],
        ["write", "transit/keys/papaia-connect/rotate", "-"],
        ["write", "transit/keys/other", "-"],
        ["read", "sys/policies/acl/connect-registry"],
        ["write", "transit/keys/papaia-connect/config", "-"],
        ["write", "transit/rewrap/papaia-connect", "-"],
    ):
        assert _bao(ctx, args, token, "{}")[0] != 0, args

    # bootstrap again: the recovery token and the shares give a root token; nothing changes
    second = connect_keys.bootstrap(ctx, ask=_asker(["", *shares[2:5]]), out=quiet)
    assert second == ["revoked the root token"]
    assert connect_keys._read_registry_token(ctx) == token

    # a service that signs: its key, policy and token work and cannot do more
    root2 = connect_keys._generate_root(ctx, _asker(shares[1:4]), quiet)
    signer = _signing_token(ctx, root2)
    first = _sign(ctx, signer, "assertion one")
    assert first and _verified(ctx, root2, "assertion one", first)
    assert _bao(ctx, ["read", "transit/export/signing-key/signing-key"], signer)[0] != 0
    assert _bao(ctx, ["write", "transit/keys/signing-key/config", "-"], signer,
                json.dumps({"exportable": True}))[0] != 0  # fmt: skip
    assert ctx.bao.call(["token", "revoke", "-self"], token=root2).returncode == 0

    # a restart seals the store; every operation of the registry fails until it is unsealed
    ct = _encrypt(ctx, token, "before the restart", "a")
    _docker("restart", "-t", "5", ctx.bao.container)
    deadline = time.monotonic() + 60
    seen = connect_keys.probe(config, REPO)
    while seen.state == connect_keys.STATE_UNREACHABLE and time.monotonic() < deadline:
        time.sleep(1)
        seen = connect_keys.probe(config, REPO)
    assert seen.state == connect_keys.STATE_SEALED
    assert "SEALED" in seen.line and "connect-keys unseal" in seen.line
    assert connect_keys.read_state(config).get("sealed_since")
    assert _decrypt(ctx, token, ct, "a") is None
    assert _sign(ctx, signer, "while sealed") is None
    status, text = connect_keys.evaluate(config, REPO, now=time.time() + 3600)
    assert status == "fail" and "Sealed for" in text
    connect_keys.unseal(ctx, ask=_asker(shares[1:4]), out=quiet)
    assert _decrypt(ctx, token, ct, "a") == "before the restart"
    assert _sign(ctx, signer, "assertion two") is not None, "the signing token survives"
    assert "sealed_since" not in connect_keys.read_state(config)
    assert connect_keys.evaluate(config, REPO)[0] == "pass"

    # a lapsed token: a new one, the old one revoked; renew keeps both alive
    fresh = connect_keys.bootstrap(ctx, ask=_asker(["", *shares[:3]]), token_only=True, out=quiet)
    assert "issued the registry's service token" in fresh
    replaced = connect_keys._read_registry_token(ctx)
    assert replaced and replaced != token
    assert _decrypt(ctx, token, ct, "a") is None, "the old token is revoked"
    assert _decrypt(ctx, replaced, ct, "a") == "before the restart"
    assert connect_keys.renew(ctx, force=True, out=quiet) == ["registry", "recovery"]
    assert connect_keys.renew(ctx, out=quiet) == []

    # the registry's token is looked up at the service: a revoked one fails the check
    assert connect_keys.evaluate(config, REPO)[0] == "pass"
    root3 = connect_keys._generate_root(ctx, _asker(shares[2:5]), quiet)
    accessor = connect_keys._lookup(ctx.bao, replaced)["accessor"]
    assert ctx.bao.call(["token", "revoke", "-accessor", accessor], token=root3).returncode == 0
    status, text = connect_keys.evaluate(config, REPO)
    assert status == "fail" and "registry token is refused" in text
    assert ctx.bao.call(["token", "revoke", "-self"], token=root3).returncode == 0
    connect_keys.bootstrap(ctx, ask=_asker(["", *shares[:3]]), token_only=True, out=quiet)
    assert connect_keys.evaluate(config, REPO)[0] == "pass"

    # the recovery token replaced on request, the old one revoked
    old_recovery = connect_keys._read_recovery(ctx)
    changed = connect_keys.bootstrap(
        ctx, ask=_asker(["", *shares[1:4]]), rotate_recovery=True, out=quiet
    )
    assert "replaced the recovery token" in changed
    assert connect_keys._lookup(ctx.bao, old_recovery) is None
    assert connect_keys._lookup(ctx.bao, connect_keys._read_recovery(ctx)) is not None

    # without the recovery token: the way the vendor leaves open, with the shares alone
    _without_the_recovery_token(world, ctx, shares, quiet)


def test_the_compose_file_and_the_override_resolve_to_the_wired_registry(tmp_path):
    """No container: what Compose makes of the profile on, with the override of the core."""
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(
        f"COMPOSE_PROJECT_NAME={PROJECT}\nCOMPOSE_PROFILES=connect,connect-keyservice\n",
        encoding="utf-8",
    )
    override = connect_keys.generate_override(config)
    env = {**os.environ, "PAPAIA_CONFIG_DIR": str(config), "COMPOSE_PROJECT_NAME": PROJECT,
           "CONNECT_OWNER_DB_PASSWORD": "x", "CONNECT_SERVICE_DB_PASSWORD": "x",
           "OIDC_ISSUER": "https://idp.invalid/realms/x", **connect_keys.settings()}  # fmt: skip
    # the network of the audit ingest belongs to another fragment of the core
    others = config / "others.yml"
    others.write_text(yaml.safe_dump({"networks": {"papaia-audit-ingest-net": {}}}))
    done = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE), "-f", str(others), "-f", str(override),
         "--profile", "connect", "--profile", "connect-keyservice", "config", "--format", "json"],
        env=env, capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    doc = json.loads(done.stdout)
    registry = doc["services"]["connect"]
    assert connect_keys.NETWORK in registry["networks"]
    assert {v["target"] for v in registry["volumes"]} >= {
        "/run/papaia/keys", "/run/papaia/key-trust", "/var/lib/connect/keys",
    }
    token = next(v for v in registry["volumes"] if v["target"] == "/run/papaia/keys")
    assert token["read_only"] is True and token["source"] == connect_keys.TOKEN_VOLUME
    env_of = registry["environment"]
    assert env_of["CONNECT_KEY_PROVIDER"] == "openbao"
    assert env_of["CONNECT_OPENBAO_URL"] == "https://connect-keyservice:8200"
    assert env_of["CONNECT_OPENBAO_TOKEN_FILE"] == "/run/papaia/keys/registry.token"
    assert env_of["SSL_CERT_FILE"] == "/run/papaia/key-trust/ca.pem"
    service = doc["services"]["connect-keyservice"]
    assert list(service["networks"]) == [connect_keys.NETWORK]
    assert doc["networks"][connect_keys.NETWORK]["internal"] is True
    assert "ports" not in service
