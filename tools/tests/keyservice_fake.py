"""A stand-in for the key service at the HTTP level, and for the `docker` that reaches it.

`FakeBao` is an HTTP server (a thread on a loopback port) that answers the calls of
OpenBao that lib/connect_keys.py makes: seal status, init, unseal, root token generation,
mounts, Transit keys, policies and tokens (create, lookup, renew, revoke). It keeps its
state in memory and is sealed after start, like the real one.

`FakeDocker` is the `run` the module calls: `docker ps`, `volume ls|create`, `run` (the
throw-away container that writes or reads the token file) and `exec ... bao ...`, whose
arguments it turns into requests to the server. It records every command line and every
standard input, so a test can check that no share or token is ever on a command line.
"""

from __future__ import annotations

import base64
import json
import secrets
import subprocess
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONTAINER = "c0ffee123456"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:  # noqa: ANN002
        return

    def _answer(self, code: int, body: dict | None = None) -> None:
        data = json.dumps(body if body is not None else {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _go(self, method: str) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}") if length else {}
        token = self.headers.get("X-Vault-Token")
        code, answer = self.server.bao.handle(  # type: ignore[attr-defined]
            method, self.path.removeprefix("/v1/"), body, token
        )
        self._answer(code, answer)

    def do_GET(self) -> None:  # noqa: N802
        self._go("GET")

    def do_PUT(self) -> None:  # noqa: N802
        self._go("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._go("DELETE")


class FakeBao:
    """The server. `handle` is the whole API; the thread only carries it."""

    def __init__(self) -> None:
        self.initialized = False
        self.sealed = True
        self.threshold = 3
        self.shares: list[str] = []
        self.progress: set[str] = set()
        self.tokens: dict[str, dict] = {}
        self.accessors: dict[str, str] = {}
        self.policies: dict[str, str] = {}
        self.mounts: set[str] = set()
        self.keys: dict[str, dict] = {}
        self.root_attempt: dict | None = None
        self.unauthed_root_open = False  # listener: disable_unauthed_generate_root_endpoints
        self.fail_revoke_accessor = False
        self.max_lease = 32 * 86400  # the token store's default, as OpenBao has it
        self.requests: list[tuple[str, str]] = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.bao = self  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def restart(self) -> None:
        """A restart seals the store; everything stored stays."""
        self.sealed = True
        self.progress = set()

    # ─ the API ─

    def _seal_status(self) -> dict:
        return {
            "initialized": self.initialized, "sealed": self.sealed,
            "n": len(self.shares), "t": self.threshold if self.initialized else 0,
            "progress": len(self.progress), "type": "shamir",
        }

    def _new_token(self, policies: list[str], period: int | None) -> tuple[str, dict]:
        token = "s." + secrets.token_urlsafe(18)[:24]
        accessor = secrets.token_hex(8)
        info = {"policies": policies, "period": period, "ttl": period or 0,
                "accessor": accessor}  # fmt: skip
        self.tokens[token] = info
        self.accessors[accessor] = token
        return token, info

    def _check(self, token: str | None) -> dict | None:
        return self.tokens.get(token or "")

    def handle(self, method: str, path: str, body: dict, token: str | None):  # noqa: PLR0911, PLR0912
        self.requests.append((method, path))
        if path == "sys/seal-status":
            return 200, self._seal_status()
        if path == "sys/init" and method == "PUT":
            if self.initialized:
                return 400, {"errors": ["Vault is already initialized"]}
            count, self.threshold = int(body["secret_shares"]), int(body["secret_threshold"])
            self.shares = [_b64(secrets.token_bytes(33)) for _ in range(count)]
            self.initialized = True
            root, _ = self._new_token(["root"], None)
            return 200, {"keys_base64": self.shares, "root_token": root}
        if path == "sys/unseal" and method == "PUT":
            if not self.initialized:
                return 400, {"errors": ["Vault is not initialized"]}
            key = body.get("key", "")
            if key not in self.shares:
                return 400, {"errors": ["invalid key"]}
            self.progress.add(key)
            if len(self.progress) >= self.threshold:
                self.sealed, self.progress = False, set()
            return 200, self._seal_status()
        if path == "sys/generate-root/attempt" and method == "GET":
            if self.sealed:
                return 503, {"errors": ["Vault is sealed"]}
            if self.unauthed_root_open:
                return 200, {"started": False, "required": self.threshold}
            return 405, {"errors": ["unsupported operation"]}
        if self.sealed:
            return 503, {"errors": ["Vault is sealed"]}
        info = self._check(token)
        if info is None:
            return 403, {"errors": ["permission denied"]}
        root = "root" in info["policies"]
        if path.startswith("sys/generate-root-token"):
            return self._generate_root(method, path, body, info, root)
        if path == "auth/token/lookup-self":
            return 200, {"data": {"policies": info["policies"], "ttl": info["ttl"],
                                  "accessor": info["accessor"]}}  # fmt: skip
        if path == "auth/token/renew-self":
            info["ttl"] = info["period"] or 0
            return 200, {"auth": {"lease_duration": info["ttl"]}}
        if path == "auth/token/revoke-self":
            self.tokens.pop(token, None)
            return 204, {}
        if path == "auth/token/create" and method == "PUT":
            if not root:
                return 403, {"errors": ["permission denied"]}
            period = body.get("period")
            seconds = min(int(period), self.max_lease) if period else None
            new, made = self._new_token(list(body.get("policies") or []), seconds)
            return 200, {"auth": {"client_token": new, "accessor": made["accessor"],
                                  "lease_duration": seconds or 0}}  # fmt: skip
        if path == "auth/token/revoke-accessor" and method == "PUT":
            if self.fail_revoke_accessor:
                return 500, {"errors": ["internal error"]}
            if not root:
                return 403, {"errors": ["permission denied"]}
            gone = self.accessors.get(body.get("accessor", ""))
            self.tokens.pop(gone or "", None)
            return 204, {}
        if not root:
            return self._scoped(method, path, body, info)
        if path == "sys/auth/token/tune":
            if method == "GET":
                return 200, {"data": {"max_lease_ttl": self.max_lease}}
            self.max_lease = int(str(body["max_lease_ttl"]).rstrip("h")) * 3600
            return 204, {}
        if path == "sys/mounts" and method == "GET":
            return 200, {"data": {f"{m}/": {"type": "transit"} for m in self.mounts}}
        if path.startswith("sys/mounts/") and method == "PUT":
            self.mounts.add(path.split("/", 2)[2])
            return 204, {}
        if path.startswith("sys/policies/acl/"):
            name = path.rsplit("/", 1)[1]
            if method == "GET":
                if name not in self.policies:
                    return 404, {"errors": []}
                return 200, {"data": {"name": name, "policy": self.policies[name]}}
            self.policies[name] = body.get("policy", "")
            return 204, {}
        if path.startswith("transit/keys/"):
            name = path.rsplit("/", 1)[1]
            if method == "GET":
                if name not in self.keys:
                    return 404, {"errors": []}
                return 200, {"data": {"name": name, **self.keys[name]}}
            self.keys[name] = {
                "type": body.get("type", "aes256-gcm96"),
                "derived": bool(body.get("derived", False)),
                "exportable": bool(body.get("exportable", False)),
            }
            return 204, {}
        return 404, {"errors": ["unsupported path"]}

    def _scoped(self, method: str, path: str, body: dict, info: dict):
        allowed = {
            "connect-registry": {
                "transit/encrypt/papaia-connect", "transit/decrypt/papaia-connect",
                "transit/hmac/papaia-connect-journal/sha2-384",
                "transit/verify/papaia-connect-journal/sha2-384",
            },
        }
        names = set()
        for policy in info["policies"]:
            names |= allowed.get(policy, set())
        if path in names:
            return 200, {"data": {}}
        return 403, {"errors": ["permission denied"]}

    def _generate_root(self, method: str, path: str, body: dict, info: dict, root: bool):
        if "connect-recovery" not in info["policies"] and not root:
            return 403, {"errors": ["permission denied"]}
        if path.endswith("/attempt"):
            if method == "DELETE":
                self.root_attempt = None
                return 204, {}
            if method == "PUT":
                if self.root_attempt is not None:
                    return 400, {"errors": ["root generation already in progress"]}
                self.root_attempt = {"nonce": secrets.token_hex(8), "otp": body["otp"],
                                     "given": set()}  # fmt: skip
                return 200, {"nonce": self.root_attempt["nonce"], "required": self.threshold}
        if path.endswith("/update") and self.root_attempt is not None:
            if body.get("nonce") != self.root_attempt["nonce"] or body["key"] not in self.shares:
                return 400, {"errors": ["bad share"]}
            self.root_attempt["given"].add(body["key"])
            if len(self.root_attempt["given"]) < self.threshold:
                return 200, {"complete": False}
            token, _ = self._new_token(["root"], None)
            otp = self.root_attempt["otp"].encode()
            encoded = _b64(bytes(a ^ b for a, b in zip(token.encode(), otp, strict=False)))
            self.root_attempt = None
            return 200, {"complete": True, "encoded_token": encoded.rstrip("=")}
        return 404, {"errors": []}


class FakeDocker:
    """The `run` of lib/connect_keys.py for a key service that runs in `bao`."""

    def __init__(self, bao: FakeBao) -> None:
        self.bao = bao
        self.commands: list[list[str]] = []
        self.inputs: list[str] = []
        self.token_file: str | None = None
        self.token_file_uid: str | None = None
        self.volumes: set[str] = set()
        self.running = {"connect-keyservice"}
        self.env_tokens: list[str] = []
        self.refuse_docker = False
        self.restarted: list[str] = []
        self.otps: list[str] = []

    def __call__(self, argv, *, input=None, env=None, **_kw):  # noqa: A002
        self.commands.append(list(argv))
        if input is not None:
            self.inputs.append(input)
        if self.refuse_docker:
            return subprocess.CompletedProcess(argv, 1, "", "Cannot connect to the Docker daemon")
        verb = argv[1]
        if verb == "ps":
            wanted = next(a.rsplit("=", 1)[1] for a in argv if "compose.service=" in a)
            out = CONTAINER if wanted in self.running else ""
            return subprocess.CompletedProcess(argv, 0, out + "\n", "")
        if verb == "volume":
            if argv[2] == "ls":
                return subprocess.CompletedProcess(argv, 0, "\n".join(sorted(self.volumes)), "")
            self.volumes.add(argv[-1])
            return subprocess.CompletedProcess(argv, 0, argv[-1], "")
        if verb == "restart":
            self.restarted.append(argv[-1])
            return subprocess.CompletedProcess(argv, 0, argv[-1], "")
        if verb == "run":
            return self._run_token_container(argv, input)
        if verb == "exec":
            return self._exec(argv, input, env or {})
        return subprocess.CompletedProcess(argv, 1, "", f"unexpected {verb}")

    def _run_token_container(self, argv, input):  # noqa: A002
        if "--entrypoint" in argv and argv[argv.index("--entrypoint") + 1] == "cat":
            if self.token_file is None:
                return subprocess.CompletedProcess(argv, 1, "", "No such file")
            return subprocess.CompletedProcess(argv, 0, self.token_file + "\n", "")
        script = argv[-1]
        assert "umask 277" in script and "chown 10001:10001" in script
        self.token_file = (input or "").strip()
        self.token_file_uid = "10001"
        return subprocess.CompletedProcess(argv, 0, "", "")

    def _http(self, method: str, path: str, body: dict | None, token: str | None):
        req = urllib.request.Request(
            f"{self.bao.url}/v1/{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
        )  # fmt: skip
        if token:
            req.add_header("X-Vault-Token", token)
        try:
            with urllib.request.urlopen(req, timeout=10) as response:  # noqa: S310
                raw = response.read()
                return response.status, json.loads(raw or b"{}")
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return exc.code, json.loads(raw or b"{}")

    def _exec(self, argv, input, env):  # noqa: A002
        i = argv.index(CONTAINER)
        assert argv[i + 1] == "bao", argv
        args = argv[i + 2:]
        token = env.get("BAO_TOKEN") if "BAO_TOKEN" in argv[:i] else None
        if token:
            self.env_tokens.append(token)
        cmd = args[0]

        def fail(status, body):
            lines = "\n".join(f"* {e}" for e in body.get("errors") or [f"status {status}"])
            text = f"Error: Code: {status}. Errors:\n\n{lines}"
            return subprocess.CompletedProcess(argv, 2, "", text)

        def ok(body):
            return subprocess.CompletedProcess(argv, 0, json.dumps(body) + "\n", "")

        if cmd == "read":
            status, body = self._http("GET", args[2], None, token)
            if status == 404:
                return subprocess.CompletedProcess(argv, 2, "", "No value found")
            if status >= 400:
                return fail(status, body)
            return ok(body if "data" in body else {"data": body})
        if cmd == "write":
            status, body = self._http("PUT", args[2], json.loads(input or "{}"), token)
            if status >= 400:
                return fail(status, body)
            return ok({"data": body} if args[2] == "sys/unseal" else body)
        if cmd == "operator" and args[1] == "init":
            shares = int(next(a for a in args if a.startswith("-key-shares=")).split("=")[1])
            threshold = int(next(a for a in args if a.startswith("-key-threshold=")).split("=")[1])
            status, body = self._http(
                "PUT", "sys/init", {"secret_shares": shares, "secret_threshold": threshold}, None
            )
            if status >= 400:
                return fail(status, body)
            return ok({"unseal_keys_b64": body["keys_base64"], "root_token": body["root_token"]})
        if cmd == "operator" and args[1] == "generate-root":
            return self._generate(argv, args[2:], input, token, fail, ok)
        if cmd == "token":
            return self._token(argv, args[1:], token, fail, ok)
        return subprocess.CompletedProcess(argv, 1, "", f"unexpected bao {args}")

    def _generate(self, argv, flags, input, token, fail, ok):  # noqa: A002
        base = "sys/generate-root-token"
        if "-cancel" in flags:
            self._http("DELETE", f"{base}/attempt", None, token)
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "-generate-otp" in flags:
            status, _ = self._http("GET", "sys/seal-status", None, token)
            otp = secrets.token_urlsafe(20)[:26]
            self.otps.append(otp)
            return subprocess.CompletedProcess(argv, 0, otp + "\n", "")
        if "-init" in flags:
            otp = next(f for f in flags if f.startswith("-otp=")).split("=", 1)[1]
            status, body = self._http("PUT", f"{base}/attempt", {"otp": otp}, token)
            if status >= 400:
                return fail(status, body)
            return ok(body)
        nonce = next(f for f in flags if f.startswith("-nonce=")).split("=", 1)[1]
        status, body = self._http(
            "PUT", f"{base}/update", {"nonce": nonce, "key": (input or "").strip()}, token
        )
        if status >= 400:
            return fail(status, body)
        return ok(body)

    def _token(self, argv, args, token, fail, ok):
        def done(argv):
            return subprocess.CompletedProcess(argv, 0, "", "")

        sub = args[0]
        if sub == "lookup":
            status, body = self._http("GET", "auth/token/lookup-self", None, token)
            return fail(status, body) if status >= 400 else ok(body)
        if sub == "renew":
            status, body = self._http("PUT", "auth/token/renew-self", {}, token)
            return fail(status, body) if status >= 400 else ok(body)
        if sub == "revoke" and "-self" in args:
            status, body = self._http("PUT", "auth/token/revoke-self", {}, token)
            return fail(status, body) if status >= 400 else done(argv)
        if sub == "revoke":
            accessor = args[args.index("-accessor") + 1]
            status, body = self._http("PUT", "auth/token/revoke-accessor",
                                      {"accessor": accessor}, token)  # fmt: skip
            return fail(status, body) if status >= 400 else done(argv)
        if sub == "create":
            policy = next(a for a in args if a.startswith("-policy=")).split("=", 1)[1]
            period = next(a for a in args if a.startswith("-period=")).split("=", 1)[1]
            assert "-orphan" in args and "-no-default-policy" in args
            seconds = int(period.rstrip("h")) * 3600
            status, body = self._http(
                "PUT", "auth/token/create", {"policies": [policy], "period": seconds}, token
            )
            return fail(status, body) if status >= 400 else ok(body)
        return subprocess.CompletedProcess(argv, 1, "", f"unexpected token {args}")
