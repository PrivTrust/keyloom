#!/usr/bin/env python3
"""Disposable real-service, five-language SDK interoperability and wire-boundary test.
Requires Python SDK installed, Node SDK built, Go/Rust/JDK/Maven on PATH.
No external service, real credentials, or Docker daemon required at runtime.
"""

import base64, http.client, json, os, re, secrets, shutil, socket, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from pathlib import Path
from keyloom import Client

ROOT = Path(__file__).resolve().parents[2]


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(self.path)


def call(path, token, method, route, body=None):
    conn = UnixConnection(path)
    try:
        conn.request(
            method,
            route,
            body=None if body is None else json.dumps(body),
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        r = conn.getresponse()
        raw = r.read(1048577)
        assert r.status == 200, ("fixture request failed", r.status)
        return json.loads(raw)
    finally:
        conn.close()


class UnixServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    address_family = socket.AF_UNIX

    def server_bind(self):
        self.socket.bind(self.server_address)
        self.server_name = "localhost"
        self.server_port = 0


def main():
    os.umask(0o077)
    service = None
    proxy = None
    thread = None
    with tempfile.TemporaryDirectory(prefix="keyloom-sdk-") as temp:
        fixture = Path(temp)
        (fixture / "api").mkdir()
        (fixture / "operator").mkdir()
        (fixture / "data").mkdir()
        (fixture / "out").mkdir()
        token = secrets.token_hex(32)
        operator = secrets.token_hex(32)
        wrapping = secrets.token_bytes(32)
        (fixture / "client-token").write_text(token)
        (fixture / "operator-token").write_text(operator)
        config = json.loads((ROOT / "config/example.json").read_text())
        config.update(
            socket=str(fixture / "api/backend.sock"),
            operator_socket=str(fixture / "operator/admin.sock"),
            operator_token_file=str(fixture / "operator-token"),
            database=str(fixture / "data/store.sqlite"),
        )
        config.pop("wrapping_key_file", None)
        config["clients"][0]["token_file"] = str(fixture / "client-token")
        config["clients"][0]["requests_per_minute"] = 10000
        (fixture / "service.json").write_text(json.dumps(config))
        with (fixture / "service.log").open("w") as log:
            service = subprocess.Popen(
                [
                    os.environ.get(
                        "KEYLOOM_SERVICE", str(ROOT / "target/debug/pqc-service")
                    ),
                    str(fixture / "service.json"),
                    "--insecure-development",
                ],
                stdout=log,
                stderr=log,
            )
        try:
            until = time.monotonic() + 15
            while True:
                try:
                    call(
                        fixture / "operator/admin.sock",
                        operator,
                        "GET",
                        "/v1/system/status",
                    )
                    break
                except (OSError, AssertionError):
                    if service.poll() is not None or time.monotonic() > until:
                        raise RuntimeError("fixture service failed startup") from None
                    time.sleep(0.05)
            call(
                fixture / "operator/admin.sock",
                operator,
                "POST",
                "/v1/system/unseal",
                dict(initialize=True, wrapping_key=base64.b64encode(wrapping).decode()),
            )
            backend = Client(
                "http://localhost",
                token=token,
                unix_socket=str(fixture / "api/backend.sock"),
            )
            public_keys = json.loads(
                (ROOT / "sdk/fixtures/public-kem-keys.json").read_text()
            )["keys"]
            cfg = dict(
                public_keys=public_keys,
                token=token,
                socket=str(fixture / "api/sdk.sock"),
                output=str(fixture / "out"),
                document=base64.b64encode(
                    b"PRIVATE-SDK-DOCUMENT-BOUNDARY\0\xff"
                ).decode(),
            )
            for key, profile in [
                ("sign384", "document-signing-private"),
                ("sign512", "document-signing-private-sha512"),
                ("enc384", "encryption-aes-sha384"),
                ("enc512", "encryption-aes-sha512"),
                ("encchacha", "encryption-chacha20-poly1305-sha384"),
                ("encchacha512", "encryption-chacha20-poly1305-sha512"),
            ]:
                cfg[key] = backend.create_key(profile, 1)
            (fixture / "client.json").write_text(json.dumps(cfg))
            requests = []

            class Proxy(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def handle_request(self):
                    n = int(self.headers.get("Content-Length", "0"))
                    assert n <= 100000
                    raw = self.rfile.read(n)
                    assert (
                        b"PRIVATE-SDK-DOCUMENT-BOUNDARY" not in raw
                        and cfg["document"].encode() not in raw
                    )
                    value = json.loads(raw) if raw else {}
                    assert isinstance(value, dict)
                    suffix = self.path.rsplit("/", 1)[-1]
                    allowed = {
                        "sign": {"message"},
                        "verify": {"message", "signature"},
                        "sign-digest": {"digest"},
                        "verify-digest": {"digest", "signature"},
                        "encapsulate": set(),
                        "decapsulate": {"ciphertext"},
                        "rotate": {"profile_id", "profile_revision"},
                        "disable": set(),
                        "register-public": {
                            "profile_id",
                            "profile_revision",
                            "public_key",
                            "replaces",
                        },
                    }
                    if self.path == "/v1/keys" and self.command == "POST":
                        assert set(value) <= {"profile_id", "profile_revision"}
                    elif suffix in allowed:
                        assert set(value) <= allowed[suffix]
                    else:
                        assert self.command in ("GET", "DELETE") and not value
                    requests.append((self.command, self.path, sorted(value)))
                    conn = UnixConnection(fixture / "api/backend.sock")
                    try:
                        conn.request(
                            self.command,
                            self.path,
                            body=raw or None,
                            headers={
                                "Authorization": self.headers.get("Authorization", ""),
                                "Content-Type": "application/json",
                            },
                        )
                        res = conn.getresponse()
                        body = res.read(1048577)
                        self.send_response(res.status)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Connection", "close")
                        self.close_connection = True
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    finally:
                        conn.close()

                do_GET = do_POST = do_DELETE = handle_request

                def log_message(self, *args):
                    pass

            proxy = UnixServer(str(fixture / "api/sdk.sock"), Proxy)
            thread = threading.Thread(target=proxy.serve_forever, daemon=True)
            thread.start()
            python = os.environ.get("KEYLOOM_PYTHON", sys.executable)
            commands = {
                "python": (
                    [
                        python,
                        "-m",
                        "unittest",
                        "discover",
                        "-s",
                        "sdk/python/tests",
                        "-v",
                    ],
                    ROOT,
                ),
                "typescript": (
                    ["node", "--test", "sdk/typescript/test/sdk.test.mjs"],
                    ROOT,
                ),
                "go": (["go", "test", "-count=1", "./..."], ROOT / "sdk/go"),
                "rust": (
                    [
                        "cargo",
                        "test",
                        "--locked",
                        "--manifest-path",
                        "sdk/rust/Cargo.toml",
                    ],
                    ROOT,
                ),
                "java": (["mvn", "-B", "-q", "-f", "sdk/java/pom.xml", "test"], ROOT),
            }
            for phase in ("produce", "verify"):
                env = {
                    **os.environ,
                    "KEYLOOM_TEST_CONFIG": str(fixture / "client.json"),
                    "KEYLOOM_TEST_PHASE": phase,
                }
                for language, (command, cwd) in commands.items():
                    p = subprocess.run(
                        command,
                        cwd=cwd,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=300,
                    )
                    if p.returncode:
                        # Test inputs are public fixtures; credentials are redacted before diagnostics.
                        diagnostic = (
                            (p.stdout + p.stderr)
                            .replace(token, "[redacted]")
                            .replace(operator, "[redacted]")
                        )
                        raise RuntimeError(
                            f"{language} {phase} failed:\n" + diagnostic[-12000:]
                        )
                    print(f"{language}: {phase} passed", flush=True)
                if phase == "produce":
                    assert len(list((fixture / "out").glob("*.json"))) == 5
            call(fixture / "operator/admin.sock", operator, "POST", "/v1/system/seal")
            for language, (command, cwd) in commands.items():
                env = {
                    **os.environ,
                    "KEYLOOM_TEST_CONFIG": str(fixture / "client.json"),
                    "KEYLOOM_TEST_PHASE": "sealed",
                }
                p = subprocess.run(
                    command,
                    cwd=cwd,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
                if p.returncode:
                    raise RuntimeError(
                        language
                        + " sealed-state test failed: "
                        + (p.stdout + p.stderr).replace(token, "[redacted]")[-6000:]
                    )
                print(language + ": sealed-state handling passed", flush=True)
            print(
                json.dumps(
                    dict(
                        result="passed",
                        languages=list(commands),
                        digest_choices=2,
                        encryption_choices=4,
                        cross_language_signature_checks=50,
                        cross_language_decryption_checks=100,
                        inspected_customer_requests=len(requests),
                        plaintext_uploaded=False,
                    )
                )
            )
        finally:
            if proxy:
                proxy.shutdown()
                proxy.server_close()
            if thread:
                thread.join()
            if service and service.poll() is None:
                service.terminate()
                try:
                    service.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    service.kill()
                    service.wait()


if __name__ == "__main__":
    main()
