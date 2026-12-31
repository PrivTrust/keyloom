#!/usr/bin/env python3
"""Disposable real-service, six-runtime SDK interoperability and wire-boundary test.
Requires Python SDK installed, Node and WASM SDKs built, Go/Rust/JDK/Maven on PATH.
No external service, real credentials, or Docker daemon required at runtime.
"""

import base64, http.client, json, os, re, secrets, shutil, socket, sqlite3, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from pathlib import Path
from keyloom import Client
from identity_fixture import IdentityFixture
from raft_fixture import RaftFixture
from audit_fixture import AuditReceiverFixture, provision_local_audit

ROOT = Path(__file__).resolve().parents[2]


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(self.path)


class FixtureHttpError(AssertionError):
    def __init__(self, status, code=None):
        super().__init__("fixture request failed", status, code)
        self.status = status
        self.code = code


def call(path, token, method, route, body=None, expected=200):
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
        if r.status != expected:
            try:
                code = json.loads(raw).get("error")
                code = code if isinstance(code, str) and len(code) <= 64 else None
            except (ValueError, AttributeError):
                code = None
            raise FixtureHttpError(r.status, code)
        return json.loads(raw)
    finally:
        conn.close()


def seal_verified(socket_path, operator):
    """Verify closure independently of durable completion-audit availability."""
    durable = True
    try:
        call(socket_path, operator, "POST", "/v1/system/seal")
    except FixtureHttpError as error:
        if error.status != 503:
            raise
        durable = False
    state = call(socket_path, operator, "GET", "/v1/system/status")
    assert state["state"] == "sealed" and state["sealed"], "seal did not close admission"
    if state.get("cluster"):
        assert not state["cluster"]["faulted"], "seal concealed a consensus failure"
    return durable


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
    raft = None
    audit_receiver = None
    proxy = None
    thread = None
    web_proxy = None
    web_thread = None
    with tempfile.TemporaryDirectory(prefix="keyloom-sdk-") as temp:
        fixture = Path(temp)
        (fixture / "api").mkdir()
        (fixture / "operator").mkdir()
        (fixture / "data").mkdir()
        (fixture / "out").mkdir()
        token = secrets.token_hex(32)
        operator = secrets.token_hex(32)
        (fixture / "client-token").write_text(token)
        (fixture / "operator-token").write_text(operator)
        config = json.loads((ROOT / "config/example.json").read_text())
        config.update(
            socket=str(fixture / "api/backend.sock"),
            operator_socket=str(fixture / "operator/admin.sock"),
            operator_token_file=str(fixture / "operator-token"),
            database=str(fixture / "data/store.sqlite"),
        )
        cipher = os.environ.get("KEYLOOM_STORAGE_CIPHER", "chacha20-poly1305")
        assert cipher in ("chacha20-poly1305", "aes-256-gcm")
        seal_audit_unavailable = 0
        config["storage_cipher"] = cipher
        issuer=IdentityFixture(fixture,config)
        token=issuer.workload
        operators=issuer.operators
        operator=operators[0]
        (fixture / "client-token").write_text(token)
        (fixture / "operator-token").write_text(operator)
        config["clients"][0]["requests_per_minute"] = 10000
        (fixture / "service.json").write_text(json.dumps(config))
        if os.environ.get("KEYLOOM_RAFT") == "1":
            raft = RaftFixture(fixture, config, operator, call)
        else:
            try:
                if os.environ.get("KEYLOOM_AUDIT_DELIVERY", "1") == "1":
                    import hashlib, ssl
                    certificate = ROOT / "tests/fixtures/raft-test-node-1.pem"
                    peer = dict(id=1, certificate_sha384=hashlib.sha384(ssl.PEM_cert_to_DER_cert(certificate.read_text())).hexdigest())
                    audit_receiver = AuditReceiverFixture(fixture, config["integrity"]["scope"], config["integrity"]["trusted_keys_file"], config["integrity"]["audit_recipient_file"], [peer])
                    private = fixture / "source-client.key"
                    shutil.copyfile(ROOT / "tests/fixtures/raft-test-node-1.key", private)
                    private.chmod(0o600)
                    config["audit_delivery_file"] = audit_receiver.publisher(certificate, private, fixture / "publisher.json")
                    (fixture / "service.json").write_text(json.dumps(config))
                provision_local_audit(config, fixture / "service.json", fixture / "local-denials")
                command = [os.environ.get("KEYLOOM_SERVICE", str(ROOT / "target/debug/pqc-service")), str(fixture / "service.json")]
                if os.environ.get("KEYLOOM_REQUIRE_HARDENING") != "1":
                    command.append("--insecure-development")
                with (fixture / "service.log").open("w") as log:
                    service = subprocess.Popen(command, stdout=log, stderr=log)
            except Exception:
                if audit_receiver:
                    audit_receiver.close()
                raise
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
                    if (service is not None and service.poll() is not None) or time.monotonic() > until:
                        raise RuntimeError("fixture service failed startup") from None
                    time.sleep(0.05)
            # Exercise the operator CLI with the same full-size JWT credentials.
            (fixture / "operator-token").chmod(0o600)
            cli_config = fixture / "operator-client.json"
            cli_config.write_text(json.dumps(dict(operator_socket=str(fixture / "operator/admin.sock"), operator_token_file=str(fixture / "operator-token"))))
            checked = subprocess.run([os.environ.get("KEYLOOM_CONTROL", str(ROOT / "target/debug/pqc-control")), "status", str(cli_config)], capture_output=True, timeout=30)
            assert checked.returncode == 0, "operator CLI JWT authentication failed"
            share_dir = fixture / "shares"
            generated = subprocess.run([os.environ.get("KEYLOOM_CONTROL", str(ROOT / "target/debug/pqc-control")), "generate-shares", str(share_dir), "3", "5", "--insecure-development"],capture_output=True,timeout=30)
            assert generated.returncode == 0, "fixture share generation failed"
            for i in range(1,4):
                state = call(fixture / "operator/admin.sock",operators[i-1],"POST","/v1/system/unseal",dict(initialize=True,share=(share_dir / f"share-{i:02}.txt").read_text()))
                assert state["sealed"] == (i<3)
            if raft:
                raft.unseal_standbys(operators, share_dir)
            backend = Client(
                "http://localhost",
                token=token,
                unix_socket=str(fixture / "api/backend.sock"),
            )
            public_keys = json.loads(
                (ROOT / "sdk/fixtures/public-kem-keys.json").read_text()
            )["keys"]
            # Give WASM its own valid public registration fixture. Reusing an
            # existing participant's key is rejected by store fingerprint uniqueness.
            wasm_key = backend.create_key("encryption-aes-sha384", 1)
            public_keys.append(wasm_key["public_key"])
            backend.disable_key(wasm_key["key_id"])
            backend.delete_key(wasm_key["key_id"])
            cfg = dict(
                public_keys=public_keys,
                token=token,
                token_file=str(fixture / "client-token"),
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
            observations = []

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
                    began = time.monotonic()
                    status = None
                    failure = None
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
                        status = res.status
                        body = res.read(1048577)
                        self.send_response(res.status)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Connection", "close")
                        self.close_connection = True
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    except Exception as error:
                        failure = type(error).__name__
                        raise
                    finally:
                        observations.append(dict(operation=suffix, status=status,
                            elapsed_ms=round((time.monotonic()-began)*1000), error_class=failure))
                        conn.close()

                do_GET = do_POST = do_DELETE = handle_request

                def log_message(self, *args):
                    pass

            proxy = UnixServer(str(fixture / "api/sdk.sock"), Proxy)
            thread = threading.Thread(target=proxy.serve_forever, daemon=True)
            thread.start()
            # Fetch has no Unix-socket option. Keep WASM's real Fetch transport
            # behind the same inspecting proxy on an ephemeral loopback port.
            class WebServer(ThreadingMixIn, HTTPServer):
                daemon_threads = True

            web_proxy = WebServer(("127.0.0.1", 0), Proxy)
            web_thread = threading.Thread(target=web_proxy.serve_forever, daemon=True)
            web_thread.start()
            cfg["wasm_url"] = f"http://127.0.0.1:{web_proxy.server_port}"
            (fixture / "client.json").write_text(json.dumps(cfg))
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
                "wasm": (
                    ["node", "--test", "sdk/rust/wasm/tests/live.test.mjs"], ROOT,
                ),
                "java": (["mvn", "-B", "-q", "-f", "sdk/java/pom.xml", "test"], ROOT),
            }
            def maintenance(kind, replacement=None):
                state = call(fixture / "operator/admin.sock", operator, "POST", "/v1/system/key-maintenance/start", {"operation":kind})
                session = state["maintenance"]["session_id"]
                intent = state["maintenance"]["intent_sha384"]
                sets = [("current", share_dir)]
                if replacement is not None:
                    sets.append(("replacement", replacement))
                for role, directory in sets:
                    for index in range(1,4):
                        call(fixture / "operator/admin.sock", operators[index-1], "POST", "/v1/system/key-maintenance/share", {"session_id":session,"intent_sha384":intent,"kind":role,"share":(directory / f"share-{index:02}.txt").read_text()})
                return call(fixture / "operator/admin.sock", operator, "POST", "/v1/system/key-maintenance/commit", {"session_id":session,"intent_sha384":intent})

            def failure_diagnostics():
                # Never include bodies, credentials, exception messages or raw logs.
                report = dict(request_count=len(requests), recent_requests=observations[-12:], nodes=[])
                members = list(enumerate(raft.configs)) if raft else [(0, config)]
                for index, member in members:
                    process = raft.processes[index] if raft else service
                    node = dict(index=index, exit_code=process.poll() if process else None)
                    try:
                        with sqlite3.connect("file:" + member["database"] + "?mode=ro", uri=True, timeout=.1) as db:
                            row = db.execute("SELECT count(*),COALESCE(max(sequence),0),COALESCE(sum(length(event)),0) FROM audit").fetchone()
                            node.update(audit_rows=row[0], audit_sequence=row[1], audit_bytes=row[2])
                    except Exception as error:
                        node["database_error_class"] = type(error).__name__
                    if process and process.poll() is None:
                        try:
                            node["process_memory"] = [line.strip() for line in Path(f"/proc/{process.pid}/status").read_text().splitlines()
                                if line.startswith(("State:", "VmRSS:", "VmHWM:", "Threads:"))]
                        except OSError:
                            pass
                        try:
                            state = raft.status(index) if raft else call(member["operator_socket"], operator, "GET", "/v1/system/status")
                            node["service"] = {key:state.get(key) for key in ("state", "sealed", "storage_key_version", "cluster")}
                        except Exception as error:
                            node["status_error_class"] = type(error).__name__
                            node["status_error_code"] = getattr(error, "status", None)
                    report["nodes"].append(node)
                return json.dumps(report, sort_keys=True)

            def refresh_operators_for_ceremony():
                nonlocal operators, operator
                operators = [issuer.issue(True, index) for index in range(1, 6)]
                operator = operators[0]
                (fixture / "operator-token").write_text(operator)
                if raft:
                    raft.operator = operator

            for phase in ("produce", "verify"):
                env = {
                    **os.environ,
                    "KEYLOOM_TEST_CONFIG": str(fixture / "client.json"),
                    "KEYLOOM_TEST_PHASE": phase,
                }
                for language, (command, cwd) in commands.items():
                    if phase == "verify":
                        # Model an external workload issuer renewing the credential file;
                        # keep the revoked shared producer token invalid for every SDK.
                        (fixture / "client-token").write_text(issuer.issue(False))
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
                            f"{language} {phase} failed:\n" + diagnostic[-12000:] + "\nfixture: " + failure_diagnostics()
                        )
                    print(f"{language}: {phase} passed", flush=True)
                if phase == "produce":
                    # Obtain fresh human MFA assertions only for the new ceremony.
                    # Never extend token lifetimes or accept expired credentials.
                    refresh_operators_for_ceremony()
                    assert {p.stem for p in (fixture / "out").glob("*.json")} == set(commands)
                    for producer in commands:
                        artifact = json.loads((fixture / "out" / f"{producer}.json").read_text())
                        assert set(artifact) == {
                            "signature384", "signature512", "packet384", "packet512",
                            "packetchacha", "packetchacha512",
                        }, f"incomplete output from {producer}"
                    if raft:
                        raft.failover()
                    rotated = maintenance("rotate-storage")
                    assert rotated["storage_key_version"] == 2
                    replacement_dir = fixture / "replacement-shares"
                    generated = subprocess.run([os.environ.get("KEYLOOM_CONTROL", str(ROOT / "target/debug/pqc-control")), "generate-shares", str(replacement_dir), "3", "5", "--insecure-development"], capture_output=True, timeout=30)
                    assert generated.returncode == 0, "replacement fixture generation failed"
                    rekeyed = maintenance("rekey", replacement_dir)
                    assert rekeyed["hierarchy_generation"] == 3
                    seal_audit_unavailable += not seal_verified(fixture / "operator/admin.sock", operator)
                    for index in range(1,4):
                        call(fixture / "operator/admin.sock", operators[index-1], "POST", "/v1/system/unseal", {"share":(share_dir / f"share-{index:02}.txt").read_text()}, expected=403 if index==3 else 200)
                    for index in range(1,4):
                        state = call(fixture / "operator/admin.sock", operators[index-1], "POST", "/v1/system/unseal", {"share":(replacement_dir / f"share-{index:02}.txt").read_text()})
                    assert not state["sealed"]
                    if raft:
                        # This fixture commits maintenance without live standby
                        # preparation. Bring the sealed live members back using
                        # the replacement quorum before forcing follower ingress.
                        raft.unseal_standbys(operators, replacement_dir)
                        # Local sealing can transfer leadership. Operator changes
                        # must follow the actual leader; customer ingress may stay
                        # on another member in forwarding mode.
                        raft.select_leader()
                    print("operator: storage rotation, rekey, old-share rejection and replacement unseal passed", flush=True)
                    identity = call(fixture / "api/backend.sock", token, "GET", "/v1/auth/whoami")
                    (fixture / "client-token").write_text(issuer.issue(False))
                    call(fixture / "operator/admin.sock", operator, "POST", "/v1/system/identities/revoke-token", {"credential_id":identity["credential_id"],"expires_at":identity["expires_at"]})
                    if raft:
                        raft.recover_failed(operators, replacement_dir)
                        raft.failover()
                    call(fixture / "api/backend.sock", token, "GET", "/v1/profiles", expected=401)
                    print("identity: old workload credential revoked; all SDKs must load the refreshed credential", flush=True)
            refresh_operators_for_ceremony()
            if raft and os.environ.get("KEYLOOM_RAFT_ANY_POD") == "1":
                # Any-pod routing deliberately survives sealing a single member.
                # The final sealed-state check therefore seals every live member.
                for member, process in zip(raft.configs, raft.processes):
                    if process is not None and process.poll() is None:
                        seal_audit_unavailable += not seal_verified(member["operator_socket"], operator)
            else:
                seal_audit_unavailable += not seal_verified(fixture / "operator/admin.sock", operator)
            for language, (command, cwd) in commands.items():
                (fixture / "client-token").write_text(issuer.issue(False))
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
            log_paths = [raft.directory(i) / "service.log" for i in range(3)] if raft else [fixture / "service.log"]
            seal_fallbacks = 0
            local_lifecycle_fallbacks = dict(exact=0, aggregate=0, buffered=0)
            for log_path in log_paths:
                for line in log_path.read_text().splitlines():
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(event, dict) and event.get("operation") in ("seal", "shutdown") and event.get("shared_audit_durable") is False:
                        extent = event.get("local_fallback", {}).get("extent")
                        if extent in ("exact", "aggregate") and event.get("local_fallback_durable") is True:
                            local_lifecycle_fallbacks[extent] += 1
                        else:
                            local_lifecycle_fallbacks["buffered"] += 1
                    if isinstance(event, dict) and event.get("operation") == "seal" and event.get("state") == "sealed" and event.get("audit_durable") is False:
                        seal_fallbacks += 1
            assert seal_fallbacks >= seal_audit_unavailable, "missing explicit shared seal-audit fallback"
            assert local_lifecycle_fallbacks["buffered"] == 0, "lifecycle fallback not confirmed in configured local storage"
            audit_delivery = "not_configured"
            if raft and raft.audit_receiver:
                audit_delivery = raft.audit_receiver.drain(raft.configs, raft.processes)
            elif audit_receiver:
                audit_delivery = audit_receiver.drain([config], [service])
            print(
                json.dumps(
                    dict(
                        result="passed",
                        seal_audit_unavailable=seal_audit_unavailable,
                        local_lifecycle_fallbacks=local_lifecycle_fallbacks,
                        languages=list(commands),
                        storage_cipher=cipher,
                        storage_mode="raft-three-nodes" if raft else "standalone",
                        forced_leader_failovers=2 if raft else 0,
                        customer_routing="member-forwarding" if raft and os.environ.get("KEYLOOM_RAFT_ANY_POD") == "1" else "direct-leader",
                        operator_key_lifecycle="passed",
                        authentication="jwt-distinct-operators",
                        jwt_algorithm=issuer.algorithm,
                        operator_cli_authentication="passed",
                        credential_rotation="passed",
                        digest_choices=2,
                        encryption_choices=4,
                        cross_language_signature_checks=2 * len(commands) ** 2,
                        cross_language_decryption_checks=4 * len(commands) ** 2,
                        inspected_customer_requests=len(requests),
                        plaintext_uploaded=False,
                        audit_delivery=audit_delivery,
                    )
                )
            )
        finally:
            if raft:
                raft.close()
            if web_proxy:
                web_proxy.shutdown()
                web_proxy.server_close()
            if web_thread:
                web_thread.join()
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
            if audit_receiver:
                audit_receiver.close()


if __name__ == "__main__":
    main()
