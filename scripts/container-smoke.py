#!/usr/bin/env python3
"""Destructive only to uniquely named fixtures created here. Requires Docker and local/ dev credentials.
Uses existing busybox and curlimages/curl helper images; no secret values are printed.
"""
import base64
import hashlib
import struct
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
NAME = "pqc-smoke-" + uuid.uuid4().hex[:12]
VOLUME = NAME + "-data"
HELPER = NAME + "-setup"
IMAGE = os.environ.get("PQC_IMAGE", "pqc-service:local")


def docker(*args, check=True, input_text=None):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, input=input_text)
    if check and result.returncode:
        raise RuntimeError(f"Docker command {args[0]} failed: {result.stderr[:500]}")
    return result


def request(method, path, body=None, token_header=True, operator=False):
    args = ["run", "--rm", "--network", "none", "--user", "65532:65532",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            "--read-only", "-v", VOLUME + ":/fixture:ro", "curlimages/curl:latest",
            "--silent", "--show-error", "--max-time", "8",
            "--unix-socket", "/fixture/operator-run/operator.sock" if operator else "/fixture/run/api.sock",
            "--request", method, "--write-out", "\n%{http_code}"]
    if token_header:
        args += ["--header", "@/fixture/operator.header" if operator else "@/fixture/auth.header"]
    if body is not None:
        args.insert(1, "--interactive")
        args += ["--header", "Content-Type: application/json", "--data-binary", "@-"]
    args += ["http://localhost" + path]
    result = docker(*args, input_text=json.dumps(body) if body is not None else None)
    payload, status = result.stdout.rsplit("\n", 1)
    return int(status), json.loads(payload)


def wait_ready():
    for attempt in range(20):
        try:
            status, value = request("GET", "/v1/system/status", operator=True)
            assert status == 200
            return value
        except (RuntimeError, ValueError, AssertionError):
            state = json.loads(docker("inspect", NAME).stdout)[0]["State"]
            if not state["Running"]:
                raise RuntimeError("Service failed startup: " + docker("logs", NAME).stderr)
            time.sleep(0.2)
    raise RuntimeError("Operator socket did not become ready")


def unseal(initialize=False, material=None):
    value = wrapping_key if material is None else material
    return request("POST", "/v1/system/unseal", {"wrapping_key": base64.b64encode(value).decode(), "initialize": initialize}, operator=True)


try:
    wrapping_key = (ROOT / "local/secrets/wrapping-key").read_bytes()
    assert len(wrapping_key) == 32
    docker("volume", "create", VOLUME)
    with tempfile.TemporaryDirectory(prefix="pqc-smoke-") as temporary:
        fixture = Path(temporary)
        for directory in ["secrets", "data", "run", "operator-run"]:
            (fixture / directory).mkdir(mode=0o700)
        for name in ["operator-token", "client-token"]:
            shutil.copyfile(ROOT / "local/secrets" / name, fixture / "secrets" / name)
            (fixture / "secrets" / name).chmod(0o600)
        token = (fixture / "secrets/client-token").read_text()
        (fixture / "auth.header").write_text("Authorization: Bearer " + token + "\n")
        (fixture / "auth.header").chmod(0o600)
        operator_token = (fixture / "secrets/operator-token").read_text()
        (fixture / "operator.header").write_text("Authorization: Bearer " + operator_token + "\n")
        (fixture / "operator.header").chmod(0o600)

        config = json.loads((ROOT / "config/example.json").read_text())
        config.update(socket="/fixture/run/api.sock", database="/fixture/data/keys.sqlite",
                      operator_socket="/fixture/operator-run/operator.sock", operator_token_file="/fixture/secrets/operator-token")
        config["clients"][0]["token_file"] = "/fixture/secrets/client-token"
        (fixture / "config.json").write_text(json.dumps(config))
        (fixture / "config.json").chmod(0o600)
        docker("create", "--name", HELPER, "--network", "none", "-v", VOLUME + ":/fixture",
               "busybox:latest", "sh", "-c", "chown -R 65532:65532 /fixture; chmod 700 /fixture")
        docker("cp", str(fixture) + "/.", HELPER + ":/fixture")
        docker("start", "--attach", HELPER)
    docker("run", "--detach", "--name", NAME, "--network", "none", "--read-only",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", "256m",
           "--cpus", "2", "--pids-limit", "32", "--ulimit", "nofile=1024:1024",
           "--ulimit", "core=0:0", "--ulimit", "memlock=-1:-1", "-v", VOLUME + ":/fixture",
           IMAGE, "/fixture/config.json")
    lifecycle = wait_ready()
    assert lifecycle["sealed"] is True and lifecycle["initialized"] is False
    assert request("GET", "/v1/profiles")[0] == 503
    # The key remains only in the host test client; it is never copied to the service volume/image.
    docker("run", "--rm", "--network", "none", "-v", VOLUME + ":/fixture:ro", "busybox:latest", "test", "!", "-e", "/fixture/secrets/wrapping-key")
    assert unseal()[0] == 409
    assert unseal(initialize=True)[0] == 200
    status, profiles = request("GET", "/v1/profiles")
    assert status == 200 and profiles["security_policy"] == "cnsa-2.0-algorithms"
    assert all(p["algorithm"] in {"ml-kem-1024", "ml-dsa-87"} for p in profiles["profiles"])
    status, key = request("POST", "/v1/keys", {"profile_id": "document-signing"})
    assert status == 200
    assert key["algorithm"] == "ml-dsa-87" and key["profile_revision"] == 2
    key_path = "/v1/keys/" + key["key_id"]
    message = base64.b64encode(b'{"purpose":"example.documents.v1","payload":{"id":123}}').decode()
    status, signed = request("POST", key_path + "/sign", {"message": message})
    assert status == 200
    status, verified = request("POST", key_path + "/verify", {"message": message, "signature": signed["signature"]})
    assert status == 200 and verified["valid"] is True
    assert request("GET", "/v1/profiles", token_header=False)[0] == 401
    status, kem = request("POST", "/v1/keys", {"profile_id": "session-kem"})
    assert status == 200
    assert kem["algorithm"] == "ml-kem-1024" and kem["profile_revision"] == 2
    kem_path = "/v1/keys/" + kem["key_id"]
    status, enc = request("POST", kem_path + "/encapsulate")
    assert status == 200
    status, dec = request("POST", kem_path + "/decapsulate", {"ciphertext": enc["ciphertext"]})
    assert status == 200 and dec["shared_secret"] == enc["shared_secret"]
    status, private_key = request("POST", "/v1/keys", {"profile_id": "document-signing-private"})
    assert status == 200 and private_key["data_policy"] == "digest-only"
    private_path = "/v1/keys/" + private_key["key_id"]
    # Only this locally computed digest is transmitted, never the document bytes.
    digest = hashlib.sha384(b"private document retained by the customer").digest()
    status, digest_signature = request("POST", private_path + "/sign-digest", {"digest": base64.b64encode(digest).decode()})
    assert status == 200
    def field(value):
        return struct.pack(">H", len(value)) + value
    expected = b"PQC-DIGEST-SIGNATURE\0\x01" + field(b"v1") + field(b"ml-dsa-87") + field(private_key["profile_id"].encode()) + struct.pack(">I", private_key["profile_revision"])
    for value in [private_key["key_id"].encode(), private_key["context"].encode(), b"sha-384", digest]:
        expected += field(value)
    assert base64.b64decode(digest_signature["signing_input"]) == expected
    status, verification = request("POST", private_path + "/verify-digest", {"digest": base64.b64encode(digest).decode(), "signature": digest_signature["signature"]})
    assert status == 200 and verification["valid"] is True
    assert request("POST", private_path + "/sign", {"digest": base64.b64encode(digest).decode()})[0] == 403
    assert request("POST", private_path + "/sign-digest", {"digest": base64.b64encode(digest).decode(), "message": "unexpected-field"})[0] == 422
    status, named_key = request("POST", "/v1/keys", {"profile_id": "document-signing-private-sha512"})
    assert status == 200
    config = named_key["profile_configuration"]
    assert config["algorithm"] == "ml-dsa-87" and config["digest_algorithm"] == "sha-512"
    named_path = "/v1/keys/" + named_key["key_id"]
    named_digest = hashlib.sha512(b"another private document retained by the customer").digest()
    status, named_signature = request("POST", named_path + "/sign-digest", {"digest": base64.b64encode(named_digest).decode()})
    assert status == 200 and named_signature["profile_configuration"] == config
    status, named_verified = request("POST", named_path + "/verify-digest", {"digest": base64.b64encode(named_digest).decode(), "signature": named_signature["signature"]})
    assert status == 200 and named_verified["valid"] is True
    assert request("POST", named_path + "/sign-digest", {"digest": base64.b64encode(digest).decode()})[0] == 400
    vectors = json.loads((ROOT / "tests/fixtures/nist-keygen.json").read_text())
    public_key = base64.b64encode(bytes.fromhex(vectors["mlkem"]["tests"][0]["ek"])).decode()
    status, registered = request("POST", "/v1/keys/register-public", {"profile_id": "customer-held-kem", "public_key": public_key})
    assert status == 200 and registered["key_custody"] == "customer"
    assert registered["data_handling"]["service_holds_private_key"] is False
    public_path = "/v1/keys/" + registered["key_id"]
    status, public_enc = request("POST", public_path + "/encapsulate")
    assert status == 200
    assert request("POST", public_path + "/decapsulate", {"ciphertext": public_enc["ciphertext"]})[0] == 403
    encryption_keys = []
    for profile_id, kdf, cipher in [
        ("encryption-aes-sha384", "hkdf-sha384", "aes-256-gcm"),
        ("encryption-aes-sha512", "hkdf-sha512", "aes-256-gcm"),
        ("encryption-chacha20-poly1305-sha384", "hkdf-sha384", "chacha20-poly1305"),
        ("encryption-chacha20-poly1305-sha512", "hkdf-sha512", "chacha20-poly1305"),
    ]:
        status, suite_key = request("POST", "/v1/keys", {"profile_id": profile_id})
        assert status == 200
        suite_path = "/v1/keys/" + suite_key["key_id"]
        suite_config = suite_key["profile_configuration"]
        params = suite_key["encryption_parameters"]
        assert suite_config["algorithm"] == "ml-kem-1024"
        assert suite_config["encryption_suite"] == {"kdf": kdf, "cipher": cipher}
        assert params["key_bytes"] == 32 and params["nonce_bytes"] == 12 and params["tag_bytes"] == 16
        assert params["execution"] == "customer-side"
        status, suite_enc = request("POST", suite_path + "/encapsulate")
        assert status == 200 and suite_enc["profile_configuration"] == suite_config and suite_enc["encryption_parameters"] == params
        status, suite_dec = request("POST", suite_path + "/decapsulate", {"ciphertext": suite_enc["ciphertext"]})
        assert status == 200 and suite_dec["shared_secret"] == suite_enc["shared_secret"] and suite_dec["encryption_parameters"] == params
        assert request("POST", suite_path + "/encapsulate", {"cipher": "aes-128-gcm"})[0] == 400
        encryption_keys.append((suite_path, suite_config))
    for vector_index, (profile_id, cipher) in enumerate([
        ("customer-encryption-aes-sha512", "aes-256-gcm"),
        ("customer-encryption-chacha20-poly1305-sha512", "chacha20-poly1305"),
    ], start=1):
        status, client_suite_key = request("POST", "/v1/keys/register-public", {"profile_id": profile_id, "public_key": base64.b64encode(bytes.fromhex(vectors["mlkem"]["tests"][vector_index]["ek"])).decode()})
        assert status == 200 and client_suite_key["encryption_parameters"]["kdf"] == "hkdf-sha512"
        assert client_suite_key["encryption_parameters"]["cipher"] == cipher
        client_suite_path = "/v1/keys/" + client_suite_key["key_id"]
        status, client_suite_enc = request("POST", client_suite_path + "/encapsulate")
        assert status == 200 and client_suite_enc["encryption_parameters"] == client_suite_key["encryption_parameters"]
        assert request("POST", client_suite_path + "/decapsulate", {"ciphertext": client_suite_enc["ciphertext"]})[0] == 403
    inspection = json.loads(docker("inspect", NAME).stdout)[0]
    host = inspection["HostConfig"]
    assert host["ReadonlyRootfs"] and host["NetworkMode"] == "none"
    assert "ALL" in [s.upper() for s in host["CapDrop"]]
    assert not inspection["NetworkSettings"]["Ports"]
    assert inspection["Config"]["User"] == "65532:65532"
    # Test helper joins the service's PID namespace only to inspect OS protection metadata.
    # It reads no process memory; the service itself shares no host namespaces.
    report = docker("run", "--rm", "--network", "none", "--pid", "container:" + NAME,
                    "--cap-drop", "ALL", "busybox:latest", "cat", "/proc/1/status").stdout
    status_fields = dict(line.split(":", 1) for line in report.splitlines() if ":" in line)
    assert int(status_fields["VmLck"].split()[0]) > 0
    assert int(status_fields["CapEff"].strip(), 16) == 0
    assert status_fields["NoNewPrivs"].strip() == "1"
    assert status_fields["Seccomp"].strip() == "2"
    assert int(status_fields["Seccomp_filters"].strip()) >= 2
    assert request("POST", "/v1/system/seal", operator=True)[0] == 200
    assert request("GET", key_path)[0] == 503
    wrong_key = bytes([wrapping_key[0] ^ 1]) + wrapping_key[1:]
    assert unseal(material=wrong_key)[0] == 403
    assert request("GET", "/v1/profiles")[0] == 503
    assert unseal()[0] == 200
    docker("stop", "--time", "45", NAME)
    docker("start", NAME)
    lifecycle = wait_ready()
    assert lifecycle["sealed"] is True and lifecycle["initialized"] is True
    assert request("GET", key_path)[0] == 503
    assert unseal()[0] == 200
    assert request("GET", key_path)[1]["profile_revision"] == 2
    assert request("GET", private_path)[1]["data_policy"] == "digest-only"
    assert request("GET", public_path)[1]["key_custody"] == "customer"
    assert request("GET", named_path)[1]["profile_configuration"] == config
    for suite_path, suite_config in encryption_keys:
        assert request("GET", suite_path)[1]["profile_configuration"] == suite_config
    # SIGKILL is an explicit negative control: restart must seal, but no erasure is asserted.
    docker("kill", NAME)
    docker("start", NAME)
    lifecycle = wait_ready()
    assert lifecycle["sealed"] is True and lifecycle["initialized"] is True
    assert request("GET", key_path)[0] == 503
    assert unseal()[0] == 200
    assert request("GET", key_path)[1]["profile_revision"] == 2
    assert request("POST", "/v1/system/seal", operator=True)[0] == 200
    docker("stop", "--time", "45", NAME)
    print(json.dumps({"result": "passed", "image": IMAGE,
                      "checks": ["unix_socket_api", "ML-DSA-87_sign_verify", "ML-KEM-1024_roundtrip", "authentication",
                                 "digest_signing_and_verification", "named_sha512_mldsa87_suite", "named_encryption_suites", "customer_owned_encryption_suite", "digest_policy_route_rejection", "customer_public_key_registration", "customer_decapsulation_denied", "sealed_startup", "no_mounted_wrapping_key", "explicit_initialization_unseal", "manual_reseal", "wrong_key_rejection", "sealed_after_graceful_restart", "sealed_after_sigkill_restart", "restart_persistence", "non_root", "read_only_root", "no_network_or_ports",
                                 "zero_capabilities", "no_new_privileges", "seccomp_filter", "service_execution_filter", "locked_memory"]}))
finally:
    for container in [NAME, HELPER]:
        docker("rm", "--force", container, check=False)
    docker("volume", "rm", VOLUME, check=False)
