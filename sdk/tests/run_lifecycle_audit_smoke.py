#!/usr/bin/env python3
"""Disposable queue-full seal/shutdown evidence, restart and external delivery."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk/tests"))
from audit_fixture import AuditReceiverFixture, provision_local_audit
from identity_fixture import IdentityFixture
from run_live import call

root = Path(tempfile.mkdtemp(prefix="keyloom-lifecycle-audit-"))
source = None
receiver = None


def start(config, filename):
    command = [os.environ["KEYLOOM_SERVICE"], str(root / "service.json")]
    if os.environ.get("KEYLOOM_REQUIRE_HARDENING") != "1":
        command.append("--insecure-development")
    with (root / filename).open("w") as log:
        process = subprocess.Popen(command, stdout=log, stderr=log)
    until = time.monotonic() + 20
    while time.monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError("lifecycle fixture service stopped during startup")
        try:
            status = call(config["operator_socket"], issuer.operators[0], "GET", "/v1/system/status")
            assert status["state"] == "sealed"
            return process
        except (OSError, AssertionError):
            time.sleep(0.05)
    process.kill()
    process.wait()
    raise RuntimeError("lifecycle fixture startup timed out")


try:
    root.chmod(0o700)
    for name in ("api", "operator", "data", "out"):
        (root / name).mkdir(mode=0o700)
    config = json.loads((ROOT / "config/example.json").read_text())
    config.update(socket=str(root / "api/backend.sock"), operator_socket=str(root / "operator/admin.sock"), database=str(root / "data/store.sqlite"), storage_cipher=os.environ.get("KEYLOOM_STORAGE_CIPHER", "chacha20-poly1305"))
    issuer = IdentityFixture(root, config)
    certificate = ROOT / "tests/fixtures/raft-test-node-1.pem"
    peer = dict(id=1, certificate_sha384=hashlib.sha384(ssl.PEM_cert_to_DER_cert(certificate.read_text())).hexdigest())
    receiver = AuditReceiverFixture(root, config["integrity"]["scope"], config["integrity"]["trusted_keys_file"], config["integrity"]["audit_recipient_file"], [peer])
    private = root / "client.key"
    shutil.copyfile(ROOT / "tests/fixtures/raft-test-node-1.key", private)
    private.chmod(0o600)
    publisher = root / "publisher.json"
    config["audit_delivery_file"] = receiver.publisher(certificate, private, publisher)
    policy = json.loads(publisher.read_text())
    policy["outbox"].update(max_pending_events=1, retain_acknowledged_events=0, retain_acknowledged_bytes=0)
    publisher.write_text(json.dumps(policy))
    provision_local_audit(config, root / "service.json", root / "local")
    receiver.close()
    source = start(config, "source.log")
    # The first request fills the one-event shared queue; its completion cannot
    # be appended. Identity/status checks remain valid and the store stays sealed.
    call(config["operator_socket"], issuer.operators[0], "POST", "/v1/system/unseal/reset", expected=503)
    call(config["operator_socket"], issuer.operators[0], "POST", "/v1/system/seal", expected=503)
    status = call(config["operator_socket"], issuer.operators[0], "GET", "/v1/system/status")
    assert status["state"] == "sealed"
    source.terminate()
    assert source.wait(timeout=20) == 0, "lifecycle fixture shutdown failed"
    events = [json.loads(line) for line in (root / "source.log").read_text().splitlines() if line.startswith("{")]
    local_events = [event for event in events if event.get("operation") in ("seal", "shutdown") and event.get("shared_audit_durable") is False]
    assert {event["operation"] for event in local_events} == {"seal", "shutdown"}
    assert all(event["local_fallback_durable"] and event["local_fallback"]["extent"] == "exact" for event in local_events)
    document = json.loads((root / "local/denials.json").read_text())
    envelopes = {event["header"]["event_id"]: event for event in document["content"]["events"]}
    verification = root / "source-verification.json"
    verification.write_text(json.dumps(dict(scope=config["integrity"]["scope"], trusted_keys_file=config["integrity"]["trusted_keys_file"])))
    control = os.environ.get("KEYLOOM_CONTROL", str(ROOT / "target/debug/pqc-control"))
    private_recipient = root / "audit-recipient/audit-recipient-private.json"
    for index, event in enumerate(local_events):
        event_id = event["local_fallback"]["local_event_id"]
        envelope = root / f"out/event-{index}.json"
        envelope.write_text(json.dumps(envelopes[event_id]))
        decoded = root / f"out/decoded-{index}.json"
        command = [control, "audit-decrypt", str(verification), str(private_recipient), str(envelope), str(decoded), "--insecure-development"]
        result = subprocess.run(command, capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError("lifecycle evidence decryption/verification failed")
        value = json.loads(decoded.read_text())
        assert value["operation"] == event["operation"] and value["state"] == "key_cleared"
        assert value["kind"] == "shared_audit_unconfirmed"
    receiver.restart()
    source = start(config, "source-restart.log")
    delivered = receiver.drain([config], [source])
    database = (receiver.root / "archive.sqlite").resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(database, uri=True, timeout=5) as db:
        for event in local_events:
            event_id = event["local_fallback"]["local_event_id"]
            row = db.execute("SELECT envelope FROM received WHERE event_id=?", (event_id,)).fetchone()
            assert row and json.loads(row[0]) == envelopes[event_id]
    print(json.dumps(dict(result="passed", mode="hardened-lifecycle-fallback", cipher=config["storage_cipher"], exact_records=len(local_events), audit=delivered)), flush=True)
except Exception:
    for filename in ("source.log", "source-restart.log"):
        path = root / filename
        if path.exists():
            print(filename + ": " + "\n".join(path.read_text().splitlines()[-8:]), file=sys.stderr)
    if receiver and receiver.log.exists():
        print("receiver: " + "\n".join(receiver.log.read_text().splitlines()[-5:]), file=sys.stderr)
    raise
finally:
    if source and source.poll() is None:
        source.terminate()
        try:
            source.wait(timeout=20)
        except subprocess.TimeoutExpired:
            source.kill()
            source.wait()
    if receiver:
        receiver.close()
    shutil.rmtree(root)
