"""Disposable independent receiver for live source delivery and retention checks."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import ssl
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]


def provision_local_audit(configuration, server_file, directory):
    """Provision an independent node-local stream before starting the service."""
    server_file = Path(server_file)
    server_file.write_text(json.dumps(configuration))
    control = os.environ.get("KEYLOOM_CONTROL", str(ROOT / "target/debug/pqc-control"))
    result = subprocess.run(
        [control, "initialize-local-audit", str(server_file), str(directory), "--insecure-development"],
        capture_output=True, timeout=30,
    )
    if result.returncode:
        raise RuntimeError("disposable local audit provisioning failed")
    reply = json.loads(result.stdout)
    configuration["local_audit_file"] = reply["config_file"]
    server_file.write_text(json.dumps(configuration))


class AuditReceiverFixture:
    def __init__(self, root, scope, source_trust, recipient, peers, replicated=False):
        self.root = Path(root) / "audit-receiver"
        self.root.mkdir(mode=0o700)
        self.process = None
        self.log = self.root / "receiver.log"
        try:
            receiver_scope = "audit-" + hashlib.sha384(str(self.root).encode()).hexdigest()[:32]
            control = os.environ.get("KEYLOOM_CONTROL", str(ROOT / "target/debug/pqc-control"))
            credentials = self.root / "credentials"
            generated = subprocess.run([control, "generate-machine-identity", str(credentials), receiver_scope, "1", "--insecure-development"], capture_output=True, timeout=30)
            if generated.returncode:
                raise RuntimeError("disposable receiver identity provisioning failed")
            key = self.root / "receiver.key"
            shutil.copyfile(ROOT / "tests/fixtures/raft-test-node-4.key", key)
            key.chmod(0o600)
            certificate = ROOT / "tests/fixtures/raft-test-node-4.pem"
            self.pin = hashlib.sha384(ssl.PEM_cert_to_DER_cert(certificate.read_text())).hexdigest()
            self.receiver = dict(scope=receiver_scope, trusted_keys_file=str(credentials / "machine-trust.json"))
            configuration = dict(
                database=str(self.root / "archive.sqlite"),
                identity=dict(**self.receiver, node_id=1, secret_key_file=str(credentials / "machine-private.json"), audit_recipient_file=recipient),
                producers=dict(scope=scope, trusted_keys_file=str(source_trust)),
                limits=dict(records=10000, envelope_bytes=134217728),
                transport=dict(listen="127.0.0.1:0", certificate_file=str(certificate), private_key_file=str(key), client_ca_file=str(ROOT / "tests/fixtures/raft-test-ca.pem"), clients=[dict(node_id=peer["id"], sha384=[peer["certificate_sha384"]]) for peer in peers], max_connections=4, timeout_ms=10000),
            )
            if os.environ.get("KEYLOOM_RECEIVER_RETENTION", "1") == "1":
                streams = [dict(stream="local", node=peer["id"], first_sequence=1) for peer in sorted(peers, key=lambda peer: peer["id"])]
                streams.append(dict(stream="replicated" if replicated else "standalone", node=0 if replicated else peers[0]["id"], first_sequence=1))
                configuration["retention"] = dict(version=1, max_prune_records=64, streams=streams)
                configuration["limits"] = dict(records=int(os.environ.get("KEYLOOM_RECEIVER_RETAIN_RECORDS", "64")), envelope_bytes=1048576)
            self.configuration = configuration
            config = self.root / "receiver.json"
            config.write_text(json.dumps(configuration))
            source = Path(os.environ.get("KEYLOOM_SERVICE", ROOT / "target/debug/pqc-service"))
            binary = os.environ.get("KEYLOOM_AUDIT_RECEIVER", str(source.with_name("pqc-audit-receiver")))
            command = [binary, str(config), "--initialize"]
            if os.environ.get("KEYLOOM_REQUIRE_HARDENING") != "1":
                command.append("--insecure-development")
            with self.log.open("w") as log:
                self.process = subprocess.Popen(command, stdout=log, stderr=log)
            until = time.monotonic() + 30
            while time.monotonic() < until:
                if self.process.poll() is not None:
                    raise RuntimeError("disposable audit receiver stopped during startup")
                for line in self.log.read_text().splitlines():
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if event.get("state") == "listening":
                        self.address = event["address"]
                        self.database_id = event["database_id"]
                        return
                time.sleep(0.05)
            raise RuntimeError("disposable audit receiver startup timed out")
        except Exception:
            self.close()
            raise

    def publisher(self, certificate, private_key, output):
        configuration = dict(
            receiver=self.receiver, receiver_database_id=self.database_id,
            transport=dict(address=self.address, server_name="localhost", server_ca_file=str(ROOT / "tests/fixtures/raft-test-ca.pem"), server_sha384=[self.pin], certificate_file=str(certificate), private_key_file=str(private_key), timeout_ms=10000),
            poll_ms=100, retry_min_ms=100, retry_max_ms=2000, batch_size=64,
            outbox=dict(max_pending_events=4096, max_pending_bytes=8388608, retain_acknowledged_events=64, retain_acknowledged_bytes=524288),
        )
        Path(output).write_text(json.dumps(configuration))
        return str(output)

    def drain(self, configs, processes):
        until = time.monotonic() + 900
        progress = time.monotonic()
        report = progress
        acknowledged = -1
        snapshots = []
        while time.monotonic() < until:
            if self.process.poll() is not None:
                raise RuntimeError("audit receiver stopped before source drain")
            snapshots = []
            for config, process in zip(configs, processes):
                if process is None or process.poll() is not None:
                    continue
                database = Path(config["database"]).resolve().as_uri() + "?mode=ro"
                with sqlite3.connect(database, uri=True, timeout=5) as db:
                    db.execute("BEGIN")
                    value = db.execute("SELECT cursor FROM audit_delivery_cursor WHERE singleton=1").fetchone()
                    allocated = db.execute("SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='audit'),0)").fetchone()[0]
                    if value:
                        cursor = json.loads(value[0])
                        count, size = db.execute("SELECT count(*),COALESCE(sum(length(CAST(event AS BLOB))),0) FROM audit WHERE sequence<=?", (cursor["acknowledged_sequence"],)).fetchone()
                        snapshots.append(dict(allocated=allocated, acknowledged=cursor["acknowledged_sequence"], pruned=cursor["pruned_through"], retained_events=count, retained_bytes=size))
            latest = max((snapshot["allocated"] for snapshot in snapshots), default=0)
            current = max((snapshot["acknowledged"] for snapshot in snapshots), default=-1)
            now = time.monotonic()
            if current > acknowledged:
                acknowledged = current
                progress = now
            if now - report >= 30:
                print(json.dumps(dict(component="audit_fixture", state="draining", allocated=latest, acknowledged=current, pending=max(0, latest-current))), flush=True)
                report = now
            if now - progress > 60:
                raise RuntimeError("source audit receipt progress stalled: " + json.dumps(snapshots))
            for snapshot in snapshots:
                if snapshot["allocated"] == latest and latest > 0 and snapshot["acknowledged"] == latest and snapshot["pruned"] > 0:
                    if snapshot["retained_events"] > 64 or snapshot["retained_bytes"] > 524288:
                        raise RuntimeError("source retained audit tail exceeded configured bounds")
                    return dict(result="passed", local=self.drain_local(configs, processes), archive=self.archive_snapshot(), **snapshot)
            time.sleep(0.2)
        raise RuntimeError("source audit queue did not drain within fixture deadline: " + json.dumps(snapshots))

    def drain_local(self, configs, processes):
        """Observe live signed-file checkpoints; never mutate source audit state."""
        until = time.monotonic() + 60
        stable = None
        previous = None
        snapshots = []
        while time.monotonic() < until:
            if self.process.poll() is not None:
                raise RuntimeError("receiver stopped before local audit drain")
            snapshots = []
            for config, process in zip(configs, processes):
                if process is None or process.poll() is not None or not config.get("local_audit_file"):
                    continue
                descriptor = json.loads(Path(config["local_audit_file"]).read_text())
                content = json.loads((Path(descriptor["directory"]) / "denials.json").read_text())["content"]
                cursor = content["cursor"]
                snapshots.append(dict(node=config["integrity"]["node_id"], allocated=content["allocated"], acknowledged=cursor["acknowledged_sequence"], pending_events=len(content["events"]), buffered_counts=sum(item["count"] for item in (content["pending"] or {}).get("counts", []))))
            drained = all(item["allocated"] == item["acknowledged"] and item["pending_events"] == 0 and item["buffered_counts"] == 0 for item in snapshots)
            now = time.monotonic()
            if drained and snapshots == previous:
                stable = now if stable is None else stable
                if now - stable >= 2:
                    return dict(result="passed", live_nodes=snapshots)
            else:
                stable = None
            previous = snapshots
            time.sleep(0.2)
        raise RuntimeError("local audit queues did not drain: " + json.dumps(snapshots))

    def archive_snapshot(self):
        """Check retained occupancy and lifetime allocation in one read-only view."""
        database = (self.root / "archive.sqlite").resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(database, uri=True, timeout=5) as db:
            db.execute("BEGIN")
            head = json.loads(db.execute("SELECT head FROM receiver_state WHERE singleton=1").fetchone()[0])
            count, size, maximum = db.execute("SELECT count(*),COALESCE(sum(length(envelope)),0),COALESCE(max(record_index),0) FROM received").fetchone()
        assert head["anchor"]["database_id"] == self.database_id
        assert head["anchor"]["retention"] == self.configuration.get("retention")
        assert count == head["records"] and size == head["envelope_bytes"]
        assert maximum == head["continuity"]["allocated"]
        assert count <= self.configuration["limits"]["records"]
        assert size <= self.configuration["limits"]["envelope_bytes"]
        if self.configuration.get("retention") and maximum > self.configuration["limits"]["records"]:
            assert head["continuity"]["pruned_records"] > 0 and maximum > count
            assert head["continuity"]["last_prune"] is not None
        return dict(retention_enabled=bool(self.configuration.get("retention")), allocated=maximum, retained_events=count, retained_bytes=size, pruned_records=head["continuity"]["pruned_records"], counter=head["counter"])

    def restart(self):
        """Restart the existing archive at its pinned address without initialization."""
        self.close()
        config = self.root / "receiver.json"
        self.configuration["transport"]["listen"] = self.address
        config.write_text(json.dumps(self.configuration))
        source = Path(os.environ.get("KEYLOOM_SERVICE", ROOT / "target/debug/pqc-service"))
        binary = os.environ.get("KEYLOOM_AUDIT_RECEIVER", str(source.with_name("pqc-audit-receiver")))
        command = [binary, str(config)]
        if os.environ.get("KEYLOOM_REQUIRE_HARDENING") != "1":
            command.append("--insecure-development")
        self.log = self.root / "receiver-restart.log"
        with self.log.open("w") as log:
            self.process = subprocess.Popen(command, stdout=log, stderr=log)
        until = time.monotonic() + 30
        while time.monotonic() < until:
            if self.process.poll() is not None:
                raise RuntimeError("receiver stopped during retained-archive restart")
            for line in self.log.read_text().splitlines():
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if event.get("state") == "listening":
                    assert event["database_id"] == self.database_id and event["address"] == self.address
                    return
            time.sleep(0.05)
        raise RuntimeError("retained receiver restart timed out")

    def offline(self, mode):
        """Explicit stopped maintenance; verifies the signed archive before output."""
        assert mode in ("--status", "--prune")
        assert self.process.poll() is not None, "stop receiver before offline maintenance"
        source = Path(os.environ.get("KEYLOOM_SERVICE", ROOT / "target/debug/pqc-service"))
        binary = os.environ.get("KEYLOOM_AUDIT_RECEIVER", str(source.with_name("pqc-audit-receiver")))
        command = [binary, str(self.root / "receiver.json"), mode]
        if os.environ.get("KEYLOOM_REQUIRE_HARDENING") != "1":
            command.append("--insecure-development")
        result = subprocess.run(command, capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError("receiver stopped maintenance failed")
        return json.loads(result.stdout)

    def close(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=15)
