"""Disposable three-process Raft fixture. Uses public test TLS keys only."""
import copy
import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path
from audit_fixture import AuditReceiverFixture, provision_local_audit

ROOT = Path(__file__).resolve().parents[2]


class RaftFixture:
    def __init__(self, root, config, operator, call):
        self.root = Path(root)
        self.operator = operator
        self.call = call
        self.configs = []
        self.processes = [None] * 3
        self.active = None
        self.customer = None
        self.failed = None
        self.audit_receiver = None
        scope = hashlib.sha384(str(self.root).encode()).hexdigest()[:32]
        control = os.environ.get("KEYLOOM_CONTROL", str(ROOT / "target/debug/pqc-control"))
        machine_directories = []
        for i in range(3):
            directory = self.root / f"machine-{i+1}"
            generated = subprocess.run([control, "generate-machine-identity", str(directory), scope, str(i+1), "--insecure-development"], capture_output=True, timeout=30)
            if generated.returncode:
                raise RuntimeError("disposable machine identity generation failed")
            machine_directories.append(directory)
        trusted = self.root / "machine-trust.json"
        merged = subprocess.run([control, "merge-machine-trust", str(trusted), *[str(d / "machine-trust.json") for d in machine_directories], "--insecure-development"], capture_output=True, timeout=30)
        if merged.returncode:
            raise RuntimeError("disposable machine trust provisioning failed")
        listeners = [socket.socket() for _ in range(3)]
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        peers = []
        for i, listener in enumerate(listeners):
            certificate = ROOT / f"tests/fixtures/raft-test-node-{i+1}.pem"
            der = ssl.PEM_cert_to_DER_cert(certificate.read_text())
            peers.append(dict(id=i+1, address=f"127.0.0.1:{listener.getsockname()[1]}", server_name="localhost", certificate_sha384=hashlib.sha384(der).hexdigest()))
        try:
            if os.environ.get("KEYLOOM_AUDIT_DELIVERY", "1") == "1":
                self.audit_receiver = AuditReceiverFixture(self.root, scope, trusted, config["integrity"]["audit_recipient_file"], peers, replicated=True)
            for i, peer in enumerate(peers):
                directory = self.root / f"raft-node-{i+1}"
                directory.mkdir(mode=0o700)
                for name in ("api", "operator", "data", "raft"):
                    (directory / name).mkdir(mode=0o700)
                key = directory / "peer.key"
                shutil.copyfile(ROOT / f"tests/fixtures/raft-test-node-{i+1}.key", key)
                key.chmod(0o600)
                member = copy.deepcopy(config)
                member["integrity"] = dict(scope=scope, node_id=i+1, secret_key_file=str(machine_directories[i] / "machine-private.json"), trusted_keys_file=str(trusted), audit_recipient_file=config["integrity"]["audit_recipient_file"])
                member.update(socket=str(directory / "api/backend.sock"), operator_socket=str(directory / "operator/admin.sock"), database=str(directory / "data/state.sqlite"))
                member["cluster"] = dict(cluster_id=scope, node_id=i+1, listen=peer["address"], directory=str(directory / "raft"), certificate_file=str(ROOT / f"tests/fixtures/raft-test-node-{i+1}.pem"), private_key_file=str(key), ca_file=str(ROOT / "tests/fixtures/raft-test-ca.pem"), peers=peers)
                if self.audit_receiver:
                    member["audit_delivery_file"] = self.audit_receiver.publisher(member["cluster"]["certificate_file"], key, directory / "publisher.json")
                self.configs.append(member)
                provision_local_audit(member, directory / "service.json", directory / "local-denials")
        except Exception:
            self.close()
            raise
        finally:
            for listener in listeners:
                listener.close()
        try:
            for i in range(3):
                self.start(i, bootstrap=True)
            self.select_leader(require_unsealed=False)
        except Exception:
            self.close()
            raise

    def directory(self, i):
        return self.root / f"raft-node-{i+1}"

    def start(self, i, bootstrap=False):
        command = [os.environ.get("KEYLOOM_SERVICE", str(ROOT / "target/debug/pqc-service")), str(self.directory(i) / "service.json")]
        if os.environ.get("KEYLOOM_REQUIRE_HARDENING") != "1":
            command.append("--insecure-development")
        if bootstrap:
            command.append("--bootstrap-raft")
        with (self.directory(i) / "service.log").open("a") as log:
            self.processes[i] = subprocess.Popen(command, stdout=log, stderr=log)

    def status(self, i):
        return self.call(self.configs[i]["operator_socket"], self.operator, "GET", "/v1/system/status")

    def select_leader(self, require_unsealed=True):
        until = time.monotonic() + 35
        last_states = {}
        while time.monotonic() < until:
            for i, process in enumerate(self.processes):
                if process is None or process.poll() is not None:
                    continue
                try:
                    if require_unsealed:
                        # Dedicated probes do not spend the ceremony rate budget
                        # and confirm a fresh majority instead of cached leadership.
                        self.call(self.configs[i]["operator_socket"], "", "GET", "/v1/system/health/ready")
                    state = self.status(i)
                    last_states[i] = {k:state.get(k) for k in ("state", "storage_key_version", "cluster")}
                    if state["cluster"]["is_leader"] and not state["cluster"]["faulted"] and (not require_unsealed or (not state["sealed"] and state["cluster"]["key_ready"])):
                        self.active = i
                        for name, target in [(self.root / "api/backend.sock", self.configs[i]["socket"]), (self.root / "operator/admin.sock", self.configs[i]["operator_socket"])]:
                            temporary = name.with_suffix(".next")
                            temporary.unlink(missing_ok=True)
                            temporary.symlink_to(target)
                            temporary.replace(name)
                        if require_unsealed:
                            self.route_customer_to_member()
                        return
                except (OSError, AssertionError, KeyError):
                    pass
            time.sleep(0.3)
        # The logs contain operational status only, never bearer credentials or shares.
        diagnostic = "\n".join((self.directory(i) / "service.log").read_text()[-2000:] for i in range(3))
        raise RuntimeError("Raft fixture failed to elect a serving leader: " + json.dumps(last_states) + "\n" + diagnostic)

    def unseal_standbys(self, operators, share_dir):
        for i, process in enumerate(self.processes):
            if i == self.active or process is None or process.poll() is not None:
                continue
            until = time.monotonic() + 35
            last_state = None
            last_error = None
            failures = {}
            while True:
                try:
                    state = self.status(i)
                    last_state = {key: state.get(key) for key in ("state", "initialized", "generation", "unseal_progress", "unseal_session_expires_in_seconds", "hierarchy_generation", "storage_key_version", "cluster")}
                    if state["state"] in ("faulted", "shutdown"):
                        raise RuntimeError("standby admission is faulted or shut down")
                    if not state["sealed"] and state["cluster"]["key_ready"]:
                        break
                    if state["state"] == "sealed" and state["initialized"] and state["cluster"]["leader_id"]:
                        # Inspect accepted progress before retrying an uncertain
                        # response; never blindly resubmit the previous share.
                        index = state["unseal_progress"]
                        if not 0 <= index < 3:
                            raise RuntimeError("unexpected standby unseal progress")
                        self.call(self.configs[i]["operator_socket"], operators[index], "POST", "/v1/system/unseal", dict(share=(Path(share_dir) / f"share-{index+1:02}.txt").read_text()))
                except (OSError, AssertionError) as error:
                    last_error = dict(status=getattr(error, "status", None), code=getattr(error, "code", None), type=type(error).__name__)
                    key = str(last_error["status"]) + ":" + str(last_error["code"])
                    failures[key] = failures.get(key, 0) + 1
                    if isinstance(error, AssertionError) and getattr(error, "status", None) not in (408, 429, 503):
                        raise
                    if time.monotonic() > until:
                        raise RuntimeError(self.unseal_diagnostic(i, last_state, dict(last=last_error, counts=failures))) from None
                if time.monotonic() > until:
                    raise RuntimeError(self.unseal_diagnostic(i, last_state, dict(last=last_error, counts=failures)))
                time.sleep(0.3)
            assert not self.status(i)["sealed"], "standby did not unseal"
        self.route_customer_to_member()

    def route_customer_to_member(self):
        if os.environ.get("KEYLOOM_RAFT_ANY_POD") != "1":
            return
        until = time.monotonic() + 35
        observations = {}
        inspected = {}
        while time.monotonic() < until:
            for i, process in enumerate(self.processes):
                if i == self.active or process is None or process.poll() is not None:
                    continue
                try:
                    # Health may briefly fail while the follower learns the new
                    # term or finishes an earlier majority fence. Retry health
                    # selection only; never replay a customer mutation here.
                    self.call(self.configs[i]["operator_socket"], "", "GET", "/v1/system/health/ready")
                    state = self.status(i)
                    if state["cluster"]["is_leader"] or state["sealed"]:
                        continue
                    target = self.root / "api/backend.sock"
                    temporary = target.with_suffix(".next")
                    temporary.unlink(missing_ok=True)
                    temporary.symlink_to(self.configs[i]["socket"])
                    temporary.replace(target)
                    self.customer = i
                    print("raft: customer ingress selected an unsealed forwarding follower", flush=True)
                    return
                except (OSError, AssertionError, KeyError) as error:
                    item = dict(node=i+1, error_class=type(error).__name__, status=getattr(error, "status", None))
                    if time.monotonic() - inspected.get(i, 0) >= 5:
                        inspected[i] = time.monotonic()
                        try:
                            state = self.status(i)
                            item["node_state"] = {key:state.get(key) for key in ("state", "sealed", "hierarchy_generation", "storage_key_version", "cluster")}
                        except (OSError, AssertionError, KeyError):
                            pass
                    elif i in observations and "node_state" in observations[i]:
                        item["node_state"] = observations[i]["node_state"]
                    observations[i] = item
            time.sleep(0.3)
        raise RuntimeError("no forwarding-ready customer follower available: " + json.dumps(list(observations.values())))

    def unseal_diagnostic(self, i, state, error):
        process = self.processes[i]
        diagnostic = dict(node=i+1, exit_code=process.poll() if process else None, state=state, last_error=error)
        # Operational diagnostics only; no bearer credential or share is printed.
        logs = []
        for node in range(3):
            path = self.directory(node) / "service.log"
            if path.exists():
                text = path.read_text()
                commits = []
                for line in text.splitlines():
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(event, dict) and event.get("component") == "audit_commit":
                        commits.append(event)
                logs.append(dict(node=node+1, tail=text[-2500:], audit_commit_failures=commits[-10:]))
        return "Raft standby did not synchronize and unseal: " + json.dumps(diagnostic) + "\n" + json.dumps(logs)

    def failover(self):
        old = self.active
        self.processes[old].kill()
        self.processes[old].wait(timeout=15)
        self.failed = old
        self.select_leader()
        assert self.active != old
        print("raft: forced leader loss and takeover by an unsealed standby passed", flush=True)

    def recover_failed(self, operators, share_dir):
        self.start(self.failed, bootstrap=False)
        self.unseal_standbys(operators, share_dir)

    def close(self):
        for process in self.processes:
            if process is not None and process.poll() is None:
                process.terminate()
        for process in self.processes:
            if process is not None and process.poll() is None:
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=15)
        if self.audit_receiver:
            self.audit_receiver.close()
