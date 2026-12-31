"""Disposable three-process authorization-lockout/recovery drill.

Uses generated credentials and public test TLS fixtures. Never supply customer
share files or credentials. Artifacts are removed at completion.
"""
import json
import os
import signal
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

from identity_fixture import IdentityFixture
from raft_fixture import RaftFixture
from run_live import ROOT, UnixConnection, FixtureHttpError, call


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="keyloom-authorization-recovery-", dir="/tmp") as temp:
        root = Path(temp)
        for name in ("api", "operator", "data"):
            (root / name).mkdir(mode=0o700)
        config = json.loads((ROOT / "config/example.json").read_text())
        cipher = os.environ.get("KEYLOOM_STORAGE_CIPHER", "chacha20-poly1305")
        assert cipher in ("chacha20-poly1305", "aes-256-gcm")
        config.update(socket=str(root / "api/backend.sock"),
                      operator_socket=str(root / "operator/admin.sock"),
                      database=str(root / "data/state.sqlite"),
                      authorization_recovery=True, storage_cipher=cipher)
        issuer = IdentityFixture(root, config)
        old_operators = issuer.operators
        control = os.environ.get("KEYLOOM_CONTROL", str(ROOT / "target/debug/pqc-control"))
        generated = subprocess.run([control, "generate-shares", str(root / "shares"), "3", "5",
                                    "--insecure-development"], capture_output=True, timeout=30)
        assert generated.returncode == 0, "disposable share generation failed"
        shares = [(root / "shares" / f"share-{i:02}.txt").read_text() for i in range(1, 6)]
        raft = RaftFixture(root, config, old_operators[0], call)
        grants = []
        new_operators = []
        handover_seal_audit_unavailable = 0
        try:
            def request(route, body=None, token="", expected=200):
                return call(root / "operator/admin.sock", token,
                            "GET" if body is None else "POST", "/v1/system/recovery/" + route,
                            body, expected=expected)

            def begin():
                plan = request("plan")["plan"]
                started = request("start", dict(intent_sha384=plan["intent_sha384"]))
                grants.append(started["authorization"])
                return started["recovery"]["session_id"], started["authorization"], plan["intent_sha384"]

            def approve(session, intent):
                for share in shares[:3]:
                    result = request("share", dict(session_id=session, intent_sha384=intent, share=share))
                assert result["recovery"]["ready"]

            for i in range(3):
                result = call(root / "operator/admin.sock", old_operators[i], "POST", "/v1/system/unseal",
                              dict(initialize=True, share=shares[i]))
                assert result["sealed"] == (i < 2)
            raft.unseal_standbys(old_operators, root / "shares")
            key = call(root / "api/backend.sock", issuer.workload, "POST", "/v1/keys",
                       dict(profile_id="encryption-aes-sha384"))

            # A previously completed reload and receipt must be visible after
            # failover, whereas an incomplete grant is strictly node/term local.
            session, grant, intent = begin()
            approve(session, intent)
            receipt = request("commit", dict(session_id=session), grant)["receipt"]
            lost_session, lost_grant, lost_intent = begin()
            approve(lost_session, lost_intent)
            raft.failover()
            request("commit", dict(session_id=lost_session), lost_grant, expected=409)
            assert request("status?session_id=" + session)["receipt"] == receipt
            raft.recover_failed(old_operators, root / "shares")

            # Preserve a leader's process/RAM across leadership loss, then make
            # that same process leader again. Its old term-bound grant must not
            # become usable merely because leadership returned.
            term_session, term_grant, term_intent = begin()
            approve(term_session, term_intent)
            previous = raft.active
            paused = raft.processes[previous]
            old_pid = paused.pid
            paused.send_signal(signal.SIGSTOP)
            raft.processes[previous] = None
            try:
                raft.select_leader()
                successor = raft.active
            finally:
                raft.processes[previous] = paused
                paused.send_signal(signal.SIGCONT)
            until = time.monotonic() + 15
            while raft.status(previous)["cluster"]["is_leader"]:
                assert time.monotonic() < until, "resumed process did not observe new leadership"
                time.sleep(0.1)
            third = next(i for i in range(3) if i not in (previous, successor))
            for i in (third, successor):
                assert not raft.status(i)["sealed"], "handover target was already sealed"
                try:
                    call(raft.configs[i]["operator_socket"], old_operators[0], "POST", "/v1/system/seal", {})
                except FixtureHttpError as error:
                    if error.status != 503:
                        raise
                    # Sealing must clear keys even when its completion audit
                    # loses a race with leader handover. Do not claim durable
                    # audit success, and positively verify the resulting state.
                    handover_seal_audit_unavailable += 1
                state = raft.status(i)
                assert state["state"] == "sealed" and state["sealed"]
                assert not state["cluster"]["faulted"]
                call(raft.configs[i]["socket"], issuer.workload, "GET",
                     "/v1/keys/" + key["key_id"], expected=503)
            raft.select_leader()
            assert raft.active == previous and raft.processes[previous].pid == old_pid
            request("commit", dict(session_id=term_session), term_grant, expected=409)
            raft.unseal_standbys(old_operators, root / "shares")

            # Disable every current operator, including the acting administrator
            # last. Recovery must work without using any of those credentials.
            for i in [2, 3, 4, 5, 1]:
                call(root / "operator/admin.sock", old_operators[0], "POST",
                     "/v1/system/identities/disable", dict(id=f"operator-{i}"))
            call(root / "operator/admin.sock", old_operators[0], "GET", "/v1/system/status", expected=401)
            policy_path = root / "identity/policy.json"
            policy = json.loads(policy_path.read_text())
            for i, binding in enumerate(policy["operators"], 1):
                binding["subject"] = f"replacement-person-{i}"
            policy_path.write_text(json.dumps(policy))
            new_operators = [issuer.issue(True, i, subject=f"replacement-person-{i}") for i in range(1, 6)]
            session, grant, intent = begin()
            approve(session, intent)
            receipt = request("commit", dict(session_id=session), grant)["receipt"]
            raft.operator = new_operators[0]
            for i in range(3):
                until = time.monotonic() + 15
                while True:
                    try:
                        assert raft.status(i)["state"] == "unsealed"
                        break
                    except (AssertionError, OSError):
                        if time.monotonic() > until:
                            raise RuntimeError("recovered identity policy did not reach a replica") from None
                        time.sleep(0.1)
            call(root / "operator/admin.sock", old_operators[0], "GET", "/v1/system/status", expected=401)
            assert request("status?session_id=" + session)["receipt"] == receipt
            assert call(root / "api/backend.sock", issuer.workload, "GET", "/v1/keys/" + key["key_id"])["key_id"] == key["key_id"]
            with sqlite3.connect(raft.configs[raft.active]["database"]) as database:
                assert database.execute("SELECT count(*) FROM identity_denials WHERE kind='identity'").fetchone()[0] == 5

            # Sealed startup on a restarted replica must retain completion
            # evidence while discarding all session authorization.
            session, grant, intent = begin()
            approve(session, intent)
            raft.failover()
            request("commit", dict(session_id=session), grant, expected=409)
            raft.recover_failed(new_operators, root / "shares")

            # Local cancellation/expiry must remove partial approvals despite
            # losing quorum. Neither a new ceremony nor receipt lookup may
            # misreport a successful majority check in that state.
            partial, partial_grant, partial_intent = begin()
            request("share", dict(session_id=partial, intent_sha384=partial_intent, share=shares[0]))
            stopped = [i for i in range(3) if i != raft.active]
            for i in stopped:
                raft.processes[i].kill()
                raft.processes[i].wait(timeout=15)
            connection = UnixConnection(root / "operator/admin.sock")
            try:
                connection.request("POST", "/v1/system/recovery/cancel",
                                   body=json.dumps(dict(session_id=partial)),
                                   headers={"Authorization": "Bearer " + partial_grant,
                                            "Content-Type": "application/json"})
                reply = connection.getresponse()
                code, cancelled = reply.status, json.loads(reply.read())
            finally:
                connection.close()
            assert code in (200, 409), "minority cancellation did not erase or expire the session"
            if code == 200:
                assert cancelled["recovery"] is None and not cancelled["audit_durable"]
            request("status?session_id=" + session, expected=503)
            raft.start(stopped[0])
            raft.select_leader()
            assert request("status")["recovery"] is None
            request("commit", dict(session_id=partial), partial_grant, expected=409)

        finally:
            raft.close()
        seal_fallbacks = 0
        for i in range(3):
            logs = (raft.directory(i) / "service.log").read_text()
            assert not any(secret in logs for secret in shares + grants + old_operators + new_operators + [issuer.workload]), "sensitive material appeared in process logs"
            for line in logs.splitlines():
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if isinstance(event, dict) and event.get("operation") == "seal" and event.get("state") == "sealed" and event.get("audit_durable") is False:
                    seal_fallbacks += 1
        assert seal_fallbacks >= handover_seal_audit_unavailable, "missing explicit nondurable seal fallback"
        print(json.dumps(dict(result="passed", storage_cipher=cipher,
                                  authentication=issuer.algorithm, nodes=3,
                                  all_operators_locked_out=True, revocations_preserved=True,
                                  forced_failovers=2, durable_receipts=True,
                                  local_grant_replay_rejected=True,
                                  same_process_term_replay_rejected=True,
                                  handover_seals_verified=True,
                                  handover_seal_audit_unavailable=handover_seal_audit_unavailable,
                                  minority_cancellation_or_expiry=True,
                                  customer_key_preserved=True)), flush=True)


if __name__ == "__main__":
    main()
