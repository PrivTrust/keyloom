#!/usr/bin/env python3
"""Disposable sealed-service denial persistence, delivery and redaction smoke."""
import json, os, shutil, subprocess, tempfile, time, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'sdk/tests'))
from audit_fixture import AuditReceiverFixture, provision_local_audit
from identity_fixture import IdentityFixture
from run_live import call
import hashlib, ssl
root = Path(tempfile.mkdtemp(prefix='keyloom-standalone-audit-'))
source = None
receiver = None
try:
    os.chmod(root, 0o700)
    for name in ('api', 'operator', 'data', 'out'):
        (root / name).mkdir(mode=0o700)
    config = json.loads((ROOT / 'config/example.json').read_text())
    config['storage_cipher'] = os.environ.get('KEYLOOM_STORAGE_CIPHER', 'chacha20-poly1305')
    config.update(socket=str(root / 'api/backend.sock'), operator_socket=str(root / 'operator/admin.sock'), database=str(root / 'data/store.sqlite'))
    issuer = IdentityFixture(root, config)
    cert = ROOT / 'tests/fixtures/raft-test-node-1.pem'
    peer = dict(id=1, certificate_sha384=hashlib.sha384(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest())
    os.environ.setdefault('KEYLOOM_RECEIVER_RETAIN_RECORDS', '4')
    receiver = AuditReceiverFixture(root, config['integrity']['scope'], config['integrity']['trusted_keys_file'], config['integrity']['audit_recipient_file'], [peer])
    key = root / 'client.key'
    shutil.copyfile(ROOT / 'tests/fixtures/raft-test-node-1.key', key)
    key.chmod(0o600)
    publisher = root / 'publisher.json'
    config['audit_delivery_file'] = receiver.publisher(cert, key, publisher)
    policy = json.loads(publisher.read_text())
    policy['outbox'].update(retain_acknowledged_events=0, retain_acknowledged_bytes=0)
    publisher.write_text(json.dumps(policy))
    file = root / 'service.json'
    provision_local_audit(config, file, root / 'local-denials')
    with (root / 'service.log').open('w') as log:
        command = [os.environ['KEYLOOM_SERVICE'], str(file)]
        if os.environ.get('KEYLOOM_REQUIRE_HARDENING') != '1':
            command.append('--insecure-development')
        source = subprocess.Popen(command, stdout=log, stderr=log)
    until = time.monotonic() + 15
    while True:
        if source.poll() is not None:
            raise RuntimeError('standalone service stopped during startup')
        try:
            call(config['operator_socket'], issuer.operators[0], 'GET', '/v1/system/status')
            break
        except (OSError, AssertionError):
            if time.monotonic() > until:
                raise
            time.sleep(0.1)
    marker = 'sensitive-request-marker-not-for-persistence'
    for unused in range(3):
        call(config['socket'], marker, 'POST', '/v1/keys', dict(secret=marker), expected=401)
    for unused in range(5):
        call(config['operator_socket'], issuer.operators[0], 'POST', '/v1/system/unseal/reset')
    result = receiver.drain([config], [source])
    before_restart = result['archive']['allocated']
    receiver.process.kill()
    receiver.process.wait(timeout=15)
    for unused in range(3):
        call(config['socket'], marker, 'POST', '/v1/keys', dict(secret=marker), expected=401)
    for unused in range(2):
        call(config['operator_socket'], issuer.operators[0], 'POST', '/v1/system/unseal/reset')
    time.sleep(2)
    assert source.poll() is None, 'sealed service stopped during receiver outage'
    receiver.restart()
    result = receiver.drain([config], [source])
    assert result['archive']['allocated'] > before_restart
    assert result['archive']['retention_enabled'] and result['archive']['pruned_records'] > 0
    local = result['local']['live_nodes']
    assert len(local) == 1 and local[0]['allocated'] > 0 and (local[0]['allocated'] == local[0]['acknowledged']), local
    for path in [root / 'service.log', root / 'local-denials/denials.json', root / 'data/store.sqlite', receiver.root / 'archive.sqlite']:
        assert marker.encode() not in path.read_bytes(), 'sensitive marker persisted'
    source.terminate()
    assert source.wait(timeout=15) == 0, 'graceful shutdown failed'
    receiver.close()
    status = receiver.offline('--status')
    assert status['statistics']['allocated'] >= result['archive']['allocated']
    pruned = receiver.offline('--prune')
    assert pruned['statistics']['allocated'] == status['statistics']['allocated']
    assert pruned['statistics']['counter'] > status['statistics']['counter']
    assert pruned['statistics']['pruned_records'] > status['statistics']['pruned_records']
    assert pruned['checkpoint']['continuity']['last_prune'] is not None
    print(json.dumps(dict(result='passed', mode='standalone-local-audit', cipher=config['storage_cipher'], audit=result, stopped_maintenance=pruned['statistics'])))
finally:
    if source and source.poll() is None:
        source.terminate()
        try:
            source.wait(timeout=15)
        except subprocess.TimeoutExpired:
            source.kill()
            source.wait()
    if receiver:
        receiver.close()
    shutil.rmtree(root)
