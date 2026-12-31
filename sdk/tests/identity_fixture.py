"""Public test issuer. Never use these signing keys or tokens outside disposable tests."""
import base64
import json
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class IdentityFixture:
    def __init__(self, root, config, runtime_root=None):
        self.root = Path(root)
        self.runtime_root = Path(runtime_root or root)
        machine = self.root / "machine"
        control = os.environ.get("KEYLOOM_CONTROL", str(ROOT / "target/debug/pqc-control"))
        generated_machine = subprocess.run([control, "generate-machine-identity", str(machine),
            "fixture-" + os.urandom(16).hex(), "1", "--insecure-development"],
            capture_output=True, text=True, timeout=30, check=True)
        provisioned = json.loads(generated_machine.stdout)
        audit = self.root / "audit-recipient"
        subprocess.run([control, "generate-audit-recipient", str(audit), "--insecure-development"],
            capture_output=True, timeout=30, check=True)
        config["integrity"] = dict(scope=provisioned["scope"], node_id=1,
            audit_recipient_file=str(self.runtime_root / "audit-recipient/audit-recipient-public.json"),
            secret_key_file=str(self.runtime_root / "machine/machine-private.json"),
            trusted_keys_file=str(self.runtime_root / "machine/machine-trust.json"))
        self.client_id = config["clients"][0]["id"]
        directory = self.root / "identity"
        directory.mkdir(mode=0o700)
        self.algorithm = os.environ.get("KEYLOOM_JWT_ALGORITHM", "RS256")
        if self.algorithm not in ("RS256", "ML-DSA-87"):
            raise ValueError("unsupported test JWT algorithm")
        self.secret = None
        if self.algorithm == "ML-DSA-87":
            generated = json.loads(self.pqc_issuer(dict(operation="generate")))
            self.secret = generated["secret"]
            (directory / "jwks.json").write_text(json.dumps(generated["jwks"]))
        else:
            (directory / "jwks.json").write_bytes((ROOT / "tests/fixtures/identity-public-test-key.jwks.json").read_bytes())
        policy = {
            "allow_classical_algorithms": self.algorithm == "RS256",
            "providers": [
                dict(id="people", kind="human", issuer="https://fixture.keyloom.invalid", audience="keyloom-operator", jwks_file=str(self.runtime_root / "identity/jwks.json"), max_token_lifetime_seconds=900, allowed_algorithms=[self.algorithm]),
                dict(id="cluster", kind="workload", issuer="https://fixture.keyloom.invalid", audience="keyloom-workload", jwks_file=str(self.runtime_root / "identity/jwks.json"), max_token_lifetime_seconds=900, allowed_algorithms=[self.algorithm]),
            ],
            "operators": [dict(id=f"operator-{i}", provider="people", subject=f"person-{i}", share_index=i, roles=["status", "unseal", "seal", "rekey", "rotate-storage", "identity-admin"]) for i in range(1, 6)],
            "workloads": [dict(id=self.client_id, provider="cluster", subject="system:serviceaccount:test:application")],
        }
        (directory / "policy.json").write_text(json.dumps(policy))
        config.pop("operator_token_file", None)
        for client in config["clients"]:
            client.pop("token_file", None)
        config["identity_file"] = str(self.runtime_root / "identity/policy.json")
        self.operators = [self.issue(True, i) for i in range(1, 6)]
        self.workload = self.issue(False)

    def pqc_issuer(self, request):
        binary = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug/examples/identity-test-issuer"
        result = subprocess.run([str(binary)], input=json.dumps(request), text=True, capture_output=True, timeout=15, check=True)
        return result.stdout.strip()

    def issue(self, human, index=0, subject=None):
        now = int(time.time())
        header = dict(alg=self.algorithm, typ="JWT", kid="fixture")
        claims = dict(iss="https://fixture.keyloom.invalid", sub=f"person-{index}" if human else "system:serviceaccount:test:application", aud="keyloom-operator" if human else "keyloom-workload", iat=now, exp=now+900, jti=str(time.time_ns()))
        if subject is not None:
            claims["sub"] = subject
        if human:
            claims.update(amr=["mfa"], auth_time=now)
        b64 = lambda value: base64.urlsafe_b64encode(value).decode().rstrip("=")
        data = (b64(json.dumps(header, separators=(",", ":")).encode()) + "." + b64(json.dumps(claims, separators=(",", ":")).encode())).encode()
        if self.secret is not None:
            return data.decode() + "." + self.pqc_issuer(dict(operation="sign", secret=self.secret, input=data.decode()))
        pem = ROOT / "tests/fixtures/identity-public-test-key.pem"
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
            key = serialization.load_pem_private_key(pem.read_bytes(), password=None)
            signature = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        except ImportError:
            result = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(pem)], input=data, capture_output=True, timeout=15)
            if result.returncode:
                raise RuntimeError("test JWT signing failed") from None
            signature = result.stdout
        return data.decode() + "." + b64(signature)
