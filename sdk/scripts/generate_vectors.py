"""Independent public golden-vector generator; never use these inputs in production."""

import argparse
import base64, hashlib, hmac, json, struct
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

ROOT = Path(__file__).resolve().parents[1]


def b64(x):
    return base64.b64encode(x).decode()


def lp(x):
    if isinstance(x, str):
        x = x.encode()
    return struct.pack(">H", len(x)) + x


parser = argparse.ArgumentParser()
parser.add_argument("--cipher", choices=("aes-256-gcm", "chacha20-poly1305"), default="aes-256-gcm")
cipher = parser.parse_args().cipher
is_chacha = cipher == "chacha20-poly1305"
format_name = "keyloom-local-chacha20poly1305-v1" if is_chacha else "keyloom-local-aes-v1"
domain = b"KEYLOOM-LOCAL-CHACHA20POLY1305\0\1" if is_chacha else b"KEYLOOM-LOCAL-AES\0\1"
aead = ChaCha20Poly1305 if is_chacha else AESGCM
cases = []
for i, kdf in enumerate(("hkdf-sha384", "hkdf-sha512")):
    p = dict(
        id="finance-records",
        revision=i + 1,
        algorithm="ml-kem-1024",
        context="customer.records.☃.v1",
        operations=["encapsulate", "decapsulate"],
        max_message_bytes=0,
        shared_secret_policy="return-to-authorized-caller",
        data_policy="local-encryption",
        key_custody="service",
        encryption_suite=dict(kdf=kdf, cipher=cipher),
    )
    params = dict(
        kem="ml-kem-1024",
        kdf=kdf,
        cipher=cipher,
        key_bytes=32,
        hkdf_salt_bytes=32,
        nonce_bytes=12,
        tag_bytes=16,
        execution="customer-side",
        fresh_key_per_object_required=True,
        protocol_context_binding_required=True,
    )
    key = dict(
        api_version="v1",
        key_id="00112233445566778899aabbccddeeff",
        profile_id=p["id"],
        profile_revision=p["revision"],
        profile_configuration=p,
        algorithm=p["algorithm"],
        context=p["context"],
        data_policy="local-encryption",
        key_custody="service",
        encryption_parameters=params,
    )
    secret = bytes(range(32))
    kem = bytes(x % 256 for x in range(1568))
    salt = bytes(range(32, 64))
    nonce = bytes(range(12))
    aad = "record=☃".encode()
    plain = b"Keyloom private document\0\xff"
    exchange = {
        k: key[k]
        for k in (
            "api_version",
            "key_id",
            "profile_id",
            "profile_revision",
            "profile_configuration",
            "encryption_parameters",
        )
    }
    exchange.update(shared_secret=b64(secret), ciphertext=b64(kem))
    packet = dict(
        format=format_name,
        key_id=key["key_id"],
        profile_id=p["id"],
        profile_revision=p["revision"],
        kdf=kdf,
        kem_ciphertext=b64(kem),
        salt=b64(salt),
        nonce=b64(nonce),
        aad=b64(aad),
        ciphertext="",
    )
    header = (
        domain
        + lp("v1")
        + lp(key["key_id"])
        + lp(p["id"])
        + struct.pack(">I", p["revision"])
        + lp(p["context"])
        + lp("ml-kem-1024")
        + lp(kdf)
        + lp(cipher)
        + lp(kem)
        + lp(salt)
        + lp(nonce)
        + lp(aad)
    )
    alg = kdf.replace("hkdf-", "")
    prk = hmac.new(salt, secret, alg).digest()
    object_key = hmac.new(prk, header + b"\1", alg).digest()[:32]
    packet["ciphertext"] = b64(aead(object_key).encrypt(nonce, plain, header))
    cases.append(
        dict(
            key=key,
            exchange=exchange,
            packet=packet,
            plaintext_hex=plain.hex(),
            header_hex=header.hex(),
            derived_key_hex=object_key.hex(),
        )
    )
(ROOT / ("fixtures/local-chacha20poly1305-v1.json" if is_chacha else "fixtures/local-aes-v1.json")).write_text(
    json.dumps(
        dict(
            description="Public deterministic test material; provisional Keyloom application format, not a standardized protocol.",
            cases=cases,
        ),
        indent=2,
    )
    + "\n"
)
