"""Local hashing and explicitly versioned application encryption (not HPKE/CMS)."""

import base64
import hashlib
import hmac
import os
import re
import struct


class ProtocolError(ValueError):
    """Invalid or unsupported protocol data; never contains submitted values."""


def require(ok):
    if not ok:
        raise ProtocolError("invalid or unsupported protocol data")


def decode64(value, length=None):
    try:
        require(isinstance(value, str))
        raw = base64.b64decode(value, validate=True)
        require(base64.b64encode(raw).decode() == value)
        require(length is None or len(raw) == length)
        return raw
    except (ValueError, TypeError):
        raise ProtocolError("invalid binary field") from None


def b64(value):
    return base64.b64encode(value).decode()


def lp(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    require(len(value) <= 65535)
    return struct.pack(">H", len(value)) + value


def revision(value):
    require(type(value) is int and 1 <= value <= 0xFFFFFFFF)
    return struct.pack(">I", value)


def key_id(value):
    require(
        isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{32}", value) is not None
    )
    return value


PARAMETER_FIELDS = (
    "kem",
    "kdf",
    "cipher",
    "key_bytes",
    "hkdf_salt_bytes",
    "nonce_bytes",
    "tag_bytes",
    "execution",
    "fresh_key_per_object_required",
    "protocol_context_binding_required",
)


def parameters_match(left, right):
    return (
        isinstance(left, dict)
        and isinstance(right, dict)
        and all(
            k in left
            and k in right
            and type(left[k]) is type(right[k])
            and left[k] == right[k]
            for k in PARAMETER_FIELDS
        )
    )


def check_expected_aad(key, packet, expected_aad):
    require(isinstance(expected_aad, (bytes, bytearray)) and len(expected_aad) <= 65535)
    encryption_header(key, packet)
    require(hmac.compare_digest(decode64(packet["aad"]), expected_aad))


def validate_key(key, policy):
    try:
        require(key["api_version"] == "v1" and key["data_policy"] == policy)
        key_id(key["key_id"])
        p = key["profile_configuration"]
        require(
            p["id"] == key["profile_id"] and p["revision"] == key["profile_revision"]
        )
        revision(p["revision"])
        revision(key["profile_revision"])
        require(
            isinstance(p["id"], str)
            and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", p["id"]) is not None
        )
        require(p["algorithm"] == key["algorithm"] and p["context"] == key["context"])
        require(
            p["data_policy"] == policy
            and p["key_custody"] == key["key_custody"]
            and key["key_custody"] in ("service", "customer")
        )
        require(isinstance(p["context"], str) and len(p["context"].encode()) <= 255)
        if policy == "digest-only":
            require(
                p["algorithm"] == "ml-dsa-87"
                and key["signature_format"] == "pqc-digest-envelope-v1"
            )
            require(
                p["digest_algorithm"] in ("sha-384", "sha-512")
                and p["digest_algorithm"] == key["digest_algorithm"]
            )
        elif policy == "local-encryption":
            suite, params = p["encryption_suite"], key["encryption_parameters"]
            require(p["algorithm"] == "ml-kem-1024")
            require(
                suite["kdf"] in ("hkdf-sha384", "hkdf-sha512")
                and suite["cipher"] in ("aes-256-gcm", "chacha20-poly1305")
            )
            expected = dict(
                kem="ml-kem-1024",
                kdf=suite["kdf"],
                cipher=suite["cipher"],
                key_bytes=32,
                hkdf_salt_bytes=32,
                nonce_bytes=12,
                tag_bytes=16,
                execution="customer-side",
                fresh_key_per_object_required=True,
                protocol_context_binding_required=True,
            )
            require(parameters_match(params, expected))
        else:
            require(False)
        return p
    except (KeyError, TypeError, AttributeError):
        raise ProtocolError("incomplete key policy") from None


def signing_input(profile, identifier, digest):
    require(
        profile["algorithm"] == "ml-dsa-87" and profile["data_policy"] == "digest-only"
    )
    alg = profile["digest_algorithm"]
    require(
        alg in ("sha-384", "sha-512")
        and len(digest) == (48 if alg == "sha-384" else 64)
    )
    return (
        b"PQC-DIGEST-SIGNATURE\0\1"
        + lp("v1")
        + lp("ml-dsa-87")
        + lp(profile["id"])
        + revision(profile["revision"])
        + lp(key_id(identifier))
        + lp(profile["context"])
        + lp(alg)
        + lp(digest)
    )


def hash_document(key, data):
    p = validate_key(key, "digest-only")
    return hashlib.new(p["digest_algorithm"].replace("-", ""), data).digest()


def match_operation(key, response):
    require(
        all(
            response.get(k) == key[k]
            for k in (
                "api_version",
                "key_id",
                "profile_id",
                "profile_revision",
                "profile_configuration",
            )
        )
    )


def check_signature(key, digest, signature):
    p = validate_key(key, "digest-only")
    match_operation(key, signature)
    require(
        signature.get("signature_format") == "pqc-digest-envelope-v1"
        and signature.get("algorithm") == "ml-dsa-87"
    )
    require(signature.get("digest_algorithm") == p["digest_algorithm"])
    require(hmac.compare_digest(decode64(signature.get("digest")), digest))
    require(
        hmac.compare_digest(
            decode64(signature.get("signing_input")),
            signing_input(p, key["key_id"], digest),
        )
    )
    return decode64(signature.get("signature"), 4627)


def derive_key(kdf, secret, salt, info):
    require(
        kdf in ("hkdf-sha384", "hkdf-sha512")
        and len(secret) == 32
        and len(salt) == 32
        and len(info) > 0
    )
    digest = kdf.removeprefix("hkdf-")
    prk = hmac.new(salt, secret, digest).digest()
    return hmac.new(prk, info + b"\1", digest).digest()[:32]


def local_format(cipher):
    formats = {
        "aes-256-gcm": ("keyloom-local-aes-v1", b"KEYLOOM-LOCAL-AES\0\1"),
        "chacha20-poly1305": ("keyloom-local-chacha20poly1305-v1", b"KEYLOOM-LOCAL-CHACHA20POLY1305\0\1"),
    }
    require(cipher in formats)
    return formats[cipher]


def local_cipher(key, object_key):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    cipher = key["encryption_parameters"]["cipher"]
    local_format(cipher)  # Reject unsupported choices before selecting a primitive.
    return (AESGCM if cipher == "aes-256-gcm" else ChaCha20Poly1305)(object_key)


def encryption_header(key, packet):
    p = validate_key(key, "local-encryption")
    require(
        set(packet)
        == {
            "format",
            "key_id",
            "profile_id",
            "profile_revision",
            "kdf",
            "kem_ciphertext",
            "salt",
            "nonce",
            "aad",
            "ciphertext",
        }
    )
    require(packet["format"] == local_format(p["encryption_suite"]["cipher"])[0])
    require(
        all(packet[k] == key[k] for k in ("key_id", "profile_id", "profile_revision"))
    )
    require(packet["kdf"] == p["encryption_suite"]["kdf"])
    return (
        local_format(p["encryption_suite"]["cipher"])[1]
        + lp("v1")
        + lp(key["key_id"])
        + lp(p["id"])
        + revision(p["revision"])
        + lp(p["context"])
        + lp("ml-kem-1024")
        + lp(packet["kdf"])
        + lp(p["encryption_suite"]["cipher"])
        + lp(decode64(packet["kem_ciphertext"], 1568))
        + lp(decode64(packet["salt"], 32))
        + lp(decode64(packet["nonce"], 12))
        + lp(decode64(packet["aad"]))
    )


MAX_OBJECT_BYTES = 16 * 1024 * 1024


def encrypt_local(key, exchange, plaintext, aad=b""):
    """No network I/O. Returns a provisional v1 local packet; persist it locally."""

    validate_key(key, "local-encryption")
    match_operation(key, exchange)
    require(
        parameters_match(
            exchange.get("encryption_parameters"), key["encryption_parameters"]
        )
    )
    require(len(plaintext) <= MAX_OBJECT_BYTES and len(aad) <= 65535)
    secret = decode64(exchange.get("shared_secret"), 32)
    packet = dict(
        format=local_format(key["encryption_parameters"]["cipher"])[0],
        key_id=key["key_id"],
        profile_id=key["profile_id"],
        profile_revision=key["profile_revision"],
        kdf=key["encryption_parameters"]["kdf"],
        kem_ciphertext=exchange["ciphertext"],
        salt=b64(os.urandom(32)),
        nonce=b64(os.urandom(12)),
        aad=b64(aad),
        ciphertext="",
    )
    header = encryption_header(key, packet)
    object_key = derive_key(packet["kdf"], secret, decode64(packet["salt"]), header)
    packet["ciphertext"] = b64(
        local_cipher(key, object_key).encrypt(decode64(packet["nonce"]), plaintext, header)
    )
    return packet


def decrypt_local(key, exchange, packet, expected_aad):
    """No network I/O. Fails authentication if any bound metadata changes."""
    from cryptography.exceptions import InvalidTag

    check_expected_aad(key, packet, expected_aad)
    header = encryption_header(key, packet)
    match_operation(key, exchange)
    require(
        parameters_match(
            exchange.get("encryption_parameters"), key["encryption_parameters"]
        )
    )
    ciphertext = decode64(packet["ciphertext"])
    require(16 <= len(ciphertext) <= MAX_OBJECT_BYTES + 16)
    object_key = derive_key(
        packet["kdf"],
        decode64(exchange.get("shared_secret"), 32),
        decode64(packet["salt"]),
        header,
    )
    try:
        return local_cipher(key, object_key).decrypt(decode64(packet["nonce"]), ciphertext, header)
    except InvalidTag:
        raise ProtocolError("decryption authentication failed") from None
