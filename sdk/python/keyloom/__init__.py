"""Keyloom customer API. No telemetry, automatic retries, or operator operations."""

from .client import Client, APIError, ProtocolError
from .crypto import (
    signing_input,
    hash_document,
    encrypt_local,
    decrypt_local,
    validate_key,
    check_signature,
    decode64,
    derive_key,
)

__all__ = [
    "Client",
    "APIError",
    "ProtocolError",
    "signing_input",
    "hash_document",
    "encrypt_local",
    "decrypt_local",
    "validate_key",
    "check_signature",
    "decode64",
    "derive_key",
]
