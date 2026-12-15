"""Bounded HTTPS or Unix-socket transport; secrets are never logged or retried."""

import http.client
import json
import socket
import ssl
from urllib.parse import urlsplit
from .crypto import (
    ProtocolError,
    require,
    key_id,
    b64,
    decode64,
    validate_key,
    hash_document,
    check_signature,
    match_operation,
    encrypt_local,
    decrypt_local,
    encryption_header,
    MAX_OBJECT_BYTES,
)


class APIError(Exception):
    def __init__(self, status, code="http_error"):
        self.status, self.code = status, code
        super().__init__(f"Keyloom request failed ({status}, {code})")


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        try:
            self.sock.connect(self.path)
        except Exception:
            self.sock.close()
            raise


class Client:
    def __init__(
        self,
        base_url="https://localhost",
        *,
        token,
        unix_socket=None,
        timeout=30,
        allow_insecure_http=False,
        allow_message_signing=False,
        tls_context=None,
    ):
        u = urlsplit(base_url)
        require(
            u.scheme == "https"
            or (u.scheme == "http" and (unix_socket or allow_insecure_http))
        )
        require(
            bool(u.hostname)
            and not u.username
            and not u.password
            and not u.query
            and not u.fragment
        )
        require(
            isinstance(token, str)
            and 0 < len(token) <= 4096
            and all(33 <= ord(c) <= 126 for c in token)
        )
        require(timeout > 0 and (unix_socket is None or unix_socket.startswith("/")))
        self._url, self._token, self._unix = u, token, unix_socket
        self._timeout, self._context = timeout, tls_context
        self._message = allow_message_signing

    def __repr__(self):
        return "<keyloom.Client>"

    def _request(self, method, path, body=None):
        u = self._url
        if self._unix:
            conn = _UnixConnection(self._unix, self._timeout)
        elif u.scheme == "https":
            conn = http.client.HTTPSConnection(
                u.hostname,
                u.port,
                timeout=self._timeout,
                context=self._context or ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port, timeout=self._timeout)
        try:
            payload = (
                None
                if body is None
                else json.dumps(body, separators=(",", ":")).encode()
            )
            require(payload is None or len(payload) <= 100000)
            conn.request(
                method,
                u.path.rstrip("/") + "/v1" + path,
                body=payload,
                headers={
                    "Authorization": "Bearer " + self._token,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Connection": "close",
                },
            )
            response = conn.getresponse()
            raw = response.read(1048577)
            require(len(raw) <= 1048576)
            if response.status != 200:
                code = "http_error"
                try:
                    candidate = json.loads(raw).get("error")
                    if candidate in (
                        "sealed",
                        "operation_failed",
                        "invalid_request",
                        "unauthenticated",
                        "forbidden",
                        "not_found",
                        "rate_limited",
                    ):
                        code = candidate
                except (ValueError, AttributeError, TypeError):
                    pass
                raise APIError(response.status, code)
            value = json.loads(raw)
            require(isinstance(value, dict) and value.get("api_version") == "v1")
            return value
        except (APIError, ProtocolError):
            raise
        except Exception:
            raise APIError(0, "transport_or_response_error") from None
        finally:
            conn.close()

    def profiles(self):
        return self._request("GET", "/profiles")

    def create_key(self, profile_id, profile_revision=None):
        return self._request(
            "POST", "/keys", self._profile(profile_id, profile_revision)
        )

    @staticmethod
    def _profile(profile_id, profile_revision):
        body = {"profile_id": profile_id}
        if profile_revision is not None:
            require(
                type(profile_revision) is int and 1 <= profile_revision <= 0xFFFFFFFF
            )
            body["profile_revision"] = profile_revision
        return body

    def register_public(
        self, profile_id, public_key, profile_revision=None, replaces=None
    ):
        require(len(public_key) == 1568)
        body = self._profile(profile_id, profile_revision)
        body["public_key"] = b64(public_key)
        if replaces is not None:
            body["replaces"] = key_id(replaces)
        return self._request("POST", "/keys/register-public", body)

    def get_key(self, identifier):
        return self._request("GET", "/keys/" + key_id(identifier))

    def rotate_key(self, identifier, profile_id, profile_revision=None):
        return self._request(
            "POST",
            "/keys/" + key_id(identifier) + "/rotate",
            self._profile(profile_id, profile_revision),
        )

    def disable_key(self, identifier):
        return self._request("POST", "/keys/" + key_id(identifier) + "/disable")

    def delete_key(self, identifier):
        return self._request("DELETE", "/keys/" + key_id(identifier))

    def sign_digest(self, identifier, digest):
        require(len(digest) in (48, 64))
        return self._request(
            "POST",
            "/keys/" + key_id(identifier) + "/sign-digest",
            {"digest": b64(digest)},
        )

    def verify_digest(self, identifier, digest, signature):
        require(len(digest) in (48, 64) and len(signature) == 4627)
        return self._request(
            "POST",
            "/keys/" + key_id(identifier) + "/verify-digest",
            {"digest": b64(digest), "signature": b64(signature)},
        )

    def sign_message(self, identifier, message):
        require(self._message)
        return self._request(
            "POST", "/keys/" + key_id(identifier) + "/sign", {"message": b64(message)}
        )

    def verify_message(self, identifier, message, signature):
        require(self._message)
        return self._request(
            "POST",
            "/keys/" + key_id(identifier) + "/verify",
            {"message": b64(message), "signature": b64(signature)},
        )

    def encapsulate(self, identifier):
        return self._request("POST", "/keys/" + key_id(identifier) + "/encapsulate")

    def decapsulate(self, identifier, ciphertext):
        require(len(ciphertext) == 1568)
        return self._request(
            "POST",
            "/keys/" + key_id(identifier) + "/decapsulate",
            {"ciphertext": b64(ciphertext)},
        )

    def sign_document(self, key, document):
        digest = hash_document(key, document)
        result = self.sign_digest(key["key_id"], digest)
        check_signature(key, digest, result)
        return result

    def verify_document(self, key, document, signature):
        digest = hash_document(key, document)
        raw_signature = check_signature(key, digest, signature)
        result = self.verify_digest(key["key_id"], digest, raw_signature)
        match_operation(key, result)
        require(
            result.get("signature_format") == "pqc-digest-envelope-v1"
            and type(result.get("valid")) is bool
        )
        return result["valid"]

    def encrypt_document(self, key, document, aad=b""):
        validate_key(key, "local-encryption")
        require(len(document) <= MAX_OBJECT_BYTES and len(aad) <= 65535)
        return encrypt_local(key, self.encapsulate(key["key_id"]), document, aad)

    def decrypt_document(self, key, packet):
        encryption_header(
            key, packet
        )  # Reject wrong key/profile/format before any request.
        require(key["key_custody"] == "service")
        exchange = self.decapsulate(
            key["key_id"], decode64(packet["kem_ciphertext"], 1568)
        )
        return decrypt_local(key, exchange, packet)
