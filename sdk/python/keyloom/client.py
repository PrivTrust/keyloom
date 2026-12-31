"""Bounded HTTPS or Unix-socket transport; secrets are never logged or retried."""

import http.client
import json
import math
import queue
import select
import threading
import time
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
    MAX_OBJECT_BYTES,
    check_expected_aad,
)


SERVICE_ERROR_CODES = frozenset(
    [
        "forbidden",
        "invalid_request",
        "key_disabled",
        "not_found",
        "operation_failed",
        "overloaded",
        "payload_too_large",
        "randomness_unavailable",
        "rate_limited",
        "request_timeout",
        "sealed",
        "unauthorized",
        "unavailable",
    ]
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
    def _credential(self):
        try:
            value = self._token() if callable(self._token) else self._token
            require(isinstance(value, str) and 0 < len(value) <= 16384 and all(33 <= ord(c) <= 126 for c in value))
            return value
        except Exception:
            raise ProtocolError() from None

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
            callable(token) or (isinstance(token, str)
            and 0 < len(token) <= 16384
            and all(33 <= ord(c) <= 126 for c in token))
        )
        require(
            math.isfinite(timeout)
            and timeout > 0
            and (unix_socket is None or unix_socket.startswith("/"))
        )
        self._url, self._token, self._unix = u, token, unix_socket
        self._timeout, self._context = (
            timeout,
            tls_context or ssl.create_default_context(),
        )
        self._pool_lock = threading.Condition()
        self._inflight = 0
        self._idle = []
        self._active = {}
        self._closed = threading.Event()
        self._message = allow_message_signing

    def __repr__(self):
        return "<keyloom.Client>"

    def close(self):
        """Close idle/active sockets without retaining credentials in diagnostics."""
        with self._pool_lock:
            self._closed.set()
            for conn, _ in self._idle:
                conn.close()
            self._idle.clear()
            active = list(self._active.items())
            self._pool_lock.notify_all()
        for cancel, (sockets, result) in active:
            self._abort(cancel, sockets)
            self._publish(result, (None, APIError(0, "canceled"), None))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @staticmethod
    def _abort(cancel, sockets):
        cancel.set()
        for sock in list(sockets):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    @staticmethod
    def _publish(result, value):
        # Cancellation may have already delivered the result. Never block a
        # late DNS/connect worker on a queue its caller no longer consumes.
        try:
            result.put_nowait(value)
        except queue.Full:
            pass

    def _make_connection(self, remaining):
        u = self._url
        if self._unix:
            return _UnixConnection(self._unix, remaining)
        if u.scheme == "https":
            return http.client.HTTPSConnection(
                u.hostname, u.port, timeout=remaining, context=self._context
            )
        return http.client.HTTPConnection(u.hostname, u.port, timeout=remaining)

    @staticmethod
    def _reusable(conn, idle_since):
        sock = conn.sock
        if sock is None or time.monotonic() - idle_since > 30:
            return False
        try:
            # Buffered TLS data is not necessarily visible to select(). Any data
            # on an idle HTTP connection is unexpected; never consume or retry it.
            if isinstance(sock, ssl.SSLSocket) and sock.pending():
                return False
            readable, _, exceptional = select.select([sock], [], [sock], 0)
            return not readable and not exceptional
        except (OSError, ValueError):
            return False

    def _request(self, method, path, body=None):
        deadline = time.monotonic() + self._timeout
        if self._closed.is_set():
            raise APIError(0, "canceled")
        payload = (
            None if body is None else json.dumps(body, separators=(",", ":")).encode()
        )
        require(payload is None or len(payload) <= 100000)
        cancel, sockets = threading.Event(), []
        result = queue.Queue(maxsize=1)
        with self._pool_lock:
            while self._inflight >= 8 and not self._closed.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise APIError(0, "timeout")
                self._pool_lock.wait(remaining)
            if self._closed.is_set():
                raise APIError(0, "canceled")
            if time.monotonic() >= deadline:
                raise APIError(0, "timeout")
            self._inflight += 1
            conn = None
            while self._idle:
                candidate, idle_since = self._idle.pop()
                if self._reusable(candidate, idle_since):
                    conn = candidate
                    break
                candidate.close()
            self._active[cancel] = (sockets, result)

        def exchange():
            nonlocal conn
            success = False
            phase = "connect"
            try:
                credential = self._credential()
                remaining = deadline - time.monotonic()
                if remaining <= 0 or cancel.is_set() or self._closed.is_set():
                    raise APIError(
                        0, "timeout" if not self._closed.is_set() else "canceled"
                    )
                if conn is None:
                    conn = self._make_connection(remaining)
                if conn.sock is None:
                    conn.connect()
                sockets.append(conn.sock)
                # DNS/connect may finish after cancellation; never send a late request.
                remaining = deadline - time.monotonic()
                if remaining <= 0 or cancel.is_set() or self._closed.is_set():
                    raise APIError(
                        0, "timeout" if not self._closed.is_set() else "canceled"
                    )
                conn.sock.settimeout(remaining)
                phase = "io"
                conn.request(
                    method,
                    self._url.path.rstrip("/") + "/v1" + path,
                    body=payload,
                    headers={
                        "Authorization": "Bearer " + credential,
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                )
                response = conn.getresponse()
                raw = response.read(1048577)
                require(len(raw) <= 1048576)
                if response.length is not None and response.length > 0:
                    raise http.client.IncompleteRead(raw, response.length)
                if response.status != 200:
                    code = "http_error"
                    try:
                        candidate = json.loads(raw).get("error")
                        if candidate in SERVICE_ERROR_CODES:
                            code = candidate
                    except (ValueError, AttributeError, TypeError):
                        pass
                    raise APIError(response.status, code)
                try:
                    value = json.loads(raw)
                except (ValueError, UnicodeError):
                    raise ProtocolError("invalid response JSON") from None
                require(isinstance(value, dict) and value.get("api_version") == "v1")
                success = True
                self._publish(result, (value, None, conn))
            except (APIError, ProtocolError) as exc:
                self._publish(result, (None, exc, None))
            except Exception as exc:
                code = (
                    "canceled"
                    if self._closed.is_set()
                    else "timeout"
                    if cancel.is_set() or isinstance(exc, TimeoutError)
                    else "tls_failed"
                    if isinstance(exc, ssl.SSLError)
                    else "connect_failed"
                    if phase == "connect"
                    else "transport_error"
                )
                self._publish(result, (None, APIError(0, code), None))
            finally:
                if conn and (not success or cancel.is_set() or self._closed.is_set()):
                    conn.close()
                with self._pool_lock:
                    self._active.pop(cancel, None)
                    self._inflight -= 1
                    self._pool_lock.notify()

        try:
            threading.Thread(target=exchange, daemon=True, name="keyloom-request").start()
        except Exception:
            if conn:
                conn.close()
            with self._pool_lock:
                self._active.pop(cancel, None)
                self._inflight -= 1
                self._pool_lock.notify()
            raise APIError(0, "transport_error") from None
        try:
            value, error, reusable = result.get(
                timeout=max(0, deadline - time.monotonic())
            )
            if time.monotonic() >= deadline:
                raise queue.Empty()
            if error:
                raise error
            if reusable and reusable.sock is not None:
                with self._pool_lock:
                    if (
                        not self._closed.is_set()
                        and not cancel.is_set()
                        and len(self._idle) < 8
                    ):
                        self._idle.append((reusable, time.monotonic()))
                    else:
                        reusable.close()
            return value
        except queue.Empty:
            self._abort(cancel, sockets)
            raise APIError(
                0, "canceled" if self._closed.is_set() else "timeout"
            ) from None
        except BaseException:
            self._abort(cancel, sockets)
            raise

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

    def decrypt_document(self, key, packet, expected_aad):
        check_expected_aad(key, packet, expected_aad)
        require(key["key_custody"] == "service")
        exchange = self.decapsulate(
            key["key_id"], decode64(packet["kem_ciphertext"], 1568)
        )
        return decrypt_local(key, exchange, packet, expected_aad)
