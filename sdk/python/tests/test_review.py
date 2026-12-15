"""Regression coverage for PR #1 review findings."""

import copy
import json
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from keyloom import (
    Client,
    APIError,
    ProtocolError,
    decrypt_local,
    encrypt_local,
    decode64,
)
from keyloom.client import SERVICE_ERROR_CODES

F = Path(__file__).resolve().parents[2] / "fixtures"


class ReviewTests(unittest.TestCase):
    def test_full_size_aad_and_additive_metadata(self):
        c = json.loads((F / "local-aes-v1.json").read_text())["cases"][0]
        key, exchange = c["key"], c["exchange"]
        document = b"x" * (16 * 1024 * 1024)
        packet = encrypt_local(key, exchange, document, b"invoice:123")
        self.assertEqual(decrypt_local(key, exchange, packet, b"invoice:123"), document)
        with self.assertRaises(ProtocolError):
            decrypt_local(key, exchange, packet, b"invoice:456")
        # A different complete, authenticated record must also be rejected.
        other = encrypt_local(key, exchange, b"other record", b"invoice:456")
        with self.assertRaises(ProtocolError):
            decrypt_local(key, exchange, other, b"invoice:123")
        client = Client("https://example.test", token="fixture")
        called = []
        client.decapsulate = lambda *a: called.append(a)
        with self.assertRaises(ProtocolError):
            client.decrypt_document(key, other, b"invoice:123")
        self.assertEqual(called, [])
        client.close()
        old = copy.deepcopy(key)
        new = copy.deepcopy(exchange)
        old["encryption_parameters"]["label"] = "old"
        new["encryption_parameters"]["label"] = "new"
        self.assertEqual(
            decrypt_local(old, new, c["packet"], decode64(c["packet"]["aad"])),
            bytes.fromhex(c["plaintext_hex"]),
        )
        new["encryption_parameters"]["nonce_bytes"] = 16
        with self.assertRaises(ProtocolError):
            decrypt_local(old, new, c["packet"], decode64(c["packet"]["aad"]))

    def test_shared_error_codes(self):
        codes = json.loads((F / "errors-v1.json").read_text())["service_codes"]
        self.assertEqual(sorted(SERVICE_ERROR_CODES), codes)

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                code = codes.pop(0) if codes else "secret_token"
                data = json.dumps({"error": code}).encode()
                self.send_response(503)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with Client(
                f"http://127.0.0.1:{server.server_port}",
                token="fixture",
                allow_insecure_http=True,
            ) as c:
                for expected in sorted(SERVICE_ERROR_CODES) + ["http_error"]:
                    with self.assertRaises(APIError) as error:
                        c.profiles()
                    self.assertEqual(error.exception.code, expected)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_body_and_header_deadlines(self):
        for phase in ("headers", "body"):

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):
                    try:
                        data = b'{"api_version":"v1"}'
                        header = (
                            b"HTTP/1.1 200 OK\r\nContent-Length: "
                            + str(len(data)).encode()
                            + b"\r\n\r\n"
                        )
                        if phase == "headers":
                            for b in header:
                                self.connection.sendall(bytes([b]))
                                time.sleep(0.025)
                            self.connection.sendall(data)
                        else:
                            self.connection.sendall(header)
                            for b in data:
                                self.connection.sendall(bytes([b]))
                                time.sleep(0.025)
                    except OSError:
                        pass

                def log_message(self, *a):
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with Client(
                    f"http://127.0.0.1:{server.server_port}",
                    token="fixture",
                    allow_insecure_http=True,
                    timeout=0.12,
                ) as c:
                    started = time.monotonic()
                    with self.assertRaises(APIError) as error:
                        c.profiles()
                    self.assertEqual(error.exception.code, "timeout")
                    self.assertLess(time.monotonic() - started, 0.5)
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_delayed_connect_cannot_send_after_deadline(self):
        release = threading.Event()
        finished = threading.Event()
        sent = []

        class Connection:
            sock = None

            def connect(self):
                release.wait(2)
                self.sock = socket.socket()

            def request(self, *a, **k):
                sent.append(True)

            def close(self):
                if self.sock:
                    self.sock.close()
                finished.set()

        with Client("https://example.test", token="fixture", timeout=0.05) as client:
            client._make_connection = lambda timeout: Connection()
            with self.assertRaises(APIError) as error:
                client.profiles()
            self.assertEqual(error.exception.code, "timeout")
            release.set()
            self.assertTrue(finished.wait(1))
            self.assertEqual(sent, [])

    def test_keepalive_and_transport_category(self):
        ports = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                ports.append(self.client_address[1])
                b = b'{"api_version":"v1"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def log_message(self, *a):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with Client(
                f"http://127.0.0.1:{server.server_port}",
                token="fixture",
                allow_insecure_http=True,
            ) as c:
                c.profiles()
                c.profiles()
            self.assertEqual(ports[0], ports[1])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
        with Client(
            "http://localhost",
            token="fixture",
            unix_socket="/tmp/keyloom-no-such-review-socket",
        ) as c:
            with self.assertRaises(APIError) as error:
                c.profiles()
            self.assertEqual(error.exception.code, "connect_failed")
