import base64, copy, hashlib, json, os, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from keyloom import (
    Client,
    APIError,
    ProtocolError,
    signing_input,
    derive_key,
    decrypt_local,
    encrypt_local,
    decode64,
)
from keyloom.crypto import encryption_header

F = Path(__file__).resolve().parents[2] / "fixtures"


class SDKTests(unittest.TestCase):
    def test_rotating_credential_provider_is_read_per_request_and_fails_closed(self):
        values = ["first-credential"]
        seen = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers["Authorization"])
                body = b'{"api_version":"v1","profiles":[]}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args): pass
        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        client = Client("http://127.0.0.1:" + str(server.server_port), token=lambda: values[0], allow_insecure_http=True)
        try:
            client.profiles()
            values[0] = "second-credential"
            client.profiles()
            values[0] = "invalid\ncredential"
            with self.assertRaises(ProtocolError): client.profiles()
            self.assertEqual(seen, ["Bearer first-credential", "Bearer second-credential"])
        finally:
            client.close()
            server.shutdown()
            server.server_close()
            thread.join()

    def test_digest_vectors(self):
        for c in json.loads((F / "digest-envelope-v1.json").read_text())["cases"]:
            self.assertEqual(
                signing_input(
                    c["profile"], c["key_id"], bytes.fromhex(c["digest_hex"])
                ).hex(),
                c["signing_input_hex"],
            )

    def test_kdf_vectors(self):
        for c in json.loads((F / "encryption-kdf.json").read_text())["cases"]:
            self.assertEqual(
                derive_key(
                    c["kdf"],
                    bytes.fromhex(c["shared_secret_hex"]),
                    bytes.fromhex(c["salt_hex"]),
                    bytes.fromhex(c["info_hex"]),
                ).hex(),
                c["derived_key_hex"],
            )

    def test_encryption_vectors_and_tampering(self):
        for c in sum((json.loads((F / name).read_text())["cases"] for name in ("local-aes-v1.json", "local-chacha20poly1305-v1.json")), []):
            key, exchange, packet = c["key"], c["exchange"], c["packet"]
            self.assertEqual(encryption_header(key, packet).hex(), c["header_hex"])
            self.assertEqual(
                decrypt_local(key, exchange, packet, decode64(packet["aad"])).hex(),
                c["plaintext_hex"],
            )
            generated = encrypt_local(key, exchange, b"private", b"context")
            self.assertEqual(
                decrypt_local(key, exchange, generated, b"context"), b"private"
            )
            self.assertNotEqual(generated["salt"], packet["salt"])
            empty = encrypt_local(key, exchange, b"", b"")
            self.assertEqual(len(decode64(empty["ciphertext"])), 16)
            self.assertEqual(decrypt_local(key, exchange, empty, b""), b"")
            for field in ("salt", "nonce", "aad", "kem_ciphertext", "ciphertext"):
                bad = copy.deepcopy(packet)
                b = bytearray(decode64(bad[field]))
                b[0] ^= 1
                bad[field] = base64.b64encode(b).decode()
                with self.subTest(field=field), self.assertRaises(ProtocolError):
                    decrypt_local(key, exchange, bad, decode64(packet["aad"]))
            for field, value in [
                ("kdf", "hkdf-unknown"),
                ("profile_revision", 99),
                ("key_id", "f" * 32),
                ("format", "v2"),
                ("format", "keyloom-local-aes-v1" if packet["format"] != "keyloom-local-aes-v1" else "keyloom-local-chacha20poly1305-v1"),
                ("extra", "x"),
            ]:
                bad = copy.deepcopy(packet)
                bad[field] = value
                with self.assertRaises(ProtocolError):
                    decrypt_local(key, exchange, bad, decode64(packet["aad"]))

    def test_fail_closed_and_no_message_default(self):
        with self.assertRaises(ProtocolError):
            Client("http://localhost", token="test")
        c = Client("https://example.test", token="test")
        self.assertNotIn("test", repr(c))
        with self.assertRaises(ProtocolError):
            c.sign_message("0" * 32, b"document")
        with self.assertRaises(ProtocolError):
            c.get_key("../system/unseal")
        for value in ("AA", "AB==", "a===", "@@=="):
            with self.assertRaises(ProtocolError):
                decode64(value)

    def test_no_redirect_or_error_reflection(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                status = 302 if len(seen) == 1 else 503
                self.send_response(status)
                self.send_header("Location", "http://127.0.0.1:1/leak")
                self.end_headers()
                self.wfile.write(
                    json.dumps({"error": "secret-token-and-document"}).encode()
                )

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            c = Client(
                f"http://127.0.0.1:{server.server_port}",
                token="secret-token",
                allow_insecure_http=True,
            )
            for status in (302, 503):
                with self.assertRaises(APIError) as e:
                    c.profiles()
                self.assertEqual(e.exception.status, status)
                self.assertNotIn("secret", str(e.exception))
            self.assertEqual(seen, ["/v1/profiles", "/v1/profiles"])
        finally:
            server.shutdown()
            server.server_close()
            t.join()

    @unittest.skipUnless(
        os.environ.get("KEYLOOM_TEST_CONFIG"), "live service fixture not requested"
    )
    def test_live(self):
        cfg = json.loads(Path(os.environ["KEYLOOM_TEST_CONFIG"]).read_text())
        c = Client("http://localhost", token=lambda: Path(cfg["token_file"]).read_text().strip(), unix_socket=cfg["socket"])
        doc = decode64(cfg["document"])
        out = Path(cfg["output"])
        if os.environ.get("KEYLOOM_TEST_PHASE") == "sealed":
            with self.assertRaises(APIError) as error:
                c.profiles()
            self.assertEqual(
                (error.exception.status, error.exception.code), (503, "sealed")
            )
            return
        if os.environ.get("KEYLOOM_TEST_PHASE") == "produce":
            result = {}
            for n in ("384", "512"):
                result["signature" + n] = c.sign_document(cfg["sign" + n], doc)
                result["packet" + n] = c.encrypt_document(
                    cfg["enc" + n], doc, b"customer=private"
                )
            result["packetchacha"] = c.encrypt_document(cfg["encchacha"], doc, b"customer=private")
            result["packetchacha512"] = c.encrypt_document(cfg["encchacha512"], doc, b"customer=private")
            (out / "python.json").write_text(json.dumps(result))
            discovery = c.profiles()
            self.assertEqual(discovery["api_version"], "v1")
            for field in ("enc384", "enc512", "encchacha", "encchacha512"):
                profile = cfg[field]
                entry = next(e for e in discovery["catalog"] if e["profile"]["id"] == profile["profile_id"] and e["profile"]["revision"] == profile["profile_revision"])
                self.assertEqual(entry["usage_guidance"]["profile_id"], profile["profile_id"])
                self.assertTrue(entry["usage_guidance"]["recommended_uses"])
                self.assertNotIn("usage_guidance", profile["profile_configuration"])
            registered = c.register_public(
                "customer-encryption-chacha20-poly1305-sha512", decode64(cfg["public_keys"][0]), 1
            )
            exchange = c.encapsulate(registered["key_id"])
            self.assertEqual(len(decode64(exchange["shared_secret"])), 32)
            with self.assertRaises(APIError) as error:
                c.decapsulate(registered["key_id"], decode64(exchange["ciphertext"]))
            self.assertEqual(error.exception.status, 403)
            raw = Client(
                "http://localhost",
                token=lambda: Path(cfg["token_file"]).read_text().strip(),
                unix_socket=cfg["socket"],
                allow_message_signing=True,
            )
            message_key = raw.create_key("document-signing", 2)
            message = json.dumps(
                dict(purpose=message_key["context"], payload=dict(fixture="python"))
            ).encode()
            message_signature = raw.sign_message(message_key["key_id"], message)
            self.assertTrue(
                raw.verify_message(
                    message_key["key_id"],
                    message,
                    decode64(message_signature["signature"]),
                )["valid"]
            )
            temp = c.create_key("encryption-aes-sha384", 1)
            rot = c.rotate_key(temp["key_id"], "encryption-aes-sha512", 1)
            c.disable_key(temp["key_id"])
            c.delete_key(temp["key_id"])
            self.assertEqual(c.get_key(rot["key_id"])["profile_revision"], 1)
        else:
            for p in out.glob("*.json"):
                result = json.loads(p.read_text())
                self.assertEqual(c.decrypt_document(cfg["encchacha512"], result["packetchacha512"], b"customer=private"), doc)
                self.assertEqual(c.decrypt_document(cfg["encchacha"], result["packetchacha"], b"customer=private"), doc)
                for n in ("384", "512"):
                    self.assertTrue(
                        c.verify_document(cfg["sign" + n], doc, result["signature" + n])
                    )
                    self.assertEqual(
                        c.decrypt_document(
                            cfg["enc" + n], result["packet" + n], b"customer=private"
                        ),
                        doc,
                    )


if __name__ == "__main__":
    unittest.main()
