import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { createServer } from "node:http";
import {
  Client,
  APIError,
  ProtocolError,
  signingInput,
  deriveKey,
  encryptionHeader,
  encryptLocal,
  decryptLocal,
  decode64,
} from "../dist/index.js";
const fixture = (name) =>
  JSON.parse(readFileSync(new URL("../../fixtures/" + name, import.meta.url)))
    .cases;

test("frozen digest vectors", () => {
  for (const c of fixture("digest-envelope-v1.json"))
    assert.equal(
      signingInput(
        c.profile,
        c.key_id,
        Buffer.from(c.digest_hex, "hex"),
      ).toString("hex"),
      c.signing_input_hex,
    );
});
test("independent HKDF vectors", () => {
  for (const c of fixture("encryption-kdf.json"))
    assert.equal(
      deriveKey(
        c.kdf,
        Buffer.from(c.shared_secret_hex, "hex"),
        Buffer.from(c.salt_hex, "hex"),
        Buffer.from(c.info_hex, "hex"),
      ).toString("hex"),
      c.derived_key_hex,
    );
});
test("local encryption vectors and tamper rejection", () => {
  for (const c of fixture("local-aes-v1.json").concat(fixture("local-chacha20poly1305-v1.json"))) {
    assert.equal(
      encryptionHeader(c.key, c.packet).toString("hex"),
      c.header_hex,
    );
    assert.equal(
      decryptLocal(
        c.key,
        c.exchange,
        c.packet,
        decode64(c.packet.aad),
      ).toString("hex"),
      c.plaintext_hex,
    );
    const packet = encryptLocal(
      c.key,
      c.exchange,
      Buffer.from("private"),
      Buffer.from("context"),
    );
    assert.equal(
      decryptLocal(
        c.key,
        c.exchange,
        packet,
        Buffer.from("context"),
      ).toString(),
      "private",
    );
    assert.notEqual(packet.salt, c.packet.salt);
    const empty = encryptLocal(c.key, c.exchange, Buffer.alloc(0));
    assert.equal(decode64(empty.ciphertext).length, 16);
    assert.equal(decryptLocal(c.key, c.exchange, empty, Buffer.alloc(0)).length, 0);
    for (const field of [
      "salt",
      "nonce",
      "aad",
      "kem_ciphertext",
      "ciphertext",
    ]) {
      const bad = structuredClone(c.packet);
      const b = decode64(bad[field]);
      b[0] ^= 1;
      bad[field] = b.toString("base64");
      assert.throws(() =>
        decryptLocal(c.key, c.exchange, bad, decode64(c.packet.aad)),
      );
    }
    for (const [field, value] of [
      ["kdf", "unknown"],
      ["profile_revision", 99],
      ["key_id", "f".repeat(32)],
      ["format", "v2"],
      ["format", c.packet.format === "keyloom-local-aes-v1" ? "keyloom-local-chacha20poly1305-v1" : "keyloom-local-aes-v1"],
      ["extra", "x"],
    ])
      assert.throws(() =>
        decryptLocal(
          c.key,
          c.exchange,
          { ...c.packet, [field]: value },
          decode64(c.packet.aad),
        ),
      );
  }
});
test("fail-closed constructors and raw message opt-in", () => {
  assert.throws(() => new Client("http://localhost", { token: "test" }));
  const c = new Client("https://example.test", { token: "secret-token" });
  assert.throws(() => c.signMessage("0".repeat(32), Buffer.from("document")));
  assert.throws(() => c.getKey("../system/unseal"));
  for (const value of ["AA", "AB==", "a===", "@@=="])
    assert.throws(() => decode64(value));
});
test("no redirect and sanitized errors", async () => {
  let calls = 0;
  const server = createServer((req, res) => {
    calls++;
    res.writeHead(calls === 1 ? 302 : 503, {
      Location: "http://127.0.0.1:1/leak",
    });
    res.end(JSON.stringify({ error: "secret-token-and-document" }));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const c = new Client("http://127.0.0.1:" + server.address().port, {
      token: "secret-token",
      allowInsecureHttp: true,
    });
    for (const status of [302, 503])
      await assert.rejects(
        c.profiles(),
        (e) =>
          e instanceof APIError &&
          e.status === status &&
          !e.message.includes("secret"),
      );
    assert.equal(calls, 2);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
test(
  "live service and cross-language packets",
  { skip: !process.env.KEYLOOM_TEST_CONFIG },
  async () => {
    const cfg = JSON.parse(readFileSync(process.env.KEYLOOM_TEST_CONFIG));
    const c = new Client("http://localhost", {
      token: () => readFileSync(cfg.token_file, "utf8").trim(),
      unixSocket: cfg.socket,
    });
    const doc = decode64(cfg.document);
    if (process.env.KEYLOOM_TEST_PHASE === "sealed") {
      await assert.rejects(
        c.profiles(),
        (e) => e instanceof APIError && e.status === 503 && e.code === "sealed",
      );
      return;
    }
    if (process.env.KEYLOOM_TEST_PHASE === "produce") {
      const result = {};
      for (const n of ["384", "512"]) {
        result["signature" + n] = await c.signDocument(cfg["sign" + n], doc);
        result["packet" + n] = await c.encryptDocument(
          cfg["enc" + n],
          doc,
          Buffer.from("customer=private"),
        );
      }
      result.packetchacha = await c.encryptDocument(cfg.encchacha, doc, Buffer.from("customer=private"));
      result.packetchacha512 = await c.encryptDocument(cfg.encchacha512, doc, Buffer.from("customer=private"));
      writeFileSync(cfg.output + "/typescript.json", JSON.stringify(result));
      assert.equal((await c.profiles()).api_version, "v1");
      const registered = await c.registerPublic(
        "customer-encryption-chacha20-poly1305-sha512",
        decode64(cfg.public_keys[1]),
        1,
      );
      const exchange = await c.encapsulate(registered.key_id);
      assert.equal(decode64(exchange.shared_secret).length, 32);
      await assert.rejects(
        c.decapsulate(registered.key_id, decode64(exchange.ciphertext)),
        (e) => e instanceof APIError && e.status === 403,
      );
      const raw = new Client("http://localhost", {
        token: () => readFileSync(cfg.token_file, "utf8").trim(),
        unixSocket: cfg.socket,
        allowMessageSigning: true,
      });
      const mk = await raw.createKey("document-signing", 2);
      const message = Buffer.from(
        JSON.stringify({
          purpose: mk.context,
          payload: { fixture: "typescript" },
        }),
      );
      const ms = await raw.signMessage(mk.key_id, message);
      assert.equal(
        (await raw.verifyMessage(mk.key_id, message, decode64(ms.signature)))
          .valid,
        true,
      );
      const temp = await c.createKey("encryption-aes-sha384", 1);
      const rot = await c.rotateKey(temp.key_id, "encryption-aes-sha512", 1);
      await c.disableKey(temp.key_id);
      await c.deleteKey(temp.key_id);
      assert.equal((await c.getKey(rot.key_id)).profile_revision, 1);
    } else {
      for (const name of readdirSync(cfg.output)) {
        if (!name.endsWith(".json")) continue;
        const result = JSON.parse(readFileSync(cfg.output + "/" + name));
        assert.deepEqual(await c.decryptDocument(cfg.encchacha512, result.packetchacha512, Buffer.from("customer=private")), doc);
        assert.deepEqual(await c.decryptDocument(cfg.encchacha, result.packetchacha, Buffer.from("customer=private")), doc);
        for (const n of ["384", "512"]) {
          assert.equal(
            await c.verifyDocument(
              cfg["sign" + n],
              doc,
              result["signature" + n],
            ),
            true,
          );
          assert.deepEqual(
            await c.decryptDocument(
              cfg["enc" + n],
              result["packet" + n],
              Buffer.from("customer=private"),
            ),
            doc,
          );
        }
      }
    }
  },
);

test("credential provider rotates without rebuilding the client and rejects invalid values", async () => {
  let token = "first-credential";
  const seen = [];
  const server = createServer((req, res) => {
    seen.push(req.headers.authorization);
    res.end(JSON.stringify({ api_version: "v1", profiles: [] }));
  });
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  const client = new Client("http://127.0.0.1:" + server.address().port, { token: () => token, allowInsecureHttp: true });
  try {
    await client.profiles(); token = "second-credential"; await client.profiles();
    token = "invalid\ncredential";
    assert.throws(() => client.profiles(), ProtocolError);
    assert.deepEqual(seen, ["Bearer first-credential", "Bearer second-credential"]);
  } finally {client.close(); await new Promise(r => server.close(r));}
});
