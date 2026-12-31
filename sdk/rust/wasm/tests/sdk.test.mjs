import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import * as wasm from "../pkg/keyloom_sdk.js";
import { BrowserClient, APIError, ProtocolError } from "../client.mjs";
await wasm.default({
  module_or_path: readFileSync(
    new URL("../pkg/keyloom_sdk_bg.wasm", import.meta.url),
  ),
});
const cases = (name) =>
  JSON.parse(
    readFileSync(new URL("../../../fixtures/" + name, import.meta.url)),
  ).cases;
const json = JSON.stringify;
const bytes = (hex) => Buffer.from(hex, "hex");

test("actual WASM matches digest and HKDF vectors", () => {
  for (const c of cases("digest-envelope-v1.json"))
    assert.deepEqual(
      Buffer.from(
        wasm.signingInput(json(c.profile), c.key_id, bytes(c.digest_hex)),
      ),
      bytes(c.signing_input_hex),
    );
  for (const c of cases("encryption-kdf.json"))
    assert.deepEqual(
      Buffer.from(
        wasm.deriveKey(
          c.kdf,
          bytes(c.shared_secret_hex),
          bytes(c.salt_hex),
          bytes(c.info_hex),
        ),
      ),
      bytes(c.derived_key_hex),
    );
});
test("actual WASM AEAD vectors, fresh randomness and tamper rejection", () => {
  for (const c of cases("local-aes-v1.json").concat(cases("local-chacha20poly1305-v1.json"))) {
    assert.deepEqual(
      Buffer.from(wasm.encryptionHeader(json(c.key), json(c.packet))),
      bytes(c.header_hex),
    );
    assert.deepEqual(
      Buffer.from(
        wasm.decryptLocal(
          json(c.key),
          json(c.exchange),
          json(c.packet),
          Buffer.from(c.packet.aad, "base64"),
        ),
      ),
      bytes(c.plaintext_hex),
    );
    const packet = JSON.parse(
      wasm.encryptLocal(
        json(c.key),
        json(c.exchange),
        Buffer.from("private"),
        Buffer.from("context"),
      ),
    );
    assert.notEqual(packet.salt, c.packet.salt);
    assert.deepEqual(
      Buffer.from(
        wasm.decryptLocal(
          json(c.key),
          json(c.exchange),
          json(packet),
          Buffer.from("context"),
        ),
      ),
      Buffer.from("private"),
    );
    for (const field of [
      "salt",
      "nonce",
      "aad",
      "kem_ciphertext",
      "ciphertext",
    ]) {
      const bad = structuredClone(c.packet);
      const b = Buffer.from(bad[field], "base64");
      b[0] ^= 1;
      bad[field] = b.toString("base64");
      assert.throws(() =>
        wasm.decryptLocal(
          json(c.key),
          json(c.exchange),
          json(bad),
          Buffer.from(c.packet.aad, "base64"),
        ),
      );
    }
    for (const [field, value] of [
      ["format", "v2"],
      ["profile_revision", 99],
      ["kdf", "unknown"],
      ["extra", "x"],
    ])
      assert.throws(() =>
        wasm.decryptLocal(
          json(c.key),
          json(c.exchange),
          json({ ...c.packet, [field]: value }),
          Buffer.from(c.packet.aad, "base64"),
        ),
      );
  }
  assert.throws(
    () => wasm.validateKey("secret-malformed-json", "digest-only"),
    (e) => !String(e).includes("secret"),
  );
});
test("browser adapter transmits only digests/KEM material and sanitizes failures", async () => {
  const vector = cases("local-aes-v1.json")[0],
    d = cases("digest-envelope-v1.json")[0];
  const key = {
    api_version: "v1",
    key_id: d.key_id,
    profile_id: d.profile.id,
    profile_revision: d.profile.revision,
    profile_configuration: d.profile,
    algorithm: d.profile.algorithm,
    context: d.profile.context,
    data_policy: "digest-only",
    key_custody: "service",
    digest_algorithm: d.profile.digest_algorithm,
    signature_format: "pqc-digest-envelope-v1",
  };
  const captured = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const b of req) chunks.push(b);
    const raw = Buffer.concat(chunks).toString();
    assert.ok(!raw.includes("PRIVATE-DOCUMENT"));
    const body = raw ? JSON.parse(raw) : {};
    captured.push([req.url, body]);
    res.setHeader("Content-Type", "application/json");
    let result;
    if (req.url.endsWith("/sign-digest")) {
      assert.deepEqual(Object.keys(body), ["digest"]);
      result = {
        ...key,
        signature_format: "pqc-digest-envelope-v1",
        digest: body.digest,
        signing_input: Buffer.from(
          wasm.signingInput(
            json(d.profile),
            d.key_id,
            Buffer.from(body.digest, "base64"),
          ),
        ).toString("base64"),
        signature: Buffer.alloc(4627).toString("base64"),
      };
    } else if (req.url.endsWith("/verify-digest")) {
      assert.deepEqual(Object.keys(body).sort(), ["digest", "signature"]);
      result = { ...key, valid: true };
    } else if (req.url.endsWith("/encapsulate")) {
      assert.deepEqual(body, {});
      result = vector.exchange;
    } else if (req.url.endsWith("/decapsulate")) {
      assert.deepEqual(Object.keys(body), ["ciphertext"]);
      result = vector.exchange;
    } else {
      res.statusCode = 503;
      result = { error: "sealed" };
    }
    res.end(json(result));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const c = new BrowserClient("http://127.0.0.1:" + server.address().port, {
      token: "test-token",
      allowInsecureHttp: true,
    });
    const doc = Buffer.from("PRIVATE-DOCUMENT");
    const signature = await c.signDocument(key, doc);
    assert.equal(
      signature.digest,
      createHash("sha384").update(doc).digest("base64"),
    );
    assert.equal(await c.verifyDocument(key, doc, signature), true);
    const packet = await c.encryptDocument(vector.key, doc);
    assert.deepEqual(
      Buffer.from(
        await c.decryptDocument(vector.key, packet, new Uint8Array()),
      ),
      doc,
    );
    const before = captured.length;
    assert.throws(() => c.signMessage(key.key_id, doc));
    assert.equal(captured.length, before);
    await assert.rejects(
      c.profiles(),
      (e) => e instanceof APIError && e.status === 503 && e.code === "sealed",
    );
    assert.throws(
      () => new BrowserClient("http://example.test", { token: "test" }),
    );
  } finally {
    await new Promise((r) => server.close(r));
  }
});
test("Fetch redirects, timeouts and bounded response handling", async () => {
  let targetHits = 0;
  const server = createServer((req, res) => {
    if (req.url.startsWith("/redirect/")) {
      res.writeHead(302, { Location: "/target/v1/profiles" });
      res.end();
    } else if (req.url.startsWith("/target/")) {
      targetHits++;
      res.end("{}");
    } else if (req.url.startsWith("/large/")) res.end("x".repeat(1048577));
    else if (req.url.startsWith("/reflect/")) {
      res.statusCode = 401;
      res.end(json({ error: "secret-token-value" }));
    } else {
      const t = setTimeout(() => res.end("{}"), 500);
      res.on("close", () => clearTimeout(t));
    }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const base = "http://127.0.0.1:" + server.address().port;
    for (const [path, timeoutMs] of [
      ["redirect", 1000],
      ["large", 1000],
      ["slow", 20],
      ["reflect", 1000],
    ]) {
      const c = new BrowserClient(base + "/" + path, {
        token: "secret-token-value",
        allowInsecureHttp: true,
        timeoutMs,
      });
      await assert.rejects(
        c.profiles(),
        (e) =>
          (e instanceof APIError || e instanceof ProtocolError) &&
          !e.message.includes("secret-token-value"),
      );
    }
    assert.equal(targetHits, 0);
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  }
});

test("Fetch credential provider refreshes locally and rejects invalid values", async () => {
  let token = "first-credential"; const seen = [];
  const server = createServer((req, res) => {seen.push(req.headers.authorization); res.end(JSON.stringify({api_version:"v1",profiles:[]}));});
  await new Promise(r => server.listen(0,"127.0.0.1",r));
  const client = new BrowserClient("http://127.0.0.1:" + server.address().port, {token:()=>token,allowInsecureHttp:true});
  try {
    await client.profiles(); token="second-credential"; await client.profiles();
    token="invalid\ncredential"; await assert.rejects(client.profiles(), ProtocolError);
    assert.deepEqual(seen,["Bearer first-credential","Bearer second-credential"]);
  } finally {await new Promise(r=>server.close(r));}
});
