import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as wasm from "../pkg/keyloom_sdk.js";
import {
  BrowserClient,
  ProtocolError,
  SERVICE_ERROR_CODES,
} from "../client.mjs";
await wasm.default({
  module_or_path: readFileSync(
    new URL("../pkg/keyloom_sdk_bg.wasm", import.meta.url),
  ),
});
const c = JSON.parse(
  readFileSync(new URL("../../../fixtures/local-aes-v1.json", import.meta.url)),
).cases[0];
const d = JSON.parse(
  readFileSync(
    new URL("../../../fixtures/digest-envelope-v1.json", import.meta.url),
  ),
).cases[0];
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
const j = JSON.stringify;
test("WASM rejects wrong byte types with real Error objects, before network", async () => {
  const client = new BrowserClient("https://example.test", {
    token: "fixture",
  });
  let sent = 0;
  client.encapsulate = () => {
    sent++;
    throw new Error("unexpected network");
  };
  client.signDigest = () => {
    sent++;
    throw new Error("unexpected network");
  };
  for (const bad of [
    new ArrayBuffer(8),
    "some text",
    null,
    new Uint16Array(8),
  ]) {
    assert.throws(
      () => wasm.hashDocument(j(key), bad),
      (e) => e instanceof Error,
    );
    assert.throws(
      () => wasm.encryptLocal(j(c.key), j(c.exchange), bad, new Uint8Array()),
      (e) => e instanceof Error,
    );
    assert.throws(
      () => wasm.encryptLocal(j(c.key), j(c.exchange), new Uint8Array(), bad),
      (e) => e instanceof Error,
    );
    assert.throws(
      () =>
        wasm.deriveKey(
          c.packet.kdf,
          bad,
          new Uint8Array(32),
          new Uint8Array(1),
        ),
      (e) => e instanceof Error,
    );
    await assert.rejects(client.signDocument(key, bad), ProtocolError);
    await assert.rejects(client.encryptDocument(c.key, bad), ProtocolError);
    await assert.rejects(
      client.encryptDocument(c.key, new Uint8Array(), bad),
      ProtocolError,
    );
  }
  assert.equal(sent, 0);
  assert.throws(
    () => wasm.validateKey("{}", "digest-only"),
    (e) => e instanceof Error,
  );
});
test("WASM max-size decryption, explicit record binding and metadata additions", async () => {
  const doc = new Uint8Array(16 * 1024 * 1024);
  doc.fill(120);
  const aad = new TextEncoder().encode("invoice:123");
  const p = wasm.encryptLocal(j(c.key), j(c.exchange), doc, aad);
  assert.deepEqual(wasm.decryptLocal(j(c.key), j(c.exchange), p, aad), doc);
  assert.throws(
    () => wasm.decryptLocal(j(c.key), j(c.exchange), p, new Uint8Array()),
    (e) => e instanceof Error,
  );
  const other = JSON.parse(
    wasm.encryptLocal(
      j(c.key),
      j(c.exchange),
      new Uint8Array(1),
      new TextEncoder().encode("invoice:456"),
    ),
  );
  const client = new BrowserClient("https://example.test", {
    token: "fixture",
  });
  let sent = 0;
  client.decapsulate = () => {
    sent++;
    throw new Error("unexpected request");
  };
  await assert.rejects(
    client.decryptDocument(c.key, other, aad),
    ProtocolError,
  );
  assert.equal(sent, 0);
  const k = structuredClone(c.key),
    ex = structuredClone(c.exchange);
  k.encryption_parameters.label = "old";
  ex.encryption_parameters.label = "new";
  const expected = Uint8Array.from(atob(c.packet.aad), (x) => x.charCodeAt(0));
  assert.doesNotThrow(() =>
    wasm.decryptLocal(j(k), j(ex), j(c.packet), expected),
  );
  ex.encryption_parameters.nonce_bytes = 16;
  assert.throws(
    () => wasm.decryptLocal(j(k), j(ex), j(c.packet), expected),
    (e) => e instanceof Error,
  );
  const codes = JSON.parse(
    readFileSync(new URL("../../../fixtures/errors-v1.json", import.meta.url)),
  ).service_codes;
  assert.deepEqual([...SERVICE_ERROR_CODES].sort(), codes);
});
