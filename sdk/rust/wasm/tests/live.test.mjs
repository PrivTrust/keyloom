// Actual generated Rust WASM plus the public Fetch adapter, against a live service.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import init from "../pkg/keyloom_sdk.js";
import { BrowserClient, APIError } from "../client.mjs";
await init({
  module_or_path: readFileSync(new URL("../pkg/keyloom_sdk_bg.wasm", import.meta.url)),
});
const decode64 = (value) => Buffer.from(value, "base64");
test(
  "live service and cross-language packets",
  { skip: !process.env.KEYLOOM_TEST_CONFIG },
  async () => {
    const cfg = JSON.parse(readFileSync(process.env.KEYLOOM_TEST_CONFIG));
    const c = new BrowserClient(cfg.wasm_url, {
      token: () => readFileSync(cfg.token_file, "utf8").trim(),
      allowInsecureHttp: true,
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
      for (const name of ["chacha", "chacha512"]) {
        result["packet" + name] = await c.encryptDocument(
          cfg["enc" + name], doc, Buffer.from("customer=private"),
        );
      }
      writeFileSync(cfg.output + "/wasm.json", JSON.stringify(result));
      assert.equal((await c.profiles()).api_version, "v1");
      const registered = await c.registerPublic(
        "customer-encryption-chacha20-poly1305-sha512",
        decode64(cfg.public_keys[5]),
        1,
      );
      const exchange = await c.encapsulate(registered.key_id);
      assert.equal(decode64(exchange.shared_secret).length, 32);
      await assert.rejects(
        c.decapsulate(registered.key_id, decode64(exchange.ciphertext)),
        (e) => e instanceof APIError && e.status === 403,
      );
      const raw = new BrowserClient(cfg.wasm_url, {
        token: () => readFileSync(cfg.token_file, "utf8").trim(),
        allowInsecureHttp: true,
        allowMessageSigning: true,
      });
      const mk = await raw.createKey("document-signing", 2);
      const message = Buffer.from(
        JSON.stringify({
          purpose: mk.context,
          payload: { fixture: "wasm" },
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
        for (const name of ["chacha", "chacha512"]) {
          assert.deepEqual(
            Buffer.from(await c.decryptDocument(
              cfg["enc" + name], result["packet" + name], Buffer.from("customer=private"),
            )), doc,
          );
        }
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
            Buffer.from(await c.decryptDocument(
              cfg["enc" + n],
              result["packet" + n],
              Buffer.from("customer=private"),
            )),
            doc,
          );
        }
      }
    }
  },
);
