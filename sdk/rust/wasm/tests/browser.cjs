// Executes the generated web-target module in real Chromium, not a JS crypto stub.
const { chromium } = require("playwright");
const { createServer } = require("node:http");
const { readFileSync } = require("node:fs");
const { resolve, extname, sep } = require("node:path");
const { createHash } = require("node:crypto");
const assert = require("node:assert/strict");
const root = resolve(__dirname, "..");
(async () => {
  const requests = [];
  const server = createServer((req, res) => {
    requests.push({ method: req.method, url: req.url });
    const path = resolve(
      root,
      "." + new URL(req.url, "http://localhost").pathname,
    );
    if (!path.startsWith(root + sep)) {
      res.writeHead(403);
      res.end();
      return;
    }
    try {
      const body = readFileSync(path);
      res.setHeader(
        "Content-Type",
        {
          ".wasm": "application/wasm",
          ".js": "text/javascript",
          ".mjs": "text/javascript",
          ".html": "text/html",
        }[extname(path)] ?? "application/octet-stream",
      );
      res.end(body);
    } catch {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  let browser;
  try {
    browser = await chromium.launch({
      headless: true,
      ...(process.env.KEYLOOM_CHROMIUM_EXECUTABLE
        ? { executablePath: process.env.KEYLOOM_CHROMIUM_EXECUTABLE }
        : {}),
    });
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto(
      "http://127.0.0.1:" + server.address().port + "/example.html",
    );
    await page.waitForFunction(() =>
      document.querySelector("#result").textContent.startsWith("Ready."),
    );
    const doc = Buffer.from("PRIVATE-WASM-BROWSER-DOCUMENT\0\xff");
    await page.locator("#document").setInputFiles({
      name: "private.txt",
      mimeType: "application/octet-stream",
      buffer: doc,
    });
    await page.waitForFunction(() =>
      /^[a-f0-9]{128}$/.test(document.querySelector("#result").textContent),
    );
    assert.equal(
      await page.locator("#result").textContent(),
      createHash("sha512").update(doc).digest("hex"),
    );
    const fixtures = {};
    for (const name of ["digest-envelope-v1", "encryption-kdf", "local-aes-v1", "local-chacha20poly1305-v1"])
      fixtures[name] = JSON.parse(
        readFileSync(resolve(root, "../../fixtures/" + name + ".json")),
      ).cases;
    const result = await page.evaluate(async (fixtures) => {
      const wasm = await import("./pkg/keyloom_sdk.js");
      const hex = (b) =>
        Array.from(b, (v) => v.toString(16).padStart(2, "0")).join("");
      const unhex = (s) =>
        Uint8Array.from(s.match(/../g), (x) => parseInt(x, 16));
      for (const c of fixtures["digest-envelope-v1"])
        if (
          hex(
            wasm.signingInput(
              JSON.stringify(c.profile),
              c.key_id,
              unhex(c.digest_hex),
            ),
          ) !== c.signing_input_hex
        )
          throw new Error("digest vector");
      for (const c of fixtures["encryption-kdf"])
        if (
          hex(
            wasm.deriveKey(
              c.kdf,
              unhex(c.shared_secret_hex),
              unhex(c.salt_hex),
              unhex(c.info_hex),
            ),
          ) !== c.derived_key_hex
        )
          throw new Error("KDF vector");
      for (const c of fixtures["local-aes-v1"].concat(fixtures["local-chacha20poly1305-v1"])) {
        const k = JSON.stringify(c.key),
          e = JSON.stringify(c.exchange);
        if (
          hex(
            wasm.decryptLocal(
              k,
              e,
              JSON.stringify(c.packet),
              Uint8Array.from(atob(c.packet.aad), (v) => v.charCodeAt(0)),
            ),
          ) !== c.plaintext_hex
        )
          throw new Error("AES vector");
        const packet = wasm.encryptLocal(
          k,
          e,
          new TextEncoder().encode("browser private data"),
          new Uint8Array(),
        );
        if (
          new TextDecoder().decode(
            wasm.decryptLocal(k, e, packet, new Uint8Array()),
          ) !== "browser private data"
        )
          throw new Error("browser RNG/encryption");
      }
      return { digest_vectors: 2, kdf_vectors: 2, encryption_vectors: fixtures["local-aes-v1"].length + fixtures["local-chacha20poly1305-v1"].length };
    }, fixtures);
    assert.deepEqual(errors, []);
    assert.ok(
      requests.every(
        (r) =>
          r.method === "GET" &&
          !r.url.includes("PRIVATE") &&
          !r.url.includes("private.txt"),
      ),
    );
    console.log(
      JSON.stringify({
        result: "passed",
        browser: "Chromium",
        ...result,
        local_file_hash: true,
        document_upload_requests: 0,
      }),
    );
  } finally {
    if (browser) await browser.close();
    await new Promise((r) => server.close(r));
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
