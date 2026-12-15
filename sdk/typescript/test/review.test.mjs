import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import {
  Client,
  APIError,
  ProtocolError,
  SERVICE_ERROR_CODES,
  encryptLocal,
  decryptLocal,
  decode64,
} from "../dist/index.js";
const fixture = (name) =>
  JSON.parse(readFileSync(new URL("../../fixtures/" + name, import.meta.url)));
test("16 MiB decrypt, required AAD and additive descriptor metadata", async () => {
  const c = fixture("local-aes-v1.json").cases[0];
  const document = Buffer.alloc(16 * 1024 * 1024, 120),
    aad = Buffer.from("invoice:123");
  const packet = encryptLocal(c.key, c.exchange, document, aad);
  assert.deepEqual(decryptLocal(c.key, c.exchange, packet, aad), document);
  assert.throws(
    () => decryptLocal(c.key, c.exchange, packet, Buffer.from("invoice:456")),
    ProtocolError,
  );
  const other = encryptLocal(
    c.key,
    c.exchange,
    Buffer.from("other record"),
    Buffer.from("invoice:456"),
  );
  const client = new Client("https://example.test", { token: "fixture" });
  let called = 0;
  client.decapsulate = () => {
    called++;
    throw new Error("unexpected request");
  };
  await assert.rejects(
    client.decryptDocument(c.key, other, aad),
    ProtocolError,
  );
  assert.equal(called, 0);
  client.close();
  const key = structuredClone(c.key),
    exchange = structuredClone(c.exchange);
  key.encryption_parameters.label = "old";
  exchange.encryption_parameters.label = "new";
  assert.deepEqual(
    decryptLocal(key, exchange, c.packet, decode64(c.packet.aad)),
    Buffer.from(c.plaintext_hex, "hex"),
  );
  exchange.encryption_parameters.key_bytes = 16;
  assert.throws(
    () => decryptLocal(key, exchange, c.packet, decode64(c.packet.aad)),
    ProtocolError,
  );
});
test("invalid timer values fail before request", () => {
  for (const timeoutMs of [Infinity, NaN, 2147483648, -1, 0])
    assert.throws(
      () => new Client("https://example.test", { token: "fixture", timeoutMs }),
      ProtocolError,
    );
});
test("shared service codes, response-read transport errors and keepalive", async () => {
  const codes = fixture("errors-v1.json").service_codes;
  assert.deepEqual([...SERVICE_ERROR_CODES].sort(), codes);
  let index = 0;
  const ports = [];
  const server = createServer((req, res) => {
    if (req.url.startsWith("/codes/")) {
      res.statusCode = 503;
      res.end(JSON.stringify({ error: codes[index++] ?? "secret_token" }));
    } else if (req.url.startsWith("/broken/")) {
      res.writeHead(200, { "Content-Length": 1000, Connection: "close" });
      res.end("{");
    } else {
      ports.push(req.socket.remotePort);
      res.end('{"api_version":"v1"}');
    }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = "http://127.0.0.1:" + server.address().port;
  const clients = [];
  try {
    const c = new Client(base + "/codes", {
      token: "fixture",
      allowInsecureHttp: true,
    });
    clients.push(c);
    for (const expected of [...codes, "http_error"])
      await assert.rejects(
        c.profiles(),
        (e) => e instanceof APIError && e.code === expected,
      );
    const broken = new Client(base + "/broken", {
      token: "fixture",
      allowInsecureHttp: true,
    });
    clients.push(broken);
    await assert.rejects(
      broken.profiles(),
      (e) =>
        e instanceof APIError && e.status === 0 && e.code === "transport_error",
    );
    const pooled = new Client(base, {
      token: "fixture",
      allowInsecureHttp: true,
    });
    clients.push(pooled);
    await pooled.profiles();
    await pooled.profiles();
    assert.equal(ports[0], ports[1]);
  } finally {
    clients.forEach((c) => c.close());
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  }
});

test("overall request deadline reports timeout, including after headers", async () => {
  for (const partialResponse of [false, true]) {
    let requests = 0;
    const server = createServer((req, res) => {
      requests++;
      if (partialResponse) {
        res.writeHead(200, { "Content-Length": 1000 });
        res.write('{"api_version":');
      }
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const client = new Client("http://127.0.0.1:" + server.address().port, {
      token: "fixture",
      allowInsecureHttp: true,
      timeoutMs: 200,
    });
    try {
      await assert.rejects(
        client.createKey("document-signing-private"),
        (error) =>
          error instanceof APIError &&
          error.status === 0 &&
          error.code === "timeout",
      );
      assert.equal(requests, 1, "mutations must not be retried");
    } finally {
      client.close();
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  }
});

test("close cancels active and queued mutations without sending queued requests", async () => {
  let requests = 0;
  let client;
  const server = createServer((req, res) => {
    requests++;
    if (requests === 8) client.close();
    if (requests > 8) res.end('{"api_version":"v1"}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  client = new Client("http://127.0.0.1:" + server.address().port, {
    token: "fixture",
    allowInsecureHttp: true,
    timeoutMs: 3000,
  });
  try {
    const results = await Promise.allSettled(
      Array.from({ length: 12 }, () => client.createKey("test")),
    );
    for (const result of results) {
      assert.equal(result.status, "rejected");
      assert.ok(result.reason instanceof APIError);
      assert.equal(result.reason.code, "canceled");
    }
    assert.equal(requests, 8, "queued mutations must never reach the server");
    client.close();
    await assert.rejects(client.createKey("test"), (e) => e.code === "canceled");
  } finally {
    client.close();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});
