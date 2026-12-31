/** Browser Fetch adapter. Cryptographic operations run in the Rust WASM module. */
import * as wasm from "./pkg/keyloom_sdk.js";
export { default as init } from "./pkg/keyloom_sdk.js";
export { wasm };
export const SERVICE_ERROR_CODES = [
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
];
function callWasm(name, ...args) {
  try {
    return wasm[name](...args);
  } catch {
    throw new ProtocolError();
  }
}
export class ProtocolError extends Error {
  constructor() {
    super("Invalid or unsupported Keyloom protocol data");
    this.name = "ProtocolError";
  }
}
export class APIError extends Error {
  constructor(status, code = "http_error") {
    super(`Keyloom request failed (${status}, ${code})`);
    this.name = "APIError";
    this.status = status;
    this.code = code;
  }
}
function need(value) {
  if (!value) throw new ProtocolError();
}
function id(value) {
  need(typeof value === "string" && /^[a-fA-F0-9]{32}$/.test(value));
  return value;
}
function b64(bytes) {
  need(bytes instanceof Uint8Array);
  let s = "";
  for (let i = 0; i < bytes.length; i += 8192)
    s += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(s);
}
function decode64(value, length) {
  need(typeof value === "string");
  let s;
  try {
    s = atob(value);
  } catch {
    throw new ProtocolError();
  }
  const b = Uint8Array.from(s, (c) => c.charCodeAt(0));
  need(b64(b) === value && (length === undefined || b.length === length));
  return b;
}
function profile(profileId, revision) {
  need(typeof profileId === "string");
  if (revision !== undefined)
    need(Number.isInteger(revision) && revision > 0 && revision <= 0xffffffff);
  return {
    profile_id: profileId,
    ...(revision === undefined ? {} : { profile_revision: revision }),
  };
}
export class BrowserClient {
  #base;
  #token;
  #timeout;
  #message;
  constructor(
    baseUrl,
    {
      token,
      timeoutMs = 30000,
      allowMessageSigning = false,
      allowInsecureHttp = false,
    } = {},
  ) {
    let u;
    try {
      u = new URL(baseUrl);
    } catch {
      throw new ProtocolError();
    }
    need(
      u.protocol === "https:" || (u.protocol === "http:" && allowInsecureHttp),
    );
    need(!u.username && !u.password && !u.search && !u.hash);
    need(typeof token === "function" || (typeof token === "string" && /^[\x21-\x7e]{1,16384}$/.test(token)));
    need(
      Number.isFinite(timeoutMs) && timeoutMs > 0 && timeoutMs <= 2147483647,
    );
    this.#base = u.href.replace(/\/+$/, "");
    this.#token = token;
    this.#timeout = timeoutMs;
    this.#message = allowMessageSigning;
  }
  async #request(method, path, body) {
    let token;
    try { token = typeof this.#token === "function" ? this.#token() : this.#token; }
    catch { throw new ProtocolError(); }
    need(typeof token === "string" && /^[\x21-\x7e]{1,16384}$/.test(token));
    const payload = body === undefined ? undefined : JSON.stringify(body);
    need(
      payload === undefined ||
        new TextEncoder().encode(payload).length <= 100000,
    );
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.#timeout);
    try {
      const response = await fetch(this.#base + "/v1" + path, {
        method,
        headers: {
          Authorization: "Bearer " + token,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: payload,
        signal: controller.signal,
        redirect: "error",
        credentials: "omit",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        mode: "cors",
      });
      const chunks = [];
      let size = 0;
      if (response.body) {
        const reader = response.body.getReader();
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            size += value.length;
            if (size > 1048576) {
              controller.abort();
              throw new ProtocolError();
            }
            chunks.push(value);
          }
        } finally {
          reader.releaseLock();
        }
      }
      const raw = new Uint8Array(size);
      let at = 0;
      for (const chunk of chunks) {
        raw.set(chunk, at);
        at += chunk.length;
      }
      let value;
      try {
        value = JSON.parse(
          new TextDecoder("utf-8", { fatal: true }).decode(raw),
        );
      } catch {
        if (response.status === 200) throw new ProtocolError();
      }
      if (response.status !== 200) {
        const known = SERVICE_ERROR_CODES;
        throw new APIError(
          response.status,
          known.includes(value?.error) ? value.error : "http_error",
        );
      }
      need(
        value &&
          typeof value === "object" &&
          !Array.isArray(value) &&
          value.api_version === "v1",
      );
      return value;
    } catch (e) {
      if (e instanceof APIError || e instanceof ProtocolError) throw e;
      throw new APIError(
        0,
        controller.signal.aborted ? "timeout" : "transport_error",
      );
    } finally {
      clearTimeout(timer);
    }
  }
  profiles() {
    return this.#request("GET", "/profiles");
  }
  createKey(profileId, revision) {
    return this.#request("POST", "/keys", profile(profileId, revision));
  }
  registerPublic(profileId, publicKey, revision, replaces) {
    need(publicKey.length === 1568);
    return this.#request("POST", "/keys/register-public", {
      ...profile(profileId, revision),
      public_key: b64(publicKey),
      ...(replaces === undefined ? {} : { replaces: id(replaces) }),
    });
  }
  getKey(keyId) {
    return this.#request("GET", "/keys/" + id(keyId));
  }
  rotateKey(keyId, profileId, revision) {
    return this.#request(
      "POST",
      "/keys/" + id(keyId) + "/rotate",
      profile(profileId, revision),
    );
  }
  disableKey(keyId) {
    return this.#request("POST", "/keys/" + id(keyId) + "/disable");
  }
  deleteKey(keyId) {
    return this.#request("DELETE", "/keys/" + id(keyId));
  }
  signDigest(keyId, digest) {
    need([48, 64].includes(digest.length));
    return this.#request("POST", "/keys/" + id(keyId) + "/sign-digest", {
      digest: b64(digest),
    });
  }
  verifyDigest(keyId, digest, signature) {
    need([48, 64].includes(digest.length) && signature.length === 4627);
    return this.#request("POST", "/keys/" + id(keyId) + "/verify-digest", {
      digest: b64(digest),
      signature: b64(signature),
    });
  }
  signMessage(keyId, message) {
    need(this.#message);
    return this.#request("POST", "/keys/" + id(keyId) + "/sign", {
      message: b64(message),
    });
  }
  verifyMessage(keyId, message, signature) {
    need(this.#message);
    return this.#request("POST", "/keys/" + id(keyId) + "/verify", {
      message: b64(message),
      signature: b64(signature),
    });
  }
  encapsulate(keyId) {
    return this.#request("POST", "/keys/" + id(keyId) + "/encapsulate");
  }
  decapsulate(keyId, ciphertext) {
    need(ciphertext.length === 1568);
    return this.#request("POST", "/keys/" + id(keyId) + "/decapsulate", {
      ciphertext: b64(ciphertext),
    });
  }
  async signDocument(key, document) {
    const digest = callWasm("hashDocument", JSON.stringify(key), document);
    const signature = await this.signDigest(key.key_id, digest);
    callWasm(
      "checkSignature",
      JSON.stringify(key),
      digest,
      JSON.stringify(signature),
    );
    return signature;
  }
  async verifyDocument(key, document, signature) {
    const digest = callWasm("hashDocument", JSON.stringify(key), document);
    const sig = callWasm(
      "checkSignature",
      JSON.stringify(key),
      digest,
      JSON.stringify(signature),
    );
    const result = await this.verifyDigest(key.key_id, digest, sig);
    callWasm("checkOperation", JSON.stringify(key), JSON.stringify(result));
    need(
      result.signature_format === "pqc-digest-envelope-v1" &&
        typeof result.valid === "boolean",
    );
    return result.valid;
  }
  async encryptDocument(key, document, aad = new Uint8Array()) {
    need(document instanceof Uint8Array && aad instanceof Uint8Array);
    callWasm("validateKey", JSON.stringify(key), "local-encryption");
    need(document.length <= 16 * 1024 * 1024 && aad.length <= 65535);
    const exchange = await this.encapsulate(key.key_id);
    return JSON.parse(
      callWasm(
        "encryptLocal",
        JSON.stringify(key),
        JSON.stringify(exchange),
        document,
        aad,
      ),
    );
  }
  async decryptDocument(key, packet, expectedAAD) {
    callWasm(
      "checkExpectedAAD",
      JSON.stringify(key),
      JSON.stringify(packet),
      expectedAAD,
    );
    need(key.key_custody === "service");
    const exchange = await this.decapsulate(
      key.key_id,
      decode64(packet.kem_ciphertext, 1568),
    );
    return callWasm(
      "decryptLocal",
      JSON.stringify(key),
      JSON.stringify(exchange),
      JSON.stringify(packet),
      expectedAAD,
    );
  }
}
