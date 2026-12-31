import * as http from "node:http";
import * as https from "node:https";
import {
  createHash,
  createHmac,
  randomBytes,
  createCipheriv,
  createDecipheriv,
} from "node:crypto";
import { isDeepStrictEqual } from "node:util";

export interface Profile {
  id: string;
  revision: number;
  algorithm: string;
  context: string;
  data_policy?: string;
  key_custody?: string;
  digest_algorithm?: string;
  encryption_suite?: { kdf: string; cipher: string };
  [key: string]: unknown;
}
export interface Response {
  api_version: string;
  [key: string]: unknown;
}
export interface Key extends Response {
  key_id: string;
  profile_id: string;
  profile_revision: number;
  profile_configuration: Profile;
  algorithm: string;
  context: string;
  data_policy: string;
  key_custody: string;
  digest_algorithm?: string;
  signature_format?: string;
  encryption_parameters?: EncryptionParameters | null;
}
export interface EncryptionParameters {
  kem: string;
  kdf: string;
  cipher: string;
  key_bytes: number;
  hkdf_salt_bytes: number;
  nonce_bytes: number;
  tag_bytes: number;
  execution: string;
  fresh_key_per_object_required: boolean;
  protocol_context_binding_required: boolean;
}
export interface Exchange extends Response {
  key_id: string;
  profile_id: string;
  profile_revision: number;
  profile_configuration: Profile;
  encryption_parameters: EncryptionParameters;
  ciphertext?: string;
  shared_secret: string;
}
export interface Signature extends Response {
  key_id: string;
  profile_id: string;
  profile_revision: number;
  profile_configuration: Profile;
  algorithm: string;
  signature_format: string;
  digest_algorithm: string;
  digest: string;
  signing_input: string;
  signature: string;
}
export interface LocalPacket {
  format: string;
  key_id: string;
  profile_id: string;
  profile_revision: number;
  kdf: string;
  kem_ciphertext: string;
  salt: string;
  nonce: string;
  aad: string;
  ciphertext: string;
}
export const SERVICE_ERROR_CODES: readonly string[] = [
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
export class ProtocolError extends Error {
  constructor() {
    super("Invalid or unsupported protocol data");
    this.name = "ProtocolError";
  }
}
export class APIError extends Error {
  constructor(
    public readonly status: number,
    public readonly code = "http_error",
  ) {
    super(`Keyloom request failed (${status}, ${code})`);
    this.name = "APIError";
  }
}
function need(condition: unknown): asserts condition {
  if (!condition) throw new ProtocolError();
}
function id(value: string): string {
  need(typeof value === "string" && /^[a-fA-F0-9]{32}$/.test(value));
  return value;
}
function rev(value: number): Buffer {
  need(Number.isInteger(value) && value >= 1 && value <= 0xffffffff);
  const b = Buffer.alloc(4);
  b.writeUInt32BE(value);
  return b;
}
function lp(value: string | Uint8Array): Buffer {
  const b = Buffer.from(value);
  need(b.length <= 65535);
  const size = Buffer.alloc(2);
  size.writeUInt16BE(b.length);
  return Buffer.concat([size, b]);
}
export function decode64(value: string, length?: number): Buffer {
  need(typeof value === "string");
  const b = Buffer.from(value, "base64");
  need(
    b.toString("base64") === value &&
      (length === undefined || b.length === length),
  );
  return b;
}
const PARAMETER_FIELDS = [
  "kem",
  "kdf",
  "cipher",
  "key_bytes",
  "hkdf_salt_bytes",
  "nonce_bytes",
  "tag_bytes",
  "execution",
  "fresh_key_per_object_required",
  "protocol_context_binding_required",
] as const;
function parametersMatch(
  left: EncryptionParameters | null | undefined,
  right: EncryptionParameters | null | undefined,
): boolean {
  return (
    !!left &&
    !!right &&
    PARAMETER_FIELDS.every(
      (k) =>
        Object.hasOwn(left, k) &&
        Object.hasOwn(right, k) &&
        isDeepStrictEqual(left[k], right[k]),
    )
  );
}
export function checkExpectedAAD(
  key: Key,
  packet: LocalPacket,
  expectedAAD: Uint8Array,
): void {
  need(expectedAAD instanceof Uint8Array && expectedAAD.length <= 65535);
  encryptionHeader(key, packet);
  need(decode64(packet.aad).equals(Buffer.from(expectedAAD)));
}
export function validateKey(key: Key, policy: string): Profile {
  need(key && key.api_version === "v1" && key.data_policy === policy);
  id(key.key_id);
  const p = key.profile_configuration;
  need(
    p &&
      typeof p.id === "string" &&
      /^[A-Za-z0-9_-]{1,64}$/.test(p.id) &&
      p.id === key.profile_id &&
      p.revision === key.profile_revision,
  );
  rev(p.revision);
  need(
    p.algorithm === key.algorithm &&
      p.context === key.context &&
      typeof p.context === "string" &&
      Buffer.byteLength(p.context) <= 255,
  );
  need(
    p.data_policy === policy &&
      p.key_custody === key.key_custody &&
      ["service", "customer"].includes(key.key_custody),
  );
  if (policy === "digest-only") {
    need(
      p.algorithm === "ml-dsa-87" &&
        key.signature_format === "pqc-digest-envelope-v1",
    );
    need(
      ["sha-384", "sha-512"].includes(p.digest_algorithm!) &&
        p.digest_algorithm === key.digest_algorithm,
    );
  } else if (policy === "local-encryption") {
    need(
      p.algorithm === "ml-kem-1024" &&
        p.encryption_suite &&
        ["hkdf-sha384", "hkdf-sha512"].includes(p.encryption_suite.kdf) &&
        ["aes-256-gcm", "chacha20-poly1305"].includes(p.encryption_suite.cipher),
    );
    need(
      parametersMatch(key.encryption_parameters, {
        kem: "ml-kem-1024",
        kdf: p.encryption_suite.kdf,
        cipher: p.encryption_suite.cipher,
        key_bytes: 32,
        hkdf_salt_bytes: 32,
        nonce_bytes: 12,
        tag_bytes: 16,
        execution: "customer-side",
        fresh_key_per_object_required: true,
        protocol_context_binding_required: true,
      }),
    );
  } else {
    throw new ProtocolError();
  }
  return p;
}
export function signingInput(
  p: Profile,
  identifier: string,
  digest: Uint8Array,
): Buffer {
  need(p.algorithm === "ml-dsa-87" && p.data_policy === "digest-only");
  need(
    ["sha-384", "sha-512"].includes(p.digest_algorithm!) &&
      digest.length === (p.digest_algorithm === "sha-384" ? 48 : 64),
  );
  return Buffer.concat([
    Buffer.from("PQC-DIGEST-SIGNATURE\0\x01"),
    lp("v1"),
    lp("ml-dsa-87"),
    lp(p.id),
    rev(p.revision),
    lp(id(identifier)),
    lp(p.context),
    lp(p.digest_algorithm!),
    lp(digest),
  ]);
}
export function hashDocument(key: Key, data: Uint8Array): Buffer {
  const p = validateKey(key, "digest-only");
  return createHash(p.digest_algorithm!.replace("-", "")).update(data).digest();
}
function matchOperation(key: Key, response: Response): void {
  need(
    [
      "api_version",
      "key_id",
      "profile_id",
      "profile_revision",
      "profile_configuration",
    ].every((k) => isDeepStrictEqual(key[k], response[k])),
  );
}
export function checkSignature(
  key: Key,
  digest: Uint8Array,
  signature: Signature,
): Buffer {
  const p = validateKey(key, "digest-only");
  matchOperation(key, signature);
  need(
    signature.signature_format === "pqc-digest-envelope-v1" &&
      signature.algorithm === "ml-dsa-87" &&
      signature.digest_algorithm === p.digest_algorithm,
  );
  need(
    decode64(signature.digest).equals(Buffer.from(digest)) &&
      decode64(signature.signing_input).equals(
        signingInput(p, key.key_id, digest),
      ),
  );
  return decode64(signature.signature, 4627);
}
export function deriveKey(
  kdf: string,
  secret: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
): Buffer {
  need(
    ["hkdf-sha384", "hkdf-sha512"].includes(kdf) &&
      secret.length === 32 &&
      salt.length === 32 &&
      info.length > 0,
  );
  const hash = kdf.replace("hkdf-", "");
  // Node/OpenSSL HKDF limits info to 1024 bytes; this RFC 5869 single-block
  // expansion supports our full bound transcript (L=32 <= hash output).
  const prk = createHmac(hash, salt).update(secret).digest();
  try {
    const expanded = createHmac(hash, prk)
      .update(info)
      .update(Buffer.from([1]))
      .digest();
    try {
      return Buffer.from(expanded.subarray(0, 32));
    } finally {
      expanded.fill(0);
    }
  } finally {
    prk.fill(0);
  }
}
function localFormat(cipher: string): [string, string] {
  if (cipher === "aes-256-gcm") return ["keyloom-local-aes-v1", "KEYLOOM-LOCAL-AES\0\x01"];
  if (cipher === "chacha20-poly1305") return ["keyloom-local-chacha20poly1305-v1", "KEYLOOM-LOCAL-CHACHA20POLY1305\0\x01"];
  throw new ProtocolError();
}
export function encryptionHeader(key: Key, packet: LocalPacket): Buffer {
  const p = validateKey(key, "local-encryption");
  need(
    isDeepStrictEqual(
      Object.keys(packet).sort(),
      [
        "format",
        "key_id",
        "profile_id",
        "profile_revision",
        "kdf",
        "kem_ciphertext",
        "salt",
        "nonce",
        "aad",
        "ciphertext",
      ].sort(),
    ),
  );
  need(
    packet.format === localFormat(p.encryption_suite!.cipher)[0] &&
      packet.key_id === key.key_id &&
      packet.profile_id === p.id &&
      packet.profile_revision === p.revision &&
      packet.kdf === p.encryption_suite!.kdf,
  );
  return Buffer.concat([
    Buffer.from(localFormat(p.encryption_suite!.cipher)[1]),
    lp("v1"),
    lp(key.key_id),
    lp(p.id),
    rev(p.revision),
    lp(p.context),
    lp("ml-kem-1024"),
    lp(packet.kdf),
    lp(p.encryption_suite!.cipher),
    lp(decode64(packet.kem_ciphertext, 1568)),
    lp(decode64(packet.salt, 32)),
    lp(decode64(packet.nonce, 12)),
    lp(decode64(packet.aad)),
  ]);
}
const MAX_OBJECT_BYTES = 16 * 1024 * 1024;
export function encryptLocal(
  key: Key,
  exchange: Exchange,
  plaintext: Uint8Array,
  aad: Uint8Array = Buffer.alloc(0),
): LocalPacket {
  validateKey(key, "local-encryption");
  matchOperation(key, exchange);
  need(
    parametersMatch(exchange.encryption_parameters, key.encryption_parameters),
  );
  need(plaintext.length <= MAX_OBJECT_BYTES && aad.length <= 65535);
  const packet: LocalPacket = {
    format: localFormat(key.encryption_parameters!.cipher)[0],
    key_id: key.key_id,
    profile_id: key.profile_id,
    profile_revision: key.profile_revision,
    kdf: key.encryption_parameters!.kdf,
    kem_ciphertext: exchange.ciphertext!,
    salt: randomBytes(32).toString("base64"),
    nonce: randomBytes(12).toString("base64"),
    aad: Buffer.from(aad).toString("base64"),
    ciphertext: "",
  };
  const header = encryptionHeader(key, packet);
  const objectKey = deriveKey(
    packet.kdf,
    decode64(exchange.shared_secret, 32),
    decode64(packet.salt),
    header,
  );
  try {
    const cipher = key.encryption_parameters!.cipher === "chacha20-poly1305"
      ? createCipheriv("chacha20-poly1305", objectKey, decode64(packet.nonce), { authTagLength: 16 })
      : createCipheriv("aes-256-gcm", objectKey, decode64(packet.nonce), { authTagLength: 16 });
    cipher.setAAD(header, { plaintextLength: plaintext.length });
    packet.ciphertext = Buffer.concat([
      cipher.update(plaintext),
      cipher.final(),
      cipher.getAuthTag(),
    ]).toString("base64");
    return packet;
  } finally {
    objectKey.fill(0);
  }
}
export function decryptLocal(
  key: Key,
  exchange: Exchange,
  packet: LocalPacket,
  expectedAAD: Uint8Array,
): Buffer {
  checkExpectedAAD(key, packet, expectedAAD);
  const header = encryptionHeader(key, packet);
  matchOperation(key, exchange);
  need(
    parametersMatch(exchange.encryption_parameters, key.encryption_parameters),
  );
  const ciphertext = decode64(packet.ciphertext);
  need(ciphertext.length >= 16 && ciphertext.length <= MAX_OBJECT_BYTES + 16);
  const objectKey = deriveKey(
    packet.kdf,
    decode64(exchange.shared_secret, 32),
    decode64(packet.salt),
    header,
  );
  try {
    const cipher = key.encryption_parameters!.cipher === "chacha20-poly1305"
      ? createDecipheriv("chacha20-poly1305", objectKey, decode64(packet.nonce), { authTagLength: 16 })
      : createDecipheriv("aes-256-gcm", objectKey, decode64(packet.nonce), { authTagLength: 16 });
    cipher.setAAD(header, { plaintextLength: ciphertext.length - 16 });
    cipher.setAuthTag(ciphertext.subarray(-16));
    return Buffer.concat([
      cipher.update(ciphertext.subarray(0, -16)),
      cipher.final(),
    ]);
  } catch {
    throw new ProtocolError();
  } finally {
    objectKey.fill(0);
  }
}
export interface ClientOptions {
  token: string | (() => string);
  unixSocket?: string;
  timeoutMs?: number;
  allowInsecureHttp?: boolean;
  allowMessageSigning?: boolean;
  ca?: string | Buffer;
}
export class Client {
  #token: string | (() => string);
  #url: URL;
  #options: ClientOptions;
  #agent: http.Agent | https.Agent;
  #closed = false;
  #requests = new Map<http.ClientRequest, () => void>();
  constructor(baseUrl: string, options: ClientOptions) {
    const u = new URL(baseUrl);
    need(
      u.protocol === "https:" ||
        (u.protocol === "http:" &&
          (options.unixSocket || options.allowInsecureHttp)),
    );
    need(!u.username && !u.password && !u.search && !u.hash && !!u.hostname);
    need(
      typeof options.token === "function" || (typeof options.token === "string" &&
        /^[\x21-\x7e]{1,16384}$/.test(options.token)),
    );
    need(
      Number.isFinite(options.timeoutMs ?? 30000) &&
        (options.timeoutMs ?? 30000) > 0 &&
        (options.timeoutMs ?? 30000) <= 2147483647 &&
        (!options.unixSocket || options.unixSocket.startsWith("/")),
    );
    this.#agent =
      !options.unixSocket && u.protocol === "https:"
        ? new https.Agent({
            keepAlive: true,
            maxSockets: 8,
            maxFreeSockets: 2,
            timeout: options.timeoutMs ?? 30000,
            ca: options.ca,
          })
        : new http.Agent({
            keepAlive: true,
            maxSockets: 8,
            maxFreeSockets: 2,
            timeout: options.timeoutMs ?? 30000,
          });
    this.#url = u;
    this.#token = options.token;
    this.#options = { ...options };
    delete (this.#options as Partial<ClientOptions>).token;
  }
  close(): void {
    this.#closed = true;
    for (const cancel of this.#requests.values()) cancel();
    this.#requests.clear();
    this.#agent.destroy();
  }
  private request<T extends Response = Response>(
    method: string,
    path: string,
    body?: object,
  ): Promise<T> {
    if (this.#closed) return Promise.reject(new APIError(0, "canceled"));
    let token: string;
    try { token = typeof this.#token === "function" ? this.#token() : this.#token; }
    catch { throw new ProtocolError(); }
    need(typeof token === "string" && /^[\x21-\x7e]{1,16384}$/.test(token));
    if (this.#closed) return Promise.reject(new APIError(0, "canceled"));
    const payload = body === undefined ? undefined : JSON.stringify(body);
    need(payload === undefined || Buffer.byteLength(payload) <= 100000);
    return new Promise((resolve, reject) => {
      const u = this.#url;
      const send =
        this.#options.unixSocket || u.protocol === "http:"
          ? http.request
          : https.request;
      const req = send(
        {
          hostname: u.hostname,
          port: u.port || undefined,
          socketPath: this.#options.unixSocket,
          path: u.pathname.replace(/\/$/, "") + "/v1" + path,
          method,
          ca: this.#options.ca,
          agent: this.#agent,
          headers: {
            Authorization: "Bearer " + token,
            "Content-Type": "application/json",
            Accept: "application/json",
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on("data", (chunk: Buffer) => {
            size += chunk.length;
            if (size > 1048576) {
              req.destroy();
              reject(new ProtocolError());
            } else chunks.push(chunk);
          });
          res.on("error", () =>
            reject(
              new APIError(0, this.#closed ? "canceled" : "transport_error"),
            ),
          );
          res.on("end", () => {
            try {
              if (res.statusCode !== 200) {
                let code = "http_error";
                try {
                  const v = JSON.parse(Buffer.concat(chunks).toString()).error;
                  if (SERVICE_ERROR_CODES.includes(v)) code = v;
                } catch {
                  /* no response reflection */
                }
                reject(new APIError(res.statusCode ?? 0, code));
                return;
              }
              const value = JSON.parse(Buffer.concat(chunks).toString());
              need(
                value && !Array.isArray(value) && value.api_version === "v1",
              );
              resolve(value as T);
            } catch {
              reject(new ProtocolError());
            }
          });
        },
      );
      this.#requests.set(req, () => {
        reject(new APIError(0, "canceled"));
        req.destroy();
      });
      const timer = setTimeout(() => {
        reject(new APIError(0, "timeout"));
        req.destroy();
      }, this.#options.timeoutMs ?? 30000);
      req.on("close", () => {
        clearTimeout(timer);
        this.#requests.delete(req);
      });
      req.on("error", (error: NodeJS.ErrnoException) => {
        const code = error.code ?? "";
        const kind = this.#closed
          ? "canceled"
          : [
                "ECONNREFUSED",
                "ENOTFOUND",
                "EAI_AGAIN",
                "ENETUNREACH",
                "ENOENT",
              ].includes(code)
            ? "connect_failed"
            : (code === "EPROTO" &&
                  this.#url.protocol === "https:" &&
                  !this.#options.unixSocket) ||
                /CERT|TLS|SSL|SELF_SIGNED|UNABLE_TO_VERIFY/.test(code)
              ? "tls_failed"
              : code === "ETIMEDOUT"
                ? "timeout"
                : "transport_error";
        reject(new APIError(0, kind));
      });
      req.end(payload);
    });
  }
  profiles(): Promise<Response> {
    return this.request("GET", "/profiles");
  }
  private profile(profileId: string, profileRevision?: number): object {
    if (profileRevision !== undefined) rev(profileRevision);
    return {
      profile_id: profileId,
      ...(profileRevision === undefined
        ? {}
        : { profile_revision: profileRevision }),
    };
  }
  createKey(profileId: string, profileRevision?: number): Promise<Key> {
    return this.request(
      "POST",
      "/keys",
      this.profile(profileId, profileRevision),
    );
  }
  registerPublic(
    profileId: string,
    publicKey: Uint8Array,
    profileRevision?: number,
    replaces?: string,
  ): Promise<Key> {
    need(publicKey.length === 1568);
    return this.request("POST", "/keys/register-public", {
      ...this.profile(profileId, profileRevision),
      public_key: Buffer.from(publicKey).toString("base64"),
      ...(replaces === undefined ? {} : { replaces: id(replaces) }),
    });
  }
  getKey(identifier: string): Promise<Key> {
    return this.request("GET", "/keys/" + id(identifier));
  }
  rotateKey(
    identifier: string,
    profileId: string,
    profileRevision?: number,
  ): Promise<Key> {
    return this.request(
      "POST",
      "/keys/" + id(identifier) + "/rotate",
      this.profile(profileId, profileRevision),
    );
  }
  disableKey(identifier: string): Promise<Response> {
    return this.request("POST", "/keys/" + id(identifier) + "/disable");
  }
  deleteKey(identifier: string): Promise<Response> {
    return this.request("DELETE", "/keys/" + id(identifier));
  }
  signDigest(identifier: string, digest: Uint8Array): Promise<Signature> {
    need([48, 64].includes(digest.length));
    return this.request("POST", "/keys/" + id(identifier) + "/sign-digest", {
      digest: Buffer.from(digest).toString("base64"),
    });
  }
  verifyDigest(
    identifier: string,
    digest: Uint8Array,
    signature: Uint8Array,
  ): Promise<Response> {
    need([48, 64].includes(digest.length) && signature.length === 4627);
    return this.request("POST", "/keys/" + id(identifier) + "/verify-digest", {
      digest: Buffer.from(digest).toString("base64"),
      signature: Buffer.from(signature).toString("base64"),
    });
  }
  signMessage(identifier: string, message: Uint8Array): Promise<Response> {
    need(this.#options.allowMessageSigning);
    return this.request("POST", "/keys/" + id(identifier) + "/sign", {
      message: Buffer.from(message).toString("base64"),
    });
  }
  verifyMessage(
    identifier: string,
    message: Uint8Array,
    signature: Uint8Array,
  ): Promise<Response> {
    need(this.#options.allowMessageSigning);
    return this.request("POST", "/keys/" + id(identifier) + "/verify", {
      message: Buffer.from(message).toString("base64"),
      signature: Buffer.from(signature).toString("base64"),
    });
  }
  encapsulate(identifier: string): Promise<Exchange> {
    return this.request("POST", "/keys/" + id(identifier) + "/encapsulate");
  }
  decapsulate(identifier: string, ciphertext: Uint8Array): Promise<Exchange> {
    need(ciphertext.length === 1568);
    return this.request("POST", "/keys/" + id(identifier) + "/decapsulate", {
      ciphertext: Buffer.from(ciphertext).toString("base64"),
    });
  }
  async signDocument(key: Key, document: Uint8Array): Promise<Signature> {
    const digest = hashDocument(key, document);
    const result = await this.signDigest(key.key_id, digest);
    checkSignature(key, digest, result);
    return result;
  }
  async verifyDocument(
    key: Key,
    document: Uint8Array,
    signature: Signature,
  ): Promise<boolean> {
    const digest = hashDocument(key, document);
    const result = await this.verifyDigest(
      key.key_id,
      digest,
      checkSignature(key, digest, signature),
    );
    matchOperation(key, result);
    need(
      result.signature_format === "pqc-digest-envelope-v1" &&
        typeof result.valid === "boolean",
    );
    return result.valid;
  }
  async encryptDocument(
    key: Key,
    document: Uint8Array,
    aad: Uint8Array = Buffer.alloc(0),
  ): Promise<LocalPacket> {
    validateKey(key, "local-encryption");
    need(document.length <= MAX_OBJECT_BYTES && aad.length <= 65535);
    return encryptLocal(key, await this.encapsulate(key.key_id), document, aad);
  }
  async decryptDocument(
    key: Key,
    packet: LocalPacket,
    expectedAAD: Uint8Array,
  ): Promise<Buffer> {
    checkExpectedAAD(key, packet, expectedAAD);
    need(key.key_custody === "service");
    return decryptLocal(
      key,
      await this.decapsulate(key.key_id, decode64(packet.kem_ciphertext, 1568)),
      packet,
      expectedAAD,
    );
  }
}
