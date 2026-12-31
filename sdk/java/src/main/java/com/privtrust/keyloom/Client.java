package com.privtrust.keyloom;

import com.google.gson.*;
import java.io.*;
import java.math.BigDecimal;
import java.net.*;
import java.net.http.*;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.Flow;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Customer-only v1 client. No telemetry, redirects, retries, or operator keys. */
public final class Client {
  public static final int MAX_OBJECT_BYTES = 16 * 1024 * 1024;

  public static final class ProtocolException extends RuntimeException {
    public ProtocolException() {
      super("Invalid or unsupported protocol data");
    }
  }

  public static final class ApiException extends RuntimeException {
    public final int status;
    public final String code;

    public ApiException(int status, String code) {
      super("Keyloom request failed (" + status + ", " + code + ")");
      this.status = status;
      this.code = code;
    }
  }

  public record Options(
      String unixSocket, Duration timeout, boolean allowInsecureHttp, boolean allowMessageSigning) {
    public static Options defaults() {
      return new Options(null, Duration.ofSeconds(30), false, false);
    }
  }

  public static final Set<String> SERVICE_ERROR_CODES =
      Set.of(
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
          "unavailable");

  static ApiException transportError(Exception error) {
    Throwable cause = error;
    boolean tls = false, timeout = false, connect = false;
    while (cause != null) {
      if (cause instanceof javax.net.ssl.SSLException) tls = true;
      if (cause instanceof java.net.http.HttpTimeoutException
          || cause instanceof TimeoutException
          || cause instanceof java.net.SocketTimeoutException) timeout = true;
      if (cause instanceof java.net.ConnectException
          || cause instanceof java.nio.channels.UnresolvedAddressException
          || cause instanceof java.net.UnknownHostException) connect = true;
      cause = cause.getCause();
    }
    return new ApiException(
        0,
        error instanceof InterruptedException
            ? "canceled"
            : tls
                ? "tls_failed"
                : timeout ? "timeout" : connect ? "connect_failed" : "transport_error");
  }

  private final URI base;
  private final String token;
  private final java.util.function.Supplier<String> tokenProvider;
  public static Client withTokenProvider(String baseUrl, java.util.function.Supplier<String> provider, Options options) {
    need(provider != null);
    return new Client(baseUrl, "credential-provider", options, provider);
  }
  private String credential() {
    try {
      String value = tokenProvider == null ? token : tokenProvider.get();
      need(value != null && value.matches("[\\x21-\\x7e]{1,16384}"));
      return value;
    } catch (RuntimeException error) { throw new ProtocolException(); }
  }
  private final Options options;
  private final HttpClient http;

  public Client(String baseUrl, String token) {
    this(baseUrl, token, Options.defaults());
  }

  public Client(String baseUrl, String token, Options options) {
    this(baseUrl, token, options, null);
  }
  private Client(String baseUrl, String token, Options options, java.util.function.Supplier<String> provider) {
    this.tokenProvider = provider;
    try {
      this.base = URI.create(baseUrl);
      this.token = token;
      this.options = options;
      need(
          base.getHost() != null
              && base.getRawUserInfo() == null
              && base.getRawQuery() == null
              && base.getRawFragment() == null);
      need(
          "https".equals(base.getScheme())
              || ("http".equals(base.getScheme())
                  && (options.allowInsecureHttp() || options.unixSocket() != null)));
      need(
          token != null
              && token.matches("[\\x21-\\x7e]{1,16384}")
              && options.timeout() != null
              && options.timeout().toMillis() > 0);
      need(options.unixSocket() == null || options.unixSocket().startsWith("/"));
      http =
          HttpClient.newBuilder()
              .connectTimeout(options.timeout())
              .followRedirects(HttpClient.Redirect.NEVER)
              .proxy(
                  new ProxySelector() {
                    public List<Proxy> select(URI uri) {
                      return List.of(Proxy.NO_PROXY);
                    }

                    public void connectFailed(URI u, SocketAddress a, IOException e) {}
                  })
              .build();
    } catch (RuntimeException e) {
      throw new ProtocolException();
    }
  }

  @Override
  public String toString() {
    return "KeyloomClient";
  }

  static void need(boolean ok) {
    if (!ok) throw new ProtocolException();
  }

  static String str(JsonObject o, String k) {
    if (o == null) return "";
    JsonElement e = o.get(k);
    return e != null && e.isJsonPrimitive() && e.getAsJsonPrimitive().isString()
        ? e.getAsString()
        : "";
  }

  static JsonObject obj(JsonObject o, String k) {
    if (o == null) return new JsonObject();
    JsonElement e = o.get(k);
    return e != null && e.isJsonObject() ? e.getAsJsonObject() : new JsonObject();
  }

  static String id(String id) {
    need(id != null && id.matches("[a-fA-F0-9]{32}"));
    return id;
  }

  static byte[] revision(JsonElement v) {
    try {
      need(v != null && v.isJsonPrimitive() && v.getAsJsonPrimitive().isNumber());
      long n = new BigDecimal(v.getAsString()).longValueExact();
      need(n > 0 && n <= 0xffffffffL);
      return ByteBuffer.allocate(4).putInt((int) n).array();
    } catch (ArithmeticException e) {
      throw new ProtocolException();
    }
  }

  static byte[] utf(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  static byte[] join(byte[]... values) {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    for (byte[] v : values) b.writeBytes(v);
    return b.toByteArray();
  }

  static byte[] lp(byte[] v) {
    need(v.length <= 65535);
    return join(new byte[] {(byte) (v.length >>> 8), (byte) v.length}, v);
  }

  static byte[] lp(String v) {
    return lp(utf(v));
  }

  static String b64(byte[] v) {
    return Base64.getEncoder().encodeToString(v);
  }

  public static byte[] decode64(String v, int length) {
    try {
      byte[] b = Base64.getDecoder().decode(v);
      need(b64(b).equals(v) && (length < 0 || b.length == length));
      return b;
    } catch (IllegalArgumentException e) {
      throw new ProtocolException();
    }
  }

  static final List<String> PARAMETER_FIELDS =
      List.of(
          "kem",
          "kdf",
          "cipher",
          "key_bytes",
          "hkdf_salt_bytes",
          "nonce_bytes",
          "tag_bytes",
          "execution",
          "fresh_key_per_object_required",
          "protocol_context_binding_required");

  static boolean parametersMatch(JsonElement a, JsonElement b) {
    if (a == null || b == null || !a.isJsonObject() || !b.isJsonObject()) return false;
    for (String k : PARAMETER_FIELDS) {
      if (!a.getAsJsonObject().has(k)
          || !b.getAsJsonObject().has(k)
          || !a.getAsJsonObject().get(k).equals(b.getAsJsonObject().get(k))) return false;
    }
    return true;
  }

  public static void checkExpectedAAD(JsonObject key, JsonObject packet, byte[] expectedAAD) {
    need(expectedAAD != null && expectedAAD.length <= 65535);
    encryptionHeader(key, packet);
    need(MessageDigest.isEqual(decode64(str(packet, "aad"), -1), expectedAAD));
  }

  public static JsonObject validateKey(JsonObject key, String policy) {
    need(
        str(key, "api_version").equals("v1")
            && str(key, "data_policy").equals(policy)
            && List.of("service", "customer").contains(str(key, "key_custody")));
    id(str(key, "key_id"));
    JsonObject p = obj(key, "profile_configuration");
    revision(p.get("revision"));
    need(str(p, "id").matches("[A-Za-z0-9_-]{1,64}"));
    for (String[] pair :
        new String[][] {
          {"id", "profile_id"},
          {"revision", "profile_revision"},
          {"algorithm", "algorithm"},
          {"context", "context"},
          {"key_custody", "key_custody"}
        }) need(p.has(pair[0]) && p.get(pair[0]).equals(key.get(pair[1])));
    need(
        p.has("context")
            && p.get("context").isJsonPrimitive()
            && p.get("context").getAsJsonPrimitive().isString()
            && utf(str(p, "context")).length <= 255
            && str(p, "data_policy").equals(policy));
    if (policy.equals("digest-only"))
      need(
          str(p, "algorithm").equals("ml-dsa-87")
              && str(key, "signature_format").equals("pqc-digest-envelope-v1")
              && List.of("sha-384", "sha-512").contains(str(p, "digest_algorithm"))
              && p.get("digest_algorithm").equals(key.get("digest_algorithm")));
    else if (policy.equals("local-encryption")) {
      JsonObject s = obj(p, "encryption_suite");
      need(
          str(p, "algorithm").equals("ml-kem-1024")
              && List.of("hkdf-sha384", "hkdf-sha512").contains(str(s, "kdf"))
              && List.of("aes-256-gcm", "chacha20-poly1305").contains(str(s, "cipher")));
      JsonObject expected =
          JsonParser.parseString(
                  "{\"kem\":\"ml-kem-1024\",\"cipher\":\"aes-256-gcm\",\"key_bytes\":32,\"hkdf_salt_bytes\":32,\"nonce_bytes\":12,\"tag_bytes\":16,\"execution\":\"customer-side\",\"fresh_key_per_object_required\":true,\"protocol_context_binding_required\":true}")
              .getAsJsonObject();
      expected.addProperty("kdf", str(s, "kdf"));
      expected.addProperty("cipher", str(s, "cipher"));
      need(parametersMatch(expected, key.get("encryption_parameters")));
    } else throw new ProtocolException();
    return p;
  }

  public static byte[] signingInput(JsonObject p, String identifier, byte[] digest) {
    String alg = str(p, "digest_algorithm");
    need(
        str(p, "algorithm").equals("ml-dsa-87")
            && str(p, "data_policy").equals("digest-only")
            && ((alg.equals("sha-384") && digest.length == 48)
                || (alg.equals("sha-512") && digest.length == 64)));
    return join(
        utf("PQC-DIGEST-SIGNATURE\0\1"),
        lp("v1"),
        lp("ml-dsa-87"),
        lp(str(p, "id")),
        revision(p.get("revision")),
        lp(id(identifier)),
        lp(str(p, "context")),
        lp(alg),
        lp(digest));
  }

  public static byte[] hashDocument(JsonObject key, byte[] data) {
    JsonObject p = validateKey(key, "digest-only");
    try {
      return MessageDigest.getInstance(
              str(p, "digest_algorithm").equals("sha-384") ? "SHA-384" : "SHA-512")
          .digest(data);
    } catch (GeneralSecurityException e) {
      throw new ProtocolException();
    }
  }

  static void matchOperation(JsonObject key, JsonObject response) {
    for (String k :
        List.of("api_version", "key_id", "profile_id", "profile_revision", "profile_configuration"))
      need(key.has(k) && key.get(k).equals(response.get(k)));
  }

  public static byte[] checkSignature(JsonObject key, byte[] digest, JsonObject signature) {
    JsonObject p = validateKey(key, "digest-only");
    matchOperation(key, signature);
    need(
        str(signature, "signature_format").equals("pqc-digest-envelope-v1")
            && str(signature, "algorithm").equals("ml-dsa-87")
            && str(signature, "digest_algorithm").equals(str(p, "digest_algorithm"))
            && MessageDigest.isEqual(decode64(str(signature, "digest"), -1), digest)
            && MessageDigest.isEqual(
                decode64(str(signature, "signing_input"), -1),
                signingInput(p, str(key, "key_id"), digest)));
    return decode64(str(signature, "signature"), 4627);
  }

  public static byte[] deriveKey(String kdf, byte[] secret, byte[] salt, byte[] info) {
    need(
        List.of("hkdf-sha384", "hkdf-sha512").contains(kdf)
            && secret.length == 32
            && salt.length == 32
            && info.length > 0);
    try {
      String algorithm = kdf.equals("hkdf-sha384") ? "HmacSHA384" : "HmacSHA512";
      Mac mac = Mac.getInstance(algorithm);
      mac.init(new SecretKeySpec(salt, algorithm));
      byte[] prk = mac.doFinal(secret);
      try {
        mac.init(new SecretKeySpec(prk, algorithm));
        return Arrays.copyOf(mac.doFinal(join(info, new byte[] {1})), 32);
      } finally {
        Arrays.fill(prk, (byte) 0);
      }
    } catch (GeneralSecurityException e) {
      throw new ProtocolException();
    }
  }

  static String[] localFormat(String cipher) {
    return switch (cipher) {
      case "aes-256-gcm" -> new String[] {"keyloom-local-aes-v1", "KEYLOOM-LOCAL-AES\0\1"};
      case "chacha20-poly1305" -> new String[] {"keyloom-local-chacha20poly1305-v1", "KEYLOOM-LOCAL-CHACHA20POLY1305\0\1"};
      default -> throw new ProtocolException();
    };
  }

  public static byte[] encryptionHeader(JsonObject key, JsonObject packet) {
    JsonObject p = validateKey(key, "local-encryption");
    need(
        packet
            .keySet()
            .equals(
                Set.of(
                    "format",
                    "key_id",
                    "profile_id",
                    "profile_revision",
                    "kdf",
                    "kem_ciphertext",
                    "salt",
                    "nonce",
                    "aad",
                    "ciphertext")));
    need(
        str(packet, "format").equals(localFormat(str(obj(p, "encryption_suite"), "cipher"))[0])
            && str(packet, "key_id").equals(str(key, "key_id"))
            && str(packet, "profile_id").equals(str(p, "id"))
            && Objects.equals(packet.get("profile_revision"), p.get("revision"))
            && str(packet, "kdf").equals(str(obj(p, "encryption_suite"), "kdf")));
    return join(
        utf(localFormat(str(obj(p, "encryption_suite"), "cipher"))[1]),
        lp("v1"),
        lp(str(key, "key_id")),
        lp(str(p, "id")),
        revision(p.get("revision")),
        lp(str(p, "context")),
        lp("ml-kem-1024"),
        lp(str(packet, "kdf")),
        lp(str(obj(p, "encryption_suite"), "cipher")),
        lp(decode64(str(packet, "kem_ciphertext"), 1568)),
        lp(decode64(str(packet, "salt"), 32)),
        lp(decode64(str(packet, "nonce"), 12)),
        lp(decode64(str(packet, "aad"), -1)));
  }

  static byte[] cryptLocal(
      JsonObject key, JsonObject exchange, JsonObject packet, byte[] data, boolean encrypt) {
    byte[] header = encryptionHeader(key, packet);
    matchOperation(key, exchange);
    need(parametersMatch(key.get("encryption_parameters"), exchange.get("encryption_parameters")));
    byte[] objectKey =
        deriveKey(
            str(packet, "kdf"),
            decode64(str(exchange, "shared_secret"), 32),
            decode64(str(packet, "salt"), 32),
            header);
    try {
      boolean chacha = str(obj(key, "encryption_parameters"), "cipher").equals("chacha20-poly1305");
      Cipher cipher = Cipher.getInstance(chacha ? "ChaCha20-Poly1305" : "AES/GCM/NoPadding");
      cipher.init(
          encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
          new SecretKeySpec(objectKey, chacha ? "ChaCha20" : "AES"),
          chacha ? new IvParameterSpec(decode64(str(packet, "nonce"), 12)) : new GCMParameterSpec(128, decode64(str(packet, "nonce"), 12)));
      cipher.updateAAD(header);
      return cipher.doFinal(data);
    } catch (GeneralSecurityException e) {
      throw new ProtocolException();
    } finally {
      Arrays.fill(objectKey, (byte) 0);
    }
  }

  public static JsonObject encryptLocal(
      JsonObject key, JsonObject exchange, byte[] plaintext, byte[] aad) {
    need(plaintext.length <= MAX_OBJECT_BYTES && aad.length <= 65535);
    JsonObject packet = new JsonObject();
    packet.addProperty("format", localFormat(str(obj(key, "encryption_parameters"), "cipher"))[0]);
    for (String k : List.of("key_id", "profile_id", "profile_revision")) packet.add(k, key.get(k));
    packet.addProperty("kdf", str(obj(key, "encryption_parameters"), "kdf"));
    packet.add("kem_ciphertext", exchange.get("ciphertext"));
    SecureRandom rng = new SecureRandom();
    byte[] salt = new byte[32], nonce = new byte[12];
    rng.nextBytes(salt);
    rng.nextBytes(nonce);
    packet.addProperty("salt", b64(salt));
    packet.addProperty("nonce", b64(nonce));
    packet.addProperty("aad", b64(aad));
    packet.addProperty("ciphertext", "");
    packet.addProperty("ciphertext", b64(cryptLocal(key, exchange, packet, plaintext, true)));
    return packet;
  }

  public static byte[] decryptLocal(
      JsonObject key, JsonObject exchange, JsonObject packet, byte[] expectedAAD) {
    checkExpectedAAD(key, packet, expectedAAD);
    byte[] ciphertext = decode64(str(packet, "ciphertext"), -1);
    need(ciphertext.length >= 16 && ciphertext.length <= MAX_OBJECT_BYTES + 16);
    return cryptLocal(key, exchange, packet, ciphertext, false);
  }

  private static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
    final CompletableFuture<byte[]> result = new CompletableFuture<>();
    final ByteArrayOutputStream data = new ByteArrayOutputStream();
    Flow.Subscription subscription;

    public CompletionStage<byte[]> getBody() {
      return result;
    }

    public void onSubscribe(Flow.Subscription s) {
      subscription = s;
      s.request(1);
    }

    public void onNext(List<ByteBuffer> buffers) {
      for (ByteBuffer b : buffers) {
        if (data.size() + b.remaining() > 1048576) {
          subscription.cancel();
          result.completeExceptionally(new ProtocolException());
          return;
        }
        byte[] v = new byte[b.remaining()];
        b.get(v);
        data.writeBytes(v);
      }
      subscription.request(1);
    }

    public void onError(Throwable e) {
      result.completeExceptionally(new ProtocolException());
    }

    public void onComplete() {
      result.complete(data.toByteArray());
    }
  }

  private record Reply(int status, byte[] body) {}

  private Reply unix(String method, String path, byte[] body) {
    try (SocketChannel channel = SocketChannel.open(StandardProtocolFamily.UNIX)) {
      ExecutorService worker =
          Executors.newSingleThreadExecutor(
              r -> {
                Thread t = new Thread(r, "keyloom-unix-request");
                t.setDaemon(true);
                return t;
              });
      Future<Reply> f =
          worker.submit(
              () -> {
                String credential = credential();
                if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                channel.connect(UnixDomainSocketAddress.of(options.unixSocket()));
                String header =
                    method
                        + " "
                        + path
                        + " HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer "
                        + credential
                        + "\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Accept: application/json\r\n"
                        + "Connection: close\r\n"
                        + "Content-Length: "
                        + body.length
                        + "\r\n\r\n";
                ByteBuffer request = ByteBuffer.wrap(join(utf(header), body));
                while (request.hasRemaining()) channel.write(request);
                ByteArrayOutputStream response = new ByteArrayOutputStream();
                ByteBuffer buffer = ByteBuffer.allocate(8192);
                while (channel.read(buffer) != -1) {
                  buffer.flip();
                  need(response.size() + buffer.remaining() <= 1048576 + 16384);
                  response.write(buffer.array(), 0, buffer.remaining());
                  buffer.clear();
                }
                return parseHttp(response.toByteArray());
              });
      try {
        return f.get(options.timeout().toMillis(), TimeUnit.MILLISECONDS);
      } finally {
        f.cancel(true);
        worker.shutdownNow();
      }
    } catch (Exception e) {
      if (e instanceof InterruptedException) Thread.currentThread().interrupt();
      throw transportError(e);
    }
  }

  private static Reply parseHttp(byte[] wire) {
    String text = new String(wire, StandardCharsets.ISO_8859_1);
    int end = text.indexOf("\r\n\r\n");
    need(end >= 0 && end <= 16384);
    String[] lines = text.substring(0, end).split("\r\n");
    need(lines[0].matches("HTTP/1\\.[01] [0-9]{3}( .*)?"));
    int status = Integer.parseInt(lines[0].substring(9, 12));
    Map<String, String> headers = new HashMap<>();
    for (int i = 1; i < lines.length; i++) {
      int colon = lines[i].indexOf(':');
      need(colon > 0);
      String k = lines[i].substring(0, colon).toLowerCase(Locale.ROOT);
      need(
          !headers.containsKey(k)
              || (!k.equals("content-length") && !k.equals("transfer-encoding")));
      headers.put(k, lines[i].substring(colon + 1).trim());
    }
    byte[] body = Arrays.copyOfRange(wire, end + 4, wire.length);
    if (headers.containsKey("transfer-encoding")) {
      need(
          headers.get("transfer-encoding").equalsIgnoreCase("chunked")
              && !headers.containsKey("content-length"));
      ByteArrayOutputStream decoded = new ByteArrayOutputStream();
      int at = 0;
      while (true) {
        int e = textIndex(body, at);
        need(e >= at && e - at < 32);
        String line = new String(body, at, e - at, StandardCharsets.US_ASCII);
        need(line.matches("[0-9A-Fa-f]{1,8}"));
        long n = Long.parseLong(line, 16);
        at = e + 2;
        if (n == 0) {
          need(at + 2 == body.length && body[at] == 13 && body[at + 1] == 10);
          break;
        }
        need(n <= 1048576 - decoded.size() && at + n + 2 <= body.length);
        decoded.write(body, at, (int) n);
        at += (int) n;
        need(body[at] == 13 && body[at + 1] == 10);
        at += 2;
      }
      body = decoded.toByteArray();
    } else if (headers.containsKey("content-length"))
      need(Long.parseLong(headers.get("content-length")) == body.length);
    need(body.length <= 1048576);
    return new Reply(status, body);
  }

  private static int textIndex(byte[] b, int at) {
    for (int i = at; i + 1 < b.length; i++) if (b[i] == 13 && b[i + 1] == 10) return i;
    return -1;
  }

  private JsonObject request(String method, String path, JsonObject body) {
    byte[] payload = body == null ? new byte[0] : utf(body.toString());
    need(payload.length <= 100000);
    String p = base.getRawPath().replaceAll("/$", "") + "/v1" + path;
    Reply reply;
    if (options.unixSocket() != null) reply = unix(method, p, payload);
    else {
      CompletableFuture<HttpResponse<byte[]>> future = null;
      try {
        String credential = credential();
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        HttpRequest r =
            HttpRequest.newBuilder(base.resolve(p))
                .timeout(options.timeout())
                .header("Authorization", "Bearer " + credential)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .method(method, HttpRequest.BodyPublishers.ofByteArray(payload))
                .build();
        future = http.sendAsync(r, info -> new LimitedBody());
        HttpResponse<byte[]> res = future.get(options.timeout().toMillis(), TimeUnit.MILLISECONDS);
        reply = new Reply(res.statusCode(), res.body());
      } catch (Exception e) {
        if (e instanceof InterruptedException) Thread.currentThread().interrupt();
        throw transportError(e);
      } finally {
        if (future != null && !future.isDone()) future.cancel(true);
      }
    }
    JsonObject value = null;
    try {
      value =
          JsonParser.parseString(new String(reply.body(), StandardCharsets.UTF_8))
              .getAsJsonObject();
    } catch (RuntimeException e) {
      if (reply.status() == 200) throw new ProtocolException();
    }
    if (reply.status() != 200) {
      String code = str(value, "error");
      if (!SERVICE_ERROR_CODES.contains(code)) code = "http_error";
      throw new ApiException(reply.status(), code);
    }
    need(str(value, "api_version").equals("v1"));
    return value;
  }

  private JsonObject keyRequest(String method, String identifier, String suffix, JsonObject body) {
    return request(method, "/keys/" + id(identifier) + suffix, body);
  }

  static JsonObject profile(String id, Long revision) {
    JsonObject b = new JsonObject();
    b.addProperty("profile_id", id);
    if (revision != null) {
      need(revision > 0 && revision <= 0xffffffffL);
      b.addProperty("profile_revision", revision);
    }
    return b;
  }

  public JsonObject profiles() {
    return request("GET", "/profiles", null);
  }

  public JsonObject createKey(String profile, Long revision) {
    return request("POST", "/keys", profile(profile, revision));
  }

  public JsonObject registerPublic(
      String profile, Long revision, byte[] publicKey, String replaces) {
    need(publicKey.length == 1568);
    JsonObject b = profile(profile, revision);
    b.addProperty("public_key", b64(publicKey));
    if (replaces != null) b.addProperty("replaces", id(replaces));
    return request("POST", "/keys/register-public", b);
  }

  public JsonObject getKey(String identifier) {
    return keyRequest("GET", identifier, "", null);
  }

  public JsonObject rotateKey(String identifier, String profile, Long revision) {
    return keyRequest("POST", identifier, "/rotate", profile(profile, revision));
  }

  public JsonObject disableKey(String identifier) {
    return keyRequest("POST", identifier, "/disable", null);
  }

  public JsonObject deleteKey(String identifier) {
    return keyRequest("DELETE", identifier, "", null);
  }

  public JsonObject signDigest(String identifier, byte[] digest) {
    need(digest.length == 48 || digest.length == 64);
    JsonObject b = new JsonObject();
    b.addProperty("digest", b64(digest));
    return keyRequest("POST", identifier, "/sign-digest", b);
  }

  public JsonObject verifyDigest(String identifier, byte[] digest, byte[] signature) {
    need((digest.length == 48 || digest.length == 64) && signature.length == 4627);
    JsonObject b = new JsonObject();
    b.addProperty("digest", b64(digest));
    b.addProperty("signature", b64(signature));
    return keyRequest("POST", identifier, "/verify-digest", b);
  }

  public JsonObject signMessage(String identifier, byte[] message) {
    need(options.allowMessageSigning());
    JsonObject b = new JsonObject();
    b.addProperty("message", b64(message));
    return keyRequest("POST", identifier, "/sign", b);
  }

  public JsonObject verifyMessage(String identifier, byte[] message, byte[] signature) {
    need(options.allowMessageSigning());
    JsonObject b = new JsonObject();
    b.addProperty("message", b64(message));
    b.addProperty("signature", b64(signature));
    return keyRequest("POST", identifier, "/verify", b);
  }

  public JsonObject encapsulate(String identifier) {
    return keyRequest("POST", identifier, "/encapsulate", null);
  }

  public JsonObject decapsulate(String identifier, byte[] ciphertext) {
    need(ciphertext.length == 1568);
    JsonObject b = new JsonObject();
    b.addProperty("ciphertext", b64(ciphertext));
    return keyRequest("POST", identifier, "/decapsulate", b);
  }

  public JsonObject signDocument(JsonObject key, byte[] document) {
    byte[] digest = hashDocument(key, document);
    JsonObject signature = signDigest(str(key, "key_id"), digest);
    checkSignature(key, digest, signature);
    return signature;
  }

  public boolean verifyDocument(JsonObject key, byte[] document, JsonObject signature) {
    byte[] digest = hashDocument(key, document);
    JsonObject r = verifyDigest(str(key, "key_id"), digest, checkSignature(key, digest, signature));
    matchOperation(key, r);
    need(
        str(r, "signature_format").equals("pqc-digest-envelope-v1")
            && r.has("valid")
            && r.get("valid").isJsonPrimitive()
            && r.get("valid").getAsJsonPrimitive().isBoolean());
    return r.get("valid").getAsBoolean();
  }

  public JsonObject encryptDocument(JsonObject key, byte[] document, byte[] aad) {
    validateKey(key, "local-encryption");
    need(document.length <= MAX_OBJECT_BYTES && aad.length <= 65535);
    return encryptLocal(key, encapsulate(str(key, "key_id")), document, aad);
  }

  public byte[] decryptDocument(JsonObject key, JsonObject packet, byte[] expectedAAD) {
    checkExpectedAAD(key, packet, expectedAAD);
    need(str(key, "key_custody").equals("service"));
    return decryptLocal(
        key,
        decapsulate(str(key, "key_id"), decode64(str(packet, "kem_ciphertext"), 1568)),
        packet,
        expectedAAD);
  }
}
