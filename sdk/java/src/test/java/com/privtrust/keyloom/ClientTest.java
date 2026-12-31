package com.privtrust.keyloom;

import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.*;
import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

public class ClientTest {
  @Test
  void rotatingCredentialProvider() throws Exception {
    var token = new java.util.concurrent.atomic.AtomicReference<String>("first-credential");
    var seen = new java.util.concurrent.CopyOnWriteArrayList<String>();
    var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", exchange -> {
      seen.add(exchange.getRequestHeaders().getFirst("Authorization"));
      byte[] body = "{\"api_version\":\"v1\",\"profiles\":[]}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody().write(body); exchange.close();
    });
    server.start();
    try {
      Client client = Client.withTokenProvider("http://127.0.0.1:" + server.getAddress().getPort(), token::get, new Client.Options(null,Duration.ofSeconds(5),true,false));
      client.profiles(); token.set("second-credential"); client.profiles();
      token.set("invalid\ncredential"); assertThrows(RuntimeException.class, client::profiles);
      assertEquals(List.of("Bearer first-credential","Bearer second-credential"),seen);
    } finally {server.stop(0);}
  }

  static JsonObject load(Path p) throws Exception {
    return JsonParser.parseString(Files.readString(p)).getAsJsonObject();
  }

  static JsonArray cases(String name) throws Exception {
    return load(Path.of(System.getProperty("keyloom.fixtures", "../fixtures"), name))
        .getAsJsonArray("cases");
  }

  static String s(JsonObject o, String k) {
    return o.get(k).getAsString();
  }

  static byte[] hex(String s) {
    return HexFormat.of().parseHex(s);
  }

  static JsonArray encryptionCases() throws Exception {
    JsonArray all = cases("local-aes-v1.json");
    all.addAll(cases("local-chacha20poly1305-v1.json"));
    return all;
  }

  @Test
  public void vectors() throws Exception {
    for (JsonElement e : cases("digest-envelope-v1.json")) {
      JsonObject c = e.getAsJsonObject();
      assertArrayEquals(
          hex(s(c, "signing_input_hex")),
          Client.signingInput(
              c.getAsJsonObject("profile"), s(c, "key_id"), hex(s(c, "digest_hex"))));
    }
    for (JsonElement e : cases("encryption-kdf.json")) {
      JsonObject c = e.getAsJsonObject();
      assertArrayEquals(
          hex(s(c, "derived_key_hex")),
          Client.deriveKey(
              s(c, "kdf"),
              hex(s(c, "shared_secret_hex")),
              hex(s(c, "salt_hex")),
              hex(s(c, "info_hex"))));
    }
    for (JsonElement e : encryptionCases()) {
      JsonObject c = e.getAsJsonObject(),
          key = c.getAsJsonObject("key"),
          exchange = c.getAsJsonObject("exchange"),
          packet = c.getAsJsonObject("packet");
      assertArrayEquals(hex(s(c, "header_hex")), Client.encryptionHeader(key, packet));
      assertArrayEquals(
          hex(s(c, "plaintext_hex")),
          Client.decryptLocal(key, exchange, packet, Client.decode64(s(packet, "aad"), -1)));
      JsonObject generated =
          Client.encryptLocal(key, exchange, "private".getBytes(), "context".getBytes());
      assertArrayEquals(
          "private".getBytes(),
          Client.decryptLocal(key, exchange, generated, "context".getBytes()));
      assertNotEquals(s(packet, "salt"), s(generated, "salt"));
      JsonObject empty = Client.encryptLocal(key, exchange, new byte[0], new byte[0]);
      assertEquals(16, Client.decode64(s(empty, "ciphertext"), -1).length);
      assertArrayEquals(new byte[0], Client.decryptLocal(key, exchange, empty, new byte[0]));
      JsonObject swapped = packet.deepCopy();
      swapped.addProperty("format", s(packet, "format").equals("keyloom-local-aes-v1") ? "keyloom-local-chacha20poly1305-v1" : "keyloom-local-aes-v1");
      assertThrows(Client.ProtocolException.class, () -> Client.decryptLocal(key, exchange, swapped, Client.decode64(s(packet, "aad"), -1)));
      for (String field : List.of("salt", "nonce", "aad", "kem_ciphertext", "ciphertext")) {
        JsonObject bad = packet.deepCopy();
        byte[] raw = Client.decode64(s(bad, field), -1);
        raw[0] ^= 1;
        bad.addProperty(field, Base64.getEncoder().encodeToString(raw));
        assertThrows(
            Client.ProtocolException.class,
            () -> Client.decryptLocal(key, exchange, bad, Client.decode64(s(packet, "aad"), -1)));
      }
      for (String field : List.of("kdf", "format", "extra", "key_id")) {
        JsonObject bad = packet.deepCopy();
        bad.addProperty(field, "unknown");
        assertThrows(
            Client.ProtocolException.class,
            () -> Client.decryptLocal(key, exchange, bad, Client.decode64(s(packet, "aad"), -1)));
      }
      JsonObject bad = packet.deepCopy();
      bad.addProperty("profile_revision", 99);
      assertThrows(
          Client.ProtocolException.class,
          () -> Client.decryptLocal(key, exchange, bad, Client.decode64(s(packet, "aad"), -1)));
    }
  }

  @Test
  public void defaultsFailClosed() {
    assertThrows(Client.ProtocolException.class, () -> new Client("http://localhost", "test"));
    Client c = new Client("https://example.test", "secret-token");
    assertFalse(c.toString().contains("secret"));
    assertThrows(
        Client.ProtocolException.class, () -> c.signMessage("0".repeat(32), "document".getBytes()));
    assertThrows(Client.ProtocolException.class, () -> c.getKey("../system/unseal"));
    for (String v : List.of("AA", "AB==", "a===", "@@=="))
      assertThrows(Client.ProtocolException.class, () -> Client.decode64(v, -1));
  }

  @Test
  public void noRedirectOrErrorReflection() throws Exception {
    int[] calls = {0};
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/",
        exchange -> {
          calls[0]++;
          exchange.getResponseHeaders().set("Location", "http://127.0.0.1:1/leak");
          byte[] b = "{\"error\":\"secret-token-and-document\"}".getBytes();
          exchange.sendResponseHeaders(calls[0] == 1 ? 302 : 503, b.length);
          exchange.getResponseBody().write(b);
          exchange.close();
        });
    server.start();
    try {
      Client c =
          new Client(
              "http://127.0.0.1:" + server.getAddress().getPort(),
              "secret-token",
              new Client.Options(null, Duration.ofSeconds(5), true, false));
      for (int status : new int[] {302, 503}) {
        Client.ApiException e = assertThrows(Client.ApiException.class, c::profiles);
        assertEquals(status, e.status);
        assertFalse(e.getMessage().contains("secret"));
      }
      assertEquals(2, calls[0]);
    } finally {
      server.stop(0);
    }
  }

  @Test
  public void live() throws Exception {
    Assumptions.assumeTrue(System.getenv("KEYLOOM_TEST_CONFIG") != null);
    JsonObject cfg = load(Path.of(System.getenv("KEYLOOM_TEST_CONFIG")));
    Client c =
        Client.withTokenProvider(
            "http://localhost",
            () -> {try {return Files.readString(Path.of(s(cfg,"token_file"))).trim();} catch(Exception error) {throw new Client.ProtocolException();}},
            new Client.Options(s(cfg, "socket"), Duration.ofSeconds(30), false, false));
    byte[] doc = Client.decode64(s(cfg, "document"), -1);
    Path output = Path.of(s(cfg, "output"));
    if ("sealed".equals(System.getenv("KEYLOOM_TEST_PHASE"))) {
      Client.ApiException e = assertThrows(Client.ApiException.class, c::profiles);
      assertEquals(503, e.status);
      assertEquals("sealed", e.code);
      return;
    }
    if ("produce".equals(System.getenv("KEYLOOM_TEST_PHASE"))) {
      JsonObject result = new JsonObject();
      for (String n : List.of("384", "512")) {
        result.add("signature" + n, c.signDocument(cfg.getAsJsonObject("sign" + n), doc));
        result.add(
            "packet" + n,
            c.encryptDocument(cfg.getAsJsonObject("enc" + n), doc, "customer=private".getBytes()));
      }
      result.add("packetchacha", c.encryptDocument(cfg.getAsJsonObject("encchacha"), doc, "customer=private".getBytes()));
      result.add("packetchacha512", c.encryptDocument(cfg.getAsJsonObject("encchacha512"), doc, "customer=private".getBytes()));
      Files.writeString(output.resolve("java.json"), result.toString());
      assertEquals("v1", s(c.profiles(), "api_version"));
      JsonObject registered =
          c.registerPublic(
              "customer-encryption-chacha20-poly1305-sha512",
              1L,
              Client.decode64(cfg.getAsJsonArray("public_keys").get(4).getAsString(), 1568),
              null);
      JsonObject ex = c.encapsulate(s(registered, "key_id"));
      Client.ApiException denied =
          assertThrows(
              Client.ApiException.class,
              () ->
                  c.decapsulate(
                      s(registered, "key_id"), Client.decode64(s(ex, "ciphertext"), 1568)));
      assertEquals(403, denied.status);
      Client raw =
          new Client(
              "http://localhost",
              s(cfg, "token"),
              new Client.Options(s(cfg, "socket"), Duration.ofSeconds(30), false, true));
      JsonObject mk = raw.createKey("document-signing", 2L),
          message = new JsonObject(),
          payload = new JsonObject();
      payload.addProperty("fixture", "java");
      message.add("purpose", mk.get("context"));
      message.add("payload", payload);
      byte[] mb = message.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
      JsonObject ms = raw.signMessage(s(mk, "key_id"), mb);
      assertTrue(
          raw.verifyMessage(s(mk, "key_id"), mb, Client.decode64(s(ms, "signature"), 4627))
              .get("valid")
              .getAsBoolean());
      JsonObject temp = c.createKey("encryption-aes-sha384", 1L),
          rot = c.rotateKey(s(temp, "key_id"), "encryption-aes-sha512", 1L);
      c.disableKey(s(temp, "key_id"));
      c.deleteKey(s(temp, "key_id"));
      assertEquals(1, c.getKey(s(rot, "key_id")).get("profile_revision").getAsInt());
    } else {
      try (var paths = Files.list(output)) {
        for (Path path : paths.filter(p -> p.toString().endsWith(".json")).toList()) {
          JsonObject result = load(path);
          assertArrayEquals(doc, c.decryptDocument(cfg.getAsJsonObject("encchacha512"), result.getAsJsonObject("packetchacha512"), "customer=private".getBytes()));
          assertArrayEquals(doc, c.decryptDocument(cfg.getAsJsonObject("encchacha"), result.getAsJsonObject("packetchacha"), "customer=private".getBytes()));
          for (String n : List.of("384", "512")) {
            assertTrue(
                c.verifyDocument(
                    cfg.getAsJsonObject("sign" + n), doc, result.getAsJsonObject("signature" + n)));
            assertArrayEquals(
                doc,
                c.decryptDocument(
                    cfg.getAsJsonObject("enc" + n),
                    result.getAsJsonObject("packet" + n),
                    "customer=private".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
          }
        }
      }
    }
  }
}
