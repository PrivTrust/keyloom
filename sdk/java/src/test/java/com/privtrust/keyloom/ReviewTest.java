package com.privtrust.keyloom;

import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.*;
import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.nio.channels.*;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.*;
import org.junit.jupiter.api.Test;

public class ReviewTest {
  JsonObject fixture(String name) throws Exception {
    return JsonParser.parseString(
            Files.readString(Path.of(System.getProperty("keyloom.fixtures", "../fixtures"), name)))
        .getAsJsonObject();
  }

  @Test
  void sizeAADMetadata() throws Exception {
    JsonObject c = fixture("local-aes-v1.json").getAsJsonArray("cases").get(0).getAsJsonObject(),
        key = c.getAsJsonObject("key"),
        exchange = c.getAsJsonObject("exchange"),
        packet = c.getAsJsonObject("packet");
    byte[] doc = new byte[Client.MAX_OBJECT_BYTES], aad = "invoice:123".getBytes();
    Arrays.fill(doc, (byte) 120);
    JsonObject p = Client.encryptLocal(key, exchange, doc, aad);
    assertArrayEquals(doc, Client.decryptLocal(key, exchange, p, aad));
    assertThrows(
        Client.ProtocolException.class,
        () -> Client.decryptLocal(key, exchange, p, "invoice:456".getBytes()));
    JsonObject other =
        Client.encryptLocal(key, exchange, "other record".getBytes(), "invoice:456".getBytes());
    Client client =
        new Client(
            "http://localhost",
            "fixture",
            new Client.Options(
                "/tmp/keyloom-unexpected-review-socket", Duration.ofSeconds(1), false, false));
    assertThrows(Client.ProtocolException.class, () -> client.decryptDocument(key, other, aad));
    key.getAsJsonObject("encryption_parameters").addProperty("label", "old");
    exchange.getAsJsonObject("encryption_parameters").addProperty("label", "new");
    byte[] expected = Client.decode64(packet.get("aad").getAsString(), -1);
    assertDoesNotThrow(() -> Client.decryptLocal(key, exchange, packet, expected));
    exchange.getAsJsonObject("encryption_parameters").addProperty("nonce_bytes", 16);
    assertThrows(
        Client.ProtocolException.class, () -> Client.decryptLocal(key, exchange, packet, expected));
  }

  @Test
  void sharedServiceCodes() throws Exception {
    List<String> codes = new ArrayList<>();
    for (JsonElement e : fixture("errors-v1.json").getAsJsonArray("service_codes"))
      codes.add(e.getAsString());
    assertEquals(new TreeSet<>(codes), new TreeSet<>(Client.SERVICE_ERROR_CODES));
    AtomicInteger index = new AtomicInteger();
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/",
        ex -> {
          int i = index.getAndIncrement();
          String code = i < codes.size() ? codes.get(i) : "secret_token";
          byte[] b = ("{\"error\":\"" + code + "\"}").getBytes();
          ex.sendResponseHeaders(503, b.length);
          ex.getResponseBody().write(b);
          ex.close();
        });
    server.start();
    try {
      Client c =
          new Client(
              "http://127.0.0.1:" + server.getAddress().getPort(),
              "fixture",
              new Client.Options(null, Duration.ofSeconds(3), true, false));
      codes.add("http_error");
      for (String expected : codes) {
        Client.ApiException e = assertThrows(Client.ApiException.class, c::profiles);
        assertEquals(expected, e.code);
      }
    } finally {
      server.stop(0);
    }
  }

  @Test
  void unixInterruptPreserved() throws Exception {
    Path dir = Files.createTempDirectory("keyloom-interrupt-");
    Path socket = dir.resolve("api.sock");
    try (ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
      listener.bind(UnixDomainSocketAddress.of(socket));
      AtomicReference<Throwable> failure = new AtomicReference<>();
      Thread caller =
          new Thread(
              () -> {
                try {
                  new Client(
                          "http://localhost",
                          "fixture",
                          new Client.Options(
                              socket.toString(), Duration.ofSeconds(5), false, false))
                      .profiles();
                  failure.set(new AssertionError("unexpected success"));
                } catch (Client.ApiException e) {
                  if (!Thread.currentThread().isInterrupted() || !e.code.equals("canceled"))
                    failure.set(new AssertionError("lost interrupt"));
                }
              });
      caller.start();
      try (SocketChannel accepted = listener.accept()) {
        Thread.sleep(30);
        caller.interrupt();
        caller.join(2000);
        assertFalse(caller.isAlive());
        assertNull(failure.get());
      }
    } finally {
      Files.deleteIfExists(socket);
      Files.delete(dir);
    }
  }
}
