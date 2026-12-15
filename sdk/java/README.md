# Java SDK

JDK 17+ and Maven. From the repository root run `mvn -B -f sdk/java/pom.xml install`, then add `com.privtrust:keyloom-sdk:0.1.0` to your application's Maven dependencies. This installs into your local Maven cache; nothing is published to Maven Central.

```java
import com.privtrust.keyloom.Client;
import com.google.gson.JsonObject;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

Client client = new Client("http://localhost",
    Files.readString(Path.of("local/secrets/client-token")),
    new Client.Options("/absolute/path/to/keyloom/local/run/api.sock",
                       Duration.ofSeconds(30), false, false));
JsonObject key = client.createKey("document-signing-private-sha512", 1L);
byte[] document = "document remains local".getBytes(java.nio.charset.StandardCharsets.UTF_8);
JsonObject signature = client.signDocument(key, document);
boolean valid = client.verifyDocument(key, document, signature);
```

Use the configured customer socket; for HTTPS use the two-argument constructor and a gateway URL. Standard JDK trust stores govern HTTPS. `ApiException` carries `status` and sanitized `code`; `ProtocolException` rejects malformed/unsupported data. Responses are Gson JSON objects with runtime policy checks in document helpers. `null` revision selects the active definition once on create/rotate. Native Unix transport uses bounded HTTP/1.1 framing and a deadline, supports content-length/chunked responses without trailers, and does not follow redirects. See the [shared guide](../README.md) for local encryption, custody and provisional-format review requirements. Do not mutate key/packet objects while shared across threads.

`decryptDocument` and `decryptLocal` require a non-null expected AAD byte array from trusted application context (an empty array acknowledges no binding). Unix transport restores the caller interrupt flag and reports `canceled` when interrupted. Response errors expose the shared service codes and sanitized transport categories.

See [concurrency and async integration](../async.md) for bounded execution and cancellation guidance.
