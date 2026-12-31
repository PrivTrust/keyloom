# Go SDK

Go 1.26+. ChaCha20-Poly1305 uses `golang.org/x/crypto`; other primitives and transport use the standard library. During local development add a replace directive to your application module:

```sh
go mod edit -require=github.com/PrivTrust/keyloom/sdk/go@v0.0.0
go mod edit -replace=github.com/PrivTrust/keyloom/sdk/go=/absolute/path/to/keyloom/sdk/go
```

```go
package main

import (
    "context"
    "os"
    "github.com/PrivTrust/keyloom/sdk/go"
)

func main() {
    token, err := os.ReadFile("local/secrets/client-token"); if err != nil { panic("credential unavailable") }
    client, err := keyloom.NewClient("http://localhost", string(token), keyloom.Options{
        UnixSocket: "/absolute/path/to/keyloom/local/run/api.sock",
    }); if err != nil { panic(err) }
    ctx := context.Background()
    key, err := client.CreateKey(ctx, "document-signing-private-sha512", 1); if err != nil { panic(err) }
    signature, err := client.SignDocument(ctx, key, []byte("document remains local")); if err != nil { panic(err) }
    valid, err := client.VerifyDocument(ctx, key, []byte("document remains local"), signature)
    if err != nil || !valid { panic("signature rejected") }
}
```

Revision `0` selects the active revision once on create/rotate; pass an explicit nonzero revision to pin a deployment-approved definition. Responses use `keyloom.Object` maps for additive API metadata; high-level helpers perform runtime crypto-policy checks. `APIError` carries `Status` and sanitized `Code`; `ErrProtocol` rejects unsupported/mismatched data. Omit `UnixSocket` for HTTPS. See the [shared guide](../README.md) for encryption/custody and provisional-format restrictions. Treat metadata maps as immutable while sharing between goroutines. No module tag has been published yet; the replace directive deliberately uses this checkout.

Call `client.Close()` to release idle connections. `APIError` preserves `context.Canceled` / `context.DeadlineExceeded` through `errors.Is`. Authentication failures return `ErrAuthentication`, which wraps `ErrProtocol`; entropy-acquisition failures use `ErrRandomness`. `DecryptDocument` and `DecryptLocal` require an explicit `expectedAAD []byte` argument from trusted application context (nil acknowledges empty context).

See [concurrency and async integration](../async.md) for bounded execution and cancellation guidance.
