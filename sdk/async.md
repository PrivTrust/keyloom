# Concurrency and async integration

Keyloom supports concurrent customer calls, but the SDKs do not all expose the same execution model. Network deadlines do not roll back server operations. A timeout, canceled future or lost connection may follow a completed signature, key creation or rotation; never automatically retry mutations on that basis.

| SDK | Execution model | Integration with an event loop |
| --- | --- | --- |
| Python | Synchronous methods; at most eight in-flight transport workers per client | Offload the complete helper with `asyncio.to_thread` or a bounded executor |
| TypeScript / Node.js | Promise-based HTTP; synchronous local hashing, KDF, AES and encoding | Use a bounded worker-thread pool for whole document helpers or local crypto |
| Go | Synchronous calls suitable for goroutines; accepts `context.Context` | Bound goroutine concurrency and cancel through the request context |
| Rust native | Blocking HTTP and local crypto | Construct, use and drop the client on a blocking worker, outside the async runtime |
| Java | Blocking public methods; internal HTTP/Unix workers | Use a bounded executor; do not call directly on event-loop threads |
| Browser / WASM | Fetch is asynchronous; Rust/WASM crypto and encoding are synchronous | Initialize and use the WASM module inside a Web Worker for large documents |

## Python

A synchronous method still blocks its calling thread even though transport work runs on an internal worker. For an asyncio application:

```python
import asyncio
from keyloom import Client

async def sign_document(client, key, document):
    return await asyncio.to_thread(client.sign_document, key, document)
```

Use application backpressure before submitting work: a bounded executor or an application semaphore. The client's eight-worker limit bounds transport work, not all threads or queued jobs in the application. For CPU-heavy Python cryptographic/encoding work, choose the executor model appropriate to the runtime and workload.

Canceling an asyncio task does not stop a running thread or undo a server operation. `client.close()` permanently closes that shared client, wakes active callers and capacity waiters with `canceled`, and closes known sockets. It affects **all** calls sharing that client; it is not a per-request cancel API. A DNS/connect worker that cannot yet be interrupted retains its capacity reservation until it exits, and must not send a late request. Closing a client does not wait for that OS work to terminate.

## Rust

Offload the complete lifetime of the blocking client, including its construction and destruction. Creating or dropping a blocking reqwest client inside an async runtime can panic; moving only one HTTP call is insufficient.

```rust,no_run
use keyloom_sdk::{Client, Options};

async fn discover(token: String) -> Result<serde_json::Value, String> {
    tokio::task::spawn_blocking(move || {
        let client = Client::new("https://gateway.example", token, Options::default())?;
        client.profiles()
    })
    .await
    .map_err(|_| "blocking worker failed".to_owned())?
    .map_err(|_| "Keyloom request failed".to_owned())
}
```

The application supplies Tokio and its runtime. Bound submitted work with an application semaphore or a fixed worker service. Aborting the async join handle does not stop an already running blocking task. Reuse a blocking client on dedicated workers where appropriate; never hold an application mutex across an await while a worker needs the same mutex.

## Node.js and browsers

`async` and Promise return types do not move local cryptography off the current thread. Hashing a large document, AES processing and packet/base64 encoding can delay other requests, timers and UI rendering. SDK HTTP deadlines also depend on event-loop scheduling and cannot preempt synchronous CPU work.

For Node.js servers, create a fixed-size `node:worker_threads` pool with a bounded input queue and explicit overload rejection. Run complete SDK document helpers inside those workers, or do the KEM request asynchronously and offload the local crypto step. Create and close each SDK client in its owning worker. Correlate replies by job identifier; settle every pending job on worker error/exit. Do not launch an unbounded worker per incoming request.

For browsers, initialize the generated WASM module and `BrowserClient` inside a Web Worker, then exchange jobs and results using `postMessage`. This keeps document processing on the customer's system while leaving the UI thread free. Use a bounded queue and handle worker errors. The Fetch adapter has request deadlines, but no public per-request abort or client-wide close method; terminating a worker does not prove a remote operation was canceled.

Keep submitted key metadata, packets, documents and AAD immutable until completion. Structured cloning creates copies; transferring an owned ArrayBuffer moves ownership and detaches the sender's buffer. Do not transfer a pooled Node Buffer backing store or allow another thread to mutate a SharedArrayBuffer during cryptographic processing.

Node `Client.close()` permanently rejects future requests and cancels both active and agent-queued requests. Queued mutations must not be dispatched after close. Requests already transmitted can still complete on the server, regardless of the client reporting cancellation.

## Go and Java

Use Go request contexts for cancellation and deadlines. `Client.Close()` releases idle connections; it does not cancel active operations or permanently disable the Go client. Bound goroutine concurrency in the calling application. Caller-owned maps and byte slices must not be mutated while requests or local helpers use them.

For Java, submit synchronous SDK methods to a bounded executor, such as a `ThreadPoolExecutor` with a fixed worker count, an `ArrayBlockingQueue` and an explicit rejection policy. A `CompletableFuture` wrapper alone does not make the underlying method nonblocking. Do not assume canceling a CompletableFuture interrupts its executing task. SDK request deadlines and interruption handling remain important, and cancellation cannot roll back a server mutation. Treat Gson metadata and byte arrays as immutable while shared.

## Server coordination

Cryptographic execution runs on blocking workers, with shared lifecycle admission so independent operations can overlap. Fixed-size tenant/key lock stripes allow shared key use while serializing disable, delete, rotation and replacement registration against use of the affected key. Hash collisions may serialize unrelated keys; the lock collection never grows with request count.

Sealing, unsealing and shutdown take exclusive lifecycle access. Seal/shutdown close admission before waiting; queued key operations recheck availability before doing work. A guarded worker panic closes admission, releases its shared guards and drains the remaining operations before clearing wrapping-key memory. No guard is held across an async await.

SQLite access and durable audit writes remain serialized. Parallel cryptography does not imply unlimited throughput: worker limits, storage latency, CPU and locked-memory budgets still apply. A stuck worker or storage call can delay draining; no bounded shutdown or safe forced termination is promised.
