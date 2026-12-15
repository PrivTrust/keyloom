# TypeScript / Node.js SDK

Node.js 22+. From the repository root: `npm ci --prefix sdk/typescript && npm run build --prefix sdk/typescript`. Install into an application with `npm install /absolute/path/to/keyloom/sdk/typescript` after building. This is an ESM package; browser transports are not included.

```typescript
import { readFileSync } from 'node:fs';
import { Client } from '@privtrust/keyloom';

const client = new Client('http://localhost', {
  token: readFileSync('local/secrets/client-token', 'utf8'),
  unixSocket: '/absolute/path/to/keyloom/local/run/api.sock',
});
const key = await client.createKey('document-signing-private-sha512', 1);
const signature = await client.signDocument(key, Buffer.from('document remains local'));
console.log(await client.verifyDocument(key, Buffer.from('document remains local'), signature));
```

Use your configured customer socket. Omit `unixSocket` for an HTTPS gateway; custom CA certificates can be supplied through `ca`. `APIError` carries `status` and sanitized `code`. `ProtocolError` rejects malformed/unsupported inputs or metadata. Responses have TypeScript interfaces, with runtime crypto-policy checks in the document helpers. See the [shared guide](../README.md) for local encryption, opt-in raw messages, custody and provisional-format review requirements. Do not mutate shared key/packet objects during asynchronous operations.

Call `client.close()` after use to release pooled connections. Timeout values must be finite, positive and at most 2,147,483,647 ms. `decryptDocument` and `decryptLocal` require an explicit expected AAD byte array from trusted application context. Both the wire decoder and local encryption helpers support the documented 16 MiB object bound.

See [concurrency and async integration](../async.md) for bounded execution and cancellation guidance.
