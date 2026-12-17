# encrypted-counting for browsers and Node.js

**Not reviewed by an independent cryptographer. Do not use it with real answers.**

```ts
import init, { newKey, readRound, makeUpload } from "@synapticfour/encrypted-counting";

await init(); // loads the WebAssembly file next to the script

const { secret, key } = newKey(); // `secret` stays on this device, `key` goes to the organiser
const info = readRound(messages); // checks plan and joint key
const { message, receipt } = makeUpload(messages, secret, "small", [true, "10 to 49"]);
```

On a server, `@synapticfour/encrypted-counting/node` offers the same functions without `init`:
`checkUpload` when an upload arrives, `readUploads` for the list, `readOutcome` for the result.

`messages` are all signed messages of the round, as they were received. Store them unchanged.
Every function checks them again and throws an `Error` with a `code`.
