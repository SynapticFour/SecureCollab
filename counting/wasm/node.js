// SPDX-License-Identifier: Apache-2.0
// Node.js: load the file from disk, then offer the same functions, ready to use.
import { readFileSync } from "node:fs";
import { initSync } from "./encrypted_counting_wasm.js";

initSync({
  module: readFileSync(new URL("./encrypted_counting_wasm_bg.wasm", import.meta.url)),
});

export * from "./encrypted_counting_wasm.js";
