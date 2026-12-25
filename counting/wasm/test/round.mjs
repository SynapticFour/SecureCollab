// SPDX-License-Identifier: Apache-2.0
// A whole round: key holders with the real program, answers in real browsers, server in Node.js.
//   node round.mjs chromium firefox webkit
// CHROME=/path uses an installed Chrome.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as playwright from "playwright";
import * as ec from "@synapticfour/encrypted-counting/node";

const browsers = process.argv.slice(2).length ? process.argv.slice(2) : ["chromium"];
const program = fileURLToPath(new URL("../../target/release/counting", import.meta.url));
const pkg = fileURLToPath(new URL("../pkg/", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "counting-"));
const board = join(dir, "board");
mkdirSync(board);
writeFileSync(join(dir, "pass"), "correct horse battery\n");

const run = (...args) => execFileSync(program, args, { encoding: "utf8" });
const own = (name) => ["--data", join(dir, name), "--passphrase-file", join(dir, "pass")];
const holder = (name, command, ...rest) => run("holder", command, ...own(name), "--board", board, ...rest);
const messages = () => readdirSync(board).map((f) => JSON.parse(readFileSync(join(board, f), "utf8")));
let count = 0;
const post = (message) => writeFileSync(join(board, `m${count++}.json`), JSON.stringify(message));
const refused = (code, f) =>
  assert.throws(f, (e) => e instanceof Error && e.code === code && e.message.length > 0);

// The page only serves the package. Its policy is as strict as a real page could have it.
const types = { ".js": "text/javascript", ".wasm": "application/wasm" };
const files = new Map(
  readdirSync(pkg)
    .filter((name) => types[extname(name)])
    .map((name) => [`/${name}`, { type: types[extname(name)], body: readFileSync(join(pkg, name)) }]),
);
const server = createServer((request, response) => {
  if (request.url === "/") {
    const policy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'";
    response.writeHead(200, { "content-type": "text/html", "content-security-policy": policy });
    return response.end("<!doctype html><title>test</title>");
  }
  const file = files.get(request.url);
  if (!file) return response.writeHead(404).end();
  response.writeHead(200, { "content-type": file.type });
  response.end(file.body);
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
const url = `http://127.0.0.1:${server.address().port}/`;

try {
  const names = ["Association", "Auditor", "Lawyer"];
  for (const name of names) run("holder", "init", ...own(name), "--name", name, "--card", join(dir, name + ".card"));
  const organiser = ec.newKey();
  const draft = {
    title: "Try",
    questions: [{ text: "Backup?" }, { text: "Staff?", options: ["few", "some", "many"] }],
    groups: ["small", "large"],
    min_group: 5,
  };
  const cards = names.map((n) => JSON.parse(readFileSync(join(dir, n + ".card"), "utf8")));
  refused("malformed", () => ec.signPlan({ ...draft, min_group: 4 }, cards, organiser.secret));
  post(ec.signPlan(draft, cards, organiser.secret));
  refused("missing", () => ec.readRound(messages()));
  for (const name of names) holder(name, "join", "--yes");
  for (let i = 0; i < 3; i++) for (const name of names) holder(name, "step");
  const info = ec.readRound(messages());
  assert.deepEqual(info.key_holders.map((h) => h.name), names);

  // Seven participants per browser.
  const members = [];
  const receipts = [];
  const expected = [0, [0, 0, 0]];
  for (const name of browsers) {
    const browser = await playwright[name].launch(
      name === "chromium" && process.env.CHROME ? { executablePath: process.env.CHROME } : {},
    );
    const page = await browser.newPage();
    const problems = [];
    page.on("pageerror", (e) => problems.push(e.message));
    await page.goto(url);
    for (let i = 0; i < 7; i++) {
      const answers = [i % 3 === 0, draft.questions[1].options[i % 2]];
      expected[0] += answers[0] ? 1 : 0;
      expected[1][i % 2]++;
      const sent = await page.evaluate(
        async ([messages, answers]) => {
          const ec = await import("/encrypted_counting_wasm.js");
          await ec.default();
          const { secret, key } = ec.newKey();
          const start = performance.now();
          const upload = ec.makeUpload(messages, secret, "small", answers);
          let code = "";
          try {
            ec.makeUpload(messages, secret, "small", ["yes", "few"]);
          } catch (e) {
            code = e.code;
          }
          return { ...upload, key, code, ms: performance.now() - start };
        },
        [messages(), answers],
      );
      assert.equal(sent.code, "malformed");
      assert.equal(sent.receipt, ec.messageId(sent.message));
      ec.checkUpload(messages(), sent.message);
      const changed = { ...sent.message, body: sent.message.body.replace(/.$/, "A") };
      assert.throws(() => ec.checkUpload(messages(), changed));
      post(sent.message);
      receipts.push(sent.receipt);
      members.push({ name: `${name} ${i}`, group: "small", key: sent.key });
      if (i === 6) console.log(`${name} ${browser.version()}: ${sent.ms.toFixed(0)} ms per upload`);
    }
    assert.deepEqual(problems, []);
    await browser.close();
  }

  refused("missing", () => ec.readUploads(messages()));
  post(ec.signClosing(messages(), organiser.secret, members, receipts));
  for (const name of names) holder(name, "confirm", "--yes");
  const uploads = ec.readUploads(messages());
  assert.deepEqual(uploads.accepted, [...receipts].sort(byBytes));
  assert.deepEqual(uploads.confirmed_by, names);
  refused("missing", () => ec.readOutcome(messages()));
  for (const name of names.slice(0, 2)) holder(name, "open", "--yes");

  const outcome = ec.readOutcome(messages());
  assert.deepEqual(outcome.exact[0].counts, [[expected[0]], expected[1]]);
  assert.deepEqual(outcome.exact[1].counts, null);
  assert.deepEqual(outcome, JSON.parse(run("check", "--board", board, "--exact-json")));
  console.log(`${receipts.length} answers counted, the same in Node.js and in the program`);
} finally {
  server.close();
  rmSync(dir, { recursive: true });
}

// Ids are sorted by their bytes, not by their text.
function byBytes(a, b) {
  return Buffer.compare(Buffer.from(a, "base64url"), Buffer.from(b, "base64url"));
}
