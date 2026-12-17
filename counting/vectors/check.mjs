// SPDX-License-Identifier: Apache-2.0
// A second, independent reader of the message format. Written from PROTOCOL.md, without the Rust
// code and without any package:  node check.mjs
// It checks signatures, ids, hashes and who may say what. It does not check the proofs.
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

const file = JSON.parse(readFileSync(new URL("round.json", import.meta.url), "utf8"));
const raw = (text) => Buffer.from(text, "base64url");
const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest("base64url");
const text = (s) => Buffer.from(s, "utf8");

const signedBytes = (m) => {
  const body = raw(m.body);
  return Buffer.concat([text(`${Buffer.byteLength(m.type)} ${m.type} ${body.length} `), body]);
};
const valid = (m) => {
  const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: m.key }, format: "jwk" });
  return verify(null, signedBytes(m), key, raw(m.signature));
};
const id = (m) => sha256(signedBytes(m), raw(m.key));

const all = file.messages.map((m, i) => {
  assert(valid(m), `message ${i}: signature`);
  assert.equal(id(m), file.ids[i], `message ${i}: id`);
  return { ...m, id: id(m), content: JSON.parse(raw(m.body).toString("utf8")) };
});
file.bad_signatures.forEach((m, i) => assert(!valid(m), `bad signature ${i} must not be valid`));
const of = (type) => all.filter((m) => m.type === `counting/1/${type}`);

const [plan] = of("plan");
const holders = plan.content.key_holders.map((h) => h.signing_key);
for (const type of ["commit", "reveal", "deal", "ready", "confirm", "contribution"]) {
  assert(of(type).length > 0 && of(type).every((m) => holders.includes(m.key)), type);
}

// The round: plan and public keys, named alike by all three.
const { keys } = of("ready")[0].content;
assert.equal(new Set(of("ready").map((m) => m.key)).size, 3);
of("ready").forEach((m) => assert.deepEqual(m.content, { plan: plan.id, keys }));
const round = sha256(text("counting/1/round"), raw(plan.id), ...keys.map(raw));
assert.equal(round, file.outcome.round);

// The list: the closing and the uploads that count, sorted by bytes.
const [closing] = of("closing");
assert.equal(closing.key, plan.key);
const group = new Map(closing.content.members.map((m) => [m.key, m.group]));
const accepted = of("upload")
  .filter((m) => closing.content.uploads.includes(m.id) && m.content.round === round)
  .filter((m) => group.get(m.key) === m.content.group)
  .map((m) => m.id)
  .sort((a, b) => Buffer.compare(raw(a), raw(b)));
assert.equal(accepted.length, file.outcome.accepted);
assert.equal(of("upload").length - accepted.length, file.outcome.rejected);
of("confirm").forEach((m) => {
  assert.deepEqual([m.content.round, m.content.closing], [round, closing.id]);
  assert.deepEqual(m.content.accepted, accepted);
});
const list = sha256(text("counting/1/list"), raw(closing.id), ...accepted.map(raw));
assert.equal(list, file.outcome.list);
of("contribution").forEach((m) => assert.equal(m.content.list, list));

console.log(`${all.length} messages checked by the second reader`);
