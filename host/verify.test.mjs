// Verifying a contact (host/verify.mjs).
//   node --test host/verify.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { blake3 } from "../try/vendor/prism-code/src/blake3.mjs";
import { hex } from "./event.mjs";
import { linkNames, safetyCode, verificationStands, verifiedRecord, verifyLink } from "./verify.mjs";

const hash = (bytes) => blake3(bytes);
const id = (name) => hash(new TextEncoder().encode(`identity ${name}`));
const [ada, ben, cy] = [id("ada"), id("ben"), id("cy")];

test("both sides compute one code of six groups of five digits, and another id gives another code", () => {
  const code = safetyCode(hash, ada, ben);
  assert.match(code, /^\d{5}( \d{5}){5}$/);
  assert.equal(safetyCode(hash, ben, ada), code);
  assert.notEqual(safetyCode(hash, ada, cy), code);
  assert.notEqual(safetyCode(hash, cy, ben), code);
  // The code is this exact function of the two ids: a change of label, order or grouping changes it.
  const [low, high] = hex(ada) < hex(ben) ? [ada, ben] : [ben, ada];
  const digest = hash(Uint8Array.from([...new TextEncoder().encode("uor-comms verify v1"), ...low, ...high]));
  const first = digest.subarray(0, 5).reduce((n, b) => n * 256n + BigInt(b), 0n) % 100000n;
  assert.equal(code.slice(0, 5), String(first).padStart(5, "0"));
});

test("a scanned link verifies only the id it names", () => {
  const link = verifyLink(ben);
  assert.equal(link, `uor-verify:1:${hex(ben)}`);
  assert.equal(linkNames(link, ben), true);
  assert.equal(linkNames(` ${link}\n`, ben), true);
  assert.equal(linkNames(link, cy), false);
  for (const bad of ["", null, hex(ben), `uor-verify:2:${hex(ben)}`, `uor-verify:1:${hex(ben).slice(2)}`, `uor-verify:1:${hex(ben).toUpperCase()}`]) {
    assert.equal(linkNames(bad, ben), false, String(bad));
  }
});

test("a verification stands while one device from then is still the person's, and ends when none is", () => {
  const record = verifiedRecord({ identity: ben, devices: ["d2", "d1", "d1"], at: 1_800_000_000_000 });
  assert.deepEqual(record, { kind: "uor-comms/verified/1", identity: hex(ben), devices: ["d1", "d2"], at: 1_800_000_000_000 });
  assert.equal(verificationStands(record, ["d1", "d2"]), true);
  assert.equal(verificationStands(record, ["d2", "d3"]), true); // a device was linked and another removed
  assert.equal(verificationStands(record, ["d3"]), false); // every device from then is gone: recovered, or replaced
  assert.equal(verificationStands(record, []), false);
  assert.equal(verificationStands(null, ["d1"]), false);
  assert.equal(verificationStands({ ...record, kind: "something else" }, ["d1"]), false);
  // Nobody is verified before a device of theirs is known.
  assert.equal(verifiedRecord({ identity: ben, devices: [], at: 1 }), null);
});
