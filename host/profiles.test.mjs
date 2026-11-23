// Profiles (host/profiles.mjs): a signed record per person, the latest winning the same way everywhere.
//   node --test host/profiles.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { blake3 } from "../try/vendor/prism-code/src/blake3.mjs";
import { hex } from "./event.mjs";
import { NAME_MAX, profileBook, profileBytes } from "./profiles.mjs";

const hash = (b) => blake3(b);
const id = (t) => hash(new TextEncoder().encode(t));

/** Devices sign with their own P-256 key; anyone checks against the register; `removed` devices fail the verdict. */
function world() {
  const register = new Map();
  const removed = new Set();
  const verdict = async (who, by) => register.get(hex(by))?.identity === hex(who) && !removed.has(hex(by));
  const verify = async (bytes, signature, who, by) => {
    const entry = register.get(hex(by));
    return Boolean(entry) && entry.identity === hex(who) && crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, entry.publicKey, signature, bytes);
  };
  async function device(person, name, saved = []) {
    const identity = id(person), deviceId = id(name);
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    register.set(hex(deviceId), { identity: hex(identity), publicKey: pair.publicKey });
    const signer = { sign: async (b) => new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, b)), verify };
    const kept = { records: saved };
    const book = profileBook({ hash, signer, verdict, identity, device: deviceId, saved, save: (r) => { kept.records = r; } });
    await book.ready;
    return { identity, device: deviceId, book, kept };
  }
  return { device, removed };
}

test("a person's profile reaches others as they set it, and the newest counter wins", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  const ben = await w.device("ben", "ben laptop");
  const picture = id("a picture");
  const first = await ada.book.set({ name: "Ada", picture });
  assert.equal(await ben.book.receive(first), true);
  assert.deepEqual(ben.book.of(ada.identity), { name: "Ada", picture });
  assert.equal(ben.book.pictured(picture), true);
  const second = await ada.book.set({ name: "Ada L." });
  assert.equal(second.counter, 1);
  assert.equal(await ben.book.receive(second), true);
  assert.equal(await ben.book.receive(first), false); // an older record changes nothing
  assert.deepEqual(ben.book.of(ada.identity), { name: "Ada L.", picture: null });
  assert.equal(ben.book.pictured(picture), false);
});

test("two devices that set the same counter agree: the lower BLAKE3 of the record wins on every peer", async () => {
  const w = world();
  const laptop = await w.device("ada", "ada laptop");
  const phone = await w.device("ada", "ada phone");
  const ben = await w.device("ben", "ben laptop");
  const cy = await w.device("cy", "cy laptop");
  const a = await laptop.book.set({ name: "From the laptop" });
  const b = await phone.book.set({ name: "From the phone" });
  assert.equal(a.counter, b.counter);
  for (const r of [a, b]) await ben.book.receive(r);
  for (const r of [b, a]) await cy.book.receive(r);
  const winner = hex(hash(profileBytes(a))) < hex(hash(profileBytes(b))) ? a.name : b.name;
  assert.equal(ben.book.of(laptop.identity).name, winner);
  assert.equal(cy.book.of(laptop.identity).name, winner);
  // The next change from either device is higher than both.
  await phone.book.receive(a);
  assert.equal((await phone.book.set({ name: "Later" })).counter, a.counter + 1);
});

test("a record signed by another person's device, a removed device, or changed after signing is refused", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  const eve = await w.device("eve", "eve laptop");
  const ben = await w.device("ben", "ben laptop");
  const real = await ada.book.set({ name: "Ada" });
  const forged = await eve.book.set({ name: "Not Ada" });
  assert.equal(await ben.book.receive({ ...forged, identity: ada.identity, counter: 9 }), false);
  assert.equal(await ben.book.receive({ ...real, name: "Changed", counter: 5 }), false);
  assert.equal(await ben.book.receive({ ...real, picture: new Uint8Array(32) }), false); // a zero picture is "none", written as null
  w.removed.add(hex(ada.device));
  assert.equal(await ben.book.receive(real), false);
  assert.equal(ben.book.of(ada.identity), null);
});

test("a name over 64 bytes, or not in NFC, is not signed", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  await assert.rejects(ada.book.set({ name: "x".repeat(NAME_MAX + 1) }));
  await assert.rejects(ada.book.set({ name: "é" })); // NFD: e and a combining accent
  assert.equal((await ada.book.set({ name: "é".repeat(32) })).name.length, 32); // 64 bytes exactly
});

test("profiles held are known again after a reload", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  const ben = await w.device("ben", "ben laptop");
  await ben.book.receive(await ada.book.set({ name: "Ada" }));
  const again = await w.device("ben", "ben laptop", ben.kept.records);
  assert.equal(again.book.of(ada.identity).name, "Ada");
});
