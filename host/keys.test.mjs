// The keyring (host/keys.mjs): who gets a sender's secret, late devices caught up, removal, forgery,
// and keys that survive a reload. The signer here is a P-256 key per device in one shared register.
//   node --test host/keys.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { blake3 } from "../try/vendor/prism-code/src/blake3.mjs";
import { hex } from "./event.mjs";
import { keyring } from "./keys.mjs";

const hash = (b) => blake3(b);
const text = (t) => new TextEncoder().encode(t);
const id = (t) => hash(text(t));
const room = id("room");

/** Devices sign with their own P-256 key; anyone checks against the register; `removed` devices fail the verdict. */
function world() {
  const register = new Map(); // device hex -> { identity hex, publicKey }
  const removed = new Set();
  const verdict = async (who, by) => register.get(hex(by))?.identity === hex(who) && !removed.has(hex(by));
  const verify = async (bytes, signature, who, by) => {
    const entry = register.get(hex(by));
    return Boolean(entry) && entry.identity === hex(who) && signature instanceof Uint8Array
      && crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, entry.publicKey, signature, bytes);
  };
  // Who holds which epoch: identity hex -> [joinedAt, leftAt].
  const spans = new Map();
  const recipients = async (_room, epoch) => [...spans].filter(([, [j, l]]) => j <= epoch && epoch < l).map(([i]) => i);
  async function device(person, name, saved = [], seedName = name) {
    const identity = id(person), deviceId = id(name);
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    register.set(hex(deviceId), { identity: hex(identity), publicKey: pair.publicKey });
    const signer = { sign: async (b) => new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, b)), verify };
    const kept = { wraps: saved };
    const ring = keyring({ hash, signer, verdict, identity, device: deviceId, seed: id("seed " + seedName), recipients, saved, save: (w) => { kept.wraps = w; } });
    await ring.ready;
    return { identity, device: deviceId, ring, kept };
  }
  return { device, spans, removed, register };
}

/** Passes every wrap and record each ring makes or holds to the others, as members meeting would. */
async function meet(...sides) {
  for (const a of sides) for (const b of sides) if (a !== b) await b.ring.learn(await a.ring.record());
  for (const a of sides) for (const w of a.ring.wrapsOf(room)) for (const b of sides) if (b !== a) await b.ring.receive(w);
}

test("a sender's secret reaches every device of the epoch's holders, and no one else", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  const adaPhone = await w.device("ada", "ada phone");
  const ben = await w.device("ben", "ben laptop");
  const cy = await w.device("cy", "cy laptop");
  w.spans.set(hex(ada.identity), [0, Infinity]);
  w.spans.set(hex(ben.identity), [0, Infinity]);
  await meet(ada, adaPhone, ben, cy);
  const sealed = await ada.ring.seal(room, 1, text("hello"));
  await meet(ada, adaPhone, ben, cy);
  for (const side of [ada, adaPhone, ben]) assert.deepEqual(await side.ring.open(sealed, ada.identity), text("hello"));
  assert.equal(await cy.ring.open(sealed, ada.identity), null);
  assert.equal(cy.ring.holds(sealed), false);
  // Cy keeps the wraps it was given to pass on, though none opens for it.
  assert.ok(cy.ring.wrapsOf(room).length >= 3);
});

test("a device whose record arrives after the message is caught up", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  const ben = await w.device("ben", "ben laptop");
  w.spans.set(hex(ada.identity), [0, Infinity]);
  w.spans.set(hex(ben.identity), [0, Infinity]);
  const sealed = await ada.ring.seal(room, 1, text("before we met"));
  assert.equal(await ben.ring.open(sealed, ada.identity), null);
  await meet(ada, ben);
  assert.deepEqual(await ben.ring.open(sealed, ada.identity), text("before we met"));
});

test("a member removed at an epoch reads earlier epochs and none after; a joiner reads none before", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  const ben = await w.device("ben", "ben laptop");
  const cy = await w.device("cy", "cy laptop");
  w.spans.set(hex(ada.identity), [0, Infinity]);
  w.spans.set(hex(ben.identity), [0, 2]); // removed by the change that starts epoch 2
  w.spans.set(hex(cy.identity), [2, Infinity]); // joined by it
  await meet(ada, ben, cy);
  const one = await ada.ring.seal(room, 1, text("one"));
  const two = await ada.ring.seal(room, 2, text("two"));
  await meet(ada, ben, cy);
  assert.deepEqual(await ben.ring.open(one, ada.identity), text("one"));
  assert.equal(await ben.ring.open(two, ada.identity), null);
  assert.equal(await cy.ring.open(one, ada.identity), null);
  assert.deepEqual(await cy.ring.open(two, ada.identity), text("two"));
});

test("a wrap or record signed by another device, or a removed one, is refused; a key opens only for its sender", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  const ben = await w.device("ben", "ben laptop");
  const eve = await w.device("eve", "eve laptop");
  w.spans.set(hex(ada.identity), [0, Infinity]);
  w.spans.set(hex(ben.identity), [0, Infinity]);
  await meet(ada, ben, eve);
  const sealed = await ada.ring.seal(room, 1, text("hello"));
  const [toBen] = ada.ring.wrapsOf(room).filter((x) => hex(x.to) === hex(ben.device));
  // Eve re-signs Ada's wrap as her own device: the key names Ada's device, so it is refused.
  const resigned = { ...toBen, signature: new Uint8Array(64) };
  assert.equal(await ben.ring.receive(resigned), false);
  // A record whose key Eve swapped for her own is refused too.
  const record = await ada.ring.record();
  const swapped = { ...record, publicKey: eve.ring.publicKey };
  const fresh = await w.device("fay", "fay laptop");
  assert.equal(await fresh.ring.learn(swapped), false);
  // The real wrap opens; the content opens only as Ada's.
  assert.equal(await ben.ring.receive(toBen), true);
  assert.deepEqual(await ben.ring.open(sealed, ada.identity), text("hello"));
  assert.equal(await ben.ring.open(sealed, eve.identity), null);
  // Once Ada's device is removed, her later wraps are refused.
  w.removed.add(hex(ada.device));
  const later = await ada.ring.seal(room, 2, text("after"));
  const [late] = ada.ring.wrapsOf(room).filter((x) => hex(x.to) === hex(ben.device) && x.epoch === 2);
  assert.equal(await ben.ring.receive(late), false);
  assert.equal(await ben.ring.open(later, ada.identity), null);
});

test("after a reload the same device opens what was wrapped to it, and its own secrets", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  const ben = await w.device("ben", "ben laptop");
  w.spans.set(hex(ada.identity), [0, Infinity]);
  w.spans.set(hex(ben.identity), [0, Infinity]);
  await meet(ada, ben);
  const sealed = await ada.ring.seal(room, 1, text("kept"));
  await meet(ada, ben);
  const benAgain = await w.device("ben", "ben laptop", ben.kept.wraps, "ben laptop");
  assert.deepEqual(await benAgain.ring.open(sealed, ada.identity), text("kept"));
  const adaAgain = await w.device("ada", "ada laptop", ada.kept.wraps, "ada laptop");
  assert.deepEqual(await adaAgain.ring.open(sealed, ada.identity), text("kept"));
  // Its secret for the epoch is the one it had: a second message in epoch 1 opens with the first's key.
  const again = await adaAgain.ring.seal(room, 1, text("again"));
  assert.deepEqual(again.subarray(1, 33), sealed.subarray(1, 33));
  // Another seed opens nothing.
  const thief = await w.device("ben", "ben laptop", ben.kept.wraps, "someone else");
  assert.equal(await thief.ring.open(sealed, ada.identity), null);
});

test("a room's meeting topics come from its epoch's secrets: holders share them, others and later epochs do not", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  const ben = await w.device("ben", "ben laptop");
  const cy = await w.device("cy", "cy laptop");
  w.spans.set(hex(ada.identity), [0, Infinity]);
  w.spans.set(hex(ben.identity), [0, 2]);
  await meet(ada, ben, cy);
  for (const side of [ada, ben]) await side.ring.ensure(room, 1);
  await meet(ada, ben, cy);
  const seeds = (side, epoch) => side.ring.topicSeeds(room, epoch).map(hex);
  assert.equal(seeds(ada, 1).length, 2); // Ada's secret and Ben's
  assert.deepEqual(seeds(ben, 1), seeds(ada, 1));
  assert.deepEqual(seeds(cy, 1), []); // Cy holds no secret of the room
  // A seed is not the key's id, which sealed content shows.
  const ids = ada.ring.wrapsOf(room).map((x) => hex(x.id));
  assert.equal(seeds(ada, 1).some((s) => ids.includes(s)), false);
  // Ben is gone at epoch 2: Ada's new secret is not wrapped to him, so he cannot name its topic.
  await ada.ring.ensure(room, 2);
  await meet(ada, ben, cy);
  assert.equal(seeds(ada, 2).length, 1);
  assert.deepEqual(seeds(ben, 2), []);
});

test("a device that makes its seed again is wrapped to again, old secrets too; an older record replayed changes nothing", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop");
  const ben = await w.device("ben", "ben laptop");
  w.spans.set(hex(ada.identity), [0, Infinity]);
  w.spans.set(hex(ben.identity), [0, Infinity]);
  await meet(ada, ben);
  const before = await ada.ring.seal(room, 1, text("before the wipe"));
  await meet(ada, ben);
  const oldRecord = await ben.ring.record();
  // Ben's browser loses its seed; the same device makes a new one, with a later record.
  await new Promise((r) => setTimeout(r, 5));
  const benAgain = await w.device("ben", "ben laptop", [], "ben laptop, again");
  assert.equal(await benAgain.ring.open(before, ada.identity), null); // the old wraps are to the old key
  await meet(ada, benAgain);
  assert.deepEqual(await benAgain.ring.open(before, ada.identity), text("before the wipe"));
  const after = await ada.ring.seal(room, 1, text("after"));
  await meet(ada, benAgain);
  assert.deepEqual(await benAgain.ring.open(after, ada.identity), text("after"));
  // The old record, replayed, is older than the one held: nothing goes back to the old key.
  assert.equal(await ada.ring.learn(oldRecord), false);
  const later = await ada.ring.seal(room, 2, text("later"));
  await meet(ada, benAgain);
  assert.deepEqual(await benAgain.ring.open(later, ada.identity), text("later"));
});
