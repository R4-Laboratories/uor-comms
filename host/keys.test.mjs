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
  async function device(person, name, saved = [], seedName = name, { vault = false, savedCopies = [] } = {}) {
    const identity = id(person), deviceId = id(name);
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    register.set(hex(deviceId), { identity: hex(identity), publicKey: pair.publicKey });
    const signer = { sign: async (b) => new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, b)), verify };
    const kept = { wraps: saved, copies: savedCopies };
    const ring = keyring({ hash, signer, verdict, identity, device: deviceId, seed: id("seed " + seedName), recipients, saved, save: (w) => { kept.wraps = w; },
      ...(vault ? { vault: await vaultOf(person), savedCopies, saveCopies: (c) => { kept.copies = c; } } : {}) });
    await ring.ready;
    return { identity, device: deviceId, ring, kept };
  }
  return { device, spans, removed, register };
}

/**
 * A stand-in for sealing to a person's own id: one AES-GCM key per person, which every device of theirs
 * holds and nobody else does, as the id's private boundary key is.
 */
async function vaultOf(person) {
  const key = await crypto.subtle.importKey("raw", id("vault " + person), "AES-GCM", false, ["encrypt", "decrypt"]);
  return {
    seal: async (bytes) => {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      return Uint8Array.from([...iv, ...new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes))]);
    },
    open: async (bytes) => new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.subarray(0, 12) }, key, bytes.subarray(12))),
  };
}

/** Passes every copy each ring holds to the others, as members meeting would. */
async function meetCopies(...sides) {
  for (const a of sides) for (const c of a.ring.copiesOf(room)) for (const b of sides) if (b !== a) await b.ring.receiveCopy(c);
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

test("copies: a person's new device reads history from copies members kept, with no sender online; nobody else opens them", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop", [], "ada laptop", { vault: true });
  const ben = await w.device("ben", "ben laptop", [], "ben laptop", { vault: true });
  const cy = await w.device("cy", "cy laptop", [], "cy laptop", { vault: true });
  for (const p of [ada, ben, cy]) w.spans.set(hex(p.identity), [0, Infinity]);
  await meet(ada, ben, cy);
  const fromAda = await ada.ring.seal(room, 1, text("from ada"));
  const fromBen = await ben.ring.seal(room, 1, text("from ben"));
  await meet(ada, ben, cy);
  await meetCopies(ada, ben, cy);
  // Each of the three holds two keys, so there are six copies, and every member keeps them all.
  for (const side of [ada, ben, cy]) assert.equal(side.ring.copiesOf(room).length, 6);
  // Ada's laptop is gone and so is Ben's: Ada's new phone meets only Cy, who made neither key for Ada's phone.
  const phone = await w.device("ada", "ada phone", [], "ada phone", { vault: true });
  assert.equal(phone.ring.holds(fromBen), false);
  for (const c of cy.ring.copiesOf(room)) await phone.ring.receiveCopy(c);
  assert.deepEqual(await phone.ring.open(fromAda, ada.identity), text("from ada"));
  assert.deepEqual(await phone.ring.open(fromBen, ben.identity), text("from ben"));
  // Cy kept Ada's copies and cannot open them: a copy opens only with its owner's vault.
  const stranger = await w.device("dee", "dee laptop", [], "dee laptop", { vault: true });
  for (const c of cy.ring.copiesOf(room)) await stranger.ring.receiveCopy(c);
  assert.equal(stranger.ring.holds(fromAda), false);
  // A ring without a vault makes no copy and opens none, and still passes copies on.
  const plain = await w.device("ben", "ben phone");
  for (const c of cy.ring.copiesOf(room)) await plain.ring.receiveCopy(c);
  assert.equal(plain.ring.holds(fromAda), false);
  assert.equal(plain.ring.copiesOf(room).length, 6);
});

test("copies: one signed by another's device, by a removed device, too large, or for a person who does not hold the epoch is refused", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop", [], "ada laptop", { vault: true });
  const ben = await w.device("ben", "ben laptop", [], "ben laptop", { vault: true });
  const mal = await w.device("mal", "mal laptop", [], "mal laptop", { vault: true });
  w.spans.set(hex(ada.identity), [0, Infinity]);
  w.spans.set(hex(ben.identity), [0, Infinity]);
  await meet(ada, ben, mal);
  await ada.ring.seal(room, 1, text("x"));
  await meet(ada, ben, mal);
  const [good] = ada.ring.copiesOf(room).filter((c) => hex(c.owner) === hex(ada.identity));
  const fresh = async () => (await w.device("ben", "ben tablet " + Math.random())).ring;
  assert.equal(await (await fresh()).receiveCopy(good), true);
  assert.equal(await (await fresh()).receiveCopy({ ...good, owner: ben.identity }), false); // not signed by a device of Ben's
  assert.equal(await (await fresh()).receiveCopy({ ...good, sealed: Uint8Array.from([...good.sealed, 0]) }), false); // changed after signing
  assert.equal(await (await fresh()).receiveCopy({ ...good, sealed: new Uint8Array(4097) }), false);
  assert.equal(await (await fresh()).receiveCopy({ ...good, epoch: 2 }), false);
  // Mal is no holder of the epoch: nobody keeps a copy for Mal, though Mal's own device signed it.
  await mal.ring.seal(room, 1, text("parked"));
  const [parked] = mal.ring.copiesOf(room).filter((c) => hex(c.owner) === hex(mal.identity));
  assert.ok(parked);
  assert.equal(await (await fresh()).receiveCopy(parked), false);
  // A removed device's copies are refused from then on.
  w.removed.add(hex(ada.device));
  assert.equal(await (await fresh()).receiveCopy(good), false);
});

test("copies: a member removed at an epoch has no copy of a later key, and copies survive a reload of the device that keeps them", async () => {
  const w = world();
  const ada = await w.device("ada", "ada laptop", [], "ada laptop", { vault: true });
  const ben = await w.device("ben", "ben laptop", [], "ben laptop", { vault: true });
  w.spans.set(hex(ada.identity), [0, Infinity]);
  w.spans.set(hex(ben.identity), [0, 2]); // Ben is removed at epoch 2
  await meet(ada, ben);
  const early = await ada.ring.seal(room, 1, text("early"));
  const late = await ada.ring.seal(room, 2, text("late"));
  await meet(ada, ben);
  await meetCopies(ada, ben);
  const ofBen = ada.ring.copiesOf(room).filter((c) => hex(c.owner) === hex(ben.identity));
  assert.deepEqual(ofBen.map((c) => c.epoch), [1]);
  // Ada's laptop reloads: it still keeps Ben's copy, and Ben's new device reads the early message from it.
  const adaAgain = await w.device("ada", "ada laptop", ada.kept.wraps, "ada laptop", { vault: true, savedCopies: ada.kept.copies });
  const benPhone = await w.device("ben", "ben phone", [], "ben phone", { vault: true });
  for (const c of adaAgain.ring.copiesOf(room)) await benPhone.ring.receiveCopy(c);
  assert.deepEqual(await benPhone.ring.open(early, ada.identity), text("early"));
  assert.equal(await benPhone.ring.open(late, ada.identity), null);
});
