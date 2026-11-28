// Two peers, one kernel holo, no network: each peer's announce is handed to the other's receive.
// Run with the holo to test against:  HOLO=<path to Room kernel.holo> node --test host/test.mjs
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import test from "node:test";

import { blake3 } from "../try/vendor/prism-code/src/blake3.mjs";
import { loadArchive } from "../try/vendor/prism-code/src/index.mjs";
import { decodeContent, encodeContent, geoText, KIND, pollText, readGeo, readPoll, readVote, voteKey } from "./content.mjs";
import { open } from "./engine.mjs";
import { ACTION, decode, encode, hex } from "./event.mjs";
import { kernel as kernelOver } from "./kernel.mjs";
import { keyring } from "./keys.mjs";
import { NOTE, noteBook } from "./notes.mjs";
import { memoryStore } from "./store.mjs";

const holo = process.env.HOLO;
if (!holo) throw new Error("set HOLO to the room kernel holo to test against");
const app = await loadArchive(new Uint8Array(await readFile(holo)));
const kernel = kernelOver((request) => app.dispatch(request));
const hash = (bytes) => blake3(bytes);
const text = (value) => new TextEncoder().encode(value);
const message = (value) => encodeContent({ text: value, sent: 1_800_000_000_000 });

// Devices known to the test, by address: the stand-in for Prism ID's device log.
const devices = new Map();
// Devices whose removal every peer of the test has heard.
const removedDevices = new Set();

async function peer(name, wire, { sealed = false, as = name } = {}) {
  const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const identity = hash(text(`identity ${as}`)); // `as`: another device of that person
  const device = hash(new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey)));
  devices.set(hex(device), { identity: hex(identity), key: keys.publicKey });
  const algorithm = { name: "ECDSA", hash: "SHA-256" };
  const store = memoryStore(hash);
  const options = {
    identity, device, kernel, hash, store,
    signer: {
      sign: async (bytes) => new Uint8Array(await crypto.subtle.sign(algorithm, keys.privateKey, bytes)),
      verify: async (bytes, signature, _sender, signedBy) => {
        const known = devices.get(hex(signedBy));
        return Boolean(known && signature) && crypto.subtle.verify(algorithm, known.key, signature, bytes);
      },
      removedDevice: (sender, signedBy) => removedDevices.has(hex(signedBy)) && devices.get(hex(signedBy))?.identity === hex(sender),
    },
    verdict: async (sender, signedBy) => !removedDevices.has(hex(signedBy)) && devices.get(hex(signedBy))?.identity === hex(sender),
    transport: {
      announce: async (message) => { for (const other of wire.peers) if (other !== engine) await wire.deliver(other, message); },
      fetch: async (address) => { for (const other of wire.stores) { const held = await other.get(address); if (held) return held; } return null; },
      receipt: async (r) => { for (const other of wire.peers) if (other !== engine) await other.receiveReceipt(r); },
    },
  };
  // Notes to moderators: a book over the engine's own view of each room.
  options.notes = (standing) => noteBook({ hash, signer: options.signer, verdict: options.verdict, identity, device, standing });
  // Sealed: a keyring over the engine's holders; its wraps reach every other peer at once.
  if (sealed) {
    options.keys = (holders) => {
      const ring = keyring({ hash, signer: options.signer, verdict: options.verdict, identity, device, seed: hash(text("seed " + name)), recipients: holders });
      ring.onWrap((w) => { for (const other of wire.peers) if (other !== engine) other.keys?.receive(w); });
      return ring;
    };
  }
  const engine = open(options);
  wire.peers.push(engine);
  wire.stores.push(store);
  return { engine, identity, device, store, options, reopen: () => open(options) };
}

const direct = () => {
  const wire = { peers: [], stores: [], deliver: (other, message) => other.receive(message) };
  return wire;
};
const standing = (engine, room, member) => engine.members(room).find((m) => m.member === hex(member));

test("event bytes read back as the fields they were laid out from", () => {
  const a = hash(text("a"));
  const b = hash(text("b"));
  const fields = decode(encode({ action: ACTION.send, room: a, sender: b, device: a, content: b, parents: [b, a, b] }));
  assert.equal(fields.action, ACTION.send);
  assert.deepEqual(fields.parents.map(hex), [a, b].map(hex).sort());
  assert.equal(decode(new Uint8Array(7)), null);
});

test("a direct chat: create, join, and a message each way reach both peers in one order", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const steps = [];
  const room = await ada.engine.createDirect(ben.identity, { onStep: (step) => steps.push(step) });
  assert.deepEqual(steps, ["sign", "store", "announce"]);
  assert.deepEqual(standing(ben.engine, room, ada.identity), { member: hex(ada.identity), status: 2, power: 100 });
  assert.deepEqual(standing(ben.engine, room, ben.identity), { member: hex(ben.identity), status: 1, power: 100 });
  assert.equal(hex(ada.engine.findDirect(ben.identity)), hex(room));
  assert.equal(hex(ben.engine.findDirect(ada.identity)), hex(room));

  await ben.engine.join(room);
  assert.equal(standing(ada.engine, room, ben.identity).status, 2);

  const first = await ada.engine.send(room, message("hello"));
  const second = await ben.engine.send(room, message("hello back"));
  for (const side of [ada, ben]) {
    const timeline = side.engine.timeline(room).events;
    assert.deepEqual(timeline.map((event) => event.action), [ACTION.create, ACTION.join, ACTION.send, ACTION.send]);
    assert.deepEqual(timeline.slice(2).map((event) => hex(event.address)), [first, second].map(hex));
  }
  const received = ben.engine.timeline(room).events[2];
  assert.equal(decodeContent(await ben.engine.content(received.content)).text, "hello");
});

test("a stranger cannot write, and a peer refuses an event the sender was not permitted", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const eve = await peer("eve", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await assert.rejects(eve.engine.send(room, message("let me in")), { reason: "not joined" });
  await assert.rejects(eve.engine.join(room), { reason: "closed" });
  // Eve writes the bytes anyway and signs them with her own device.
  const head = ada.engine.timeline(room).events.at(-1).address;
  const bytes = encode({ action: ACTION.send, room, sender: eve.identity, device: eve.device, parents: [head] });
  const signature = new Uint8Array(64);
  const result = await ada.engine.receive({ address: hash(bytes), bytes, signature });
  assert.equal(result.admitted, false);
  assert.equal(ada.engine.timeline(room).events.length, 1);
});

test("a tampered event, a wrong address and a device of another identity are refused", async () => {
  const wire = direct();
  const seen = [];
  wire.deliver = async (_other, message) => { seen.push(message); };
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const mal = await peer("mal", wire);
  await ada.engine.createDirect(ben.identity);
  const [creation] = seen;
  const tampered = creation.bytes.slice();
  tampered[tampered.length - 1 - 8 * 6] ^= 1;
  assert.equal((await ben.engine.receive({ ...creation, bytes: tampered })).admitted, false);
  assert.equal((await ben.engine.receive({ ...creation, address: hash(text("other")) })).admitted, false);
  // Mal signs as Ada with Mal's own device: the verdict on the device refuses it.
  const forged = encode({ action: ACTION.create, sender: ada.identity, device: mal.device, target: ben.identity });
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" },
    (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"])).privateKey, forged));
  assert.equal((await ben.engine.receive({ address: hash(forged), bytes: forged, signature })).admitted, false);
  assert.equal(ben.engine.rooms().length, 0);
  assert.equal((await ben.engine.receive(creation)).admitted, true);
  assert.equal((await ben.engine.receive(creation)).known, true);
  assert.equal(ben.store.size, 1);
});

test("events that arrive out of order are held and land in the same order on both peers", async () => {
  const wire = direct();
  const sent = [];
  wire.deliver = async (_other, message) => { sent.push(message); };
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ada.engine.send(room, message("one"));
  await ada.engine.send(room, message("two"));
  for (const message of [...sent].reverse()) await ben.engine.receive(message);
  assert.deepEqual(ben.engine.timeline(room).events.map((e) => hex(e.address)), ada.engine.timeline(room).events.map((e) => hex(e.address)));
  assert.equal(ben.engine.timeline(room).events.length, 3);
});

test("two peers who write at once agree on the order once each has the other's event", async () => {
  const wire = direct();
  const held = [];
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  wire.deliver = async (other, message) => { held.push([other, message]); };
  await ada.engine.send(room, message("from ada"));
  await ben.engine.send(room, message("from ben"));
  for (const [other, message] of held) await other.receive(message);
  const order = (side) => side.engine.timeline(room).events.map((e) => hex(e.address));
  assert.equal(order(ada).length, 4);
  assert.deepEqual(order(ada), order(ben));
  // The next event cites both heads.
  wire.deliver = (other, message) => other.receive(message);
  const next = await ada.engine.send(room, message("after both"));
  assert.equal(ada.engine.timeline(room).events.at(-1).parents.length, 2);
  assert.equal(hex(ben.engine.timeline(room).events.at(-1).address), hex(next));
});

test("moderation: the creator bans a member, whose later event every peer refuses", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createRoom();
  await ada.engine.invite(room, ben.identity);
  await ben.engine.join(room);
  await ada.engine.ban(room, ben.identity);
  assert.equal(standing(ben.engine, room, ben.identity).status, 4);
  await assert.rejects(ben.engine.send(room, message("still here")), { reason: "banned" });
  await assert.rejects(ben.engine.ban(room, ada.identity), { reason: "banned" });
});

test("content version 1: the kernel reads a message, an edit and a reaction, and refuses the rest", async () => {
  const target = hash(text("an event"));
  const ada = hash(text("ada"));
  const reply = encodeContent({ text: "yes", relates: target, mentions: [ada] });
  assert.equal(await kernel.content(reply), "message");
  assert.deepEqual(decodeContent(reply).mentions.map(hex), [hex(ada)]);
  assert.equal(await kernel.content(encodeContent({ kind: KIND.edit, text: "fixed", relates: target })), "edit");
  assert.equal(await kernel.content(encodeContent({ kind: KIND.reaction, key: "👍", relates: target })), "reaction");
  assert.equal(await kernel.content(encodeContent({ kind: KIND.edit, text: "fixed" })), "refused");
  assert.equal(await kernel.content(encodeContent({ text: "" })), "refused");
  // Its first byte reads as version 112: content a newer engine might write is newer, not refused.
  assert.equal(await kernel.content(text("plain bytes")), "newer");
  assert.equal(await kernel.content(Uint8Array.from([0, 1])), "refused");
  const wire = direct();
  const peerA = await peer("ada", wire);
  const peerB = await peer("ben", wire);
  const room = await peerA.engine.createDirect(peerB.identity);
  await assert.rejects(peerA.engine.send(room, text("not content")), { reason: "content" });
});

test("a page can load every engine module: no import or from stands before a quote except in a relative import line", async () => {
  // A page that pins a version runs only bytes it checked, and refuses a module in which the word import
  // or from, anywhere, comments and strings included, is followed by a call, a template or a quoted
  // specifier that is not a relative path (Holo Messenger's loader, the first client). A module that fails
  // this is published and then loads nowhere, so the rule is applied here to everything that is published.
  const { MODULES } = await import("./publish.mjs");
  const line = /^(import|export)\s*(\{[\w\s,$]*\}|\*\s*as\s+[\w$]+)\s*from\s*(["'])(\.{1,2}\/[\w./-]+\.m?js)\3;?\s*$/;
  const past = (t, i) => {
    for (;;) {
      while (/\s/.test(t[i] ?? "")) i += 1;
      if (t.startsWith("/*", i)) { const j = t.indexOf("*/", i + 2); i = j < 0 ? t.length : j + 2; }
      else if (t.startsWith("//", i)) { const j = t.indexOf("\n", i); i = j < 0 ? t.length : j + 1; }
      else return i;
    }
  };
  const refused = (source) => {
    const t = source.split("\n").filter((l) => !line.test(l)).join("\n");
    return [...t.matchAll(/(?<![\w$.])(import|from)(?![\w$])/g)].filter((m) => {
      const i = past(t, m.index + m[0].length);
      const c = t[i] ?? "";
      return (m[1] === "import" && (c === "(" || c === "`")) || ((c === '"' || c === "'") && !/^\.\.?\//.test(t.slice(i + 1)));
    }).map((m) => t.slice(Math.max(0, m.index - 40), m.index + 30));
  };
  for (const name of MODULES) {
    assert.deepEqual(refused(await readFile(new URL(name, import.meta.url), "utf8")), [], name);
  }
  // The rule does refuse what it is for: a list naming a field with that word, a dynamic import, a bare specifier.
  const [word, verb] = ["fr" + "om", "imp" + "ort"];
  assert.equal(refused(`const FIELDS = ["room", "${word}", "device"];`).length, 1);
  assert.equal(refused(`const m = await ${verb}("./x.mjs");`).length, 1);
  assert.equal(refused(`${verb} { x } ${word} "left-pad";`).length, 1);
  assert.equal(refused(`${verb} { x } ${word} "./x.mjs";`).length, 0);
});

test("publishing names a version by its files and carries forward only versions that still check out", async () => {
  const { carried, manifestOf, matches } = await import("./publish.mjs");
  const one = { "a.mjs": text("one"), "room-kernel.holo": text("holo") };
  const two = { "a.mjs": text("two"), "room-kernel.holo": text("holo") };
  const first = manifestOf(one, "c1");
  assert.notEqual(first.version, manifestOf(two, "c2").version);
  assert.equal(first.version, manifestOf(one, "c9").version);
  assert.ok(matches(first, one));
  assert.ok(!matches(first, two));
  const json = (value) => text(JSON.stringify(value));
  const live = new Map([
    ["engine/index.json", json({ versions: [first.version, "f".repeat(64)] })],
    [`engine/${first.version}/manifest.json`, json(first)],
    [`engine/${first.version}/a.mjs`, one["a.mjs"]],
    [`engine/${first.version}/room-kernel.holo`, one["room-kernel.holo"]],
    [`engine/${"f".repeat(64)}/manifest.json`, json({ ...first, version: "f".repeat(64) })],
  ]);
  const kept = await carried(async (path) => live.get(path) ?? null, "0".repeat(64));
  assert.deepEqual(kept.map((v) => v.manifest.version), [first.version]);
  live.set(`engine/${first.version}/a.mjs`, text("tampered"));
  assert.deepEqual(await carried(async (path) => live.get(path) ?? null, "0".repeat(64)), []);
});

test("a direct room: equal power, no third member, and neither party can remove the other", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const eve = await peer("eve", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  assert.equal(standing(ada.engine, room, ben.identity).power, standing(ada.engine, room, ada.identity).power);
  await assert.rejects(ada.engine.invite(room, eve.identity), { reason: "direct" });
  await assert.rejects(ada.engine.kick(room, ben.identity), { reason: "not allowed" });
  await assert.rejects(ben.engine.ban(room, ada.identity), { reason: "not allowed" });
  assert.equal(ada.engine.findDirect(eve.identity), null);
  const open = await ada.engine.createRoom();
  await ada.engine.invite(open, eve.identity);
  assert.equal(standing(ada.engine, open, eve.identity).status, 1);
});

test("the engine offers exactly what the kernel admits, and holds an event whose parent is missing", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const eve = await peer("eve", wire);
  const room = await ada.engine.createDirect(ben.identity);
  assert.deepEqual(await ben.engine.offered(room), ["join", "leave"]);
  await ben.engine.join(room);
  assert.ok(!(await ada.engine.offered(room, eve.identity)).includes("invite"));
  assert.ok((await ada.engine.offered(room)).includes("send"));
  assert.deepEqual(await eve.engine.offered(room), []);
  const open = await ada.engine.createRoom();
  assert.ok((await ada.engine.offered(open, eve.identity)).includes("invite"));
  await ada.engine.invite(open, eve.identity);
  await eve.engine.join(open);
  assert.ok((await ada.engine.offered(open, eve.identity, { granted: 50 })).includes("setPower"));
  assert.ok(!(await ada.engine.offered(open, eve.identity, { granted: 101 })).includes("setPower"));
  const sent = [];
  wire.deliver = async (_other, message) => { sent.push(message); };
  await ada.engine.send(room, message("first"));
  await ada.engine.send(room, message("second"));
  // The wire hands each message to every other peer, Eve too: keep one copy per address.
  const [first, second] = [...new Map(sent.map((m) => [hex(m.address), m])).values()];
  const late = await ben.engine.receive(second);
  assert.equal(late.held, true);
  assert.equal((await ben.engine.receive(first)).admitted, true);
  assert.equal(ben.engine.timeline(room).events.length, 4);
});

test("an event whose parent list was tampered with is refused, not held", async () => {
  const wire = direct();
  const sent = [];
  wire.deliver = async (_other, message) => { sent.push(message); };
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ada.engine.send(room, message("hello"));
  await ben.engine.receive(sent[0]);
  const tampered = sent[1].bytes.slice();
  tampered[tampered.length - 1] ^= 1;
  const result = await ben.engine.receive({ ...sent[1], bytes: tampered });
  assert.equal(result.admitted, false);
  assert.notEqual(result.held, true);
  assert.equal(result.reason, "tampered");
});
test("an engine reopened on the same store rebuilds every room as it was", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  await ada.engine.send(room, message("one"));
  await ben.engine.send(room, message("two"));
  const again = ben.reopen();
  assert.equal(again.rooms().length, 0);
  assert.equal(await again.restore(), 1);
  assert.equal(again.evicted, false);
  const order = (engine) => engine.timeline(room).events.map((e) => hex(e.address));
  assert.deepEqual(order(again), order(ben.engine));
  assert.deepEqual(again.members(room), ben.engine.members(room));
  assert.equal(decodeContent(await again.content(again.timeline(room).events[2].content)).text, "one");
});

test("a refusal is named by its cause", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createRoom();
  await assert.rejects(ben.engine.send(room, message("hi")), { reason: "not joined" });
  await assert.rejects(ben.engine.join(room), { reason: "closed" });
  await ada.engine.invite(room, ben.identity);
  await ben.engine.join(room);
  // Kicking needs 50 by default (`kickingNeedsFiftyByDefault`); Ben has 0.
  await assert.rejects(ben.engine.kick(room, ada.identity), { reason: "needs power" });
  await ada.engine.ban(room, ben.identity);
  await assert.rejects(ben.engine.send(room, message("hi")), { reason: "banned" });
  await assert.rejects(ada.engine.send(hash(text("no such room")), message("hi")), { reason: "unknown room" });
});

test("the kernel reads the largest valid content and refuses one byte more, without trapping", async () => {
  const mentions = Array.from({ length: 50 }, (_, i) => hash(text("member " + i)));
  const attachments = Array.from({ length: 4 }, (_, i) => ({ address: hash(text("file " + i)), size: 26214400, kind: 3, thumbnail: hash(text("thumb " + i)) }));
  const largest = encodeContent({ text: "x".repeat(4096), sent: 1_800_000_000_000, relates: hash(text("an event")), mentions, attachments });
  assert.equal(largest.length + 1, 6088);
  assert.equal(await kernel.content(largest), "message");
  // Attachments alone make a message; a fifth, or one over 25 MB, is refused (decision 33).
  assert.equal(await kernel.content(encodeContent({ sent: 1_800_000_000_000, attachments: attachments.slice(0, 1) })), "message");
  assert.equal(await kernel.content(encodeContent({ sent: 1_800_000_000_000, attachments: [...attachments, attachments[0]] })), "refused");
  assert.equal(await kernel.content(encodeContent({ sent: 1_800_000_000_000, attachments: [{ ...attachments[0], size: 26214401 }] })), "refused");
  const read = decodeContent(largest);
  assert.deepEqual(read.attachments.map((a) => [hex(a.address), a.size, a.kind, hex(a.thumbnail)]), attachments.map((a) => [hex(a.address), a.size, a.kind, hex(a.thumbnail)]));
  assert.equal(await kernel.content(encodeContent({ text: "x".repeat(4097), sent: 1_800_000_000_000 })), "refused");
  assert.equal(await kernel.content(encodeContent({ text: "y".repeat(2000), sent: 1_800_000_000_000 })), "message");
  const out = encodeContent({ text: "x", sent: 1_800_000_000_000, mentions: mentions.slice(0, 2) });
  const swapped = out.slice(); swapped.set(out.slice(46, 78), 14); swapped.set(out.slice(14, 46), 46);
  assert.equal(await kernel.content(swapped), "refused");
});

test("the device book: an invite binds both ways once, a vouch adds a device, a key must match its device", async () => {
  const { deviceBook, newDeviceKey, readInvite } = await import("./trust.mjs");
  const ada = { identity: hash(text("identity ada")), ...(await newDeviceKey()) };
  const ben = { identity: hash(text("identity ben")), ...(await newDeviceKey()) };
  const adaBook = deviceBook({ hash, own: ada });
  const benBook = deviceBook({ hash, own: ben });
  const link = adaBook.invite("https://example.test/app");
  assert.equal(hex(readInvite(link).identity), hex(ada.identity));
  assert.equal(hex(benBook.accept(link)), hex(ada.identity));
  assert.ok(await benBook.verdict(ada.identity, adaBook.device));
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  const proof = { identity: ben.identity, device: benBook.device, rawKey: ben.rawKey, tickets: benBook.ticketsFor(nonce), nonce };
  assert.ok(!(await adaBook.learn({ ...proof, rawKey: ada.rawKey })), "a key that does not hash to its device");
  assert.ok(await adaBook.learn(proof));
  const eve = { identity: ben.identity, ...(await newDeviceKey()) };
  const eveBook = deviceBook({ hash, own: eve });
  assert.ok(!(await adaBook.learn({ identity: ben.identity, device: eveBook.device, rawKey: eve.rawKey, tickets: proof.tickets, nonce })), "a spent token");
  const phone = { identity: ben.identity, ...(await newDeviceKey()) };
  const vouch = await benBook.vouchFor(phone.rawKey);
  const phoneBook = deviceBook({ hash, own: { ...phone, vouch } });
  assert.ok(await adaBook.learn({ identity: ben.identity, device: phoneBook.device, rawKey: phone.rawKey, vouch, nonce }));
  assert.equal(adaBook.devicesOf(ben.identity).length, 2);
  const bytes = text("signed");
  assert.ok(await adaBook.verify(bytes, await phoneBook.sign(bytes), ben.identity, phoneBook.device));
});

test("the outbox holds this identity's events no peer has yet, and retry announces one again", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const held = new Set();
  let reachable = false;
  const announced = [];
  const transport = {
    announce: async (m) => { announced.push(hex(m.address)); if (reachable) held.add(hex(m.address)); },
    fetch: async () => null,
    delivered: (a) => held.has(hex(a)),
  };
  const lone = open({ ...ada.options, transport });
  const room = await lone.createDirect(ben.identity);
  await lone.send(room, message("while offline"));
  assert.equal(lone.outbox().length, 2);
  reachable = true;
  for (const { address } of lone.outbox()) await lone.retry(address);
  assert.deepEqual(lone.outbox(), []);
  await assert.rejects(lone.retry(hash(text("nothing"))), { reason: "unknown event" });
});

test("each group room has its own address; a second direct room with the same person is the first", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const one = await ada.engine.createRoom();
  const two = await ada.engine.createRoom();
  assert.notEqual(hex(one), hex(two));
  assert.equal(ada.engine.rooms().length, 2);
  const direct1 = await ada.engine.createDirect(ben.identity);
  assert.equal(hex(ada.engine.findDirect(ben.identity)), hex(direct1));
});

test("a timeline window pages back through the fold order and says when earlier events remain", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  for (const n of [1, 2, 3, 4, 5, 6]) await ada.engine.send(room, message(`message ${n}`));
  const all = ada.engine.timeline(room).events.map((e) => hex(e.address));
  assert.equal(all.length, 7);
  const newest = ada.engine.timeline(room, { limit: 3 });
  assert.deepEqual(newest.events.map((e) => hex(e.address)), all.slice(4));
  assert.equal(newest.hasMore, true);
  const middle = ada.engine.timeline(room, { before: newest.events[0].address, limit: 3 });
  assert.deepEqual(middle.events.map((e) => hex(e.address)), all.slice(1, 4));
  assert.equal(middle.hasMore, true);
  // A window that reaches the first event exactly has nothing earlier.
  const first = ada.engine.timeline(room, { before: middle.events[0].address, limit: 1 });
  assert.deepEqual(first.events.map((e) => hex(e.address)), all.slice(0, 1));
  assert.equal(first.hasMore, false);
  assert.deepEqual(ada.engine.timeline(room, { before: first.events[0].address }), { events: [], hasMore: false });
  // Both peers give the same window.
  assert.deepEqual(ben.engine.timeline(room, { limit: 3 }).events.map((e) => hex(e.address)), all.slice(4));
  for (const limit of [0, 1.5, 1001, "3"]) assert.throws(() => ada.engine.timeline(room, { limit }), { reason: "limit" });
  assert.throws(() => ada.engine.timeline(room, { before: hash(text("nothing")) }), { reason: "unknown event" });
  assert.throws(() => ada.engine.timeline(hash(text("no room"))), { reason: "unknown room" });
});

test("a parent and its child received at once are both admitted: admission is one at a time", async () => {
  const wire = direct();
  const sent = [];
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  wire.deliver = async (_other, message) => { sent.push(message); };
  await ada.engine.send(room, message("parent"));
  await ada.engine.send(room, message("child"));
  const [parent, child] = sent;
  const results = await Promise.all([ben.engine.receive(parent), ben.engine.receive(child)]);
  assert.deepEqual(results.map((r) => r.admitted), [true, true]);
  assert.equal(ben.engine.timeline(room).events.length, 3);
});

test("a room carries the content its admitted messages name, and nothing else", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  const bytes = message("named");
  await ada.engine.send(room, bytes);
  assert.equal(ben.engine.carries(room, hash(bytes)), true);
  assert.equal(ben.engine.carries(room, hash(message("never sent"))), false);
  assert.equal(ben.engine.carries(hash(text("no room")), hash(bytes)), false);
});

test("redaction: your own with the power to send, another's only with the redaction power, judged again on receipt", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createRoom();
  await ada.engine.invite(room, ben.identity);
  await ben.engine.join(room);
  const fromAda = await ada.engine.send(room, message("ada's"));
  const fromBen = await ben.engine.send(room, message("ben's"));
  const own = await ben.engine.redact(room, fromBen);
  for (const side of [ada, ben]) {
    const events = side.engine.timeline(room).events;
    assert.equal(events.find((e) => hex(e.address) === hex(fromBen)).redacted, true);
    assert.equal(hex(events.at(-1).address), hex(own));
    assert.equal(side.engine.carries(room, hash(message("ben's"))), false);
  }
  // Ben has power 0; the redaction power is 50.
  assert.equal(await ben.engine.mayRedact(room, fromAda), false);
  assert.equal(await ada.engine.mayRedact(room, fromAda), true);
  await assert.rejects(ben.engine.redact(room, fromAda), { reason: "not allowed" });
  await assert.rejects(ben.engine.redact(room, hash(text("nothing"))), { reason: "unknown event" });
  // Ben writes the bytes anyway: Ada judges them on receipt and refuses them.
  const heads = ben.engine.timeline(room).events.at(-1).address;
  const bytes = encode({ action: ACTION.redact, room, sender: ben.identity, device: ben.device, target: fromAda, parents: [heads] });
  const signature = await ben.options.signer.sign(bytes);
  const result = await ada.engine.receive({ address: hash(bytes), bytes, signature });
  assert.deepEqual([result.admitted, result.reason], [false, "not allowed"]);
  // Ada, the creator, may redact Ben's message.
  const second = await ben.engine.send(room, message("again"));
  await ada.engine.redact(room, second);
  assert.equal(ben.engine.timeline(room).events.find((e) => hex(e.address) === hex(second)).redacted, true);
});

test("a redaction that arrives before the event it redacts is held, then admitted", async () => {
  const wire = direct();
  const sent = [];
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  wire.deliver = async (_other, m) => { sent.push(m); };
  const target = await ada.engine.send(room, message("soon gone"));
  await ada.engine.redact(room, target);
  const [send, redaction] = sent;
  assert.equal((await ben.engine.receive(redaction)).held, true);
  assert.equal((await ben.engine.receive(send)).admitted, true);
  assert.equal(ben.engine.timeline(room).events.find((e) => hex(e.address) === hex(target)).redacted, true);
});

test("messages: edits from the sender only, the last wins; one reaction per member, the newest; redacted ones left out", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  const say = (side, fields) => side.engine.send(room, encodeContent({ sent: 1_800_000_000_000, ...fields }));
  const first = await say(ada, { text: "frist" });
  await say(ada, { kind: KIND.edit, relates: first, text: "first?" });
  await say(ada, { kind: KIND.edit, relates: first, text: "first" });
  await say(ben, { kind: KIND.edit, relates: first, text: "ben rewrites ada" });
  await say(ben, { kind: KIND.reaction, relates: first, key: "+1" });
  await say(ben, { kind: KIND.reaction, relates: first, key: "+1" });
  await say(ada, { kind: KIND.reaction, relates: first, key: "+1" });
  const heart = await say(ben, { kind: KIND.reaction, relates: first, key: "heart" });
  await ben.engine.redact(room, heart);
  const reply = await say(ben, { text: "a reply", relates: first });
  const gone = await say(ben, { text: "deleted" });
  await ben.engine.redact(room, gone);
  // messages reads only the store: Ben does not hold Ada's content yet, so it is missing, and not fetched.
  const before = await ben.engine.messages(room);
  assert.ok(before.missing > 0);
  assert.equal(before.messages.some((m) => m.text === "first"), false);
  for (const side of [ada, ben]) {
    for (const e of side.engine.timeline(room, { limit: 1000 }).events) {
      if (e.action === ACTION.send && !e.redacted) await side.engine.content(e.content);
    }
  }
  for (const side of [ada, ben]) {
    const { messages, hasMore, missing } = await side.engine.messages(room);
    assert.deepEqual(messages.map((m) => m.text), ["first", "a reply"]);
    assert.equal(messages[0].edited !== null, true);
    assert.deepEqual(Object.keys(messages[0].reactions), ["+1"]);
    assert.deepEqual(messages[0].reactions["+1"].sort(), [hex(ada.identity), hex(ben.identity)].sort());
    assert.equal(hex(messages[1].replyTo), hex(first));
    assert.equal(hex(messages[1].address), hex(reply));
    assert.deepEqual([hasMore, missing], [false, 0]);
  }
  // mine: each key to this identity's own reaction events, so taking a reaction back is redacting them.
  const ofBen = (await ben.engine.messages(room)).messages[0];
  assert.deepEqual(Object.keys(ofBen.mine), ["+1"]);
  assert.equal(ofBen.mine["+1"].length, 2); // Ben reacted +1 twice; both are his
  for (const address of ofBen.mine["+1"]) await ben.engine.redact(room, address);
  assert.deepEqual((await ben.engine.messages(room)).messages[0].reactions["+1"], [hex(ada.identity)]);
  // One reaction per member: Ada's newer heart replaces her +1, and taking it back leaves neither.
  await say(ada, { kind: KIND.reaction, relates: first, key: "heart" });
  const ofAda = (await ada.engine.messages(room)).messages[0];
  assert.deepEqual(ofAda.reactions, { heart: [hex(ada.identity)] });
  assert.deepEqual(Object.keys(ofAda.mine), ["heart"]);
  for (const address of ofAda.mine.heart) await ada.engine.redact(room, address);
  assert.deepEqual((await ada.engine.messages(room)).messages[0].reactions, {});
  // mayRedact is the kernel's answer for the redaction redact would send.
  assert.equal(await ben.engine.mayRedact(room, reply), true);
  assert.equal(await ada.engine.mayRedact(room, reply), true); // a direct room: both hold the creator's power
  await assert.rejects(ben.engine.mayRedact(room, hash(text("nothing"))), { reason: "unknown event" });
  const page = await ada.engine.messages(room, { limit: 1 });
  assert.deepEqual([page.messages.map((m) => m.text), page.hasMore], [["a reply"], true]);
  const earlier = await ada.engine.messages(room, { before: page.messages[0].address, limit: 1 });
  assert.deepEqual([earlier.messages.map((m) => m.text), earlier.hasMore], [["first"], false]);
  await assert.rejects(ada.engine.messages(room, { before: gone }), { reason: "unknown event" });
  await assert.rejects(ada.engine.messages(room, { limit: 0 }), { reason: "limit" });
});

test("versions: a message as sent, then each edit by its sender in order; another's edit and a redacted one left out", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  const say = (side, fields) => side.engine.send(room, encodeContent({ sent: 1_800_000_000_000, ...fields }));
  const first = await say(ada, { text: "frist" });
  const second = await say(ada, { kind: KIND.edit, relates: first, text: "first?", sent: 1_800_000_000_001 });
  await say(ben, { kind: KIND.edit, relates: first, text: "ben rewrites ada" });
  const withdrawn = await say(ada, { kind: KIND.edit, relates: first, text: "withdrawn" });
  await ada.engine.redact(room, withdrawn);
  const last = await say(ada, { kind: KIND.edit, relates: first, text: "first", sent: 1_800_000_000_002 });
  const other = await say(ada, { text: "never edited" });
  const gone = await say(ada, { text: "deleted" });
  await ada.engine.redact(room, gone);
  for (const e of ben.engine.timeline(room, { limit: 1000 }).events) {
    if (e.action === ACTION.send && !e.redacted) await ben.engine.content(e.content);
  }
  for (const side of [ada, ben]) {
    const versions = await side.engine.versions(room, first);
    assert.deepEqual(versions.map((v) => v.text), ["frist", "first?", "first"]);
    assert.deepEqual(versions.map((v) => hex(v.address)), [first, second, last].map(hex));
    assert.deepEqual(versions.map((v) => v.sent), [1_800_000_000_000, 1_800_000_000_001, 1_800_000_000_002]);
    // The last version is the one `messages` shows.
    const shown = (await side.engine.messages(room)).messages[0];
    assert.deepEqual([shown.text, hex(shown.edited)], [versions[2].text, hex(versions[2].address)]);
    assert.deepEqual((await side.engine.versions(room, other)).map((v) => v.text), ["never edited"]);
    // Only a message has versions: not an edit, not a redacted message, not an address the room lacks.
    await assert.rejects(side.engine.versions(room, second), { reason: "unknown event" });
    await assert.rejects(side.engine.versions(room, gone), { reason: "unknown event" });
    await assert.rejects(side.engine.versions(room, hash(text("nothing"))), { reason: "unknown event" });
    await assert.rejects(side.engine.versions(hash(text("no room")), first), { reason: "unknown room" });
  }
});

test("redacted content is deleted from every store and not fetched again, unless another message names the same bytes", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  const secret = message("take this back");
  const shared = message("said twice");
  const gone = await ada.engine.send(room, secret);
  const once = await ada.engine.send(room, shared);
  await ben.engine.send(room, shared);
  assert.ok(await ben.engine.content(hash(secret))); // Ben fetched it before the redaction
  await ada.engine.redact(room, gone);
  await ada.engine.redact(room, once);
  for (const side of [ada, ben]) {
    assert.equal(await side.store.has(hash(secret)), false);
    assert.equal(await side.engine.content(hash(secret)), null);
    // Ben's copy of the same bytes is not redacted: the bytes stay.
    assert.equal(await side.store.has(hash(shared)), true);
  }
  // Reopened on the same store, the room is rebuilt and the content is still gone.
  const again = ben.reopen();
  await again.restore();
  assert.equal(await again.content(hash(secret)), null);
});

test("room settings: the kernel's defaults, changed by event, read by every peer and by the rules", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const cam = await peer("cam", wire);
  const room = await ada.engine.createRoom();
  await ada.engine.invite(room, ben.identity);
  await ben.engine.join(room);
  // Defaults (`Comms.Settings::defaultOf`): invited only; sending 0; kicking, banning, redacting and settings 50.
  const before = await ben.engine.state(room);
  assert.deepEqual([before.name, before.open], [null, false]);
  assert.deepEqual(before.power, { invite: 0, kick: 50, ban: 50, unban: 50, send: 0, setPower: 50, redact: 50, settings: 50 });
  // The creator names the room and opens it; both peers read the same settings, and the changes are in the order.
  const title = text("the room");
  await ada.engine.changeSetting(room, "name", title);
  await ada.engine.changeSetting(room, "open", true);
  for (const side of [ada, ben]) {
    const now = await side.engine.state(room);
    assert.deepEqual([hex(now.name), now.open], [hex(hash(title)), true]);
    assert.equal(side.engine.timeline(room).events.filter((e) => e.action === ACTION.change).length, 2);
    // The name's bytes are served to any member, as a message's are.
    assert.equal(side.engine.carries(room, hash(title)), true);
  }
  // Open: Cam, on the same wire, holds the room and joins without an invitation.
  await cam.engine.join(room);
  assert.equal(standing(ada.engine, room, cam.identity).status, 2);
  // Ben has power 0: he changes nothing, and a change he writes anyway is refused on receipt.
  assert.equal(await ben.engine.mayChangeSetting(room, "name", text("mine")), false);
  await assert.rejects(ben.engine.changeSetting(room, "name", text("mine")), { reason: "needs power" });
  // Asking stores nothing; only a change does.
  assert.equal(await ada.engine.mayChangeSetting(room, "name", text("asked only")), true);
  assert.equal(await ada.store.has(hash(text("asked only"))), false);
  const heads = ben.engine.timeline(room).events.at(-1).address;
  const forged = encode({ action: ACTION.change, room, sender: ben.identity, device: ben.device, target: new Uint8Array(32), parents: [heads] });
  assert.deepEqual((await ada.engine.receive({ address: hash(forged), bytes: forged, signature: await ben.options.signer.sign(forged) })).reason, "not allowed");
  // No power above your own, and no unknown setting.
  await assert.rejects(ada.engine.changeSetting(room, "power.send", 101), { reason: "not allowed" });
  await assert.rejects(ada.engine.changeSetting(room, "colour", 1), { reason: "unknown setting" });
  // The rules read the room's own power for each action: sending at 50 leaves Ben unable to send.
  assert.ok((await ben.engine.offered(room)).includes("send"));
  await ada.engine.changeSetting(room, "power.send", 50);
  await assert.rejects(ben.engine.send(room, message("still here?")), { reason: "needs power" });
  assert.equal((await ben.engine.offered(room)).includes("send"), false);
  // A direct room changes only its name, description and picture.
  const pair = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(pair);
  await ada.engine.changeSetting(pair, "name", text("us"));
  await assert.rejects(ada.engine.changeSetting(pair, "open", true), { reason: "not allowed" });
});

test("content of a newer version or unknown kind is listed as unknown, not lost, and never sent by this engine", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  const later = Uint8Array.from([2, 1, ...new Uint8Array(8), 0, 0, 0, 0, 0, 0, 0, 1, 104, 0]);
  const unknownKind = Uint8Array.from([1, 16, ...new Uint8Array(8), 0]);
  await assert.rejects(ada.engine.send(room, later), { reason: "content" });
  // A newer engine wrote them: the events are admitted, and the content shows as a placeholder.
  for (const bytes of [later, unknownKind]) {
    const content = await ada.store.put(bytes);
    await ben.store.put(bytes);
    const head = ada.engine.timeline(room).events.at(-1).address;
    const event = encode({ action: ACTION.send, room, sender: ada.identity, device: ada.device, content, parents: [head] });
    const signature = await ada.options.signer.sign(event);
    assert.equal((await ada.engine.receive({ address: hash(event), bytes: event, signature })).admitted, true);
    assert.equal((await ben.engine.receive({ address: hash(event), bytes: event, signature })).admitted, true);
  }
  const { messages } = await ben.engine.messages(room);
  assert.deepEqual(messages.map((m) => [m.unknown, m.version, m.kind]), [[true, 2, 1], [true, 1, 16]]);
});

test("kinds 4 to 9: the kernel reads an emote, a thread message, a contact card, a location, a pin and an unpin, and refuses the rest", async () => {
  const target = hash(text("an event"));
  const person = hash(text("identity cy"));
  const other = hash(text("identity di"));
  const file = { address: hash(text("a file")), size: 10, kind: 3 };
  const reads = async (fields) => kernel.content(encodeContent({ sent: 1_800_000_000_000, ...fields }));
  assert.equal(await reads({ kind: KIND.emote, text: "waves" }), "emote");
  assert.equal(await reads({ kind: KIND.emote, text: "nods", relates: target }), "emote");
  assert.equal(await reads({ kind: KIND.emote, attachments: [file] }), "emote");
  assert.equal(await reads({ kind: KIND.emote }), "refused"); // neither text nor an attachment
  assert.equal(await reads({ kind: KIND.thread, text: "in the thread", relates: target }), "thread");
  assert.equal(await reads({ kind: KIND.thread, relates: target, attachments: [file] }), "thread");
  assert.equal(await reads({ kind: KIND.thread, text: "names no thread" }), "refused");
  assert.equal(await reads({ kind: KIND.contact, text: "https://example.org/#uc1.x", mentions: [person] }), "contact");
  assert.equal(await reads({ kind: KIND.contact, text: "https://example.org/#uc1.x" }), "refused"); // names nobody
  assert.equal(await reads({ kind: KIND.contact, text: "two people", mentions: [person, other] }), "refused");
  assert.equal(await reads({ kind: KIND.contact, mentions: [person] }), "refused"); // no link
  assert.equal(await reads({ kind: KIND.contact, text: "a reply", mentions: [person], relates: target }), "refused");
  assert.equal(await reads({ kind: KIND.contact, text: "a file", mentions: [person], attachments: [file] }), "refused");
  assert.equal(await reads({ kind: KIND.location, text: "geo:48.2082,16.3738;u=35" }), "location");
  assert.equal(await reads({ kind: KIND.location }), "refused");
  assert.equal(await reads({ kind: KIND.location, text: "geo:1,2", mentions: [person] }), "refused");
  assert.equal(await reads({ kind: KIND.location, text: "geo:1,2", relates: target }), "refused");
  assert.equal(await reads({ kind: KIND.location, text: "geo:1,2", attachments: [file] }), "refused");
  assert.equal(await reads({ kind: KIND.pin, relates: target }), "pin");
  assert.equal(await reads({ kind: KIND.unpin, relates: target }), "unpin");
  assert.equal(await reads({ kind: KIND.pin }), "refused"); // pins nothing
  assert.equal(await reads({ kind: KIND.unpin }), "refused");
  // A pin says nothing more: one byte after the message it names is refused.
  const pin = encodeContent({ kind: KIND.pin, relates: target, sent: 1_800_000_000_000 });
  assert.equal(pin.length, 43);
  assert.equal(await kernel.content(Uint8Array.from([...pin, 0])), "refused");
  // Each reads back as it was laid out.
  const card = decodeContent(encodeContent({ kind: KIND.contact, text: "a link", mentions: [person] }));
  assert.deepEqual([card.kind, card.text, card.mentions.map(hex)], [KIND.contact, "a link", [hex(person)]]);
  assert.deepEqual([decodeContent(pin).kind, hex(decodeContent(pin).relates)], [KIND.pin, hex(target)]);
  // The first kind this engine does not know is newer, not refused.
  assert.equal(await kernel.content(Uint8Array.from([1, 16, ...new Uint8Array(8), 0])), "newer");
});

test("a location's text is one geo URI: written with at most six decimals, read back, and refused out of range", () => {
  assert.equal(geoText({ latitude: 48.20817412, longitude: 16.3738, uncertainty: 34.6 }), "geo:48.208174,16.3738;u=35");
  assert.equal(geoText({ latitude: -33.9, longitude: -70 }), "geo:-33.9,-70");
  assert.equal(geoText({ latitude: 91, longitude: 0 }), null);
  assert.equal(geoText({ latitude: 0, longitude: 180.5 }), null);
  assert.equal(geoText({ latitude: NaN, longitude: 0 }), null);
  assert.deepEqual(readGeo("geo:48.208174,16.3738;u=35"), { latitude: 48.208174, longitude: 16.3738, uncertainty: 35 });
  assert.deepEqual(readGeo("geo:-33.9,-70"), { latitude: -33.9, longitude: -70, uncertainty: null });
  for (const bad of ["", "48.2,16.3", "geo:91,0", "geo:0,181", "geo:1,2,3", "geo:1,2;crs=wgs84", "geo:1,2\nhome", "geo:1.1234567,2"]) {
    assert.equal(readGeo(bad), null, bad);
  }
});

test("rows: an emote, a contact card and a location are listed with their kind; a thread's messages are listed under it and counted on its first message", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  const say = (side, fields) => side.engine.send(room, encodeContent({ sent: 1_800_000_000_000, ...fields }));
  const root = await say(ada, { text: "shall we?" });
  const wave = await say(ben, { kind: KIND.emote, text: "waves" });
  const first = await say(ben, { kind: KIND.thread, relates: root, text: "yes" });
  const second = await say(ada, { kind: KIND.thread, relates: root, text: "whne?" });
  await say(ada, { kind: KIND.edit, relates: second, text: "when?" });
  await say(ben, { kind: KIND.reaction, relates: second, key: "+1" });
  const dropped = await say(ben, { kind: KIND.thread, relates: root, text: "never mind" });
  await ben.engine.redact(room, dropped);
  const card = await say(ada, { kind: KIND.contact, text: "https://example.org/#uc1.cy", mentions: [ben.identity] });
  await say(ben, { kind: KIND.edit, relates: card, text: "https://example.org/#uc1.other" }); // not the sender
  await say(ada, { kind: KIND.edit, relates: card, text: "https://example.org/#uc1.changed" }); // a card is not edited
  const place = await say(ben, { kind: KIND.location, text: geoText({ latitude: 48.2082, longitude: 16.3738, uncertainty: 35 }) });
  await say(ben, { kind: KIND.location, text: "somewhere nice" }); // not a position: left out
  for (const side of [ada, ben]) {
    for (const e of side.engine.timeline(room, { limit: 1000 }).events) {
      if (e.action === ACTION.send && !e.redacted) await side.engine.content(e.content);
    }
  }
  for (const side of [ada, ben]) {
    const { messages } = await side.engine.messages(room);
    assert.deepEqual(messages.map((m) => [hex(m.address), m.kind]),
      [[root, KIND.message], [wave, KIND.emote], [card, KIND.contact], [place, KIND.location]].map(([a, k]) => [hex(a), k]));
    // The thread is counted on its first message: two replies stand, the redacted one does not.
    assert.deepEqual([messages[0].replies, hex(messages[0].lastReply), messages[0].thread], [2, hex(second), null]);
    assert.deepEqual([messages[1].text, messages[1].replies], ["waves", 0]);
    assert.deepEqual([hex(messages[2].contact), messages[2].text, messages[2].edited], [hex(ben.identity), "https://example.org/#uc1.cy", null]);
    assert.deepEqual(messages[3].location, { latitude: 48.2082, longitude: 16.3738, uncertainty: 35 });
    const thread = await side.engine.messages(room, { thread: root });
    assert.deepEqual(thread.messages.map((m) => [hex(m.address), m.text, hex(m.thread), m.replyTo]),
      [[hex(first), "yes", hex(root), null], [hex(second), "when?", hex(root), null]]);
    assert.equal(thread.messages[1].edited !== null, true);
    // A thread message and an emote have versions, as a message does; a contact card does not.
    assert.deepEqual((await side.engine.versions(room, second)).map((v) => v.text), ["whne?", "when?"]);
    assert.deepEqual((await side.engine.versions(room, wave)).map((v) => v.text), ["waves"]);
    await assert.rejects(side.engine.versions(room, card), { reason: "unknown event" });
    assert.deepEqual(thread.messages[1].reactions, { "+1": [hex(ben.identity)] });
    assert.deepEqual([thread.hasMore, thread.missing], [false, 0]);
    const page = await side.engine.messages(room, { thread: root, limit: 1 });
    assert.deepEqual([page.messages.map((m) => m.text), page.hasMore], [["when?"], true]);
    // A message nobody answered in a thread has an empty thread; an address the room lacks has none.
    assert.deepEqual((await side.engine.messages(room, { thread: wave })).messages, []);
    await assert.rejects(side.engine.messages(room, { thread: hash(text("nothing")) }), { reason: "unknown event" });
  }
  // A contact card names a person; it is not a mention of them. A thread message counts as unread.
  assert.deepEqual(await ben.engine.unread(room), { count: 3, mentions: 0, missing: 0, threads: { [hex(root)]: 1 } });
  // One marker per room: reading the room to its end reads the thread too.
  const newest = ben.engine.timeline(room, { limit: 1 }).events[0].address;
  await ben.engine.markRead(room, newest);
  assert.deepEqual(await ben.engine.unread(room), { count: 0, mentions: 0, missing: 0, threads: {} });
});

test("pins: whoever may send pins and unpins; the last of the two decides for each message, a redacted pin counts for nothing, and a redacted message is not listed", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  const say = (side, fields) => side.engine.send(room, encodeContent({ sent: 1_800_000_000_000, ...fields }));
  const sync = async () => {
    for (const side of [ada, ben]) {
      for (const e of side.engine.timeline(room, { limit: 1000 }).events) {
        if (e.action === ACTION.send && !e.redacted) await side.engine.content(e.content);
      }
    }
  };
  const pinned = async (side) => (await side.engine.pinned(room)).map((p) => hex(p.message));
  const one = await say(ada, { text: "one" });
  const two = await say(ben, { text: "two" });
  const three = await say(ada, { text: "three" });
  assert.deepEqual(await pinned(ada), []);
  const pinOne = await say(ada, { kind: KIND.pin, relates: one });
  await say(ben, { kind: KIND.pin, relates: two });
  await sync();
  for (const side of [ada, ben]) assert.deepEqual(await pinned(side), [one, two].map(hex));
  const [entry] = await ben.engine.pinned(room);
  assert.deepEqual([hex(entry.by), hex(entry.pin)], [hex(ada.identity), hex(pinOne)]);
  // Anyone who may send unpins another's pin; pinning again puts the message last.
  await say(ben, { kind: KIND.unpin, relates: one });
  await sync();
  for (const side of [ada, ben]) assert.deepEqual(await pinned(side), [hex(two)]);
  await say(ada, { kind: KIND.pin, relates: one });
  await sync();
  for (const side of [ada, ben]) assert.deepEqual(await pinned(side), [two, one].map(hex));
  // A redacted pin counts for nothing, so the message is as it was before it: not pinned.
  const pinThree = await say(ben, { kind: KIND.pin, relates: three });
  await sync();
  assert.deepEqual(await pinned(ada), [two, one, three].map(hex));
  await ben.engine.redact(room, pinThree);
  for (const side of [ada, ben]) assert.deepEqual(await pinned(side), [two, one].map(hex));
  // A redacted message is no longer listed; a pin is not a row, and a pin of a pin lists nothing.
  await ben.engine.redact(room, two);
  await say(ada, { kind: KIND.pin, relates: pinOne });
  await sync();
  for (const side of [ada, ben]) {
    assert.deepEqual(await pinned(side), [hex(one)]);
    assert.deepEqual((await side.engine.messages(room)).messages.map((m) => m.text), ["one", "three"]);
  }
  await assert.rejects(ada.engine.pinned(hash(text("no room"))), { reason: "unknown room" });
});

test("kinds 10 to 13: the kernel reads a poll, a vote and the end of a poll, and refuses the rest", async () => {
  const target = hash(text("a poll"));
  const file = { address: hash(text("a file")), size: 10, kind: 3 };
  const reads = async (fields) => kernel.content(encodeContent({ sent: 1_800_000_000_000, ...fields }));
  const asks = pollText({ question: "Lunch?", options: ["Soup", "Salad"] });
  assert.equal(asks, "Lunch?\nSoup\nSalad");
  assert.equal(await reads({ kind: KIND.poll, text: asks }), "poll");
  assert.equal(await reads({ kind: KIND.pollMany, text: asks }), "poll-many");
  assert.equal(await reads({ kind: KIND.poll }), "refused"); // asks nothing
  assert.equal(await reads({ kind: KIND.poll, text: asks, relates: target }), "refused");
  assert.equal(await reads({ kind: KIND.pollMany, text: asks, attachments: [file] }), "refused");
  assert.equal(await reads({ kind: KIND.vote, relates: target, key: voteKey([2]) }), "vote");
  assert.equal(await reads({ kind: KIND.vote, relates: target, key: voteKey([3, 1]) }), "vote");
  assert.equal(await reads({ kind: KIND.vote, key: "1" }), "refused"); // names no poll
  assert.equal(await reads({ kind: KIND.vote, relates: target }), "refused"); // chooses nothing
  assert.equal(await reads({ kind: KIND.vote, relates: target, key: "1, 2" }), "refused"); // a space in the key
  assert.equal(await reads({ kind: KIND.pollEnd, relates: target }), "poll-end");
  assert.equal(await reads({ kind: KIND.pollEnd }), "refused");
  assert.equal(encodeContent({ kind: KIND.pollEnd, relates: target }).length, 43);
  const vote = decodeContent(encodeContent({ kind: KIND.vote, relates: target, key: voteKey([3, 1, 3]) }));
  assert.deepEqual([vote.kind, vote.key, hex(vote.relates)], [KIND.vote, "1,3", hex(target)]);
});

test("a poll's text is a question and 2 to 12 options; a vote's key names options once each, ascending, one where the poll takes one", () => {
  assert.equal(pollText({ question: " Lunch? ", options: ["Soup ", "Salad"] }), "Lunch?\nSoup\nSalad");
  assert.equal(pollText({ question: "Lunch?", options: ["Soup"] }), null);
  assert.equal(pollText({ question: "", options: ["Soup", "Salad"] }), null);
  assert.equal(pollText({ question: "Lunch?", options: ["Soup", " "] }), null);
  assert.equal(pollText({ question: "Lunch?", options: ["Soup", "Sal\nad"] }), null);
  assert.equal(pollText({ question: "Lunch?", options: Array.from({ length: 13 }, (_, i) => `option ${i}`) }), null);
  assert.equal(typeof pollText({ question: "Lunch?", options: Array.from({ length: 12 }, (_, i) => `option ${i}`) }), "string");
  assert.deepEqual(readPoll("Lunch?\nSoup\nSalad"), { question: "Lunch?", options: ["Soup", "Salad"] });
  for (const bad of ["", "Lunch?", "Lunch?\nSoup", "Lunch?\nSoup\n", "\nSoup\nSalad", `Q\n${Array.from({ length: 13 }, () => "o").join("\n")}`]) {
    assert.equal(readPoll(bad), null, JSON.stringify(bad));
  }
  assert.equal(voteKey([3, 1, 3]), "1,3");
  assert.deepEqual(readVote("2", 3, false), [2]);
  assert.deepEqual(readVote("1,3", 3, true), [1, 3]);
  for (const [key, count, many] of [["1,3", 3, false], ["4", 3, true], ["0", 3, true], ["3,1", 3, true], ["1,1", 3, true], ["01", 3, true], ["one", 3, true], ["", 3, true]]) {
    assert.equal(readVote(key, count, many), null, key);
  }
});

test("polls: one vote per member, the newest that counts; many answers only where the poll takes them; only its sender ends it, and a vote after the end does not count", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  const say = (side, fields) => side.engine.send(room, encodeContent({ sent: 1_800_000_000_000, ...fields }));
  const sync = async () => {
    for (const side of [ada, ben]) {
      for (const e of side.engine.timeline(room, { limit: 1000 }).events) {
        if (e.action === ACTION.send && !e.redacted) await side.engine.content(e.content);
      }
    }
  };
  const [A, B] = [hex(ada.identity), hex(ben.identity)];
  const pollOf = async (side, address) => (await side.engine.messages(room)).messages.find((m) => hex(m.address) === hex(address)).poll;
  const lunch = await say(ada, { kind: KIND.poll, text: pollText({ question: "Lunch?", options: ["Soup", "Salad", "Pie"] }) });
  const days = await say(ben, { kind: KIND.pollMany, text: pollText({ question: "Which days?", options: ["Mon", "Tue", "Wed"] }) });
  await say(ada, { kind: KIND.poll, text: "not a poll" }); // one line: left out
  const plain = await say(ada, { text: "a message" });
  await say(ben, { kind: KIND.vote, relates: lunch, key: voteKey([1]) });
  await say(ben, { kind: KIND.vote, relates: lunch, key: voteKey([2]) }); // Ben changes his mind
  await say(ben, { kind: KIND.vote, relates: lunch, key: voteKey([1, 3]) }); // two answers where one is taken: does not count
  await say(ben, { kind: KIND.vote, relates: lunch, key: "9" }); // no such option
  await say(ada, { kind: KIND.vote, relates: lunch, key: voteKey([2]) });
  await say(ada, { kind: KIND.vote, relates: days, key: voteKey([1, 3]) });
  await say(ben, { kind: KIND.vote, relates: days, key: voteKey([3]) });
  await say(ben, { kind: KIND.vote, relates: plain, key: "1" }); // a vote on a message is nothing
  await sync();
  for (const side of [ada, ben]) {
    const { messages } = await side.engine.messages(room);
    assert.deepEqual(messages.map((m) => m.kind), [KIND.poll, KIND.pollMany, KIND.message]);
    const poll = await pollOf(side, lunch);
    assert.deepEqual([poll.question, poll.options, poll.many, poll.ended], ["Lunch?", ["Soup", "Salad", "Pie"], false, null]);
    assert.deepEqual(poll.votes.map((v) => [...v].sort()), [[], [A, B].sort(), []]);
    assert.deepEqual((await pollOf(side, days)).votes, [[A], [], [A, B]]);
    assert.equal((await pollOf(side, days)).many, true);
    assert.equal(messages[2].poll, null);
  }
  // mine: this identity's choice, and every vote event of its own that counted, to take the vote back.
  const mine = await pollOf(ben, lunch);
  assert.deepEqual([mine.mine, mine.mineEvents.length], [[2], 2]);
  for (const address of mine.mineEvents) await ben.engine.redact(room, address);
  assert.deepEqual((await pollOf(ada, lunch)).votes, [[], [A], []]);
  assert.deepEqual((await pollOf(ben, lunch)).mine, []);
  // Only the poll's sender ends it; after the end, a vote does not count and the result stands.
  await say(ben, { kind: KIND.pollEnd, relates: lunch });
  await say(ben, { kind: KIND.vote, relates: lunch, key: voteKey([3]) });
  await sync();
  assert.deepEqual([(await pollOf(ada, lunch)).ended, (await pollOf(ada, lunch)).votes], [null, [[], [A], [B]]]);
  const end = await say(ada, { kind: KIND.pollEnd, relates: lunch });
  await say(ben, { kind: KIND.vote, relates: lunch, key: voteKey([1]) });
  await sync();
  for (const side of [ada, ben]) {
    const poll = await pollOf(side, lunch);
    assert.deepEqual([hex(poll.ended), poll.votes], [hex(end), [[], [A], [B]]]);
  }
  // A poll is not edited, and counts as an unread row; a vote does not.
  await say(ada, { kind: KIND.edit, relates: lunch, text: pollText({ question: "Dinner?", options: ["Soup", "Salad", "Pie"] }) });
  await sync();
  assert.equal((await pollOf(ben, lunch)).question, "Lunch?");
  assert.equal((await ben.engine.unread(room)).count, 2);
});

test("spaces: a space is a room marked as one that lists rooms; its admins keep the list, the last listing or unlisting of a room decides, and a later member reads it", async () => {
  const wire = direct();
  const [ada, ben, cy] = [await peer("ada", wire, { sealed: true }), await peer("ben", wire, { sealed: true }), await peer("cy", wire, { sealed: true })];
  const all = [ada, ben, cy];
  for (const a of all) for (const b of all) if (a !== b) await b.engine.keys.learn(await a.engine.keys.record());
  const settle = () => new Promise((done) => setTimeout(done, 200));
  const space = await ada.engine.createSpace();
  const state = await ada.engine.state(space);
  assert.deepEqual([state.space, state.history, state.power.send, state.joinFrom], [true, true, 50, null]);
  assert.equal((await ada.engine.preview(space)).space, true);
  const [general, random, secret] = [await ada.engine.createRoom(), await ada.engine.createRoom(), await ada.engine.createRoom()];
  assert.equal((await ada.engine.state(general)).space, false);
  const mark = (side, kind, room) => side.engine.send(space, encodeContent({ kind, relates: room, sent: 1_800_000_000_000 }));
  const listOf = async (side) => {
    for (const e of side.engine.timeline(space, { limit: 1000 }).events) if (e.action === ACTION.send && !e.redacted) await side.engine.content(e.content);
    return (await side.engine.children(space)).map((c) => hex(c.room));
  };
  assert.equal(await kernel.content(encodeContent({ kind: KIND.lists, relates: general })), "lists");
  assert.equal(await kernel.content(encodeContent({ kind: KIND.unlists, relates: general })), "unlists");
  assert.equal(await kernel.content(encodeContent({ kind: KIND.lists })), "refused"); // lists nothing
  const first = await mark(ada, KIND.lists, general);
  await mark(ada, KIND.lists, random);
  await mark(ada, KIND.lists, space); // a space does not list itself
  assert.deepEqual(await listOf(ada), [general, random].map(hex));
  const [entry] = await ada.engine.children(space);
  assert.deepEqual([hex(entry.by), hex(entry.entry)], [hex(ada.identity), hex(first)]);
  // Unlisting, then listing again, puts the room last; a redacted listing counts for nothing.
  await mark(ada, KIND.unlists, general);
  assert.deepEqual(await listOf(ada), [hex(random)]);
  await mark(ada, KIND.lists, general);
  const dropped = await mark(ada, KIND.lists, secret);
  assert.deepEqual(await listOf(ada), [random, general, secret].map(hex));
  await ada.engine.redact(space, dropped);
  assert.deepEqual(await listOf(ada), [random, general].map(hex));
  // A member reads the list and cannot change it: sending in a space needs power 50.
  await ada.engine.invite(space, ben.identity);
  await ben.engine.join(space);
  await settle();
  assert.deepEqual(await listOf(ben), [random, general].map(hex)); // listed before Ben joined: the space shares its history
  await assert.rejects(mark(ben, KIND.lists, secret), { reason: "needs power" });
  // A room says which space's members may join it; only an address or nothing fits, and a direct room has none.
  await ada.engine.changeSetting(general, "joinFrom", space);
  assert.equal(hex((await ada.engine.state(general)).joinFrom), hex(space));
  assert.equal(ada.engine.carries(general, space), false); // a room's address names no content to fetch
  await ada.engine.changeSetting(general, "joinFrom", null);
  assert.equal((await ada.engine.state(general)).joinFrom, null);
  await assert.rejects(ada.engine.changeSetting(general, "joinFrom", text("not an address")), { reason: "malformed" });
  const pair = await ada.engine.createDirect(cy.identity);
  assert.equal(await ada.engine.mayChangeSetting(pair, "space", true), false);
  assert.equal(await ada.engine.mayChangeSetting(pair, "joinFrom", space), false);
  await assert.rejects(ada.engine.children(hash(text("no room"))), { reason: "unknown room" });
});

test("a member of the space a room names is let in by an invitation from a member of both, once, and never back in after leaving", async () => {
  const wire = direct();
  const [ada, ben, cy, di] = [await peer("ada", wire), await peer("ben", wire), await peer("cy", wire), await peer("di", wire)];
  const space = await ada.engine.createSpace();
  const room = await ada.engine.createRoom();
  for (const p of [ben, cy]) { await ada.engine.invite(space, p.identity); await p.engine.join(space); }
  const status = (engine, where, who) => standing(engine, where, who.identity)?.status ?? 0;
  // The room names no space yet: nobody is let in.
  assert.equal(await ada.engine.admitFromSpace(room, ben.identity), false);
  await ada.engine.changeSetting(room, "joinFrom", space);
  // Di is no member of the space; Ben is. Ada, in both, invites Ben, and Ben joins as anyone invited does.
  assert.equal(await ada.engine.admitFromSpace(room, di.identity), false);
  assert.equal(await ada.engine.admitFromSpace(room, ben.identity), true);
  assert.equal(status(ada.engine, room, ben), 1);
  assert.equal(await ada.engine.admitFromSpace(room, ben.identity), false); // already invited: not twice
  await ben.engine.join(room);
  assert.equal(status(ada.engine, room, ben), 2);
  // Cy is in the space and not in the room, so Cy's device lets nobody in: it does not hold the room.
  assert.equal(await cy.engine.admitFromSpace(room, di.identity), false);
  // Ben, now in both, may invite (inviting needs power 0), so Ben lets Cy in.
  assert.equal(await ben.engine.admitFromSpace(room, cy.identity), true);
  await cy.engine.join(room);
  // Someone who left, or was removed, is not let back in this way.
  await ada.engine.kick(room, cy.identity);
  assert.equal(await ada.engine.admitFromSpace(room, cy.identity), false);
  assert.equal(await ben.engine.admitFromSpace(room, cy.identity), false);
  // Where inviting needs power the member lacks, the kernel's answer stands: nobody is let in by them.
  await ada.engine.invite(space, di.identity);
  await di.engine.join(space);
  await ada.engine.changeSetting(room, "power.invite", 50);
  assert.equal(await ben.engine.admitFromSpace(room, di.identity), false);
  assert.equal(await ada.engine.admitFromSpace(room, di.identity), true);
  // The setting cleared, nobody is let in.
  const other = await ada.engine.createRoom();
  await ada.engine.changeSetting(other, "joinFrom", space);
  await ada.engine.changeSetting(other, "joinFrom", null);
  assert.equal(await ada.engine.admitFromSpace(other, ben.identity), false);
  assert.equal(await ada.engine.admitFromSpace(hash(text("no room")), ben.identity), false);
});

test("asking to join: a room that takes asks lets nobody in without an invitation; an ask is answered by one, or declined; a report reaches only who may redact", async () => {
  const wire = direct();
  const [ada, ben, zed] = [await peer("ada", wire), await peer("ben", wire), await peer("zed", wire)];
  const room = await ada.engine.createRoom();
  await ada.engine.invite(room, ben.identity);
  await ben.engine.join(room);
  const hand = async (from, to) => { for (const n of await from.engine.notes.notesFor(room, to.identity)) await to.engine.notes.receive(n); };
  // Not asking yet: Zed's device holds the room (this wire hands every event to every peer) and knows it.
  await assert.rejects(zed.engine.notes.ask(room, "hello"), { reason: "not allowed" });
  await ada.engine.changeSetting(room, "asking", true);
  await zed.engine.notes.ask(room, "hello");
  const state = await ada.engine.state(room);
  assert.deepEqual([state.asking, state.open], [true, false]);
  assert.equal((await ada.engine.preview(room)).asking, true);
  // Asking is not open: holding the room's events, Zed still cannot join without an invitation.
  await assert.rejects(zed.engine.join(room), { reason: "closed" });
  // The ask reaches Ben, who passes it to Ada. Declining takes the power to invite: by default every member
  // has it, and here the room keeps it for power 50, so Ben does not.
  await ada.engine.changeSetting(room, "power.invite", 50);
  await hand(zed, ben);
  await hand(ben, ada);
  assert.deepEqual((await ada.engine.notes.asks(room)).map((a) => [hex(a.from), a.text]), [[hex(zed.identity), "hello"]]);
  await assert.rejects(ben.engine.notes.decline(room, zed.identity), { reason: "not allowed" });
  await ada.engine.invite(room, zed.identity);
  assert.deepEqual(await ada.engine.notes.asks(room), []); // invited: no longer waiting
  await zed.engine.join(room);
  // A report by Ben reaches Ada, who may redact, and is not handed to Zed, who may not.
  const said = await zed.engine.send(room, message("something rude"));
  const report = await ben.engine.notes.report(room, said, "rude");
  assert.deepEqual((await ben.engine.notes.notesFor(room, zed.identity)).filter((n) => n.kind === NOTE.report), []);
  await hand(ben, zed);
  assert.deepEqual(zed.engine.notes.reports(room), []);
  await hand(ben, ada);
  assert.deepEqual(ada.engine.notes.reports(room).map((r) => [hex(r.about), r.text]), [[hex(said), "rude"]]);
  // Acting on it is an ordinary redaction; closing it is the moderator's note.
  await ada.engine.redact(room, said);
  await ada.engine.notes.close(room, report);
  assert.deepEqual(ada.engine.notes.reports(room), []);
  // Back to invited only, and to open: asking is neither.
  await ada.engine.changeSetting(room, "asking", false);
  assert.deepEqual([(await ada.engine.state(room)).asking, (await ada.engine.state(room)).open], [false, false]);
  await ada.engine.changeSetting(room, "open", true);
  assert.deepEqual([(await ada.engine.state(room)).asking, (await ada.engine.state(room)).open], [false, true]);
});

test("a device forwards for a member only with consent, as a joined member, and only without a direct path", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const eve = await peer("eve", wire);
  const room = await ada.engine.createDirect(ben.identity);
  assert.equal(await ada.engine.mayForward(room, { consented: true }), true);
  assert.equal(await ada.engine.mayForward(room, { consented: false }), false);
  assert.equal(await ada.engine.mayForward(room, { consented: true, directPath: true }), false);
  // Ben is invited, not joined; Eve is not in the room; an unknown room forwards nothing.
  assert.equal(await ben.engine.mayForward(room, { consented: true }), false);
  assert.equal(await eve.engine.mayForward(room, { consented: true }), false);
  assert.equal(await ada.engine.mayForward(hash(text("no room")), { consented: true }), false);
});

test("read markers: signed, forward only, read by every member; unread and mentions over the whole room; a setting not to send", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const eve = await peer("eve", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  const say = (fields) => ada.engine.send(room, encodeContent({ sent: 1_800_000_000_000, ...fields }));
  const one = await say({ text: "one" });
  const two = await say({ text: "two" });
  const three = await say({ text: "for ben", mentions: [ben.identity] });
  for (const e of ben.engine.timeline(room).events) if (e.action === ACTION.send) await ben.engine.content(e.content);
  assert.deepEqual(await ben.engine.unread(room), { count: 3, mentions: 1, missing: 0, threads: {} });
  assert.equal(await ben.engine.markRead(room, two), true);
  assert.deepEqual(ada.engine.readers(room, one), [hex(ben.identity)]);
  assert.deepEqual(ada.engine.readers(room, two), [hex(ben.identity)]);
  assert.deepEqual(ada.engine.readers(room, three), []);
  assert.deepEqual(await ben.engine.unread(room), { count: 1, mentions: 1, missing: 0, threads: {} });
  // A marker never moves back.
  assert.equal(await ben.engine.markRead(room, one), false);
  // A receipt signed by another identity's device, or by someone the room does not list, is refused.
  const forged = { room, identity: ben.identity, device: eve.device, address: three, signature: await eve.options.signer.sign(text("anything")) };
  assert.equal(await ada.engine.receiveReceipt(forged), false);
  assert.deepEqual(ada.engine.readers(room, three), []);
  // With receipts off the marker moves here, and nobody else hears it.
  ben.engine.sendReceipts(false);
  assert.equal(await ben.engine.markRead(room, three), true);
  assert.deepEqual(await ben.engine.unread(room), { count: 0, mentions: 0, missing: 0, threads: {} });
  assert.deepEqual(ada.engine.readers(room, three), []);
  // Reopened on the same store, Ben's own marker is still there.
  const again = ben.reopen();
  await again.restore();
  assert.deepEqual(await again.unread(room), { count: 0, mentions: 0, missing: 0, threads: {} });
});

test("a receipt for an event not held yet waits for it", async () => {
  const wire = direct();
  const sent = [];
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  wire.deliver = async (_other, m) => { sent.push(m); };
  const late = await ben.engine.send(room, message("late"));
  const signature = await ben.options.signer.sign(Uint8Array.from([...new TextEncoder().encode("uor-comms receipt v1"), ...room, ...ben.identity, ...late]));
  assert.equal(await ada.engine.receiveReceipt({ room, identity: ben.identity, device: ben.device, address: late, signature }), false);
  for (const m of sent) await ada.engine.receive(m);
  assert.deepEqual(ada.engine.readers(room, late), [hex(ben.identity)]);
});

test("a room's preview is its name, picture, number of joined members and whether it is open, from the store", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createRoom();
  await ada.engine.invite(room, ben.identity);
  assert.deepEqual(await ada.engine.preview(room), { name: null, picture: null, members: 1, open: false, asking: false, space: false });
  await ben.engine.join(room);
  await ada.engine.changeSetting(room, "name", text("the club"));
  await ada.engine.changeSetting(room, "picture", text("a picture"));
  await ada.engine.changeSetting(room, "open", true);
  const seen = await ada.engine.preview(room);
  assert.equal(new TextDecoder().decode(seen.name), "the club");
  assert.deepEqual([hex(seen.picture), seen.members, seen.open], [hex(hash(text("a picture"))), 2, true]);
  assert.equal(await ada.engine.preview(hash(text("no room"))), null);
});

test("soft-fail: a banned member's message written as the ban was is hidden on every peer; earlier and later ones are not", async () => {
  const wire = direct();
  const ada = await peer("ada", wire);
  const ben = await peer("ben", wire);
  const room = await ada.engine.createRoom();
  await ada.engine.invite(room, ben.identity);
  await ben.engine.join(room);
  await ben.engine.send(room, message("seen before the ban"));
  // A partition: what each writes now reaches the other only later.
  const held = [];
  wire.deliver = async (other, m) => { held.push([other, m]); };
  const during = await ben.engine.send(room, message("written as the ban was"));
  await ada.engine.ban(room, ben.identity);
  wire.deliver = (other, m) => other.receive(m);
  for (const [other, m] of held) await other.receive(m);
  const texts = async (side) => {
    for (const e of side.engine.timeline(room, { limit: 1000 }).events) if (e.action === ACTION.send) await side.engine.content(e.content);
    return (await side.engine.messages(room)).messages.map((m) => m.text);
  };
  for (const side of [ada, ben]) {
    assert.deepEqual(await texts(side), ["seen before the ban"]);
    assert.equal(side.engine.timeline(room).events.find((e) => hex(e.address) === hex(during)).softFailed, true);
  }
  // After an unban and a new invitation, Ben's messages descend from the ban and show again.
  await ada.engine.unban(room, ben.identity);
  await ada.engine.invite(room, ben.identity);
  await ben.engine.join(room);
  await ben.engine.send(room, message("after the unban"));
  for (const side of [ada, ben]) assert.deepEqual(await texts(side), ["seen before the ban", "after the unban"]);
  assert.deepEqual(await ada.engine.unread(room), { count: 2, mentions: 0, missing: 0, threads: {} });
});

test("sealed: members read each other's messages; a removed member reads none after, a joiner none before, and unsealed content is refused", async () => {
  const wire = direct();
  const [ada, ben, cy] = [await peer("ada", wire, { sealed: true }), await peer("ben", wire, { sealed: true }), await peer("cy", wire, { sealed: true })];
  const dee = await peer("dee", wire); // no keyring: what it sends is not sealed
  const meet = async () => { for (const a of [ada, ben, cy]) for (const b of [ada, ben, cy]) if (a !== b) await b.engine.keys.learn(await a.engine.keys.record()); };
  await meet();
  const room = await ada.engine.createRoom();
  for (const p of [ben, dee]) { await ada.engine.invite(room, p.identity); await p.engine.join(room); }
  const say = (side, t) => side.engine.send(room, encodeContent({ sent: 1_800_000_000_000, text: t }));
  const texts = async (side) => (await side.engine.messages(room)).messages.filter((m) => !m.locked).map((m) => m.text);
  const fetchAll = async (side) => {
    for (const e of side.engine.timeline(room, { limit: 1000 }).events) if (e.action === ACTION.send) await side.engine.content(e.content);
  };
  await say(ada, "first");
  await say(dee, "in the clear");
  for (const side of [ada, ben]) { await fetchAll(side); assert.deepEqual(await texts(side), ["first"]); }
  // What the stores hold is sealed: the words are in no store.
  for (const store of wire.stores) for (const e of ada.engine.timeline(room, { limit: 1000 }).events) {
    const bytes = e.action === ACTION.send ? await store.get(e.content) : null;
    if (bytes && hex(e.sender) === hex(ada.identity)) assert.equal(new TextDecoder().decode(bytes).includes("first"), false);
  }
  assert.deepEqual(ada.engine.encryption(room), { sealed: true, epoch: ada.engine.encryption(room).epoch });
  // Ben is kicked and Cy joins: Ada's next message is for the new epoch's holders.
  await ada.engine.kick(room, ben.identity);
  await ada.engine.invite(room, cy.identity);
  await cy.engine.join(room);
  await say(ada, "second");
  for (const side of [ada, ben, cy]) await fetchAll(side);
  assert.deepEqual(await texts(ada), ["first", "second"]);
  assert.deepEqual(await texts(cy), ["second"]);
  const cyView = await cy.engine.messages(room);
  assert.equal(cyView.locked, 1); // "first" is held, sealed, and its key never reached Cy
  // It keeps its place as a locked row, with nothing of its content.
  assert.deepEqual(cyView.messages.map((m) => (m.locked ? ["locked", hex(m.sender)] : m.text)), [["locked", hex(ada.identity)], "second"]);
  assert.equal(cyView.missing, 0);
  assert.deepEqual(await texts(ben), ["first"]);
  assert.ok((await ben.engine.messages(room)).locked >= 1);
});

test("shared history: a joiner reads what was written while sharing was on, never what was written while it was off, and a removed member nothing after", async () => {
  const wire = direct();
  const [ada, ben, cy, di] = [await peer("ada", wire, { sealed: true }), await peer("ben", wire, { sealed: true }),
    await peer("cy", wire, { sealed: true }), await peer("di", wire, { sealed: true })];
  const all = [ada, ben, cy, di];
  for (const a of all) for (const b of all) if (a !== b) await b.engine.keys.learn(await a.engine.keys.record());
  const room = await ada.engine.createRoom();
  await ada.engine.invite(room, ben.identity);
  await ben.engine.join(room);
  const say = (side, t) => side.engine.send(room, encodeContent({ sent: 1_800_000_000_000, text: t }));
  const view = async (side) => {
    for (const e of side.engine.timeline(room, { limit: 1000 }).events) if (e.action === ACTION.send) await side.engine.content(e.content);
    return (await side.engine.messages(room)).messages.map((m) => (m.locked ? "locked" : m.text));
  };
  // A wrap is handed to a peer at once but opened in its own time: let the keyrings finish.
  const settle = () => new Promise((done) => setTimeout(done, 200));
  // Off by default, and only who may change settings turns it on; a direct room never shares.
  assert.equal((await ada.engine.state(room)).history, false);
  await assert.rejects(ben.engine.changeSetting(room, "history", true), { reason: "needs power" });
  const pair = await ada.engine.createDirect(ben.identity);
  assert.equal(await ada.engine.mayChangeSetting(pair, "history", true), false);
  await say(ada, "before sharing");
  const epoch = ada.engine.encryption(room).epoch;
  await ada.engine.changeSetting(room, "history", true);
  // Switching it on begins an epoch, so nothing written before is in a shared one.
  assert.equal(ada.engine.encryption(room).epoch, epoch + 1);
  assert.equal((await ben.engine.state(room)).history, true);
  await say(ada, "shared by ada");
  await say(ben, "shared by ben");
  await ada.engine.invite(room, cy.identity);
  await cy.engine.join(room);
  await settle();
  assert.deepEqual(await view(cy), ["locked", "shared by ada", "shared by ben"]);
  // Switching it off begins an epoch too: what follows is for its members only.
  await ada.engine.changeSetting(room, "history", false);
  await say(ada, "after sharing");
  assert.deepEqual(await view(cy), ["locked", "shared by ada", "shared by ben", "after sharing"]);
  await ada.engine.invite(room, di.identity);
  await di.engine.join(room);
  await say(ben, "with di");
  await settle();
  assert.deepEqual(await view(di), ["locked", "shared by ada", "shared by ben", "locked", "with di"]);
  // Switching it on again opens nothing written while it was off.
  await ada.engine.changeSetting(room, "history", true);
  await settle();
  assert.deepEqual(await view(di), ["locked", "shared by ada", "shared by ben", "locked", "with di"]);
  // A removed member holds nothing from its removal on, shared or not.
  await ada.engine.kick(room, cy.identity);
  await say(ada, "without cy");
  await settle();
  assert.deepEqual((await view(cy)).at(-1), "locked");
  assert.deepEqual((await view(di)).at(-1), "without cy");
  for (const side of [ada, ben]) {
    assert.deepEqual(await view(side), ["before sharing", "shared by ada", "shared by ben", "after sharing", "with di", "without cy"]);
  }
});

test("media: a sealed file travels with a message, opens for members with its name and type, and goes when the message is redacted", async () => {
  const wire = direct();
  const [ada, ben] = [await peer("ada", wire, { sealed: true }), await peer("ben", wire, { sealed: true })];
  for (const [a, b] of [[ada, ben], [ben, ada]]) await b.engine.keys.learn(await a.engine.keys.record());
  const room = await ada.engine.createRoom();
  await ada.engine.invite(room, ben.identity);
  await ben.engine.join(room);
  const photo = new Uint8Array(300_000).map((_, i) => i % 251);
  const attachment = await ada.engine.attach(room, photo, { kind: 0, name: "café.jpg", type: "image/jpeg", width: 640, height: 480, thumbnail: photo.slice(0, 500) });
  assert.equal(attachment.size, photo.length);
  // The store holds the file sealed: neither its bytes nor its name can be read there.
  const held = await ada.store.get(attachment.address);
  assert.equal(new TextDecoder().decode(held).includes("café"), false);
  const sent = await ada.engine.send(room, encodeContent({ sent: 1_800_000_000_000, attachments: [attachment] }));
  for (const e of ben.engine.timeline(room, { limit: 1000 }).events) if (e.action === ACTION.send) await ben.engine.content(e.content);
  const [message] = (await ben.engine.messages(room)).messages;
  assert.equal(message.text, "");
  assert.equal(hex(message.attachments[0].address), hex(attachment.address));
  const file = await ben.engine.file(message.attachments[0].address, message.sender);
  assert.deepEqual([file.name, file.type, file.bytes.length], ["café.jpg", "image/jpeg", photo.length]);
  assert.deepEqual(file.bytes, photo);
  assert.ok(await ben.engine.file(message.attachments[0].thumbnail, message.sender));
  // Opened as another sender's, it does not open.
  assert.equal(await ben.engine.file(attachment.address, ben.identity), null);
  // A file over 25 MB is refused before it is sealed.
  await assert.rejects(ada.engine.attach(room, new Uint8Array(25 * 1024 * 1024 + 1)), { reason: "file size" });
  // Redacting the message withdraws the file from every store that admits the redaction.
  await ada.engine.redact(room, sent);
  assert.equal(await ada.store.get(attachment.address), null);
});

test("what a removed device signed before its removal is admitted once a device in good standing builds on it", async () => {
  const wire = direct();
  const ada = await peer("ada lost", wire);
  const ben = await peer("ben of the lost", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  const before = await ada.engine.send(room, message("before the loss"));
  const fromBen = await ben.engine.send(room, message("from Ben"));
  const first = await ada.engine.send(room, message("nothing built on this"));
  const second = await ada.engine.send(room, message("nor on this, which cites the one before"));
  const kept = ben.engine.eventsOf(room);
  assert.equal(kept.length, 6);

  // Ada's device is removed, as a recovery removes every other device. Her new device has seen nothing.
  removedDevices.add(hex(ada.device));
  const again = await peer("ada recovered", direct(), { as: "ada lost" });
  for (const event of kept) await again.engine.receive(event);
  const holds = () => again.engine.eventsOf(room).map((e) => hex(e.address));
  // Everything a device in good standing built on is in, the removed device's own join and message among them.
  assert.equal(holds().length, 4);
  assert.ok(holds().includes(hex(before)) && holds().includes(hex(fromBen)));
  assert.equal(standing(again.engine, room, ada.identity).status, 2);
  assert.equal(standing(again.engine, room, ben.identity).status, 2);
  // What nothing built on waits: an event of the removed device does not vouch for another of its own.
  assert.ok(!holds().includes(hex(first)) && !holds().includes(hex(second)));
  assert.deepEqual(await again.engine.receive(ben.engine.eventOf(room, second)), { admitted: false, reason: "device", held: true });

  // Ben writes again. His event builds on the last one, which is admitted and in turn vouches for the one it cites.
  const later = await ben.engine.send(room, message("after the recovery"));
  assert.deepEqual(await again.engine.receive(ben.engine.eventOf(room, later)), { admitted: true, address: later });
  assert.deepEqual(again.engine.timeline(room).events.map((e) => hex(e.address)), ben.engine.timeline(room).events.map((e) => hex(e.address)));

  // And the recovered device writes where Ben reads it.
  wire.peers.push(again.engine);
  again.options.transport.announce = async (m) => { await ben.engine.receive(m); };
  const mine = await again.engine.send(room, message("as Ada again"));
  assert.ok(ben.engine.eventsOf(room).some((e) => hex(e.address) === hex(mine)));
});

test("a peer keeps what it admitted from a device that was removed later, also across a restore", async () => {
  const wire = direct();
  const ada = await peer("ada kept", wire);
  const ben = await peer("ben keeps", wire);
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  const head = await ada.engine.send(room, message("a head nothing cites"));
  removedDevices.add(hex(ada.device));
  const reopened = ben.reopen();
  await reopened.restore();
  assert.deepEqual(reopened.eventsOf(room).map((e) => hex(e.address)), ben.engine.eventsOf(room).map((e) => hex(e.address)));
  assert.ok(reopened.eventsOf(room).some((e) => hex(e.address) === hex(head)));
  assert.equal(standing(reopened, room, ada.identity).status, 2);
});

test("a device that was never the sender's is refused, removed or not, and nothing vouches for it", async () => {
  const wire = direct();
  const ada = await peer("ada plain", wire);
  const ben = await peer("ben plain", wire);
  const eve = await peer("eve plain", direct());
  const room = await ada.engine.createDirect(ben.identity);
  await ben.engine.join(room);
  // Eve signs as Ada with her own device, and has that device "removed": still refused, never held.
  const bytes = encode({ action: ACTION.send, room, sender: ada.identity, device: eve.device, content: hash(text("forged")), parents: [...ben.engine.eventsOf(room)].slice(-1).map((e) => e.address) });
  removedDevices.add(hex(eve.device));
  const forged = { address: hash(bytes), bytes, signature: await eve.options.signer.sign(bytes) };
  const answer = await ben.engine.receive(forged);
  assert.equal(answer.admitted, false);
  assert.equal(answer.reason, "device");
  assert.notEqual(answer.held, true);
});

test("no host module holds text a page's import check refuses", async () => {
  // A page loads these modules from blobs of their checked bytes and refuses one whose text, outside the allowed
  // import lines, could be another import: `import` before a call or a template, or `from` before a quoted
  // specifier that is not a relative path, comments and strings included (Holo Messenger's engineLoad). A plain
  // string such as "from" followed by another string trips it, and then no page can start on that version.
  const allowed = /^(import|export)\s*(\{[\w\s,$]*\}|\*\s*as\s+[\w$]+)\s*from\s*(["'])(\.{1,2}\/[\w./-]+\.m?js)\3;?\s*$/;
  const past = (t, i) => {
    for (;;) {
      while (/\s/.test(t[i] ?? "")) i++;
      if (t.startsWith("/*", i)) { const j = t.indexOf("*/", i + 2); i = j < 0 ? t.length : j + 2; }
      else if (t.startsWith("//", i)) { const j = t.indexOf("\n", i); i = j < 0 ? t.length : j + 1; }
      else return i;
    }
  };
  const here = new URL(".", import.meta.url);
  const shipped = (await readdir(here)).filter((n) => n.endsWith(".mjs") && !n.includes("test") && n !== "publish.mjs");
  assert.ok(shipped.includes("transport.mjs") && shipped.includes("engine.mjs"));
  const refused = [];
  for (const name of shipped) {
    const rest = (await readFile(new URL(name, here), "utf8")).split("\n").filter((l) => !allowed.test(l)).join("\n");
    for (const m of rest.matchAll(/(?<![\w$.])(import|from)(?![\w$])/g)) {
      const i = past(rest, m.index + m[0].length);
      const c = rest[i] ?? "";
      if ((m[1] === "import" && (c === "(" || c === "`")) || ((c === '"' || c === "'") && !/^\.\.?\//.test(rest.slice(i + 1)))) {
        refused.push(`${name}: ${rest.slice(Math.max(0, m.index - 40), m.index + 40).replace(/\s+/g, " ")}`);
      }
    }
  }
  assert.deepEqual(refused, []);
});

test("publishing the same files from a later commit keeps the version's manifest, commit and all", async () => {
  const { publish } = await import("./publish.mjs");
  const { mkdtemp, writeFile: put, readFile: get } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join: at } = await import("node:path");
  const dir = await mkdtemp(at(tmpdir(), "publish-"));
  const holo = at(dir, "kernel.holo");
  await put(holo, "a kernel");
  const first = at(dir, "first"), second = at(dir, "second");
  const index = await publish({ site: first, holo, live: "https://example.invalid/", commit: "a04d62e", fetcher: async () => ({ ok: false }) });
  // The second run sees the first live, as the site serves it.
  const served = async (url) => {
    const path = new URL(url).pathname.slice(1);
    try { const bytes = await get(at(first, path)); return { ok: true, arrayBuffer: async () => bytes }; } catch { return { ok: false }; }
  };
  const again = await publish({ site: second, holo, live: "https://example.invalid/", commit: "cb16cd8", fetcher: served });
  assert.equal(again.latest, index.latest);
  const manifest = JSON.parse(await get(at(second, "engine", index.latest, "manifest.json"), "utf8"));
  assert.equal(manifest.commit, "a04d62e"); // not rewritten to the later commit
  // Different files are a new version, with the new commit.
  await put(holo, "another kernel");
  const third = await publish({ site: at(dir, "third"), holo, live: "https://example.invalid/", commit: "d00d", fetcher: served });
  assert.notEqual(third.latest, index.latest);
  assert.equal(JSON.parse(await get(at(dir, "third", "engine", third.latest, "manifest.json"), "utf8")).commit, "d00d");
});
