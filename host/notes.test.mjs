// Notes to a room's moderators (host/notes.mjs): asks, declines, reports and closes. The signer here is a
// P-256 key per device in one shared register, and the room's standing is a table the test edits.
//   node --test host/notes.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { blake3 } from "../try/vendor/prism-code/src/blake3.mjs";
import { hex } from "./event.mjs";
import { NOTE, noteBook, noteBytes } from "./notes.mjs";

const hash = (b) => blake3(b);
const id = (t) => hash(new TextEncoder().encode(t));
const room = id("room");

function world() {
  const register = new Map(); // device hex -> { identity hex, publicKey }
  const removed = new Set();
  const verdict = async (who, by) => register.get(hex(by))?.identity === hex(who) && !removed.has(hex(by));
  const verify = async (bytes, signature, who, by) => {
    const entry = register.get(hex(by));
    return Boolean(entry) && entry.identity === hex(who) && signature instanceof Uint8Array
      && crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, entry.publicKey, signature, bytes);
  };
  // The room as every device holding it sees it; a device in `outside` holds no room.
  const room0 = { asking: true, invite: 50, redact: 50, members: new Map() };
  const outside = new Set();
  let clock = 1_800_000_000_000;
  async function person(name, { status = 0, power = 0, holds = true, saved = [] } = {}) {
    const identity = id(name), device = id(name + " device");
    if (status) room0.members.set(hex(identity), { status, power });
    if (!holds) outside.add(hex(identity));
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    register.set(hex(device), { identity: hex(identity), publicKey: pair.publicKey });
    const signer = { sign: async (b) => new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, b)), verify };
    const kept = { notes: saved };
    const book = noteBook({ hash, signer, verdict, identity, device, saved, save: (n) => { kept.notes = n; }, now: () => (clock += 1000),
      standing: async (r) => (hex(r) === hex(room) && !outside.has(hex(identity)) ? room0 : null) });
    await book.ready;
    return { identity, device, book, kept, signer };
  }
  return { person, room: room0, removed, tick: (ms) => { clock += ms; } };
}

/** Hands every note each side may give the other, as peers meeting would; answers how many were new. */
async function meet(...sides) {
  let fresh = 0;
  for (const a of sides) for (const b of sides) {
    if (a !== b) for (const n of await a.book.notesFor(room, b.identity)) if (await b.book.receive(n)) fresh += 1;
  }
  return fresh;
}

test("asking: a person outside asks, members see it, a member who may invite declines it, and a new ask may follow", async () => {
  const w = world();
  const admin = await w.person("admin", { status: 2, power: 100 });
  const member = await w.person("member", { status: 2 });
  const zed = await w.person("zed", { holds: false });
  await zed.book.ask(room, "I am Zed, from the choir");
  await meet(zed, member); // Zed reaches a member, who passes it on
  await meet(member, admin);
  for (const side of [member, admin]) {
    const [ask] = await side.book.asks(room);
    assert.deepEqual([hex(ask.from), ask.text], [hex(zed.identity), "I am Zed, from the choir"]);
  }
  // A member without the power to invite cannot decline; the admin can, and the ask is gone everywhere it reaches.
  await assert.rejects(member.book.decline(room, zed.identity), { reason: "not allowed" });
  await admin.book.decline(room, zed.identity);
  await meet(admin, member);
  for (const side of [member, admin]) assert.deepEqual(await side.book.asks(room), []);
  // The declined ask does not come back when Zed offers it again; a later ask is a new one.
  assert.equal(await meet(zed, member), 0);
  await zed.book.ask(room, "please");
  await meet(zed, member);
  assert.deepEqual((await member.book.asks(room)).map((a) => a.text), ["please"]);
  // One ask per person: a newer one replaces the older.
  await zed.book.ask(room, "pretty please");
  await meet(zed, member);
  assert.deepEqual((await member.book.asks(room)).map((a) => a.text), ["pretty please"]);
  // Once invited, Zed's ask is no longer waiting, though no note said so.
  w.room.members.set(hex(zed.identity), { status: 1, power: 0 });
  assert.deepEqual(await member.book.asks(room), []);
});

test("asking: refused where the room takes no asks, from a member or a banned person, and over 200 bytes", async () => {
  const w = world();
  const member = await w.person("member", { status: 2 });
  const zed = await w.person("zed", { holds: false });
  const banned = await w.person("banned", { status: 4, holds: false });
  await banned.book.ask(room, "let me back");
  assert.equal(await meet(banned, member), 0);
  await assert.rejects(member.book.ask(room, "I am in already"), { reason: "not allowed" });
  await assert.rejects(zed.book.ask(room, "x".repeat(201)));
  w.room.asking = false;
  await zed.book.ask(room, "hello");
  assert.equal(await meet(zed, member), 0);
  assert.deepEqual(await member.book.asks(room), []);
});

test("reporting: only members with the power to redact are handed a report, they pass it among themselves, and closing ends it", async () => {
  const w = world();
  const admin = await w.person("admin", { status: 2, power: 100 });
  const mod = await w.person("mod", { status: 2, power: 50 });
  const reporter = await w.person("reporter", { status: 2 });
  const accused = await w.person("accused", { status: 2 });
  const event = id("a bad message");
  const report = await reporter.book.report(room, event, "spam");
  // The reporter's device hands the report to a moderator and to nobody else.
  assert.deepEqual(await reporter.book.notesFor(room, accused.identity), []);
  assert.equal((await reporter.book.notesFor(room, mod.identity)).length, 1);
  assert.equal(await meet(reporter, accused), 0);
  assert.equal(await meet(reporter, mod), 1);
  assert.equal(await meet(mod, admin), 1);
  for (const side of [mod, admin]) {
    const [seen] = side.book.reports(room);
    assert.deepEqual([hex(seen.from), hex(seen.about), seen.text, hex(seen.id)], [hex(reporter.identity), hex(event), "spam", hex(report)]);
  }
  assert.deepEqual(accused.book.reports(room), []);
  // A member without the power refuses a report even if a moderator's device offered it.
  const [note] = await mod.book.notesFor(room, admin.identity);
  assert.equal(await accused.book.receive(note), false);
  // Only a member who may redact closes it; then it is gone for the moderators, and does not come back.
  await assert.rejects(reporter.book.close(room, report), { reason: "not allowed" });
  await mod.book.close(room, report);
  await meet(mod, admin);
  for (const side of [mod, admin]) assert.deepEqual(side.book.reports(room), []);
  assert.equal(await meet(reporter, admin), 0);
  // Someone outside the room, or no longer joined, reports nothing.
  const zed = await w.person("zed", { holds: false });
  await assert.rejects(zed.book.report(room, event, "x"), { reason: "unknown room" });
  w.room.members.set(hex(accused.identity), { status: 3, power: 0 });
  await assert.rejects(accused.book.report(room, event, "x"), { reason: "not allowed" });
  await assert.rejects(reporter.book.report(room, event, "x".repeat(501)));
});

test("a note changed after signing, signed by another's device, or by a removed device is refused; notes survive a reload", async () => {
  const w = world();
  const admin = await w.person("admin", { status: 2, power: 100 });
  const member = await w.person("member", { status: 2 });
  const zed = await w.person("zed", { holds: false });
  await zed.book.ask(room, "hello");
  const [ask] = await zed.book.notesFor(room, member.identity);
  assert.equal(await member.book.receive({ ...ask, text: "hello!" }), false);
  assert.equal(await member.book.receive({ ...ask, from: admin.identity }), false);
  assert.equal(await member.book.receive({ ...ask, kind: NOTE.report }), false);
  assert.equal(await member.book.receive({ ...ask, kind: 9 }), false);
  assert.equal(await member.book.receive(ask), true);
  assert.equal(await member.book.receive(ask), false); // held already
  // The bytes signed name the kind, the room, the sender, the device, what it is about, the time and the text.
  assert.equal(noteBytes(ask).length, "uor-comms note v1".length + 1 + 128 + 8 + 2 + 5);
  // After a reload the member still holds it.
  const again = noteBook({ hash, signer: member.signer, verdict: async () => true, identity: member.identity, device: member.device,
    saved: member.kept.notes, standing: async () => w.room });
  await again.ready;
  assert.deepEqual((await again.asks(room)).map((a) => a.text), ["hello"]);
  // A removed device's notes are refused from then on.
  w.removed.add(hex(zed.device));
  assert.equal(await admin.book.receive(ask), false);
});
