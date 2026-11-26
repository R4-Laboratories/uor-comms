// The Prism ID signer (host/prism.mjs), with real Prism ids from stitch's Prism id and the frame's own
// verifySession: a frame in memory stands in for <prism-frame>, signing as frame.sign does.
//   node --test host/prism.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { verifySession } from "../frame/panels.mjs";
import * as Prism from "../identity/prism-id.mjs";
import { blake3 } from "../try/vendor/prism-code/src/blake3.mjs";
import { hex } from "./event.mjs";
import { kappaBytes, prismSigner } from "./prism.mjs";

const APP = "https://app.example";
const hash = (b) => blake3(b);
const text = (t) => new TextEncoder().encode(t);
const b64u = (bytes) => Buffer.from(bytes).toString("base64url");

/** A frame for one device of an id: a session key it delegated, and `sign` as frame.sign answers. */
async function frameFor(device, { expires = Date.now() + 864e5 } = {}) {
  const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const sessionKey = b64u(new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey)));
  const envelope = await Prism.signAction(device, "prism/session/1", { sessionKey, expires }, { now: Date.now(), audience: APP });
  const delegation = { app: APP, envelope, records: [...device.log.values()] };
  return {
    async sign(bytes) {
      return { signature: b64u(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keys.privateKey, bytes))), delegation };
    },
  };
}

async function linked(id) {
  const now = Date.now();
  const { uri, pending } = await Prism.createLinkOffer(id, { now });
  const offer = Prism.parseLinkUri(uri);
  const device = await Prism.createDevice();
  const request = await Prism.requestLink(device, offer);
  const accepted = await Prism.acceptLinkRequest(id, pending, request, { now, confirmCode: await Prism.linkCode(offer.secret, device.record) });
  return { first: accepted.session, second: await Prism.completeLink(device, offer, accepted.response) };
}

const memoryStore = () => {
  const kept = new Map();
  return { put: async (bytes, address) => { kept.set(hex(address), bytes); return address; }, get: async (address) => kept.get(hex(address)) ?? null };
};

test("an event signed through the frame verifies, naming the Prism id and device", async () => {
  const id = await Prism.createPrism();
  const ada = await prismSigner({ frame: await frameFor(id), verifySession, hash }).ready();
  assert.equal(hex(ada.identity), hex(kappaBytes(id.prism)));
  assert.equal(hex(ada.device), hex(kappaBytes(id.device.id)));
  const bytes = text("an event");
  const signature = await ada.sign(bytes);
  assert.equal(signature.length, 96);
  // Another peer learns the session from the proof, then checks the event.
  const ben = prismSigner({ frame: null, verifySession, hash });
  assert.ok(await ben.learnSession(ada.session));
  assert.equal(await ben.verify(bytes, signature, ada.identity, ada.device), true);
  assert.equal(await ben.verdict(ada.identity, ada.device), true);
});

test("a changed byte, another sender or device, or an unknown session is refused", async () => {
  const id = await Prism.createPrism();
  const other = await Prism.createPrism();
  const ada = await prismSigner({ frame: await frameFor(id), verifySession, hash }).ready();
  const eve = await prismSigner({ frame: await frameFor(other), verifySession, hash }).ready();
  const ben = prismSigner({ frame: null, verifySession, hash });
  const bytes = text("an event");
  const signature = await ada.sign(bytes);
  assert.equal(await ben.verify(bytes, signature, ada.identity, ada.device), false); // session not learned yet
  await ben.learnSession(ada.session);
  await ben.learnSession(eve.session);
  assert.equal(await ben.verify(text("an evenT"), signature, ada.identity, ada.device), false);
  assert.equal(await ben.verify(bytes, signature, eve.identity, ada.device), false);
  assert.equal(await ben.verify(bytes, signature, ada.identity, eve.device), false);
  // Eve's key over Ada's session address: the session names Ada, the key is not hers.
  const forged = await eve.sign(bytes);
  forged.set(signature.subarray(64), 64);
  assert.equal(await ben.verify(bytes, forged, ada.identity, ada.device), false);
  assert.equal(await ben.verify(bytes, signature.subarray(0, 64), ada.identity, ada.device), false);
});

test("a session that does not check out is not learned, and an introduction must be the person's", async () => {
  const id = await Prism.createPrism();
  const ada = await prismSigner({ frame: await frameFor(id), verifySession, hash }).ready();
  const ben = prismSigner({ frame: null, verifySession, hash });
  const tampered = JSON.parse(ada.session);
  tampered.envelope.body.payload.expires += 1;
  assert.equal(await ben.learnSession(JSON.stringify(tampered)), null);
  assert.equal(await ben.learnSession("not json"), null);
  assert.equal(await ben.introduce(hex(hash(text("someone else"))), ada.session), false);
  assert.equal(await ben.introduce(hex(ada.identity), ada.session), true);
  assert.deepEqual(ben.keysOf(hex(ada.identity)), [ada.session]);
});

test("an event read back after a reload verifies from the session kept in the store", async () => {
  const id = await Prism.createPrism();
  const ada = await prismSigner({ frame: await frameFor(id), verifySession, hash }).ready();
  const store = memoryStore();
  const bytes = text("kept");
  const signature = await ada.sign(bytes);
  await prismSigner({ frame: null, verifySession, hash, store }).learnSession(ada.session);
  const reloaded = prismSigner({ frame: null, verifySession, hash, store });
  assert.equal(await reloaded.verify(bytes, signature, ada.identity, ada.device), true);
});

test("a passer-on sends the session an event names; an expired session still checks its old events", async () => {
  const id = await Prism.createPrism();
  const ada = await prismSigner({ frame: await frameFor(id), verifySession, hash }).ready();
  const signature = await ada.sign(text("e"));
  assert.equal(ada.sessionFor(signature), ada.session);
  assert.equal(ada.sessionFor(new Uint8Array(96)), null);
  // Checked as of its signing (decision 24): a week later its events still verify.
  const ben = prismSigner({ frame: null, verifySession, hash });
  const week = await prismSigner({ frame: await frameFor(id, { expires: Date.now() + 1000 }), verifySession, hash }).ready();
  const old = await week.sign(text("old"));
  await new Promise((r) => setTimeout(r, 1100));
  assert.ok(await ben.learnSession(week.session));
  assert.equal(await ben.verify(text("old"), old, week.identity, week.device), true);
});

test("devicesOf lists the devices known to sign for a person, and drops one whose removal is heard", async () => {
  const { first, second } = await linked(await Prism.createPrism());
  const laptop = await prismSigner({ frame: await frameFor(first), verifySession, hash }).ready();
  const phone = await prismSigner({ frame: await frameFor(second), verifySession, hash }).ready();
  let heard = null;
  const hearing = (session, options) => verifySession(options.hear && heard ? { ...session, records: heard } : session, options);
  let clock = 0;
  const ben = prismSigner({ frame: null, verifySession: hearing, hash, now: () => clock });
  const who = hex(laptop.identity);
  assert.deepEqual(ben.devicesOf(who), []); // nobody's device is known before it proves itself here
  await ben.learnSession(laptop.session);
  await ben.learnSession(phone.session);
  assert.deepEqual(ben.devicesOf(who), [hex(laptop.device), hex(phone.device)].sort());
  assert.deepEqual(ben.devicesOf(hex(hash(text("someone else")))), []);
  // The phone is removed: once the verdict hears it, the phone is no longer one of the person's devices.
  heard = [...(await Prism.revokeDevice(first, second.device.id)).log.values()];
  clock += 5 * 60_000;
  assert.equal(await ben.verdict(phone.identity, phone.device), false);
  assert.deepEqual(ben.devicesOf(who), [hex(laptop.device)]);
});

test("once a device's removal is heard, its verdict is false from then on", async () => {
  const { first, second } = await linked(await Prism.createPrism());
  const phone = await prismSigner({ frame: await frameFor(second), verifySession, hash }).ready();
  // The relay's merged log, as the frame hears it: it holds the removal once the first device makes it.
  let heard = null;
  const hearing = (session, options) => verifySession(options.hear && heard ? { ...session, records: heard } : session, options);
  let clock = 0;
  const ben = prismSigner({ frame: null, verifySession: hearing, hash, now: () => clock });
  await ben.learnSession(phone.session);
  assert.equal(await ben.verdict(phone.identity, phone.device), true);
  const removed = await Prism.revokeDevice(first, second.device.id);
  heard = [...removed.log.values()];
  assert.equal(await ben.verdict(phone.identity, phone.device), true); // asked again only after five minutes
  clock += 5 * 60_000;
  assert.equal(await ben.verdict(phone.identity, phone.device), false);
  heard = null;
  clock += 5 * 60_000;
  assert.equal(await ben.verdict(phone.identity, phone.device), false); // a removal is final
  // The signature itself still checks as of its signing: only the verdict refuses it.
  const signature = await phone.sign(text("late"));
  assert.equal(await ben.verify(text("late"), signature, phone.identity, phone.device), true);
});
