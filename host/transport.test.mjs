// The WebRTC transport between two real browser pages. They meet through a local server that speaks
// ntfy.sh's publish and server-sent-events subset, prove their identities over the data channel,
// sync what each lacks, forward new events, and serve content by address.
// Run with:  node --test host/transport.test.mjs   (needs Playwright's Chromium)
import assert from "node:assert/strict";
import { readFile, stat } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import { chromium } from "playwright";

const root = fileURLToPath(new URL("../", import.meta.url));
const types = { ".html": "text/html; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".js": "text/javascript; charset=utf-8" };

const page = `<!doctype html><meta charset="utf-8"><title>peer</title><script type="module">
import { webrtcTransport, ntfyRendezvous } from "/host/transport.mjs";
import { memoryStore } from "/host/store.mjs";
import { ACTION, decode, encode, hex, unhex } from "/host/event.mjs";
import { deviceBook, newDeviceKey } from "/host/trust.mjs";
import { blake3 } from "/try/vendor/prism-code/src/blake3.mjs";
import { prismSigner } from "/host/prism.mjs";
import { keyring } from "/host/keys.mjs";
import { noteBook } from "/host/notes.mjs";
import { verifySession } from "/frame/panels.mjs";
import * as Prism from "/identity/prism-id.mjs";
const b64u = (bytes) => btoa(String.fromCharCode(...bytes)).split("+").join("-").split("/").join("_").split("=").join("");
// A frame in memory for a new Prism id, signing as <prism-frame>'s sign does (host/prism.test.mjs has the same).
// renew() makes a new session, as the frame does when one expires.
async function frameFor(id) {
  let keys, delegation;
  const renew = async () => {
    keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    const sessionKey = b64u(new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey)));
    const envelope = await Prism.signAction(id, "prism/session/1", { sessionKey, expires: Date.now() + 864e5 }, { now: Date.now(), audience: location.origin });
    delegation = { app: location.origin, envelope, records: [...id.log.values()] };
  };
  await renew();
  return { renew, sign: async (bytes) => ({ signature: b64u(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keys.privateKey, bytes))), delegation }) };
}
const hash = (b) => blake3(b);
const text = (t) => new TextEncoder().encode(t);
window.asked = [];
window.powers = {};
window.admits = [];
window.setup = async (name, other, holds = true, lossy = false, { refuse = [], forward = false, checkKeys = false, open = false, prism = false, sealed = false, admit = false, notes = false } = {}) => {
  // With prism, the signer is Prism ID's (host/prism.mjs) and the identity a new Prism id; others are listed by window.list.
  const frame = prism ? await frameFor(await Prism.createPrism()) : null;
  const signed = frame ? await prismSigner({ frame, verifySession, hash }).ready() : null;
  window.renew = () => frame.renew();
  const identity = signed ? signed.identity : hash(text("identity " + name));
  const book = signed ?? deviceBook({ hash, own: { identity, ...(await newDeviceKey()) } });
  const device = book.device;
  const room = hash(text("the room"));
  // An event "member <name>" lists that person; a device that holds no room yet lists nobody.
  const members = holds ? [hex(identity), ...[].concat(other).map((o) => hex(hash(text("identity " + o))))] : [];
  let held = holds;
  const contents = new Set();
  const marks = new Map();
  const settings = { picture: null, open };
  const events = [];
  const listeners = new Set();
  const store = memoryStore(hash);
  const engine = {
    identity, device,
    rooms: () => (held ? [room] : []),
    members: () => members.map((member) => ({ member, status: 2 })),
    carries: (_room, address) => contents.has(hex(address)),
    // Receipts are checked by the engine (host/test.mjs); here the latest per reader is kept.
    receiveReceipt: async (r) => {
      const key = hex(r.identity);
      if (marks.has(key) && hex(marks.get(key).address) === hex(r.address)) return false;
      marks.set(key, r);
      return true;
    },
    receipts: () => [...marks.values()],
    isOpen: () => settings.open,
    // A sealed peer sees epoch 1 throughout; the engine's epochs are tested in host/test.mjs.
    encryption: () => ({ sealed: true, epoch: 1 }),
    // The preview of decision 23; the engine's own is tested in host/test.mjs.
    preview: async () => (held ? { name: text("the room"), picture: settings.picture, members: members.length, open: settings.open } : null),
    // The engine's rule for letting a space member in is tested in host/test.mjs; here it lets in whoever
    // the page lists in window.admits, and records who asked.
    admitFromSpace: async (_room, asker) => { window.asked.push(hex(asker)); return window.admits.includes(hex(asker)); },
    // The kernel's mayForward is tested in host/test.mjs; here a member that consents may forward.
    mayForward: async (_room, { consented }) => consented && held,
    eventsOf: () => events.slice(),
    eventOf: (_room, address) => events.find((e) => hex(e.address) === hex(address)) ?? null,
    subscribe: (l) => { listeners.add(l); return () => listeners.delete(l); },
    async receive(message) {
      if (events.some((e) => hex(e.address) === hex(message.address))) return { admitted: true, known: true };
      if (hex(hash(message.bytes)) !== hex(message.address)) return { admitted: false, reason: "tampered" };
      const said = new TextDecoder().decode(message.bytes);
      // A signed send event is checked as the engine checks one: signature, then verdict.
      const fields = signed && message.signature ? decode(message.bytes) : null;
      if (fields && (!(await signed.verify(message.bytes, message.signature, fields.sender, fields.device))
        || !(await signed.verdict(fields.sender, fields.device)))) return { admitted: false, reason: "signature" };
      events.push(message);
      held = true;
      // As the engine refuses an event it cannot check: with checkKeys, a join needs its person's key.
      if (checkKeys && said.startsWith("member ") && said.slice(7) !== name
        && book.devicesOf(hash(text("identity " + said.slice(7)))).length === 0) {
        events.pop();
        return { admitted: false, reason: "signature" };
      }
      if (said.startsWith("member ")) {
        const member = hex(hash(text("identity " + said.slice(7))));
        if (!members.includes(member)) members.push(member);
      }
      for (const l of listeners) l({ room, address: message.address });
      return { admitted: true };
    },
  };
  // A lossy relay loses this peer's first offer, as a reply can be lost before the other side's stream listens.
  const relay = ntfyRendezvous({ base: location.origin + "/ntfy/" });
  let lost = !lossy;
  const rendezvous = { ...relay, publish: (topic, text) => {
    if (!lost && JSON.parse(text).t === "offer") { lost = true; return Promise.resolve(); }
    return relay.publish(topic, text);
  } };
  // A peer refused here never connects directly: a stand-in for two networks with no path between them.
  const refused = new Set([].concat(refuse).map((o) => hex(hash(text("identity " + o)))));
  window.list = (h) => { if (!members.includes(h)) members.push(h); };
  window.refuseId = (h) => refused.add(h);
  // A real send event, so the transport sees it is no membership change (none is introduced for it).
  window.signed = async (words) => {
    const bytes = encode({ action: ACTION.send, room, sender: identity, device, content: hash(text(words)) });
    return { address: hash(bytes), bytes, signature: await signed.sign(bytes) };
  };
  const verdict = (identity, device) => (refused.has(hex(identity)) ? false : book.verdict(identity, device));
  const transport = webrtcTransport({
    rendezvous,
    signer: book,
    verdict,
    hash, store, helloEvery: 500, pauseAtLeast: 1_000, setupWithin: 10_000, typingFor: 1_500, presentFor: 1_500, forward, admit,
  });
  // Sealed: a keyring whose holders are everyone the room lists (the engine's epochs are tested in host/test.mjs).
  // Its verdict is the real one: refusing a peer here stands in for having no path to it, not for distrust.
  // Its vault stands in for sealing to the person's own id: a key only this identity's pages derive.
  const vaultKey = sealed ? await crypto.subtle.importKey("raw", hash(text("vault " + hex(identity))), "AES-GCM", false, ["encrypt", "decrypt"]) : null;
  const vault = {
    seal: async (bytes) => {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      return Uint8Array.from([...iv, ...new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, vaultKey, bytes))]);
    },
    open: async (bytes) => new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.subarray(0, 12) }, vaultKey, bytes.subarray(12))),
  };
  if (sealed) engine.keys = keyring({ hash, signer: book, verdict: (i, d) => book.verdict(i, d), identity, device, seed: crypto.getRandomValues(new Uint8Array(32)),
    recipients: async () => members.slice(), vault });
  // Notes to moderators: a book over this page's own view of the room. The page sets settings.asking and, in
  // window.powers, the power of whoever has some; the book's rules are tested in host/notes.test.mjs.
  if (notes) engine.notes = noteBook({ hash, signer: book, verdict: (i, d) => book.verdict(i, d), identity, device,
    standing: async (r) => (held && hex(r) === hex(room)
      ? { asking: settings.asking === true, invite: 50, redact: 50, members: new Map(members.map((m) => [m, { status: 2, power: window.powers[m] ?? 0 }])) }
      : null) });
  transport.bind(engine);
  window.peer = { engine, transport, store, events, contents, marks, settings, room, hash, text, hex, unhex, book };
  window.markRead = async (address) => {
    const receipt = { room, identity, device, address: Uint8Array.from(address), signature: new Uint8Array(64) };
    await engine.receiveReceipt(receipt);
    transport.receipt(receipt);
  };
  window.invite = () => book.invite(location.origin + "/");
  window.accept = (link) => { const inviter = book.accept(link); transport.reach(inviter); return hex(inviter); };
  window.reachOnly = (identityHex) => transport.reach(unhex(identityHex));
  return { device: hex(device), identity: hex(identity) };
};
window.ready = true;
</script>`;

/** Serves the repository, the test page, and a minimal ntfy: POST /ntfy/<topic>, GET /ntfy/<topic>/sse. */
/**
 * `limit`, if given, answers publishes as ntfy.sh does an address that asks too often: a burst of `burst`,
 * refilled one every `every` ms, and 429 with Retry-After once it is spent. `posts` counts every publish.
 */
async function serve({ limit = null } = {}) {
  const streams = new Map();
  const counts = { posts: 0, refused: 0 };
  let tokens = limit?.burst ?? 0, last = Date.now();
  const server = createServer(async (request, response) => {
    const path = new URL(request.url ?? "/", "http://127.0.0.1").pathname;
    const ntfy = path.match(/^\/ntfy\/([A-Za-z0-9_,-]{1,2000})(\/sse)?$/);
    if (ntfy && request.method === "POST" && limit) {
      counts.posts += 1;
      tokens = Math.min(limit.burst, tokens + (Date.now() - last) / limit.every);
      last = Date.now();
      if (tokens < 1) {
        counts.refused += 1;
        for await (const _ of request); // drained, then refused
        return response.writeHead(429, { "retry-after": "1", "content-type": "application/json" }).end("{}");
      }
      tokens -= 1;
    } else if (ntfy && request.method === "POST") counts.posts += 1;
    if (ntfy && request.method === "POST") {
      let body = "";
      for await (const chunk of request) body += chunk;
      const event = JSON.stringify({ id: String(Date.now()), time: 0, event: "message", topic: ntfy[1], message: body });
      for (const s of streams.get(ntfy[1]) ?? []) s.write(`data: ${event}\n\n`);
      return response.writeHead(200, { "content-type": "application/json" }).end("{}");
    }
    if (ntfy && ntfy[2]) {
      response.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      response.write(`data: ${JSON.stringify({ event: "open", topic: ntfy[1] })}\n\n`);
      for (const topic of ntfy[1].split(",")) {
        const set = streams.get(topic) ?? new Set();
        set.add(response);
        streams.set(topic, set);
        request.on("close", () => set.delete(response));
      }
      return;
    }
    try {
      if (path === "/") return response.writeHead(200, { "content-type": types[".html"] }).end(page);
      const file = join(root, normalize(decodeURIComponent(path)).replace(/^([/\\]|\.\.)+/, ""));
      if (!(await stat(file)).isFile()) throw new Error("not a file");
      response.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream" }).end(await readFile(file));
    } catch {
      response.writeHead(404).end("not found");
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, counts, url: `http://127.0.0.1:${server.address().port}/`, close: () => { for (const set of streams.values()) for (const s of set) s.end(); server.close(); } };
}

test("two browsers meet over the rendezvous, prove their identities, sync, forward and serve content", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name, other, holds = true) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate(([n, o, h]) => window.setup(n, o, h), [name, other, holds]) };
  };
  const ada = await open("ada", ["ben", "cam"]);
  const ben = await open("ben", ["ada", "cam"]);
  // Ben accepts Ada's invite link: he learns her key from it, and she learns his from the token he shows.
  const link = await ada.tab.evaluate(() => window.invite());
  assert.equal(await ben.tab.evaluate((l) => window.accept(l), link), ada.info.identity);

  // Ada holds an event before Ben is connected: it must arrive by the sync on connect.
  await ada.tab.evaluate(async () => {
    const { engine, hash, text } = window.peer;
    const bytes = text("first event");
    await engine.receive({ address: hash(bytes), bytes, signature: null });
  });
  await Promise.all([ada, ben].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  for (const { tab } of [ada, ben]) await tab.waitForFunction(() => window.peer.transport.status === "online", null, { timeout: 30_000 });
  await ben.tab.waitForFunction(() => window.peer.events.length === 1, null, { timeout: 10_000 });
  assert.equal(await ada.tab.evaluate(() => window.peer.transport.delivered(window.peer.events[0].address)), true);

  // A new event Ada announces reaches Ben; content Ada stores is fetched by Ben and checked.
  const contentAddress = await ada.tab.evaluate(async () => {
    const { engine, transport, store, hash, text } = window.peer;
    const bytes = text("second event");
    const message = { address: hash(bytes), bytes, signature: null };
    await engine.receive(message);
    await transport.announce(message);
    const content = await store.put(text("some content"));
    window.peer.contents.add(window.peer.hex(content));
    await store.put(text("named by no event"));
    return Array.from(content);
  });
  await ben.tab.waitForFunction(() => window.peer.events.length === 2, null, { timeout: 10_000 });
  const fetched = await ben.tab.evaluate(async (address) => {
    const bytes = await window.peer.transport.fetch(Uint8Array.from(address));
    return bytes && new TextDecoder().decode(bytes);
  }, contentAddress);
  assert.equal(fetched, "some content");
  // Content no admitted message names is not served, even to a member.
  assert.equal(await ben.tab.evaluate(async () => {
    const { transport, hash, text } = window.peer;
    return transport.fetch(hash(text("named by no event")));
  }), null);
  assert.deepEqual(await ben.tab.evaluate(() => window.peer.transport.peers()), [ada.info.identity]);

  // A receipt reaches a connected member at once, and a member who connects later on connect.
  await ada.tab.evaluate(() => window.markRead(Array.from(window.peer.events[0].address)));
  await ben.tab.waitForFunction(() => window.peer.marks.size === 1, null, { timeout: 5_000 });

  // Typing is ephemeral: Ben hears Ada start and stop, and a notice not renewed runs out.
  const typingIn = (side) => side.tab.evaluate(() => window.peer.transport.typingIn(window.peer.engine.rooms()[0]));
  await ada.tab.evaluate(() => window.peer.transport.typing(window.peer.engine.rooms()[0], true));
  await ben.tab.waitForFunction((a) => window.peer.transport.typingIn(window.peer.engine.rooms()[0]).includes(a), ada.info.identity, { timeout: 5_000 });
  await ada.tab.evaluate(() => window.peer.transport.typing(window.peer.engine.rooms()[0], false));
  await ben.tab.waitForFunction(() => window.peer.transport.typingIn(window.peer.engine.rooms()[0]).length === 0, null, { timeout: 5_000 });
  await ada.tab.evaluate(() => window.peer.transport.typing(window.peer.engine.rooms()[0], true));
  await ben.tab.waitForFunction(() => window.peer.transport.typingIn(window.peer.engine.rooms()[0]).length === 1, null, { timeout: 5_000 });
  await ben.tab.waitForTimeout(2_000);
  assert.deepEqual(await typingIn(ben), []);
  assert.equal(await ben.tab.evaluate(() => window.peer.events.length), 2); // nothing typed became an event

  // Presence is a choice: nobody is shown present until they say so, it is renewed while on, and off says so at once.
  const presentAt = (side) => side.tab.evaluate(() => window.peer.transport.presentNow());
  assert.deepEqual(await presentAt(ben), []);
  await ada.tab.evaluate(() => window.peer.transport.presence(true));
  await ben.tab.waitForFunction((a) => window.peer.transport.presentNow().includes(a), ada.info.identity, { timeout: 5_000 });
  assert.deepEqual(await presentAt(ada), []); // Ben has not chosen to show himself
  await ben.tab.waitForTimeout(2_500); // longer than a notice lasts: it was renewed
  assert.deepEqual(await presentAt(ben), [ada.info.identity]);
  await ada.tab.evaluate(() => window.peer.transport.presence(false));
  await ben.tab.waitForFunction(() => window.peer.transport.presentNow().length === 0, null, { timeout: 5_000 });
  assert.equal(await ben.tab.evaluate(() => window.peer.events.length), 2); // presence is no event either
  assert.deepEqual(await ada.tab.evaluate(() => window.peer.book.devicesOf(window.peer.hash(window.peer.text("identity ben"))).length), 1);

  // Cam accepts only Ada's link. Once Ada announces Cam as a member, she introduces Ben to Cam and Cam to Ben
  // (decision 20), so Cam and Ben meet and prove themselves without a reconnect.
  const cam = await open("cam", ["ada", "ben"]);
  const camLink = await ada.tab.evaluate(() => window.invite());
  await cam.tab.evaluate((l) => window.accept(l), camLink);
  await cam.tab.evaluate(() => window.peer.transport.start());
  await ada.tab.waitForFunction((c) => window.peer.transport.peers().includes(c), cam.info.identity, { timeout: 30_000 });
  await ada.tab.evaluate(async () => {
    const { engine, transport, hash, text } = window.peer;
    const bytes = text("member cam");
    const message = { address: hash(bytes), bytes, signature: null };
    await engine.receive(message);
    await transport.announce(message);
  });
  await cam.tab.waitForFunction((b) => window.peer.book.devicesOf(window.peer.hash(window.peer.text("identity ben"))).length === 1, null, { timeout: 30_000 });
  await cam.tab.waitForFunction((b) => window.peer.transport.peers().includes(b), ben.info.identity, { timeout: 30_000 });
  await cam.tab.waitForFunction(() => window.peer.events.length === 3, null, { timeout: 10_000 });
  await cam.tab.waitForFunction(() => window.peer.marks.size >= 1, null, { timeout: 10_000 });

  // stop() is final: no hello or event brings the transport back.
  await cam.tab.evaluate(() => window.peer.transport.stop());
  await cam.tab.waitForTimeout(1_500);
  assert.equal(await cam.tab.evaluate(() => window.peer.transport.status), "offline");

  // Eve knows Ada's identity but holds no link: Ada never accepts her, and the spent token admits nobody else.
  const eve = await open("eve", "ada");
  await eve.tab.evaluate((i) => window.reachOnly(i), ada.info.identity);
  await eve.tab.evaluate(() => window.peer.transport.start());
  await eve.tab.waitForTimeout(5_000);
  assert.notEqual(await eve.tab.evaluate(() => window.peer.transport.status), "online");
  assert.equal(await eve.tab.evaluate(() => window.peer.events.length), 0);
  assert.deepEqual(errors, []);
});

test("a member invited while connected is introduced to the others, and they to it, in the same session", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name, other, holds = true) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate(([n, o, h]) => window.setup(n, o, h), [name, other, holds]) };
  };
  const devicesOf = (side, name) => side.tab.evaluate((n) => window.peer.book.devicesOf(window.peer.hash(window.peer.text("identity " + n))).length, name);
  const say = (side, words) => side.tab.evaluate(async (w) => {
    const { engine, transport, hash, text } = window.peer;
    const bytes = text(w);
    const message = { address: hash(bytes), bytes, signature: null };
    await engine.receive(message);
    await transport.announce(message);
  }, words);

  // Dan and Fay share the room and are connected. Gus holds no room and knows only Dan's link.
  const dan = await open("dan", ["fay"]);
  const fay = await open("fay", ["dan"]);
  await fay.tab.evaluate((l) => window.accept(l), await dan.tab.evaluate(() => window.invite()));
  await Promise.all([dan, fay].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  await fay.tab.waitForFunction((d) => window.peer.transport.peers().includes(d), dan.info.identity, { timeout: 30_000 });
  await say(dan, "member dan");
  await say(dan, "member fay");
  const gus = await open("gus", [], false);
  await gus.tab.evaluate((l) => window.accept(l), await dan.tab.evaluate(() => window.invite()));
  await gus.tab.evaluate(() => window.peer.transport.start());
  await dan.tab.waitForFunction((g) => window.peer.transport.peers().includes(g), gus.info.identity, { timeout: 30_000 });
  assert.equal(await devicesOf(fay, "gus"), 0);

  // Dan lists Gus while all three are connected: Fay is told of Gus before she lists him, and Gus of Fay
  // before he holds the room. Each keeps the introduction until the event that lets it judge arrives.
  await say(dan, "member gus");
  await fay.tab.waitForFunction(() => window.peer.book.devicesOf(window.peer.hash(window.peer.text("identity gus"))).length === 1, null, { timeout: 15_000 });
  await gus.tab.waitForFunction(() => window.peer.book.devicesOf(window.peer.hash(window.peer.text("identity fay"))).length === 1, null, { timeout: 15_000 });
  await gus.tab.waitForFunction((f) => window.peer.transport.peers().includes(f), fay.info.identity, { timeout: 30_000 });
  for (const side of [dan, fay, gus]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("a peer whose offer was lost is set up again once the setup deadline passes", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name, other) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate(([n, o]) => window.setup(n, o, true, true), [name, other]) };
  };
  // Both relays lose their first offer, so whichever side offers loses one, and the first setup never completes.
  const ivy = await open("ivy", ["joe"]);
  const joe = await open("joe", ["ivy"]);
  await joe.tab.evaluate((l) => window.accept(l), await ivy.tab.evaluate(() => window.invite()));
  await Promise.all([ivy, joe].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  await joe.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), ivy.info.identity, { timeout: 40_000 });
  await ivy.tab.waitForFunction((j) => window.peer.transport.peers().includes(j), joe.info.identity, { timeout: 10_000 });
  for (const side of [ivy, joe]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("a consenting member fetches content for a member with no direct path to its holder, and stops when consent is withdrawn", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name, other, options) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate(([n, o, opt]) => window.setup(n, o, true, false, opt), [name, other, options]) };
  };
  // Ana and Cy refuse each other's proofs, so they never connect; Bo reaches both and consents to forward.
  const ana = await open("ana", ["bo", "cy"], { refuse: ["cy"] });
  const bo = await open("bo", ["ana", "cy"], { forward: true });
  const cy = await open("cy", ["ana", "bo"], { refuse: ["ana"] });
  for (const side of [ana, cy]) await side.tab.evaluate((l) => window.accept(l), await bo.tab.evaluate(() => window.invite()));
  const reachOf = (side) => side.tab.evaluate(() => window.peer.transport.reachability(window.peer.engine.rooms()[0]));
  assert.deepEqual(await reachOf(cy), { [ana.info.identity]: "none", [bo.info.identity]: "none" });
  await Promise.all([ana, bo, cy].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  for (const side of [ana, cy]) await bo.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), side.info.identity, { timeout: 30_000 });
  // Each side checks the other's proof in its own time: wait for Ana's and Cy's view of Bo too.
  for (const side of [ana, cy]) await side.tab.waitForFunction((b) => window.peer.transport.peers().includes(b), bo.info.identity, { timeout: 30_000 });
  // Only Ana holds the bytes; every member's engine has admitted the message that names them.
  const address = await ana.tab.evaluate(async () => {
    const { store, text, hex, contents } = window.peer;
    const at = await store.put(text("from the other network"));
    contents.add(hex(at));
    return Array.from(at);
  });
  for (const side of [bo, cy]) await side.tab.evaluate((a) => window.peer.contents.add(window.peer.hex(Uint8Array.from(a))), address);
  assert.equal(await cy.tab.evaluate(() => window.peer.transport.peers().length), 1);
  // Cy reaches Bo directly, and Ana only through a member.
  assert.deepEqual(await reachOf(cy), { [ana.info.identity]: "members", [bo.info.identity]: "direct" });
  // Events already cross: Bo relays what it admits to the members it reaches.
  await ana.tab.evaluate(async () => {
    const { engine, transport, hash, text } = window.peer;
    const bytes = text("an event across networks");
    const message = { address: hash(bytes), bytes, signature: null };
    await engine.receive(message);
    await transport.announce(message);
  });
  await cy.tab.waitForFunction(() => window.peer.events.some((e) => new TextDecoder().decode(e.bytes) === "an event across networks"), null, { timeout: 10_000 });
  // So do receipts: signed by their reader, they are relayed like events.
  await ana.tab.evaluate(() => window.markRead(Array.from(window.peer.events.at(-1).address)));
  await cy.tab.waitForFunction((a) => window.peer.marks.has(a), ana.info.identity, { timeout: 10_000 });
  const fetched = await cy.tab.evaluate(async (a) => {
    const bytes = await window.peer.transport.fetch(Uint8Array.from(a));
    return bytes && new TextDecoder().decode(bytes);
  }, address);
  assert.equal(fetched, "from the other network");
  // Bo did not keep a copy: forwarding passes the bytes on.
  assert.equal(await bo.tab.evaluate((a) => window.peer.store.has(Uint8Array.from(a)), address), false);
  // Without consent nothing is forwarded.
  await bo.tab.evaluate(() => window.peer.transport.forwarding(false));
  assert.equal(await cy.tab.evaluate((a) => window.peer.transport.fetch(Uint8Array.from(a)), address), null);
  for (const side of [ana, bo, cy]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("a non-member holding the link sees the name, picture and member count, and holds the room only once it is open", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name, other, holds) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate(([n, o, h]) => window.setup(n, o, h), [name, other, holds]) };
  };
  // Zed holds no room and is no member; he holds Lea's link.
  const lea = await open("lea", ["max"], true);
  const zed = await open("zed", [], false);
  await zed.tab.evaluate((l) => window.accept(l), await lea.tab.evaluate(() => window.invite()));
  await Promise.all([lea, zed].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  await zed.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), lea.info.identity, { timeout: 30_000 });
  // Each side checks the other's proof in its own time: Lea answers a preview only once she has checked Zed's.
  await lea.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), zed.info.identity, { timeout: 30_000 });
  const room = await lea.tab.evaluate(async () => {
    const { engine, transport, store, text, hex, contents, settings } = window.peer;
    settings.picture = await store.put(text("a picture"));
    contents.add(hex(settings.picture));
    contents.add(hex(await store.put(text("a message's text"))));
    const bytes = text("an event of the room");
    const message = { address: window.peer.hash(bytes), bytes, signature: null };
    await engine.receive(message);
    await transport.announce(message);
    return Array.from(window.peer.room);
  });
  const seen = await zed.tab.evaluate(async (r) => {
    const p = await window.peer.transport.preview(Uint8Array.from(r));
    const picture = p.picture && (await window.peer.transport.fetch(p.picture));
    const other = await window.peer.transport.fetch(window.peer.hash(window.peer.text("a message's text")));
    return { name: new TextDecoder().decode(p.name), members: p.members, open: p.open,
      picture: picture && new TextDecoder().decode(picture), other };
  }, room);
  assert.deepEqual(seen, { name: "the room", members: 2, open: false, picture: "a picture", other: null });
  // Closed: asking to hold the room brings nothing.
  await zed.tab.evaluate((r) => window.peer.transport.hold(Uint8Array.from(r)), room);
  await zed.tab.waitForTimeout(2_000);
  assert.equal(await zed.tab.evaluate(() => window.peer.events.length), 0);
  // Open: it brings the room's events, so Zed could join.
  await lea.tab.evaluate(() => { window.peer.settings.open = true; });
  await zed.tab.evaluate((r) => window.peer.transport.hold(Uint8Array.from(r)), room);
  await zed.tab.waitForFunction(() => window.peer.events.length === 1, null, { timeout: 10_000 });
  for (const side of [lea, zed]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("a peer asked to let a space member in answers only with its person's consent, and as its engine decides", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name, other, holds, options) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate(([n, o, h, x]) => window.setup(n, o, h, false, x), [name, other, holds, options]) };
  };
  const lea = await open("lea", ["max"], true, {});
  const zed = await open("zed", [], false, {});
  await zed.tab.evaluate((l) => window.accept(l), await lea.tab.evaluate(() => window.invite()));
  await Promise.all([lea, zed].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  await zed.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), lea.info.identity, { timeout: 30_000 });
  await lea.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), zed.info.identity, { timeout: 30_000 });
  const room = await lea.tab.evaluate(() => Array.from(window.peer.room));
  const ask = () => zed.tab.evaluate((r) => window.peer.transport.askIn(Uint8Array.from(r)), room);
  // Without Lea's consent her device asks its engine nothing and answers no.
  await lea.tab.evaluate((z) => { window.admits = [z]; }, zed.info.identity);
  assert.equal(await ask(), false);
  assert.deepEqual(await lea.tab.evaluate(() => window.asked), []);
  // With it, the engine is asked about the proven peer, and its answer is the answer.
  await lea.tab.evaluate(() => window.peer.transport.admitting(true));
  assert.equal(await ask(), true);
  assert.deepEqual(await lea.tab.evaluate(() => window.asked), [zed.info.identity]);
  await lea.tab.evaluate(() => { window.admits = []; });
  assert.equal(await ask(), false);
  // Consent withdrawn: no again, and the engine is not asked.
  await lea.tab.evaluate((z) => { window.admits = [z]; window.peer.transport.admitting(false); }, zed.info.identity);
  assert.equal(await ask(), false);
  assert.equal(await lea.tab.evaluate(() => window.asked.length), 2);
  for (const side of [lea, zed]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("notes: an ask from outside reaches the room's members, and a report reaches only the member who may redact", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name, other, holds) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate(([n, o, h]) => window.setup(n, o, h, false, { notes: true, prism: true }), [name, other, holds]) };
  };
  // Lea, Max and Ned share the room; Lea alone may redact and invite. Zed holds no room and knows only who Max is.
  // With Prism ID, as a page runs: a session checks itself, so Lea and Ned can check an ask from Zed, whom
  // they never met. With the device book a member checks only people whose key reached it.
  const lea = await open("lea", [], true);
  const max = await open("max", [], true);
  const ned = await open("ned", [], true);
  const zed = await open("zed", [], false);
  const inside = [lea, max, ned];
  for (const side of inside) for (const other of inside) await side.tab.evaluate((h) => window.list(h), other.info.identity);
  for (const side of inside) await side.tab.evaluate((l) => { window.powers[l] = 100; window.peer.settings.asking = true; }, lea.info.identity);
  await Promise.all([lea, max, ned, zed].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  await zed.tab.evaluate((m) => window.peer.transport.reach(window.peer.unhex(m)), max.info.identity);
  const meets = (a, b) => a.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), b.info.identity, { timeout: 30_000 });
  for (const a of inside) for (const b of inside) if (a !== b) await meets(a, b);
  await meets(zed, max);
  await meets(max, zed);
  const room = await lea.tab.evaluate(() => Array.from(window.peer.room));
  // Polled with evaluate: the book's lists are async.
  const until = async (read, want) => {
    let got;
    for (const end = Date.now() + 15_000; Date.now() < end;) {
      got = await read();
      if (JSON.stringify(got) === JSON.stringify(want)) return got;
      await new Promise((r) => setTimeout(r, 250));
    }
    return got;
  };
  const asks = (side) => side.tab.evaluate(async (r) => (await window.peer.engine.notes.asks(Uint8Array.from(r))).map((a) => a.text), room);
  const reports = (side) => side.tab.evaluate((r) => window.peer.engine.notes.reports(Uint8Array.from(r)).map((x) => x.text), room);
  // Zed asks: Max, who met him, receives it and passes it on to Lea and Ned.
  await zed.tab.evaluate((r) => window.peer.engine.notes.ask(Uint8Array.from(r), "may I join?"), room);
  for (const side of inside) assert.deepEqual(await until(() => asks(side), ["may I join?"]), ["may I join?"]);
  // Lea declines: the ask goes from every member's list.
  await lea.tab.evaluate(([r, z]) => window.peer.engine.notes.decline(Uint8Array.from(r), window.peer.unhex(z)), [room, zed.info.identity]);
  for (const side of inside) assert.deepEqual(await until(() => asks(side), []), []);
  // Max reports an event: it reaches Lea, and Ned, connected to both, is never handed it.
  await max.tab.evaluate((r) => window.peer.engine.notes.report(Uint8Array.from(r), window.peer.hash(window.peer.text("an event")), "spam"), room);
  assert.deepEqual(await until(() => reports(lea), ["spam"]), ["spam"]);
  await ned.tab.waitForTimeout(2_000);
  assert.deepEqual(await reports(ned), []);
  for (const side of [lea, max, ned, zed]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("a person who joins an open room by link is introduced to members who never met them", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name, other, holds, options) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate(([n, o, h, opt]) => window.setup(n, o, h, false, opt), [name, other, holds, options]) };
  };
  const say = (side, words) => side.tab.evaluate(async (w) => {
    const { engine, transport, hash, text } = window.peer;
    const bytes = text(w);
    const message = { address: hash(bytes), bytes, signature: null };
    await engine.receive(message);
    await transport.announce(message);
  }, words);
  // Lea's open room has Max. Max checks every join's key, as the engine does. Zed knows only Lea's link.
  const lea = await open("lea", ["max"], true, { open: true });
  const max = await open("max", ["lea"], true, { open: true, checkKeys: true });
  const zed = await open("zed", [], false);
  await max.tab.evaluate((l) => window.accept(l), await lea.tab.evaluate(() => window.invite()));
  await zed.tab.evaluate((l) => window.accept(l), await lea.tab.evaluate(() => window.invite()));
  await Promise.all([lea, max, zed].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  for (const side of [max, zed]) await lea.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), side.info.identity, { timeout: 30_000 });
  await zed.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), lea.info.identity, { timeout: 30_000 });
  await say(lea, "member lea");
  await say(lea, "member max");
  const room = await lea.tab.evaluate(() => Array.from(window.peer.room));
  // Zed previews, holds the open room, and joins.
  await zed.tab.evaluate((r) => window.peer.transport.preview(Uint8Array.from(r)), room);
  await zed.tab.evaluate((r) => window.peer.transport.hold(Uint8Array.from(r)), room);
  await zed.tab.waitForFunction(() => window.peer.events.length === 2, null, { timeout: 10_000 });
  await say(zed, "member zed");
  // Lea introduces Zed to Max though Max's room does not list him yet; Max then admits Zed's join.
  await max.tab.waitForFunction(() => window.peer.book.devicesOf(window.peer.hash(window.peer.text("identity zed"))).length === 1, null, { timeout: 15_000 });
  await max.tab.waitForFunction(() => window.peer.events.some((e) => new TextDecoder().decode(e.bytes) === "member zed"), null, { timeout: 15_000 });
  for (const side of [lea, max, zed]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("with Prism ID, an event relayed by a member verifies at a peer that never met its sender", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate((n) => window.setup(n, [], true, false, { prism: true }), name) };
  };
  // Three new Prism ids in one room. Ana and Cy refuse each other's proofs, so only Bo connects them.
  const [ana, bo, cy] = [await open("ana"), await open("bo"), await open("cy")];
  for (const side of [ana, bo, cy]) for (const other of [ana, bo, cy]) await side.tab.evaluate((h) => window.list(h), other.info.identity);
  await ana.tab.evaluate((h) => window.refuseId(h), cy.info.identity);
  await cy.tab.evaluate((h) => window.refuseId(h), ana.info.identity);
  await Promise.all([ana, bo, cy].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  for (const side of [ana, cy]) await bo.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), side.info.identity, { timeout: 30_000 });
  for (const side of [ana, cy]) await side.tab.waitForFunction((b) => window.peer.transport.peers().includes(b), bo.info.identity, { timeout: 30_000 });
  // Cy's session renews after the introductions, so Ana holds none it names: Bo passes it on before the event.
  await cy.tab.evaluate(async () => {
    await window.renew();
    const message = await window.signed("across networks");
    await window.peer.engine.receive(message);
    await window.peer.transport.announce(message);
  });
  const sent = await cy.tab.evaluate(() => window.peer.hex(window.peer.events.at(-1).address));
  await ana.tab.waitForFunction((a) => window.peer.events.some((e) => window.peer.hex(e.address) === a), sent, { timeout: 10_000 });
  assert.equal(await ana.tab.evaluate(() => window.peer.transport.peers().length), 1);
  for (const side of [ana, bo, cy]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("sealed with Prism ID: a key wrapped to a member is relayed to it by a member, and opens what it never met the sender for", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate((n) => window.setup(n, [], true, false, { prism: true, sealed: true }), name) };
  };
  const [ana, bo, cy] = [await open("ana"), await open("bo"), await open("cy")];
  for (const side of [ana, bo, cy]) for (const other of [ana, bo, cy]) await side.tab.evaluate((h) => window.list(h), other.info.identity);
  await ana.tab.evaluate((h) => window.refuseId(h), cy.info.identity);
  await cy.tab.evaluate((h) => window.refuseId(h), ana.info.identity);
  await Promise.all([ana, bo, cy].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  for (const side of [ana, cy]) await side.tab.waitForFunction((b) => window.peer.transport.peers().includes(b), bo.info.identity, { timeout: 30_000 });
  // Cy learns Ana's X-Wing record only through Bo, then seals.
  await cy.tab.waitForFunction((a) => window.peer.engine.keys.recordsOf(a).length === 1, ana.info.identity, { timeout: 15_000 });
  const sealed = await cy.tab.evaluate(async () => Array.from(await window.peer.engine.keys.seal(window.peer.room, 1, window.peer.text("only for members"))));
  assert.equal(new TextDecoder().decode(Uint8Array.from(sealed)).includes("only for members"), false);
  // Polled with evaluate: waitForFunction would take an async predicate's promise as true at once.
  const opens = () => ana.tab.evaluate(async ([s, c]) => {
    const opened = await window.peer.engine.keys.open(Uint8Array.from(s), window.peer.unhex(c));
    return opened ? new TextDecoder().decode(opened) : null;
  }, [sealed, cy.info.identity]);
  let opened = null;
  for (const until = Date.now() + 15_000; !opened && Date.now() < until;) {
    opened = await opens();
    if (!opened) await new Promise((r) => setTimeout(r, 250));
  }
  assert.equal(opened, "only for members");
  // Copies (decision 35): Cy's own copy of its key, and Ana's copy of the same key, each reach the other
  // through Bo, who keeps both to pass on and opens neither.
  const copyOwners = (side) => side.tab.evaluate(() => window.peer.engine.keys.copiesOf(window.peer.room).map((c) => window.peer.hex(c.owner)).sort());
  const all = [ana.info.identity, bo.info.identity, cy.info.identity].sort();
  for (const side of [ana, bo, cy]) {
    let owners = [];
    for (const until = Date.now() + 15_000; owners.length < 3 && Date.now() < until;) {
      owners = await copyOwners(side);
      if (owners.length < 3) await new Promise((r) => setTimeout(r, 250));
    }
    assert.deepEqual(owners, all);
  }
  for (const side of [ana, bo, cy]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("a file larger than one data channel message comes in pieces, with progress, and a cancelled fetch gives nothing", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name, other) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate(([n, o]) => window.setup(n, o), [name, other]) };
  };
  const ana = await open("ana", ["bo"]);
  const bo = await open("bo", ["ana"]);
  // Bo accepts Ana's invite, so each knows the other's device key and their proofs check.
  await bo.tab.evaluate((l) => window.accept(l), await ana.tab.evaluate(() => window.invite()));
  await Promise.all([ana, bo].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  for (const [a, b] of [[ana, bo], [bo, ana]]) await a.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), b.info.identity, { timeout: 30_000 });
  const address = await ana.tab.evaluate(async () => {
    const { store, hex, contents } = window.peer;
    const at = await store.put(new Uint8Array(1_000_000).map((_, i) => i % 253));
    contents.add(hex(at));
    return Array.from(at);
  });
  const got = await bo.tab.evaluate(async (a) => {
    const steps = [];
    const bytes = await window.peer.transport.fetch(Uint8Array.from(a), { onProgress: (have, total) => steps.push([have, total]) });
    return { length: bytes?.length, ok: bytes ? bytes.every((b, i) => b === i % 253) : false, steps: steps.length, last: steps.at(-1) };
  }, address);
  assert.deepEqual([got.length, got.ok, got.last], [1_000_000, true, [1_000_000, 1_000_000]]);
  assert.ok(got.steps >= 16); // 64 KiB pieces
  const cancelled = await bo.tab.evaluate(async (a) => {
    const stop = new AbortController();
    const bytes = await window.peer.transport.fetch(Uint8Array.from(a), { onProgress: () => stop.abort(), signal: stop.signal });
    return bytes === null;
  }, address);
  assert.equal(cancelled, true);
  for (const side of [ana, bo]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("two people who both reached the same person do not stay connected to each other", async (t) => {
  const { url, close } = await serve();
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate((n) => window.setup(n, [], false, false, { prism: true }), name) };
  };
  // No rooms: Ben and Cam each reach Ada, so both say hello on Ada's topic and hear each other there.
  const [ada, ben, cam] = [await open("ada"), await open("ben"), await open("cam")];
  for (const side of [ben, cam]) await side.tab.evaluate((h) => window.reachOnly(h), ada.info.identity);
  await Promise.all([ada, ben, cam].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  for (const side of [ben, cam]) {
    await ada.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), side.info.identity, { timeout: 30_000 });
    await side.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), ada.info.identity, { timeout: 30_000 });
  }
  // Several rounds of hellos later, Ben and Cam still know only Ada.
  await new Promise((r) => setTimeout(r, 3_000));
  assert.deepEqual(await ben.tab.evaluate(() => window.peer.transport.peers()), [ada.info.identity]);
  assert.deepEqual(await cam.tab.evaluate(() => window.peer.transport.peers()), [ada.info.identity]);
  assert.deepEqual((await ada.tab.evaluate(() => window.peer.transport.peers())).sort(), [ben.info.identity, cam.info.identity].sort());
  // The pause on a dropped stranger ends the moment there is a reason to know them: Ben reaches for Cam, and they
  // meet at the next hello, well inside the minute a stranger otherwise waits.
  await ben.tab.evaluate((h) => window.reachOnly(h), cam.info.identity);
  await ben.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), cam.info.identity, { timeout: 20_000 });
  await cam.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), ben.info.identity, { timeout: 20_000 });
  for (const side of [ada, ben, cam]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});

test("on a relay that refuses who asks too often, peers meet, then fall quiet, and meet again after a reload", async (t) => {
  // ntfy.sh's limit, scaled down: a burst of 12, one more every 400 ms. Hellos start every 500 ms here.
  const { url, close, counts } = await serve({ limit: { burst: 12, every: 400 } });
  t.after(close);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const errors = [];
  const open = async (name, other) => {
    const tab = await (await browser.newContext()).newPage();
    tab.on("pageerror", (e) => errors.push(e));
    await tab.goto(url);
    await tab.waitForFunction(() => window.ready === true);
    return { tab, info: await tab.evaluate(([n, o]) => window.setup(n, o), [name, other]) };
  };
  const ana = await open("ana", ["bo"]);
  let bo = await open("bo", ["ana"]);
  await bo.tab.evaluate((l) => window.accept(l), await ana.tab.evaluate(() => window.invite()));
  await Promise.all([ana, bo].map(({ tab }) => tab.evaluate(() => window.peer.transport.start())));
  const met = async () => {
    await ana.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), bo.info.identity, { timeout: 30_000 });
    await bo.tab.waitForFunction((i) => window.peer.transport.peers().includes(i), ana.info.identity, { timeout: 30_000 });
  };
  await met();
  // Once met, hellos back off: over the next 8 s only a few publishes, well inside the limit.
  const before = counts.posts;
  await new Promise((r) => setTimeout(r, 8_000));
  assert.ok(counts.posts - before <= 8, `${counts.posts - before} publishes in 8 s once met`);
  // Bo reloads: a new page and a new transport, as a reload is. They meet again under the same limit.
  await bo.tab.close();
  bo = await open("bo", ["ana"]);
  await bo.tab.evaluate((l) => window.accept(l), await ana.tab.evaluate(() => window.invite()));
  await bo.tab.evaluate(() => window.peer.transport.start());
  await met();
  for (const side of [ana, bo]) await side.tab.evaluate(() => window.peer.transport.stop());
  assert.deepEqual(errors, []);
});
