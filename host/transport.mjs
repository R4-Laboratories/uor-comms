// Moving events between browsers: WebRTC data channels, with ntfy.sh carrying only the connection
// setup (docs/DESIGN.md decisions 12 and 15). Nothing here decides admission: every event a peer sends
// goes to engine.receive, which checks it as it checks any other.
//
// How two peers meet. Each room has a meeting topic, and each identity has one, derived with BLAKE3
// from the room or identity and the hour, so the relay sees only names that change hourly. A peer
// says hello on its topics; when two hear each other, the one with the larger session id offers.
// Offer and answer travel over the topic whole (no trickle), so setup is two messages each way.
//
// Who sees what. Once the channel opens, each side proves its identity by signing the other's fresh
// nonce with a device key, checked with the caller's signer and verdict, as events are. A room's
// events go only to a peer the room lists as invited or joined, or to another device of this
// identity. After that, each side offers the addresses it holds per room, and sends what the other
// lacks; new events follow as they are admitted. A member relays what it admits to the members it
// is connected to, so two members need not be connected to each other.
import { ACTION, decode, hex } from "./event.mjs";

const encoder = new TextEncoder();
const DOMAIN = "uor-comms rendezvous v1";
const PROOF = encoder.encode("uor-comms peer proof v1");
const HOUR = 3_600_000;
const SHARED = new Set([1, 2]); // invited, joined
const PART = 3_000; // ntfy.sh takes messages up to 4,096 bytes; larger ones are split.
const PIECE = 64 * 1024; // a data channel message carries at most this much of a file; well under browsers' limits
const FETCH_MAX = 25 * 1024 * 1024 + 2 * 1024; // a sealed file of 25 MB with its name, type and seal (decision 33)

/**
 * The default ICE servers: one public STUN server, which learns each peer's public address and nothing
 * else. Without STUN two peers on different networks cannot find a direct path. No TURN: a relay for
 * peers that cannot connect directly is not built yet.
 */
export const PUBLIC_STUN = [{ urls: "stun:stun.l.google.com:19302" }];

const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
const unb64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};

/** A meeting topic: the first 40 hex digits of BLAKE3 over the domain, the kind, the id and the hour. */
export function topicFor(hash, kind, id, hour) {
  const hourBytes = new Uint8Array(8);
  new DataView(hourBytes.buffer).setBigUint64(0, BigInt(hour));
  return "uc" + hex(hash(concat(encoder.encode(DOMAIN + " " + kind), id, hourBytes))).slice(0, 40);
}

/** ntfy.sh, or any server that speaks its publish and server-sent-events subset, as a rendezvous. */
export function ntfyRendezvous({ base = "https://ntfy.sh", fetcher = globalThis.fetch, EventSourceClass = globalThis.EventSource } = {}) {
  const root = base.endsWith("/") ? base : base + "/";
  return {
    // ntfy.sh answers 429 once an address has asked too often (a short burst, then about one request every
    // five seconds): the transport is told, with how long to wait, so it pauses rather than asks again.
    publish: (topic, text) => fetcher(root + topic, { method: "POST", body: text }).then((response) => {
      if (response?.status === 429) throw Object.assign(new Error("rate limited"), { status: 429, retryAfter: Number(response.headers?.get?.("retry-after")) || 0 });
    }),
    /** One stream for every topic (ntfy takes a comma-separated list), so a page holds one connection. */
    subscribe(topics, handler) {
      const source = new EventSourceClass(root + topics.join(",") + "/sse");
      source.onmessage = (e) => {
        try {
          const data = JSON.parse(e.data);
          if (data.event === "message" && typeof data.message === "string") handler(data.topic, data.message);
        } catch { /* not ntfy's shape: ignored */ }
      };
      return () => source.close();
    },
  };
}

export function webrtcTransport({
  rendezvous, signer, verdict, hash, store,
  RTCPeerConnectionClass = globalThis.RTCPeerConnection,
  iceServers = PUBLIC_STUN, helloEvery = 10_000, setupWithin = 15_000, typingFor = 6_000, presentFor = 60_000, forward = false, admit = false, now = () => Date.now(),
  random = (n) => crypto.getRandomValues(new Uint8Array(n)),
}) {
  const self = hex(random(16));
  const peers = new Map(); // session id -> peer
  let topics = new Set(); // topic names heard now
  let ownTopics = new Set(); // this identity's own topics, this hour and the last
  const strangers = new Map(); // session id -> { until, who }: its hellos go unanswered till then; proven, but no one this device knew
  let closeStream = null;
  const pending = new Map(); // request id -> resolve
  const parts = new Map(); // message id -> received parts
  const statusListeners = new Set();
  let engine = null;
  let timer = null;
  let started = false;
  let helloGap = helloEvery; // the gap before the next round of hellos: doubles while nothing changes
  let pausedUntil = 0; // after a 429 from the rendezvous, nothing is published until then
  const HELLO_MAX = 120_000; // the longest gap between rounds. Not a model rule.
  const PAUSE_MIN = 30_000; // the shortest pause after a 429. Not a model rule.
  let status = "offline";
  let stopped = false;
  const delivered = new Set(); // addresses a proven peer holds or was sent over an open channel
  const deliveryListeners = new Set();
  const reached = new Set(); // identities to meet though no room is shared yet
  // Whether this device forwards content for members with no direct path to its holder: the person's
  // consent (`Comms.Reach::mayForward` needs it), off unless given.
  let forwarding = Boolean(forward);
  // Whether this device invites, in its person's name, a member of the space a room names who asks to be
  // let in (decision 36). Sending an event for someone needs their consent: off unless given.
  let admitting = Boolean(admit);
  // Typing (item 12): never stored or ordered. A notice lasts `typingFor` unless renewed.
  const typists = new Map(); // room hex -> Map(identity hex -> timer)
  const typingListeners = new Set();
  const typed = (room, identity, on) => {
    const inRoom = typists.get(room) ?? new Map();
    clearTimeout(inRoom.get(identity));
    if (on) inRoom.set(identity, setTimeout(() => typed(room, identity, false), typingFor));
    else if (!inRoom.delete(identity)) return;
    typists.set(room, inRoom);
    for (const listener of typingListeners) listener({ room, identity, on });
  };
  // Presence: never stored or ordered, and only by choice. A person is shown present while a device of theirs
  // says so to people it shares a room with; a notice lasts `presentFor` unless renewed, so a device that
  // goes away is no longer shown. Off until `presence(true)`.
  const present = new Map(); // identity hex -> timer
  const presenceListeners = new Set();
  let showing = false;
  let presenceTimer = null;
  const heardPresent = (identity, on) => {
    const was = present.has(identity);
    clearTimeout(present.get(identity));
    if (on) present.set(identity, setTimeout(() => heardPresent(identity, false), presentFor));
    else present.delete(identity);
    if (was !== on) for (const listener of presenceListeners) listener({ identity, on });
  };
  const sharesARoom = (peer) => Boolean(peer.identity) && engine.rooms().some((r) => mayShare(peer, r));
  const tellPresence = (peer) => { if (sharesARoom(peer)) send(peer, { t: "presence", on: showing }); };
  const unhexId = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));

  const reachListeners = new Set();
  const setStatus = () => {
    for (const listener of reachListeners) listener();
    const next = [...peers.values()].some((p) => p.identity) ? "online"
      : peers.size > 0 || topics.size > 0 ? "connecting" : "offline";
    if (next === status) return;
    status = next;
    for (const listener of statusListeners) listener(status);
  };

  /** The rooms a peer may see: those listing it as invited or joined, or all, for this identity's own devices. */
  // A peer holding an open room's link that asked to join may hold the room before its join lands (decision 23).
  const mayShare = (peer, room) => peer.identity && (peer.holding.has(hex(room)) || peer.identity === hex(engine.identity)
    || engine.members(room).some((m) => m.member === peer.identity && SHARED.has(m.status)));

  // Introductions this device cannot judge yet, by room: it does not hold the room, or does not list
  // the sender as joined or a person introduced as a member. Judged again after each admission there.
  const waiting = new Map();
  const WAITING_LIMIT = 200; // introductions kept, at most; the oldest is dropped first. Not a model rule.

  /**
   * Judges introduced keys against the room as it is now (decision 20): what the rule admits is
   * recorded, the rest kept. The judging and the keeping happen with no wait between them, so an
   * admission cannot fall between reading the members and keeping what they did not admit.
   */
  function judge(room, from, keys) {
    const members = engine.members(room);
    const admits = members.some((m) => m.member === from && m.status === 2);
    // In an open room anyone may join, so a joined member may also vouch for a joiner the room does not
    // list yet: without it, a member who never met a link joiner refuses the join it cannot check.
    const open = admits && engine.isOpen?.(room) === true;
    const accepted = admits ? keys.filter((k) => open || members.some((m) => m.member === k.identity && SHARED.has(m.status))) : [];
    const rest = keys.filter((k) => !accepted.includes(k));
    if (rest.length) keep(room, from, rest);
    return Promise.all(accepted.map((k) => signer.introduce?.(k.identity, k.key)));
  }

  function judgeWaiting(room) {
    const list = waiting.get(hex(room));
    if (!list) return Promise.resolve();
    waiting.delete(hex(room));
    return Promise.all(list.map(({ from, keys }) => judge(room, from, keys)));
  }

  function keep(room, from, keys) {
    const list = waiting.get(hex(room)) ?? [];
    list.push({ from, keys });
    waiting.set(hex(room), list);
    let total = [...waiting.values()].reduce((n, l) => n + l.length, 0);
    for (const [key, l] of waiting) {
      while (total > WAITING_LIMIT && l.length) { l.shift(); total -= 1; }
      if (!l.length) waiting.delete(key);
      if (total <= WAITING_LIMIT) break;
    }
  }

  const send = (peer, message) => {
    if (peer.channel?.readyState === "open") peer.channel.send(JSON.stringify(message));
  };

  /** Records that a peer holds an event; the first proven peer to hold it makes it delivered. */
  const mark = (peer, key) => {
    peer.sent.add(key);
    if (!peer.identity || delivered.has(key)) return;
    delivered.add(key);
    for (const listener of deliveryListeners) listener({ address: key });
  };

  /** The Prism ID session a signature names goes first, once per peer: it checks itself (host/prism.mjs). */
  const sendSession = (peer, signature) => {
    const session = signature && signer.sessionFor?.(signature);
    if (session && !peer.sessions.has(session)) { peer.sessions.add(session); send(peer, { t: "session", text: session }); }
  };

  const sendEvent = (peer, { address, bytes, signature }) => {
    const key = hex(address);
    if (peer.sent.has(key) || peer.channel?.readyState !== "open") return;
    sendSession(peer, signature);
    send(peer, { t: "event", bytes: b64(bytes), signature: signature ? b64(signature) : null, address: b64(address) });
    mark(peer, key);
  };

  /** Publishes on the rendezvous, unless a 429 asked to wait; a 429 pauses every publish for its wait, at least 30 s. */
  async function publish(topic, message) {
    if (now() < pausedUntil) throw new Error("rendezvous paused");
    const text = JSON.stringify(message);
    try {
      if (text.length <= PART) return await rendezvous.publish(topic, text);
      const id = hex(random(8));
      const count = Math.ceil(text.length / PART);
      for (let i = 0; i < count; i++) await rendezvous.publish(topic, JSON.stringify({ t: "part", id, i, count, text: text.slice(i * PART, (i + 1) * PART) }));
    } catch (error) {
      if (error?.status === 429) pausedUntil = now() + Math.max(PAUSE_MIN, error.retryAfter * 1000);
      throw error;
    }
  }

  function onSignal(topic, text) {
    if (stopped) return;
    let message;
    try { message = JSON.parse(text); } catch { return; }
    if (message.t === "part") {
      const got = parts.get(message.id) ?? [];
      got[message.i] = message.text;
      parts.set(message.id, got);
      if (got.filter((x) => x !== undefined).length < message.count) return;
      parts.delete(message.id);
      return onSignal(topic, got.join(""));
    }
    if (message.from === self || (message.to && message.to !== self)) return;
    if (message.t === "hello") return hello(topic, message.from).catch(() => drop(message.from));
    if (message.t === "offer") return answer(topic, message.from, message.sdp).catch(() => drop(message.from));
    if (message.t === "answer") return peers.get(message.from)?.pc.setRemoteDescription({ type: "answer", sdp: message.sdp }).catch(() => drop(message.from));
  }

  async function gathered(pc) {
    if (pc.iceGatheringState === "complete") return;
    await new Promise((resolve) => {
      const done = () => { if (pc.iceGatheringState === "complete") resolve(); };
      pc.addEventListener("icegatheringstatechange", done);
      setTimeout(resolve, 3_000);
    });
  }

  function peerFor(from, pc, topic) {
    const peer = { id: from, pc, topic, channel: null, identity: null, nonce: random(32), sent: new Set(), sessions: new Set(), early: [], offered: new Set(), previewing: new Map(), holding: new Set() };
    peers.set(from, peer);
    pc.addEventListener("connectionstatechange", () => {
      if (["failed", "closed", "disconnected"].includes(pc.connectionState)) drop(from);
    });
    // An offer or answer lost on the way (the relay is best effort, and a stream may not be listening
    // yet when a reply comes) would hold this peer half set up for good, and every later hello from it
    // would be ignored. A peer not proven in time is dropped, so the next hello starts setup again.
    setTimeout(() => { if (peers.get(from) === peer && !peer.identity) drop(from); }, setupWithin);
    setStatus();
    return peer;
  }

  function useChannel(peer, channel) {
    peer.channel = channel;
    channel.onopen = () => send(peer, { t: "nonce", nonce: b64(peer.nonce) });
    channel.onmessage = (e) => onPeerMessage(peer, e.data).catch(() => {});
    channel.onclose = () => drop(peer.id);
  }

  const STRANGER_FOR = 60_000; // asked again after a minute. Not a model rule.
  /** Whether this device has come to share a room with a person, or has reached for them. */
  const nowKnown = (who) => reached.has(who)
    || engine.rooms().some((r) => engine.members(r).some((m) => m.member === who && SHARED.has(m.status)));
  // A stranger stops being one the moment there is a reason to know them: two people who first met on a third
  // person's topic and then come to share a room meet at the next hello, not a minute later.
  const stranger = (from, topic) => {
    const s = strangers.get(from);
    if (!s || s.until <= now()) return false;
    if (!nowKnown(s.who) && !ownTopics.has(topic)) return true; // coming to this device's own topic is a reason too
    strangers.delete(from);
    return false;
  };

  async function hello(topic, from) {
    if (peers.has(from) || stranger(from, topic)) return;
    if (self < from) return publish(topic, { t: "hello", from: self }); // the larger id offers
    const pc = new RTCPeerConnectionClass({ iceServers });
    const peer = peerFor(from, pc, topic);
    useChannel(peer, pc.createDataChannel("uor-comms"));
    await pc.setLocalDescription(await pc.createOffer());
    await gathered(pc);
    await publish(topic, { t: "offer", from: self, to: from, sdp: pc.localDescription.sdp });
  }

  async function answer(topic, from, sdp) {
    if (peers.has(from) || stranger(from, topic)) return;
    const pc = new RTCPeerConnectionClass({ iceServers });
    const peer = peerFor(from, pc, topic);
    pc.ondatachannel = (e) => useChannel(peer, e.channel);
    await pc.setRemoteDescription({ type: "offer", sdp });
    await pc.setLocalDescription(await pc.createAnswer());
    await gathered(pc);
    await publish(topic, { t: "answer", from: self, to: from, sdp: pc.localDescription.sdp });
  }

  function drop(id) {
    const peer = peers.get(id);
    if (!peer) return;
    peers.delete(id);
    try { peer.pc.close(); } catch { /* already closed */ }
    setStatus();
    if (peer.identity) hurry(); // someone known was lost: look for them again soon
  }

  async function onPeerMessage(peer, data) {
    const message = JSON.parse(data);
    if (message.t === "nonce") {
      const nonce = unb64(message.nonce);
      const signature = await signer.sign(concat(PROOF, nonce));
      // The device key, a ticket per accepted invite and any vouch travel with the proof (host/trust.mjs).
      return send(peer, { t: "proof", identity: b64(engine.identity), device: b64(engine.device), signature: b64(signature),
        key: signer.rawKey ? b64(signer.rawKey) : null, tickets: signer.ticketsFor?.(nonce) ?? [], vouch: signer.vouch ?? null,
        session: signer.session ?? null });
    }
    if (message.t === "proof") {
      const identity = unb64(message.identity), device = unb64(message.device);
      if (signer.learnSession && message.session) await signer.learnSession(message.session);
      if (signer.learn && message.key) {
        await signer.learn({ identity, device, rawKey: unb64(message.key), tickets: message.tickets ?? [], vouch: message.vouch, nonce: peer.nonce });
      }
      const proven = (await signer.verify(concat(PROOF, peer.nonce), unb64(message.signature), identity, device))
        && (await verdict(identity, device));
      if (!proven) return drop(peer.id);
      // Kept only if this device has a reason to know them: a room in common, a person it reached, one of
      // its own devices, or someone who came to its own identity topic. Two people who reached the same
      // person meet on that person's topic, and would otherwise learn each other's ids and addresses.
      const who = hex(identity);
      const known = who === hex(engine.identity) || reached.has(who) || ownTopics.has(peer.topic)
        || engine.rooms().some((r) => engine.members(r).some((m) => m.member === who && SHARED.has(m.status)));
      if (!known) { strangers.set(peer.id, { until: now() + STRANGER_FOR, who }); return drop(peer.id); }
      peer.identity = who;
      setStatus();
      // What arrived before this side had checked the proof is handled now, in order.
      if (engine.keys) sendKem(peer, await engine.keys.record());
      // This person's own profile goes to every proven peer; others' to those who share a room with them.
      for (const r of engine.profiles?.records() ?? []) if (hex(r.identity) === hex(engine.identity) || sharesWith(peer, hex(r.identity))) sendProfile(peer, r);
      for (const data of peer.early.splice(0)) await onPeerMessage(peer, data);
      for (const room of engine.rooms()) offerRoom(peer, room);
      if (showing) tellPresence(peer);
      // Notes (decision 37): each one this person may be handed, an asker's own ask included.
      for (const room of engine.notes?.rooms() ?? []) for (const n of await engine.notes.notesFor(room, identity)) sendNote(peer, n);
      return;
    }
    if (!peer.identity) { peer.early.push(data); return; } // held until the proof is checked
    // A Prism ID session checks itself, so it is taken from any proven peer, before the events after it.
    if (message.t === "note") {
      await peer.judging;
      peer.judging = engine.notes?.receive(noteFromWire(message));
      await peer.judging; // a note that was new here is passed on by the book's listener
      return;
    }
    if (message.t === "profile") {
      await peer.judging;
      const record = profileFromWire(message);
      peer.judging = engine.profiles?.receive(record);
      await peer.judging; // a record that became someone's latest is passed on by the book's listener
      return;
    }
    if (message.t === "copy") {
      await peer.judging;
      peer.judging = engine.keys?.receiveCopy?.(copyFromWire(message));
      await peer.judging; // a copy that was new here is passed on by the keyring's listener
      return;
    }
    if (message.t === "kem" || message.t === "wrap") {
      await peer.judging;
      const record = message.t === "kem" ? kemFromWire(message) : null;
      peer.judging = record ? engine.keys?.learn(record) : engine.keys?.receive(wrapFromWire(message));
      // A record learned goes on to every peer that shares a room with its person, as introductions do.
      if (record && (await peer.judging)) {
        const who = hex(record.identity);
        for (const other of peers.values()) {
          if (other !== peer && engine.rooms().some((r) => mayShare(other, r) && engine.members(r).some((m) => m.member === who))) sendKem(other, record);
        }
      }
      await peer.judging;
      return;
    }
    if (message.t === "session") {
      peer.judging = signer.learnSession?.(message.text);
      await peer.judging;
      return;
    }
    if (message.t === "introduce") {
      // Accepted only from a joined member of the room, and only for members it lists.
      // An introduction can arrive before the room or the member it names: it waits for them.
      const room = unb64(message.room);
      peer.judging = judge(room, peer.identity, message.keys ?? []); // set before any wait: see "event"
      await peer.judging;
      return;
    }
    if (message.t === "have") {
      const room = unb64(message.room);
      const held = new Set(engine.eventsOf(room).map((e) => hex(e.address)));
      for (const a of message.addresses) mark(peer, a); // the peer has these
      const wanted = message.addresses.filter((a) => !held.has(a));
      if (wanted.length) send(peer, { t: "want", room: message.room, addresses: wanted });
      return;
    }
    if (message.t === "want") {
      const room = unb64(message.room);
      if (!mayShare(peer, room)) return;
      const wanted = new Set(message.addresses);
      for (const e of engine.eventsOf(room)) if (wanted.has(hex(e.address))) sendEvent(peer, e);
      return;
    }
    if (message.t === "event") {
      const address = unb64(message.address);
      mark(peer, hex(address));
      // An introduction sent before this event (a joiner's key before their join) is recorded first.
      await peer.judging;
      await engine.receive({ address, bytes: unb64(message.bytes), signature: message.signature ? unb64(message.signature) : null });
      return;
    }
    if (message.t === "get") {
      // Only content an admitted message names in a room this peer may see.
      const address = unb64(message.address);
      const room = engine.rooms().find((r) => mayShare(peer, r) && engine.carries(r, address));
      // A previewer may fetch the picture of the room it asked about, and nothing else.
      const picture = [...peer.previewing.values()].some((p) => p && hex(p) === hex(address)) || Boolean(engine.profiles?.pictured(address));
      let bytes = room || picture ? await store.get(address) : null;
      // The asker found no peer holding it (no direct path): a consenting member may fetch it one hop on.
      if (!bytes && room && message.relay && forwarding
        && (await engine.mayForward(room, { consented: true, directPath: false }))) {
        bytes = await ask([...peers.values()].filter((p) => p.identity && p !== peer), address, false);
      }
      // A large file goes in pieces: the asker names an offset, and each answer carries the whole size.
      const total = bytes ? bytes.length : 0;
      const offset = Number.isSafeInteger(message.offset) && message.offset >= 0 ? message.offset : 0;
      const piece = bytes ? bytes.subarray(offset, offset + PIECE) : null;
      return send(peer, { t: "got", id: message.id, bytes: piece ? b64(piece) : null, total });
    }
    if (message.t === "got") pending.get(message.id)?.(message.bytes ? unb64(message.bytes) : null, Number(message.total) || 0, peer);
    // A preview of a room this device holds, for a proven peer that names it: the four fields of decision 23.
    if (message.t === "preview") {
      const room = unb64(message.room);
      const seen = engine.rooms().some((r) => hex(r) === hex(room)) ? await engine.preview?.(room) : null;
      if (seen) peer.previewing.set(hex(room), seen.picture);
      return send(peer, { t: "previewed", id: message.id, preview: seen && { name: seen.name ? b64(seen.name) : null,
        picture: seen.picture ? b64(seen.picture) : null, members: seen.members, open: seen.open, asking: Boolean(seen.asking), space: Boolean(seen.space) } });
    }
    if (message.t === "previewed") return pending.get(message.id)?.(message.preview);
    // Asking to be let into a room as a member of the space it names: the engine decides and invites.
    if (message.t === "admit") {
      let ok = false;
      try {
        ok = admitting && Boolean(await engine.admitFromSpace?.(unb64(message.room), unhexId(peer.identity)));
      } catch { /* refused by the kernel, or the room moved on: the asker hears no */ }
      return send(peer, { t: "admitted", id: message.id, ok });
    }
    if (message.t === "admitted") return pending.get(message.id)?.(message.ok === true);
    // Asking to hold an open room, to join it: refused unless the room is open now.
    if (message.t === "hold") {
      const room = unb64(message.room);
      if (!peer.previewing.has(hex(room)) || !(await engine.preview?.(room))?.open) return;
      peer.holding.add(hex(room));
      return offerRoom(peer, room);
    }
    // A receipt, signed by its reader's device and checked by the engine: relayed on if it moved a marker.
    if (message.t === "read" && mayShare(peer, unb64(message.room))) {
      await peer.judging; // the reader's session, if sent just before
      const receipt = fromWire(message);
      if (await engine.receiveReceipt(receipt)) shareReceipt(receipt, peer);
      return;
    }
    // Only from a peer that may see the room, and for its own proven identity.
    if (message.t === "presence" && sharesARoom(peer)) return heardPresent(peer.identity, message.on === true);
    if (message.t === "typing" && mayShare(peer, unb64(message.room))) typed(hex(unb64(message.room)), peer.identity, Boolean(message.on));
  }

  /**
   * Bytes by address from the given peers, checked against the address; null after five seconds.
   * With `relay`, a peer that lacks them may forward the request one hop (it is sent on without `relay`).
   */
  function ask(ready, address, relay, { onProgress, signal } = {}) {
    if (!ready.length || signal?.aborted) return Promise.resolve(null);
    return new Promise((resolve) => {
      let open = ready.length;
      const ids = [];
      let settled = false;
      const finish = (bytes) => { if (settled) return; settled = true; for (const id of ids) pending.delete(id); clearTimeout(timeout); resolve(bytes); };
      const timeout = setTimeout(() => finish(null), 5_000);
      signal?.addEventListener("abort", () => finish(null), { once: true });
      for (const peer of ready) {
        const id = hex(random(8));
        ids.push(id);
        pending.set(id, (first, total, from) => {
          if (settled) return;
          if (!first) { if (--open === 0) finish(null); return; }
          // The first peer that answers gives the rest, piece by piece; the whole is checked against the address.
          clearTimeout(timeout);
          settled = true;
          for (const other of ids) pending.delete(other);
          rest(from, address, first, total, { onProgress, signal }).then(resolve, () => resolve(null));
        });
        send(peer, { t: "get", id, address: b64(address), relay, offset: 0 });
      }
    });
  }

  /** The remaining pieces of a file from one peer, after its first answer; null if any piece fails or is cancelled. */
  async function rest(peer, address, first, total, { onProgress, signal }) {
    if (total > FETCH_MAX || first.length > total) return null;
    const whole = new Uint8Array(total);
    whole.set(first);
    let have = first.length;
    onProgress?.(have, total);
    while (have < total) {
      if (signal?.aborted) return null;
      const piece = await new Promise((done) => {
        const id = hex(random(8));
        const timer = setTimeout(() => { pending.delete(id); done(null); }, 10_000);
        pending.set(id, (bytes) => { clearTimeout(timer); pending.delete(id); done(bytes); });
        send(peer, { t: "get", id, address: b64(address), relay: false, offset: have });
      });
      if (!piece || piece.length === 0 || have + piece.length > total) return null;
      whole.set(piece, have);
      have += piece.length;
      onProgress?.(have, total);
    }
    return hex(hash(whole)) === hex(address) ? whole : null;
  }


  // X-Wing records and wraps (host/keys.mjs): each signed by the device it speaks for, so any peer passes them on.
  const kemToWire = (r) => ({ t: "kem", identity: b64(r.identity), device: b64(r.device), publicKey: b64(r.publicKey), at: r.at, signature: b64(r.signature) });
  const kemFromWire = (m) => ({ identity: unb64(m.identity), device: unb64(m.device), publicKey: unb64(m.publicKey), at: Number(m.at), signature: unb64(m.signature) });
  const WRAP_BYTES = ["room", "id", "sender", "device", "to", "cipherText", "sealed", "signature"];
  const wrapToWire = (w) => ({ t: "wrap", epoch: w.epoch, ...Object.fromEntries(WRAP_BYTES.map((k) => [k, b64(w[k])])) });
  const wrapFromWire = (m) => ({ epoch: Number(m.epoch), ...Object.fromEntries(WRAP_BYTES.map((k) => [k, unb64(m[k])])) });
  const sendKem = (peer, r) => {
    const key = "kem " + hex(r.device) + " " + r.at; // a later record of the same device goes too
    if (!r.signature || peer.sessions.has(key)) return;
    peer.sessions.add(key);
    sendSession(peer, r.signature);
    send(peer, kemToWire(r));
  };
  // A person's own copies of keys (decision 35): signed by a device of theirs, kept and passed on by members.
  const COPY_BYTES = ["room", "id", "sender", "device", "owner", "by", "sealed", "signature"];
  const copyToWire = (c) => ({ t: "copy", epoch: c.epoch, ...Object.fromEntries(COPY_BYTES.map((k) => [k, b64(c[k])])) });
  const copyFromWire = (m) => ({ epoch: Number(m.epoch), ...Object.fromEntries(COPY_BYTES.map((k) => [k, unb64(m[k])])) });
  const sendCopy = (peer, c) => {
    const key = "copy " + hex(c.id) + hex(c.owner);
    if (peer.sessions.has(key) || !mayShare(peer, c.room)) return;
    peer.sessions.add(key);
    sendSession(peer, c.signature);
    send(peer, copyToWire(c));
  };
  const sendWrap = (peer, w) => {
    const key = "wrap " + hex(w.id) + hex(w.to);
    if (peer.sessions.has(key) || !mayShare(peer, w.room)) return;
    peer.sessions.add(key);
    sendSession(peer, w.signature);
    send(peer, wrapToWire(w));
  };

  // Notes to a room's moderators (host/notes.mjs, decision 37): signed by their sender's device. The book says
  // who may be handed which, so a report goes only to a member with the power to redact.
  // Written as one string: a page that loads these modules checks their text for imports it did not expect
  // (docs/DESIGN.md decision 11), and reads the word from followed by a quote as one, also inside a string.
  const NOTE_BYTES = "room from device about signature".split(" ");
  const noteToWire = (n) => ({ t: "note", kind: n.kind, at: n.at, text: n.text, ...Object.fromEntries(NOTE_BYTES.map((k) => [k, b64(n[k])])) });
  const noteFromWire = (m) => ({ kind: Number(m.kind), at: Number(m.at), text: m.text, ...Object.fromEntries(NOTE_BYTES.map((k) => [k, unb64(m[k])])) });
  const sendNote = (peer, n) => {
    const key = "note " + hex(n.signature);
    if (peer.sessions.has(key)) return;
    peer.sessions.add(key);
    sendSession(peer, n.signature);
    send(peer, noteToWire(n));
  };
  // Profiles (host/profiles.mjs, decision 31): public, signed by a device of the person, passed on like records.
  const profileToWire = (r) => ({ t: "profile", identity: b64(r.identity), device: b64(r.device), counter: r.counter, name: r.name,
    picture: r.picture ? b64(r.picture) : null, signature: b64(r.signature) });
  const profileFromWire = (m) => ({ identity: unb64(m.identity), device: unb64(m.device), counter: Number(m.counter), name: m.name,
    picture: m.picture ? unb64(m.picture) : null, signature: unb64(m.signature) });
  const sendProfile = (peer, r) => {
    const key = "profile " + hex(r.identity) + " " + r.counter + " " + hex(r.signature);
    if (peer.sessions.has(key)) return;
    peer.sessions.add(key);
    sendSession(peer, r.signature);
    send(peer, profileToWire(r));
  };
  /** Whether a peer shares a room with a person: then it is passed that person's records. */
  const sharesWith = (peer, whoHex) => whoHex === peer.identity
    || engine.rooms().some((r) => mayShare(peer, r) && engine.members(r).some((m) => m.member === whoHex));

  const toWire = (r) => ({ t: "read", room: b64(r.room), identity: b64(r.identity), device: b64(r.device), address: b64(r.address), signature: b64(r.signature) });
  const fromWire = (m) => ({ room: unb64(m.room), identity: unb64(m.identity), device: unb64(m.device), address: unb64(m.address), signature: unb64(m.signature) });

  /** Sends a receipt to every connected peer that may see its room, but the one it came from. */
  function shareReceipt(receipt, from = null) {
    for (const peer of peers.values()) if (peer !== from && mayShare(peer, receipt.room)) (sendSession(peer, receipt.signature), send(peer, toWire(receipt)));
  }

  /** The keys of a room's other members this device knows (introductions, decision 20). */
  function introduce(peer, room) {
    const keys = [];
    for (const m of engine.members(room)) {
      if (!SHARED.has(m.status) || m.member === peer.identity) continue;
      for (const k of signer.keysOf?.(m.member) ?? []) keys.push({ identity: m.member, key: k });
    }
    if (keys.length) send(peer, { t: "introduce", room: b64(room), keys });
    // Their X-Wing records too, so the peer can wrap its keys to every device of the room.
    for (const m of engine.members(room)) for (const r of engine.keys?.recordsOf(m.member) ?? []) sendKem(peer, r);
  }

  /** Once per room a peer may see: introductions, then the addresses held, so the peer can ask for what it lacks. */
  function offerRoom(peer, room) {
    if (!mayShare(peer, room) || peer.offered.has(hex(room))) return;
    peer.offered.add(hex(room));
    introduce(peer, room);
    send(peer, { t: "have", room: b64(room), addresses: engine.eventsOf(room).map((e) => hex(e.address)) });
    // Markers are not stored by peers that did not see them: each meeting offers every one held.
    for (const receipt of engine.receipts?.(room) ?? []) (sendSession(peer, receipt.signature), send(peer, toWire(receipt)));
    for (const w of engine.keys?.wrapsOf(room) ?? []) sendWrap(peer, w);
    for (const c of engine.keys?.copiesOf?.(room) ?? []) sendCopy(peer, c);
  }

  function refreshTopics() {
    if (stopped) return [];
    const hour = Math.floor(now() / HOUR);
    const wanted = new Set();
    // A sealed room meets on topics derived from the secrets of its current epoch (decision 15, `Comms.Reach::holdsTopic`):
    // only the epoch's holders can name them, so the room's address no longer tells anyone when its members meet.
    const roomIds = (room) => (engine.keys ? engine.keys.topicSeeds(room, engine.encryption(room).epoch).map((seed) => ["room key", seed]) : [["room", room]]);
    const ids = [["identity", engine.identity], ...[...reached].map((i) => ["identity", unhexId(i)]), ...engine.rooms().flatMap(roomIds)];
    for (const room of engine.rooms()) {
      for (const m of engine.members(room)) if (SHARED.has(m.status)) ids.push(["identity", Uint8Array.from(m.member.match(/../g).map((x) => parseInt(x, 16)))]);
    }
    const current = new Set();
    ownTopics = new Set([hour, hour - 1].map((h) => topicFor(hash, "identity", engine.identity, h)));
    for (const [kind, id] of ids) {
      current.add(topicFor(hash, kind, id, hour));
      for (const h of [hour, hour - 1]) wanted.add(topicFor(hash, kind, id, h));
    }
    const same = wanted.size === topics.size && [...wanted].every((t) => topics.has(t));
    if (!same) {
      closeStream?.();
      topics = wanted;
      closeStream = rendezvous.subscribe([...wanted].sort(), (topic, text) => onSignal(topic, text));
    }
    setStatus();
    return [...current]; // hellos go to this hour's topics; last hour's are still heard
  }

  /**
   * Where to say hello this round (ntfy.sh allows an address about one request every five seconds): this
   * identity's own topic, where everyone who knows it listens; each person reached and not met yet; and,
   * for each room with someone not connected, one of its topics (this sender's for the epoch, if sealed).
   * Members' identity topics are only listened to.
   */
  function greetTopics() {
    const hour = Math.floor(now() / HOUR);
    const connected = new Set([...peers.values()].filter((p) => p.identity).map((p) => p.identity));
    const ids = [["identity", engine.identity], ...[...reached].filter((i) => !connected.has(i)).map((i) => ["identity", unhexId(i)])];
    for (const room of engine.rooms()) {
      const missing = engine.members(room).some((m) => SHARED.has(m.status) && m.member !== hex(engine.identity) && !connected.has(m.member));
      if (!missing) continue;
      const seed = engine.keys?.ownTopicSeed?.(room, engine.encryption(room).epoch);
      ids.push(engine.keys ? (seed ? ["room key", seed] : null) : ["room", room]);
    }
    return ids.filter(Boolean).map(([kind, id]) => topicFor(hash, kind, id, hour));
  }

  async function sayHello() {
    if (stopped) return;
    refreshTopics();
    for (const topic of greetTopics()) await publish(topic, { t: "hello", from: self }).catch(() => {});
  }

  /** A round of hellos, then the next after a gap that doubles each round, to two minutes. */
  async function round() {
    if (stopped) return;
    await sayHello().catch(() => {});
    helloGap = Math.min(helloGap * 2, HELLO_MAX);
    clearTimeout(timer);
    if (!stopped && started) timer = setTimeout(round, Math.max(helloGap, pausedUntil - now()));
  }

  /** Something changed (a person reached, a membership, a peer lost): greet again soon, then back off anew. */
  function hurry() {
    helloGap = helloEvery;
    if (!started || stopped) return;
    clearTimeout(timer);
    timer = setTimeout(round, Math.max(0, pausedUntil - now()));
  }

  return {
    /** Called by `open`: from here on the transport knows the engine it serves. */
    bind(api) {
      engine = api;
      // A wrap made here or received goes on to every connected peer that may see its room.
      engine.keys?.onWrap((w) => { for (const peer of peers.values()) sendWrap(peer, w); refreshTopics(); });
      engine.notes?.onNote(async (n) => {
        for (const peer of peers.values()) {
          if (peer.identity && (await engine.notes.notesFor(n.room, unhexId(peer.identity))).includes(n)) sendNote(peer, n);
        }
      });
      engine.keys?.onCopy?.((c) => { for (const peer of peers.values()) sendCopy(peer, c); });
      engine.profiles?.onProfile((r) => {
        const own = hex(r.identity) === hex(engine.identity);
        for (const peer of peers.values()) if (peer.identity && (own || sharesWith(peer, hex(r.identity)))) sendProfile(peer, r);
      });
      engine.subscribe(({ room, address }) => {
        if (stopped || !room || !address) return;
        const event = engine.eventOf(room, address);
        if (!event) return;
        const fields = decode(event.bytes);
        const membership = !fields || fields.action !== ACTION.send;
        judgeWaiting(room).catch(() => {});
        for (const peer of peers.values()) {
          if (mayShare(peer, room)) {
            // A peer already offered the room hears about members who joined since.
            if (membership && peer.offered.has(hex(room))) introduce(peer, room);
            offerRoom(peer, room);
            sendEvent(peer, event);
          }
          // A member removed or banned is still told: it receives the event that removed it.
          else if (fields && peer.identity === hex(fields.target)) sendEvent(peer, event);
        }
        // Who may see a room changes only with membership: then the topics are refreshed, and in a sealed
        // room this device makes its secret for the new epoch at once, so the others can meet it there.
        if (membership) {
          if (engine.keys) engine.keys.ensure(room, engine.encryption(room).epoch).then(() => { refreshTopics(); hurry(); }, () => {});
          refreshTopics();
          hurry();
        }
      });
    },
    /** Starts meeting peers: says hello on every topic now and every `helloEvery` milliseconds. */
    async start() {
      started = true;
      helloGap = helloEvery;
      await round();
    },
    stop() {
      stopped = true;
      clearTimeout(timer);
      clearInterval(presenceTimer);
      closeStream?.();
      closeStream = null;
      topics = new Set();
      for (const id of [...peers.keys()]) drop(id);
      setStatus();
    },
    /** The engine gives each new event here; it goes to every connected peer that may see its room. */
    async announce(message) {
      const room = engine.rooms().find((r) => engine.eventsOf(r).some((e) => hex(e.address) === hex(message.address)));
      for (const peer of peers.values()) if (!room || mayShare(peer, room)) sendEvent(peer, message);
    },
    /** The engine gives this identity's receipts here; they go to every connected peer that may see the room. */
    receipt(r) { shareReceipt(r); },
    /**
     * For each other member the room lists (hex): "direct" (a device of theirs is a proven peer), "members"
     * (another member, or another device of this identity, is connected and may relay) or "none".
     */
    reachability(room) {
      const connected = new Set([...peers.values()].filter((p) => p.identity).map((p) => p.identity));
      const others = engine.members(room).filter((m) => SHARED.has(m.status) && m.member !== hex(engine.identity));
      const relay = connected.has(hex(engine.identity)) || others.some((m) => connected.has(m.member));
      return Object.fromEntries(others.map((m) => [m.member, connected.has(m.member) ? "direct" : relay ? "members" : "none"]));
    },
    /** Hears each change of connected or proven peers: then `reachability` may answer differently. */
    onReachability(listener) { reachListeners.add(listener); return () => reachListeners.delete(listener); },
    /**
     * Shows this person as present (`on`) to connected people they share a room with, or stops. It is their
     * choice: nothing is said until it is turned on, and turning it off says so at once. Nothing is kept.
     */
    presence(on) {
      showing = Boolean(on);
      clearInterval(presenceTimer);
      const tell = () => { for (const peer of peers.values()) tellPresence(peer); };
      tell();
      presenceTimer = showing ? setInterval(tell, Math.max(250, Math.floor(presentFor / 3))) : null;
    },
    /** The people (hex) who show themselves present now. Someone absent from it may be online and not showing it. */
    presentNow: () => [...present.keys()],
    /** Hears `{ identity, on }` (hex) when a person starts or stops being shown present. */
    onPresence(listener) { presenceListeners.add(listener); return () => presenceListeners.delete(listener); },
    /** Tells the room's connected members this identity is typing (`on`) or stopped. Nothing is kept. */
    typing(room, on) {
      for (const peer of peers.values()) if (mayShare(peer, room)) send(peer, { t: "typing", room: b64(room), on: Boolean(on) });
    },
    /** The identities (hex) typing in a room now, as their notices say. */
    typingIn: (room) => [...(typists.get(hex(room))?.keys() ?? [])],
    /** Hears `{ room, identity, on }` (hex) when someone starts or stops, or a notice runs out. */
    onTyping(listener) { typingListeners.add(listener); return () => typingListeners.delete(listener); },
    /**
     * Bytes by address from connected peers, checked against the address. When none holds them, asks
     * again for a consenting member to fetch them one hop on (the member relay); null if that fails too.
     */
    async fetch(address, options = {}) {
      const ready = [...peers.values()].filter((p) => p.identity);
      return (await ask(ready, address, false, options)) ?? ask(ready, address, true, options);
    },
    /**
     * Asks connected peers for a room's preview (decision 23): `{ name, picture, members, open }`, name as
     * bytes and picture as an address (fetch it with `fetch`), or null when no peer answers in five seconds.
     */
    preview(room) {
      const ready = [...peers.values()].filter((p) => p.identity);
      if (!ready.length) return Promise.resolve(null);
      return new Promise((resolve) => {
        const ids = [];
        let open = ready.length;
        const finish = (v) => { for (const id of ids) pending.delete(id); resolve(v); };
        const timeout = setTimeout(() => finish(null), 5_000);
        for (const peer of ready) {
          const id = hex(random(8));
          ids.push(id);
          pending.set(id, (p) => {
            if (p) { clearTimeout(timeout); finish({ name: p.name ? unb64(p.name) : null, picture: p.picture ? unb64(p.picture) : null, members: p.members, open: p.open, asking: p.asking === true, space: p.space === true }); }
            else if (--open === 0) { clearTimeout(timeout); finish(null); }
          });
          send(peer, { t: "preview", id, room: b64(room) });
        }
      });
    },
    /**
     * Asks connected peers to share an open room this person previewed, so it can join (`engine.join` once
     * the room has arrived). A peer that gave no preview of it, or whose room is not open, shares nothing.
     */
    hold(room) {
      for (const peer of peers.values()) if (peer.identity) send(peer, { t: "hold", room: b64(room) });
    },
    /** Gives or withdraws this person's consent to forward content for members with no direct path. */
    forwarding(on) { forwarding = Boolean(on); },
    /**
     * Gives or withdraws this person's consent to invite, in their name, a member of the space a room names
     * who asks to be let in (`engine.admitFromSpace`).
     */
    admitting(on) { admitting = Boolean(on); },
    /**
     * Asks connected peers to let this person into a room as a member of the space it names (decision 36).
     * True once a peer says it invited; false when none does in five seconds. The invitation then arrives
     * as any other, with the room, and `engine.join` answers it.
     */
    askIn(room) {
      const ready = [...peers.values()].filter((p) => p.identity);
      if (!ready.length) return Promise.resolve(false);
      return new Promise((resolve) => {
        const ids = [];
        let open = ready.length;
        const finish = (v) => { clearTimeout(timeout); for (const id of ids) pending.delete(id); resolve(v); };
        const timeout = setTimeout(() => finish(false), 5_000);
        for (const peer of ready) {
          const id = hex(random(8));
          ids.push(id);
          pending.set(id, (ok) => { if (ok) finish(true); else if (--open === 0) finish(false); });
          send(peer, { t: "admit", id, room: b64(room) });
        }
      });
    },
    /** Meets a person by identity though no room is shared yet: after accepting their invite. */
    reach(identity) {
      reached.add(hex(identity));
      if (engine) hurry();
    },
    /** `offline`, `connecting` (meeting topics held, no proven peer) or `online` (at least one proven peer). */
    get status() { return status; },
    onStatus(listener) { statusListeners.add(listener); return () => statusListeners.delete(listener); },
    /** Whether a proven peer holds the event, or was sent it over an open channel, since this page loaded. */
    delivered: (address) => delivered.has(hex(address)),
    /** Hears each event delivered for the first time: `{ address }`, hex. */
    onDelivered(listener) { deliveryListeners.add(listener); return () => deliveryListeners.delete(listener); },
    /** The identities of the proven peers connected now. */
    peers: () => [...peers.values()].filter((p) => p.identity).map((p) => p.identity),
  };
}
