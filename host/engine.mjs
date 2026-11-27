// The host: it stores, hashes, signs and passes bytes on, and asks the kernel for every decision.
//
// What it is given, and trusts no further than stated:
//   kernel     the room kernel's questions (`kernel.mjs` over the verified holo)
//   hash       BLAKE3 of bytes, 32 bytes out
//   store      bytes by address (`store.mjs`)
//   signer     { sign(bytes), verify(bytes, signature, sender, device) }
//   verdict    (sender, device) => whether Prism ID says that device may sign for that identity
//   transport  { announce(message), fetch(address) }; `receive` is what a peer's announce reaches
//
// Three things here are computed, not asked: an event's depth (the rule is `Comms.Fold::depthOf`),
// a member's standing at creation, and the power a change of power leaves. Each is named where it occurs.
import { ATTACHMENT_BYTES_MAX, decodeContent, KIND, readGeo, readPoll, readVote, ROWS } from "./content.mjs";
import { ACTION, ZERO, decode, encode, hex, isZero } from "./event.mjs";

const ABSENT = Object.freeze({ status: 0, power: 0 });
// Room settings by key (`Comms.Settings`): the target's first word names one, `granted` holds a number,
// `content` the address of a name, description or picture. Defaults are the kernel's (`defaultOf`).
const SETTING = Object.freeze({ name: 0, description: 1, picture: 2, open: 3, settings: 4, redact: 5, history: 6, space: 7, joinFrom: 8 });
const POWER_KEYS = Object.freeze({ invite: 12, kick: 13, ban: 14, unban: 15, send: 16, setPower: 17, redact: 5, settings: 4 });
const KEYS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 13, 14, 15, 16, 17];
const requiredKey = (action) => 10 + action; // `Comms.Settings::requiredKey`
const CREATOR_POWER = 100;
// Events held for a missing parent, at most; the oldest is dropped first. Not a model rule.
const HELD_LIMIT = 1000;
// A timeline window's default and largest size; not model rules.
const TIMELINE_LIMIT = 50;
const TIMELINE_MAX = 1000;
const CREATED = new Set(["created", "created direct"]);
const PHASE = Object.freeze({ sign: 1, store: 2, announce: 3 });
const changesNoMember = (action) => action === ACTION.send || action === ACTION.redact || action === ACTION.create
  || action === ACTION.change;
/** A setting's key as the target of a change: the key in the first word, the rest zero. */
const keyTarget = (key) => { const t = new Uint8Array(32); new DataView(t.buffer).setBigUint64(0, BigInt(key)); return t; };
const keyOf = (target) => Number(new DataView(target.buffer, target.byteOffset, 8).getBigUint64(0));
/** Folded state: members by identity, and the room's changed settings by key. */
// `epoch` counts the permitted changes of membership in the fold order; `spans` is each member's epoch of
// joining and of leaving (decision 28), the inputs of `Comms.Epoch::holdsKey`. Counted here, not asked.
// `shared` holds the epochs whose history is shared with members who join later: an epoch is shared when
// the room's history setting was on as the epoch began, and a change of that setting begins an epoch,
// so what was written while sharing was off is never opened to a later joiner by switching it on.
const newState = () => Object.assign(new Map(), { settings: new Map(), bans: [], epoch: 0, spans: new Map(), shared: new Set() });
const sharing = (state) => state.settings.get(SETTING.history)?.value === 1;
/** Begins an epoch: counted here, not asked (the kernel answers only who holds a given epoch). */
const nextEpoch = (state) => {
  state.epoch += 1;
  if (sharing(state)) state.shared.add(state.epoch);
};
const NEVER = 2n ** 64n - 1n; // an epoch no member leaves at
const STATUS_JOINED = 2;
const EDITABLE = Object.freeze([KIND.message, KIND.emote, KIND.thread]); // the rows an edit may replace
const LOCKED = Symbol("locked"); // sealed content whose key this device does not hold yet

const citedBy = (fields) => [...fields.parents, ...fields.authorities, ...(fields.action === ACTION.redact ? [fields.target] : [])];

class Refused extends Error {
  constructor(reason) {
    super(reason);
    this.name = "Refused";
    this.reason = reason;
  }
}

// What a receipt's signature covers: the domain, the room, the reader and the event read up to.
const RECEIPT = new TextEncoder().encode("uor-comms receipt v1");
const receiptBytes = (room, reader, address) => {
  const out = new Uint8Array(RECEIPT.length + 96);
  out.set(RECEIPT);
  out.set(room, RECEIPT.length);
  out.set(reader, RECEIPT.length + 32);
  out.set(address, RECEIPT.length + 64);
  return out;
};

export function open({ identity, device, kernel, hash, store, signer, verdict, transport, receipts = true, keys = null, profiles = null, notes = null }) {
  const rooms = new Map();
  const orphans = new Map();
  // Decision 25, as amended on 2026-11-27. A device's removal stops it signing from then on; it does not make what it
  // signed before inadmissible to a peer that had not yet seen it, or two peers holding the same events would fold
  // different rooms. An event of a removed device is admitted once it is vouched for: an event that passed its own
  // address, signature and device checks cites it, or this device kept it before. `vouched` holds those addresses;
  // `unvouched` holds events of removed devices that nothing has built on yet. Host rules, not model rules.
  const vouched = new Set();
  const unvouched = new Map();
  const listeners = new Set();
  // Read markers (item 11): signed receipts, never events, never in the order or the proofs. Each room
  // keeps the latest marker per reader; one naming an event not held yet waits for it.
  let sendingReceipts = Boolean(receipts);
  const receiptListeners = new Set();
  const waitingReceipts = new Map(); // room hex -> Map(reader hex -> receipt)
  // One admission at a time: an event checked while its parent is being admitted would otherwise be
  // held after the parent had already retried the held events, and wait for an unrelated admission.
  let admitting = Promise.resolve();
  const serially = (message) => {
    const run = admitting.then(() => admit(message));
    admitting = run.catch(() => {});
    return run;
  };

  const standing = (state, member) => state.get(hex(member)) ?? ABSENT;

  /** The members (hex) who hold a room's epoch, as the kernel answers (`Comms.Epoch::holdsKey`, operation 4). */
  async function holders(roomId, epoch) {
    const room = rooms.get(hex(roomId));
    if (!room) return [];
    const out = [];
    for (const [member, [joinedAt, leftAt]] of room.state.spans) {
      if (await kernel.holdsKey(joinedAt, leftAt, BigInt(epoch), room.state.shared.has(Number(epoch)))) out.push(member);
    }
    return out;
  }
  // With `keys`, a keyring made for this engine (host/keys.mjs): message content is sealed (decision 28).
  const ring = keys ? keys(holders) : null;
  // With `notes`, a note book made for this engine (host/notes.mjs, decision 37): asks to join and reports.
  // It judges each note against the room as this device sees it, which is this answer.
  async function noteStanding(roomId) {
    const room = rooms.get(hex(roomId));
    if (!room) return null;
    return { asking: (await valueOf(room.state, SETTING.open)) === 2, invite: await valueOf(room.state, requiredKey(ACTION.invite)),
      redact: await valueOf(room.state, SETTING.redact), members: room.state };
  }
  const book = notes ? notes(noteStanding) : null;

  // The kernel's defaults, asked once (`Comms.Settings::defaultOf`, operation 23).
  let defaults = null;
  const defaultsReady = () => (defaults ??= Promise.all(KEYS.map(async (key) => [key, await kernel.defaultOf(key)]))
    .then((pairs) => new Map(pairs)));
  const valueOf = async (state, key) => state.settings.get(key)?.value ?? (await defaultsReady()).get(key);

  /** The room's settings as the kernel's questions take them, for one action: its required power. */
  async function roomFor(state, action) {
    const required = action === ACTION.redact ? requiredKey(ACTION.send) : requiredKey(action);
    return {
      required: action >= ACTION.invite && action <= ACTION.redact ? await valueOf(state, required) : 0,
      open: (await valueOf(state, SETTING.open)) === 1,
      redact: await valueOf(state, SETTING.redact),
    };
  }

  /** Whether a change of setting is composed against a state (`Comms.Settings::changeComposes`, operation 22). */
  async function settingComposes(state, sender, bytes, direct) {
    return kernel.setting(standing(state, sender), await valueOf(state, SETTING.settings), direct, bytes);
  }

  /**
   * Whether `left` is folded before `right`: by depth, then address, compared by the kernel.
   * Depth is `Comms.Fold::depthOf`; `parentPrecedesItsEvent` proves a parent is folded first.
   */
  async function before(left, right) {
    return (await kernel.order(left.depth, left.address, right.depth, right.address)) === "right";
  }

  const unhexBytes = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));

  /** Records that a message names its attachments' files, so a member may fetch them (`carries`). */
  function namesFiles(room, event, content) {
    for (const a of content?.attachments ?? []) {
      const naming = room.contents.get(hex(a.address)) ?? new Set();
      room.contents.set(hex(a.address), naming.add(hex(event.address)));
      if (a.thumbnail) room.contents.set(hex(a.thumbnail), (room.contents.get(hex(a.thumbnail)) ?? new Set()).add(hex(event.address)));
    }
  }

  // A file's bytes before sealing: version 1, the name's length and UTF-8, the type's length and ASCII,
  // then the file. Sealed like message content, so the name and type are as private as the file.
  const fileEncoder = new TextEncoder();
  function fileBytes(data, { name = "", type = "application/octet-stream" }) {
    const n = fileEncoder.encode(String(name).normalize("NFC")).slice(0, 255), t = fileEncoder.encode(type).slice(0, 255);
    const out = new Uint8Array(3 + n.length + t.length + data.length);
    out[0] = 1; out[1] = n.length; out.set(n, 2); out[2 + n.length] = t.length; out.set(t, 3 + n.length); out.set(data, 3 + n.length + t.length);
    return out;
  }
  function readFile(bytes) {
    if (bytes?.[0] !== 1) return null;
    const n = bytes[1], t = bytes[2 + n];
    const decode = (b) => new TextDecoder().decode(b);
    return { name: decode(bytes.subarray(2, 2 + n)), type: decode(bytes.subarray(3 + n, 3 + n + t)), bytes: bytes.subarray(3 + n + t) };
  }

  /** One step of the fold: the kernel says whether the event is permitted and what it leaves. */
  async function apply(state, event, direct) {
    const { fields } = event;
    if (fields.action === ACTION.create) {
      const answer = await kernel.create(event.bytes);
      if (!CREATED.has(answer)) return;
      // Not a kernel answer yet: `Comms.Create::statusAtCreation` and `powerAtCreation`. In a direct
      // room both parties hold the creator's power (`directPartiesHaveEqualPower`).
      state.set(hex(fields.sender), { status: 2, power: CREATOR_POWER });
      state.spans.set(hex(fields.sender), [0n, NEVER]);
      if (answer === "created direct") state.set(hex(fields.target), { status: 1, power: CREATOR_POWER });
      return;
    }
    if (fields.action === ACTION.change) {
      // A refused change keeps the value (`aRefusedChangeKeepsTheValue`); a permitted one sets it.
      if (await settingComposes(state, fields.sender, event.bytes, direct)) {
        const shared = sharing(state);
        state.settings.set(keyOf(fields.target), { value: Number(fields.granted), content: fields.content });
        if (sharing(state) !== shared) nextEpoch(state);
      }
      return;
    }
    if (changesNoMember(fields.action)) return;
    const subject = fields.action < 2 ? fields.sender : fields.target;
    const sender = standing(state, fields.sender);
    const target = standing(state, subject);
    const permitted = (await kernel.permit(fields.action, sender, target, await roomFor(state, fields.action), fields.granted))
      && (await kernel.direct(fields.action, direct));
    const status = await kernel.memberStep(permitted, fields.action, target.status);
    // Not a kernel answer yet: `Comms.Member::nextPower`.
    const power = permitted && fields.action === ACTION.setPower ? Number(fields.granted) : target.power;
    // Each permitted ban, for soft-fail: a banned member's events concurrent with it are hidden.
    if (permitted && fields.action === ACTION.ban) state.bans.push({ target: hex(subject), address: event.address });
    if (permitted && status !== target.status) {
      nextEpoch(state);
      const span = state.spans.get(hex(subject));
      if (STATUS_JOINED === status) state.spans.set(hex(subject), [BigInt(state.epoch), NEVER]);
      else if (target.status === STATUS_JOINED && span) span[1] = BigInt(state.epoch);
    }
    state.set(hex(subject), { status, power });
  }

  async function fold(events, direct) {
    const state = newState();
    for (const event of events) await apply(state, event, direct);
    return state;
  }

  /** The state the events an event cites define: the fold of its ancestors. */
  async function stateBefore(room, parents) {
    const cited = parents.map(hex);
    if (cited.length === room.heads.size && cited.every((key) => room.heads.has(key))) return room.state;
    const seen = new Set();
    const walk = [...cited];
    while (walk.length > 0) {
      const key = walk.pop();
      if (seen.has(key)) continue;
      seen.add(key);
      walk.push(...room.events.get(key).fields.parents.map(hex));
    }
    return fold(room.order.filter((event) => seen.has(hex(event.address))), Boolean(room.direct));
  }

  async function insert(room, event) {
    let low = 0;
    let high = room.order.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (await before(room.order[middle], event)) low = middle + 1;
      else high = middle;
    }
    room.order.splice(low, 0, event);
    room.ancestry = new Map();
    if (low === room.order.length - 1) await apply(room.state, event, Boolean(room.direct));
    else room.state = await fold(room.order, Boolean(room.direct));
    // Who holds an earlier epoch changes only in a room that shares history: then this sender's secrets
    // are wrapped to whoever came to hold them (a member who joined).
    if (ring && room.state.shared.size > 0 && event.fields.action !== ACTION.send) await ring.again(room.id);
  }

  async function permitted(room, fields, bytes) {
    if (fields.action === ACTION.create) return CREATED.has(await kernel.create(bytes));
    const state = await stateBefore(room, fields.parents);
    if (fields.action === ACTION.change) return settingComposes(state, fields.sender, bytes, Boolean(room.direct));
    if (fields.action === ACTION.redact) {
      // The target is cited, so it is held: whether it is the sender's own is read from it.
      const own = hex(room.events.get(hex(fields.target)).fields.sender) === hex(fields.sender);
      return (await kernel.redaction(standing(state, fields.sender), await roomFor(state, ACTION.redact), own, bytes))
        && kernel.direct(fields.action, Boolean(room.direct));
    }
    const subject = fields.action < 2 ? fields.sender : fields.target;
    return (await kernel.compose(standing(state, fields.sender), standing(state, subject), await roomFor(state, fields.action), bytes))
      && kernel.direct(fields.action, Boolean(room.direct));
  }

  /** The one way an event enters a room, whether a peer sent it or this device wrote it. */
  async function admit(message) {
    const fresh = [];
    const answer = await admitOne(message, fresh);
    // What this event vouched for, and was waiting: admitted now, each bringing in what waited on it.
    let landed = false;
    for (const key of fresh) {
      const waiting = unvouched.get(key);
      if (!waiting) continue;
      unvouched.delete(key);
      if ((await admit(waiting)).admitted) landed = true;
    }
    // Held for a parent that has just landed: its own admission followed, so answer with what is true now.
    if (!landed || !answer.held) return answer;
    const now = await admitOne(message, []);
    return now.admitted ? { admitted: true, address: now.address } : now;
  }

  async function admitOne({ address: claimed, bytes, signature }, fresh) {
    const fields = decode(bytes);
    if (!fields) return { admitted: false, reason: "malformed" };
    const address = hash(bytes);
    const creates = fields.action === ACTION.create;
    const roomKey = hex(creates ? address : fields.room);
    const room = rooms.get(roomKey);
    if (room?.events.has(hex(address))) return { admitted: true, address, known: true };
    // A redaction waits for the event it redacts, as an event waits for its parents.
    const cited = citedBy(fields);
    const parentsKnown = creates ? cited.length === 0 : Boolean(room) && cited.every((a) => room.events.has(hex(a)));
    const signatureValid = await signer.verify(bytes, signature, fields.sender, fields.device);
    let deviceMaySign = await verdict(fields.sender, fields.device);
    const sound = hex(claimed) === hex(address) && signatureValid;
    if (sound && !deviceMaySign && signer.removedDevice?.(fields.sender, fields.device)) {
      if (vouched.has(hex(address))) deviceMaySign = true;
      else {
        // Nothing builds on it yet: kept aside, not admitted and not passed to the kernel as refused.
        unvouched.set(hex(address), { address: claimed, bytes, signature });
        if (unvouched.size > HELD_LIMIT) unvouched.delete(unvouched.keys().next().value);
        return { admitted: false, reason: "device", held: true };
      }
    }
    // An event that is its sender's, by a device that may sign or was vouched for, vouches for what it cites.
    if (sound && deviceMaySign) for (const a of cited) if (!vouched.has(hex(a))) { vouched.add(hex(a)); fresh.push(hex(a)); }
    const checks = {
      signatureValid,
      deviceMaySign,
      parentsKnown,
      permitted: parentsKnown && (await permitted(room, fields, bytes)),
    };
    const answer = await kernel.admit(claimed, address, checks);
    if (answer === "held") {
      orphans.set(hex(address), { address: claimed, bytes, signature });
      if (orphans.size > HELD_LIMIT) orphans.delete(orphans.keys().next().value);
      return { admitted: false, reason: "parents unknown", held: true };
    }
    if (answer !== "admitted") {
      orphans.delete(hex(address));
      // Named by the first check that failed: the host's own checks, then the kernel's rule.
      const reason = hex(claimed) !== hex(address) ? "tampered" : !checks.signatureValid ? "signature"
        : !checks.deviceMaySign ? "device" : "not allowed";
      return { admitted: false, reason, checks };
    }
    await store.put(bytes, address);
    await store.putEvent?.({ address, bytes, signature });
    const target = room ?? { id: address, events: new Map(), order: [], heads: new Set(), state: newState(), contents: new Map(), redacted: new Set(), marks: new Map(),
      direct: creates && !isZero(fields.target) ? [fields.sender, fields.target] : null };
    rooms.set(roomKey, target);
    // `Comms.Fold::depthOf`: one more than the deepest parent, 0 with none.
    const depth = fields.parents.reduce((most, a) => Math.max(most, target.events.get(hex(a)).depth + 1), 0);
    const event = { address, bytes, signature, fields, depth };
    target.events.set(hex(address), event);
    // A message's content, and a settings change's name, description or picture, may be fetched by members.
    // The space a room admits members of (setting 8) is a room's address in the same field, and names no content.
    const namesContent = (action, content) => (action === ACTION.send || (action === ACTION.change && keyOf(fields.target) <= SETTING.picture)) && !isZero(content);
    if (namesContent(fields.action, fields.content)) {
      const naming = target.contents.get(hex(fields.content)) ?? new Set();
      target.contents.set(hex(fields.content), naming.add(hex(address)));
    }
    // `Comms.Redact`: the set of redacted events only grows, whatever order redactions arrive in.
    if (fields.action === ACTION.redact) {
      target.redacted.add(hex(fields.target));
      const redacted = target.events.get(hex(fields.target));
      if (namesContent(redacted.fields.action, redacted.fields.content)) await withdraw(redacted.fields.content);
      // Its attachments too: each file a message names is withdrawn once only redacted messages name it.
      for (const [file, naming] of target.contents) if (naming.has(hex(fields.target))) await withdraw(unhexBytes(file));
    }
    for (const parent of fields.parents) target.heads.delete(hex(parent));
    target.heads.add(hex(address));
    await insert(target, event);
    orphans.delete(hex(address));
    for (const listener of listeners) listener({ room: target.id, address });
    const waiting = waitingReceipts.get(hex(target.id));
    if (waiting) for (const [reader, receipt] of [...waiting]) if (await takeReceipt(receipt, false)) waiting.delete(reader);
    for (const waiting of [...orphans.values()]) await admit(waiting);
    return { admitted: true, address };
  }

  /** Sign, store and announce, in the order the kernel gives. `onStep` hears each step as it ends. */
  async function publish(bytes, onStep) {
    const message = { address: hash(bytes), bytes, signature: null };
    let instruction = await kernel.sendStep(1, 0);
    while (instruction !== "nothing") {
      const phase = PHASE[instruction];
      if (instruction === "sign") message.signature = await signer.sign(bytes);
      if (instruction === "store") {
        const result = await serially(message);
        if (!result.admitted) throw new Refused(result.reason);
      }
      if (instruction === "announce") await transport.announce(message);
      onStep?.(instruction, message.address);
      instruction = await kernel.sendStep(phase, phase);
    }
    return message.address;
  }

  async function act(roomId, action, { target = ZERO, granted = 0, content = ZERO, onStep } = {}) {
    const room = rooms.get(hex(roomId));
    if (!room) throw new Refused("unknown room");
    const fields = { action, room: roomId, sender: identity, device, target, granted, content,
      parents: [...room.heads].map((key) => room.events.get(key).address) };
    const bytes = encode(fields);
    const subject = action < 2 ? identity : target;
    const settings = await roomFor(room.state, action);
    const allowed = await kernel.compose(standing(room.state, identity), standing(room.state, subject), settings, bytes);
    if (!allowed) {
      const why = await kernel.reason(action, standing(room.state, identity), standing(room.state, subject), settings, granted);
      throw new Refused(why === "permitted" ? "malformed" : why);
    }
    if (!(await kernel.direct(action, Boolean(room.direct)))) throw new Refused("direct");
    return publish(bytes, onStep);
  }

  /** Whether any room names this content only in redacted messages: then it is not kept or fetched. */
  const onlyRedacted = (content) => {
    let named = false;
    for (const room of rooms.values()) {
      const naming = room.contents.get(hex(content));
      if (!naming) continue;
      named = true;
      if ([...naming].some((event) => !room.redacted.has(event))) return false;
    }
    return named;
  };

  /** Deletes redacted content from the store, unless an unredacted message still names the same bytes. */
  async function withdraw(content) {
    if (!onlyRedacted(content)) return;
    read.delete(hex(content));
    await store.delete?.(content);
  }

  // Content read and judged once per address: its fields, or null when the kernel refuses it.
  // With a keyring, message content is sealed (decision 28): opened with the key its sender made, else
  // LOCKED until a wrap of that key arrives; unsealed content is refused, so no one can downgrade it.
  const read = new Map();
  async function contentAt(address, sender) {
    const key = hex(address);
    if (read.has(key)) return read.get(key);
    // The store only: a page draws from what this device holds; fetching is `content`'s.
    let bytes = onlyRedacted(address) ? null : await store.get(address);
    if (!bytes) return undefined; // not held yet: asked again next time
    if (ring) {
      const held = ring.holds(bytes);
      if (held === false) return LOCKED;
      bytes = held ? await ring.open(bytes, sender) : null;
      if (!bytes) { read.set(key, null); return null; }
    }
    // `newer`: a newer version or kind (`Comms.Content::newer`), shown as a message this engine cannot read.
    const answer = await kernel.content(bytes);
    const fields = answer === "refused" ? null : answer === "newer" ? { unknown: true, version: bytes[0], kind: bytes[1] } : decodeContent(bytes);
    read.set(key, fields);
    return fields;
  }

  /** The redaction this identity would send now, and whether the kernel admits it (`Comms.Redact::composes`). */
  async function redaction(roomId, address) {
    const room = rooms.get(hex(roomId));
    if (!room) throw new Refused("unknown room");
    const target = room.events.get(hex(address));
    if (!target) throw new Refused("unknown event");
    const parents = [...room.heads].map((key) => room.events.get(key).address);
    const bytes = encode({ action: ACTION.redact, room: roomId, sender: identity, device, target: target.address, parents });
    const me = standing(room.state, identity);
    const own = hex(target.fields.sender) === hex(identity);
    return { room, bytes, me, allowed: await kernel.redaction(me, await roomFor(room.state, ACTION.redact), own, bytes) };
  }

  /** The change of setting this identity would send now, and whether the kernel admits it. */
  async function settingChange(roomId, setting, value, keep = false) {
    const room = rooms.get(hex(roomId));
    if (!room) throw new Refused("unknown room");
    let key;
    let granted = 0;
    let content = ZERO;
    if (setting in SETTING && SETTING[setting] <= SETTING.picture) {
      key = SETTING[setting];
      // Asking (`mayChangeSetting`) only names the bytes; changing stores them.
      if (value !== null) content = keep ? await store.put(value) : hash(value);
    } else if (setting === "open" || setting === "history" || setting === "space") {
      key = SETTING[setting];
      granted = value ? 1 : 0;
    } else if (setting === "asking") {
      // The third value of who may join: nobody joins without an invitation, and anyone holding the link may ask for one.
      key = SETTING.open;
      granted = value ? 2 : 0;
    } else if (setting === "joinFrom") {
      // A room's address, not content: nothing is stored, and null clears it.
      key = SETTING.joinFrom;
      if (value !== null && !(value instanceof Uint8Array && value.length === 32)) throw new Refused("malformed");
      content = value ?? ZERO;
    } else if (setting.startsWith("power.") && setting.slice(6) in POWER_KEYS) {
      key = POWER_KEYS[setting.slice(6)];
      granted = value;
    } else {
      throw new Refused("unknown setting");
    }
    if (!Number.isInteger(granted) || granted < 0) throw new Refused("malformed");
    const parents = [...room.heads].map((k) => room.events.get(k).address);
    const bytes = encode({ action: ACTION.change, room: roomId, sender: identity, device, target: keyTarget(key), granted, content, parents });
    return { room, bytes, allowed: await settingComposes(room.state, identity, bytes, Boolean(room.direct)) };
  }

  /** Every ancestor of an event (addresses, hex), cached per room until the next event lands. */
  function ancestorsOf(room, address) {
    room.ancestry ??= new Map();
    const key = hex(address);
    if (room.ancestry.has(key)) return room.ancestry.get(key);
    const seen = new Set();
    const walk = [...room.events.get(key).fields.parents.map(hex)];
    while (walk.length) {
      const next = walk.pop();
      if (seen.has(next)) continue;
      seen.add(next);
      walk.push(...room.events.get(next).fields.parents.map(hex));
    }
    room.ancestry.set(key, seen);
    return seen;
  }

  /**
   * Soft-fail: an event of a member a permitted ban removed, neither an ancestor of that ban (seen by the
   * one who banned) nor a descendant of it (after an unban), was written as the ban was. It is held, so
   * every peer folds the same events, and hidden. Every peer holding the same events hides the same ones.
   */
  function softFailed(room, event) {
    const bans = room.state.bans.filter((b) => b.target === hex(event.fields.sender));
    return bans.some((ban) => !ancestorsOf(room, ban.address).has(hex(event.address))
      && !ancestorsOf(room, event.address).has(hex(ban.address)));
  }

  const placeOf = (room, address) => room.order.findIndex((e) => hex(e.address) === hex(address));

  /**
   * Keeps a receipt if it is signed by a device of a reader the room lists as invited or joined, for an
   * event the room holds, and moves that reader's marker forward. One for an event not held yet waits.
   */
  async function takeReceipt(receipt, keepWaiting = true) {
    const { room: roomId, identity: reader, device: signedBy, address, signature } = receipt;
    const room = rooms.get(hex(roomId));
    if (!room || !signature) return false;
    if (!room.events.has(hex(address))) {
      if (keepWaiting) {
        const waiting = waitingReceipts.get(hex(roomId)) ?? new Map();
        waitingReceipts.set(hex(roomId), waiting.set(hex(reader), receipt));
      }
      return false;
    }
    if (![1, 2].includes(standing(room.state, reader).status)) return false;
    const signed = (await signer.verify(receiptBytes(roomId, reader, address), signature, reader, signedBy))
      && (await verdict(reader, signedBy));
    if (!signed) return false;
    const current = room.marks.get(hex(reader));
    if (current && placeOf(room, current.address) >= placeOf(room, address)) return false;
    room.marks.set(hex(reader), { identity: reader, device: signedBy, address, signature });
    for (const listener of receiptListeners) listener({ room: room.id, identity: hex(reader), address });
    return true;
  }

  const api = {
    Refused,
    /** Creates a room and returns its address. With `target` the room is direct and the target invited. */
    async createRoom({ target = ZERO, onStep } = {}) {
      // A group room's creating event carries a random salt in its content field (no rule reads it), so
      // each room has its own address. A direct room has none: a second one with the same person is the first.
      const salt = isZero(target) ? crypto.getRandomValues(new Uint8Array(32)) : undefined;
      const bytes = encode({ action: ACTION.create, sender: identity, device, target, content: salt });
      if (!CREATED.has(await kernel.create(bytes))) throw new Refused("malformed");
      return publish(bytes, onStep);
    },
    /**
     * Creates a space: a room marked as one (setting 7), which shares its history so that a member who
     * joins later reads the rooms listed before, and in which only power 50 sends, so admins keep the list
     * and members read it. Four events; each can also be sent by hand with `createRoom` and `changeSetting`.
     */
    async createSpace(options = {}) {
      const room = await this.createRoom(options);
      await this.changeSetting(room, "history", true, options);
      await this.changeSetting(room, "space", true, options);
      await this.changeSetting(room, "power.send", 50, options);
      return room;
    },
    createDirect(target, options = {}) {
      if (isZero(target)) throw new Refused("a direct room names a target");
      return this.createRoom({ ...options, target });
    },
    join: (room, options) => act(room, ACTION.join, options),
    leave: (room, options) => act(room, ACTION.leave, options),
    invite: (room, target, options) => act(room, ACTION.invite, { ...options, target }),
    kick: (room, target, options) => act(room, ACTION.kick, { ...options, target }),
    ban: (room, target, options) => act(room, ACTION.ban, { ...options, target }),
    unban: (room, target, options) => act(room, ACTION.unban, { ...options, target }),
    setPower: (room, target, granted, options) => act(room, ACTION.setPower, { ...options, target, granted }),
    /**
     * Redacts an event of the room: the event stays, its content is no longer shown or served. Your own
     * with the power to send; another member's only with the room's redaction power (`Comms.Redact`).
     */
    async redact(roomId, address, { onStep } = {}) {
      const { room, bytes, allowed, me } = await redaction(roomId, address);
      if (!allowed) {
        // `Comms.Redact::allowed` asks what sending asks, and the redaction power for another's event:
        // so the send rule's refusal names the cause, and when it permits, the power is what is missing.
        const why = await kernel.reason(ACTION.send, me, me, await roomFor(room.state, ACTION.send), 0);
        throw new Refused(why === "permitted" ? "not allowed" : why);
      }
      return publish(bytes, onStep);
    },
    /** Whether `redact` would be accepted now: the kernel's answer on the redaction this identity would send. */
    async mayRedact(roomId, address) {
      return (await redaction(roomId, address)).allowed;
    },
    /**
     * A room's settings now: `name`, `description` and `picture` (content addresses, or null), `open`
     * (anyone with the room's address may join) and `power` (the power each action needs, and `settings`,
     * the power to change settings). A setting never changed holds the kernel's default.
     */
    /**
     * What a non-member holding the room's link may see (decision 23): the name's bytes, the picture's
     * address, the number of joined members and whether the room is open. From this device's store only.
     */
    /** Whether the room is open now; never changed, it is not (`aRoomIsInvitedOnlyByDefault`). */
    isOpen(roomId) {
      return rooms.get(hex(roomId))?.state.settings.get(SETTING.open)?.value === 1;
    },
    async preview(roomId) {
      const room = rooms.get(hex(roomId));
      if (!room) return null;
      const settings = await api.state(roomId);
      const name = settings.name && !onlyRedacted(settings.name) ? await store.get(settings.name) : null;
      const members = [...room.state.values()].filter((m) => m.status === 2).length;
      return { name, picture: settings.picture, members, open: settings.open, asking: settings.asking, space: settings.space };
    },
    async state(roomId) {
      const room = rooms.get(hex(roomId));
      if (!room) throw new Refused("unknown room");
      const content = (key) => {
        const held = room.state.settings.get(key)?.content;
        return held && !isZero(held) ? held : null;
      };
      const power = {};
      for (const [name, key] of Object.entries(POWER_KEYS)) power[name] = await valueOf(room.state, key);
      return { name: content(SETTING.name), description: content(SETTING.description), picture: content(SETTING.picture),
        open: (await valueOf(room.state, SETTING.open)) === 1, asking: (await valueOf(room.state, SETTING.open)) === 2,
        history: (await valueOf(room.state, SETTING.history)) === 1,
        space: (await valueOf(room.state, SETTING.space)) === 1, joinFrom: content(SETTING.joinFrom),
        power, direct: Boolean(room.direct) };
    },
    /**
     * Changes one setting by event. `setting` is `name`, `description` or `picture` with content bytes
     * (stored, the event carries their address) or null to clear; `open` with a boolean; or `power.<x>`
     * for x in invite, kick, ban, unban, send, setPower, redact, settings, with a number.
     */
    async changeSetting(roomId, setting, value, { onStep } = {}) {
      const { room, bytes, allowed } = await settingChange(roomId, setting, value, true);
      if (!allowed) {
        // The send rule names banned and not joined; below the room's settings power is needs power;
        // anything else the change rule refuses is not allowed. Naming the reason is host code, not modelled.
        const me = standing(room.state, identity);
        const why = await kernel.reason(ACTION.send, me, me, await roomFor(room.state, ACTION.send), 0);
        const below = me.power < (await valueOf(room.state, SETTING.settings));
        throw new Refused(why === "permitted" || why === "needs power" ? (below ? "needs power" : "not allowed") : why);
      }
      return publish(bytes, onStep);
    },
    /** Whether `changeSetting` would be accepted now: the kernel's answer on the change this identity would send. */
    async mayChangeSetting(roomId, setting, value) {
      return (await settingChange(roomId, setting, value)).allowed;
    },
    /**
     * Whether this device may forward for a member of the room who has no direct path to the holder:
     * the kernel's answer (`Comms.Reach::mayForward`) on this identity's standing, the consent given and
     * the path. A device of this identity is its own member, so it is never forwarding for someone else's.
     */
    async mayForward(roomId, { consented = false, directPath = false } = {}) {
      const room = rooms.get(hex(roomId));
      if (!room) return false;
      return kernel.forward(standing(room.state, identity).status, false, consented, directPath);
    },
    /**
     * Marks the room read up to an event (`address`): signed, kept on this device, and sent to the room's
     * members unless receipts are off. A marker only moves forward in the fold order.
     */
    async markRead(roomId, address) {
      const room = rooms.get(hex(roomId));
      if (!room) throw new Refused("unknown room");
      if (!room.events.has(hex(address))) throw new Refused("unknown event");
      const current = room.marks.get(hex(identity));
      if (current && placeOf(room, current.address) >= placeOf(room, address)) return false;
      const event = room.events.get(hex(address));
      const signature = await signer.sign(receiptBytes(room.id, identity, event.address));
      const receipt = { room: room.id, identity, device, address: event.address, signature };
      room.marks.set(hex(identity), receipt);
      await store.putMark?.({ room: room.id, address: event.address, signature });
      for (const listener of receiptListeners) listener({ room: room.id, identity: hex(identity), address: event.address });
      if (sendingReceipts) await transport.receipt?.(receipt);
      return true;
    },
    /** The members (hex) whose marker is at or past an event, this identity left out: who has read it. */
    readers(roomId, address) {
      const room = rooms.get(hex(roomId));
      if (!room) throw new Refused("unknown room");
      const at = placeOf(room, address);
      if (at < 0) throw new Refused("unknown event");
      return [...room.marks.values()]
        .filter((m) => hex(m.identity) !== hex(identity) && placeOf(room, m.address) >= at)
        .map((m) => hex(m.identity));
    },
    /**
     * Messages from others after this identity's marker, over the whole room: `count`, and `mentions`,
     * those that mention it or everyone. Read from the store only; `missing` counts content not held yet.
     * `threads` gives, for each thread with unread messages, how many of `count` are in it, by the hex of
     * its first message. There is one marker per room (decision 22), so reading the room to its end
     * reads its threads too: a thread cannot stay unread behind a room that was read.
     */
    async unread(roomId) {
      const room = rooms.get(hex(roomId));
      if (!room) throw new Refused("unknown room");
      const mark = room.marks.get(hex(identity));
      const from = mark ? placeOf(room, mark.address) + 1 : 0;
      let count = 0;
      let mentions = 0;
      let missing = 0;
      const threads = {};
      for (const event of room.order.slice(from)) {
        if (event.fields.action !== ACTION.send || room.redacted.has(hex(event.address)) || softFailed(room, event)) continue;
        if (hex(event.fields.sender) === hex(identity)) continue;
        const content = await contentAt(event.fields.content, event.fields.sender);
        if (content === undefined || content === LOCKED) { missing += 1; continue; }
        if (!content || !(content.unknown || ROWS.includes(content.kind))) continue;
        // A location or a poll `messages` leaves out, its text not being one, is not counted either.
        if (content.kind === KIND.location && !readGeo(content.text)) continue;
        if ((content.kind === KIND.poll || content.kind === KIND.pollMany) && !readPoll(content.text)) continue;
        count += 1;
        if (content.kind === KIND.thread) threads[hex(content.relates)] = (threads[hex(content.relates)] ?? 0) + 1;
        // A contact card's one mention is the person it shares, not a notice to them.
        if (content.kind === KIND.contact) continue;
        if (content.everyone || content.mentions?.some((m) => hex(m) === hex(identity))) mentions += 1;
      }
      return { count, mentions, missing, threads };
    },
    /** Every marker this device holds for a room, as they travel: what the transport offers a peer. */
    receipts(roomId) {
      return [...(rooms.get(hex(roomId))?.marks.values() ?? [])].map((m) => ({ room: rooms.get(hex(roomId)).id, ...m }));
    },
    /** What a peer's receipt reaches: true when it moved a marker forward (then it is worth relaying). */
    receiveReceipt: (receipt) => takeReceipt(receipt),
    /** Sends this identity's receipts (true, the default) or keeps them on this device (false). */
    sendReceipts(on) { sendingReceipts = Boolean(on); },
    /** Hears `{ room, identity, address }` (identity hex) each time a marker moves forward. */
    onReceipt(listener) { receiptListeners.add(listener); return () => receiptListeners.delete(listener); },
    /** Sends content. The content is stored by address; the event carries only the address. */
    async send(room, contentBytes, options) {
      if (["refused", "newer"].includes(await kernel.content(contentBytes))) throw new Refused("content");
      const held = rooms.get(hex(room));
      if (ring && !held) throw new Refused("unknown room");
      // Sealed in the epoch this device sees now, before it is addressed (decision 28).
      const content = await store.put(ring ? await ring.seal(room, held.state.epoch, contentBytes) : contentBytes);
      const plain = decodeContent(contentBytes);
      const address = await act(room, ACTION.send, { ...options, content });
      const sent = rooms.get(hex(room))?.events.get(hex(address));
      if (sent) namesFiles(rooms.get(hex(room)), sent, plain);
      return address;
    },
    /**
     * Seals a file for a room and keeps it (decision 33): the attachment to put in a message's content,
     * `{ address, size, kind, width, height, duration, thumbnail }`. `thumbnail`, if given, is a small
     * image's bytes, sealed the same way. The file is fetched by members only once a message names it.
     */
    async attach(roomId, data, { kind = 3, name = "", type, width = 0, height = 0, duration = 0, thumbnail = null } = {}) {
      if (!(data instanceof Uint8Array) || data.length < 1 || data.length > ATTACHMENT_BYTES_MAX) throw new Refused("file size");
      const room = rooms.get(hex(roomId));
      if (!room) throw new Refused("unknown room");
      const sealOne = async (bytes, meta) => {
        const plain = fileBytes(bytes, meta);
        return store.put(ring ? await ring.seal(roomId, room.state.epoch, plain) : plain);
      };
      const address = await sealOne(data, { name, type });
      const thumb = thumbnail ? await sealOne(thumbnail, { name: "", type: "image/jpeg" }) : null;
      return { address, size: data.length, kind, width, height, duration, thumbnail: thumb };
    },
    /**
     * A file a message names, opened with its sender's key: `{ name, type, bytes }`, or null when no store
     * or peer gives it, it does not open, or `signal` cancels. `onProgress(received, total)` hears its transfer.
     */
    async file(address, sender, { onProgress, signal } = {}) {
      let bytes = await store.get(address);
      if (!bytes) {
        bytes = await transport.fetch(address, { onProgress, signal });
        if (!bytes || signal?.aborted) return null;
        await store.put(bytes, address);
      }
      return readFile(ring ? await ring.open(bytes, sender) : bytes);
    },
    /** What a peer's announce reaches. */
    receive: serially,
    /** Rebuilds every room from the events the store kept, admitting each again. Returns the number of rooms. */
    async restore() {
      // Parents first, so each event is checked once: a store returns events by address, and an event
      // admitted before its parent is held and checked again with every later admission.
      const kept = (await store.events?.()) ?? [];
      // What this device kept, it keeps: an event it admitted before its device was removed is not judged again by that removal.
      for (const m of kept) vouched.add(hex(m.address));
      const byAddress = new Map(kept.map((m) => [hex(m.address), m]));
      const done = new Set();
      for (const start of kept) {
        const stack = [[start, false]];
        while (stack.length) {
          const [message, ready] = stack.pop();
          const key = hex(message.address);
          if (done.has(key)) continue;
          if (ready) { done.add(key); await serially(message); continue; }
          stack.push([message, true]);
          const fields = decode(message.bytes);
          for (const cited of fields ? citedBy(fields) : []) {
            const parent = byAddress.get(hex(cited));
            if (parent && !done.has(hex(cited))) stack.push([parent, false]);
          }
        }
      }
      // This device's own markers come back from the store; others' come back from peers on connect.
      for (const mark of (await store.marks?.()) ?? []) {
        await takeReceipt({ room: mark.room, identity, device, address: mark.address, signature: mark.signature });
      }
      return rooms.size;
    },
    /** True when the browser cleared the store this engine was opened on. */
    evicted: Boolean(store.evicted),
    /** The content behind an address: from the store, else fetched and checked against the address. */
    async content(address) {
      if (onlyRedacted(address)) return null;
      const held = await store.get(address);
      if (held) return held;
      const fetched = await transport.fetch(address);
      if (!fetched) return null;
      await store.put(fetched, address);
      return fetched;
    },
    rooms: () => [...rooms.values()].map((room) => room.id),
    /** Whether an admitted message of the room names this content address: what a peer may fetch. */
    carries(roomId, address) {
      const room = rooms.get(hex(roomId));
      return [...(room?.contents.get(hex(address)) ?? [])].some((event) => !room.redacted.has(event));
    },
    /**
     * This identity's events no peer holds yet, oldest first: `{ room, address }`. Empty when the
     * transport cannot say (it has no `delivered`). The sync on connect delivers them; `retry` asks again.
     */
    outbox() {
      if (!transport.delivered) return [];
      return [...rooms.values()].flatMap((room) => room.order
        .filter((e) => hex(e.fields.sender) === hex(identity) && !transport.delivered(e.address))
        .map((e) => ({ room: room.id, address: e.address })));
    },
    /** Announces one of this engine's events again. */
    async retry(address) {
      for (const room of rooms.values()) {
        const event = room.events.get(hex(address));
        if (event) return transport.announce({ address: event.address, bytes: event.bytes, signature: event.signature });
      }
      throw new Refused("unknown event");
    },
    /**
     * What this identity may do in a room, toward `target` (itself when absent), as the kernel offers it.
     * `setPower` is answered for granting `granted` (0 when absent): ask once per level the page offers.
     * Room settings are the same for every room until they become events; then this reads the room's.
     */
    async offered(roomId, target = identity, { granted = 0 } = {}) {
      const room = rooms.get(hex(roomId));
      if (!room) return [];
      const names = Object.keys(ACTION);
      const me = standing(room.state, identity);
      const them = standing(room.state, target);
      // `Comms.Queue::offered` takes one required power for every action; each action has its own
      // (`Comms.Settings`), so the queue is asked once per distinct power and each action read from its own.
      const actions = [];
      const asked = new Map();
      for (let action = ACTION.join; action <= ACTION.setPower; action += 1) {
        const settings = await roomFor(room.state, action);
        const key = `${settings.required}:${settings.open}`;
        if (!asked.has(key)) asked.set(key, await kernel.queue(me, them, settings, Boolean(room.direct), granted));
        if (asked.get(key).includes(action)) actions.push(action);
      }
      return actions.map((action) => names[action]);
    },
    /** The direct room this identity shares with `target`, or null, so one is reused, not duplicated. */
    findDirect(target) {
      const pair = [hex(identity), hex(target)].sort().join();
      const found = [...rooms.values()].find((room) => room.direct && room.direct.map(hex).sort().join() === pair);
      return found?.id ?? null;
    },
    /** The keyring, or null: the transport passes its records and wraps on. */
    keys: ring,
    /** The profile book (host/profiles.mjs), or null: names and pictures, passed on by the transport. */
    profiles,
    /** The note book (host/notes.mjs), or null: asks to join and reports, passed on by the transport. */
    notes: book,
    holders,
    /** Whether a room's messages are sealed here, and the epoch this device sees: a page says so only when true. */
    encryption(roomId) {
      const room = rooms.get(hex(roomId));
      return room ? { sealed: Boolean(ring), epoch: room.state.epoch } : null;
    },
    members(roomId) {
      const room = rooms.get(hex(roomId));
      return room ? [...room.state].map(([member, { status, power }]) => ({ member, status, power })) : [];
    },
    /** One admitted event of a room as it travels, or null. */
    eventOf(roomId, address) {
      const event = rooms.get(hex(roomId))?.events.get(hex(address));
      return event ? { address: event.address, bytes: event.bytes, signature: event.signature } : null;
    },
    /** Every admitted event of a room as it travels (address, bytes, signature), in the fold order. */
    eventsOf(roomId) {
      const room = rooms.get(hex(roomId));
      return room ? room.order.map(({ address, bytes, signature }) => ({ address, bytes, signature })) : [];
    },
    /** This engine's identity and device. */
    identity,
    device,
    /**
     * A window of a room's events in the fold order (depth, then address: `Comms.Fold`), oldest first:
     * at most `limit` events just before the event `before`, or the newest when `before` is absent.
     * `hasMore` is true when earlier events exist. Taking the slice is host code, not a model rule.
     */
    timeline(roomId, { before, limit = TIMELINE_LIMIT } = {}) {
      if (!Number.isInteger(limit) || limit < 1 || limit > TIMELINE_MAX) throw new Refused("limit");
      const room = rooms.get(hex(roomId));
      if (!room) throw new Refused("unknown room");
      let end = room.order.length;
      if (before !== undefined) {
        const anchor = room.events.get(hex(before));
        if (!anchor) throw new Refused("unknown event");
        end = room.order.indexOf(anchor);
      }
      const start = Math.max(0, end - limit);
      const events = room.order.slice(start, end)
        .map((e) => ({ address: e.address, depth: e.depth, ...e.fields, redacted: room.redacted.has(hex(e.address)), softFailed: softFailed(room, e) }));
      return { events, hasMore: start > 0 };
    },
    /**
     * A window of a room's messages as a page shows them, newest last, with edits and reactions applied.
     * Rules here are host code, not model rules: an edit counts only from the message's sender and the
     * last in the fold order wins; a member has one reaction, their newest (decided 2026-11-22); a redacted message, edit
     * or reaction is left out, as is content the kernel refuses. `missing` counts events whose content
     * no store or peer could give, so they could not be placed. Throws as `timeline` does.
     * A row is a message, an emote, a contact card, a location or a poll, and each says which (`kind`). A thread
     * message is a row of its thread only: `thread` names a thread's first message and lists that thread;
     * without it the room's other rows are listed, each with the number of `replies` in its thread.
     */
    async messages(roomId, { before, limit = TIMELINE_LIMIT, thread } = {}) {
      if (!Number.isInteger(limit) || limit < 1 || limit > TIMELINE_MAX) throw new Refused("limit");
      const room = rooms.get(hex(roomId));
      if (!room) throw new Refused("unknown room");
      if (thread !== undefined && !room.events.has(hex(thread))) throw new Refused("unknown event");
      const inThread = (row) => (thread === undefined ? !row.thread : Boolean(row.thread) && hex(row.thread) === hex(thread));
      const sends = room.order.filter((e) => e.fields.action === ACTION.send && !room.redacted.has(hex(e.address)) && !softFailed(room, e));
      const contents = await Promise.all(sends.map((e) => contentAt(e.fields.content, e.fields.sender)));
      let locked = 0;
      const shown = [];
      const byAddress = new Map();
      const reacted = new Map(); // message -> member -> { key, events }
      const voted = new Map(); // poll -> member -> { choices, events }
      let missing = 0;
      sends.forEach((event, i) => {
        let content = contents[i];
        // Held, but sealed under a key that has not reached this device: a row in its place, so a page can
        // say "waiting for this message" where it belongs. Its text and time are sealed too.
        if (content === LOCKED) {
          // Which thread a locked row belongs to is sealed too: it is listed with the room's rows.
          if (thread === undefined) {
            locked += 1;
            shown.push({ address: event.address, sender: event.fields.sender, locked: true });
          }
          return;
        }
        if (content === undefined) missing += 1;
        if (content?.unknown) {
          const message = { address: event.address, sender: event.fields.sender, unknown: true, version: content.version, kind: content.kind };
          if (thread === undefined) shown.push(message); // not in byAddress: what an unknown kind relates to is unknown too
          return;
        }
        if (!content || !ROWS.includes(content.kind)) return;
        // A location whose text is not a position is left out, as content the kernel refuses is (host code).
        const location = content.kind === KIND.location ? readGeo(content.text) : null;
        if (content.kind === KIND.location && !location) return;
        // A poll whose text is not a question and 2 to 12 options is left out the same way.
        const asked = content.kind === KIND.poll || content.kind === KIND.pollMany ? readPoll(content.text) : null;
        if ((content.kind === KIND.poll || content.kind === KIND.pollMany) && !asked) return;
        namesFiles(room, event, content);
        const threaded = content.kind === KIND.thread;
        const message = { address: event.address, sender: event.fields.sender, sent: Number(content.sent), attachments: content.attachments ?? [],
          kind: content.kind, text: content.text, mentions: content.mentions, everyone: content.everyone, forwarded: content.forwarded,
          replyTo: threaded ? null : content.relates, thread: threaded ? content.relates : null, replies: 0, lastReply: null,
          contact: content.kind === KIND.contact ? content.mentions[0] : null, location,
          poll: asked && { question: asked.question, options: asked.options, many: content.kind === KIND.pollMany,
            votes: asked.options.map(() => []), ended: null, mine: [], mineEvents: [] },
          edited: null, reactions: {}, mine: {} };
        if (inThread(message)) shown.push(message);
        byAddress.set(hex(event.address), message);
      });
      sends.forEach((event, i) => {
        const content = contents[i];
        const message = content?.relates && byAddress.get(hex(content.relates));
        if (!message) return;
        if (content.kind === KIND.thread && byAddress.has(hex(event.address))) {
          message.replies += 1;
          message.lastReply = event.address;
        }
        // Only text a person typed is edited: a contact card and a location are sent again instead.
        if (content.kind === KIND.edit && hex(event.fields.sender) === hex(message.sender) && EDITABLE.includes(message.kind)) {
          Object.assign(message, { text: content.text, mentions: content.mentions, everyone: content.everyone, edited: event.address });
        }
        // A poll ends with the first end its own sender wrote; a vote after it in the fold order does not count.
        if (content.kind === KIND.pollEnd && message.poll && !message.poll.ended && hex(event.fields.sender) === hex(message.sender)) {
          message.poll.ended = event.address;
        }
        if (content.kind === KIND.vote && message.poll && !message.poll.ended) {
          const choices = readVote(content.key, message.poll.options.length, message.poll.many);
          if (choices) {
            const by = voted.get(message) ?? voted.set(message, new Map()).get(message);
            const sender = hex(event.fields.sender);
            by.set(sender, { choices, events: [...(by.get(sender)?.events ?? []), event.address] });
          }
        }
        if (content.kind === KIND.reaction) {
          const by = reacted.get(message) ?? reacted.set(message, new Map()).get(message);
          const sender = hex(event.fields.sender);
          by.set(sender, { key: content.key, events: [...(by.get(sender)?.events ?? []), event.address] });
        }
      });
      // One reaction per member: the newest in the fold order. `mine` lists every one of this identity's
      // reaction events on the message under that key, so taking it back redacts them all and none returns.
      for (const [message, by] of reacted) {
        for (const [member, { key, events }] of by) {
          (message.reactions[key] ??= []).push(member);
          if (member === hex(identity)) message.mine[key] = events;
        }
      }
      // One vote per member: the newest that counts, in the fold order. `mineEvents` lists every vote event
      // of this identity that counted on the poll, so taking a vote back redacts them all and none returns.
      for (const [message, by] of voted) {
        for (const [member, { choices, events }] of by) {
          for (const choice of choices) message.poll.votes[choice - 1].push(member);
          if (member === hex(identity)) Object.assign(message.poll, { mine: choices, mineEvents: events });
        }
      }
      let end = shown.length;
      if (before !== undefined) {
        end = shown.findIndex((m) => hex(m.address) === hex(before));
        if (end < 0) throw new Refused("unknown event");
      }
      const start = Math.max(0, end - limit);
      return { messages: shown.slice(start, end), hasMore: start > 0, missing, locked };
    },
    /**
     * Lets a member of the space a room names in (setting 8, decision 36): invites `asker` when the room
     * names a space, this device holds that space and is joined in it, the asker is joined in it, the
     * asker was never a member of the room, and the kernel would admit this identity's invitation. Someone
     * who left or was removed is not let back in this way: an invitation by hand is needed. Answers
     * whether it invited. The invitation is an ordinary event, signed in this person's name, and it is
     * what the kernel judges: no rule of one room reads another's events.
     */
    async admitFromSpace(roomId, asker) {
      const room = rooms.get(hex(roomId));
      const named = room?.state.settings.get(SETTING.joinFrom)?.content;
      const space = named && !isZero(named) ? rooms.get(hex(named)) : null;
      if (!space) return false;
      const joined = (who) => standing(space.state, who).status === STATUS_JOINED;
      if (!joined(identity) || !joined(asker) || standing(room.state, asker).status !== 0) return false;
      if (!(await this.offered(roomId, asker)).includes("invite")) return false;
      await this.invite(roomId, asker);
      return true;
    },
    /**
     * The rooms a space lists, in the order they were listed: `{ room, by, entry }`, the room's address,
     * who listed it and the listing's own event. Listing and unlisting are content (kinds 14 and 15), so
     * whoever may send in the space keeps its list, and for each room the last of the two in the fold order
     * decides; a redacted one counts for nothing. A space does not list itself. Whether an address is a
     * room at all is not checked here: a page learns it from the room's preview. Read from this device's
     * store only. Host code, not a model rule. Throws `unknown room`.
     */
    async children(roomId) {
      const room = rooms.get(hex(roomId));
      if (!room) throw new Refused("unknown room");
      const sends = room.order.filter((e) => e.fields.action === ACTION.send && !room.redacted.has(hex(e.address)) && !softFailed(room, e));
      const contents = await Promise.all(sends.map((e) => contentAt(e.fields.content, e.fields.sender)));
      const listed = new Map(); // room -> its deciding listing; a Map keeps the order of listing
      sends.forEach((event, i) => {
        const content = contents[i];
        if (!content || content === LOCKED || content.unknown) return;
        if (content.kind !== KIND.lists && content.kind !== KIND.unlists) return;
        listed.delete(hex(content.relates));
        if (content.kind === KIND.lists && hex(content.relates) !== hex(room.id)) {
          listed.set(hex(content.relates), { room: content.relates, by: event.fields.sender, entry: event.address });
        }
      });
      return [...listed.values()];
    },
    /**
     * The room's pinned messages, in the order they were pinned: `{ message, by, pin }`, the message's
     * address, who pinned it and the pin's own event. A pin and an unpin are content (kinds 8 and 9), so
     * whoever may send may pin, and for each message the last pin or unpin in the fold order decides: two
     * members who pin different messages at once both stand. A redacted pin or unpin counts for nothing,
     * and a redacted message is not listed. Read from this device's store only. Host code, not a model
     * rule. Throws `unknown room`.
     */
    async pinned(roomId) {
      const room = rooms.get(hex(roomId));
      if (!room) throw new Refused("unknown room");
      const shown = (e) => e?.fields.action === ACTION.send && !room.redacted.has(hex(e.address)) && !softFailed(room, e);
      const read = async (e) => {
        const content = await contentAt(e.fields.content, e.fields.sender);
        return content && content !== LOCKED && !content.unknown ? content : null;
      };
      const sends = room.order.filter(shown);
      const contents = await Promise.all(sends.map(read));
      const pins = new Map(); // message -> its deciding pin; a Map keeps the order of pinning
      sends.forEach((event, i) => {
        const content = contents[i];
        if (content?.kind !== KIND.pin && content?.kind !== KIND.unpin) return;
        pins.delete(hex(content.relates));
        if (content.kind === KIND.pin) pins.set(hex(content.relates), { message: content.relates, by: event.fields.sender, pin: event.address });
      });
      const rows = await Promise.all([...pins.values()].map(async (pin) => {
        const target = room.events.get(hex(pin.message));
        return shown(target) && ROWS.includes((await read(target))?.kind) ? pin : null;
      }));
      return rows.filter(Boolean);
    },
    /**
     * A message's versions, oldest first: as sent, then each edit by its sender in the fold order. The
     * last is the one `messages` shows. A redacted edit is left out, as is one whose content this
     * device does not hold or cannot open yet. Host code, not a model rule. Throws `unknown room`, or
     * `unknown event` when the address is not a message, an emote or a thread message that is shown.
     */
    async versions(roomId, address) {
      const room = rooms.get(hex(roomId));
      if (!room) throw new Refused("unknown room");
      const shown = (e) => e.fields.action === ACTION.send && !room.redacted.has(hex(e.address)) && !softFailed(room, e);
      const read = async (e) => {
        const content = await contentAt(e.fields.content, e.fields.sender);
        return content && content !== LOCKED && !content.unknown ? content : null;
      };
      const origin = room.events.get(hex(address));
      const first = origin && shown(origin) ? await read(origin) : null;
      if (!EDITABLE.includes(first?.kind)) throw new Refused("unknown event"); // a message, an emote or a thread message
      const version = (e, c) => ({ address: e.address, sent: Number(c.sent), text: c.text, mentions: c.mentions, everyone: c.everyone });
      const own = room.order.filter((e) => e !== origin && shown(e) && hex(e.fields.sender) === hex(origin.fields.sender));
      const contents = await Promise.all(own.map(read));
      const edits = own.flatMap((e, i) => {
        const c = contents[i];
        return c?.kind === KIND.edit && c.relates && hex(c.relates) === hex(address) ? [version(e, c)] : [];
      });
      return [version(origin, first), ...edits];
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
  // A transport that needs the engine (to hand on what it receives, and to know who may see a room) binds here.
  transport.bind?.(api);
  return api;
}
