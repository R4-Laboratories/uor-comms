// Prism ID as the engine's signer and device verdict (docs/DESIGN.md decisions 24 to 26).
//
// Who signs. The page runs the Prism frame, which holds this origin's device of the person's Prism id
// and a session key that device delegated to this app (identity/PROTOCOL.md, "The session"). An event
// is signed with `frame.sign`: its sender is the Prism id, its device the Prism device that made the
// session. The signature is the session key's 64-byte ECDSA signature followed by the 32-byte address
// of the session (BLAKE3 of its JSON text), so a session travels once and every event names it.
//
// Who checks. A session is self-certifying: `verifySession` checks it against the id's own log, as of
// its signing, so any peer may pass on anyone's session and none is trusted for it. An event verifies
// when its session checks out, names the event's sender and device, and its key signed the bytes.
// Removal (decision 25): `verdict` also asks whether the id's merged log, which the frame hears on the
// relay, still lists the device; once a removal is heard, that device's events are refused from then on.
import { hex } from "./event.mjs";

const encoder = new TextEncoder();
const SIGNATURE = 64;
const HEAR_EVERY = 5 * 60_000; // a device's standing is asked of the relay at most this often. Not a model rule.

const fromB64u = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
/** A κ (`sha256:` and 64 hex digits) as its 32 bytes. */
export const kappaBytes = (kappa) => {
  if (!/^sha256:[0-9a-f]{64}$/.test(kappa ?? "")) throw new Error("not a Prism id or device");
  return Uint8Array.from(kappa.slice(7).match(/../g), (x) => parseInt(x, 16));
};

/**
 * `frame` signs (`frame.sign(bytes)` resolves to `{ signature, delegation }`); `verifySession` is the
 * frame's (frame/panels.mjs); `hash` is BLAKE3. `store`, if given, keeps sessions by address so
 * events read back after a reload still verify. `now` is for tests.
 */
export function prismSigner({ frame, verifySession, hash, store = null, now = () => Date.now() }) {
  const sessions = new Map(); // address hex -> { text, who: { identity, device, key } }
  const byDevice = new Map(); // device hex -> address hex of the latest session learned
  const heard = new Map(); // device hex -> { at, allowed }
  const removed = new Set(); // device hex: a removal was heard; final
  let own = null; // { address, text }

  /** Keeps a session's JSON text once it checks out, and answers its address, or null. */
  async function learn(text) {
    if (typeof text !== "string") return null;
    const address = hash(encoder.encode(text));
    if (sessions.has(hex(address))) return address;
    let session, who;
    try {
      session = JSON.parse(text);
      who = await verifySession(session, { fresh: 0, hear: false, now: session?.envelope?.body?.at });
    } catch {
      return null;
    }
    const key = await crypto.subtle.importKey("raw", fromB64u(who.sessionKey), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const entry = { text, session, who: { identity: kappaBytes(who.account), device: kappaBytes(who.key), key } };
    sessions.set(hex(address), entry);
    byDevice.set(hex(entry.who.device), hex(address));
    await store?.put(encoder.encode(text), address);
    return address;
  }

  /** A session by address: learned here, or kept in the store from before a reload. */
  async function sessionAt(address) {
    const known = sessions.get(hex(address));
    if (known || !store) return known ?? null;
    const bytes = await store.get(address);
    return bytes && (await learn(new TextDecoder().decode(bytes))) ? sessions.get(hex(address)) : null;
  }

  return {
    get identity() { return own && sessions.get(hex(own.address)).who.identity; },
    get device() { return own && sessions.get(hex(own.address)).who.device; },
    /** This device's session, as JSON text, for peers: null until the first signature. */
    get session() { return own?.text ?? null; },
    /** Signs once so the frame's session is known: then `identity` and `device` are set. */
    async ready() { if (!own) await this.sign(encoder.encode("uor-comms prism ready")); return this; },
    async sign(bytes) {
      const { signature, delegation } = await frame.sign(bytes);
      const text = JSON.stringify(delegation);
      if (own?.text !== text) {
        const address = await learn(text);
        if (!address) throw new Error("the frame's session does not verify");
        own = { address, text };
      }
      const out = new Uint8Array(SIGNATURE + 32);
      out.set(fromB64u(signature));
      out.set(own.address, SIGNATURE);
      return out;
    },
    async verify(bytes, signature, identity, device) {
      if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE + 32) return false;
      const entry = await sessionAt(signature.subarray(SIGNATURE));
      if (!entry || hex(entry.who.identity) !== hex(identity) || hex(entry.who.device) !== hex(device)) return false;
      return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, entry.who.key, signature.subarray(0, SIGNATURE), bytes);
    },
    /**
     * Whether the device may sign for the identity now: a session of it checked out here, and the id's
     * log as the relay last told it (asked at most every five minutes) still lists it. A removal is final.
     */
    async verdict(identity, device) {
      const key = hex(device);
      if (removed.has(key)) return false;
      const entry = byDevice.has(key) && sessions.get(byDevice.get(key));
      if (!entry || hex(entry.who.identity) !== hex(identity)) return false;
      const last = heard.get(key);
      if (last && now() - last.at < HEAR_EVERY) return last.allowed;
      let allowed = true;
      try {
        await verifySession(entry.session, { fresh: 0, hear: true, now: entry.session.envelope.body.at });
      } catch (error) {
        // Only a refusal of the device is a removal; a relay that cannot be reached says nothing.
        allowed = error?.code !== "signature";
        if (!allowed) removed.add(key);
      }
      heard.set(key, { at: now(), allowed });
      return allowed;
    },
    /**
     * The devices (hex) known to sign for a person and not heard removed: what a verification of them is
     * recorded against and later checked against (host/verify.mjs). It asks nothing of the relay.
     */
    devicesOf(identityHex) {
      return [...byDevice].filter(([device, address]) => !removed.has(device) && hex(sessions.get(address)?.who.identity ?? []) === identityHex)
        .map(([device]) => device).sort();
    },
    /**
     * Whether a device is refused because its removal was heard, not because it was never the person's:
     * what it signed before the removal may still be admitted once vouched for (decision 25, as amended).
     */
    removedDevice(identity, device) {
      const key = hex(device);
      const entry = byDevice.has(key) && sessions.get(byDevice.get(key));
      return removed.has(key) && Boolean(entry) && hex(entry.who.identity) === hex(identity);
    },
    learnSession: learn,
    /** The session an event's signature names, as JSON text, so a peer passing the event on sends it first. */
    sessionFor(signature) {
      if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE + 32) return null;
      return sessions.get(hex(signature.subarray(SIGNATURE)))?.text ?? null;
    },
    /** The sessions known for a person (JSON text), to introduce them to a peer. */
    keysOf(identityHex) {
      return [...sessions.values()].filter((e) => hex(e.who.identity) === identityHex).map((e) => e.text);
    },
    /** An introduced session: kept only if it checks out and is the person's it is said to be. */
    async introduce(identityHex, text) {
      const address = await learn(text);
      return Boolean(address) && hex(sessions.get(hex(address)).who.identity) === identityHex;
    },
  };
}
