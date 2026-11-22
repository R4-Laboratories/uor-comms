// Profiles: a person's name and picture as a signed record (docs/DESIGN.md decision 31).
//
// Why a record. A room's address comes from its creating event, which names the device that made it, so
// two devices of one person could each make a profile room. A record signed by any of the person's
// devices, with a counter, has one answer wherever it is held: the highest counter wins, ties going to
// the lower BLAKE3 of the record's bytes.
//
// What. The record's bytes: a label, the identity, the device, the counter (8 bytes), the name's length
// (1 byte) and its UTF-8 (NFC, at most 64 bytes), and the picture's address (32 bytes, zero for none).
// They are signed by the device and checked with the engine's signer and verdict, so any peer may pass a
// record on. Profiles are public: whoever a record reaches reads the name and may fetch the picture.
import { hex } from "./event.mjs";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const LABEL = encoder.encode("uor-comms profile v1");
export const NAME_MAX = 64;
const ZERO = new Uint8Array(32);

/** The bytes a device signs for a profile; throws on a name that is too long or not NFC. */
export function profileBytes({ identity, device, counter, name, picture = null }) {
  if (typeof name !== "string" || name.normalize("NFC") !== name) throw new Error("a profile's name is NFC text");
  const nameBytes = encoder.encode(name);
  if (nameBytes.length > NAME_MAX) throw new Error(`a profile's name is at most ${NAME_MAX} bytes`);
  const out = new Uint8Array(LABEL.length + 32 + 32 + 8 + 1 + nameBytes.length + 32);
  let at = 0;
  for (const part of [LABEL, identity, device]) { out.set(part, at); at += part.length; }
  new DataView(out.buffer).setBigUint64(at, BigInt(counter));
  at += 8;
  out[at++] = nameBytes.length;
  out.set(nameBytes, at);
  out.set(picture ?? ZERO, at + nameBytes.length);
  return out;
}

const isZero = (bytes) => bytes.every((b) => b === 0);

/**
 * Everyone's latest profile this device holds, and this person's own. `saved` is what `save` last
 * received (the records kept), so profiles are known again after a reload.
 */
export function profileBook({ hash, signer, verdict, identity, device, saved = [], save = () => {} }) {
  const latest = new Map(); // identity hex -> record
  const listeners = new Set();

  /** Whether `a` wins over `b`: the higher counter, then the lower BLAKE3 of the bytes. */
  const wins = (a, b) => !b || a.counter > b.counter || (a.counter === b.counter && hex(hash(profileBytes(a))) < hex(hash(profileBytes(b))));

  function keep(record) {
    const key = hex(record.identity);
    if (!wins(record, latest.get(key))) return false;
    latest.set(key, record);
    save([...latest.values()]);
    for (const listener of listeners) listener(record);
    return true;
  }

  async function check(record) {
    try {
      const { identity: who, device: by, signature } = record ?? {};
      if (!(signature instanceof Uint8Array) || !Number.isSafeInteger(record.counter) || record.counter < 0) return false;
      if (record.picture && (record.picture.length !== 32 || isZero(record.picture))) return false;
      return (await signer.verify(profileBytes(record), signature, who, by)) && (await verdict(who, by));
    } catch {
      return false;
    }
  }

  const ready = (async () => { for (const r of saved) if (await check(r)) keep(r); })();

  return {
    ready,
    /** A person's profile, `{ name, picture }` (picture an address or null), or null if none is held. */
    of(who) {
      const r = latest.get(hex(who));
      return r ? { name: r.name, picture: r.picture ?? null } : null;
    },
    /** The record to pass on for a person, as held. */
    recordOf: (whoHex) => latest.get(whoHex) ?? null,
    /** Every record held: what a peer is offered. */
    records: () => [...latest.values()],
    /** Whether an address is the picture of a profile held here: then it may be served to a proven peer. */
    pictured: (address) => [...latest.values()].some((r) => r.picture && hex(r.picture) === hex(address)),
    /** Publishes this person's profile from this device: one more than the highest counter held. */
    async set({ name, picture = null }) {
      await ready;
      const counter = (latest.get(hex(identity))?.counter ?? -1) + 1;
      const record = { identity, device, counter, name, picture };
      record.signature = await signer.sign(profileBytes(record));
      keep(record);
      return record;
    },
    /** A record from a peer: kept if its device signed it, may sign, and it wins. Answers whether it was new. */
    async receive(record) {
      await ready;
      if (!(await check(record))) return false;
      return keep(record);
    },
    /** Hears each record that becomes someone's latest here. */
    onProfile(listener) { listeners.add(listener); return () => listeners.delete(listener); },
  };
}
