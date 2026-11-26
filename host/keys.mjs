// The keyring: which X-Wing key is whose device, this sender's secret per room and epoch, and the wraps
// that carry secrets to devices (docs/DESIGN.md decisions 28 and 29; host/seal.mjs seals).
//
// Who receives a key is the engine's question: `recipients(room, epoch)` names the identities the kernel
// says hold that epoch (`Comms.Epoch::holdsKey`). Each of their devices whose X-Wing record this device
// holds gets a wrap. A record that arrives later is caught up: every secret of this sender for an epoch
// its person holds is wrapped to it then, so a message sent before a device was known still opens there.
//
// Every record and wrap is signed by the device it speaks for, checked with the engine's signer and
// verdict, so any peer may pass them on and none is trusted for them.
import { hex } from "./event.mjs";
import { deviceKem, kemRecordBytes, open as openSealed, seal as sealWith, sealedBy, senderKey, unwrap, wrap, wrapBytes } from "./seal.mjs";

const wrapKey = (w) => hex(w.id) + hex(w.to);
const encoder = new TextEncoder();

/**
 * `seed` is this device's 32-byte X-Wing seed, kept sealed to the person's Prism id by the page.
 * `saved`, if given, is what `save` last received: the wraps this device keeps, so its own secrets and
 * those wrapped to it open again after a reload.
 */
export function keyring({ hash, signer, verdict, identity, device, seed, recipients, saved = [], save = () => {}, random, now = () => Date.now() }) {
  const kem = deviceKem(seed);
  const records = new Map(); // device hex -> { identity, device, publicKey, at, signature }
  const keys = new Map(); // key id hex -> key
  const own = new Map(); // room hex / epoch -> key
  const wraps = new Map(); // id hex + to hex -> signed wrap
  const listeners = new Set();
  let ownRecord = null;
  records.set(hex(device), { identity, device, publicKey: kem.publicKey, at: now(), signature: null });

  const persist = () => save([...wraps.values()].filter((w) => hex(w.to) === hex(device)));

  async function signedWrap(key, record) {
    const w = await wrap(key, record);
    return { ...w, signature: await signer.sign(wrapBytes(w)) };
  }

  /** Wraps one key to every device of the people who hold its epoch, where not wrapped yet. */
  async function spread(key) {
    const fresh = [];
    const holders = new Set(await recipients(key.room, key.epoch));
    for (const record of records.values()) {
      if (!holders.has(hex(record.identity)) || wraps.has(hex(key.id) + hex(record.device))) continue;
      const w = await signedWrap(key, record);
      wraps.set(wrapKey(w), w);
      fresh.push(w);
    }
    if (fresh.some((w) => hex(w.to) === hex(device))) persist();
    for (const listener of listeners) for (const w of fresh) listener(w);
    return fresh;
  }

  async function take(w) {
    const key = await unwrap(hash, w, kem.seed);
    if (!key) return false;
    keys.set(hex(key.id), key);
    if (hex(key.sender) === hex(identity) && hex(key.device) === hex(device)) own.set(`${hex(key.room)}/${key.epoch}`, key);
    return true;
  }

  const ready = (async () => { for (const w of saved) if (await take(w)) wraps.set(wrapKey(w), w); })();

  return {
    ready,
    publicKey: kem.publicKey,
    /** This device's X-Wing record, signed by its device: for peers. */
    async record() {
      const mine = records.get(hex(device));
      ownRecord ??= { identity, device, publicKey: kem.publicKey, at: mine.at, signature: await signer.sign(kemRecordBytes(identity, device, kem.publicKey, mine.at)) };
      mine.signature = ownRecord.signature;
      return ownRecord;
    },
    /**
     * A record from a peer: kept if its device signed it, may sign, and it is later than the one held for
     * that device (a seed made again replaces the old key; an older record replayed changes nothing). Then
     * every secret its person holds is wrapped to it, again where an older key had been wrapped to. Answers
     * whether the record was new here.
     */
    async learn(record) {
      const { identity: who, device: by, publicKey, at, signature } = record ?? {};
      if (!(publicKey instanceof Uint8Array) || !Number.isSafeInteger(at) || at < 0 || hex(by) === hex(device)) return false;
      const held = records.get(hex(by));
      if (held && held.at >= at) return false;
      if (!(await signer.verify(kemRecordBytes(who, by, publicKey, at), signature, who, by)) || !(await verdict(who, by))) return false;
      records.set(hex(by), { identity: who, device: by, publicKey, at, signature });
      if (held) for (const [k, w] of wraps) if (hex(w.to) === hex(by)) wraps.delete(k); // wrapped to the old key
      for (const key of own.values()) await spread(key);
      return true;
    },
    /** The records known for a person, to introduce them to a peer. */
    recordsOf: (identityHex) => [...records.values()].filter((r) => r.signature && hex(r.identity) === identityHex),
    /** This sender's secret for a room's epoch, made and spread on first use; spread again to new holders. */
    async ensure(room, epoch) {
      await ready;
      const slot = `${hex(room)}/${epoch}`;
      if (!own.has(slot)) {
        const key = senderKey(hash, { room, epoch, sender: identity, device, ...(random ? { random } : {}) });
        own.set(slot, key);
        keys.set(hex(key.id), key);
      }
      const key = own.get(slot);
      await spread(key); // also reaches anyone who came to hold the epoch since
      return key;
    },
    /**
     * Wraps every secret this sender made in a room to whoever holds its epoch now and has no wrap yet:
     * in a room that shares history, a member who joins comes to hold earlier epochs.
     */
    async again(room) {
      await ready;
      for (const key of [...own.values()]) if (hex(key.room) === hex(room)) await spread(key);
    },
    /** Seals content as this sender in a room's epoch. */
    async seal(room, epoch, plain) {
      return sealWith(await this.ensure(room, epoch), plain, ...(random ? [random] : []));
    },
    /**
     * What a room's meeting topics are derived from in an epoch: one seed per secret held for it, the BLAKE3
     * of a label and the secret, so the topic names no key id that sealed content shows.
     */
    topicSeeds(room, epoch) {
      return [...keys.values()].filter((k) => hex(k.room) === hex(room) && k.epoch === epoch)
        .map((k) => hash(new Uint8Array([...encoder.encode("uor-comms topic v1"), ...k.secret])))
        .sort((a, b) => (hex(a) < hex(b) ? -1 : 1));
    },
    /** A wrap from a peer: kept to pass on if its key's device signed it; opened if it is to this device. */
    async receive(w) {
      if (wraps.has(wrapKey(w))) return false;
      if (!(await signer.verify(wrapBytes(w), w.signature, w.sender, w.device)) || !(await verdict(w.sender, w.device))) return false;
      wraps.set(wrapKey(w), w);
      if (hex(w.to) === hex(device) && (await take(w))) persist();
      for (const listener of listeners) listener(w);
      return true;
    },
    /** Opens sealed content whose key was made by `sender`: the plain bytes, or null (no key yet, or another's). */
    async open(bytes, sender) {
      await ready;
      const id = sealedBy(bytes);
      const key = id && keys.get(hex(id));
      if (!key || hex(key.sender) !== hex(sender)) return null;
      return openSealed(key, bytes);
    },
    /** Whether bytes are sealed, and if so whether this device holds their key. */
    holds: (bytes) => { const id = sealedBy(bytes); return id ? keys.has(hex(id)) : null; },
    /** Every wrap kept for a room, to offer a peer that may see it. */
    wrapsOf: (room) => [...wraps.values()].filter((w) => hex(w.room) === hex(room)),
    /** Hears each wrap made here or received. */
    onWrap(listener) { listeners.add(listener); return () => listeners.delete(listener); },
  };
}
