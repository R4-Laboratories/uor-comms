// Sealing: X-Wing keys per device, a secret per sender and epoch, and content sealed before it is
// addressed (docs/DESIGN.md decisions 27 to 30).
//
// Why per sender. Each sender makes its own secret for an epoch on its first message there and wraps it
// to every device the kernel says holds that epoch, so no two members ever race to make one key.
//
// How. A device's X-Wing key (ML-KEM-768 with X25519, @noble/post-quantum 0.7.1, vendored under
// host/vendor/noble and locked there) is made from a 32-byte seed the page keeps sealed to the person's
// Prism id. A wrap encapsulates to the recipient's X-Wing key; the shared secret, through HKDF-SHA-256,
// keys AES-256-GCM over the sender's secret. Content is AES-256-GCM under a key derived from the secret,
// with a fresh nonce, and the room and the key's id as associated data: whoever does not hold the
// secret reads nothing, and a sealed message cannot be moved to another room or key.
//
// What. Sealed content: version 1 (one byte), the key's id (32), the nonce (12), then the ciphertext.
// A key's id is the BLAKE3 of the room, epoch, sender, device and secret, so an id names one secret and
// one creator; a wrap that claims another creator does not open to a matching id.
import { ml_kem768_x25519 as xwing } from "./vendor/noble/post-quantum/hybrid.js";

const encoder = new TextEncoder();
const VERSION = 1;
const NONCE = 12;
export const KEM_PUBLIC = 1216;
export const KEM_CIPHERTEXT = 1120;

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};
const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
const label = (text) => encoder.encode(text);
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

async function aesKey(secret, info) {
  const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

/** A device's X-Wing key from its 32-byte seed: the seed is the secret key. */
export function deviceKem(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error("a device key seed is 32 bytes");
  return { seed, publicKey: xwing.keygen(seed).publicKey };
}

/**
 * The bytes a device signs to say this X-Wing key is its own from time `at` (ms): then any peer may pass the
 * record on, and a later record of the same device replaces an earlier one (a seed made again).
 */
export const kemRecordBytes = (identity, device, publicKey, at) => concat(label("uor-comms device kem v2"), identity, device, u64(at), publicKey);

/** A key's id: the BLAKE3 of what it is for, who made it, and the secret. */
export const keyId = (hash, { room, epoch, sender, device, secret }) =>
  hash(concat(label("uor-comms sender key v1"), room, u64(epoch), sender, device, secret));

/** A new secret for this sender and device in a room's epoch. */
export function senderKey(hash, { room, epoch, sender, device, random = (n) => crypto.getRandomValues(new Uint8Array(n)) }) {
  const secret = random(32);
  return { room, epoch, sender, device, secret, id: keyId(hash, { room, epoch, sender, device, secret }) };
}

const wrapContext = (w) => concat(w.room, u64(w.epoch), w.id, w.sender, w.device, w.to);

/** The bytes the sending device signs for a wrap: everything in it but the signature. */
export const wrapBytes = (w) => concat(label("uor-comms wrap v1"), wrapContext(w), w.cipherText, w.sealed);

/** Wraps a key to one device's X-Wing key. The wrap is still to be signed by the key's device. */
export async function wrap(key, { device: to, publicKey }) {
  const { cipherText, sharedSecret } = xwing.encapsulate(publicKey);
  const w = { room: key.room, epoch: key.epoch, id: key.id, sender: key.sender, device: key.device, to, cipherText };
  // A fresh shared secret per wrap, so the nonce may be fixed.
  const k = await aesKey(sharedSecret, concat(label("uor-comms wrap key v1"), wrapContext(w)));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(NONCE), additionalData: wrapContext(w) }, k, key.secret));
  return { ...w, sealed };
}

/** Opens a wrap with this device's seed: the key, or null if it does not open or its id does not match. */
export async function unwrap(hash, w, seed) {
  try {
    if (w.cipherText.length !== KEM_CIPHERTEXT) return null;
    const sharedSecret = xwing.decapsulate(w.cipherText, seed);
    const k = await aesKey(sharedSecret, concat(label("uor-comms wrap key v1"), wrapContext(w)));
    const secret = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(NONCE), additionalData: wrapContext(w) }, k, w.sealed));
    const key = { room: w.room, epoch: w.epoch, sender: w.sender, device: w.device, secret };
    return same(keyId(hash, key), w.id) ? { ...key, id: w.id } : null;
  } catch {
    return null;
  }
}

const contentInfo = (key) => concat(label("uor-comms content v1"), key.room, key.id);

/** Seals content under a key: version, the key's id, a fresh nonce, and the ciphertext. */
export async function seal(key, plain, random = (n) => crypto.getRandomValues(new Uint8Array(n))) {
  const nonce = random(NONCE);
  const k = await aesKey(key.secret, contentInfo(key));
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: contentInfo(key) }, k, plain));
  return concat(Uint8Array.of(VERSION), key.id, nonce, body);
}

/** The id of the key sealed content names, or null if it is not sealed content. */
export const sealedBy = (bytes) => (bytes?.length > 1 + 32 + NONCE + 16 && bytes[0] === VERSION ? bytes.slice(1, 33) : null);

/** Opens sealed content with its key: the plain bytes, or null. */
export async function open(key, bytes) {
  const id = sealedBy(bytes);
  if (!id || !same(id, key.id)) return null;
  try {
    const k = await aesKey(key.secret, contentInfo(key));
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.subarray(33, 33 + NONCE), additionalData: contentInfo(key) }, k, bytes.subarray(33 + NONCE)));
  } catch {
    return null;
  }
}

/** A copy's sealed secret is at most this long: a peer keeps copies for others and must not be made to keep more. */
export const COPY_SEALED_MAX = 4096;

/**
 * The bytes a device signs for a copy of a key its person keeps for themselves (decision 35): the key it
 * is of, whose copy it is, the device that made it, and the secret as sealed to that person's own id.
 */
export const copyBytes = (c) => concat(label("uor-comms key copy v1"), c.room, u64(c.epoch), c.id, c.sender, c.device, c.owner, c.by, c.sealed);
