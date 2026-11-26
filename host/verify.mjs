// Verifying a contact (docs/DESIGN.md decision 34): confirming that the id you hold for a person is the
// id they hold. A Prism id never changes, so there is no "their key changed" to watch for; two people
// compare one code, or one scans the other's link, and the verifier keeps a private record of it.
//
// Nothing here is a room rule and nothing is sent: the page shows the code, keeps the record with the
// person's other private data (decision 32) and asks `verificationStands` when a contact's devices change.
import { hex } from "./event.mjs";

const encoder = new TextEncoder();
const LABEL = encoder.encode("uor-comms verify v1");
const LINK = /^uor-verify:1:([0-9a-f]{64})$/;
const GROUPS = 6;

/**
 * The code two people compare: 30 digits in six groups of five, the same on both sides. It is BLAKE3 over
 * a label, the lower id, then the higher; each group is five bytes of it, as a number, modulo 100,000.
 */
export function safetyCode(hash, mine, theirs) {
  const [low, high] = hex(mine) < hex(theirs) ? [mine, theirs] : [theirs, mine];
  const digest = hash(Uint8Array.from([...LABEL, ...low, ...high]));
  const groups = [];
  for (let g = 0; g < GROUPS; g += 1) {
    let value = 0n;
    for (const byte of digest.subarray(5 * g, 5 * g + 5)) value = value * 256n + BigInt(byte);
    groups.push(String(value % 100000n).padStart(5, "0"));
  }
  return groups.join(" ");
}

/** What a person shows as a QR to be verified: their own id. */
export const verifyLink = (identity) => `uor-verify:1:${hex(identity)}`;

/** Whether a scanned link names the id held for that person. Anything else, another id included, is false. */
export function linkNames(link, identity) {
  const found = LINK.exec(typeof link === "string" ? link.trim() : "");
  return Boolean(found) && found[1] === hex(identity);
}

/**
 * The verifier's private record: whom, when, and the person's devices (hex) known then. Null without a
 * device: a person is verified only once a device of theirs has proven itself here.
 */
export function verifiedRecord({ identity, devices, at }) {
  const known = [...new Set(devices ?? [])].sort();
  return known.length ? { kind: "uor-comms/verified/1", identity: hex(identity), devices: known, at } : null;
}

/**
 * Whether a verification still stands: at least one device the person had when verified is still theirs.
 * Recovering an id from a kit removes every other device, so a takeover by a stolen kit ends it; so does
 * a person replacing their only device, which is the price of not reading another id's log.
 */
export function verificationStands(record, liveDevices) {
  const live = new Set(liveDevices ?? []);
  return record?.kind === "uor-comms/verified/1" && record.devices.some((device) => live.has(device));
}
