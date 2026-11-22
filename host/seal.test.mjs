// Sealing (host/seal.mjs) and the vendored X-Wing it rests on.
//   node --test host/seal.test.mjs
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { blake3, blake3Hex } from "../try/vendor/prism-code/src/blake3.mjs";
import { ml_kem768_x25519 as xwing } from "./vendor/noble/post-quantum/hybrid.js";
import { KEM_CIPHERTEXT, KEM_PUBLIC, deviceKem, open, seal, sealedBy, senderKey, unwrap, wrap } from "./seal.mjs";

const hash = (b) => blake3(b);
const text = (t) => new TextEncoder().encode(t);
const id = (t) => hash(text(t));
const vendor = fileURLToPath(new URL("./vendor/noble/", import.meta.url));
const seedOf = (t) => hash(text("seed " + t));

test("the vendored X-Wing is the locked files, every one, and nothing else", async () => {
  const lock = JSON.parse(await readFile(join(vendor, "noble.lock"), "utf8"));
  const found = [];
  const walk = async (dir) => {
    for (const e of await readdir(dir, { withFileTypes: true })) {
      if (e.isDirectory()) await walk(join(dir, e.name));
      else if (e.name.endsWith(".js")) found.push(relative(vendor, join(dir, e.name)).split("\\").join("/"));
    }
  };
  await walk(vendor);
  assert.deepEqual(found.sort(), Object.keys(lock.files).sort());
  for (const [name, want] of Object.entries(lock.files)) assert.equal(blake3Hex(await readFile(join(vendor, name))), want, name);
  assert.equal(lock.packages["@noble/post-quantum"].version, "0.7.1");
});

test("X-Wing answers as @noble/post-quantum 0.7.1 does, for fixed seeds", () => {
  // Computed once from the published package, before vendoring: the vendored copy gave the same bytes.
  const sha = (b) => createHash("sha256").update(Buffer.from(b).toString("hex")).digest("hex");
  const k = xwing.keygen(new Uint8Array(32).map((_, i) => i));
  const e = xwing.encapsulate(k.publicKey, new Uint8Array(64).map((_, i) => 255 - i));
  assert.deepEqual([k.publicKey.length, k.secretKey.length, e.cipherText.length], [KEM_PUBLIC, 32, KEM_CIPHERTEXT]);
  assert.equal(sha(k.publicKey), "c4f38ebc1f40a3bdc156b1d6372d2be2e3a17fd01fe249d8079a27c7c63189ec");
  assert.equal(sha(e.cipherText), "1107eb027130b7ccfd02bec54669c4328937d69a81d00e3bb479fd6b0cbd7b74");
  assert.equal(Buffer.from(e.sharedSecret).toString("hex"), "269e24c6604840e21050ac7098ab1f73aede0368aab73a2f7a59bd62e91fca68");
  assert.deepEqual(xwing.decapsulate(e.cipherText, k.secretKey), e.sharedSecret);
});

const room = id("room"), ada = id("ada"), adaPhone = id("ada phone"), ben = id("ben");
const keyFor = (epoch = 3) => senderKey(hash, { room, epoch, sender: ada, device: adaPhone });

test("a wrap opens only on the device it is for, and gives the sender's key", async () => {
  const benDevice = { device: id("ben laptop"), ...deviceKem(seedOf("ben")) };
  const key = keyFor();
  const w = await wrap(key, benDevice);
  const opened = await unwrap(hash, w, benDevice.seed);
  assert.deepEqual(opened.secret, key.secret);
  assert.deepEqual(opened.id, key.id);
  assert.equal(await unwrap(hash, w, seedOf("cy")), null);
});

test("a wrap changed in any part, or claiming another creator, room or epoch, does not open", async () => {
  const benDevice = { device: id("ben laptop"), ...deviceKem(seedOf("ben")) };
  const w = await wrap(keyFor(), benDevice);
  const flip = (bytes) => { const c = bytes.slice(); c[c.length - 1] ^= 1; return c; };
  for (const changed of [
    { ...w, sealed: flip(w.sealed) }, { ...w, cipherText: flip(w.cipherText) }, { ...w, sender: ben },
    { ...w, device: id("other") }, { ...w, room: id("other room") }, { ...w, epoch: 4 }, { ...w, id: id("other id") },
    { ...w, to: id("someone") }, { ...w, cipherText: w.cipherText.slice(1) },
  ]) assert.equal(await unwrap(hash, changed, benDevice.seed), null);
});

test("sealed content opens only with its key, in its room, unchanged; each seal is fresh", async () => {
  const key = keyFor();
  const plain = text("hello");
  const sealed = await seal(key, plain);
  assert.deepEqual(sealedBy(sealed), key.id);
  assert.deepEqual(await open(key, sealed), plain);
  assert.notDeepEqual(await seal(key, plain), sealed); // a fresh nonce each time
  assert.equal(await open(keyFor(), sealed), null); // another secret
  assert.equal(await open({ ...key, room: id("other room") }, sealed), null);
  const flipped = sealed.slice();
  flipped[40] ^= 1;
  assert.equal(await open(key, flipped), null);
  assert.equal(sealedBy(plain), null);
  assert.equal(new TextDecoder().decode(sealed).includes("hello"), false);
});
