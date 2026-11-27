// Message content, version 1: the bytes behind an event's content address, before encryption.
// This file lays content out and reads it back. Whether content is valid is the kernel's answer
// (`Comms.Content::valid`, operation 0d), on these exact bytes.
//
// Layout, every number big-endian:
//   version 1 byte (1) | kind 1 byte (1 message, 2 edit, 3 reaction, 4 emote, 5 thread message,
//   6 contact card, 7 location, 8 pin, 9 unpin, 10 poll with one answer, 11 poll with many, 12 vote,
//   13 end of a poll, 14 lists a room, 15 unlists a room) | sent 8 bytes (ms since 1970)
//   relates 1 byte (0 or 1) | the related event's address, 32 bytes, only when relates is 1
//   kind 3 or 12: key length 1 byte (1 to 32) | key bytes. A vote (12) names its poll, and its key is the
//                 numbers of the options chosen, from 1, ascending, with commas: `2` or `1,3`
//   kind 8, 9 or 13: nothing more: a pin, an unpin and the end of a poll name their message and say nothing else
//   kind 14 or 15: nothing more either: in a space, the address named is a room's, listed or unlisted
//   kind 10 or 11: laid out as a message; the text is the question and then 2 to 12 options, one a line;
//   a poll answers no message and carries no attachment
//   kinds 1, 2 and 4 to 7, one layout: a thread message (5) names its thread's first message; a contact
//   card (6) mentions exactly the person and its text is their invite link; a location (7) has a `geo:`
//   URI as its text (RFC 5870), mentions nobody; neither answers a message or carries an attachment.
//   kind 1 or 2: forwarded 1 byte | everyone 1 byte | mention count 1 byte (at most 50)
//                | mentioned identities, 32 bytes each, ascending | text length 4 bytes (1 to 4,096)
//                | text, UTF-8 (0 to 4,096 bytes; 0 only for a message with attachments)
//                | attachment count 1 byte (at most 4, none in an edit) | attachments, 85 bytes each:
//                  address 32 (of the sealed file) | size 8 (1 to 25 MB) | kind 1 (0 image, 1 video,
//                  2 audio, 3 file) | width 4 | height 4 | duration 4 (ms) | thumbnail address 32 (zero: none)
// Nothing follows.

export const KIND = Object.freeze({ message: 1, edit: 2, reaction: 3, emote: 4, thread: 5, contact: 6, location: 7, pin: 8, unpin: 9, poll: 10, pollMany: 11, vote: 12, pollEnd: 13, lists: 14, unlists: 15 });
/** The kinds a page shows as a row: a message and the kinds laid out like one. An edit and a reaction change a row; a pin and an unpin mark one. */
export const ROWS = Object.freeze([KIND.message, KIND.emote, KIND.thread, KIND.contact, KIND.location, KIND.poll, KIND.pollMany]);
const MARKS = Object.freeze([KIND.pin, KIND.unpin, KIND.pollEnd, KIND.lists, KIND.unlists]);
const KEYED = Object.freeze([KIND.reaction, KIND.vote]);
export const POLL_OPTIONS_MIN = 2;
export const POLL_OPTIONS_MAX = 12;
export const ATTACHMENT = Object.freeze({ image: 0, video: 1, audio: 2, file: 3 });
export const ATTACHMENTS_MAX = 4;
export const ATTACHMENT_BYTES_MAX = 25 * 1024 * 1024;
const ZERO = new Uint8Array(32);
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function compare(left, right) {
  for (let i = 0; i < 32; i += 1) if (left[i] !== right[i]) return left[i] - right[i];
  return 0;
}

/** Content fields to bytes. Text is normalised to NFC and CRLF to LF; mentions are sorted. */
export function encodeContent({ kind = KIND.message, sent = 0, relates = null, text = "", key = "",
  mentions = [], everyone = false, forwarded = false, attachments = [] }) {
  const out = [1, kind];
  const time = new DataView(new ArrayBuffer(8));
  time.setBigUint64(0, BigInt(sent));
  out.push(...new Uint8Array(time.buffer));
  out.push(relates ? 1 : 0);
  if (relates) out.push(...relates);
  if (MARKS.includes(kind)) return Uint8Array.from(out);
  if (KEYED.includes(kind)) {
    const bytes = encoder.encode(key.normalize("NFC"));
    out.push(bytes.length, ...bytes);
    return Uint8Array.from(out);
  }
  const sorted = [...mentions].sort(compare).filter((m, i, all) => i === 0 || compare(all[i - 1], m) !== 0);
  out.push(forwarded ? 1 : 0, everyone ? 1 : 0, sorted.length);
  for (const mention of sorted) out.push(...mention);
  const body = encoder.encode(text.normalize("NFC").replace(/\r\n?/g, "\n"));
  const size = new DataView(new ArrayBuffer(4));
  size.setUint32(0, body.length);
  out.push(...new Uint8Array(size.buffer), ...body, attachments.length);
  for (const a of attachments) {
    const fixed = new DataView(new ArrayBuffer(21));
    fixed.setBigUint64(0, BigInt(a.size));
    fixed.setUint8(8, a.kind ?? ATTACHMENT.file);
    fixed.setUint32(9, a.width ?? 0);
    fixed.setUint32(13, a.height ?? 0);
    fixed.setUint32(17, a.duration ?? 0);
    out.push(...a.address, ...new Uint8Array(fixed.buffer), ...(a.thumbnail ?? ZERO));
  }
  return Uint8Array.from(out);
}

/** Bytes to content fields, or null when they cannot be read. It does not judge validity. */
export function decodeContent(bytes) {
  try {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let at = 11;
    const relates = bytes[10] === 1 ? bytes.slice(11, 43) : null;
    if (relates) at = 43;
    const content = { version: bytes[0], kind: bytes[1], sent: view.getBigUint64(2), relates };
    if (MARKS.includes(content.kind)) return content;
    if (KEYED.includes(content.kind)) {
      return { ...content, key: decoder.decode(bytes.slice(at + 1, at + 1 + bytes[at])) };
    }
    const count = bytes[at + 2];
    const mentions = Array.from({ length: count }, (_, i) => bytes.slice(at + 3 + 32 * i, at + 35 + 32 * i));
    const textAt = at + 3 + 32 * count;
    const length = view.getUint32(textAt);
    const listAt = textAt + 4 + length;
    const attachments = Array.from({ length: bytes[listAt] ?? 0 }, (_, i) => {
      const a = listAt + 1 + 85 * i;
      const thumbnail = bytes.slice(a + 53, a + 85);
      return { address: bytes.slice(a, a + 32), size: Number(view.getBigUint64(a + 32)), kind: bytes[a + 40],
        width: view.getUint32(a + 41), height: view.getUint32(a + 45), duration: view.getUint32(a + 49),
        thumbnail: thumbnail.some((b) => b !== 0) ? thumbnail : null };
    });
    return { ...content, forwarded: bytes[at] === 1, everyone: bytes[at + 1] === 1, mentions,
      text: decoder.decode(bytes.slice(textAt + 4, textAt + 4 + length)), attachments };
  } catch {
    return null;
  }
}

/**
 * A position as the text of a location (kind 7): a `geo:` URI (RFC 5870) in degrees, WGS 84, with at
 * most six decimals (about 0.1 m), and `;u=` metres of uncertainty when known. Null when out of range.
 */
export function geoText({ latitude, longitude, uncertainty }) {
  if (!(Math.abs(latitude) <= 90) || !(Math.abs(longitude) <= 180)) return null;
  const degrees = (value) => String(Number(value.toFixed(6)));
  const u = Number.isFinite(uncertainty) && uncertainty >= 0 ? `;u=${Math.round(uncertainty)}` : "";
  return `geo:${degrees(latitude)},${degrees(longitude)}${u}`;
}

/** The position a location's text names, or null when it is not one `geo:` URI as `geoText` writes it. */
export function readGeo(text) {
  const found = /^geo:(-?\d{1,2}(?:\.\d{1,6})?),(-?\d{1,3}(?:\.\d{1,6})?)(?:;u=(\d{1,7}))?$/.exec(text ?? "");
  if (!found) return null;
  const [latitude, longitude] = [Number(found[1]), Number(found[2])];
  if (Math.abs(latitude) > 90 || Math.abs(longitude) > 180) return null;
  return { latitude, longitude, uncertainty: found[3] === undefined ? null : Number(found[3]) };
}

/**
 * A poll's text (kinds 10 and 11): the question, then 2 to 12 options, one a line. Null when the question
 * or an option is empty or holds a line end, or the options are too few or too many.
 */
export function pollText({ question, options }) {
  const lines = [question, ...(options ?? [])].map((line) => String(line ?? "").normalize("NFC").trim());
  const count = lines.length - 1;
  if (count < POLL_OPTIONS_MIN || count > POLL_OPTIONS_MAX || lines.some((line) => line === "" || /[\r\n]/.test(line))) return null;
  return lines.join("\n");
}

/** The question and options a poll's text holds, or null when it is not a poll as `pollText` writes it. */
export function readPoll(text) {
  const lines = (text ?? "").split("\n");
  const count = lines.length - 1;
  if (count < POLL_OPTIONS_MIN || count > POLL_OPTIONS_MAX || lines.some((line) => line.trim() === "")) return null;
  return { question: lines[0], options: lines.slice(1) };
}

/** A vote's key: the numbers of the options chosen, counted from 1, ascending and once each. */
export const voteKey = (choices) => [...new Set(choices)].sort((a, b) => a - b).join(",");

/**
 * The options a vote's key names, or null when it does not count: not numbers from 1 to `count`, ascending
 * and once each, or more than one where the poll takes one answer.
 */
export function readVote(key, count, many) {
  if (!/^[1-9]\d?(,[1-9]\d?)*$/.test(key ?? "")) return null;
  const choices = key.split(",").map(Number);
  if (choices.some((c, i) => c > count || (i > 0 && c <= choices[i - 1])) || (!many && choices.length > 1)) return null;
  return choices;
}
