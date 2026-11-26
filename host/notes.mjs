// Notes to a room's moderators (docs/DESIGN.md decision 37): asking to join, and reporting a message.
//
// Why not events. A person asking to join is no member, holds none of a closed room's events and so can
// cite no parent; sharing the events so that they could would leak the room. A report as a room event
// would show its sender, and that it exists, to every member, the person reported included. So both are
// signed notes carried between peers, as read receipts are (decision 22): never room events, never in the
// order or the proofs. What a note leads to is an ordinary event the kernel judges: an invitation, a
// redaction, a removal.
//
// Four kinds. An ask (1): "let me in", with a few words. A decline (2), by a member who may invite: it
// names the asker and ends their ask. A report (3), by a joined member: it names an event, with a reason.
// A close (4), by a member who may redact: it names a report and ends it.
//
// Who holds what. Asks and declines are for the room's members: members pass them on to members. Reports
// and closes are for members with the power to redact, and no one else is ever handed one: a reporter's
// device gives a report only to such a member's device, and they pass it on among themselves.
import { hex } from "./event.mjs";

const encoder = new TextEncoder();
const LABEL = encoder.encode("uor-comms note v1");
const ZERO = new Uint8Array(32);
export const NOTE = Object.freeze({ ask: 1, decline: 2, report: 3, close: 4 });
export const ASK_TEXT_MAX = 200;
export const REPORT_TEXT_MAX = 500;
/** Notes kept per room and kind, at most; the oldest is dropped first. Not a model rule. */
export const NOTES_MAX = 200;
const JOINED = 2;
const TEXT_MAX = { [NOTE.ask]: ASK_TEXT_MAX, [NOTE.decline]: 0, [NOTE.report]: REPORT_TEXT_MAX, [NOTE.close]: 0 };

/** The bytes a device signs for a note; throws on a kind, a length or a text that no note has. */
export function noteBytes({ kind, room, from, device, about = ZERO, at, text = "" }) {
  if (!(kind in TEXT_MAX)) throw new Error("no such note");
  if (typeof text !== "string" || text.normalize("NFC") !== text) throw new Error("a note's text is NFC text");
  const body = encoder.encode(text);
  if (body.length > TEXT_MAX[kind]) throw new Error("a note's text is too long");
  if (!Number.isSafeInteger(at) || at < 0) throw new Error("a note has a time");
  for (const part of [room, from, device, about]) if (!(part instanceof Uint8Array) || part.length !== 32) throw new Error("a note names addresses");
  const out = new Uint8Array(LABEL.length + 1 + 4 * 32 + 8 + 2 + body.length);
  let i = 0;
  out.set(LABEL, i); i += LABEL.length;
  out[i++] = kind;
  for (const part of [room, from, device, about]) { out.set(part, i); i += 32; }
  const view = new DataView(out.buffer);
  view.setBigUint64(i, BigInt(at)); i += 8;
  view.setUint16(i, body.length); i += 2;
  out.set(body, i);
  return out;
}

/**
 * The notes this device holds and those it wrote. `standing(room)` is the engine's: null for a room this
 * device does not hold, else `{ asking, invite, redact, members }`: whether the room takes asks, the power
 * to invite and to redact, and each member (hex) with `status` and `power`. `saved` is what `save` last
 * received, so notes are known again after a reload.
 */
export function noteBook({ hash, signer, verdict, identity, device, standing, saved = [], save = () => {}, now = () => Date.now() }) {
  const held = new Map(); // id hex -> note
  const listeners = new Set();
  const idOf = (note) => hash(noteBytes(note));
  const of = (room, kind) => [...held.values()].filter((n) => hex(n.room) === hex(room) && n.kind === kind);
  const member = (s, who) => s?.members.get(hex(who)) ?? { status: 0, power: 0 };
  const joinedWith = (s, who, power) => member(s, who).status === JOINED && member(s, who).power >= power;
  const persist = () => save([...held.values()]);

  /** Whether a note is one its sender could write, judged against the room as this device sees it. */
  function fits(note, s) {
    if (note.kind === NOTE.ask) return s.asking && [0, 3].includes(member(s, note.from).status);
    if (note.kind === NOTE.decline) return joinedWith(s, note.from, s.invite);
    if (note.kind === NOTE.report) return joinedWith(s, note.from, 0);
    return joinedWith(s, note.from, s.redact);
  }
  /** Whether this device may hold a note: its own always; asks and declines as a member; reports and closes with the power to redact. */
  function mayHold(note, s, who = identity) {
    if (hex(note.from) === hex(who)) return true;
    return note.kind === NOTE.ask || note.kind === NOTE.decline ? joinedWith(s, who, 0) : joinedWith(s, who, s.redact);
  }

  function keep(note) {
    const key = hex(idOf(note));
    if (held.has(key)) return false;
    if (note.kind === NOTE.ask) {
      // One ask per person and room, the newest; none at or before a decline of them.
      const declined = of(note.room, NOTE.decline).some((d) => hex(d.about) === hex(note.from) && d.at >= note.at);
      if (declined || of(note.room, NOTE.ask).some((a) => hex(a.from) === hex(note.from) && a.at >= note.at)) return false;
      for (const a of of(note.room, NOTE.ask)) if (hex(a.from) === hex(note.from)) held.delete(hex(idOf(a)));
    }
    if (note.kind === NOTE.decline) {
      for (const a of of(note.room, NOTE.ask)) if (hex(a.from) === hex(note.about) && a.at <= note.at) held.delete(hex(idOf(a)));
      for (const d of of(note.room, NOTE.decline)) if (hex(d.about) === hex(note.about) && d.at <= note.at) held.delete(hex(idOf(d)));
    }
    if (note.kind === NOTE.report && of(note.room, NOTE.close).some((c) => hex(c.about) === key)) return false;
    if (note.kind === NOTE.close) held.delete(hex(note.about));
    const same = of(note.room, note.kind).sort((a, b) => a.at - b.at);
    if (same.length >= NOTES_MAX) held.delete(hex(idOf(same[0])));
    held.set(key, note);
    persist();
    for (const listener of listeners) listener(note);
    return true;
  }

  async function check(note) {
    try {
      const bytes = noteBytes(note);
      return note.signature instanceof Uint8Array && (await signer.verify(bytes, note.signature, note.from, note.device)) && (await verdict(note.from, note.device));
    } catch {
      return false;
    }
  }

  async function write(fields) {
    const note = { about: ZERO, text: "", ...fields, from: identity, device, at: now() };
    note.text = note.text.normalize("NFC");
    note.signature = await signer.sign(noteBytes(note)); // throws on a text that is too long
    const s = await standing(note.room);
    // An asker holds no room to judge against: their own ask is kept and offered; the receiver judges it.
    if (s && !fits(note, s)) throw Object.assign(new Error("not allowed"), { reason: "not allowed" });
    if (!s && note.kind !== NOTE.ask) throw Object.assign(new Error("unknown room"), { reason: "unknown room" });
    keep(note);
    return idOf(note);
  }

  const ready = (async () => { for (const n of saved) if (await check(n)) keep(n); })();
  const shown = (n) => ({ id: idOf(n), from: n.from, at: n.at, text: n.text, ...(n.kind === NOTE.report ? { about: n.about } : {}) });

  return {
    ready,
    /** Asks to join a room that takes asks, with at most 200 bytes of text. Answers the note's id. */
    ask: (room, text = "") => write({ kind: NOTE.ask, room, text }),
    /** Declines a person's ask, as a member who may invite. Approving is `engine.invite`. */
    decline: (room, asker) => write({ kind: NOTE.decline, room, about: asker }),
    /** Reports an event of the room, as a joined member, with at most 500 bytes of reason. */
    report: (room, event, text = "") => write({ kind: NOTE.report, room, about: event, text }),
    /** Closes a report, as a member who may redact. Acting on it is `engine.redact`, `kick` or `ban`. */
    close: (room, report) => write({ kind: NOTE.close, room, about: report }),
    /**
     * A note from a peer: kept if its sender's device signed it and may sign, its sender could write it as
     * this device sees the room, and this device may hold it. Answers whether it was new here.
     */
    async receive(note) {
      await ready;
      if (!(await check(note))) return false;
      const s = await standing(note.room);
      if (!s || !fits(note, s) || !mayHold(note, s)) return false;
      return keep(note);
    },
    /** The asks waiting in a room, oldest first: from people who are still not members. */
    async asks(room) {
      const s = await standing(room);
      return of(room, NOTE.ask).filter((n) => !s || [0, 3].includes(member(s, n.from).status)).sort((a, b) => a.at - b.at).map(shown);
    },
    /** The open reports of a room, oldest first: every one this device holds, so a reporter sees their own. */
    reports: (room) => of(room, NOTE.report).sort((a, b) => a.at - b.at).map(shown),
    /** The notes of a room to hand a peer: only those that person may hold. An asker's own ask goes to anyone holding the room. */
    async notesFor(room, who) {
      const s = await standing(room);
      return [...held.values()].filter((n) => hex(n.room) === hex(room) && (s ? mayHold(n, s, who) : n.kind === NOTE.ask && hex(n.from) === hex(identity)));
    },
    /** The rooms this device holds notes of, so the transport can offer an asker's ask where no room is held. */
    rooms: () => [...new Map([...held.values()].map((n) => [hex(n.room), n.room])).values()],
    /** Hears each note kept here: written or received. */
    onNote(listener) { listeners.add(listener); return () => listeners.delete(listener); },
  };
}
