# Design

A messenger with the features of Matrix and no server. Every decision about a room is a function in the LexLean model under `src/Comms`, proved by Lean. The host around it moves bytes and draws the screen; it decides nothing.

`MATRIX-MAP.md` records what Matrix specifies and which jobs its servers do. This file says where each job goes.

## Decisions taken

These were open in the map. Decisions 1 to 4 and 10 to 23 are the owner's instructions or rulings; 5 to 8 are assumptions made to start Phase 2 and can be reversed.

| # | Decision | Status |
|---|---|---|
| 1 | The user identity is Prism ID (stitch, as pinned by Foundry). Events are signed by a device of the identity, not by a server | instructed |
| 2 | Every address is BLAKE3 over the bytes that travel. The wire carries the address first; bytes move only when the receiver lacks them | instructed |
| 3 | Bytes move over Hologram's sync contract (fetch, announce, discover) | instructed |
| 4 | What is stored, and how two peers reconcile, follows kappa-registry's model: typed edges, tags, set reconciliation | instructed |
| 5 | Content is encrypted before it is addressed. Only ciphertext is ever named or sent | assumed |
| 6 | Equivalent features behind our own contract. An unmodified Matrix client is not a goal | assumed |
| 7 | The browser is the first target | assumed |
| 8 | An always-on peer is optional and untrusted: it may hold and forward ciphertext, and nothing depends on it being honest. Narrowed by decision 15: it is a member's node, never a phone and never a third party | assumed, narrowed |
| 9 | This is a hand-written LexLean project, not a Prism app rendered from `prism/spec.json`. That spec covers an answer decided from fields or a bounded state machine, and a messenger keeps lists of events and free text | forced by the SDK |
| 10 | The host (store, transport, signing, the API a page calls) is built in this repository, under `host/`, the one folder exempt from the non-Prism ratchet | ruled 2026-11-18 |
| 11 | A page loads the host and the kernel holo from this repository's site under a path named by their content (`engine/<version>/`), pins the version and checks it on load | ruled 2026-11-19 |
| 12 | Browsers reach each other over WebRTC data channels; ntfy.sh carries only the connection setup. The sync contract of decision 3 (fetch, announce, discover) is what travels over those channels: WebRTC is the link, not a second protocol. Topics are derived and rotated (decision 15). One public STUN server finds each peer's public address; there is no TURN relay | ruled 2026-11-19; the layering under decision 3 is this repository's reading |
| 13 | A direct chat is exactly two people with equal power: a third invitation is refused, and an existing direct room is reused | ruled 2026-11-19 |
| 14 | This repository is the canonical reference for the engine. Holo Messenger is a client; where the two disagree on the engine's design, phases, behaviour or status, this repository is right | ruled 2026-11-19 |
| 15 | The proposals of `docs/CEWP-INSIGHTS.md` D1 to D5 and D7 are adopted: the actions offered are the actions admitted; a missing parent holds an event; a relay tree every member computes alike; per-sender call streams with layers; derived, rotating meeting topics and member-only forwarders; mailboxes only on always-on member nodes | approved 2026-11-19 |
| 16 | Encryption is post-quantum from the first key: room keys are wrapped to member devices with X-Wing (X25519 + ML-KEM-768). The browser library that provides it is to be pinned; it is not built | ruled 2026-11-19 |
| 17 | Per-user data synced across one's own devices (notification levels, mutes, pinned chats) lives in a private room per identity that only its devices join | ruled 2026-11-19 |
| 18 | A person's profile (name, picture by content address) lives in a public room per identity that only its devices write | ruled 2026-11-19 |
| 19 | Until Prism ID is wired, a device key reaches another person in an invite link (or its QR), which also carries a one-time token that binds the invitee's key back to the inviter; a person's later devices are vouched for by a device already trusted (`host/trust.mjs`). A device's address is the BLAKE3 of its key | ruled 2026-11-20 |
| 20 | Inside a room, a joined member passes on the device keys it knows of the room's other members, so group members need not all exchange links; you trust whoever let you in to vouch for who else is there. In an open room a joined member may also vouch for a joiner the room does not list yet, so a link joiner reaches members who never met them (2026-11-22) | ruled 2026-11-20 |
| 21 | Room settings are events (action 10), decided by `Comms.Settings`: the power to change settings, a power per action, who may join, and a name, description and picture by content address; defaults are Matrix's (sending, inviting 0; kicking, banning, redacting and changing settings 50) and a room is invited-only until opened; a direct room changes only its name, description and picture | ruled 2026-11-20 |
| 22 | Read receipts are signed transport messages per room, kept on each device and synced on connect: never room events, never in the order or the proofs. Each person has one read marker per room, which only moves forward; a setting keeps one's own receipts on one's devices, and as in WhatsApp, whoever keeps theirs is shown no one else's (a page's rule, 2026-11-23) | ruled 2026-11-21 |
| 23 | A person holding a group room's link who is not a member may see its name, picture and number of joined members before joining, and nothing else: no messages, no member list. If the room is open, they may ask to hold its events in order to join | ruled 2026-11-21 |
| 24 | Prism ID is stitch@68a9222 as `identity/stitch.lock` pins it. A page runs the Prism frame (`<prism-frame>`), which creates the id, lists, links and removes devices and recovers; the engine has no device screens. An event's sender is the Prism id, its device is the Prism device that made the signing session, and it is signed with `frame.sign`; a peer checks it with `verifySession` as of its signing | ruled 2026-11-22 |
| 25 | A device the id's merged log shows removed signs nothing from then on. Once a peer hears the removal, an event of that device is admitted only if it is vouched for: an event of a device in good standing builds on it, directly or through other events so admitted, or this peer kept it before. So what the device signed before its removal reaches a peer that had not yet seen it, and two peers holding the same events fold the same room. What nothing builds on waits and is never admitted alone. The cost: a member who builds on a removed device's new events brings them in for everyone, so removing a stolen device does not stop it writing through a member who colludes with it. Peers may disagree until each hears the removal (the relay holds it for 30 minutes) | ruled 2026-11-22; amended 2026-11-27 (#64): before, such an event was refused outright, and a device recovered with a kit could not receive in its person's chats |
| 26 | Identities made before Prism ID are not carried over: their chats are cleared with a notice and the person starts again under their Prism id. Invites then carry the Prism id, not a device key and token (decision 19 ends) | ruled 2026-11-22 |
| 27 | Encryption uses `@noble/post-quantum` 0.7.1 (MIT, self-audited at 0.6.1, not independently), its `ml_kem768_x25519` as X-Wing, vendored with a BLAKE3 lock. Each epoch secret is wrapped to every member device with X-Wing and AES-256-GCM | ruled 2026-11-22 |
| 28 | Room keys are per sender and epoch: each sender makes its own secret for an epoch on its first message there and wraps it to every device of every member the kernel says holds that epoch (`Comms.Epoch::holdsKey`, operation 4). Content is sealed with AES-256-GCM under a key derived from that secret before it is addressed, so the address names the ciphertext | ruled 2026-11-22 |
| 29 | Wrapped keys are signed transport messages, like read receipts: sealed to one device, kept by members and passed on when peers meet, never room events, never in the order or the proofs | ruled 2026-11-22 |
| 30 | A room's name, description and picture stay readable, so a link preview (decision 23) works; messages, edits, reactions and media are sealed | ruled 2026-11-22 |
| 31 | A person's profile is a signed record, not a room (amends decision 18): their name (at most 64 bytes of UTF-8, NFC) and the address of their picture, with a counter, signed by any of their Prism devices. The highest counter wins, ties going to the lower BLAKE3 of the record; it travels like receipts and is kept by everyone sharing a room with them. Profiles are public: the name and picture are readable by anyone the record reaches | ruled 2026-11-22 |
| 32 | A person's own settings across their devices (notification level, mute, pins) go over the Prism frame's app channel (`frame.appChannel`), sealed to their Prism id, and are kept sealed with `frame.workspaceKey()`: the page's, not the engine's (amends decision 18's user-data room) | ruled 2026-11-22 |
| 33 | Media in Phase 1: attachments of at most 25 MB each, sealed under the sender's key like message content | ruled 2026-11-22 |
| 34 | Verifying a contact is comparing one code derived from both Prism ids (BLAKE3 over a label and the two ids, shown as 30 digits), or scanning the other's id. The verified mark is the verifier's private record, kept with their own data (decision 32), never a room event. It ends when none of the person's devices from the time of verifying is still theirs, which is what a recovery from a kit leaves. Sending only to verified people is the page's refusal, not an engine rule | ruled 2026-11-26 |
| 35 | A person keeps their own copy of every room key they hold, sealed to their own Prism id and signed by the device that made it. The room's members keep the copies and pass them on, as they do wraps (decision 29); a copy is kept only for a person the kernel says holds its epoch. A new or recovered device of the person opens their copies, so its history does not wait for each sender to return. Whoever recovers an id therefore reads its history | ruled 2026-11-26 |
| 36 | A space is a room marked as one, whose content lists and unlists rooms; whoever may send there keeps the list, and its preview says it is a space. A room may name one space whose members may join it; they are let in by an invitation from a member of both, not by a kernel rule across rooms | ruled 2026-11-26 |
| 37 | Asking to join and reporting a message are signed notes, never room events: carried between peers and kept on devices, as read receipts are. Who may join takes a third value, by asking. An ask reaches the room's members, and an invitation answers it. A report is handed only to members with the power to redact, and a redaction or removal answers it | ruled 2026-11-26 |

## Phases

The engine follows the four phases of its brief. The client's phases are its own releases and are not these.

| Phase | Output | State |
|---|---|---|
| 1. Study Matrix | `docs/MATRIX-MAP.md` | done |
| 2. Design | this file, with the decisions above | in use; open decisions are listed at the end |
| 3. Specify and verify in LexLean | `app/src/Comms`; `docs/STATUS.md` says what is proved, tested and assumed | under way |
| 4. Build and publish, in slices: (1) identity and 1:1 text, (2) rooms and state, (3) encryption and multi-device, (4) media, (5) 1:1 voice and video, (6) group calls, (7) spaces, threads and the rest | `host/`, the kernel holo, the site | slices 1 to 4 are in `host/` as host code, tested and not proved (`host/README.md`, `docs/STATUS.md`): rooms and state, a browser store and a WebRTC transport, Prism ID as signer (decision 24), sealed content and keys per sender and epoch (decisions 27 to 30), attachments (decision 33). Of slice 7, also in `host/`: threads, pins, polls, spaces, asking to join, reports, presence and verifying a contact. Not done: reaching peers across real networks. Slices 5 and 6 (calls) have rules in the model and no media code |

## Where each server job goes

| Matrix server job | Here |
|---|---|
| Identity: account, login, devices, signing events for users | Prism ID. The device signs. The model takes Prism ID's verdict as an input and restates none of it |
| Storage: history, state, per-user data, media | Each peer's content store. Per-user private data is sealed to the Prism ID workspace key |
| Ordering: one stream per account, resolved state | `Comms.Order` and `Comms.Resolve`. State is a function of the set of events |
| Relay: fan-out, typing, receipts, device-to-device | Peers announce addresses to room members; receivers fetch what they lack (`Comms.Sync`) |
| Discovery: names, aliases, directories | A room is named by the address of its creating event. Finding peers is Hologram's lookup. Directories are rooms like any other |
| Push: waking a sleeping device | Not solved without an always-on party. Optional peer, decision 8 |
| Media forwarding | Encrypted content fetched from several peers at once. Group calls: members forward for members along a relay tree every peer computes alike (Phase 4, slice 6) |
| Enforcement: who may do what | `Comms.Rules` and `Comms.Admission`, run by every peer on every event |

## How a room works

An event is a record: the addresses of its parents, the addresses of the events that authorise it, the sender's Prism ID and device, a kind, and the address of its encrypted content. Its own address is BLAKE3 over its canonical bytes.

**Admission.** A peer accepts an event only when all five hold (`Comms.Admission`):
1. the address re-derived from the bytes equals the address claimed;
2. the signature verifies;
3. Prism ID says the signing device was an active device of the sender;
4. the peer holds every parent and authorising event named;
5. the permission rule allows it, judged against the state that the events it cites define.

Judging against cited evidence, and not against "current" state, is what makes admission the same on every peer: it depends on the event and its ancestors, never on arrival order. Matrix adds a second check against the receiver's current state, which is local; that check is dropped here.

**Permissions.** `Comms.Rules` covers join, leave, invite, kick, ban, unban, send and change of power level, with five member statuses. It follows Matrix room version 12 in substance: only joined members write, a sender needs the required power, nobody removes or changes a member of equal or higher power, nobody grants more power than they hold, a banned member can do nothing.

**Place in the order.** A peer orders the events it holds by ordering key (`Comms.Order`). The place of an event is the number of held events with a smaller key (`Comms.Resolve::place`). It depends on which events are held and not on when each arrived, so two peers that hold the same events give every event the same place.

**State from history.** The status and power of every member are the room's events folded by one step, newest first (`Comms.State`). An event is four numbers: action, sender, target, granted power. The step asks the permission rule against the state the earlier events define, then applies the membership or power change to the event's subject and to nobody else. A join or a leave has its sender as subject. A room starts with its creator joined at the creator's power. The required power and whether the room is open are fixed for the fold; events that change them are not modelled.

**Event bytes.** An event is a list of 64-bit words, and its bytes are those words at eight bytes each, most significant byte first (`Comms.Event`). An address is four words. The order is fixed by `layout`:

| Words | Field |
|---|---|
| 0 | version, 1 |
| 1 | action, 0 to 7 as in `Comms.Rules`, 8 for a redaction, 9 for creating a room, 10 for changing a room setting |
| 2 to 5 | room |
| 6 to 9 | sender |
| 10 to 13 | device |
| 14 to 17 | target |
| 18 | granted power |
| 19 to 22 | address of the encrypted content |
| 23 | number of parent words |
| 24 | number of authority words |
| then | parents, then authorities |

An event has one byte form. Parents and authorities are each in ascending order of address, which also refuses an address named twice and a list that is not whole addresses; each list holds at most 20 addresses. The version must be 1 and the action below 9. Decoding the bytes returns every word below 2^64 unchanged.

**Reading an event.** `Comms.Event::readable` accepts words only when they hold at least the 25 fixed words, hold exactly the parents and authorities their two counts name with nothing after them, and are canonical. The fields are then read by position: `wordAt` for version, action and granted power, `parentsOf` and `authoritiesOf` for the two lists. The kernel reads the words of an event from the request, refuses a length that is not whole words, and asks `readable`, so a request may be up to 1,508 bytes. The compiled guest cannot pass a list from one function to another, so `skip`, `take` and the readers built on them return a list inside the record `Words`.

**Sending.** `Comms.Send` composes an event only when `Comms.Rules` permits the action against the sender's state and the form is canonical; otherwise it returns no bytes. The host then reports three steps in order: signed, stored, announced. The core asks for one step at a time, a report for any other step changes nothing, and so an address is announced only after its bytes are stored. The sent event becomes a head of the room and the heads it cites stop being heads.

**Message content.** The bytes behind an event's content address, before encryption (`Comms.Content`, version 1): a message, an edit or a reaction, with the sender's claimed time for display only, and the address of the event it replies to, replaces or answers. Text is the source as typed, LF only. Mentions are identity addresses in ascending order; the list, not the text, decides who is notified. A message carries up to four attachments, each the address of a sealed file of 1 byte to 25 MB (decision 33); an edit carries none. `host/content.mjs` lays it out.

**More kinds of content.** Six more kinds of version 1 (`Comms.Content::laterAllowed`, `markAllowed`), so an engine that does not know them shows a placeholder and loses nothing. Four are laid out as a message is: an emote (4); a thread message (5), which names its thread's first message; a contact card (6), which mentions exactly the person and carries their invite link as its text; and a location (7), whose text is one `geo:` URI and which mentions nobody. A card and a location answer no message and carry no attachment. Two say nothing beyond the message they name: a pin (8) and an unpin (9). A pin is content and not a room setting, so whoever may send may pin, a direct room pins as any other, and two members who pin different messages at once both stand; for each message the last pin or unpin in the fold order decides. Proposed 2026-11-26 with the pull request that adds them, for the owner's ruling: the kinds and their numbers, a flat thread, and pinning open to every member who may send.

**Polls.** Four more kinds (`Comms.Content::pollAllowed`, and `markAllowed` for the end). A poll is laid out as a message, with one answer (10) or many (11): its text is the question and then 2 to 12 options, one a line; it answers no message and carries no attachment. A vote (12) names its poll and is laid out and judged as a reaction is; its key is the numbers of the options chosen. The end of a poll (13) names the poll and says nothing more. Each member has one vote, the newest that counts in the fold order, and takes it back by redacting it; a vote that names no option of the poll, or two where the poll takes one, does not count. Only the poll's sender ends it, and a vote after the end in the fold order does not count. Votes are signed events, so who chose what is known to every member: there is no secret ballot. Proposed 2026-11-26 with the pull request that adds them, for the owner's ruling: one or many answers chosen by whoever asks, only the asker ends a poll, open votes, and at most 12 options.

**What a member may do.** The kernel lists the actions a member may take as eight characters, one per action (`Comms.Queue`), and the list is proved to be exactly what the permission and direct-room rules admit: the client never offers a button the engine would refuse. An event whose parents have not arrived is held, not refused (`Comms.Admission::verdict`).

**Calls and relay trees.** Two people call directly; up to six share a full mesh; above six, members forward for members along a tree every peer computes alike (`Comms.Tree`): the publisher at index 0, the others by place, and index i under ⌊(i − 1) / 4⌋. Each receiver takes each sender at the best layer that fits its share of its budget, never below the base layer (`Comms.Media`). There is no media server.

**Reaching a peer.** WebRTC is set up through ntfy.sh on topics the host derives from the room's epoch secret and the hour, so the relay sees only topics that change hourly; only members of an epoch hold its topic (`Comms.Reach::holdsTopic`). When no direct path exists, a consenting member or member-owned node may forward ciphertext, and a direct path retires it (`mayForward`). Mail for a sleeping member is held only by an always-on member node that is not a phone (`mayHoldMail`). These are the proposals approved from `docs/CEWP-INSIGHTS.md`.

**Creating a room.** A room is created by one event with action 9 (`Comms.Create`). It cites no parent and no authority and its room field is zero, because the room is named by the address of this event. Its sender starts joined with the creator's power. If it names a target the room is direct: the target starts invited with the creator's power, so may join whether or not the room is open, neither can remove the other, and no third member is ever invited; nobody else is a member. This is the state `Comms.State` gives a room with no later events.

**Room settings.** A setting changes by an event with action 10 (`Comms.Settings`). The first word of its target names the setting and the other three are zero; `granted` holds a number and `content` the address of a name, description or picture. Keys: 0 name, 1 description, 2 picture, 3 who may join (0 invited only, 1 open, 2 by asking: invited only, and anyone holding the link may ask), 4 the power to change settings, 5 the power to redact another member's event, 6 whether history is shared with members who join later (0 no, 1 yes), 7 whether the room is a space (0 no, 1 yes), 8 the space whose members may join (its address in the content field, or none), and 10 + action for the power that action needs (12 invite, 13 kick, 14 ban, 15 unban, 16 send, 17 set power). Only a joined member with the power to change settings changes one, never to a power above their own, and a direct room changes only its name, description and picture. A setting never changed holds its default: sending, inviting and who may join 0; kicking, banning, unbanning, setting power, redacting and changing settings 50, Matrix's defaults. Each peer folds changes in the fold order and keeps the last one permitted against the state its parents define. A change is in canonical form when it would be as any other action; `Comms.Event::canonical` checks actions below 9, so `changeComposes` checks action 10 itself.

**Spaces.** A space is a room (decision 36). Setting 7 marks it, and the link preview says so (which adds one field to decision 23). A space lists rooms by content: kind 14 lists a room and kind 15 unlists it, each naming the room's address and nothing more (`Comms.Content::markAllowed`); for each room the last of the two in the fold order decides, as for pins. Who keeps the list is who may send: a space is created with the power to send at 50, so admins list and members read. It is created sharing its history, so a member who joins later reads the rooms listed before. A sub-space is a listed room that is itself a space. A room may name one space whose members may join it (setting 8). The kernel does not judge that: a join into one room cannot depend on the events of another, which a peer may not hold, so a member of both rooms invites the asker, and the invitation is what the kernel judges. A device sends that invitation by itself only with its person's consent, since it is an event in their name, and never for someone who left the room or was removed from it.

**Asking to join, and reporting.** Neither is an event (decision 37). A person asking holds none of a closed room's events and can cite no parent; a report as an event would show its sender to everyone, the person reported included. Both are signed notes (`host/notes.mjs`). A room whose setting 3 is 2 takes asks: nobody joins it without an invitation (`Comms.Rules`, as for an invited-only room), and anyone holding its link may ask, with a few words. Members pass asks on to members; a member who may invite answers with an invitation, which the kernel judges, or declines with a note. A joined member reports an event with a reason; the report is handed only to members with the power to redact, who answer with a redaction, a removal or a ban, and close it with a note.

**Redaction.** A redaction is an event with action 8 whose target is the address of the event it redacts (`Comms.Redact`). Only a joined member with the power to send may redact: their own event with that alone, another member's only with the room's redaction power. A peer keeps the set of events redacted. An event in that set shows no content and its content is not fetched; the event record itself stays, so its address, its place in the graph and its effect on membership and power do not change. The set only grows, and the order and number of times redactions arrive make no difference. This follows Matrix in substance; Matrix strips keys from a plaintext event, and here the content is a separate encrypted object that is simply dropped.

**Resolved state.** For each state key, every admitted candidate gets an ordering key built from its rank and its address (`Comms.Order`). Rank puts changes to membership and power ahead of everything else, then the sender's power. The address breaks ties, and addresses are unique, so the order is total. The resolved value is the greatest candidate (`Comms.Resolve`). Timestamps play no part.

**Reading.** Every membership change starts a new key epoch. A member holds the keys from the epoch they joined until the epoch they left (`Comms.Epoch`). History before joining is readable only when the room shares it: setting 6, off until changed, never in a direct room. An epoch is shared when the setting was on as the epoch began, and a change of the setting begins an epoch, so what was written while sharing was off is never opened to a later joiner by switching it on. A member who joins holds the shared epochs before their own; a removed member holds nothing from their removal on, shared or not. Proposed 2026-11-26 with the pull request that adds it, for the owner's ruling: the setting, its default, and that the state of the setting as an epoch begins decides, not its state when someone joins.

**Sync.** Two peers compare head addresses. Equal heads move nothing. Otherwise the receiver asks only for addresses it does not hold (`Comms.Sync`).

**Calls.** A one-to-one call is a five-state machine (`Comms.Call`). When both sides call at once, the side with the lower offer address yields.

## What differs from Matrix, and why

| Matrix | Here | Why |
|---|---|---|
| The homeserver signs for its users | The user's device signs | Removes the party that can forge a user |
| SHA-256 addresses over plaintext events | BLAKE3 over ciphertext | One address scheme across UOR; a plaintext hash can be confirmed by guessing |
| Resolution depends on local rejection status and on timestamps | Resolution depends on the event set only | Needed for convergence to be provable at all |
| Media named by origin server | Media named by content | The content outlives any one holder |
| History visibility filtered by the server | Enforced by who holds which key | A peer holding the bytes cannot be trusted to filter |

## Not designed yet

- Whether the address covers the signature. `Comms.Event` fixes the bytes that are signed; the signature's own bytes and where they travel are not specified.
- The creating event: it has no parents and cannot name its own address as its room.
- Whether a redaction is applied before the event it names arrives, and how a peer learns that the redactor sent that event. `Comms.Redact` takes "own" as an input.
- The host (`host/`) folds events by depth, then address. The depth is `Comms.Fold::depthOf`, one more than the deepest parent, so a parent is always folded first (`shallowerEventPrecedes`). The host computes the depth itself; the kernel compares the keys.
- The kernel says whether an event may be composed; it does not return the bytes. A redaction is asked through its own operation.
- The ban race: a ban and an event from the banned member that do not see each other. Rank decides it; the security argument is not proved.
- Group calls and large rooms.
- Abuse control beyond a report and a decline: nothing limits how often a person asks to join, and an open room has no limit on who joins.
- Waking mobile devices. It needs the always-on member node of decisions 8 and 15, which is not built (`docs/PHASE2-PROPOSALS.md`, P5).
- A member lowering their own power, and muting a member: `Comms.Rules` lets nobody change a member of equal power, themselves included, and has no way to silence one member.
- A read marker per thread: there is one per room (decision 22).
- Embedding kappa-registry's store in a browser, and BLAKE3 as its default.

## Status

See `STATUS.md` for what Lean proved in the last run, what is only tested, and what is assumed.
