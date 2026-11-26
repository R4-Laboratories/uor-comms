# Host

The part of the engine that does things: it stores, hashes, signs and passes bytes on. It decides
nothing. Every decision is a question to the room kernel, the verified holo built from `app/`.

This folder is the one place in the repository where non-Prism code may grow (`audit-prism`).

## What is here

| File | Does |
| --- | --- |
| `event.mjs` | Lays an event's fields out as bytes and reads them back, in the order `Comms.Event::layout` fixes |
| `kernel.mjs` | The kernel's questions as requests: create, compose, permit, step a membership, admit, order, step a send |
| `content.mjs` | Lays message content version 1 out and reads it back; the kernel judges it (operation 0d) |
| `store.mjs` | Bytes by BLAKE3 address, one copy per address, checked on write, and every admitted event as it arrived. `memoryStore` in memory; `browserStore` in IndexedDB, across reloads and closed tabs, with `evicted` true when the browser cleared it |
| `engine.mjs` | Rooms: create, join, leave, invite, kick, ban, unban, set power, send, receive, members, timeline |
| `prism.mjs` | Prism ID as signer and device verdict (decisions 24 to 26): events are signed with the frame's `frame.sign`, each signature naming its session by address; a session checks itself with the frame's `verifySession`, as of its signing; a device whose removal is heard is refused from then on |
| `keys.mjs`, `seal.mjs` | Sealing (decisions 27 to 30): X-Wing records per device, a secret per sender and epoch wrapped to the epoch's holders, content sealed before it is addressed |
| `profiles.mjs` | Profiles (decision 31): a person's name and picture as a record signed by one of their devices; the highest counter wins, ties to the lower BLAKE3; passed on to everyone who shares a room with them, and the picture served to proven peers |
| `trust.mjs` | Which device key belongs to which person, for pages without Prism ID and for the tests: invite links carry a key and a one-time token, and a trusted device vouches for its person's new ones |
| `verify.mjs` | Verifying a contact (decision 34): the code two people compare, the link one scans, the verifier's private record and whether it still stands |
| `transport.mjs` | WebRTC data channels between browsers, with ntfy.sh carrying only the setup on hourly BLAKE3-derived topics; peers prove their identity before any event moves |
| `publish.mjs` | Publishes these modules and the holo on the site under `engine/<version>/`, named by their BLAKE3 |
| `test.mjs` | Two or three peers in one process against the real holo |

## Loading it in a page

The site publishes every version at `engine/<version>/`, where the version is the BLAKE3 of the
file list in `engine/<version>/manifest.json`. `engine/index.json` names the latest. A page pins one
version, fetches its manifest, checks each file's BLAKE3 against it, then imports
`engine/<version>/engine.mjs` and loads `engine/<version>/room-kernel.holo`. Every deploy carries
forward the versions already live, after checking their files.

## How an event enters a room

One path, for an event a peer sent and for one this device wrote:

1. Read the bytes into fields. Bytes that are not whole words holding what they count are dropped.
2. Hash the bytes. The kernel compares that address with the one claimed.
3. Check the signature, and ask the identity layer whether that device may sign for that sender.
4. Check that every cited event is held. If not, the event waits and is tried again later.
5. Ask the kernel whether the sender was permitted, against the state the cited events define.
6. Ask the kernel to admit, with those five answers. Only then store it and fold it in.

Sending asks the kernel what to do next and does it: sign, store, announce.

## What the caller supplies

`open({ identity, device, kernel, hash, store, signer, verdict, transport })`. The host has no
identity, no keys and no network of its own:

- `signer` signs and verifies; `verdict(sender, device)` says whether a device belongs to a person. With Prism ID: `const signer = await prismSigner({ frame, verifySession, hash, store }).ready()`, then `open({ identity: signer.identity, device: signer.device, signer, verdict: (i, d) => signer.verdict(i, d), ... })` and the same `signer` to the transport. `frame` is the page's `<prism-frame>`, `verifySession` the frame's (`frame/panels.mjs`). Without it, the device book from `trust.mjs` serves as both (next section).
- `transport` has `announce(message)` and `fetch(address)`. The tests hand messages across directly.

## Asking and receiving

- `engine.offered(room, target, { granted })` lists the actions this identity may take toward `target` (itself when absent), by name, as the kernel answers (`Comms.Queue::offered`, proved equal to the permission and direct-room rules). `setPower` depends on the level granted: ask once per level offered. Show controls from this list; a refusal's `reason` is the fallback. Each action is judged against the room's own required power for it.
- `engine.receive(message)` answers `{ admitted: true }`, `{ admitted: false, held: true, reason: "parents unknown" }` when a cited event has not arrived (the kernel's verdict is `held`; it is admitted when the parent arrives), or `{ admitted: false, reason }` when refused. An event that fails its address, signature or device check is refused, never held (`badEventIsNeverHeld`). At most 1,000 events are held; past that the oldest is dropped, and arrives again only if a peer sends it again. Events are admitted one at a time, in the order `receive` is called, so an event that arrives while its parent is being admitted is admitted right after it.
- `engine.carries(room, address)` says whether an admitted message of the room names that content address. The transport serves content only on that answer.
- `engine.timeline(room, { before, limit })` answers `{ events, hasMore }`: at most `limit` events (1 to 1,000, default 50), oldest first, that come just before the event `before` in the fold order (depth, then address; `Comms.Fold` proves a parent comes first and every peer holding the same events gives the same order), or the newest when `before` is absent. `hasMore` is true when earlier events exist. To page back, pass the first event of the window as `before`. An event that arrives later can take a place inside a window already shown: `subscribe` reports it, and asking again places it. Taking the window from the order is host code, not a model rule. It throws `limit`, `unknown event` (`before` is not in the room) or `unknown room`. Each event carries `redacted`.
- `engine.messages(room, { before, limit })` answers `{ messages, hasMore, missing }`: the room's messages as a page shows them, windowed as `timeline` is (`before` is a message's address). Each has `address`, `sender`, `sent`, `text`, `mentions`, `everyone`, `forwarded`, `replyTo`, `edited` (the edit shown, or null), `reactions` (key to the members who reacted, hex, once each) and `mine` (key to the addresses of this identity's own reaction events: a list, since two of its devices may both react; redacting them all takes the reaction back). An edit counts only from the message's sender, and the last in the fold order wins. A redacted message, edit or reaction is left out, so redacting your reaction takes it back; `timeline` still lists the event with `redacted: true`. Its kind is in its content, which is not fetched once redacted, so a redacted message and a redacted reaction look the same there. Content of a newer version or an unknown kind (the kernel answers `newer`, `Comms.Content::newer`) is listed as `{ address, sender, unknown: true, version, kind }`, so a page shows a placeholder instead of losing a newer peer's message; this engine never sends such content (`send` refuses it with `content`). Content the kernel refuses is left out; It reads only this device's store and never the network, so it answers from local data at once; `missing` counts events whose content the store does not hold yet. `content(address)` fetches one from peers, after which `messages` shows it. These rules are host code, not model rules. It throws as `timeline` does.
- `engine.markRead(room, event)` moves this identity's read marker to an event: signed by this device, kept in the store (it survives a reload), and sent to the room's members unless `engine.sendReceipts(false)` (or `open({ receipts: false })`) keeps receipts on this device. A marker only moves forward in the fold order; `markRead` answers false when it would not. `engine.readers(room, event)` lists the members (hex) whose marker is at or past an event, this identity left out: who has read it, the honest second tick. `engine.unread(room)` answers `{ count, mentions, missing }` over the whole room: messages from others after this identity's marker, those that mention it or everyone, and those whose content the store does not hold yet. `engine.onReceipt` hears `{ room, identity, address }` when any marker moves. A received receipt is kept only if a device of its reader signed it, the room lists the reader as invited or joined, and it moves the marker forward; one for an event not held yet waits for it. Members relay receipts as they relay events, so they cross the member relay, and each meeting offers every marker held. Receipts are never events (decision 22). Refusals of `markRead` and `readers`: `unknown room`, `unknown event`.
- **Group links and previews** (decision 23). A group link is a person's invite link (`book.invite`) plus the room's address; how the page writes the two into one URL is its own. The invitee accepts the person part (`book.accept`, `transport.reach`) and, once connected, calls `transport.preview(room)`: `{ name, picture, members, open }` (the name's bytes, the picture's address, the number of joined members, whether the room is open), or null when no peer answers in five seconds. `engine.preview(room)` is what a holder answers, from its store. A peer gives a preview only for a room it holds, and a previewer may then fetch that room's current picture with `transport.fetch` and no other content. To join an open room, `transport.hold(room)` asks connected peers to share the room's events; once they arrive, `engine.join(room)`. A peer shares them only if it gave this person a preview of the room and the room is open when asked. So in an open room a person holding the link sees its history before their join lands; joining needs the events, and once joined they would see the same. A room that is not open shares nothing: a member must invite them.
- `transport.reachability(room)` answers, for each other member the room lists as invited or joined (hex): `direct` when a device of theirs is a proven connected peer, `members` when none is but another member of the room, or another device of this identity, is connected and may relay, and `none` when this device reaches nobody who could. `members` cannot promise the relaying member reaches them: a peer does not know whom its peers reach. `transport.onReachability(listener)` hears each change of connected peers; ask `reachability` again then. A page can say why a message waits.
- `transport.typing(room, on)` tells the room's connected members this identity started or stopped typing; `transport.typingIn(room)` lists who is typing now (hex), and `transport.onTyping` hears `{ room, identity, on }`. A notice is accepted only from a proven peer that may see the room, lasts `typingFor` (6 seconds) unless renewed, and is never stored or ordered: it is not an event. Renew it every few seconds while typing.
- `engine.state(room)` answers the room's settings now: `name`, `description` and `picture` (content addresses, or null; fetch the bytes with `content`), `open` (anyone holding the room may join), `power` (what each of `invite`, `kick`, `ban`, `unban`, `send`, `setPower`, `redact` needs, and `settings`, the power to change settings) and `direct`. A setting never changed holds the kernel's default (`Comms.Settings::defaultOf`): sending and inviting 0, the rest 50, invited only. Each change is an event (action 10) in `timeline`, so a page shows it in the conversation. A timeline event's numbers are read from 64-bit words: `granted` is a BigInt, so compare it with `Number(event.granted)` or `50n`.
- `engine.changeSetting(room, setting, value)` changes one setting by event: `name`, `description` or `picture` with the bytes (stored; the event carries their address) or null to clear, `open` with a boolean, `power.<action>` with a number. The kernel decides (`Comms.Settings::changeComposes`): a joined member with the power to change settings, never to a power above their own, and in a direct room only the name, description and picture. A peer judges a received change the same way against its parents. Refusals: `unknown room`, `unknown setting`, `malformed`, the send rule's `banned` or `not joined`, `needs power` below the room's settings power, otherwise `not allowed` (naming the reason is host code; the rule is the kernel's). `engine.mayChangeSetting(room, setting, value)` answers whether it would be accepted now; it stores nothing, so asking with the bytes or with null is the same. A name, description or picture a change names is served to every member who may see the room, as a message's content is, and redacting the change withdraws it.
- `engine.mayRedact(room, event)` answers whether `redact` would be accepted now: the kernel's answer on the redaction this identity would send. Show a Delete control from it. It throws `unknown room` or `unknown event`.
- `engine.redact(room, event)` redacts an event of the room. The kernel decides (`Comms.Redact::composes`): a joined member with the power to send redacts their own event, and another member's only with the room's redaction power, its `power.redact` setting (50 by default). A peer judges a received redaction by the same rule against the redaction's own parents, and holds it until the event it redacts arrives. The event stays in the order and the graph; its content is no longer shown or served (`carries`). Refusals: `unknown room`, `unknown event`, the send rule's reason (`not joined`, `banned`, `needs power`), or `not allowed` when only the redaction power is missing.

## Whose key is whose

A device's address is the BLAKE3 of its raw P-256 public key (65 bytes, uncompressed), so a key checks itself against the device an event names. What binds a device to a person, until Prism ID does (`docs/DESIGN.md` decision 19), is how its key arrived. The device book in `trust.mjs` learns a key in exactly three ways:

1. **Accepting an invite link.** `book.invite(base)` returns `<base>#uc1.<identity>.<device key>.<token>` (base64url), to share as a link or QR. `book.accept(link)` records the inviter's key: you trust whoever gave you the link.
2. **The invitee's first proof.** The link's token is one-time. When the invitee connects, its proof carries its key and a ticket, BLAKE3 over the token and the inviter's fresh nonce; the inviter records that key for the identity claimed and spends the token. The inviter trusts whoever it gave the link to.
3. **A vouch.** A person's trusted device signs a new device's address with `book.vouchFor(newRawKey)`; the new device opens its book with that vouch, and peers who know the first device accept the second.

4. **An introduction** (decision 20). When two proven peers share a room, each passes on the keys it knows of that room's other invited or joined members. A key is accepted only from a peer that is a joined member of that room, only for a person the room lists (or, in an open room, anyone: a link joiner is vouched for before its join arrives, and an introduction is recorded before any event that peer sends after it), and its device is its own BLAKE3. So in a group you trust whoever let you in to vouch for who else is there. A peer sends introductions when it first offers a room, and again to every peer that may see the room whenever an admitted event changes its members. An introduction that names a room this device does not hold yet, or a sender or person it does not list yet, is kept (at most 200, oldest dropped first) and judged by the same rule after each admission in that room, so a person invited while everyone is connected is introduced without a reconnect.

Nothing else adds a key: a peer that knows someone's identity but holds no link, and shares no room with anyone you trust, is refused. `book.onLearn` hears each device learned; `saved` and `save` keep the book across reloads.

## Verifying a contact

`safetyCode(hash, mine, theirs)` answers the 30 digits both people see; `verifyLink(identity)` is what a person
shows as a QR and `linkNames(link, identity)` whether a scanned one names the id held for them. Once they
match, the page keeps `verifiedRecord({ identity, devices: signer.devicesOf(hex), at })` with the person's own
data (`frame.appChannel`, decision 32): the engine stores no mark and tells no one. `verificationStands(record,
signer.devicesOf(hex))` is false once none of the devices from then is still the person's: a recovery from a
kit removes every other device, so a stolen kit ends the mark. So does a person who replaces their only
device; the page asks to verify again. `devicesOf` knows only devices that have proven themselves to this
device, and a removal only once the relay has told it (decision 25). Sending only to verified people is the
page's choice: the engine wraps keys to every holder as before.

## Sending, and what is sent

- `send` and every other call reject with a named `reason` when refused (below); nothing is kept.
- An admitted event of this identity is **sent** once a proven peer holds it, or it went to one over an open channel (`transport.delivered(address)`, `transport.onDelivered`). Until then it is in `engine.outbox()`, `{ room, address }`, oldest first.
- The outbox needs no storage: after a reload or a lost connection, the sync on connect sends a peer every event it lacks, and the outbox empties as peers take them. `engine.retry(address)` announces one again.
- Connection: `transport.status` is `offline`, `connecting` or `online`, with `transport.onStatus`.
- One tick is honest at **sent**. Read and received are not tracked yet (receipts).

## Connecting two browsers

```js
const own = { identity, ...(await newDeviceKey()) };
const book = deviceBook({ hash, own, saved: load(), save });
const transport = webrtcTransport({ rendezvous: ntfyRendezvous(), signer: book, verdict: book.verdict, hash, store });
const engine = open({ identity, device: book.device, kernel, hash, store, signer: book, verdict: book.verdict, transport });
await engine.restore();
await transport.start();
transport.onStatus((status) => show(status)); // offline, connecting, online
```

`open` binds the transport to the engine. The transport listens on a meeting topic for each room it holds, for its own identity, and for each invited or joined member's identity, so creating a direct room with someone is how to reach them. The relay is best effort: an offer or answer can be lost, for instance when a reply comes before the other side's stream is listening. A peer not proven within `setupWithin` (15 seconds by default) is dropped, and the next hello sets it up again. When two peers meet, each proves its identity by signing the other's nonce with a device key (checked with the same `signer` and `verdict` as events), then they exchange the addresses each holds per room and send what the other lacks. A room's events go only to a peer the room lists as invited or joined, or to another device of the same identity. New events follow as they are admitted, and every member relays what it admits. Everything a peer sends goes through `engine.receive`. `host/transport.test.mjs` runs two Chromium pages through a local server that speaks ntfy's subset.

## Refusals

The invitee reaches the inviter with `transport.reach(book.accept(link))`, and either may then create the direct room (`createDirect`): the other is a member, so the transport shares it.

A refused call rejects with an error whose `reason` names the cause. From the kernel (`Comms.Reason`): `banned`, `closed`, `not joined`, `needs power`, `not allowed`, `unknown action`, and `direct` for an invitation in a direct room. `needs power` means the sender is below the room's required power for that action (its `power` settings); a member who tries to remove or change someone of equal or higher power hears `not allowed`, whatever the required power, since that rule is about the two members (`cannotRemoveEqualOrHigher`). From the host's own checks: `unknown room`, `a direct room names a target` (`createDirect` without one), `malformed`, `content` (the kernel refused the content), `unknown event` (`retry` or a timeline's `before` names no event held), `limit` (a timeline window outside 1 to 1,000), and on receipt `tampered` (the address does not match the bytes), `signature`, `device`, or `not allowed`. A received event whose parents have not arrived is held, not refused: `{ held: true, reason: "parents unknown" }`.

## Not done

- **Restoring re-verifies.** `engine.restore()` rebuilds every room by admitting each kept event again, parents first, so a reload costs one signature check and one kernel answer per event. A page passes `browserStore(hash, { name })` to `open` and calls `restore` once.
- **The member relay, and its limits.** Two peers with no direct path between them (strict NATs, different networks) exchange everything through a member both can reach: events, because every member relays what it admits to the members it reaches; and content, through `transport.fetch`, which asks connected peers and, when none holds the bytes, asks again for a consenting member to fetch them one hop on. Two things cross whatever the switch says, because they are what being a member means, not forwarding: events, and a member's own copies of content, which it serves to any member who may see the room. What the switch adds is fetching, for another member, bytes this device does not hold itself. A member forwards that way only with the person's consent (`webrtcTransport({ forward: true })` or `transport.forwarding(on)`, off by default) and as the kernel allows (`Comms.Reach::mayForward`, through `engine.mayForward`: a joined member, no direct path), passes the bytes on without keeping them, and the asker checks them against the address. One hop only; typing notices are not forwarded. It does not connect two people when no device that both reach exists: two phones on mobile data, with no member's computer open, still do not meet. Until encryption, a forwarder is a member and could read what it forwards anyway.
- **Meeting topics come from the room address in a room that is not sealed.** Anyone who has seen its address can derive its topic and see when its members set up connections, and the offers carry their network addresses.
- **Rooms.** A group room's creating event carries a random salt in its content field, so each room has its own address. A direct room has none: creating a second one with the same person gives the first (`findDirect`).
- **Who hears what, when.** A peer is offered a room's keys and history when it is proven, and again the moment an admitted event lets it see the room (an invitation), not only at the next meeting. A member who is removed or banned is sent the event that removed it, and nothing after.
- **A concurrent ban (soft-fail).** An event that cites the room as it was before a ban is admitted against its own parents, so every peer keeps the same graph. A message, edit or reaction whose sender a permitted ban removed, and which is neither an ancestor of that ban (the one who banned had seen it) nor a descendant of it (written after an unban), was written as the ban was: `messages` and `unread` leave it out and `timeline` marks it `softFailed: true`. The rule reads only the graph, so every peer holding the same events hides the same ones, where Matrix judges against the state at arrival. A banned member's concurrent redaction or settings change is still applied as the fold allows: soft-fail covers messages, edits and reactions only.
- **Sync sends every address a room holds** when two peers connect, so the first exchange grows with history.
- **Prism ID, and its limits.** A session travels once per peer: in the proof, and before the first event or receipt a peer passes on that names it, so a relayed event verifies where its sender was never met. An event is checked as of its session's signing, so a session signed before a removal still checks; the verdict refuses that device once the relay tells this peer of the removal (asked at most every five minutes; the relay holds it for 30 minutes), and peers may disagree until each hears it. The engine has no device screens: the frame lists, links and removes devices. `trust.mjs` stays for pages without the frame and for the tests.
- **Sealing, and its limits.** With `keys` (`open({ ..., keys: (holders) => keyring({ hash, signer, verdict, identity, device, seed, recipients: holders, saved, save }) })`, host/keys.mjs), message content is sealed before it is addressed (decisions 27 to 30): each sender makes its own secret per room and epoch, wraps it with X-Wing to every device of every member the kernel says holds that epoch (operation 4), and seals with AES-256-GCM. An epoch is counted here as the permitted changes of membership in the fold order, and each member's epochs of joining and leaving with it: the kernel answers only who holds a given epoch. A removed member gets no later secret and a joiner none from before (history is never shared: no room setting shares it yet). A message whose key has not arrived keeps its place in `messages` as a row `{ address, sender, locked: true }` and is counted in `locked`; unsealed message content is refused, so no peer can downgrade a room. The page keeps the 32-byte `seed` sealed to the person's Prism id (`frame.workspaceKey()`) and the wraps to its device (`save`), so its keys open after a reload. `encryption(room)` says whether a room's messages are sealed and the epoch this device sees. A room's name, description and picture stay readable (decision 30). Records and wraps travel like sessions: in the proof, with introductions, with each room offered, and on to every peer that may see the room.
- **Meeting topics.** A sealed room meets on topics derived from the secrets of its current epoch (one per sender, the BLAKE3 of a label and the secret, then the hour), so only the epoch's holders can name them and a removed member cannot follow the room's later meetings. Each member makes its secret for an epoch as the epoch begins, so the others can meet it there before it writes. A room's address no longer names any topic. People still meet on each other's identity topics, which anyone who knows an identity can derive: they tell when a person is online, not which rooms they meet in.
- **Content by address.** A peer serves content by address only to a proven peer that may see a room in which an admitted message names it. Once an event is redacted its content is no longer served, fetched or kept: each peer deletes it from its store (`store.delete`) when it admits the redaction, unless another unredacted message names the same bytes. A copy taken out of the engine before that, by a page or a peer that has not yet admitted the redaction, is beyond its reach.
- **Three rules are computed here, not asked.** An event's depth (`Comms.Fold::depthOf`, proved in
  the model; that this code matches it is tested, not proved); a member's standing at creation; the
  power a change of power leaves. Each is marked in `engine.mjs`.
- **Authorising events are never cited.** State is the fold of an event's ancestors.
- **Cost.** An event that lands last costs one step. One that lands earlier refolds the room.
- **`browser.test.mjs`** runs the browser store in Chromium in the browser workflow (`try-page.yml`): what it keeps survives a reload, and a cleared database is reported as evicted.
- **The tests run in the gate** (`just host`, part of `just vv`) against the holo the same run builds.
