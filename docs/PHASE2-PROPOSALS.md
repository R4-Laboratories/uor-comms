# Proposals for the client's Phase 2

Written 2026-11-26. The owner adopted all six the same day; P1 and P4 are built (decisions 34 and 35), the rest are not. Five gaps stand between the engine and Holo Messenger's Phase 2 that no one can build
until the owner rules: verifying a contact, spaces, asking to join, recovering room keys, and push. A
sixth, reporting a message, falls out of the third. Everything here is a **proposal**. Nothing is in the
model or the host, and `docs/DESIGN.md` is unchanged.

Each proposal says what it adds to the model, the host and the page, what would be proved, what could
only be tested, and what it cannot do. Item counts are from the client's inventory
(`docs/inventory/holo-messenger-inventory.md` in holo-messenger, tagged phase 2).

## A. Summary

| # | Gap | Items | Model change | Recommended |
|---|---|---|---|---|
| P1 | Verifying a contact | 17 | none | A code two people compare; the mark is private to the verifier |
| P2 | Spaces | 30 | one setting, two kinds of content | A space is a room whose rows are links to rooms |
| P3 | Asking to join | 13 | who may join takes a third value | A signed note to the room's moderators, not an event |
| P4 | Room-key recovery | 8 | none | Each person keeps their own copies of keys, sealed to their id, with the room's members |
| P5 | Push | 3 | none | Wait for the always-on member node; until then, notify only while the app is open |
| P6 | Reporting a message | 4 | none | The same signed note as P3 |

Three of the six need no change to the model. None adds a server. P5 is the only one that cannot be met
in full, and the reason is outside this repository.

## B. P1: verifying a contact

**The fact that shapes it.** A Prism id never changes: removing a device rotates the id's key, and
recovery restores the same id (`identity/README.md`). So there is no "their key changed" event as in
Signal or Matrix. The only question is whether the id you hold for a person is the id they hold.

**Proposal.**
1. Two people compare a code derived from both ids: BLAKE3 over a label, the lower id, then the higher,
   shown as 30 digits in six groups and as a QR. Each side computes the same code. Scanning the other's
   QR compares it without reading digits.
2. The verified mark is the verifier's own record: "I compared codes with this id". It lives with the
   person's other private data (decision 32), so it shows on all their devices and nobody else learns
   whom they verified. It is not a room event.
3. The mark is withdrawn, and the page says why, when the contact's id is recovered from a kit: that is
   the one way an id changes hands. A device linked from a device already in the id is not a warning.
4. "Send only to verified people" is a setting of the page: it refuses to send in a room with a joined
   member the person has not verified. The engine wraps keys as it does now.

**Adds.** Host: `safetyCode(a, b)`, and a way to hear that a contact's id was recovered. Model: nothing.
Page: the compare screen, the badge, the warning.

**Proved, tested, assumed.** Nothing to prove: no decision about a room changes. Tested: both sides
compute one code; a different id gives a different code. Assumed: BLAKE3, and that two people who compare
do it over a channel an attacker does not control.

**Limits.** A stolen recovery kit with no guardian takes the id over, and the id stays the same. Point 3
is the only sign of it, and it needs the host to see a recovery in a contact's log. Whether the frame
exposes that for another person's id is **not verified**.

## C. P2: spaces

**Proposal.** A space is a room. `docs/DESIGN.md` already says "directories are rooms like any other".
1. A setting marks it: key 7, 0 or 1, on the pattern of who may join. It is readable in the link
   preview (decision 30), so a person sees "a space" before joining.
2. A child is a row: two more kinds of content, "lists a room" and "unlists a room", each naming the
   child room's address. For each child the last of the two in the fold order decides, as for pins. A
   sub-space is a child that is itself a space.
3. Who curates is the room's existing power to send. A space sets it to 50, so admins list rooms and
   members read the list. No new permission.
4. A member of the space who is not in a child sees its name, picture and size by the existing link
   preview, served by any space member who is in the child.
5. "Members of this space may join this room" is met without a new rule: the joiner's device asks, and
   the device of any child member who also holds the space checks the space's member list and sends an
   ordinary invitation. Inviting needs power 0 by default.

**Adds.** Model: setting 7; two kinds in `Comms.Content` with the shape of a pin. Host: `children(space)`,
the automatic invitation. Page: the space bar, the space view, filters, unread summed over children.

**Proved, tested, assumed.** Proved: the setting is 0 or 1 and off by default; a child row names a room
and says nothing more. Tested: which rooms a space lists; the automatic invitation. Not modelled: that a
listed address is a room at all.

**Limits.** Point 5 needs a member of both rooms online. A rule in the kernel instead ("joined in space X"
as a condition of joining Y) would make a join depend on events of another room, which a peer of Y may
not hold; admission would stop being the same on every peer. That is why it is not proposed.

## D. P3 and P6: a signed note to a room's moderators

**The problem with an event.** A person asking to join is not a member, holds none of a closed room's
events, and so cannot cite parents; sharing the events so that they can would leak the room. A report
has the opposite problem: as a room event its sender and its existence are visible to every member,
including the person reported.

**Proposal.** One mechanism for both: a signed note, sealed to the devices of the members who hold the
power the note concerns, carried by members as read receipts and wrapped keys are (decisions 22 and 29).
It is never a room event and never in the order.
1. **Asking to join.** Who may join takes a third value: 2, ask. The preview then says so. A person
   holding the link sends an ask (their id, at most 200 bytes of text). It reaches members with the power
   to invite. Approving is an ordinary invitation, which the kernel already judges; the asker then joins.
   Declining is a second note, so other moderators stop seeing the request.
2. **Reporting.** A member sends a report (the event's address, at most 500 bytes of reason). It reaches
   members with the power to redact. Acting on it is an ordinary redaction, kick or ban.

**Adds.** Model: `whoMayJoinIsZeroOrOne` becomes zero to two; that a join into an asking room still needs
an invitation is already `closedRoomNeedsInvite`. Host: the note, its sealing, relaying and store. Page:
the ask screen, the requests list, the report dialog and its inbox.

**Proved, tested, assumed.** Proved: nobody joins an asking room without an invitation. Tested: a note
reaches only its moderators; a note from a device that is not its sender's is refused. Not modelled: the
list of pending requests. Two moderators may see different lists until their devices meet.

**Limits.** Anyone holding the link can ask. One pending ask per id and room, and a moderator's block
list, bound it; that is rate limiting by convention, not a proof. A report tells the moderators who
reported.

**Alternative, not recommended.** A sixth member status, "asked", with its own action. The request would
be part of the room's proved state. It reopens `Comms.Rules`, `Comms.Member`, `Comms.State`,
`Comms.Queue` and `Comms.Reason`, and still needs an answer to how a non-member cites parents.

## E. P4: recovering room keys

**Today.** A sender wraps its secret to each device of each holder (decision 28). A new device of yours
is caught up when each sender's device is next online (`host/keys.mjs`). If a sender never returns, their
old messages stay locked on your new device. After recovery on a fresh browser, everything is locked
until senders return.

**Proposal.** Each person keeps their own copy of every secret they hold, sealed to their own id.
1. When a device opens a secret, it also seals it under a key only its id's devices hold, and hands that
   sealed copy to the room's members to keep and pass on, as wraps are.
2. A new or recovered device asks the room's members for its id's sealed copies and opens them.
3. Who may hold a secret does not change: the copy is for a person who already holds it
   (`Comms.Epoch::holdsKey`). A removed member's copies stop at their removal, as their wraps do.

**Adds.** Host: the sealed copy, its relay and store; a `vault` the page supplies, as it supplies the
keyring's seed today. Model: nothing. Page: nothing a person sees, except that history is there.

**Proved, tested, assumed.** Nothing new to prove. Tested: a second device with no sender online reads
history; a removed device's copies stop. Assumed: the sealing key.

**Limits.** Whoever recovers the id reads its history; that is what recovery means, and it ends forward
secrecy for every epoch copied. The open point is the sealing key. `frame.workspaceKey()` is made at
random in a browser and carried when that browser joins or recovers an id (`identity/PROTOCOL.md`). Whether
a recovery from a kit on a browser that never had the id brings the same key is **not verified**. If it
does not, the key must come from something the kit restores, and that is a question for Prism ID.

## F. P5: push

**What is possible.** A closed app on a phone is woken only by the vendor's push service
(`docs/CEWP-INSIGHTS.md`, section E). Web Push works the same way: the browser's own push service wakes
a service worker. That service is a third party that sees timing and an endpoint, not content: the same
standing as ntfy.sh in decision 12.

**Who sends the push.** Someone must call the push service when a message waits. A member's browser
probably cannot, since push services do not accept calls from web pages (**not verified** per vendor).
The always-on member node of decisions 8 and 15 can: it already may hold mail
(`Comms.Reach::mayHoldMail`), so it knows when a member has mail waiting.

**Proposal.** A device gives its push subscription, sealed, only to nodes the kernel allows to hold its
mail. A node that holds mail for it sends an empty push. The service worker wakes, syncs, opens the
message on the device and shows the notification. The push carries no content and no sender.

**Recommended for Phase 2.** Do not build it yet. The member node does not exist: the host runs in a
browser, and a headless node is its own piece of work. Until it does, notify while the app or an
installed copy of it is open, and say so plainly in the client.

**Limits.** With no member node in a room, nobody is woken. On iOS, Web Push works only for an app added
to the home screen.

## G. Decisions for the owner

1. **P1.** Adopt a compared code with a private mark? And withdraw the mark when a contact's id is
   recovered, if the frame can show it?
2. **P2.** Adopt "a space is a room of links"? And restricted join by automatic invitation, which needs a
   member online, in place of a kernel rule?
3. **P3 and P6.** Adopt signed notes to moderators for asking to join and for reports, in place of a
   sixth member status?
4. **P4.** Adopt self-kept sealed copies of keys, on by default, accepting that whoever recovers an id
   reads its history?
5. **P5.** Accept a vendor push service as a carrier of empty signals, as ntfy.sh is? And defer push
   until the member node exists?
6. **Order.** By what they unblock: P2 (30 items), P1 (17), P3 (13), P4 (8), P6 (4), P5 (3). P1 and P4
   touch no model and can start at once; P3 and P6 share one mechanism.

## H. Not verified

- Checked since, 2026-11-26. P1, point 3: the frame does not show a page a recovery in another person's
  id. The host does see which devices sign for a person and which were removed, so the rule built is that a
  verification ends when none of the devices from then is still theirs (decision 34).
- Checked since, 2026-11-26. P4: `frame.workspaceKey()` is made per browser and does not follow a recovery
  to a fresh browser. The id's private boundary key does (`sealPrivate`, `openPrivate`), but the frame gives
  a page no way to seal with it. The engine side of P4 is built against a `vault` the page supplies
  (decision 35); the real vault waits on the frame.
- Whether any browser push service accepts a call from a web page (P5).
- The item counts are the client's inventory as read on 2026-11-26; some items sit in two groups.
- Nothing here was built or run.

## I. What was built, and three more proposals

Built since (each in its own pull request, none a change to this file's proposals): P1 as decision 34, P4 as
decision 35, P2 as decision 36 with the automatic invitation, P3 and P6 as decision 37. P5 is deferred as
recommended. Presence was built opt-in, as a notice by choice.

Three gaps remain in the engine that no one has ruled on. Each touches `Comms.Rules` or a ruling, so none
was built.

**P7. Lowering your own power.** Today nobody changes the power of a member of equal or higher power
(`cannotChangeEqualOrHigherPower`), themselves included. So an owner cannot hand a room over: they can raise
someone to their own power and cannot come down. Proposal: a new action, "step down", whose subject is its
sender: a joined member sets their own power to any value below it. It adds one rule and one kernel
question, and changes no existing theorem. Without it "transfer ownership" in the client can only mean "add
a second owner".

**P8. Muting a member.** The rules have no way to silence one member: sending needs the room's power to
send, the same for everyone. Two ways. (a) A soft mute: a moderator's signed mark, and every peer hides
what the member writes from then until it is lifted, as a banned member's concurrent messages are hidden
today. Host code, no rule; the member's events are still admitted and kept. (b) A hard mute: a member flag
the permission rule reads, so a muted member's sends are refused. That adds an input to
`Comms.Rules::permitted` and reopens every proof that uses it. Recommended: (a), stated plainly to the
person as "hidden for everyone", not "blocked".

**P9. A read marker per thread.** Decision 22 gives each person one marker per room. `unread` now counts a
thread's unread messages apart, but reading the room past a thread reads the thread. A marker per thread
would be a second kind of signed marker naming the thread's first message. Recommended: leave it until the
client shows that people miss it; it doubles the markers kept and passed on.

Not proposed: a name per room for a person (the client's `/myroomnick`). A profile is one signed record per
person (decision 31); a second name per room would be new state for one command.

