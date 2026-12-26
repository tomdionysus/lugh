# Lugh on the stack's cluster model

**Status: designed 2026-12-26. Being built on `feature/cluster-model`, off `feature/p8-registers`.** It answers to Dannan's
consolidated design, draft 4g (section numbers below are that document's). Where it differs from the P8 designs of 2026-12-24 and 2026-12-25,
this one wins. It replaces the draft on two directories meeting: clusters never merge.

## The data

| Space | Kind | Holds |
|---|---|---|
| `lugh/scope` | merged, keeping both | people, groups, memberships, grants, applications, policies, consents, genesis |
| `lugh/names` | decided | `user/<name>`, `email/<address>`, `group/<name>`, `prefix/<prefix>`: the id of the record that holds it |
| `lugh/numbers` | decided | the next `uidNumber` and `gidNumber`, and which number each record has |
| `lugh/uses` | decided | a factor's last one-time step, or its spent recovery slots |

Every decided change is of one key, so Lugh needs nothing of 4.7's rule for several keys.

## Unique values (3.7)

A claim is a value and the **stamp of the change that asked for it**; the decided key holds `<id>/<stamp>`. A record carries, for each unique
value, the value itself with its stamp and what settling knows of it (`Claimed`, `lugh/directory/claimed.h`):
- `held`: a set, the claims known to be this record's.
- `lost`: the value whose claim is known to be another record's.

A value is **confirmed** when `held` has a claim to it asked for no earlier than the value was set, **lost** when `lost` equals it, and otherwise
**unconfirmed**. `held` is a set because one stamped value is not safe: two nodes that rename one person apart would each win a claim, and
the merge would forget one. Setting a lost value again asks for it again.

The stamp is there because a value may be given up and taken back by one record (draft 4g, 3.7). With it, a node can tell whether its copy of
the record is later than the claim or the claim later than its copy. A claim is **past** when the record's value was set later than the claim
was asked for: nothing in any copy counts on it from then on, since even the same value taken back is unconfirmed until it is claimed with its new
stamp. So only a past claim is ever removed or handed to another, and a node with an older copy frees nothing that anybody was shown as confirmed.

There is no random part. Two nodes that ask for one record's value ask with the same text, so the second finds the claim it wanted; and a past
claim that a slow node makes again counts for nobody.

Nothing is rewritten when a name is lost: the marked name is worked out from the record, `<name>~<the first 12 digits of its id>`. A name may not
contain `~`, so nobody can register a marked one.

The record's version (its ETag) leaves out `held` and when the record was last written, so that settling never refuses the edit that
follows a creation. A lost value stays in it.

- **Creating and renaming** refuse a name that a live record on this node has, as today, and wait for no other node. The answer says that the
  name is unconfirmed.
- **Looking up** finds the record that holds the value, if one does. Otherwise it finds the only live record that has the value and has not
  lost it. Two unconfirmed ones are ambiguous and refused, as today.
- **A person whose name is lost** counts as disabled wherever Lugh asks, so nothing that checks for a disabled person needs a second rule.
  Only a rename clears it; enabling is refused and says so. Their rights and what they own stay.
- **A lost address** only stops being a way to sign in: the person still has their name. It is left out of LDAP's `mail` and of the `email`
  claim, which would reach or match the person who has it; the API still shows it, so that an administrator sees what to replace.
- **A lost group name** changes what the group is called and nothing that it grants.
- **A lost api prefix** leaves the api not served, as an ambiguous one is today.

## What is shown

The API gives a user, a group and an application `marks`, always present: `name_unconfirmed`, `name_lost`, `email_unconfirmed`, `email_lost`,
`prefix_unconfirmed`, `prefix_lost`. They are named values, as the model asks, and `number_pending` joins them with the POSIX numbers. The
dashboard says each in a sentence, does not offer a lost value back for editing, and offers no Enable to a person without a name. LDAP shows
the marked name.

## Settling claims

One component on every node, `Claimant`, reads the view, finds the records with something undecided and settles each. It runs after a local
change, when the view moves, and when this node becomes able to decide. Any node may do any record, and doing it twice does no harm.
Passes run one at a time. While something is left and no news comes, the next is after 1 second, then twice as long each time, up to 30.

1. The value is neither confirmed nor lost: claim `<kind>/<value>` for this id with the value's stamp, if nobody has it.
   - Taken: the claim is written in `held`.
   - This id's already: written in `held` if it was asked for no earlier than the value was set; otherwise replaced by compare-and-set with the
     later one.
   - Another id's, whose record is removed: taken over by compare-and-set on that claim. A removal is for good, so this is safe.
   - Another id's, whose record is not here: nothing is done. It has still to arrive, and only a removal's marker says that a record is gone.
   - Another live record's, which has the value: this one goes back to a value it still has a claim to, if no other record asks for that one;
     otherwise `lost` is written. The value it goes back to is taken back like any other, and confirmed by the next pass.
   - Another live record's, which no longer has the value, even if its new one is not decided yet: taken over by compare-and-set if the claim is
     past in this node's copy. If it is not, the claim is later than the copy, and nothing is done.
   - No majority, still arriving, a change pending, the outcome not known, or a claim this node cannot read: left for the next pass.
2. `held` has a past claim, and the record's own value is confirmed or empty: the decided key is removed if it still has that very claim, and
   then the claim goes from `held`, for good. It is done in the pass that confirms the new value.
3. A person or a group without a number, where a range is configured: a number is taken from the counter and written.

What was won is always written, even if the record has been renamed meanwhile: it is then a claim to give up, not one that nobody remembers.
A loss is written only if the record still has the value that was asked about.

The claim is decided before the record says so. A node that dies in between leaves a claim that the next pass finds is this id's, or, if the
record was renamed first, that the next record to want the value finds and is handed.

The claim is removed before `held` forgets it: a node that dies in between leaves a claim that the next pass finds already gone.

The decided key is `<kind>/<value>`, with kinds `user`, `email`, `group` and `prefix`, and its value is `<id>/<stamp>`, the stamp in decimal, split at
the last `/`.

A removed record's claims are not given up by its removal: they are taken over when somebody wants the value, while its marker lives. A claim
later than every copy that is left (its write was lost with its node) waits, and is freed by an operator's act.

### An api's prefix

It is claimed as a name is, with two differences, because a prefix is never given again: whoever had it may have grants and tokens still about.

- It never changes, so it is never outgrown and never given up. A removed api keeps its prefix and its claim.
- The claim of a removed api stands. A newcomer that finds it has lost, where a person's name would be taken over.

An api removed before its prefix was decided is still settled, so that the prefix is given even then. If another was made with that prefix apart
from it at the same time, whichever is decided first has it.

Making an api refuses a prefix that this node knows was given, and waits for nobody. Until the prefix is decided the api is served, unless this
node knows that another has it (a removed one included), or that another live one wants it and neither has it: then neither is. One that has it is
served whoever else wants it. One that lost it is not served and says why, and since a prefix cannot be edited the remedy is to remove it and make another. The loss is audited as
`app.prefix_lost`.

A rename that loses goes back to the old name because the model says so (draft 4g, 3.7): "the thing keeps its old name until the new one is decided
its own, so that a rename that loses goes back to the name it had; except where another thing asks for the old name, which is then let go at
once, and a rename that loses after that is kept under a marked name like any loser". An address does the same. It is a change of the record as
its readers see it, so its version changes, and it is audited as a loss that names both.

Only a loss is audited (`user.name_lost`, `user.email_lost`, `group.name_lost`, by `system`), because it takes something from somebody. A claim
written, or given up, is bookkeeping: `Changes` skips the entry of a change that names no action.

`Claimant` is one pass, which settles what it can and answers how many are left. `Passes` (`lugh/core/passes.h`) runs it when told of a change, and
again on a timer while any are left.

## Numbers (3.12)

Two kinds of decided key, each changed by compare-and-set: no lease, no batch.

| Key | Holds |
|---|---|
| `number/user`, `number/group` | `<next>/<id>`: the next number to give, and the record the one before it was given to |
| `number_of/user/<id>`, `number_of/group/<id>` | the number the record has, for good |

Every node hears of a new record at the same moment and sets out to number it, so two nodes on one record is the usual case and not a rare one.
A number written by whoever stamps last would change after LDAP had shown it, and files belong to numbers. So the cluster decides which
number a record has, once, and only then is it written into the record.

To number a record:

1. Read `number_of/<kind>/<id>`. A number there is the record's: write it.
2. Read the counter. If the record it names is this one, the number before `next` is this record's: go to 4. This takes up a number whose
   outcome nobody heard, and saves a second node from spending another. Not so if that number is outside the range, or is not past the
   highest any live record here has: a counter behind the directory names numbers that may be somebody's. Then 3.
3. Take the greatest of `next`, the start of the range, and one past the highest number any live record here has within the range. Past the range's
   end, no number: the range is used up. Move the counter on from what was read. Declined, back to the test in 2 with what stands; not
   known, stop: the next pass finds out by 1 and 2.
4. Set `number_of/<kind>/<id>` from nothing. Declined, what stands is the number, and the one taken is passed over.
5. Write it into the record, if it is live and has none. The record's version does not change: whoever just made it may still send their edit.
   The time it was last changed does, since the entry LDAP shows has.

Taking the highest number here into account every time covers a set re-formed with a loss, without having to hear that one was.

How it is built:

- A person or a group is made without a number, on any node, and the API marks it `number_pending` where a range is configured. LDAP shows it as it
  shows anyone without one: no `posixAccount` until the number is there. A service never has a number, nor the mark.
- `PosixNumbers::give` is one pass over the records without a number, oldest first, people and then groups. A range used up stops its own kind only.
- `Claimant` runs that pass after the names, on every node, and its wait and its news serve both. A range used up is logged once, and does
  not keep the wait going: only a configuration change helps.
- `allocate_numbers`, the operator's act, is the same pass, answered with what it did and audited.

One number on two live records, which a set re-formed with a loss can leave: two people with one number have each other's files, so the older
account keeps it (made first, to the second, the lower id breaking a tie), and the other is given a new one, logged and audited (the maintainer, 2026-12-26).

- Whose it is follows from the records alone, so every node says the same as soon as it has both, asking nobody. The image reads the other out without
  a number, and with the one it had in `number_lost`. LDAP and the API then show the older account as before and the other as anyone whose number is
  pending: a cut-off node, or a range used up, takes nothing from the older one.
- The pass numbers it with those that have none, in the same order and by the same steps. `number_of/<kind>/<id>` may still say the old number: that
  counts as nothing decided yet, and step 4 is then set from what stands there. Any other number there was decided since, and is written.
- Step 5 writes over the number it lost and no other. The record's version does not change; the audit and a warning name both numbers, since the
  files the account made still have the old one, and only an administrator can tell whose each is.

## Readiness

From the model's rule 1 and the node's states (section 5). `/ready` answers 200 for ready and degraded.

| The node | Says |
|---|---|
| has no report yet, or has not loaded the directory, or none has begun | not ready |
| is behind a holder it reaches | not ready: another node can answer better |
| is not behind, but it and those it reaches are not most of the set | degraded: it serves, and what must be decided waits |
| is caught up | ready |

A node that reaches nobody is behind nobody. `Reach` is Lugh's own form of the states, so that the rule does not change when Dagda's do.
Dagda 0.9 reports only when `caught_up` changes. So a node that was behind one that then goes away stays not ready until it is caught up,
and one cut off that comes back behind stays degraded meanwhile. The states of version 10 are each told, which ends both.

## What a refusal says

The model refuses by name (section 5), and a refusal at once means that nothing was done and nothing may yet land. Two things must reach the caller:
that the thing was certainly not done, and what it waits for.

- `Fault::unavailable` is "not done, ask again"; `Fault::timed_out` is "not known, it may have been done or yet be". No port of Lugh's answers
  `unavailable` for an outcome it does not know. `RegisterUses` and `RegisterSpace::commit` did (the latter `failed`), and no longer do.
- What it waits for is a `Waits` (`core/waits.h`), by the model's own names: `no_majority`, `not_founded`, `no_entry`, `joining`, `arriving`,
  `not_caught_up`, `change_pending`, `directory_recovering`. It travels as the whole message of an `unavailable`, and `waits_of` reads it back only
  from exactly one of those names. Outcome is the stack's one type, so it gets no field of Lugh's; every other `unavailable` message stays in the log.
  When the pin carries Dannan's `cluster/reason.h`, `Waits` becomes those of its `Reason`s that end by themselves.

| Answer | Status and code (web standard 1.3) |
|---|---|
| `unavailable`, `no_majority` | 409 `no_majority`: not made |
| `unavailable`, any other name | 503 `unavailable`, `Retry-After`, with the name as `reason` beside `code`: not made |
| `unavailable`, no name | 503 `unavailable`, `Retry-After`: not made |
| `timed_out`, `cancelled` | 503, their own codes: may have been made |

`no_majority` has no `Retry-After`, since a majority does not come back by the clock. A program reads the name; `message`, LDAP's diagnostic,
`/ready` and the console carry words (`waits_said`, `said`). A node with no head, or no view loaded, is `arriving`: it cannot tell a directory
nobody made from one it has not found yet. One not caught up is `no_majority` when at least half the nodes, itself counted, were unheard, else
`not_caught_up`.

`no_entry` is never 404: the thing may well exist, on the nodes this one has not heard. LDAP has one code for all of them, `unavailable` (52), so its
diagnostic message says which, and says "may yet be made" only where it may.

A code (TOTP or recovery) whose use is not known was perhaps spent. Nobody is let in by it, it is not counted as a wrong code, and the form comes back
asking for another one: the next from the app, or another recovery code. A code certainly not spent, for want of a majority, may be typed again as it
is: the page is a 503 that says the servers cannot agree now, and that a passkey, which spends nothing, still signs in here.

## Taking an account back

`lugh-node recover` changes only what merges, so it needs no majority (rules 1 and 2). It tries for the whole of its deadline to catch up, since it
should know as much as it can of what signs the person in. Cut off (`no_majority`) or behind (`not_caught_up`) by then, it goes on with what it holds,
and warns twice that a password, factor or session made on another node and not heard of here still stands, and that it is to be run again once the
others are in reach. It refuses when there is no directory here (`arriving`) or no answer to rest on (`footing_of`, `lugh/session/recovery.h`).

## Late data (3.9, 3.10)

What a node brings from below a space's dropped frontier is not merged; it is handed to Lugh, batch by batch, and Lugh says what it keeps. The test is
the position, never the time away. Every key of `lugh/scope` is kept as it was written, at its own stamp, so that the records' own merge decides:

| Key | Below the frontier | Because |
|---|---|---|
| a person, a group, an application | kept | none is ever removed from the store: its removal is in the record, and wins over any edit |
| a policy | kept | never removed either, and of two the stricter stands |
| what a group grants, a consent | kept | removed only with the group or the person, whose id is never used again: one that comes back is read by nobody |
| a membership | left out, logged and audited | it gives rights, and cannot be told from one that was taken away; an administrator can add it again |
| the removal of a membership | kept | the safe side |

One the cluster never saw (`unseen`) is kept whatever it is; where the cluster saw it and removed it, the removal stands. A batch is answered once
all of it is dealt with. A fault leaves it for the next pass, and a restart loses nothing, since keeping a key twice is keeping it once.
A membership left out is audited (`group.member.left_out`, by `system`) before the batch is answered. A batch there is no rule for (of a space or
a domain that ended, or that nothing is known of) is logged once and left for the operator.

`LateData` (`lugh/directory/late_data.h`) is the port, and `LateKeeper` the pass over it, run by `Passes` at the start and as batches come.

This rests on the records forgetting nothing that a node away for long could bring back:

- a `MarkedSet` keeps every withdrawal (a redirect address, a granted scope, a role): it grows only by the different elements it ever had;
- a rotated client secret is dropped 30 days after it expired, and `forgotten` then keeps it out: the latest `made` of those dropped. A secret
  that only one of two versions has stands only if it was made after what the other forgot. They are not all kept, since a program may rotate daily.

Passwords, factors, app passwords and links are in the sealed store until P8.5, which settles theirs.

## The clock (3.11)

Lugh has no port of its own for it. Every stamp comes from the injected `WallClock`, and the root gives one whose time is the corrected time of
Dannan's `cluster::Clock`. No record needs the bound, or whether the node is inside it, and Dannan tells the operator itself.

## What goes

`Space::caught_up` and its gate, the `unique` of `Changes::covered`, `Turn`, `LeaseTurn`, the counters in `lugh/scope`, and the constant ids of
`root` and `administrators`.

## Ports

- `directory::Decided`: a key's value set if absent, compared and set, removed if it has a value, and read. Its answer is one of: done; declined,
  with the value that stands; not possible now, with a reason; not known. It maps onto Dannan's `cluster::Registers`
  (contract 2, a first header), whose `Expect` compares a value or a place: Lugh compares the value. Until that works it has only its fake, and the root is not wired.
- `Space` stays, without `caught_up`.

## Order of work

1. `Decided` and its fake; the three states of a unique value and their merge; the marked name.
2. The records and the image on them.
3. `Claimant` over fakes: every row above, each order of two nodes, each refusal.
4. Creating and renaming without the gate, and what the API, LDAP and the dashboard show.
5. Numbers. Then items 3 to 8 of the plan's list.

## Cases that change

Tests that a creation is refused while others are not heard will assert the opposite, by the model's rules 2 and 5. Each is listed in
`COMPLETED.md` with that reason when this lands.

## Open

- Whether a rename not yet decided shows the new name, marked (built so), or the old one. Asked.

## Sessions and tokens of a lost name

They end, and another name does not bring them back. Every node goes through its sessions once a minute and removes those of a person whose name is
lost, which the audit log gives as the reason. Every refresh token, one with `offline_access` too, needs its session, so it ends then as
well. Within that minute no new token is made, since the issuer refuses the person at once; an access token already given to an application lives
out its few minutes, as when somebody is disabled on another node.

## Genesis

Root and administrators get random ids, as everybody does (3.7), so the ids that every cluster shared are gone. The password and the leave for a
first sign-in are kept under root's id before the directory is begun, in one commit, so a genesis that fails has made nobody; the next run is for
a new id, and what the failed one kept is no one's.

Genesis still asks to have caught up with most of the members, because it has one winner by its own meaning ("must involve a majority"). In a
cluster of one, which is what the found act makes, that is always so. Two made apart all the same give two whole roots, each with a group of
its own, and one of them loses the name as anybody would.

## A retried creation

"A retry carries the same identity" (3.7). `POST` of a user, a group or an application takes an optional `Change-Id` (the web standard's: 16 random
bytes in base64url, made once per user action and sent again on every retry). Without one the id is random, as it was.

- The record's id is a hash of what is made, who asks, and the `Change-Id`: the same on every node, so a retry sent to another node that has not
  heard of the first makes the same record, and the two merge into one. The caller cannot choose an id, nor reach another caller's.
- The record keeps `asked`, the first 16 bytes of the SHA-256 of the body it was made from, never edited, and dropped when it is removed. It is
  kept because a record changes after it is made: compared with its fields, an honest retry would be refused after somebody's edit.
- The same again: the record as it stands, `201`. It is written again as it is, unaudited, so that the answer says truthfully whether most of the
  nodes hold it (`settled`). Another body: `409 refused`. Since removed: `409 refused`, for an id is never used again.
- The same again while the first is still being made on this node: `503 timed_out`, to be asked again under the same `Change-Id`. The first holds the
  name, and `409 duplicate` would tell a client that somebody else has what it is itself being given. Not `unavailable`, which the web standard counts
  as not made: a person told so may edit and send another act, and have two records.
- An application's client secret is shown once and kept as a hash, so the answer to a retry has none; a new one is asked for if the first answer
  was lost.
- A `Change-Id` that is not 16 bytes in base64url, or is given twice, is `400 invalid`: which of two was meant cannot be known. The API's CORS allows
  the header.
- Two bodies given one `Change-Id` on two nodes apart are one record, merged as any is; it keeps the greater `asked`, so every node answers a retry
  alike.
- The answer to a retry is judged by the whole directory, as any read is: a name lost since is shown as lost.
- The dashboard sends it once the shared client can (asked of the component library's session).
