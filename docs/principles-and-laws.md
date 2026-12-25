# Lugh principles and laws

These principles and laws govern every part of Lugh: `lugh-node`, its OAuth, OIDC and LDAP
endpoints, the management API, the dashboard and the `lugh` client library. They set the
product's boundary and the priority contract every component must keep. They are constraints
on design and implementation, not performance aspirations.

The four scheduling laws and five self-healing disciplines keep the numbers and order every
project in the stack cites them by, so "law 2" or "discipline 5" means the same in Lugh as in
Dannan or Dagda. They are stated here in Lugh's own terms. Each change that touches
scheduling, admission, priority, retry or recovery says which law it serves and which
discipline it follows.

## The principle behind the laws

Lugh is built for the people who use and run it. Someone signing in, an application asking for
a token, and an operator checking the cluster come before Lugh's own work: fan-out,
bookkeeping, compaction. That work is nonetheless never left undone. The laws below say who
goes first, and what is kept for the rest, so that this holds.

Lugh is built to an elite standard of engineering practice. It recovers by itself. It proves
what it claims: every credential is checked, every signature verified, the audit chain
verifiable end to end, and its tests come from the RFCs and the design. It is bounded in every
resource and every wait. The disciplines below say how a component behaves so that this holds.

For a directory, the two meet in one place: the person who cannot sign in is the one the
system has failed. Lugh refuses rather than admits when it cannot decide, and it never lets its
own failure lock out the people who would repair it.

## Conceptual principles

### Lugh is the directory

Lugh holds who someone is and what they may do: users, groups, their credentials and second
factors, the applications they sign in to, and the policies over all of them. It serves these
through sign-in, OAuth 2 and OIDC, LDAP, and the API and dashboard that manage them. It is not
a general user-profile store, a mail system or an application's own permission model. A
feature outside the directory is added only by the owner's decision, never because a
neighbouring product has it.

### Authority and presentation remain separate

The cluster owns the truth about identity: which accounts exist, which credentials and factors
they hold, which sessions and grants are live, what each caller may do. The dashboard and the
applications own presentation: what a person sees and decides.

The dashboard's model mirrors the API. It does not infer the directory, keep a parallel model,
or treat a cached page as authority. An application trusts what Lugh signed, not what it
cached: a token is verified against Lugh's keys, and a session ends when Lugh says it ended.

### Fail closed

A decision that cannot be made is a refusal. A credential that cannot be checked does not sign
anyone in. A grant whose owning node is unreachable is not redeemed elsewhere. A read that
could not happen answers `failed`, never "absent". Refusing is always recoverable, because the
caller can ask again. Admitting by mistake is not recoverable, because what was signed is out in
the world.

### Control, data and cache are distinct

Lugh separates control (membership, health, readiness, configuration, keys and the drain),
the directory's DATA (its records in the store, Dagda's spaces once P8 lands) and optional,
non-authoritative CACHE (decoded keys, a client's fetched JWKS, the dashboard's pages). Every
component keeps the distinction:

- control and status stay answerable whatever sign-ins, hashing or fan-out are doing;
- the directory's DATA is read from the store, never reconstructed from a cache;
- cached state is an optimisation, never proof of who someone is or what they may do.

### Work is bounded and event-driven

Demand, completion, queue transitions and pressure thresholds wake work through events.
Polling, artificial quiet periods and unbounded hidden work do not replace explicit ownership
and bounded state transitions.

Retries, buffering, recovery, queues and caches are bounded. A failure or a degraded state is
visible and actionable, never an indefinite wait.

### Compatibility is explicit

Compatibility with OAuth 2, OIDC, LDAP and WebAuthn clients is defined by the RFCs and by
named tests against real clients, not assumed. Every grant, endpoint and algorithm Lugh
advertises in its discovery documents is one it serves completely. A fallback for an older
client is deliberate and tested, and never weakens a credential check, a scope or the priority
contract.

## The classes of work

- **Control** is health, readiness, membership, configuration and certificate reloads, key
  custody, cancellation, the drain and shutdown, and the bounded control work needed to admit
  a client's request. It must stay answerable whatever else is happening, because it is how
  the cluster, the load balancer and the operator find out anything at all.
- **A client** is a person or program using the system right now. That covers signing in (a
  password, a second factor, a passkey) and the OAuth and OIDC endpoints (authorize, token,
  introspect, revoke, userinfo, device). It covers an LDAP bind or search, and the management
  API and dashboard. These are the point of the system and are equals: a token request does
  not wait for a sign-in because it is a sign-in, nor an LDAP bind for either. A sign-in's
  Argon2id hash is client work: the hashing pool belongs to clients, bounded per account, per
  address and in all.
- **A loader** is durable work somebody asked for that must finish but need not finish first.
  That covers back-channel logout tokens sent to every application a session reached, the
  revocations that follow disabling a user or resetting their factors, and appending to the
  audit chain.
- **Speculative** work, Lugh's background work, is everything nobody is waiting for: ending
  the sessions of people removed, disabled or timed out, removing expired sessions and refresh
  token families, replacing a signing key that has signed for its time, compacting the store,
  re-sealing under a rotated data key, diagnostics. Nobody waits for it, but it must happen:
  none of it is switched off or starved because the node is busy (law 2). A session that
  should have ended, an expired record still kept, a signing key or a data key past its
  rotation and a table more than half superseded are all owed progress (law 4). What Dagda
  does for Lugh's spaces, its collector above all, is Dagda's work under Dagda's shares.

Work has exactly one class, read from Dannan's work classes; no part of Lugh keeps its own
notion of which work is which.

A request's class is the class of answering it; the work it starts has its own. A sign-out
is client work up to its answer. The logout tokens it sets off are loader work. Signing out
never waits on an application's answer.

## Scheduling laws

1. **Thou Shalt Not Make Control Wait.** Health, readiness, membership, configuration,
   certificate reloads, cancellation, the drain and shutdown never queue behind sign-ins,
   hashing, logout fan-out or compaction. Control has its own reserved admission and
   execution capacity, which lower classes never occupy. That reservation is a floor, set
   aside first, not a share of the clients'. A node that signs people in perfectly while its
   health check goes unanswered has broken this law: the load balancer and its peers will
   take it for dead.
2. **Thou Shalt Not Make The Client Wait. And no client may be allowed to make another client
   wait.** Sign-in, the OAuth and LDAP endpoints and the management API have priority over
   everything but control, to a point, and equal priority among themselves. Maintenance and
   background work must happen: a share of the node's CPU, bandwidth, memory and time is
   always reserved for it, an idle node gives it all of them, and its share rises as its
   backlog grows, up to a bound, whatever the clients are doing. The loader has a reserved
   share of its own. Within what is left the client comes first, and loader and background
   work may cost a client no more than their shares. The shares are options with documented
   defaults, not part of the law; none of them may be zero. The second clause matters as much
   as the first.
   One caller must not consume a shared resource to the point where another cannot start:
   the hashing pool, the requests in flight, a connection slot or the back-off state. So every
   per-client resource has a bound per account, a bound per address for callers with no
   account, and a bound over the whole node. Back-off is per account and per address, so an
   attacker cannot lock a person out by failing on purpose.
3. **Thou Shalt Not Make The Loader Wait, Unless It Would Make A Client Wait.** Without client
   contention, back-channel logout and revocation fan-out use the network and CPU available.
   They may be paced by hard limits: an application's own throughput, memory, a deadline per
   delivery. They are not paced by an artificial quiet period or by the mere existence of
   other loader work. Loader work yields to a client rather than negotiating with one, down
   to its reserved share and no further.
4. **Thou Shalt Not Shoot Thyself In The Foot.** No operation, code path or subsystem may
   leave a node, the directory or the cluster in a state it cannot recover from on its own.
   Laws 1 to 3 decide who goes first; this one decides what may not be done at any priority.
   It vetoes all three, and where it conflicts it wins.

   "Non-recoverable" is deliberately broad, and for Lugh it means any of these:

   - it needs physical access to fix: on a remote node, an outage until somebody travels;
   - it needs manual state surgery, or an incantation only one operator knows;
   - it loses something already acknowledged: a change to an account, a revocation, an audit
     entry;
   - it loses the keys: a keyring or custody that can no longer be opened makes every sealed
     record unreadable, so a change to the keys keeps the old form until the new one is
     proven (`keyring.pre-custody`), and a failed init leaves no half-made custody;
   - it cannot be stopped or restarted cleanly, so the ordinary remedy is unavailable;
   - it locks out the people who would fix it: the break-glass path, the recovery codes and
     root's own sign-in stay usable whatever policy says;
   - it degrades without bound and offers no path back: a fan-out that never drains, a table
     that only grows, a budget that cannot admit one hash.

   The last is the easiest to ship by accident and the hardest to see, because the node stays
   up and reports itself healthy the whole time.

   Its test: *if this goes wrong on the node furthest away, does it come back without me?* If
   the honest answer is no, it does not ship in that form.

These laws define priority, not polling. Client demand, completion, queue transitions and
pressure thresholds wake or pace work through events.

They also define priority, not exclusion. The strict order is:

```text
control > client >> loader > speculative
```

Capacity is used work-conservingly where safe. When a higher class arrives, a lower class may
have only a bounded amount of work outstanding that cannot be pre-empted. The loader's share
and the background share must each be shown to make progress under a sustained run of sign-ins,
for every kind of work in the class: logout delivery, revocation and audit in the one; ending
sessions, removing what has expired, key rotation, compaction and re-sealing in the other. A
gate that waits for the node to be quiet breaks this.

## Self-healing disciplines

Law 4 comes with five disciplines for how a component behaves when something is wrong. They
exist because failures that do not fail loudly cause outages that surface one at a time, each
hiding the next. They are cited by number like the laws.

1. **Re-derive, don't assert.** A check that fails against recorded evidence probes the ground
   truth and re-stamps the evidence. It never retries the stale assertion. Bookkeeping that
   can be re-derived cheaply is never trusted over what it records. Lugh's secondary indexes
   (names, addresses, client IDs) are rebuilt from the tables, never taken as authoritative.
2. **One work-item policy.** Every retried unit of work has backoff, a failure budget, a
   visible parked state and an operator action. A logout token an application did not take is
   such a unit. No loop retries at a fixed interval, and no wait on another node or application
   lacks a deadline. "Not yet" must never silently become "forever".
3. **Recover by resolving.** Recovery does not throw on an inconsistency that has a
   deterministic resolution. It resolves it, logs one line, records the outcome so the next
   start does not see it again, and counts it. A torn tail is cut, and a move to custody that
   stopped part way goes on. Only a genuinely fatal condition may refuse to start. For Lugh
   that is a key that does not open what it sealed, a corrupted header, or damage in the middle
   of a security table, where a missing record might be a revocation and resolving it would
   mean admitting someone who was removed. A configuration the node cannot work with is a
   separate matter: it is refused at startup for the operator to correct. A component that
   stays up with a counter to read beats one that exits correctly.
4. **Compact history out of the hot path.** The size of live state depends on what is live,
   not on its history. Expired grants, ended sessions and superseded records leave the hot
   tables. A removal's tombstone is the one history kept, because a removed key must never be
   written again. Read, merge, replay and transfer cost scales with the directory, not with its
   past. The audit chain is history by design, appended out of the request's path and read
   only when asked for.
5. **A bound smaller than one unit of its own work is not a bound.** A cache whose eviction can
   evict what a running operation needs converts a linear operation into a quadratic one,
   silently. The same holds for any budget: one that cannot admit one item does not degrade
   gracefully, it fails superlinearly and without a log line. The hashing pool's memory
   admits at least one Argon2id hash at the configured cost. A throttle admits at least one
   request. A request-body limit admits the largest request Lugh takes. Prefer a bound derived
   from the unit's observed size, make a budget that cannot admit one item a visible error at
   startup, and count pinned entries against the budget.

## Non-bypassable end-to-end invariant

Classifying a request at the transport, API or dashboard boundary is necessary but not
enough. Its priority travels with it through every resource it can wait for or occupy:

```text
client intent -> transport (HTTPS, mTLS, LDAP) -> server admission -> throttle
              -> executor -> lock -> hashing pool -> store read or write
              -> replication -> answer
```

No function called from bounded work may hide an unbounded operation. While waiting for slow
work, a lower-priority operation may not hold a shared lock, executor slot, buffer, connection
or hashing slot if doing so can block control or a client.

Priority inversion is a correctness failure, not merely a poor benchmark. Logout fan-out,
audit appends, compaction and diagnostics must not delay a health answer, nor delay a sign-in,
a token or an LDAP bind by more than their shares (law 2).

These are software scheduling invariants, not a promise that failed hardware or an unreachable
peer has zero latency. When a required resource is unavailable, the higher class completes
from state already published where its contract permits. Otherwise it fails within an explicit
deadline, and for Lugh that failure is a refusal. It never waits indefinitely while
lower-priority work goes on against the same resource.

## Review gates

Any material change is reviewed against these questions, beside the gates in
`CONTRIBUTING.md`.

- Can health, readiness, a reload, the drain or shutdown queue behind sign-ins, hashing,
  fan-out or compaction? (Law 1.)
- Can a sign-in, a token, an LDAP bind or an API call wait for bookkeeping, fan-out, audit or
  another caller's work, beyond the shares reserved for it? Can one caller exhaust what
  another needs? (Law 2.)
- Can any loader or background work be switched off, given a zero share or starved because the
  node is busy? Does an idle node give background work everything, and does its share rise with
  its backlog? (Laws 2 and 4.)
- Is logout or revocation fan-out held back by anything other than a client or a hard limit?
  (Law 3.)
- If this goes wrong where nobody can reach it, does it come back on its own? Can an
  acknowledged change, a revocation or the keys be lost? Can it lock out the people who would
  fix it? (Law 4.)
- Is any retry, queue, buffer, cache, recovery loop or in-flight request unbounded, or bounded
  below one unit of its own work? (Disciplines 2 and 5.)
- Is polling being introduced where an event or owned state transition exists?
- Is cached or local state being mistaken for identity or for permission?
- Does a decision that cannot be made admit rather than refuse?
- Does a compatibility path silently change a credential check, a scope or the priority
  contract?

If any answer is uncertain, add characterization or regression coverage before changing the
mechanism.
