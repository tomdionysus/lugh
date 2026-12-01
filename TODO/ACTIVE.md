# Active work

What is being worked on now and what comes next. When an item ships, move it to `COMPLETED.md` with the date and the outcome.

## Resume here (2026-11-24)

**Now: P8.1 on `feature/p8`** (the long-lived P8 branch, the maintainer, 2026-11-24; its settled decisions and its four
commits are in `2026-11-13-p8-plan.md`, "P8.1, settled"). Commit 1, the settings' new names, is written. P8.1 is carried
as far as it goes without Dagda's caught-up signal; its health check (the caught-up spaces) waits for it, which Dagda
builds straight after its 0.5.0, ahead of the AcceptorStore, because P8.1 heads P8 (the maintainer's reprioritisation,
2026-11-24). P8.2 to P8.4 follow on Dagda's D6 at a commit pin on Dagda's develop if 0.5.0 is not tagged. Louhi's move
to Dannan 0.12 waits on Lugh and Dagda both being on it: Lugh's `develop` is (0.12.1).

**0.7.0 is released** (2026-12-01, `COMPLETED.md`): the tag is on `main` at 63ddb41, and the package is on
tomcully.com. A fresh `debian:trixie` with the README's three lines installs lugh 0.7.0 (SHA-256 9ef5007e...f767, the
recut's) with libdannan0.12 0.12.4, and `lugh-node --version` says 0.7.0. Whether a pushed tag may move is
decided each time (the maintainer, 2026-12-01); Ilmarinen pins 0.7.0 to its commit and asked that tags not move again.

**`feature/p8` is on Dannan's develop at 50c413b** (no RSA, 0.12.4's work), with `develop`'s recut merged in, its
production configuration, unit and documents in P8's setting names. Dannan's develop decodes leniently by default
(0.13.0); Lugh asks for canonical decoding and refused malformed escapes everywhere it decodes. 916 of 916 in debug.
When the pin moves to 0.13.0, `node_config_test`'s Loader calls `supervise::add_program_settings(reader, prefix)`
instead of declaring `log.level`, `log.format` and `node.io_threads` itself (on Dannan's develop as ffa2c95). The pin
does not move for that alone: a new Dannan or Dagda only at a minor release or for a fix Lugh needs (the maintainer,
2026-12-01, `CLAUDE-STYLE-2026.md`, "Pins").

**Gates and long jobs** (the maintainer, 2026-12-01, `CLAUDE-STYLE-2026.md`, "Gates" and "Long jobs"): the full local
matrix (ASan, UBSan, TSan, fuzz, coverage, tidy, package) only for a minor release, once; a finding is checked by the one
configuration that found it. A patch release or a branch: a release build and the suite on the cluster, sanitizers on
hosted CI, read when it ends. Lugh keeps ASan and TSan once per phase, not after every fix. A long job runs as one
background command that ends when the job does (an attached ssh), never a polling loop; the claim is released as the
step ends. The coverage work measures once per batch of several files, and checks new tests in debug between.

**Coverage, near 100% of lines, functions and branches** (the maintainer, 2026-12-01: "Branches too, near 100%").
Measured source-based under clang (`LUGH_COVERAGE` with clang), whose branches are the source's conditions: on 0.7.0,
98.85% of lines, 97.85% of functions, 92.68% of regions and 83.98% of branches (1447 of 9034 missed); after the first
batch (926 tests, the prompt=login fix among them), 93.10% of regions and 84.85% of branches (1369 missed); after the
second (955: applications, the authenticator, the factors and their endpoints), 94.13% of regions and 86.87% of
branches (1186 missed); after the third (962: client authentication and the OAuth endpoints' refusals), 94.55% of
regions and 87.61% of branches (1119 missed); after the fourth (967: the sign-in pages), 87.90% (1093 missed); after
the fifth (982: LDAP writes, the sealed store, sessions, applications; an LDAP member that could not be read was taken
for one not there, fixed), 95.24% of regions and 88.86% of branches (1008 missed); after the sixth (1000: app
passwords, refresh token families, the OAuth client), 95.73% of regions and 89.95% of branches (910 missed); after the
seventh (1013: the token issuer, LDAP messages and searches, WebAuthn, signing keys, the user routes, a damaged table
at start), 96.16% of regions and 90.91% of branches (823 missed); after the eighth (1028: the token endpoint's grant
failures, the device and consent answers, the authorization request's parameters, DPoP, the group and application
routes), 96.53% of regions and 91.78% of branches (744 missed); after the ninth (1037: enrolment links, POSIX
allocation, TOTP, the store log, the keyring manager), 96.72% of regions and 92.20% of branches (706 missed); after the tenth (1047: the static site, LDAP binds, the key
source's discovery), 96.99% of regions and 92.71% of branches (660 missed); after the eleventh (1056: genesis, the
policy routes, the audit log, the password store and its change, LDAP values, requests and visibility), 97.23% of
regions and 93.21% of branches (615 missed). The target is about 94% (the maintainer, 2026-12-01: "Stop near 94%, record the
rest"), about 70 branches more, then a record of what is left and why. Much of
what is left a test cannot reach without faults inside the operating system or the crypto library: a syscall's EINTR
or fsync failing (`system/`), a socket write failing mid-operation (`ldap/connection.cpp`), a seal or a random source
failing (`store/`, `apps/`), and the composition root's start-up paths.
`feature/p8` has the second batch merged, 959 of 959. An ended session whose removal from the store failed came back at
the next restart; now its record is removed again at each refresh (the maintainer chose the retry, 2026-12-01). Next:
tests for
what is missed, from the design, file by file, fault injection for the error paths.

`develop` keeps releasing 0.x for the dependants meanwhile, and is merged into `feature/p8` after each change there (merged, not rebased: a pushed branch is never force-pushed).

**Releases.** 0.2.0 (packaged), 0.3.0 (Dannan 0.10.0), 0.4.0 (the stack's config names), 0.5.0 (onto the rest of
Dannan 0.10.x), 0.6.0 (Dannan 0.11.0 and `@lugh/admin-ui`; source only) and 0.7.0 (Dannan 0.12.4, Dagda 0.5.0, no RSA; recut 2026-12-01) are tagged on `main`; `CHANGELOG.md` says what each holds. Main and release tags are pushed
once a release's gate is green, without asking (the maintainer, 2026-11-22).

The dependants (Louhi, Kvasir, Mimir, Lir's plugin) were told of each change before it landed and at each tag; none
needs a change now.

**The Debian package:** 0.7.0's is in the apt repository (above). Each release's is built from its tag in a
`debian:trixie` container with its tests, against the Dannan and Dagda debs it pins, then lintian and the install
test; it is staged in the apt tree's `incoming/lugh/<version>/`, and adding and uploading it is the maintainer's.

**Onto Dannan 0.10.x: done in 0.5.0** (`COMPLETED.md`, 2026-11-22). Not taken: `agree::MemoryStore`, `each_held` and
the agreement teardown fixes, which are P8's; the ack levels.

**Next** (Dannan 0.12.1 pinned, 2026-11-24; 0.12.0's "Adopting 0.12.0", one step each):
1. ~~The stored password~~: Dannan's since 2026-11-24 (`COMPLETED.md`).
2. ~~Keyed limits~~: Dannan's since 2026-11-24 (`COMPLETED.md`).
3. **P8.1** (`lugh-node` a Dannan node, on `feature/p8`): the settings, the main on `supervise::run_node_program`, the
   keyring rooted in custody, `lugh` advertised and Dagda's `Node` opened. **Partly blocked**: its health checks take the
   hashing backlog now and the caught-up spaces when Dagda's caught-up signal lands (after Dagda 0.5.0). Founding is
   Dannan's third minor, so `lugh-node init` stays Lugh's command word until then.
4. Coverage.
5. The next release's Debian package, with its tests, against Dannan 0.12.1's and Dagda 0.4.0's debs (Dagda's arm64 debs
   are in the tomcully.com apt repository; Dannan 0.12.1 is the first 0.12 with arm64 packages).
P8.2 on waits as below. Settled: the synchronous `Result` returns (the config loader, the record codecs) stay as
they are, per CONTRIBUTING's errors rule: what happened returns its result.

**Also waiting to be done, not blocked:**
- `@lugh/admin-ui`'s later asks, each from one consumer alone (theirs to build unless another asks): Lir's payload
  viewer, Mimir's number tile with a sparkline and monospace editor, Louhi's read-only JSON view.
- Coverage: the rest of the gap, file by file (`COMPLETED.md`, "Coverage closer to whole", lists what is left and why).

**P8, the cluster on the stack** (`2026-11-13-p8-plan.md`). P8.0 is done. The rest waits on its dependencies, by the
no-duplication rule:
- P8.1 (lugh-node a Dannan node): under way on `feature/p8`; Dannan 0.12.0 has the node-program helper. Its health check
  of the caught-up spaces waits on Dagda's caught-up signal (below). Founding (item 4) comes in Dannan's third minor;
  until then `lugh-node init` stays Lugh's own command word (asked of Dannan, 2026-11-23).
- P8.2 to P8.4 take Dagda's register map (D6), which replaces Lugh's own merge and codec. D6 is public on Dagda's
  develop (00e0a9f, 2026-11-23; contract version 3, on Dannan 0.11.1), tagged with D5 in Dagda 0.5.0. They also need
  P8.1, so they start after it, against D6 at a commit pin if 0.5.0 is not yet tagged.
- P8.5 waits on Dagda's slice 2; P8.6 on the durable AcceptorStore and Dannan's register layer; P8.7 on D9.

## Waiting on others

- **Dagda's register map, D6**: public on develop (00e0a9f), no longer waited on; the tag is Dagda 0.5.0
  (`../dagda/TODO/2026-11-20-register-map.md`, "Going public: 0.5.0"). `dagda::Context::registers()`: `open(name,
  options, deadline)` (Lugh's never-reused keys: `TombstonePolicy::never()` with tombstone-wins; HLC stamps by default),
  `commit(space, ops, deadline)` with `RegisterEvidence` (each key's new version, or the conflict and the register found),
  `get`, `get_register`, `list`, `changed(before, after)`, `now()`. `lugh/scope` and `lugh/secrets` become
  register-map spaces, and `merge::winner` and `merge()` go (`UniqueIndex` stays). Lugh's review was taken whole
  (2026-11-20):
  - tombstone-wins with "never" (the maintainer's "removal over edit, never resurrected");
  - a put onto a tombstone refused, and `get_register` for a 410;
  - `changed()` answering each key's before and after, for the indexes;
  - a 64 KiB value bound refused at put. Lugh's own bound (`merge::kMostValueBytes`, 256 KiB) drops to 64 KiB at P8.3.
- **Dagda's caught-up signal** (`../dagda/TODO/2026-11-20-louhi-reads.md`, section 2): built by Dagda straight after its
  0.5.0, ahead of the AcceptorStore, for P8.1's health check (the maintainer, 2026-11-24). Per space (`lugh/scope`,
  `lugh/secrets`, the back-off space), as a query and a notice:
  - The notice drives `/ready`.
  - The query goes before genesis, POSIX number allocation and unique-name writes, which are refused until caught up.
  - Sign-in, token and bind decisions answer 503 rather than read a lagging view.
  - It compares only with peers that open the space, and keeps "no active peers" distinct from caught up.
  It belongs to P8.1 and P8.3. Dagda's design (`TODO/2026-12-01-caught-up.md` on its `feature/caught-up`, 8b735e8,
  contract version 5) reviewed 2026-12-01 and serves all four: `Heads::watch_caught_up` (both edges) drives `/ready`,
  `Heads::caught_up` gates the writes, and Lugh holds a watch on each space for the node's life so the sign-in's query
  answers from the live table with no network. Lugh acts on `caught_up` only; `peers_compared == 0` is the "no peers"
  evidence. `lugh/scope` and `lugh/secrets` are not majority spaces, so in a split an unheard holder holds sign-in at
  503 for up to `dead_after` (30 s), the maintainer's ruling of 2026-12-01. Built and passing on the cluster (Dagda's
`feature/caught-up`, d9fe219, on 0.5.1; to develop after 0.5.1). The gates before genesis, POSIX numbers and
unique-name writes use `caught_up(space, heads::Freshness::fresh, deadline, executor, done)`, which covers any head a
majority of holders accepted before the call, including one whose notice is still in flight; `/ready` and the
sign-in use the watch and the table answer. Lugh takes it at the Dagda release that carries it.
- **Dannan's HTTP server** is on Dannan's develop (74ce991) for 0.13.0, with PROXY v2 at the listener and a static site
  for the dashboards; the DNS client and the HTTP client follow. Nothing moves before the 0.13.0 tag (the pin rule).
- **Dagda's follower-lag fix** (slice 2) for P8.5: a disable seen on another node within about a second (the maintainer,
  2026-11-14).
- **Dagda's switch for its tools** (agreed, its next release). Until then the fetched node build compiles `dagda-migrate`
  and `dagda-bench`, and a local install carries `dagda-migrate`.
- **The maintainer, at P13**: `docs/architecture.md` question 10 (TLS for T.O.M.S sites, or sign-in only at the hub).

## Open, not scheduled

- **Principal events over Lir**, and the status read `lugh:principals.status` (`2026-11-15-principal-events.md`; asked by
  Mimir and Louhi). Recommended after P8.1, on Lir's `lir::client`.
- **Hashing on `sched::WorkerPool`**, at P8.1. Until then the hashing queue is unbounded, a known gap.
- **Socket activation** for the listeners, deferred: `inherited_socket` checks LISTEN_PID, which a test cannot set.
- **lugh_client as an installed package** (`find_package(lugh)`, asked by Kvasir), with a `lugh-dev` Debian package.

## Dependencies pinned (develop)

| Dependency | Pin | Used by |
|---|---|---|
| Dannan | 0.12.1 (`LUGH_DANNAN_REF`; 0.6.0 is on 0.11.0) | everything |
| Dagda | 0.4.0 (`LUGH_DAGDA_REF`; 0.6.0's tests used 0.3.2) | the tests only; the node does not link it until P8 |
| Lir | 0.2.0 (`LUGH_LIR_REF`) | the tests and `lugh::client_topics` only |

Each comes from the sibling checkout (`../dannan`, `../dagda`, `../lir`), cloned into the build tree. A relying party that
fetches lugh_client alone (`LUGH_BUILD_NODE=OFF`) fetches Dannan and nothing else. The package build uses the installed
Dannan (`LUGH_SYSTEM_DEPENDENCIES`).

## Builds and tests

No builds or tests on the development workstation, only on the shared arm64 build nodes (the maintainer, 2026-11-14), and
no clangd indexer either (kill this session's after a C++ edit). How to reach the nodes and their claim board is in the
gitignored `CLAUDE.local.md`; real host names and addresses never go in the repository. A job claims only the cores it uses,
runs at `nice -n 19`, and releases its claim when it ends or fails.

No node is preferred (the maintainer, 2026-11-23): a job takes whichever node has the cores free now, never queues for one
because it holds a warm build tree, an earlier build or a habit, and on a node that lacks a tool or a `-dev` package
installs it (1 core claimed, `nice -n 19 apt-get install -y`, a board note naming the package and the node). The trees are
synced there and built from scratch. A job waits only when no node has the cores, and then names every node it can run on
(`--any`). The exceptions are jobs that genuinely need one node, said in the claim's job text: a service that lives on it
(a node's Lugh test service), or memory (the 4 GB node takes no sanitizer, fuzz or coverage build).

Each feature or milestone ends green once each in debug, ASan with UBSan and TSan, on the same code, before it merges into
`develop`, with Dannan, Dagda and Lir built instrumented. Sanitizers run then, for a release, or to diagnose a named bug.
Test once: no repeated runs; a test that fails at random is investigated, never tolerated (the maintainer, 2026-11-20). A
release adds the fuzz campaigns and, while packaged, the package build with its tests. A gate carries across a version
bump only when a diff shows the code is the same.

GitHub CI runs on pushes to `develop` and `main` and on pull requests, not for TODO, docs or Markdown changes; CodeQL on
`main` and weekly. All green: CI on `develop` and `main`, CodeQL on `main` since 0.3.0.

Lugh runs as a single-node test service on all four build nodes, each its own genesis (root's password in
`/root/lugh-root-password` there). It came through the cluster's wipe (2026-11-18) and two nodes' unclean power loss
(2026-11-20) with its store intact.

## Documents

Live:
- `2026-11-13-p8-plan.md`: P8, steps P8.0 to P8.9, the maintainer's rulings (TOTP on agreement registers, the named
  acknowledgement levels).
- `2026-11-13-lugh-needs-of-the-stack.md`: what Lugh needs of Dannan (N1 to N10) and Dagda (G1 to G15), with the answers.
- `2026-11-20-dependants.md`: what each dependant needs of Lugh, and the shared admin UI.
- `2026-11-15-principal-events.md`: principal changes over Lir, and the status read. A design.
- `../dagda/TODO/2026-11-03-stack.md`: what each project of the stack owns.

Done, kept as the design record (source comments cite them by path): `2026-11-20-client-relying-party.md`,
`2026-11-16-p12-hardening.md` (P12), `2026-11-16-p7-dashboard.md` (P7), `2026-11-15-self-factors.md`,
`2026-11-15-p11-webauthn.md` (P11), `2026-11-15-dannan-0.8.md`, `2026-11-14-p10-plan.md` (P10), `2026-11-04-oauth.md`
(P6), `2026-11-04-ldap.md` (P9).

Other repository documents: `docs/packaging.md` (the Debian package), `docs/client.md` (lugh_client), and the
architecture, API, OAuth, LDAP and threat-model documents in `docs/`.

## Standing decisions

The ones that shape the next work; the rest are in the plans and `COMPLETED.md`.

- No special-case code for a single node: every project is a leaderless, multi-master soft cluster (the maintainer,
  2026-11-20).
- No duplicated functionality: the deepest shared dependency owns a piece, and of two projects that depend on each
  other the lower keeps it. When a dependency's release adds what Lugh wrote itself, Lugh moves onto it.
- Every service's configuration is YAML through `dannan::config`, with flags and environment variables as overrides,
  named from the YAML key (Dannan's `docs/config.md`); the variable prefix is `LUGH`.
- About 100% code coverage (the maintainer, 2026-11-20), measured by `LUGH_COVERAGE` and CI's coverage job to Codecov.
- GoogleTest for all C++ tests; the admin React uses Vitest.
- Passwords follow the usual standards: no promise about their characters, ever.
- Features and milestones are developed on branches and squash-merged into `develop` when complete.
- Versions are written in full, `x.y.z`, in pins, requests, docs and messages; a Debian range is the one range.
- Releases: the README is about installing and using Lugh; `CHANGELOG.md` gets each release's entry before its tag,
  with a line for each dependency repin; minor or patch bumps only; a release badge.
- Nothing identifying in tracked files or commit messages: no host names, addresses, user paths, session names, or the
  maintainer's name outside copyright notices (the history was scrubbed 2026-11-20).
- The sealed store, keyring, `Files`, `Console` and the node's start-up stay coroutines and frozen until Dagda carries
  Lugh's spaces, then are deleted.
- Lugh's domains are `lugh/scope` (every node a member) and `lugh/secrets` (Lugh nodes). TOTP and recovery codes
  become agreement registers, failing closed on a minority side (the maintainer, 2026-11-15).
- `lugh_client` links Dannan and knows nothing of Lir; Lir's MQTT permissions are Lugh topic scopes, checked by
  `lugh::client_topics` on Lir's codec.
- WebAuthn is offered only when `oauth.issuer` is set, whose host is the RP ID.

## Plan

| ID | Phase | State |
|---|---|---|
| P1 to P6 | Skeleton, keys, sealed store, directory and sign-in, the API, OAuth and OIDC | done (P3 frozen until P8) |
| P7 | Dashboard; administering through a session needs `phr` | done |
| P8 | The cluster on the stack: Dannan's `Context`, Dagda's spaces, replacing the sealed store and keyring | P8.0 done; the rest waits on Dannan and Dagda |
| P9 | Writable LDAP | done |
| P10 | `lugh_client` | done; relying-party pieces and topic checks added 2026-11-20 |
| P11 | WebAuthn, passkeys and `phr` | done |
| P12 | Hardening: fuzzing, the sandbox, key rotation drills, the threat model | done |
| P13 | SSO rollout: blackraven-admin, T.O.M.S, AthenaSIP admin, Macha; one break-glass account each | not started |
