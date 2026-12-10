# Active work

What is open, who waits on what, and the decisions that govern it. Finished work goes to `COMPLETED.md` with its date
and test counts.

## Resume here (2026-12-10)

Released: 0.7.0 (`main` at 63ddb41; Dannan 0.12.4, Dagda 0.5.0, Lir 0.2.0). `develop` (0782c70) now holds
`feature/p8` merged: P8.1 complete, the stack linked by `find_package` (Dannan 0.14.1, Dagda 0.8.2 since the repin, Lir 0.2.1, Boost
1.92.0), `lugh-dev` and `lugh-topics-dev` (3b48084), with the coverage work, the LDAP fix and Aonbharr's L1; 1087 of
1087 pass. `liblir-dev` 0.2.1 is on all four nodes (the coordinator and Lir told). Lugh steps run at -j2 or less.

0.8.0 is the repin release (the maintainer's order, 2026-12-07, restated by the coordinator: every agent's single focus
is the latest Dannan and Dagda it can take). Next, in order:
1. Done (2026-12-08): Dagda repinned to 0.8.2 (0.8.1 was never packaged); a cold build against its debs passed 1087
   of 1087, nothing broke.
2. 0.8.0: the gate is RUNNING again (the maintainer, 2026-12-10), all seven legs at `main`'s a8244df, which is
   local until they are green. Seven 2-core legs, one claim each, on jupiter, saturn or venus, each run by
   `sh build/gate-080/run.sh <address> <leg>` once its claim is taken (it syncs, runs detached, releases the
   claim `gate-<leg>`, prints `/home/tom/lugh/gate-080-<leg>.result`): release, asan, tsan, fuzz, coverage, tidy
   and package (saturn only: docker). It syncs the main checkout, which stays on `main`, unedited, until the gate
   ends; `develop` is edited in the worktree `build/wt-develop`.
   - The first run, at e725e9c (2026-12-08): TSan and ASan+UBSan aborted on one finding, a 2 TiB Argon2 request in
     `StoredPassword.RefusesWhatLughNeverWrote`. Since 0.13.0 Dannan's `make_password` holds the costs a caller
     chooses only to `well_formed()`, and `hash_password` passed any through. Fixed (20ee847); the coordinator
     sent Dannan the missing bound as a defect. The package was green, 1087 of 1087, but the fix changes the tag
     commit, so no result carries over.
   - `gate.sh` counted instrumented symbols in static libraries only, so it printed 0 for Dagda and Lir; it counts
     shared ones too now. Read those counts in the new results before trusting the sanitizer legs.
   - e725e9c reached the forge's `main` by mistake, not origin's (63ddb41); a8244df is built on it.
   - The release leg at a8244df failed to compile: `client_oauth_test.cpp`'s `device_url()`, a GCC 14 `-O2` false
     positive (`-Warray-bounds` inside a joined `std::string`), the one `token_url()` already avoided with a single
     literal. Same fix, no warning switched off. It was the build's only error (`-k 0`), and the fixed file compiles and
     links there; line 128 joins the same way and compiles clean, so it stays.
   - TSan at a8244df: green, 1087 of 1087, no report; instrumented symbols in Dannan 103, Dagda 40, Lir 17.
   - ASan+UBSan at a8244df: green, 1087 of 1087, no report; Dannan 145, Dagda 50, Lir 44.
   - `main` is 8af733f locally: a8244df, the test fix and this plan. Release, coverage and tidy run there while fuzz
     runs at a8244df; only the changelog's date and the fuzz figures follow, so the tag commit differs from it in
     notes alone, and the package is built at the tag commit. Running since 2026-12-10, 17:00Z: release on node-a,
     coverage and tidy on node-b, fuzz on venus.
   - If the session closes, the legs go on (detached), but nothing releases their claims or reports them: for each,
     read `/home/tom/lugh/gate-080-<leg>.result` on its node, and once it ends `done` run `claim-board release <host>
     gate-<leg>`. Do not start `run.sh` again for a leg that is running: it would begin the leg anew.
   - Reruns (the gate rule in `CLAUDE.md`, the coordinator agreeing, 2026-12-10): release alone reruns for it; TSan,
     ASan+UBSan and fuzz stand at a8244df; coverage, tidy and package run at the final commit. Before the tag,
     confirm that a8244df to the tag commit changes only tests and notes, and record that with each leg's commit; if
     anything shipped, or that a sanitizer or fuzz target relies on, changed, ask the coordinator first.
   Once fuzz has ended: date the changelog entry and put the fuzz figures in `docs/threat-model.md`, so that the
   final commit has them, merge to `main` and run the legs left. On green: tag `main` 0.8.0, push,
   stage the debs to `incoming`, send the coordinator the counts and sha256s (for the sign alert), and tell Kvasir,
   Louhi and Lir that `lugh-dev` landed (they are blocked on it).
   0.8.0 does not wait for Dagda 0.8.3 (convergence after a split heals): taken at the next repin (the coordinator,
   2026-12-10).
3. After 0.8.0 is out: upgrade the old `lugh-node` still running on jupiter and saturn. It runs from `/usr/local`
   on Dannan 0.8.5, older than P0 (the coordinator found it, 2026-12-08).
   Then loosen Dagda's limit in `debian/control` from `<< 0.8.3~` to `<< 0.9~` with the next repin (the coordinator
   asked, 2026-12-10; Louhi takes any 0.8 patch). Nothing found needs it tighter: the runtime dependency comes from
   the library's own package name (`libdagda0.8.2`), and `lugh-dev` does not depend on Dagda. Until 0.8.0's debs are
   staged the build nodes stay on `libdagda-dev` 0.8.2: check it before the release, coverage, tidy and package legs, and
   tell the coordinator if it moved. The package leg's container takes 0.8.2 from apt by a preference.
4. P0, when Dannan 0.15.0 is tagged. Its repin also brings (the coordinator, 2026-12-10): b4f9240 removes
   `steady_time_source()` and `system_wall_clock()` and their defaults, so the composition root builds
   `SteadyTimeSource` and `SystemWallClock` and hands them in, and an options clock left `nullptr` throws; 237b3f2
   makes a cleanly stopped peer read whole, not minority.

0.8.0's gate and debs build against the installed `libdagda-dev` 0.8.2 (on apt, on jupiter, saturn and venus), never
on neptune until Ilmarinen 0.1.0 is staged (the coordinator, 2026-12-08).

Paused until the update is done: the `StaticSite` move, B1, B3, P8.2 onward (P8.3 carries the caught-up health check),
dependants items 2 and 3, Aonbharr's L2, and anything else the update does not need.

## Open, owned by Lugh

- **Link dependencies, never copy their sources** (the maintainer, 2026-12-07):
  - Done (6fc86fe, merged to `develop` in 0782c70): Dannan and Dagda by `find_package` from the debs or an install
    prefix; `LUGH_SYSTEM_DEPENDENCIES` gone; packaging, CI and docs follow.
  - Done (d6a8bf5): Lir by `find_package(lir 0.2.1)` from `liblir-dev`; normal builds fetch nothing.
  - Sanitizer and fuzz builds clone Dannan and Dagda from source at the same pins until their sanitized debs exist
    (the coordinator's ruling; Dannan's in 0.16.0, Dagda's with its first release on Dannan 0.16.0).
  - Done (3b48084): `lugh-dev` (`find_package(lugh)`, `lugh::client`, no Lir) and `lugh-topics-dev` (the `topics`
    component, `lugh::client_topics`, on `liblir-dev`); a staged install built a consumer with and without `topics`,
    and `topics` is refused where its targets are absent. Ships in 0.8.0 for Kvasir, Louhi and Lir 0.3.0's
    `lir-plugin-lugh` (which links `lugh-dev` only).
  - Done (2026-12-08): Dagda 0.8.2 for 0.8.0, whose collector always runs, which Lugh's no-collector rule rests on;
    nothing Lugh calls changed.
- **Move onto Dannan's `http::StaticSite`** (in 0.14.1, since 0.13.0): Lugh's own `StaticSite` duplicates it, and the
  move clears IoC breach B3. Paused until the update is done.
- **P0, post-quantum crypto behind ports** (the maintainer, 2026-12-06, outranks everything): Lugh's crypto moves onto
  Dannan 0.15.0's `dannan::crypto` Suite, built in the root, with ML-DSA-65 beside ES256 and EdDSA for tokens; today's
  free functions (`dannan::identity` sign, verify, HMAC, AEAD, HKDF, Argon2, `random_bytes`) are injected instead.
  Lugh's needs resent to Dannan in full (2026-12-07); Dannan confirmed every one in 0.15.0. Already on
  `feature/crypto-ports`: the signers and verifiers, `EvpHash`, `EvpHmac` sha256 and sha1, `EvpAead` and `EvpHkdf`,
  `Argon2id` as `PasswordHash` (verify holds a PHC string's costs to given limits), `SystemEntropy` as `Entropy` (the
  free `random_bytes` stays, and Lugh's IoC check may forbid it), custody upgrade (`kdf_v1` removed in 0.16.0), and
  ML-DSA-65 identity with handshake v3. Still to come: step 3, per-listener TLS groups, with the negotiated group
  exposed per connection. Sanitized debs (arm64) in 0.16.0. Dannan's OpenSSL floor becomes 3.5 (`find_package`,
  `find_dependency`, Depends; breaking): Lugh's own OpenSSL requirement and Depends follow at the P0 repin. Waits on the 0.15.0 tag; Lugh does not pin `feature/crypto-ports` (no Lugh-side copies of Dannan's ports). Dannan's
  answer to Lugh's needs (2026-12-07):
  - The root builds `crypto::openssl::EvpSigner` and `EvpVerifier` for es256, ed25519 and ml_dsa_65; ES256 signatures
    are raw r||s. `EvpHash(sha256)` serves PKCE and DPoP.
  - `Argon2id::verify` reads stored PHC strings; test Lugh's existing strings through it before relying on it.
  - Custody v1 to v2 by `dannan-custody upgrade`; `kdf_v1` stays through 0.15.x.
  - The JOSE "alg" map is Lugh's own (ML-DSA-65 per the COSE/JOSE draft).
  - TOTP: `EvpHmac(sha1)`, wrapped by Lugh in `Relaxation::admit`.
  - TLS for browsers and LDAP clients: step (3) landed on `feature/crypto-ports` (ba71d8a, 2026-12-07, untagged).
    `listen::TlsTuning::groups` and `signature_algorithms` are required, set from `suite.tls` (X25519MLKEM768,
    mldsa65). A classical certificate or group (the browser-facing ECDSA certificate) needs `tuning.classical.logger`
    and a `crypto::Relaxation` in `.certificate` or `.groups`, which WARNs per connection. The
    `tls.relaxations.<name>.refuse` setting comes from `supervise::add_relaxation_setting` and `relaxation_setting`. A
    listener with a bad tuning throws at `start()`; `Stream::group()` names the negotiated group. The root wiring is
    the `run_node_program` example in `node_program.h`.
  - LDAP and TLS 1.2 (the maintainer, 2026-12-08): off by default. It is allowed only under a named Relaxation with
    its refuse setting, a WARN on each connection. TLS 1.2 cannot carry the hybrid group.
  IoC breaches B1 and B2 are fixed with it.
- **Aonbharr's L2**: the DPoP proof check moved into `lugh_client` for relying parties (blocks nothing), after P0.
- **IoC fixes after the mission**: the check's gaps (file reads, Dannan's free `random_bytes`, which 0.15.0's
  `Entropy` port lets it forbid). B3 goes with the move onto Dannan's `StaticSite` (above).
- **After P8.1, for dependants** (the coordinator's placement, 2026-12-07):
  - Dependants item 2, principal events over Lir with a monotonic version, and the status read `lugh:principals.status`
    (`2026-11-15-principal-events.md`; Kvasir, Mimir, Louhi).
  - Dependants item 3, app-password verification over the network (Kvasir, `2026-11-20-dependants.md`):
    `ApiClient::verify_app_password(principal, app_password, deadline, executor, done(Outcome{ok, principal_id,
    disabled, retry_after}))`, a service-principal route under a scope such as `lugh:credentials.verify`; constant work
    for an absent principal; an outage answers unavailable, never a refusal; any Kvasir node to any Lugh node. Blocks
    only Kvasir's Lugh plugin.
- Not scheduled:
  - Hashing on `sched::WorkerPool`; until then the hashing queue is unbounded, a known gap.
  - Socket activation for the listeners: `inherited_socket` checks LISTEN_PID, which a test cannot set.
  - `@lugh/admin-ui`'s later asks, each from one consumer alone: Lir's payload viewer, Mimir's number tile with a
    sparkline and monospace editor, Louhi's read-only JSON view.
  - More coverage, if wanted: the LDAP connection's controls over the wire first (`docs/coverage.md`).

The dependants (Louhi, Kvasir, Mimir, Lir's plugin) are told of each change before it lands and at each tag.

## Waiting on others

Audited against the installed debs and the owners' trees (2026-12-07, the maintainer's order; the table went to the
coordinator).

- **Dannan 0.15.0** (P0, above).
- **Dagda** (confirmed by Dagda, 2026-12-07):
  - 0.8.1: the register-space collector (Dagda always collects; Lugh never does). Lugh 0.8.0 links it.
  - The follower-lag fix (slice 2's first step, for P8.5): 0.9.0, after 0.8.1 and 0.9.0's prepare code, before its
    gate; the bench against Lugh's second node runs once, at that gate.
  - The durable AcceptorStore (P8.6; Dannan's register layer is already in 0.14.1): 0.11.0, the first minor after the
    v20 cut (0.10.0).
  - D9 (P8.7): not scheduled; after the rest of Dagda's plan.
  - Sanitized debs `libdagda-asan-dev` (`/opt/dagda/asan`) and `libdagda-tsan-dev` (`/opt/dagda/tsan`), with CMake
    configs and `dagda::test_fixtures`: with Dagda's first release on Dannan 0.16.0, which carries Dannan's
    (`libdannan-asan-dev`, `libdannan-tsan-dev`, `libsha1dc-dev`; Dagda's correction, 2026-12-07). Dagda sends the names when on apt.
  - `DAGDA_BUILD_TOOLS` is no longer a Lugh need (told to Dagda): normal builds link the deb.
- TLS for T.O.M.S sites, or sign-in only at the hub (`docs/architecture.md`): asked 2026-12-08, and the maintainer
  said leave it alone. Not to be raised again unless something forces it.

## Dependencies pinned

| Dependency | `develop` (0.7.0) | `feature/p8` | 0.8.0 | Used by |
|---|---|---|---|---|
| Dannan | 0.12.4, fetched | 0.14.1, linked | 0.14.1 | everything |
| Dagda | 0.5.0, fetched | 0.8.2, linked | 0.8.2 | the tests; the node from P8.1 |
| Lir | 0.2.0, fetched | 0.2.1, linked | 0.2.1, linked | the tests and `lugh::client_topics` only |
| Boost | 1.83 (Debian) | 1.92.0 (Dannan's) | 1.92.0 | everything |

`LUGH_DANNAN_REF`, `LUGH_DAGDA_REF` and `LUGH_LIR_REF` in `CMakeLists.txt`. A pin moves only at a minor release or for a
fix Lugh needs, never for a patch alone (the maintainer, 2026-12-01).

## Standing decisions

- P0 outranks everything. The build cluster's priority (the maintainer, 2026-12-07): Dannan (0.15.0 first), Ilmarinen,
  Dagda, Manannan. Lugh is not a priority session. Tir ML keeps 1 core per node.
- A minor or patch release is tagged as soon as its full gate passes, without asking (the maintainer, 2026-12-07); the
  tag is reported to the coordinator and the debs staged to the apt repository's `incoming`.
- Dagda is pinned to the exact patch (`>= 0.8.2, << 0.8.3~`), the runtime package being `libdagda0.8.2`; 0.8.1, never
  packaged, is skipped (Dagda, 2026-12-08).
- A build never prefers a node: wait with `--any` and build cold where granted (the coordinator, 2026-12-08). Take a
  claim alone and start the job only once it reads taken.
- arm64 only for now, and no hosted CI (the maintainer, 2026-12-07): every gate runs on the build cluster.
- Dependencies are linked, never copied in: installed packages or a sibling's install prefix, by `find_package`, pinned
  by version (the maintainer, 2026-12-07). Sanitizer and fuzz builds link only sanitized debs, and clone the siblings
  from source at the same pins until those exist (the coordinator's ruling). Copied sources duplicate the owner's code
  and drift from its releases.
- Lugh 0.8.0 links Dagda 0.8.1, a minor repin, because Lugh's no-collector rule rests on 0.8.1's register-space
  collector (2026-12-07, in the dependency audit sent to the coordinator).
- The caught-up health check on Dagda's `CaughtUpTracker` (`dagda/heads/caught_up.h`) moves from P8.1 to P8.3
  (2026-12-07): P8.1 opens no space and P8.2's is node-local, so there is nothing replicated to watch until
  `lugh/scope`; there the watch drives readiness, and a fresh query gates genesis, POSIX numbers and unique names.
- Dependants items 2 (principal events) and 3 (Kvasir's app-password verification) come after P8.1 (the coordinator,
  2026-12-07). Kvasir's plan calls them items 2 and 3; "B1" to "B3" in this plan are IoC breaches only.
- Dagda runs the collector, always; Lugh never runs a collector, sweep or deletion pass over Dagda's objects (the
  maintainer, 2026-12-07, relayed by Dagda). What Lugh keeps from P8.2 on is named in a register's refs or held by a
  claim; anything else persisted becomes collectable after the grace period.
- At a start the keyring is opened before the Dannan node is built (`before_start`), and the node is given the source
  custody was opened under unless `cluster.custody.*` names one: Dagda refuses a node without custody, a passphrase is
  typed once, and a keyring that cannot be opened exits 1. Accepted cost: custody is opened twice, so a passphrase
  install runs Argon2id twice at start (P8.1 commit 4, 2026-12-07).
- No special-case code for a single node: every project is a leaderless, multi-master soft cluster (2026-11-20).
- No duplicated functionality: the deepest shared dependency owns a piece; when a dependency's release adds what Lugh
  wrote itself, Lugh moves onto it.
- Configuration is YAML through `dannan::config`, flags and `LUGH_` variables as overrides.
- Coverage stopped near 94% of branches, the rest in `docs/coverage.md`, with no seams added to reach more (2026-12-01).
- GoogleTest for all C++ tests; the admin React uses Vitest. Tests run once; one that fails at random is a bug.
- Gates (2026-12-01): the full matrix only for a minor release, once; a patch or branch gets a release build and the
  suite on the cluster (no hosted CI since 2026-12-07). Lugh keeps ASan and TSan once per phase. Long jobs run in the
  background with one wake-up. No builds on the workstation; how to reach the nodes is in the gitignored
  `CLAUDE.local.md`.
- Branches: features squash-merge into `develop`; a long-lived branch takes `develop` by merge; nothing pushed is rebased
  or force-pushed unless the maintainer asks. Main and release tags are pushed once a gate is green; the package is
  built from the tag, and adding it to the apt repository is the maintainer's. The forge mirror takes every push.
- Versions in full, `x.y.z`, everywhere but Debian ranges.
- Nothing identifying in tracked files or commit messages (the history was scrubbed 2026-11-20).
- The sealed store, keyring, `Files`, `Console` and the start-up stay coroutines and frozen until Dagda carries Lugh's
  spaces, then are deleted.
- Lugh's domains are `lugh/scope` (every node) and `lugh/secrets` (Lugh nodes); TOTP and recovery codes become agreement
  registers, failing closed on a minority side (2026-11-15).
- `lugh_client` links Dannan and knows nothing of Lir; Lir's MQTT permissions are Lugh topic scopes.
- WebAuthn is offered only when `oauth.issuer` is set, whose host is the RP ID.
- Passwords carry no promise about their characters, ever.
- The synchronous `Result` returns (the config loader, the record codecs) stay, per `CONTRIBUTING.md`'s errors rule.

## Documents

Live: `2026-11-13-p8-plan.md` (P8 and its rulings), `2026-11-13-lugh-needs-of-the-stack.md`, `2026-11-20-dependants.md`,
`2026-11-15-principal-events.md`, `../dagda/TODO/2026-11-03-stack.md`. The rest under `TODO/` are the design record of
finished phases, cited by source comments. `docs/` holds the design (`architecture.md`) and the manuals.

## Phases

P1 to P7, P9 to P12 done. P8 (the cluster on the stack): P8.0 done, P8.1 on `feature/p8`, complete once the Lir link is
green, P8.2 to P8.4 after it, P8.5 to P8.7 wait on Dagda. P13 (SSO rollout: blackraven-admin, T.O.M.S, AthenaSIP admin, Macha) not started.
