# Active work

What is open, who waits on what, and the decisions that govern it. Finished work goes to `COMPLETED.md` with its date
and test counts.

## Resume here (2026-12-10)

Released: 0.7.0 (`main` at 63ddb41; Dannan 0.12.4, Dagda 0.5.0, Lir 0.2.0). `develop` holds 0.8.0: P8.1 complete, the
stack linked by `find_package` (Dannan 0.14.1, Dagda 0.8.2, Lir 0.2.1, Boost 1.92.0), `lugh-dev` and
`lugh-topics-dev`, the coverage work, the LDAP fix and Aonbharr's L1. Lugh steps run at -j2 or less.

0.8.0 is the repin release (the maintainer's order, 2026-12-07, restated by the coordinator: every agent's single focus
is the latest Dannan and Dagda it can take). Next, in order:
1. 0.8.0: every leg of the gate but the package is green. The release commit is d32e055 on local `main`, not pushed; the
   coordinator read its diffs from the gated commits and the finished legs stand for it (2026-12-10):

   | Leg | Commit | Result |
   |---|---|---|
   | TSan | a8244df | Green, 1087 of 1087, no report; instrumented symbols in Dannan 103, Dagda 40, Lir 17 |
   | ASan+UBSan | a8244df | Green, 1087 of 1087, no report; Dannan 145, Dagda 50, Lir 44 |
   | Release | 8af733f | Green, 1087 of 1087 |
   | Coverage | 8af733f | 1087 of 1087; 99.2% of lines, 97.2% of functions, 81.0% of branches (lcov, GCC) |
   | Tidy | 8af733f | Green |
   | Fuzz | a8244df | Green: 13 targets, 300 s each, 27.9 million runs, nothing found |
   | Package | d32e055 | RUNNING on saturn since 18:27Z, claim `gate-package` |

   - Never start `run.sh` for a leg that is running: it begins anew. A leg's result is in
     `/home/tom/lugh/gate-080-<leg>.result` on its node, ending `done`.
   - `run.sh` releases the claim and prints the result when the leg ends. If the session is lost: read the result file,
     then `claim-board release corvus-saturn gate-package`.
   - The package leg also checks the key exchange on the installed node (`build/gate-080/tls-check.sh`). The release build
     answered as `docs/architecture.md` says: HTTPS, LDAPS and StartTLS each negotiate X25519MLKEM768 by default and
     accept X25519 alone, with no warning. A different answer there corrects the documents before the tag; a change to
     anything compiled or packaged goes to the coordinator first.
   - On green, in order:
     1. Tag d32e055 as 0.8.0 (annotated). Push `main` and the tag to the forge. Stage the debs from saturn's
        `/home/tom/lugh/pkg-080/out` to `../tomcully-apt/incoming/lugh/0.8.0/`. None of that waits for CI.
     2. Send the coordinator the counts, the packaged node's TLS groups and the sha256s (for the sign alert); tell
        Kvasir, Louhi and Lir that `lugh-dev` is staged (they are blocked on it).
     3. Run the hosted clang job's commands in a container on a claimed Pi (`build/gate-080/ci-clang.sh`, its usage at its top).
     4. Commit the CI change, which waits UNCOMMITTED in `build/wt-develop` (`ci.yml`, `codeql.yml`,
        `CONTRIBUTING.md`, this file); merge `develop` to `main`; push `develop`, `main` and the tag to GitHub. `main`
        must have the CI commit as its head, or GitHub runs the old failing jobs. No workflow at d32e055 runs on tags.
        Until then push to the forge only: `LLMS.yaml` and code start CI.
     5. Read the first runs of CI (`develop`, `main`) and CodeQL (`main`) when they end; tell the coordinator when they
        pass, since other projects will copy the file. One that fails is fixed the same day; switching one off needs the
        maintainer's yes (asked 2026-12-10; the answer was to alert the coordinator, not to disable).
     6. An amd64 build of the same tag follows; the coordinator is working out where it runs.
   - Then move this item to `COMPLETED.md`, with what the gate found:
     - The first run, at e725e9c (2026-12-08): both sanitizer legs aborted on a 2 TiB Argon2 request. Dannan's
       `make_password` holds a caller's costs only to `well_formed()`, and `hash_password` passed any through. Fixed
       (20ee847); the coordinator sent Dannan the missing bound as a defect.
     - The release leg at a8244df did not compile: a GCC 14 `-O2` false positive in `client_oauth_test.cpp`'s
       `device_url()`. Fixed with one literal (cdff156), no warning switched off.
   - e725e9c reached the forge's `main` by mistake, not origin's (63ddb41); what followed is built on it.
   - 0.8.0 does not wait for Dagda 0.8.3 (convergence after a split heals): taken at the next repin (the coordinator,
     2026-12-10).
2. After 0.8.0 is out: upgrade the old `lugh-node` still running on jupiter and saturn. It runs from `/usr/local`
   on Dannan 0.8.5, older than P0 (the coordinator found it, 2026-12-08).
   Then loosen Dagda's limit in `debian/control` from `<< 0.8.3~` to `<< 0.9~` with the next repin (the coordinator
   asked, 2026-12-10; Louhi takes any 0.8 patch). Nothing found needs it tighter: the runtime dependency comes from
   the library's own package name (`libdagda0.8.2`), and `lugh-dev` does not depend on Dagda. Until 0.8.0's debs are
   staged the build nodes stay on `libdagda-dev` 0.8.2: check it before the release, coverage, tidy and package legs, and
   tell the coordinator if it moved. The package leg's container takes 0.8.2 from apt by a preference.
3. P0, when Dannan 0.15.0 is tagged. Its repin also brings (the coordinator, 2026-12-10): b4f9240 removes
   `steady_time_source()` and `system_wall_clock()` and their defaults, so the composition root builds
   `SteadyTimeSource` and `SystemWallClock` and hands them in, and an options clock left `nullptr` throws; 237b3f2
   makes a cleanly stopped peer read whole, not minority.

0.8.0's gate and debs build against the installed `libdagda-dev` 0.8.2 (on apt, on jupiter, saturn and venus), never
on neptune until Ilmarinen 0.1.0 is staged (the coordinator, 2026-12-08).

Paused until the update is done: the `StaticSite` move, B1, B3, P8.2 onward (P8.3 carries the caught-up health check),
dependants items 2 and 3, Aonbharr's L2, and anything else the update does not need.

## Open, owned by Lugh

- **The admin console's first plugin is Lugh's admin UI**, after the 0.8.0 tag (the coordinator, 2026-12-10). Its contract
  is `../tir-admin/docs/plugins.md`. What Lugh lacks for it, read against the code on 2026-12-10:
  - Lugh sends no CORS header anywhere. The console needs its origin allowed on `/oauth2/token`, on the API (with the
    preflight and the `Authorization` header), and on the manifest and the module; never credentials. Which origins is
    a setting, and an empty one keeps today's behaviour.
  - `/.well-known/tir-admin.json`, and a second, library build of the dashboard with its styles for a shadow root.
  - Routes that take only a signed-in session refuse a token (`docs/api.md`, "a session"), so a person's own factors
    and password cannot be managed from the console as it is: a question for the maintainer, not to be loosened here.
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
- Every gate runs on the build cluster, on arm64; hosted CI is never a gate. The maintainer asked for amd64 builds of
  every package (2026-12-10), which ends "arm64 only for now".
- Dependencies are linked, never copied in: installed packages or a sibling's install prefix, by `find_package`, pinned
  by version (the maintainer, 2026-12-07). Sanitizer and fuzz builds link only sanitized debs, and clone the siblings
  from source at the same pins until those exist (the coordinator's ruling). Copied sources duplicate the owner's code
  and drift from its releases.
- GitHub CI runs on pushes to `develop` and `main` only, and passes (the maintainer, 2026-12-10). Its jobs use the arm64
  runner, because Dagda 0.8.2 and Lir 0.2.1 are on apt for arm64 only. The x86-64 GCC job is out of `ci.yml` until
  the coordinator says their amd64 packages are published (the maintainer has asked for amd64 builds of every package);
  its line is in a comment there. A repin reaches GitHub's `develop` only once its packages are on apt.
- The stack built on Dannan and Dagda is named the Tir stack (the maintainer, 2026-12-10, relayed by Dannan's session).
  The name changes no package, namespace, repository or version. The documents use it on `develop`, after 0.8.0's commit.
- Every project carries an `LLMS.yaml` at its root, committed with its next release; Lugh's is 0.8.0 (the maintainer,
  2026-12-10, relayed by the coordinator). It is a document: not installed, and not in CMake, the suite or a script.
  Keep it true when an interface, a standard, a package or a document it names changes.
  Anything the schema could usefully carry goes to the LLMS.yaml session by message, with an example and who would use
  it, for the maintainer to review; until then a field of our own begins with `x-`, and no work waits on an answer.
  It refers and does not contain, at most 1 MB (the maintainer, 2026-12-10); ours is 28 kB and need not shrink.
  Optional after 0.8.0: the long conformance notes moved to `docs/oauth.md` and pointed to. One document it needs does
  not exist: a reference for the sign-in pages (`/health` and `/ready` are in `docs/api.md` since 2026-12-10).
- 0.8.0's coverage and tidy results stand at 8af733f as long as only documents and the plan differ from there to the
  tag (the coordinator, 2026-12-10): neither reads them.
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

P1 to P7, P9 to P12 done. P8 (the cluster on the stack): P8.0 done, P8.1 done (ships in
0.8.0), P8.2 to P8.4 after P0, P8.5 to P8.7 wait on Dagda. P13 (SSO rollout: blackraven-admin, T.O.M.S, AthenaSIP admin, Macha) not started.
