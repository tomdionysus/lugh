# Active work

What is open, who waits on what, and the decisions that govern it. Finished work goes to `COMPLETED.md` with its date
and test counts.

## Resume here (2026-12-07)

Released: 0.7.0 (`main` at 63ddb41; Dannan 0.12.4, Dagda 0.5.0, Lir 0.2.0). `develop` has since gained the coverage
work, one LDAP fix (`CHANGELOG.md`, Unreleased) and Aonbharr's L1. `feature/p8` has P8.1 commits 1 to 4 (68a9e31,
1087 of 1087) and takes `develop` by merge, never rebase. Tir ML keeps 2 cores on every build node: every Lugh step runs
at -j2 or less.

Next, in order:
1. **Link the stack on `feature/p8`** (below): repin to Dannan 0.14.1, Dagda 0.7.1 and the stack's Boost 1.92, all
   linked from the debs every build node has.
2. P8.1's health check on Dagda 0.7.1's caught-up signal (shipped in Dagda 0.6.0).
3. P0, when Dannan 0.15.0 is tagged.
4. P8.2 to P8.4 on Dagda's register map (in the pinned 0.5.0), after P8.1.
5. The next release, with `lugh-dev`, its package built from its tag against the debs it pins.

## Open, owned by Lugh

- **Link dependencies, never copy their sources** (the maintainer, 2026-12-07). Today Dannan, Dagda and Lir are
  FetchContent clones of the sibling checkouts by default (root `CMakeLists.txt`), CI checks the siblings out beside
  Lugh (`.github/workflows/ci.yml`), and `docs/client.md` tells relying parties to FetchContent `lugh_client`. The
  removal, per the maintainer's answers and the coordinator's cluster-wide rulings (2026-12-07):
  - `find_package` only, from the tomcully apt debs or a sibling's install prefix; the FetchContent paths and
    `LUGH_SYSTEM_DEPENDENCIES` go once the linked build passes the suite.
  - `feature/p8` first: Dannan 0.14.1, Dagda 0.7.1 and Boost 1.92, the versions every build node has installed (other
    sessions build against them, so Lugh installs no older ones). `develop` keeps fetching its 0.12.4 and 0.5.0 sources,
    a recorded temporary exception, until P8.1 merges; the next release is cut after that.
  - Lir: `liblir-dev` 0.2.0 is built on Dannan 0.10.x and cannot link beside Lugh's Dannan, so Lugh links an install
    prefix of Lir 0.2.0 built against its Dannan on the build node; if that does not compile, a recorded exception
    until Lir releases on the current Dannan.
  - Sanitizer and fuzz builds: sanitized -dev debs only, which Dannan and Dagda will ship; until then they keep
    building the siblings from source (the coordinator's ruling, which supersedes Lugh's earlier answer of instrumented
    prefixes).
  - Lugh ships `lugh-dev` (`lugh_client`'s headers, library and CMake config, `find_package(lugh)`, asked by Kvasir)
    with the next release; `docs/client.md` moves to it.
  - CI installs the debs from the tomcully apt source instead of checking out the siblings.
- **P0, post-quantum crypto behind ports** (the maintainer, 2026-12-06, outranks everything): Lugh's crypto moves onto
  Dannan 0.15.0's `dannan::crypto` Suite, built in the root, with ML-DSA-65 beside ES256 and EdDSA for tokens; today's
  free functions (`dannan::identity` sign, verify, HMAC, AEAD, HKDF, Argon2, `random_bytes`) are injected instead.
  Waits on the 0.15.0 tag; Lugh does not pin `feature/crypto-ports` (no Lugh-side copies of Dannan's ports). Dannan's
  answer to Lugh's needs (2026-12-07):
  - The root builds `crypto::openssl::EvpSigner` and `EvpVerifier` for es256, ed25519 and ml_dsa_65; ES256 signatures
    are raw r||s. `EvpHash(sha256)` serves PKCE and DPoP.
  - `Argon2id::verify` reads stored PHC strings; test Lugh's existing strings through it before relying on it.
  - Custody v1 to v2 by `dannan-custody upgrade`; `kdf_v1` stays through 0.15.x.
  - The JOSE "alg" map is Lugh's own (ML-DSA-65 per the COSE/JOSE draft).
  - TOTP: `EvpHmac(sha1)`, wrapped by Lugh in `Relaxation::admit`.
  - TLS for browsers and LDAP clients waits on 0.15.0 step (3): a group list per listener, classical only under a named
    Relaxation.
  IoC breaches B1 and B2 are fixed with it.
- **Aonbharr's L2**: the DPoP proof check moved into `lugh_client` for relying parties (blocks nothing), after P0.
- **IoC fixes after the mission**: B3 (`StaticSite::read` reads files outside `system::Files`) and the check's gaps
  (file reads, Dannan's `random_bytes`).
- Not scheduled:
  - Principal events over Lir and the status read `lugh:principals.status` (`2026-11-15-principal-events.md`; asked by
    Mimir and Louhi), after P8.1.
  - Hashing on `sched::WorkerPool`; until then the hashing queue is unbounded, a known gap.
  - Socket activation for the listeners: `inherited_socket` checks LISTEN_PID, which a test cannot set.
  - `@lugh/admin-ui`'s later asks, each from one consumer alone: Lir's payload viewer, Mimir's number tile with a
    sparkline and monospace editor, Louhi's read-only JSON view.
  - More coverage, if wanted: the LDAP connection's controls over the wire first (`docs/coverage.md`).

The dependants (Louhi, Kvasir, Mimir, Lir's plugin) are told of each change before it lands and at each tag.

## Waiting on others

- **Dagda's caught-up signal** (`../dagda/TODO/2026-11-20-louhi-reads.md`, section 2), for P8.1's health check. Built on
  Dagda's `feature/caught-up`; Lugh takes it at the release that carries it. Per space (`lugh/scope`, `lugh/secrets`,
  the back-off space): `Heads::watch_caught_up` drives `/ready` and lets sign-in answer from the live table;
  `caught_up(space, fresh, ...)` gates genesis, POSIX number allocation and unique-name writes; sign-in, token and bind
  answer 503 rather than read a lagging view. In a split an unheard holder holds sign-in at 503 for up to `dead_after`
  (30 s), the maintainer's ruling of 2026-12-01.
- **Dannan 0.15.0** (P0, above).
- **Dannan 0.13.0** (in the 0.14.1 repin): PROXY v2 and a static site in its HTTP server; when pinned, `node_config_test`'s loader calls
  `supervise::add_program_settings` instead of declaring the log and io-thread settings itself.
- **Dagda**: the follower-lag fix (slice 2) for P8.5; the switch for its tools (until then a local install carries
  `dagda-migrate`); its own collector provider over register spaces, at the release it names. P8.6 waits on the durable
  AcceptorStore and Dannan's register layer, P8.7 on D9.
- **The maintainer, at P13**: `docs/architecture.md` question 10 (TLS for T.O.M.S sites, or sign-in only at the hub).

## Dependencies pinned

| Dependency | `develop` (0.7.0) | `feature/p8` | Used by |
|---|---|---|---|
| Dannan | 0.12.4 | 50c413b (develop) | everything |
| Dagda | 0.5.0 | 0.5.0 | the tests; the node from P8.1 |
| Lir | 0.2.0 | 0.2.0 | the tests and `lugh::client_topics` only |

`LUGH_DANNAN_REF`, `LUGH_DAGDA_REF` and `LUGH_LIR_REF` in `CMakeLists.txt`. A pin moves only at a minor release or for a
fix Lugh needs, never for a patch alone (the maintainer, 2026-12-01).

## Standing decisions

- P0 outranks everything; the mission (an operational Ilmarinen cluster) sets the build cluster's priority: Dagda,
  Ilmarinen, Manannan first. Lugh is not a priority session.
- Dependencies are linked, never copied in: installed packages or a sibling's install prefix, by `find_package`, pinned
  by version (the maintainer, 2026-12-07). Instrumented builds link instrumented prefixes. Copied sources duplicate the
  owner's code and drift from its releases.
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
  suite on the cluster, sanitizers on hosted CI. Lugh keeps ASan and TSan once per phase. Long jobs run in the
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

P1 to P7, P9 to P12 done. P8 (the cluster on the stack): P8.0 done, P8.1 under way on `feature/p8`, the rest waits on
Dagda. P13 (SSO rollout: blackraven-admin, T.O.M.S, AthenaSIP admin, Macha) not started.
