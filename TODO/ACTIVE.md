# Active work

What is being worked on now and what comes next. When an item ships, move it to `COMPLETED.md` with the date and the outcome.

## Resume here (2026-12-07)

Tir ML keeps 2 cores on every build node (the maintainer, 2026-12-07): every Lugh step runs at -j2 or less.

**P8.1 commit 4 is done** on `feature/p8` (68a9e31, pushed; 1087 of 1087): Dagda's node runs inside `lugh-node`, the
keyring opened under custody before the node starts. P8.1 now waits only on Dagda's caught-up signal for its health
check; P0 waits for Dannan's 0.15.0 tag. Lugh has nothing to build until one of them lands, except Aonbharr's L2 (after
P0) and the IoC fixes (after the mission).

Earlier (2026-12-07): Aonbharr's L1 path scopes landed on `develop` (e6e22d0; 1082
tests pass, debug build on the cluster) and Aonbharr confirmed the rules match its own. Aonbharr's note: a prefix with
lower-case hex or a needless escape (`/a%7Eb`) passes `valid_path_prefix()` but is never in Aonbharr's normal form, so
it grants nothing (Aonbharr logs a WARN); anything in Lugh that helps write these scopes should emit upper-case hex
and no needless escapes. Lugh is not a priority session on the build cluster. The forge mirror is in place.

## Before the pause (2026-12-01)

**Released: 0.7.0** (`main` at 63ddb41; Dannan 0.12.4, Dagda 0.5.0, Lir 0.2.0, no RSA). Its package is in the tomcully.com
apt repository and installs in a fresh `debian:trixie`. Whether a pushed tag may move is decided each time (the
maintainer, 2026-12-01); Ilmarinen pins 0.7.0 and asked that tags not move again.

**On `develop` since 0.7.0:** the coverage work, done at 93.92% of branches (`COMPLETED.md`; `docs/coverage.md` says what
is left and why), and one fix in `CHANGELOG.md`'s Unreleased (an LDAP member that could not be read is unavailable, not
"no such member"). The next release takes them.

**Now: P8.1 on `feature/p8`**, the long-lived P8 branch (`2026-11-13-p8-plan.md`, "P8.1, settled"): `lugh-node` a Dannan
node, its settings in P8's names, the main on `supervise::run_node_program`, the keyring rooted in custody, `lugh`
advertised and Dagda's `Node` opened. Commits 1 to 4 are done (the settings' new names, the main on the helper, the
keyring under custody, Dagda's `Node` heads only). It is pinned to a Dannan develop commit (50c413b, 0.12.4's work and
canonical decoding) and passes 1087 of 1087. It goes as far as it can without Dagda's caught-up signal, which its health check (the
caught-up spaces) waits for. Founding is Dannan's third minor, so `lugh-node init` stays Lugh's command word until then.
`develop` is merged into `feature/p8` after each change there, never rebased.

**Next, in order:**
1. P8.1's health check, when the Dagda release carrying the caught-up signal is tagged (below).
2. P8.2 to P8.4 on Dagda's register map (D6, in the pinned 0.5.0), after P8.1.
3. The next release's Debian package, built from its tag against the Dannan and Dagda debs it pins.

When Dannan 0.13.0 is tagged and pinned, `node_config_test`'s loader calls `supervise::add_program_settings(reader,
prefix)` instead of declaring `log.level`, `log.format` and `node.io_threads` itself. A pin moves only at a minor release
or for a fix Lugh needs, never for a patch alone (the maintainer, 2026-12-01).

## Waiting on others

- **Dagda's caught-up signal** (`../dagda/TODO/2026-11-20-louhi-reads.md`, section 2; the design
  `TODO/2026-12-01-caught-up.md` on Dagda's `feature/caught-up`, reviewed 2026-12-01). Built and passing on the cluster
  (d9fe219, on Dagda 0.5.1); Lugh takes it at the Dagda release that carries it. Per space (`lugh/scope`, `lugh/secrets`,
  the back-off space):
  - `Heads::watch_caught_up` (both edges) drives `/ready`, and a watch held for the node's life lets sign-in answer from
    the live table with no network.
  - `caught_up(space, heads::Freshness::fresh, deadline, executor, done)` gates genesis, POSIX number allocation and
    unique-name writes; it covers any head a majority accepted before the call.
  - Sign-in, token and bind decisions answer 503 rather than read a lagging view. `peers_compared == 0` is "no peers",
    distinct from caught up. In a split an unheard holder holds sign-in at 503 for up to `dead_after` (30 s), the
    maintainer's ruling of 2026-12-01.
- **Dagda's register map, D6** (in Dagda 0.5.0, pinned; `../dagda/TODO/2026-11-20-register-map.md`). P8.2 to P8.4 make
  `lugh/scope` and `lugh/secrets` register-map spaces (`TombstonePolicy::never()` with tombstone-wins, HLC stamps),
  and `merge::winner` and `merge()` go (`UniqueIndex` stays). Lugh's own value bound (`merge::kMostValueBytes`, 256 KiB)
  drops to Dagda's 64 KiB at P8.3.
- **Dannan's HTTP server** (Dannan's develop, for 0.13.0): PROXY v2 at the listener and a static site for the
  dashboards; the DNS and HTTP clients follow. Nothing moves before the 0.13.0 tag.
- **Dagda's follower-lag fix** (slice 2) for P8.5: a disable seen on another node within about a second.
- **Dagda's switch for its tools** (its next release). Until then the fetched node build compiles `dagda-migrate` and
  `dagda-bench`, and a local install carries `dagda-migrate`.
- **The maintainer, at P13**: `docs/architecture.md` question 10 (TLS for T.O.M.S sites, or sign-in only at the hub).

P8.5 waits on Dagda's slice 2, P8.6 on the durable AcceptorStore and Dannan's register layer, P8.7 on D9.

## Open, not scheduled

- **P0, post-quantum crypto behind ports** (the maintainer, 2026-12-06, outranks everything): Lugh's crypto moves onto
  Dannan 0.15.0's `dannan::crypto` Suite, built in the root, with ML-DSA-65 next to ES256 and EdDSA for tokens. Today's
  free functions (`dannan::identity` sign, verify, HMAC, AEAD, HKDF, Argon2, `random_bytes`) are injected instead.
  Inventory and IoC breaches B1 to B6 were sent to the coordinator on 2026-12-07. Lugh waits for the 0.15.0 tag and does
  not pin Dannan's `feature/crypto-ports`, because Lugh-side copies of the ports would duplicate Dannan's code (the
  maintainer, 2026-12-07). Meanwhile: Aonbharr's L1, then P8.1 commit 4. Lugh's needs (Signer and Verifier per
  algorithm for JWS, a SHA-256 Hash for PKCE and DPoP, the TOTP SHA-1 relaxation, the custody v2 re-seal, TLS for external
  clients) went to Dannan on 2026-12-07. Dannan's answer, the same day:
  - The root builds `crypto::openssl::EvpSigner` and `EvpVerifier` for es256, ed25519 and ml_dsa_65 beside the Suite.
    ES256 signatures are raw r||s.
  - `EvpHash(sha256)` serves PKCE and DPoP.
  - `Argon2id::verify` reads stored PHC strings; test Lugh's existing strings through it before relying on it.
  - Custody v1 to v2 by `dannan-custody upgrade`; `kdf_v1` stays through 0.15.x.
  - The JOSE "alg" map is Lugh's own (ML-DSA-65 per the COSE/JOSE draft).
  - TOTP: `EvpHmac(sha1)`, wrapped by Lugh in `Relaxation::admit`. There is no RelaxedMac.
  - TLS for browsers and LDAP clients waits on 0.15.0 step (3): a group list per listener, classical only under a named
    Relaxation.
- **Link dependencies, never copy their sources** (the maintainer, 2026-12-07: "You should be linking dependecies, NOT
  copying in their sources"). Lugh's findings, sent to the coordinator: Dannan, Dagda and Lir are FetchContent clones of the
  siblings by default (root `CMakeLists.txt`); `docs/client.md` tells relying parties to FetchContent `lugh_client`.
  The removal: `find_package` only, from the tomcully apt debs (`libdannan-dev`, `libdagda-dev`, `liblir-dev`) or a
  sibling's install prefix during development; the FetchContent paths go, with `LUGH_SYSTEM_DEPENDENCIES`. The
  maintainer's answers (2026-12-07): sanitizer and fuzz builds link instrumented install prefixes of the siblings' pinned
  refs, built on the build node outside Lugh's tree and found by `CMAKE_PREFIX_PATH`; `feature/p8` links an install prefix
  of Dannan at its commit pin until Dannan's tag, then the deb; Lugh ships `lugh-dev` now (`lugh_client`'s headers, library
  and CMake config, `find_package(lugh)`), with the next release, and `docs/client.md` moves to it.
- **Forge mirror**, done 2026-12-07 (the maintainer approved): a second remote, `forge`, set up outside the repository.
  Push to it after each push to origin, with `--all` and `--tags` only.
- **IoC fixes after the mission**: B3 (`StaticSite::read` reads files outside `system::Files`) and the check's gaps (file
  reads, Dannan's `random_bytes`). B1 and B2 go with P0.
- **Aonbharr's asks** (`../aonbharr/TODO/2026-12-06-requests.md`, L1 and L2), owned by Lugh, accepted in shape on
  2026-12-07: L1, path scopes `aonbharr:<action>:<tenant>/<prefix>` beside `TopicGrants` in `client/scopes.h`, issued by
  consent and admin (blocks Aonbharr's phase 3 upload API). The tenant is `[a-z0-9-]{1,63}` with no `-` at either end,
  owned by Aonbharr. The prefix is compared byte for byte, as written, at segment boundaries, against Aonbharr's normal-form
  path (dot-segments removed, only unreserved escapes decoded, `%2F` kept) and is never decoded again. L2, the DPoP proof check moved into `lugh_client` for
  relying parties (blocks nothing).

- **Principal events over Lir**, and the status read `lugh:principals.status` (`2026-11-15-principal-events.md`; asked by
  Mimir and Louhi). Recommended after P8.1, on Lir's `lir::client`.
- **Hashing on `sched::WorkerPool`**, at P8.1. Until then the hashing queue is unbounded, a known gap.
- **Socket activation** for the listeners, deferred: `inherited_socket` checks LISTEN_PID, which a test cannot set.
- **lugh_client as an installed package** (`find_package(lugh)`, asked by Kvasir), with a `lugh-dev` Debian package.
- **`@lugh/admin-ui`'s later asks**, each from one consumer alone (theirs to build unless another asks): Lir's payload
  viewer, Mimir's number tile with a sparkline and monospace editor, Louhi's read-only JSON view.
- **More coverage**, if wanted: the LDAP connection's controls over the wire come first (`docs/coverage.md`).

The dependants (Louhi, Kvasir, Mimir, Lir's plugin) are told of each change before it lands and at each tag; none needs
a change now.

## Dependencies pinned

| Dependency | `develop` (0.7.0) | `feature/p8` | Used by |
|---|---|---|---|
| Dannan | 0.12.4 | 50c413b (develop) | everything |
| Dagda | 0.5.0 | 0.5.0 | the tests; the node from P8.1 |
| Lir | 0.2.0 | 0.2.0 | the tests and `lugh::client_topics` only |

Set by `LUGH_DANNAN_REF`, `LUGH_DAGDA_REF` and `LUGH_LIR_REF` in `CMakeLists.txt`, each cloned from the sibling checkout
into the build tree. A relying party that fetches lugh_client alone (`LUGH_BUILD_NODE=OFF`) fetches Dannan and nothing
else; the package build uses the installed Dannan (`LUGH_SYSTEM_DEPENDENCIES`).

## Builds, tests and gates

`CONTRIBUTING.md` says how to build and test. What the work here also follows:

- No builds or tests on the development workstation, only on the shared arm64 build nodes, and no clangd indexer there
  (the maintainer, 2026-11-14). How to reach the nodes and their claim board is in the gitignored `CLAUDE.local.md`; host
  names and addresses never go in the repository. A job claims only the cores it uses, at `nice -n 19`, takes whichever
  node is free (the 4 GB node takes no sanitizer, fuzz or coverage build), and releases its claim as it ends.
- Gates (the maintainer, 2026-12-01, `CLAUDE-STYLE-2026.md`): the full local matrix (ASan, UBSan, TSan, fuzz, coverage,
  tidy, package) runs only for a minor release, once; a finding is checked by the one configuration that found it. A
  patch release or a branch gets a release build and the suite on the cluster, with sanitizers on hosted CI, read when
  it ends. Lugh keeps ASan and TSan once per phase, not after every fix.
- A long job is one background command that ends when the job does, never a polling loop.
- Tests run once; a test that fails at random is a bug, never noise (the maintainer, 2026-11-20).

GitHub CI runs on pushes to `develop` and `main` and on pull requests, not for TODO, docs or Markdown changes; CodeQL on
`main` and weekly. Lugh runs as a single-node test service on the build nodes, each its own genesis.

## Documents

Live:
- `2026-11-13-p8-plan.md`: P8, steps P8.0 to P8.9, and the maintainer's rulings for it.
- `2026-11-13-lugh-needs-of-the-stack.md`: what Lugh needs of Dannan (N1 to N10) and Dagda (G1 to G15), with the answers.
- `2026-11-20-dependants.md`: what each dependant needs of Lugh, and the shared admin UI.
- `2026-11-15-principal-events.md`: principal changes over Lir, and the status read. A design, not scheduled.
- `../dagda/TODO/2026-11-03-stack.md`: what each project of the stack owns.

Done, kept as the design record (source comments cite them by path, so they keep their names):
`2026-11-04-oauth.md` (P6), `2026-11-04-ldap.md` (P9), `2026-11-14-p10-plan.md` (P10), `2026-11-15-p11-webauthn.md` (P11),
`2026-11-15-self-factors.md`, `2026-11-15-dannan-0.8.md`, `2026-11-16-p7-dashboard.md` (P7), `2026-11-16-p12-hardening.md`
(P12), `2026-11-20-client-relying-party.md`.

In `docs/`: `architecture.md` (the design), `api.md`, `oauth.md`, `ldap.md`, `client.md` (lugh_client),
`threat-model.md`, `packaging.md` (the Debian package), `provenance.md`, `coverage.md` (what the tests do not reach).

## Standing decisions

The ones that shape the next work; the rest are in the plans and `COMPLETED.md`.

- No special-case code for a single node: every project is a leaderless, multi-master soft cluster (the maintainer,
  2026-11-20).
- No duplicated functionality: the deepest shared dependency owns a piece, and of two projects that depend on each
  other the lower keeps it. When a dependency's release adds what Lugh wrote itself, Lugh moves onto it.
- Every service's configuration is YAML through `dannan::config`, with flags and environment variables as overrides,
  named from the YAML key (Dannan's `docs/config.md`); the variable prefix is `LUGH`.
- Coverage: branches stopped near 94%, the rest recorded in `docs/coverage.md`, no seams added to production code to
  reach more (the maintainer, 2026-12-01). CI's coverage job reports to Codecov.
- GoogleTest for all C++ tests; the admin React uses Vitest.
- Passwords follow the usual standards: no promise about their characters, ever.
- Features and milestones are developed on branches and squash-merged into `develop` when complete. A long-lived
  branch takes `develop` by merge; a pushed branch is never rebased or force-pushed unless the maintainer asks.
- Versions are written in full, `x.y.z`, in pins, requests, docs and messages; a Debian range is the one range.
- Releases: the README is about installing and using Lugh; `CHANGELOG.md` gets each release's entry before its tag,
  with a line for each dependency repin; minor or patch bumps only. Main and release tags are pushed once a release's
  gate is green (the maintainer, 2026-11-22); the package is built from the tag, and adding it to the apt repository
  is the maintainer's.
- Nothing identifying in tracked files or commit messages: no host names, addresses, user paths, session names, or the
  maintainer's name outside copyright notices (the history was scrubbed 2026-11-20, and `develop` and `feature/p8`
  rewritten for one slip on 2026-12-01).
- The sealed store, keyring, `Files`, `Console` and the node's start-up stay coroutines and frozen until Dagda carries
  Lugh's spaces, then are deleted.
- Lugh's domains are `lugh/scope` (every node a member) and `lugh/secrets` (Lugh nodes). TOTP and recovery codes
  become agreement registers, failing closed on a minority side (the maintainer, 2026-11-15).
- `lugh_client` links Dannan and knows nothing of Lir; Lir's MQTT permissions are Lugh topic scopes, checked by
  `lugh::client_topics` on Lir's codec.
- WebAuthn is offered only when `oauth.issuer` is set, whose host is the RP ID.
- At a start the keyring is opened before the Dannan node is built (`before_start`, on pools of its own), and the
  node is given the source custody was opened under, unless `cluster.custody.*` names one. Dagda refuses a node without
  custody; this way custody exists before the node opens it, a pre-custody keyring is moved under custody first, a
  passphrase is typed once, and a keyring that cannot be opened exits 1. The cost, accepted: custody is opened twice,
  so a passphrase install runs Argon2id twice at start (P8.1 commit 4, 2026-12-07).
- Dependencies are linked, never copied in: installed packages or a sibling's install prefix, by `find_package`, pinned
  by version (the maintainer, 2026-12-07). Instrumented builds link instrumented prefixes.
- Dagda runs the collector, always; Lugh never runs a collector, sweep or deletion pass of its own over Dagda's objects
  (the maintainer, 2026-12-07, relayed by Dagda). What Lugh keeps from P8.2 on is named in a register's refs or held by
  a claim; anything else persisted becomes collectable after the grace period.
- The synchronous `Result` returns (the config loader, the record codecs) stay as they are, per `CONTRIBUTING.md`'s
  errors rule: what happened returns its result.

## Plan

| ID | Phase | State |
|---|---|---|
| P1 to P6 | Skeleton, keys, sealed store, directory and sign-in, the API, OAuth and OIDC | done (P3 frozen until P8) |
| P7 | Dashboard; administering through a session needs `phr` | done |
| P8 | The cluster on the stack: Dannan's `Context`, Dagda's spaces, replacing the sealed store and keyring | P8.0 done; P8.1 under way on `feature/p8`; the rest waits on Dagda |
| P9 | Writable LDAP | done |
| P10 | `lugh_client` | done; relying-party pieces and topic checks added 2026-11-20 |
| P11 | WebAuthn, passkeys and `phr` | done |
| P12 | Hardening: fuzzing, the sandbox, key rotation drills, the threat model | done |
| P13 | SSO rollout: blackraven-admin, T.O.M.S, AthenaSIP admin, Macha; one break-glass account each | not started |
