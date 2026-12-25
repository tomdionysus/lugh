# Complete

What shipped, newest first, with the date and why.

## 2026-12-25: the request header limit a setting, and the system's roots guarded

On P0's branch (`feature/crypto-update`), not yet in `develop`. An ML-DSA-65 token with its proof is over 12 KiB, and the server
dropped a connection whose headers were too long without a word: `https.most_header_bytes` (default 32 KiB, 16 to 256) now holds
for both listeners, and more is answered `431 headers_too_large`. `HttpsClient` was found, by reading, to take the system's roots
as Dannan 0.16.0 requires; two tests now hold it to that, and a second constructor takes the caller's own `ClientTrust`. Each run
once on Dannan 0.15.0, a release build with no warnings:

| Commit | Result |
|---|---|
| f52552f (the tests, no mend) | 41 of 44; `TheRequestHeadersMayBe32KiBAndMoreIs431`, `TheMostRequestHeadersIsTheOperators` and `Config.TheMostHttpsHeaderBytes` red |
| 7befd38 (throwaway: `ClientTrust` given an empty path) | 0 of 2: the constructor throws, so both `SystemRootsTest` cases stop in their set-up, neither at its own assertion |
| e5c6073 (throwaway: the server's check turned off) | 1 of 2; `NoKeysAreReadWhenTheyDoNot` red, keys read where none should be |
| eb3b128 | 65 of 65 (`HttpServer`, `Config`, `IocCheck`, `HttpsTest`, `MtlsHttpsTest`, `SystemRootsTest`, `OutboundTest`); `lugh-node` built, no warnings, and `IocCheck` 4 of 4 |

The second break turns off the check and does not remove the trust line, because Dannan refuses an empty trust while checking, and
the case would have passed. `KeysAreReadWhenTheyHoldTheIssuersRoot` has still to be seen red at its own assertion (`ACTIVE.md`).
The header test that ended `...AndNoMore` is now `TheRequestHeadersMayBe32KiBAndMoreIs431`: it asserted
the dropped connection, which was the fault.

## 2026-12-25: the client library's log, and the end of its use of what it is lent

Two findings of the services: the library logged nothing when an issuer's keys could not be fetched, and a fetch under way when a
`RelyingParty` was destroyed went on to use its client and verifier. `TokenSource` had both. Merged into `feature/admin-verifier`
at 902ce5f. Each run once under ASan and UBSan, on a commit of Dannan's 0.16.0 branch:

| Commit | Result |
|---|---|
| d6ddbec | 9 of 11, the two log cases red |
| 0ac0a08 | 11 of 11 |
| c9d823a | the four lifetime cases red, one by the sanitizer (heap-use-after-free) |
| 1db68f8 | `KeySourceTest` 11 of 11, `RelyingPartyTest` 21 of 21 |
| 96228b3 | the five `TokenSource` cases red |
| 902ce5f | the whole client library: 38 of 38, 13 of 13, 11 of 11 |

3dc6661, `TokenSource`'s `stop()`, was not run alone. The log's mend was first written as 416b0f4, which did not compile (a variable declared in the block before its
use), and amended before it was pushed.

## 2026-12-25: a person's token from the trial's issuer, taken by a service

- `louhi-check`, a test person in the operators group, was enrolled by a link (a password, then a passkey) in a headless Chromium on the
  issuer's node, and signed in with the passkey through the console's client at `urn:lugh:acr:phr`. The first person through an
  enrolment link and the first authorization code flow on a running node of the admin console's build (b4388b6).
- Louhi's node took the token: `whoami`, `cluster`, `node` and `nodes` answered 200, `projects` 403 (`louhi:read` names no project), and the
  token with one character of its signature changed 401. It had read the issuer's keys over the ML-DSA-65 front with classical TLS refused.
- Found on the way, in our script and not in Lugh: `openid` without a `nonce` is refused, `invalid_request`, "nonce is required with openid".

## 2026-12-25: the console trial's issuer, rehearsed

`develop`'s node (built at b4388b6, 1164 of 1164) set up once on a build node under a throwaway name, then removed: genesis, root's
passkey in Chromium, a registrar client, seven apis, the group `operators` with fourteen scopes, the console as a first-party `spa`,
two users. Discovery named the issuer behind the proxy's port, CORS answered the console's origin, each user got an enrolment link
and the link's page answered 200. Not covered: a proxy in front, a user enrolling, the console's sign-on.

The real one followed the same day, the same way, with sixteen scopes (two of Manannan's added before genesis), and the node was
started. A script that adds scopes to a running issuer was run once against it with one it already held: the group stayed at 16
and the console at 19.

## 2026-12-25: applications, the cases step 4 of P8.4 still lacked

`feature/p8-access` 2a4a955, merged up to `feature/p8-registers` 278c8b9 and run there once: no warnings, `AppsTest.*` 19 of 19.
New: a prefix taken on a node not yet heard is taken; one taken at the same moment elsewhere leaves both standing and neither
honoured until one is removed; an application that a merge left over the limit takes no more groups and can still lose them.
The first writing of the second case expected a refusal and failed at 8cfd914 (17 of 18): the test was wrong, not the code, since
the design has both pass.

## 2026-12-25: the directory waits on the node's own timer

`feature/p8-root` a18c304, merged up to `feature/p8-registers` 3b3c518 and run there once, on Dannan 0.15.0: `lugh-node` and
`lugh_tests` with no warnings; `DirectoryFollower.*` 15, `DirectoryLeaseTurn.*` 6 (on a cluster) and `IocCheck.*` 4, all passed.
The root had a timer of its own on the system's clock where the node has one on its injected time. The tests' schedules now return
a cancel, as Dannan 0.16.0 asks; not yet built against it. The two changed test files on a space nobody has founded compiled and
still wait on Dagda's mend.

## 2026-12-25: access over the shared view (P8.4), and used codes in agreed registers (P8.6, part A): their unit runs

- `feature/p8-access`, on a build node, a release build with no warnings: 1237 of 1238 at 0e5f96e, every test but the process tests
  and the three suites that found a cluster. The one,
  `OAuthEndpointsTest.TheDevicePagesWhenTheApplicationOrTheStoreFails`, looked for the message of unreadable groups where one view
  now misses the application first; mended at b716bb2, passed in the next run.
- `feature/p8-registers`, the same tests and no warnings: 1249 of 1251 at ecda013, `RegisterUsesTest.*` on Dannan's simulation of three
  nodes among them. The two, `StoreFaultsTest.ACodeSpentAtTheSameMomentElsewhereIsRefused` and
  `StoreFaultsTest.ARecoveryCodeSpentAtTheSameMomentElsewhereIsRefused`, failed a write of the store's table, where a use is no longer
  kept. They now race the use through the port, and a cluster that cannot be asked answers `unavailable` where a failed write
  answered `failed`; `StoreFaultsTest.*` 12 of 12 at 780bcb8.
- `feature/p8-registers` at 780bcb8 besides: `IocCheck.*`, `Config.*` and `StoreDomainTest.*` 31 of 31, the dashboard's type check clean
  and its web tests 59 of 59.
- Still to pass: the three-node cases, on Dagda's mend, and the process tests; the sanitizers at the phase's end.

## 2026-12-25: the directory's move, step 6: the root over Dagda's node, its unit run

On `feature/p8-root` at e0a94c1, on a build node, once: `lugh-node` and `lugh_tests` compiled with no warnings, and 1194 of 1194
tests passed. Left out of that run and still to pass before P8.3 merges: the process tests, and `DirectoryThreeNodes`,
`DirectoryRegisterSpace` and `DirectoryFounding`, which wait on Dagda's mend for a space nobody has founded. What step 6 holds, and
the tests renamed with their reasons, are recorded when P8.3 is whole.

## 2026-12-24: the directory's move, steps 1 and 2: the shared records, and the view each node reads

- On `feature/p8-directory`, not on `develop`; a release build, no compiler warnings, each test once:
  - Step 1, records with a stamp for each field and their merge, and step 2's image with its indexes (70f065c, 27dc68c):
    `SharedRecords.*` and `DirectoryImage.*`, 22 of 22.
  - Step 2's follower, over a port with a fake (48512b6): `DirectoryFollower.*`, 12 of 12.
  - The port's adapter on Dagda's registers, on Dagda's own cluster fixture, with the follower's again (751defa):
    `DirectoryFollower.*` and `DirectoryRegisterSpace.*`, 19 of 20. The one that failed,
    `ASpaceNobodyHasWrittenIsNotAnEmptyDirectory`, asked for what Dagda does not do: a node with no peers founds the space on its
    first read. The adapter's own check was wrong with it (it looked for generation zero, which never occurs). Both are mended in
    e86cf6b, and the test is now two, `ANodeStillWaitingForItsPeersHoldsNoHead` and `ASpaceFoundedHereIsAHeadToWriteOver`, not yet
    run when this was written.
- Not yet run: the whole suite on this branch, and the sanitizers, which come at the phase's end.
- These builds are also the first of the formatted post-quantum tree under them (the test binary and what it links).

## 2026-12-24: the post-quantum update, steps 2 and 3 whole: signatures through ports, and ML-DSA-65 tokens

- On `feature/crypto-update`, not on `develop`; each slice's named tests once, no compiler warnings:
  - Step 2, slices 4 and 5 (76def4c, 875589f): signing and checking through the root's ports, and the IoC check refuses free
    cryptography. 254 of 255; the one was the new rule itself, which also matched Lugh's own `random_bytes(entropy, n)`.
    Narrowed, with lines for both forms, and the IoC check's 4 of 4 after.
  - Step 3, slice 6 (c30a6a6): ML-DSA-65 keys made, published and checked. 80 of 80.
  - Step 3, slice 7 (039a832): tokens signed with ML-DSA-65, and with ES256 only where asked. 194 of 194.
- With all of it built: the whole suite once, 1159 of 1159; the npm workspace's type check, and its 83 web tests (24 and 59).
- The formatter's diff (layout only) went in after these runs, and is first built with the repin onto the tags.

## 2026-12-24: the post-quantum update, step 2, slice 3: every random id and token from the root's entropy

- On `feature/crypto-update` (64b5b6d), not on `develop`. Session ids, codes, tokens, links and challenges draw from the entropy
  port the root hands in. 252 of 252 of the slice's named tests, once, no compiler warnings. The first build stopped at one member not
  declared, mended. The formatter's diff (36 files, layout only) went in after the run, and is first built with the whole
  suite at the step's end.

## 2026-12-24: the post-quantum update, step 2, slice 2: passwords and MACs through the root's ports

- On `feature/crypto-update` (aa8dd06), not on `develop`. Argon2id, HMAC-SHA256 and TOTP's HMAC-SHA1 come from
  the root through Dannan's ports, and `totp.sha1` is a Relaxation an operator can refuse. 264 of 264 of the slice's named tests,
  once, no compiler warnings. The first build stopped at one test's call in the old shape, mended. The formatter's diff (22 files, layout
  only) went in after the run, and is first built with the whole suite at the step's end.

## 2026-12-24: the post-quantum update, step 2, slice 1: the data at rest takes its crypto from the root

- On `feature/crypto-update` (99285c0), not on `develop`. The keyring, its manager and the store's log format are handed
  AES-256-GCM, HKDF-SHA256 and the entropy by the root (`lugh::crypto::AtRest`).
- What is already stored still opens: fixed vectors for a sealed log and a keyring, made with Node's crypto (9aa0002), were
  run on the code before it moved (30 of 30 of the named tests, once) and again after it (92 of 92 of the slice's named tests,
  once). Both builds without a compiler warning. The whole suite has not been run on the slice; it runs at the step's end. The
  formatter's changes (layout only, nine files) went in after the run and are not yet built.

## 2026-12-24: the post-quantum update, step 1: the repin onto Dannan 0.15.0 and Dagda's 0.9.0 line

- On `feature/crypto-update` (3cc9cc7), not on `develop`: it waits for Dagda 0.9.0's and Lir 0.3.0's tags. In a private prefix.
- The four TLS listeners take only the hybrid group by default: the new test failed with the fix undone (all four took
  X25519) and passes with it. The whole suite, once: 1134 of 1136; the two failures were Dannan's new words for a refused
  RSA certificate. Those two and the new stored-password test, once, after the mend: 3 of 3. No compiler warning. The
  formatter's changes (layout only, five files) went in after the run and are not yet built.
- **The upgrade, once, on a copy of a real 0.8.1 state directory**, with Dannan 0.15.0's released `dannan-custody`: the new
  node refused to start before the custody step and named the command; after it, two starts each served the same signing
  keys and a client's stored secret; the keyring was sealed again at the first start only; 0.8.1 refused the new state
  and still served the copy kept from before. Not covered: `apt`, `systemd-run`, the credential store, a passphrase.

## 2026-12-24: Lir's and Aonbharr's admin scopes can be granted

- On `develop`. Under `lir` and `aonbharr` Lugh also takes `read`, `admin` and `<area>.write`, the names every service's admin
  API uses, once an api is registered with the prefix; the client library's parsers pass over them (`docs/api.md`).
- **Red**: the 4 new tests failed on the code without the change. **Green**: 1164 of 1164, once, in the release build, no
  compiler warning. The formatter's changes (layout only, two files) went in after the run; hosted CI built the
  text as it stands, all six jobs green (run 51611535835).

## 2026-12-24: a shared test issuer on the build nodes

- The released 0.8.1 package, unpacked beside the pinned packages' prefix, no install and no container; a P-256 test
  authority whose key was removed after signing a leaf per node; prepared state for each of the four nodes.
- **Checked** from another node: an api, a service (its token request answered with the scope asked for), a single-page
  application, a user, a group with a scope and a member, access and an enrolment link, all by the registrar's token.

## 2026-12-24: the client library checks a back-channel logout token

- `Verifier::verify_logout` and `testing::sign_logout_token` (`docs/client.md`, `docs/sign-on-plugin.md`), on `develop`.
- **Red**: 4 of the 5 new tests failed on the code without the check; the fifth passes there too. **Green**: 1160 of 1160,
  once, in the release build, no compiler warning, no formatter difference. Hosted CI: all six jobs passed (run 51560927974).
- With it the 0.8 line's three gates (dependencies, CORS, this) have run on a build node without a container, against the
  pinned packages in a private prefix.

## 2026-12-24: CORS for registered single-page applications

- On `develop` (631b9e8), pushed. The token, revocation and userinfo endpoints, the keys and the metadata answer the pages of
  enabled `spa` applications, by the exact origin of a redirect URI, never with credentials (`docs/oauth.md`, "From a page").
- **Green**: 1155 of 1155, once, in the release build, no compiler warning; 25 new tests. The tests were written first, but could not
  build without the code, so they were never seen red. The formatter's changes (layout, one include's place) went in after
  the run; hosted CI built the text as it stands, all six jobs green.

## 2026-12-24: the web dependencies and the workflow actions, and the plugin on tir-admin-ui 0.1.7

- **Dependencies** (4de597f, on `develop` at GitHub and the forge): Vite 8, TypeScript 7, React 19.3, the workflow actions'
  newest majors. `npm audit` finds nothing before or after, so no CVE was fixed by it. react-router stays on 7 and Vitest on 4:
  their next majors need Node 22, and Debian trixie has 20. **Green**: 1130 of 1130, once, in the release build, no compiler
  warning; the first gate run without a container, on the released packages of the pins unpacked on a build node.
  Hosted CI: all six jobs passed (run 51533614793).
- **The plugin** (eabff92, on `develop`; gated as daa731b, whose code is the same): **red first**, 8 of 47 web tests on the
  old code; then 60 of 60, the typecheck and the web build, on Node 24. Mounted in Tir Admin's console, its ten steps pass in
  three browsers over a stand-in server; what a real server must still show is in the plan.

## 2026-12-23: 0.8.1, the security release

Released on apt for arm64 on 2026-12-23 (tag 0.8.1, 6c80b86); the amd64 packages are built from the tag by the `deb` workflow
(run 51444424077) and wait to be signed. Two faults, both in `CHANGELOG.md`: a writing scope could be turned into an
administrator's, and a token meant for another service opened a person's own routes. With them: the refusal of what a fast clock
stored, `lugh-node recover`, and `https.most_connections`. It was held from 2026-12-11 to 2026-12-23 by the maintainer's order to
stop work, not by a finding.

- **Red first**: of 73 tests over the three suites touched, 14 failed on 0.8.0's code, each for its own fault. The two tests of
  the last second factor failed on the first form of the mend. Three guards that had never been seen red were each taken out once,
  and each one's own test failed.
- **Green**: 1130 of 1130, once each, in the release build, under ASan with UBSan, under TSan, and with `-fsigned-char`; no
  sanitizer report. 0.8.0 had 1087.
- **Hosted CI** on `main` at the tag: all six jobs (run 51444301549) and CodeQL (run 51444301493) passed.
- **The packages**, installed under systemd in a container: the only administrator locked out, `recover` refused while the service
  ran, the account taken back by the command `docs/packaging.md` gives, and the link in neither the journal nor the state
  directory.
- **Correction to that trial's first pass (2026-12-11)**: it never tested locked memory. The container capped every process at
  8 MiB and refused `mlock`, so the service and the recovery ran with no key material locked, and the warning in the log went
  unchecked. The trial of 2026-12-23, on the tag's packages, is the first that tested it: a limit of 16 MiB in the process, its
  memory locked, no warning. Between the two the documented command gained the unit's `LimitMEMLOCK=16M`, which it lacked.
- **Live nodes**: the package is installed on four, one at a time after a simulated install, and left disabled. No other package
  changed and no running service restarted.

Decided on the way: `recover` replaces the password by a random one nobody sees, since the store uses no key twice; it runs only as
the state directory's owner, since root would leave files the service cannot open; and what roles mean in other services is
documented, not enforced (the maintainer, 2026-12-11).

## 2026-12-11: Hosted CI names the stack's libraries beside their pinned packages

The install lines name each library with its pinned `-dev` package (351cf42), merged to `main` at e6f149d. CI (six jobs) and
CodeQL both passed there.

## 2026-12-11: A reference for the sign-in pages

`docs/signin.md`: the routes, what `continue` and `acr` take, the steps and their answers, the limits, the cookies, the
WebAuthn requests and what a session records. Written from the code, and `LLMS.yaml` points to it for that interface in
place of the architecture document; the format's checker passes. No code changed and no test was run.

## 2026-12-11: The dashboard's tables open from the keyboard, and `tir-admin-ui` 0.1.5

Users, Groups and Applications drew their own clickable rows, which only a mouse could open. They are on the library's
`DataTable` now, so a row takes the focus and opens by Enter, and an application's settings open under its row as before. The
Users screen's own filter box went with it. A client secret and an app password are shown by the library's `SecretOnce`. The
enrolment link's notice stays Lugh's own, since it has no Done button, and so does `QrCode`, until a second project needs it.

Four new tests, each in both forms: a user's and a group's row opened by Enter, an application's settings opened and closed by it,
and a new application's secret shown until the person is done with it. In a clean trixie container (node-b): both typechecks,
57 of 57 in the dashboard (49 before), both builds, the built modules clean, and the lockfile on the tag's commit (906834b).

## 2026-12-11: Every dashboard screen tested in both forms, and `tir-admin-ui` 0.1.4

`dashboard/app/screens.test.tsx` runs the same twelve tests on Lugh's own page and mounted as the console's plugin: each of the
nine screens and the unknown address opened by its path, with what Lugh answers on it; the sections reached by their links, under
the page's own path; and a change that asks first inside its own root and is made once confirmed. Until now the plugin's tests
opened only Users. The fake Lugh answers policies, applications and keys as well.

The library moves from 0.1.3 to 0.1.4: a slow old answer no longer replaces a newer one, and a table row opens by Enter. Lugh
had no `stopPropagation` in its rows to drop. In a clean trixie container: both typechecks, 24 of 24 in `lugh/ui`, 49 of 49 in the
dashboard (25 before), both builds, and the lockfile on the tag's commit (e88e387).

## 2026-12-11: An install test of the published packages, and GCC on x86-64 in hosted CI

The x86-64 GCC job is back in `ci.yml` (1e9f12e); all six jobs passed on it (run 48685755151) and on the install test's commit
(run 48689058384).

`install-test` is a workflow started by hand with a version, on x86-64 and arm64. In a clean trixie container with systemd it
installs `lugh`, `lugh-dev` and `lugh-topics-dev` from the live site, follows the README's first use with a sealed master key,
starts, reloads, restarts and stops the service, builds and runs a program on each library, and purges the package, which must
leave the keyring. arm64's 0.8.0 passes all of it (run 48694237250). Once
0.8.0 was served for amd64, both architectures passed (run 48702150003, from `main` at e53fc60).

Its first run failed on arm64: the unit found no master key. The fault was the test's container, not the package: a container's
root is a private mount, so the credentials systemd mounts for a unit did not reach it. Sharing the root first, as a host does,
fixed it. Anyone who runs Lugh under systemd in a container meets the same.

Branch removed from both servers, merged whole into `feature/hosted-ci`: `feature/install-test` (tip 6ce7b14).

## 2026-12-11: 0.8.0's amd64 packages, and `LLMS.yaml` corrected on `main`

The `deb` workflow built tag 0.8.0 for amd64 (run 48683540463) against Dannan 0.14.1, Dagda 0.8.2 and Lir 0.2.1 from apt:
1087 of 1087 tests in the build, as on arm64, and lintian clean. The four packages are staged beside the arm64 ones, their
sha256s the same in the log, the download and the folder. Their install test: the entry above.

By the maintainer's order for a live `LLMS.yaml` on every default branch, `main` got one commit (7ac367c): `manifest`,
`checked_against`, and which release first packaged the two development packages. CI and CodeQL passed on it.

## 2026-12-10: What a person's token may do (on `develop`, not released)

The maintainer's two decisions: every person's token administers only from a `phr` sign-in, and under `/api/v1/me` it needs a
`lugh:` scope, with `phr` as well to end a session or to make or revoke an app password. Below `phr` a token gets `401
phr_required` with RFC 9470's challenge. Sessions and clients acting for themselves are unchanged.

One release build and the suite once: 1089 of 1089. Not built: the fuzz harness, whose caller is now at `phr`;
the crypto update's full gate builds it. Expectations reversed by the decision: an `mfa` token read `/api/v1/users` (200, now
401), and a factor reset by one was `403 forbidden` (now `401 phr_required`).

## 2026-12-10: The old Lugh 0.1.0 removed from two build nodes

The maintainer chose removal over an upgrade: both were unused test installs of 2026-11-16 on Dannan 0.8.5, older than P0. On
node-a and node-b the service is stopped and gone, with its program, dashboard, unit, configuration, keyring, sealed key and
data; port 443 is free. All of it is in `/root/lugh-0.1.0-removed-2026-12-10.tar.gz` on each, root only, compared with the files
before they were removed. Left there: the `lugh` account and root's first password. The coordinator then removed
Dannan 0.8.5 from `/usr/local/lib` on both, at the maintainer's word; the archived program needs it to run again, and it is in
`/root/libdannan-0.8.5-removed-2026-12-10.tar.gz` beside the other.

## 2026-12-10: `tir-admin-ui` 0.1.3

Its files name the automatic JSX runtime themselves, so `dashboard/vite.jsx.ts` went. The npm check in a clean trixie container,
with the lockfile on the tag's commit (e22101e): both typechecks, 24 of 24 in `lugh/ui`, 25 of 25 in the dashboard on Vitest
4.1.12, both builds. No C++ changed, so the suite was not run. An earlier run failed 11 of 25 because npm had kept 0.1.2's
commit under the new tag. Merged branch removed (it was never pushed): `feature/tir-admin-ui-0.1.3`, tip
e1874863521c6614cd475dc353e0ba8a4541310c.

## 2026-12-10: 0.7.0's amd64 packages

Built by `deb.yml`, run 48644098132, from the tag (63ddb41): 968 of 968 in the package build, as on arm64, and lintian with no
error or warning. Not installed anywhere. Staged for apt beside the arm64 files: `lugh_0.7.0_amd64.deb` (SHA-256
8897ba58...b189) and its dbgsym (0a0db3c9...8331). The maintainer signs and publishes them.

## 2026-12-10: The dashboard as the console's plugin, and a private project's neutral name

The dashboard moved onto `tir-admin-ui` 0.1.2 and builds twice, as the standalone page and as the admin console's plugin
(c9477d9). The console cannot load it yet: the manifest route, CORS and bearer tokens wait on Dannan 0.16.0. A private project
is described, not named, in the files (f086585; the maintainer's choice, with no history rewritten).

- The npm check, in a clean trixie container with no ssh key, on c9477d9: both typechecks, 24 of 24 in `lugh/ui`, 25 of 25 in
  the dashboard, both builds. The later merge changes only a comment in one stylesheet, so it was not run again.
- The release build and the suite on fa84cec, both branches together, over 0.8.0's release tree: 1087 of 1087, no warning.
- The check's first run failed 11 of the dashboard's 25 tests ("React is not defined"): the library's sources were compiled
  for the classic JSX runtime. Fixed in `dashboard/vite.jsx.ts`.
- Merged branches removed, here and on the forge (neither was on GitHub): `feature/console-plugin`, tip
  fa84cec8d4e315b2116f59932f5cca378156f2bd, and `feature/neutral-names`, tip f0865855bd85c6981a861150d5c34c9fd159f934.

## 2026-12-10: Hosted CI on `develop` and `main` only, and the amd64 package workflow

CI and CodeQL run on pushes to those two branches with the packages that exist for the arm64 runner, and `deb.yml` builds a
release's amd64 packages when started by hand (6e352c7, 39ef6a6). Before the push, the clang job's own commands ran in a
trixie container on d32e055: 1087 of 1087; and `deb.yml`'s dependency steps for 0.7.0 were satisfied there (the package
build itself was not run). Pushed to GitHub with `main` and the tag 0.8.0.
The first hosted runs passed: CI on `main` 48644046077 (96b43d6) and on `develop` 48644033217 (39ef6a6), clang, gcc and
coverage each 1087 of 1087, with the npm and use-after-move jobs; CodeQL on `main` 48644046180. The coordinator has them.

## 2026-12-10: Merged branches removed

The maintainer's order: the forge holds all that GitHub has, and completely merged branches go from both servers.
Compared: 3 branches and 7 tags on GitHub, all on the forge, none missing. Deleted on both servers and here:
`feature/p8`, tip 3b4808432738abd0c3b18cc5817218df5ef98de2, an ancestor of `develop` on both (merged in 0782c70).

## 2026-12-10: 0.8.0, the repin release

Tagged at d32e055. P8.1 complete; the stack linked by `find_package` (Dannan 0.14.1, Dagda 0.8.2, Lir 0.2.1, Boost 1.92.0);
`lugh-dev` and `lugh-topics-dev`; the coverage work, the LDAP fix and Aonbharr's L1. The gate, each leg once; the later
commits change only a test and documents, and the coordinator confirmed that the earlier legs stand:

| Leg | Commit | Result |
|---|---|---|
| TSan | a8244df | Green, 1087 of 1087, no report; instrumented symbols in Dannan 103, Dagda 40, Lir 17 |
| ASan+UBSan | a8244df | Green, 1087 of 1087, no report; Dannan 145, Dagda 50, Lir 44 |
| Release | 8af733f | Green, 1087 of 1087 |
| Coverage | 8af733f | 1087 of 1087; 99.2% of lines, 97.2% of functions, 81.0% of branches (lcov, GCC) |
| Tidy | 8af733f | Green |
| Fuzz | a8244df | Green: 13 targets, 300 s each, 27.9 million runs, nothing found |
| Package | d32e055 | Green: 1087 of 1087 in the build, lintian with no error or warning, install, two consumers, remove and purge |

- The installed node negotiates X25519MLKEM768 on HTTPS, LDAPS and StartTLS, and X25519 with a client that offers only that.
- Staged: `lugh`, its dbgsym, `lugh-dev`, `lugh-topics-dev` and `.changes`, arm64 (`lugh_0.8.0_arm64.deb`, SHA-256
  256002e7...4cff). Kvasir, Louhi and Lir were told that `lugh-dev` is there.
- What the gate found:
  - The first run, at e725e9c (2026-12-08): both sanitizer legs aborted on a 2 TiB Argon2 request. Dannan's
    `make_password` holds a caller's costs only to `well_formed()`, and `hash_password` passed any through. Fixed
    (20ee847); the coordinator sent Dannan the missing bound as a defect.
  - The release leg at a8244df did not compile: a GCC 14 `-O2` false positive in `client_oauth_test.cpp`'s
    `device_url()`. Fixed with one literal (cdff156), no warning switched off.
- e725e9c reached the forge's `main` by mistake before its gate; what followed is built on it.
- It did not wait for Dagda 0.8.3 (convergence after a split heals): taken at the next repin.

## 2026-12-08: Dagda repinned to 0.8.2 (`develop`)

Dagda 0.7.1 to 0.8.2 (0.8.1 was never packaged): `LUGH_DAGDA_REF`, `debian/control` (`libdagda-dev (>= 0.8.2), (<< 0.8.3~)`), CI,
CodeQL and `docs/packaging.md`. 0.8.2 runs its collector always, which Lugh's no-collector rule rests on; nothing
Lugh calls changed (the owed-copies control is unused). A cold debug build against its debs unpacked in the build tree
(`dagda_DIR` there) passed 1087 of 1087 on the cluster.

## 2026-12-07: `lugh-dev` and `lugh-topics-dev`; `feature/p8` merged (3b48084, `develop` 0782c70)

`lugh_client` is installed under `LUGH_INSTALL_CLIENT` (on for a top-level, uninstrumented build) as one CMake package,
`lugh`, with an optional `topics` component, and packaged as `lugh-dev` and `lugh-topics-dev`; the service's files
move to `debian/lugh.install`. A consumer built against a staged install links `lugh::client`, and with `COMPONENTS
topics` `lugh::client_topics`; asking for `topics` where its targets are absent fails at configure. `feature/p8` then
merged into `develop` cleanly (the trees differ only in `TODO/`): 1087 of 1087 pass (debug build on the cluster).

## 2026-12-07: Lir linked, P8.1 complete (`feature/p8`, d6a8bf5)

Lir 0.2.1 is found by `find_package(lir 0.2.1)` from `liblir-dev` (`lir::mqtt`, API unchanged from 0.2.0); its codec
is no longer fetched, so a normal build and the package fetch nothing. Instrumented builds still clone Lir with Dannan
and Dagda. The caught-up health check moved to P8.3, where the first replicated space gives it something to check, so
P8.1 is complete. 1087 of 1087 pass (incremental debug build on the cluster).

## 2026-12-07: The stack linked, not copied in (`feature/p8`, 6fc86fe)

Dannan 0.14.1 and Dagda 0.7.1 are found by `find_package` from their debs (or a sibling's install prefix), with the
Boost 1.92.0 Dannan's package names; `LUGH_SYSTEM_DEPENDENCIES` is gone, and `debian/`, CI, CodeQL and the documents
follow. Sanitizer and fuzz builds clone the siblings from source at the same pins until sanitized debs exist; Lir 0.2.0's
codec stays fetched as a stopgap until `liblir-dev` 0.2.1. `node_config_test` takes Dannan's `add_program_settings`.
1087 of 1087 pass (debug build on the cluster). The dependency audit that followed went to the coordinator the same day.

## 2026-12-07: P8.1 commit 4, Dagda's node inside lugh-node (`feature/p8`, 68a9e31)

The keyring is opened before the Dannan node is built and the node is given custody's source (Dagda refuses a node
without custody); Dagda's `Node` runs heads only in Lugh's own domain (`lugh/domain/v1`) under a store key the cluster
key derives (`lugh/storage/v1`); `lugh` is advertised once the node serves. 1087 of 1087 pass (debug build on the
cluster): the new `StoreDomainTest` (2) and `OpenGivesTheSourceCustodyWasOpenedUnder` among them.

## 2026-12-07: Aonbharr's L1, path scopes (`develop`, e6e22d0)

`aonbharr:<action>:<tenant>/<prefix>` beside `TopicGrants` in `client/scopes.h`, issued by consent and admin. The tenant
is `[a-z0-9-]{1,63}` with no `-` at either end; the prefix is compared byte for byte at segment boundaries against
Aonbharr's normal-form path and never decoded again. 1082 of 1082 pass (debug build on the cluster); Aonbharr confirmed
the rules match its own. Its note: a prefix with lower-case hex or a needless escape (`/a%7Eb`) passes
`valid_path_prefix()` but grants nothing, so anything that helps write these scopes emits upper-case hex and no needless
escapes.

## 2026-12-07: The forge mirror

A second remote, `forge`, set up outside the repository (the maintainer approved). Pushed after each push to origin,
`--all` and `--tags` only.

## 2026-12-01: Coverage to 93.92% of branches, and the rest recorded

The maintainer asked for branches "near 100%", then chose to stop near 94% and record the rest, with no seams added to
production code. Measured source-based under clang over `lugh/` and `tools/`, once per batch of several files:

| After | Tests | Regions | Branches (missed) |
|---|---|---|---|
| 0.7.0 | | 92.68% | 83.98% (1447) |
| batch 1 (the prompt=login fix) | 926 | 93.10% | 84.85% (1369) |
| 2 (applications, the authenticator, the factors) | 955 | 94.13% | 86.87% (1186) |
| 3 (client authentication, the OAuth endpoints' refusals) | 962 | 94.55% | 87.61% (1119) |
| 4 (the sign-in pages) | 967 | | 87.90% (1093) |
| 5 (LDAP writes, the sealed store, sessions) | 982 | 95.24% | 88.86% (1008) |
| 6 (app passwords, refresh families, the OAuth client) | 1000 | 95.73% | 89.95% (910) |
| 7 (the issuer, LDAP searches, WebAuthn, signing keys) | 1013 | 96.16% | 90.91% (823) |
| 8 (grant failures, device and consent, DPoP) | 1028 | 96.53% | 91.78% (744) |
| 9 (enrolment links, POSIX, TOTP, the store log) | 1037 | 96.72% | 92.20% (706) |
| 10 (the static site, LDAP binds, key discovery) | 1047 | 96.99% | 92.71% (660) |
| 11 (genesis, policies, the audit log, passwords) | 1056 | 97.23% | 93.21% (615) |
| 12 to 15 (OAuth flows, user and factor routes, sessions, sign-in stages, logout, secret reads) | 1071 | 97.36% | 93.92% (550) |

Lines ended at 99.08%. `docs/coverage.md` records what is left and why: failures below Lugh (the node's start-up, a
sealed log Lugh never writes, system calls, sockets, a random source), a directory changing mid-read, and a long tail of
second halves of conditions. The tests found three faults, all fixed: prompt=login within the same second, an ended
session the store failed to remove (now removed again at each refresh), and an LDAP member that could not be read taken
for one not there (unavailable now, not "no such member"; `CHANGELOG.md`, Unreleased). `feature/p8` took each batch by
merge, 1073 of 1073.

## 2026-12-01: 0.7.0 recut again, with two fixes the coverage tests found

The maintainer chose to fold them into 0.7.0, which nobody had installed, rather than cut a 0.7.1. The tag moved to
`main` at 63ddb41; Ilmarinen, Dagda and Dannan were told, and Ilmarinen's pin moved.

- prompt=login asked for no new sign-in when the session was signed in during the same second as the request.
- An ended session whose record the store failed to remove came back at the next restart; its record is now removed
  again at each refresh, until gone or past its absolute lifetime (the maintainer chose the retry).
- The coverage work, four batches: 914 tests to 968, branches from 83.98% to 87.90% (source-based, clang).
- Gate at 0319620 (`develop`, merged as 63ddb41): debug 968 of 968 (venus), ASan 968 of 968 (venus), TSan 968 of 968
  (jupiter), no sanitizer report. The package: 968 tests, lintian clean, the install test in `debian:trixie` ok with
  libdannan0.12 0.12.4; staged as `lugh_0.7.0_arm64.deb` (SHA-256 9ef5007e...f767), its dbgsym and `.changes`.

## 2026-12-01: 0.7.0 recut, with the production configuration, offline_access and the corrected documents

The first cut could not install from the apt repository (no `libdannan0.12` >= 0.12.3 there) and installed the
development configuration, so 0.7.0 was cut again from `develop` before anyone installed it (the maintainer: "recut to
be clean and not a mess"): Dannan 0.12.4, a production configuration (`deploy/config.yaml.in`) that refuses to start
until `oauth.issuer` is set, refresh tokens only with `offline_access` (OpenID Connect Core section 11), ES256 alone in
the ID token algorithms, and every document corrected against the code. Tests 912 to 914:
`OAuthRefreshTest.ARefreshTokenNeedsOfflineAccess` and `Config.TheInstalledConfigurationWaitsOnlyForTheIssuer`. Gate
at b270df0: 914 of 914 under coverage (node-c), ASan and TSan with no sanitizer report (node-c); no fuzz campaign, as
nothing a target reads changed. The package, built from the tag in `debian:trixie` against Dannan 0.12.4's and Dagda
0.5.0's debs: 914 tests, lintian clean, the install test passed. The tag moved to the merge on `main`; Ilmarinen,
Dagda and Dannan were told.

## 2026-11-30: 0.7.0, onto Dannan 0.12.3 and Dagda 0.5.0, and no RSA

Tagged for Louhi. Dannan 0.12.2 then 0.12.3, Dagda 0.5.0. RSA is refused (the maintainer, 2026-11-30: RSA-2048 may
have been broken): passkeys offer ES256 and EdDSA only, an RSA passkey enrolled before signs no one in, and the TLS
refusal (served certificates, client certificates, servers called) is Dannan 0.12.3's, with no check of Lugh's own.
Tests replaced, one for one: `WebAuthn.RegistersThenAssertsWithRs256` by `WebAuthn.AnRsaPasskeyIsRefused`, and
`Cose.AnRs256Key` by `Cose.AnRsaKeyIsRefused` (RS256 is no longer something that works). Added:
`HttpServer.AnRsaClientCertificateNeverReachesTheRoutes`; the node process tests gained an RSA pair refused at start and
at SIGHUP. Tests 911 to 912. Gate at 18ccc08: debug 912 of 912 (node-a), ASan 912 of 912 with no sanitizer report
(node-c); TSan 911 of 912 at 0181642 with no report, its one failure that test's wrong expectation (OpenSSL's client,
offered only ECDSA and EdDSA, presents no RSA certificate rather than having its handshake ended), then the fixed test
20 times at 18ccc08, no report; the fuzz campaigns, 13 targets of 300 s each, nothing found (node-b, 0181642; the fix
touched only a test).

## 2026-11-29: Coverage measured again, and three paths never run

Lugh's own code on `develop` (453bee7), compiler-made branches filtered out as before: 98.8% of lines (12422 of 12574),
96.0% of functions and 71.1% of branches, from 98.7%, 93.5% and 70.0% on 2026-11-20. What the low function rates are:
templates in headers (`api_support.h`, `steps.h`), each instantiation counted. Three behaviours that had never run,
each now tested from what it should do:
- a second consent to the same application adds to the first, united, never narrowing it; a consent record that does not
  decode is a fault, never read as no consent (`oauth_consents_test.cpp`, 3);
- the device grants held are bounded, since anyone may start one: at the bound the oldest goes, and past its lifetime a
  grant goes at the next start (1);
- an app password's `scopes` or `networks` holding something not a string is refused, naming the member (in an existing
  test).
Still not run, and why: the `/me` of a session whose user is gone before the session is (the minute's refresh ends it),
and what the 2026-11-20 entry lists. Tests 907 to 911. Debug, ASan and TSan on node-b at d72c7e9: 911 of 911 each, no
sanitizer report.

## 2026-11-29, on `feature/p8`: P8.1's third commit, the keyring under the node's key custody

On Dannan's develop (31488d5, a commit pin until 0.13.0), for `KeyCustody::adopt` (asked of Dannan, on the maintainer's
word). Custody is a port, `keys::Custody` (`lugh/keys/custody.h`), its adapter Dannan's `KeyCustody` (among the IoC
check's adapters), its tests' fake in memory (`MemoryCustody`), since the keyring manager's tests run over files in
memory. The keyring's master key is custody's `derive("lugh/keyring/1")`; the header's source gains 3 (custody by
credential) and 4 (custody by passphrase). `init` makes custody, its new root to standard output for systemd-creds
under the same credential name, and removes it again if that or the keyring's save fails. A keyring of source 1 or 2
is moved at its first start: opened under its own key, custody adopted over the same credential or passphrase (or only
opened, after a start that stopped part way), the old file kept as `keyring.pre-custody`, and the keyring re-keyed and
saved; one log line says so.
Tests 903 to 909: the format's custody headers (1; and 3 is no longer an unknown source, 5 is), the manager's move by
credential, its resumption part way, the move by passphrase and an init that could not seal its root (4), and the
process test on the real binary (1): an install turned back to before custody moves at its first start, keeps its one
credential, and opens under custody at the next. Found on the way, both the tests' own: the IoC check rightly refused
the adapter until listed, and the test custody did not say a wrong credential's length. Debug on node-a at 10ba5e4:
909 of 909. ASan and TSan at P8.1's end.

## 2026-11-24, on `feature/p8`: P8.1's first two commits

1. **The settings take the node program's names** (`CHANGELOG.md`, "P8"): `https.listen.*`, `https.tls.*`, `cluster.state`,
   `mtls.listen.port`, `mtls.tls.ca`, `ldap.listen.port`, `ldap.starttls.listen.port`, `node.io_threads`; no aliases (the
   maintainer). `https.tls.ca` is refused. The installed `config.yaml`, the unit and the docs with them. Its first run
   aborted the binary: the POSIX process test still named `ldap: { port }`, so no LDAPS listener started, and the test
   read the absent answer unchecked; both fixed. 907 of 907.
2. **`lugh-node` on Dannan's node-program helper**: the reader, `--help`, `--version`, the signals and the drain are
   Dannan's; `init` its command word, `--passphrase` a setting of Lugh's; a cluster of one when no cluster is named (its
   key made in the state directory at the first start, the node on loopback); the serving parts one shared object, drained
   by `on_drain`, stopped by `on_stop`, reloaded by `on_reload`; `lugh.serving` on the node's readiness. A setting that
   cannot be used exits 2, the stack's code (was 1). Debug on node-b at 6a7c4f9: 903 of 903.

   **907 to 903, four tests gone with what is Dannan's now**: `node_cli_test.cpp`'s three (`Cli.TheSwitches`,
   `Cli.EverythingElseGoesToTheReaderInOrder`, `Cli.UsageNamesEverySetting`) tested Lugh's own argument parser,
   `lugh/node/cli.h`, deleted (the helper parses the command line; `NodeProcessCli`'s `--help` test now checks every
   setting is described, as the usage test did); `Config.TheCommandWord` tested Lugh's command-word parsing, now the
   helper's (tested in Dannan). The log level and format and the threads went from the other config tests for the same
   reason, as Lir's log test went at its own move.

## 2026-11-24: Dannan 0.12.1

The pin moved from 0.12.0, a patch with its ABI (the coordinator's ask, 2026-11-24: Louhi's move to 0.12 waits on Lugh and
Dagda both being on it). Its one fix is a call watchdog's first wait inside a Dannan node's calls, which Lugh does not make
yet; it is also the first 0.12 with arm64 packages, which the package build needs. Debug on node-b at a0bf524: 907 of 907
(a pin move: no sanitizers).

## 2026-11-24: the rate limiter is Dannan's

`http::RateLimiter` is Dannan 0.12.0's `listen::RateLimiter` (moved there from Lugh's); `RateLimits` and `Throttle` stay
Lugh's. One change of behaviour: Dannan's bound on the keys is hard (100000 by default; full buckets go first, then the
least recently touched), where Lugh's only pruned full buckets above 10000. `RateLimiter.PrunesFullBuckets` tested Lugh's
prune, which is gone; it became `NeverHoldsMoreThanItsBound`, the property Lugh relies on (callers choose the keys), and
which keys go is Dannan's to test. 907, unchanged. Debug, ASan and TSan on node-a at d49c1ad: 907 of 907 each, no
sanitizer report.

## 2026-11-24: the stored password is Dannan's

`authn::PasswordHash` is Dannan 0.12.0's `identity::PasswordHash` (moved there from Lugh's), made by `make_password` and
checked by its `verify_password`; `hash_password` keeps its Result for the callers. What stays Lugh's is how a record
carries it, the same bytes as before (the three costs, then the salt and the hash as blobs), so every stored password,
client secret, app password and recovery code still verifies. A salt of other than 16 bytes is now refused on read (Lugh
only ever wrote 16). New, `authn_password_hash_test.cpp` (4): a record built by hand in the old layout verifies and
writes back byte for byte; a new hash round-trips; what Lugh never wrote is refused. 903 to 907.

Found by the feature's TSan run and fixed in its own commit: `KeySourceTest.AnUnknownKidPromptsAFetchAtMostOnceAGap`
waited for the second key fetch to be asked rather than answered (site A was fresh already), so under TSan's slower turns
it checked the rotated token before its key was in. It now waits for the rotated token to verify, then checks the fetch
count. A test's race, not the key source's. Debug, ASan and TSan on node-a at 9094ae8: 907 of 907 each, no sanitizer
report.

## 2026-11-24: Dannan 0.12.0

The pin moved from 0.11.1 (a new minor, libdannan0.12). Dagda 0.4.0 still builds on it for the tests; the stepped
clocks that now notify (`TimeSource::watch`) changed none of Lugh's tests. Debug on node-a at af351af: 903 of 903 (a pin
move: no sanitizers). What it adds for Lugh, each its own step: the stored password (next), keyed limits, and for P8.1
the health checks and the node-program helper.

## 2026-11-23: Louhi's trial on node-c's Lugh

The maintainer's word: node-c's Lugh test service (a local install, 0.1.0 since 2026-11-16) upgraded to 0.6.0 for
Louhi's trial, its issuer the host's own name (by a systemd drop-in) and client secrets allowed (in the installed
config file: `oauth.allow_client_secrets` has no flag or variable, so a later install from the repository turns it
off again). Registered through the dashboard's API at phr, root's first sign-in made by a script driving Chromium with a
virtual authenticator (no other way in, by design): an `api` with the prefix `louhi`, and the trial's `service` client
(`client_secret_basic`, client credentials, `louhi:louhi:run` and `louhi:louhi:read`, audience `louhi`), its secret in a
root-only file on that node. A token by client credentials checked: Bearer, 300 s, both scopes, the audience and issuer
right. A second pass (the maintainer's word again): `louhi:louhi:register` added to the trial client, and an admin client
(`louhi:admin` alone, audience `louhi`) for making the trial's project once, root signing in with the kept passkey;
both tokens checked. The trial worked (Louhi: both clients signed in, the task ran under the trial client's token), and
on its end both clients and the `louhi` api were removed and their secret files shredded; the old secret now gets
`invalid_client`. Root's kept passkey needed its signature counter moved past its last use to sign in again (Lugh
refuses a counter it has seen, as it should); the script now saves it back after each use. On the way: a first run registered nothing (client secrets were not yet on), so the node's state went back to
its pre-upgrade copy and root's first sign-in was made again; root's passkey (the virtual authenticator's credential)
and recovery codes are kept root-only on node-b.

## 2026-11-23: Dannan 0.11.1 and Dagda 0.4.0

The pins moved together (Dagda 0.4.0 needs Dannan 0.11.1; the coordinator pointed out it was tagged, and that the
plan's package wait and pin table were stale, both corrected). Nothing in Lugh changes: Dannan 0.11.1's fixes are inside
a Dannan node, Dagda 0.4.0's contract is 0.3.2's. The package now builds against `libdannan-dev (>= 0.11.1)` and tests
against Dagda 0.4's. Debug on node-a at 5b9743d: 903 of 903 (a pin move: no sanitizers).

## 2026-11-23: Release 0.6.0

Onto Dannan 0.11.0, ahead of coverage, as Lir's plugin waited on it (it links `lugh::client_topics` beside Lir on
0.11.0): Boost.JSON's compiled part is Dannan's (`lugh/client/boost_json.cpp` gone), `Fault::cancelled` handled
(undecided; the API's `503 cancelled`; LDAP's unavailable), and the TSan build takes Dannan's suppressions
(`DANNAN_TSAN_SUPPRESSIONS`, compiled into `lugh_tests` at configure time; Lugh's copy of one gone). With it,
`@lugh/admin-ui` (2026-11-22) and lir::mqtt 0.2.0. Dagda 0.3.2 builds on Dannan 0.11.0 unchanged, so the tests keep it.
Gate at 4509771 (the tagged tree differs only in TODO and the lockfile's two version lines, checked by diff): debug on
node-c (at 6fbd1fc, before the version lines), ASan on node-b, TSan on node-a, 903 of 903 each, no sanitizer report,
Dannan 0.11.0, Dagda and Lir instrumented, Dannan's three suppressions in the binary; fuzzing on node-b, all 13
targets 300 s each, 1.3 to 6.3 million runs each, nothing found; the npm workspace on node-b, typecheck, 24 and 19
tests in Chromium, the dashboard's build. Dannan 0.11.1 came out during the gate: a patch whose fixes are inside a
Dannan node, which Lugh does not run yet; the pin moves to it next, with its debug run.

## 2026-11-22: @lugh/admin-ui's components for the four

What the four asked for (`2026-11-20-dependants.md`, "Components asked of the package"): `DataTable` with
`useCursorPages` (Lir, Mimir, Kvasir: cursor or page, sortable, filterable), `DetailPanel` (Lir, Mimir: labelled,
copyable), `useEvents` (Lir, Mimir: SSE, reopened after a back-off doubling to its longest, with jitter, never given
up), `StatusPill` (Louhi, Mimir: colour from the service's map), and `SignIn` (all four: by password, by Lugh with the
code flow and PKCE S256, the code and verifier handed to the service's back end; RFC 7636's own vector checks the
challenge). Not taken, each asked by one alone: Lir's payload viewer, Mimir's number tile and editor, Louhi's JSON
view. The package 9 to 24 tests; ten runs, all passed, on node-b.

## 2026-11-22: @lugh/admin-ui, and the dashboard's tests in Vitest's browser mode

The shared admin UI (`2026-11-20-dependants.md`), first two steps:
- `lugh/ui`, package `@lugh/admin-ui`: the T.O.M.S styles, `AdminShell` (the layout, with the brand, sections,
  account, status, sign-out and notice a service gives it), `NavBar`, `Messages`, `Confirm`/`useConfirm`, `useLoad`,
  `useAct`, `useApi`, `when`, and `ApiClient` (a base path; the CSRF token once the service gives it; 401 and a 403's
  code to the UI). Source, compiled by the consumer's Vite. The dashboard consumes it as an npm workspace (the
  `package.json` at the top), keeping Lugh's own: its API, sections, the passkey step-up, the QR code.
- Every test of both in Vitest's browser mode, Chromium through Playwright, and in GitHub CI (the `admin-ui` job:
  install, typecheck, test, build).
Five tests deleted, why: the dashboard's Playwright tests on a real `lugh-node` (P7) moved into Vitest's browser mode
(the maintainer, asked twice, the second time knowing the cost). They became six component tests of the same story
(`dashboard/app/dashboard.test.tsx`) against Lugh's API in memory (`app/test/fakeLugh.ts`): root at phr with the
sections they administer and no step-up; a person added and their enrolment link made; a group made and the person put
in it; root's passkey on their account and the audit log, its chain intact; the sign-out form with the CSRF token; the
step-up offered below phr. What no longer runs: the dashboard on a real node, Lugh's sign-in pages and a virtual
passkey in Chromium; the process tests (`node_process_*`) keep the pages. Counts: the package 9, the dashboard 19
(the story 6, the API 9, the library 3, the QR code 1); ten runs of both, all passed, on node-b.

## 2026-11-22: 0.5.0's Debian package, built locally

The maintainer's word: built now, published later. On node-b, in `debian:trixie` containers (so nothing went on the
node): Dannan 0.10.2's debs from its tag, then Lugh's from the tag 0.5.0 with `nocheck`, then the install test in a
fresh container. `nocheck` because Dagda's tags (0.3.2, 0.3.3) need `libdannan-dev (<< 0.10)`, so no Dagda deb exists
to test against until Dagda releases on Dannan 0.10.x; the suite passed on this tree in 0.5.0's gate. lintian: no
tags. Installed with `libdannan0.10` 0.10.2: `lugh-node --version` says 0.5.0; the binary, config, dashboard, unit,
sysusers file and `/var/lib/lugh` present; the `lugh` user made; the unit disabled; an old flag (`--port`) refused,
naming it, exit 1; remove keeps `/etc/lugh`, purge deletes it. The debs stay on node-b (`/home/tom/lugh/pkg-050/out`):
`lugh_0.5.0_arm64.deb`, its dbgsym, and Dannan's two. Into the apt repository only on the maintainer's word.

## 2026-11-22: lir::mqtt 0.2.0

The pin moved from 0.1.0 (Lir's word: the codec's API is unchanged). With installed dependencies, `find_package(lir)`
now asks for the pin, not a version written out. Lir asked whether a Lir build that fetches Lugh gets one lir::mqtt:
it does (`if NOT TARGET lir::mqtt` on both paths), told. Debug on node-a at 327ff16: 903 of 903 (a pin move: no
sanitizers, the maintainer's rule).

## 2026-11-22: Release 0.5.0

Onto the rest of Dannan 0.10.x: steps 1 to 7 (below), and two more in this release.
- Step 8: the 13 fuzz targets register with Dannan's harness (`lugh/fuzz/target.h`); `lugh_tests` runs each through
  `dannan::fuzz::smoke`, and each libFuzzer binary is its target and one driver. Findings throw, naming themselves.
  The keyring, store log, envelope and record targets have seeds, made by the formats' own writers (the maintainer).
- Step 9: a reply `lugh_client` cannot read answers `invalid`, not `failed` (the maintainer: before the release).
  The gate's first debug run caught eight of its messages with their first space lost by an edit; restored
  (f538da6), and ASan and TSan run again on the fix.
900 to 903 tests (the three fuzz smoke tests). Gate at f538da6: debug on node-b, ASan on node-c, TSan on node-a, 903
of 903 each, no sanitizer report, dependencies instrumented; the new and changed suites (30 tests) 20 times each in all
three; fuzzing on node-a, all 13 targets 300 s each, between 1.2 and 8.2 million runs each, nothing found. The tagged
tree differs from f538da6 only in TODO, checked by diff.

## 2026-11-22: Onto Dannan 0.10.x, steps 2 to 7

Each step its own commit; `CHANGELOG.md` (Unreleased) says what each changes.
- The encodings are Dannan's `encoding/base.h`, behind Lugh's names; a refresh token's secret decodes into secure memory.
- TOTP's HMAC-SHA-1 is Dannan's `identity::hmac_sha1`; Lugh's own is gone.
- A user's and group's id is Dannan's `RandomId`, spelled as before. Client ids, kids and jtis keep their own spellings,
  which relying parties see; factor keys are not ids of that kind. The "no randomness" branches went with it:
  `random_bytes` throws, so they could never run.
- Address ranges are Dannan's `listen::Prefix`; Lugh's `Cidr` is gone, and `lugh::network::prefix_of` is the one helper
  left (nothing, not a throw, for a value a person typed). Lugh's eleven range tests are kept, renamed, as Dannan's
  suite does not cover lengths that split a byte or the families never meeting.
- The node's late sink swap is Dannan's `SwappableSink`; the tests' capture sink is Dannan's `RecordingSink`.
- A directory the node makes is synced into its parent (`durable_create_directories`), a fix: a power cut just after
  `init` could lose the keyring's directory.
897 to 900 tests (three of the encodings: secrets into secure memory, base64's exactness, printable within its bound).
Gate at 0fcc559: debug on node-d, ASan on node-b, TSan on node-a, 900 of 900 each, no sanitizer report, dependencies
instrumented; the new and changed suites (122 tests) 20 times each in all three, all passed.

## 2026-11-22: The callback vocabulary is Dannan's

The first step onto the rest of Dannan 0.10.x. `lugh::Fault`, `Outcome`, `Nothing`, `Completion`, `Done`, `Executor`,
`Deadline` and `answer_now` are aliases of `dannan::contract`'s (`contract/completion.h`), so Lugh's names are the stack's
types, not copies. The two kinds Lugh lacked are taken where they apply:
- `timed_out`: Lugh's deadlines (`answering`, the HTTPS client, the audit log's walk, LDAP's bound-user read).
- `unavailable`: a connection that failed, an issuer whose discovery could not be fetched, a 503 from the API or an
  issuer's revocation endpoint. An answer past the body bound is `invalid`.
- `lugh::undecided(fault)`, true for failed, unavailable and timed out: the authenticator and LDAP's bind take it where
  they tested `failed`, so a timeout is never read as a refusal.
- The API answers `503 unavailable` and `503 timed_out`; `lugh_client` reads both back, and `503 busy` as unavailable.
The dependants (Louhi, Kvasir, Mimir, Lir) were told before it landed; none needs a change now.

898 to 897 tests. Five `Completion` tests were removed, because they tested Dannan's `Completion`, `answer_now` and
deadline, which Dannan's own `contract_completion_test.cpp` covers case for case. Added: two of the vocabulary (Lugh's
names are Dannan's types; which faults are undecided) and two of the API's status and code per fault. Gate at 6d19904:
debug on node-a, TSan on node-a, ASan on node-b, 897 of 897 each, no sanitizer report, dependencies instrumented; the new
and changed suites (45 tests) 20 times each in all three, all passed.

Left for its own step: a reply that could not be read (not JSON, a field missing) still answers `failed` in
`lugh_client`, where Dannan's vocabulary says `invalid`.

## 2026-11-22: Release 0.4.0

The stack's config names (`--server-address`, `--server-port`, `--oauth-issuer`, `--oauth-mtls-port` and their
variables; the old names gone, not aliased), repinned to Dannan 0.10.2 and lir::mqtt 0.1.0; Dagda stays at 0.3.2. Source
only, as 0.3.0. Gate, in 2-core legs side by side (the maintainer: fine-grained jobs), at the branch's tree 169e191:
- debug on node-b, ASan on node-c, TSan on node-a: 893 of 893 each, no sanitizer report; Dannan 0.10.2, Dagda 0.3.2 and
  lir::mqtt 0.1.0 carry the sanitizer (ASan symbols 21, 20 and 20; TSan 5, 5 and 5).
- fuzzing on node-a: all 13 targets, 300 s each, between 1.7 and 7.0 million runs each, nothing found.
The tagged tree differs from 169e191 in Louhi's five TokenSource cases (below; 50 runs each in debug, and in that tree's
own ASan and TSan builds), the changelog, README, the man page's date and TODO, checked by diff, so the gate stands.

## 2026-11-22: Five TokenSource cases, from Louhi

Louhi moves its node token onto `TokenSource` and deletes its own copy; five of its cases tested behaviour Lugh's suite
did not, so they move here (`client_relying_party_test.cpp`), and Louhi deletes its copies. No code changed: TokenSource
already behaved as each requires.
- Never fetched again sooner than `kLeastRefresh`, to the millisecond, for a life of 3 s and of 0 s.
- Discovery that fails (an error, a body not JSON, another issuer's document) is retried on the back-off, 5, 10 and
  20 s, each to the millisecond, until it is the issuer's own; then the token is taken.
- No scopes sends no `scope` parameter at all.
- After `stop()`, a pending refresh asks nothing, and the token held is kept.
- A TokenSource let go is freed though its timer is pending, and asks nothing.
893 to 898 tests. The relying-party suite, now 17, ran 50 times each in debug (node-d), ASan (node-c) and TSan (node-a):
all passed, no sanitizer report.

## 2026-11-20: Release 0.3.0

The Dannan 0.10.0 move, released for source dependants (the coordinating session's option (a); the four config-name
renames follow in 0.4.0). Its Debian package waits for Dagda's release on Dannan 0.10.0 in the apt repository, because
the package build runs the tests against Dagda's packages. Gate:
- debug, ASan and TSan on node-a at the branch's tree d763b78: 893 of 893 each, dependencies instrumented. The tagged
  tree differs from it only in the version line, the changelog, README, TODO, the man page's version and the workflows,
  checked by diff, so the gate stands.
- fuzzing on node-b at dcd99d0: all 13 targets, 300 s each, between 1.7 and 7.6 million runs each, nothing found.
CodeQL green again on develop (a manual run after the Lir checkout fix).

## 2026-11-20: Onto Dannan 0.10.0

Lugh, lugh_client and the tests are pinned to Dannan 0.10.0, as the first tier-1 job after its tag: Louhi, Kvasir, Mimir
and Lir's plugin wait on lugh_client building there.
- Dagda 0.3.2 still serves the tests: in Lugh's fetch mode, its find_package(dannan 0.9.2) goes to FetchContent's
  redirect, which accepts 0.10.0. Its code compiles unchanged, as Dagda had read. Dagda 0.4.0 is still needed for the
  package's installed build.
- A sanitizer build passes its sanitizer to Dannan as `DANNAN_SANITIZE`.
- From Dannan's release notes:
  - `TokenSource` takes `RetryPolicy::unbounded`;
  - eight further moves are planned in order (`ACTIVE.md`);
  - so are the four flag renames the stack's config names ask for, in 0.3.0.
- CHANGELOG.md was added, with entries for 0.1.0 and 0.2.0.
Gate on node-a at -j2, once each: debug 893 of 893; ASan 893 of 893 and TSan 893 of 893, no sanitizer report, with
Dannan, Dagda and lir::mqtt carrying the sanitizer (ASan symbols 38, 39 and 33; TSan symbols 44, 40 and 17).

## 2026-11-20: Release 0.2.0

The maintainer: "complete current work and cut stable releases". 0.2.0, a minor bump (a stale 0.1.0 tag predates main's
reset). It holds:
- P8.0 and the cluster rig;
- lugh_client for relying parties, and lugh::client_topics;
- real-LDAP-client tests;
- the argument-order fix and the clean CI;
- the coverage work;
- the Debian package and the README rewritten for installing and using Lugh.
Pins: Dannan 0.9.2, Dagda 0.3.2, lir::mqtt d36356d. The release gate ran on node-b, once each:
- RelWithDebInfo suite: 893 of 893;
- ASan with UBSan and TSan, with Dannan, Dagda and lir::mqtt built instrumented (checked with nm): 893 of 893 each, no
  sanitizer report;
- fuzzing: all 13 targets, 300 s each, between 1.8 and 7.4 million runs each, nothing found;
- the package built with its tests inside (893 of 893), lintian clean, installed and purged in a fresh container.
Found by the release build:
- GCC 14 at -O2 misreads two string concatenations (now single literals);
- it misreads Boost.Asio's coroutine frames in the frozen store (that one warning is off for that one file until P8.8);
- a relying party fetching lugh_client alone fetched Lir too (now only the node's build does; checked: a client-only build
  fetches Dannan and nothing else).
README links checked: 18, all 200.

## 2026-11-20: The Debian package

`lugh` for Debian trixie, by the stack's convention (Dannan's `debian/` the model; `docs/packaging.md`):
- debhelper (compat 13) driving CMake's install rules in a new layout, `LUGH_INSTALL_LAYOUT=debian`:
  - `/usr/bin/lugh-node` and `lugh-node(8)`;
  - `/etc/lugh/config.yaml` as a conffile;
  - the dashboard in `/usr/share/lugh/dashboard`, built in the package build;
  - the unit in `/usr/lib/systemd/system`, templated from `deploy/lugh.service.in`;
  - the `lugh` user by sysusers.
- Built against the installed Dannan (`LUGH_SYSTEM_DEPENDENCIES`), so the package depends on `libdannan0.9` and bundles
  nothing. The tests also use the installed Dagda (at its exact pin) and Lir's, or Lir cloned from the sibling checkout.
- The binary's default configuration is the layout's (`LUGH_INSTALL_CONFIG`). The local layout keeps `cmake --install`
  and `deploy/host-setup.sh`.
- `tools/build-deb.sh` takes the version from `git describe` and refuses a tag the tree disagrees with.
- The service is installed disabled. The postinst sets who may read what, `apt remove` keeps `/etc/lugh`, and
  `apt purge` deletes it but never the keyring and store.

The postinst, init, health, dashboard, remove and purge were checked in a fresh trixie container, and lintian is clean.

Found on the way:
- dpkg's hardening sets `_FORTIFY_SOURCE` too: Lugh now undefines it before setting 3.
- GCC 14 at `-O2` misreads a string concatenation (rewritten as two literals) and Boost.Asio's coroutine frames, so the
  package build does not make warnings errors; CI and the presets still do.
- A sanitizer build refuses the installed libraries, since every library in the process must be instrumented.
- The README is now about installing and using Lugh, with every project of the stack linked by its GitHub URL (18 links,
  each answering 200).

## 2026-11-20: Coverage closer to whole, and the test store's faults

The maintainer's rule is about 100% coverage of all code. Lugh's own code, compiler-made branches filtered out (lcov's
`--filter branch,exception,line,range`), went from 97.3% to 98.7% of lines, 92.6% to 93.5% of functions and 68.6% to 70.0%
of branches. The new tests come from the design and the RFCs:
- the sign-in pages: WebAuthn results at the wrong stage, refused or for no purpose; the stylesheet; an unreadable form;
  the back-off page;
- lugh-node's command line, a configuration that does not load, a port in use for HTTPS, mTLS and LDAP, and the mTLS
  listener;
- the token endpoint's grants a client may not use, a certificate-bound client without its certificate, introspection by
  a public client, the device grant's slow_down, expiry and refusals, the email and roles claims, an undecodable Basic
  header;
- every app field through the API, the group list and read, the password change's refusals, the factor API's refusals;
- lugh_client: issuers without an endpoint, PATCH, PUT and DELETE, a silent server given up on at the deadline, a filter
  longer than MQTT allows;
- the directory's printable checks, its store faults, and a POSIX backfill that runs out;
- unreadable factor records, and a recovery code with none to use.
The test store now injects faults per table (a write refused with an error, a read that throws), and
`store_faults_test.cpp` covers the race and failure paths: a refresh rotation that lost a race revokes the family; a
failed rotation, an unreadable client and an unreadable application are server errors; an enrolment whose password cannot
be written fails; a code or recovery slot spent elsewhere at the same moment is refused.
Found: the back-off page said "Wait 1 seconds" (now "1 second").
Left, and why:
- Fallbacks after a switch over every enumerator, which cannot run: `app_routes` name_of, `factors` kind_name,
  `cose` 66, `filter` 249, `api_support` 43, `policy` 33, `scopes` 34, `app.cpp` 143, `directory` 64.
- The frozen store and coroutine layer (`store/`, `core/awaited.h`), deleted at P8.8.
- The periodic loops in lugh_node.cpp (key rotation, session refresh, logout delivery), on real timers in the process.
- Lambda closing lines GCC counts as reached only when a callback falls off its end.
- A few deadline paths that need a stalled store.
Tests: 893, from 844 (49 new, none removed). Debug, ASan and TSan on node-b, once each: green, no sanitizer report.

## 2026-11-20: A record encoded after it was moved from (GCC on x86-64), and CI green

GitHub's GCC x86-64 job failed from its first run while every other build passed. `Directory::_put_user`, `_put_group` and
`Apps::_put` passed `encode(record)` and a callback capturing the record by move as arguments of one call; C++ leaves
their order unspecified, and GCC on x86-64 evaluates right to left, so the record was encoded after the move and stored
with every string empty (found by a diagnostic test printing the stored bytes; valgrind saw nothing, as nothing was invalid).
The record is now encoded before the call. A CI job runs clang-tidy's `bugprone-use-after-move` over Lugh's files and
fails on a finding; its first run found nothing else in Lugh, and five sites in Dannan 0.9.2 and Dagda 0.3.2, passed to
their sessions. It also found two tests using `std::search` without `<algorithm>`, compiling only through the precompiled
header. Coverage is captured and uploaded after a failed test too, and lcov passes GoogleTest's inconsistent end lines:
Lugh's own code at 96.8% of lines, 92.6% of functions, 48.8% of branches. Tests: 844, unchanged; every CI job green.

## 2026-11-20: lugh::client_topics, the broker's checks on Lir's codec

`may_publish` (a `pub` grant for a plain PUBLISH, a `retain` grant for a retained one) and `may_subscribe` (a `sub` grant
covering the filter, or the filter inside `$share/<group>/`) over `TopicGrants`, in their own library,
`lugh::client_topics`, so a relying party that is no broker links no MQTT. MQTT's topic rules are `lir::mqtt`'s (valid
names and filters, matching, coverage with the '$' rule, shared filters), fetched from Lir's develop at 62b2004 with
`LIR_BUILD_SERVER` off; CI checks Lir out beside Dannan and Dagda. Tests: 844, from 835 (nine new, from the grammar's
meaning and MQTT 5.0 section 4.7). Debug, ASan and TSan on node-b, once each: green, no sanitizer report.

## 2026-11-20: LDAP tested with a real client

The maintainer: "You will test with a real LDAP client." Beside Lugh's own small client, which can send what a real one never would,
OpenLDAP's libldap (what SSSD, PAM and most LDAP software use) drives the real lugh-node: LDAPS with the server's certificate
and name checked, StartTLS after the rootDSE and a refused bind before it, a wrong password and an unverifiable server
refused, a paged search (RFC 2696) walking the same entries as a whole one, and add, modify and delete under an app password
that may. Found: the test certificate named its host only in the CN, which RFC 6125 has clients not trust; it now carries
subjectAltName (and libldap checks "localhost" against the machine's hostname, so the tests connect by address).
libldap-dev is a test dependency, in CI too. Tests: 835, from 829 (six new). Debug, ASan and TSan with the lugh_client work:
green, no sanitizer report.

## 2026-11-20: lugh_client for relying parties, and the topic-scope grammar moved into it

The stack's placement plan (the maintainer: the lower of two projects that depend on each other keeps what both need): what Louhi and Lir
had each written for themselves is lugh_client's (`2026-11-20-client-relying-party.md`, `2026-11-20-dependants.md`).
`discover()`; `bearer_token()` (16 KiB, Louhi's bound); `RelyingParty` (the verifier, the key source and the audience);
`TokenSource` (a service's client-credentials token, refreshed at two thirds of its life, failing over across issuers with a
back-off that never parks); `testing::FakeHttps`, thread-safe, holding a request until the test answers. The topic-scope
grammar moved from the node into lugh_client (`lugh/client/scopes.h`), with `TopicGrants::parse` for brokers; lugh-node grants
by the same code, and `printable` moved into `lugh/core/encoding.h`. The PUBLISH and SUBSCRIBE checks follow on `lir::mqtt`.
Found on the way: TokenSource fetched on any timer wake, but a stepped time source wakes early by design; and an OAuth test
read begin() and end() of two copies. Tests: 829, from 814 (fifteen new, none removed). Debug, ASan and TSan on node-a with
the real-LDAP-client branch, once each: green, no sanitizer report.

## 2026-11-20: P8.0, Dagda beside Dannan, and the cluster rig

The maintainer's word to start P8, on Dagda 0.3.2 and Dannan 0.9.2. Dannan moves to 0.9.2, the patch Dagda 0.3.x builds on, declared with
`OVERRIDE_FIND_PACKAGE` so Dagda's `find_package(dannan)` takes the fetched one; Dagda is fetched from the sibling checkout at
its tag, for node builds only. `ClusterRig` opens `lugh/scope` and `lugh/secrets` on Dagda's in-process cluster, one node or
three, the first founding and the rest joining, maintenance on as a deployed node runs it. Found on the way: `Heads::current()`
reads nothing, so it answers an empty view after founding, a restart or a peer's commit (the rig reads with `HeadRead::local`);
and a node that missed a commit is brought up to date by its maintenance, not by the change notice. Tests: 814, from 809 (five
new, none removed). Debug, ASan (clang 19) and TSan (clang 19) on node-a, once each: green, no sanitizer report.

## 2026-11-17: the CBOR decoder's counts bounded

The hour-long fuzz campaign (twelve targets an hour each, about 3.4 billion inputs, nothing found) ended with `fuzz_webauthn` out
of memory, and that led to a real bound: an array or map header was checked only against the bytes left, so the decoder made a
Value for every claimed item before reading one, at every level of nesting, and a few kilobytes of attestation object could make
tens of megabytes. A count is now held to the items `kMostItems` still allows. Tests: 809 (one new). Debug on node-c, ASan on
node-c, TSan on node-a: green, no sanitizer report. Still open: `fuzz_webauthn`'s RSS climbs under ASan with the bound in place
while its live heap stays small (`2026-11-16-p12-hardening.md`, "Open").

## 2026-11-16: P12, hardening

Plan: `2026-11-16-p12-hardening.md`. The maintainer's rulings: an app password with any scope beyond `lugh:directory.read` needs a phr
session; the dashboard's CSP keeps its inline scripts by hash; the test install goes on every build node ("Lugh is a cluster. Install
on all of them, as a test").
- **Fuzzing (H1, H2)**: the libFuzzer check never passed (it linked a main of its own), so no target had ever built; it now
  builds an entry point, and all 13 targets build with clang 19, `fuzz_client` and `fuzz_webauthn` among them. Seeds for the six
  text targets; `lugh/fuzz/campaign.sh`. The first campaign (10 minutes a target) found two things: `encode_topic` wrote `"` and
  `\` literally, making a scope that was no scope (fixed, with a test), and `fuzz_records` held an old-format record to its bytes
  (its property fixed). Targets now abort rather than trap, since SIGTRAP left no input. The second campaign: about 650 million
  inputs, nothing found. Hour-long campaigns remain.
- **The sandbox (H3)**: Lugh installed by `cmake --install` as a service on all four build nodes, each its own genesis until P8. On each:
  `systemd-analyze security` 1.4 (OK); `LoadCredentialEncrypted=`, `LimitMEMLOCK` and `MADV_DONTDUMP` proved on Linux for the
  first time. Found: GCC 14's release build stopped on a false "maybe uninitialized" (rewritten), and the install never ran
  `ldconfig`, so the node could not find Dannan's library on a clean host (it does now). Root's password for each is in
  `/root/lugh-root-password` there, root only.
- **Key rotation drill (H4)** on the real binary: tokens issued before a rotation verify after it, and after a restart.
- **The threat model (H5)**: `docs/threat-model.md`.
- **Also**: app passwords at phr for any administering scope; Dannan 0.8.5 pinned, its `Backoff` used and Lugh's deleted (Kvasir's
  ask, so the two link one copy). The process tests now give their nodes an empty config, since a host running Lugh has an
  installed one its service alone may read.

Tests: 808, from 810 at P7: plus the app password rule 1, the topic scope's quote 1, the rotation drill 1; minus the five
`Backoff` tests, which moved with the class to Dannan (`dannan/test/listen_backoff_test.cpp`). Debug on node-d, ASan on node-c,
TSan on node-a (all on the 4K-page, 48-bit-VA kernel): green, no sanitizer report, on the final code; the rotation drill
repeated 20 times in each.

## 2026-11-16: P7, the dashboard

Plan and rulings: `2026-11-16-p7-dashboard.md`. The maintainer, 2026-11-16: phr is enforced on the server for administering, and root's
first sign-in is offered a passkey and TOTP both.
- **The phr gate**: `http::Caller` says whether it came through a session; the router refuses a scoped route to a session below phr
  with `403 phr_required`. `/api/v1/me/*` stays open at mfa, so a person adds their first passkey there; tokens are unaffected.
- **Root's passkey**: root's first sign-in was already offered one; proved on the real binary, and the process tests that
  administer through a session now enrol root with a passkey (`RootBrowser::sign_in_and_enrol_passkey`).
- **The static site** (`lugh/http/static_site`): `static.directory` read once at start into memory (4096 files, 64 MiB at most),
  links and dot-files left out; SPA routes get `index.html`, a missing file a JSON 404; `assets/` immutable, the rest revalidated
  by ETag; each page's CSP allows this origin and its inline scripts by hash (a departure, for the maintainer). A directory that cannot serve
  stops the start. `cmake --install` copies `dashboard/build/client`, refusing a missing build; the unit passes `--static-directory`.
- **The dashboard** (`dashboard/`): React 19, React Router 7 (SPA), Vite 7, TypeScript 5.9, T.O.M.S's tokens. The account
  (factors behind the re-authentication window, sessions, password, app passwords), users, groups (members, scopes with a diff),
  policies, applications, keys and the audit log; its own confirmation dialog. Sign-in and step-up through
  `/signin?continue=dashboard[&acr=phr]`, a fixed word that comes back to `/`. A TOTP setup's answer carries its QR modules.
- **Found on the way**: the group members route answers `{members}` (the client read `{users}`; Playwright found it). The store's
  concurrent-writer test destroyed an `io_context` another thread could still be posting to (TSan, once in a full run): each
  writer's context now outlives every writer. node-b's new 4K-page kernel (39-bit VMA) stops g++'s ASan from starting at all, so
  Lugh's ASan is now clang 19 (`build-asan-clang`).
- **Asked of the maintainer**: the CSP departure; whether an app password with an administering scope needs a phr session (recommended).

Tests: 810 in `lugh_tests`, from 799; 11 new, none removed (the router's gate 1, the static site 5, the dashboard on the real node
3, root's passkey 1, the sign-in's way back 1). Debug on node-b, TSan on node-a (clang 19): green, no warning, on the final code.
ASan with leak detection: 810, green, no sanitizer report, on node-b back on the 16K kernel (GCC; the 4K-page kernels' 39-bit
VMA stops ASan starting under g++ or clang, so P7 merged first and ran it after, at the maintainer's word). Its stale precompiled headers
crashed GCC after the kernel change and were removed. The new process tests repeated 20 times in TSan and ASan, and the store test 20 times in TSan. The dashboard: Vitest
15, and Playwright 5 on a real `lugh-node` on node-b (root's first sign-in with Chromium's virtual authenticator, a user, a group,
the account and the audit chain, and root back with the passkey alone).

## 2026-11-16: a person's own factors, and HttpsClient on Dannan's connector

A person's own factors (`2026-11-15-self-factors.md`), on the maintainer's rulings of 2026-11-15:
- `/api/v1/me/factors` (`lugh/api/factor_routes`), from the person's own session only: list, add a TOTP factor (shown once, then
  confirmed with a code), add a passkey, rename a passkey, remove a factor under the last-factor rule, and new recovery codes.
- Every change needs the session's re-authentication window (`session::Reauthentications`): ten minutes, by sid, in memory, so a
  restart closes it. `Authenticator::reauthenticate_totp` and `reauthenticate_webauthn` open it, with the sign-in's back-off and
  audit (`reauth.*`). Never the password alone, never a recovery code; a code is refused where the policy is phr.
- `Factors::webauthn_rename`. The pages and these routes share one set of WebAuthn challenges, bound here to the session's sid.
- Notifying the person of a change waits on principal events over Lir.
- Found on the way: `factor_key` refused a `webauthn-` ID, so an administrator could not remove a passkey by its listed ID. Fixed.

`HttpsClient` (`lugh/client/https.cpp`) now connects through Dannan 0.8.3's `StreamConnector`, its face and tests kept. The roots
and the client certificate are read once at construction; an empty CA path reads the system's bundle file. Louhi, which links
lugh_client, was told what changes for it and is unaffected.

Tests: 799, from 784; 15 new, none removed (the window 3, the authenticator 1, the routes 9, a process test on the real
`lugh-node` 1, an HTTPS port test 1). Debug and ASan with leak detection on node-b, TSan on node-a (clang 19): one
run each, all green, no sanitizer report. The new tests repeated 20 times in each build, with the HTTPS tests, all green.

## 2026-11-15: P11, WebAuthn, passkeys and the phr level

Plan and rulings: `2026-11-15-p11-webauthn.md`. The maintainer ruled P11 before the dashboard (P7). The other rulings:
- attestation is `none`;
- RS256 verification goes in Dannan, and CBOR and COSE in Lugh;
- RS256 is accepted at 2048 bits and up;
- passwordless sign-in is offered to everyone.

What was built:
- W1: CBOR (strict, canonical, bounded) and COSE keys for ES256, EdDSA and RS256, with a fuzz target. The UTF-8 check moved into
  `core/encoding.h`, and jose gained `public_key_der()`, so both are kept once.
- W2: the registration and assertion checks of WebAuthn Level 3, sections 7.1 and 7.2. The software authenticator in
  `lugh/test/fixtures/soft_authenticator.h` is written from the specification, apart from `lugh/webauthn`.
- W3: WebAuthn credentials in `Factors`. A credential id registered to anyone is refused, and the sign count is written at the
  version read. A credential counts as a second factor, and as the last one.
- W4: the authenticator's steps:
  - a credential as the second factor (with the password, `phr`);
  - a passkey alone (user verified, `phr`, refused the same way whatever is wrong);
  - enrolment by a credential.
  `authn::Challenges` holds nothing when it issues a challenge: random bytes and an expiry, MAC'd under the process's key and
  bound to the visitor's cookie. A challenge is single use, claimed then released if the ceremony fails, and refused when the
  used set is full. The pages gain one first-party script, the options as JSON, and the result as a form. WebAuthn is offered
  only with `oauth.issuer`, whose host is the RP ID.
- W5: applications and `acr_values` may require `phr`. The level wanted rides with the sign-in, which only raises what it
  requires, and at `phr` only the key is asked for (TOTP and recovery codes are refused).
- W6: `Caller` carries its `acr`, and an administrator's factor reset requires `phr` (a service acts with its key). Root's
  first sign-in enrolling WebAuthn is deferred to P7 (the maintainer).
- W7: on the real binary over TLS, a passkey is enrolled through a link, signs in alone, and outlives a restart; a cloned
  authenticator and another origin are refused.
- Dannan 0.8.3 (verify_rs256, the stream connector) pinned; RS256 assertions verified.

Tests and checks:
- 784 tests, from 725 at P11's start: 59 new, none removed.
- Debug on node-d and node-b.
- ASan with leak detection on node-b: green, no sanitizer report.
- TSan on node-a (clang 19): green, no warning.
- The new process, sign-in and challenge tests were repeated 20 times in debug, ASan and TSan, all green.
- Found by clang: CBOR's `std::vector<std::pair<Value, Value>>` inside `Value` would not compile with libstdc++, so it became a
  declared `Value::Entry`. TSan, debug and ASan with leak detection were each run once more on the change: 784, green,
  no sanitizer report.

Left for later:
- adding a key after enrolment (`/signin/factors`);
- the fuzz targets built on node-a's clang (`fuzz_webauthn` and `fuzz_client`, both written, both unbuilt);
- root's enrolment at P7.

## 2026-11-15: step E, ClientAddress on Dannan's forwarded_for

- `ClientAddress` keeps its face (`resolve(peer, request)`). Its own walk of X-Forwarded-For is deleted, and it calls `dannan::listen::forwarded_for()` with the trusted networks as `Prefix`es. Several header lines are joined in order (RFC 9110 5.3).
- Changes in behaviour, each with a test:
  - A chain of trusted proxies is now walked back to the first address that is not one. Before, the last entry was taken even when it was another of the operator's proxies.
  - A chain made only of trusted proxies resolves to its first entry.
  - `addr:port` and `[v6]` entries are read.
  - An entry that is not an address stops the walk at the trusted proxy before it, never past it.
- The comments in `config/config.yaml` and `lugh/node/config.h` now say so.
- 725 tests (721 plus 4). One run each: debug and ASan with leak detection on node-b, TSan on node-a. All green, no sanitizer report. The new tests are pure functions with no threads, so they were not repeated.

## 2026-11-15: the listeners on dannan::listen, steps A to D, on Dannan 0.8.2

On `feature/dannan-listen`, not yet merged.
- A: `HttpServer` (HTTPS and mTLS) accepts through `dannan::listen::StreamListener` and takes a `listen::Certificates`.
- B: `LdapServer` does the same, with StartTLS through `Stream::start_tls`. The LDAP StartTLS tests passed unchanged.
- C: `lugh-node` builds one `Certificates` per listener's files and reloads them on SIGHUP. `deploy/lugh.service` gains `ExecReload`. A new process test covers this, `NodeProcess.SighupReloadsTheCertificates`. Socket activation is deferred, with the reason in `2026-11-15-dannan-0.8.md`.
- D: `TlsContext` is deleted (`lugh/http/tls_context.{h,cpp}`), and nothing in Lugh used it after A to C.
  - Its 5 tests went with it: `LoadsAMatchingPair`, `BothPathsAreRequired`, `AMissingFileIsNamed`, `AKeyThatDoesNotMatchTheCertificateIsRefusedAtStart` and `SomethingThatIsNotAPemIsRefused`.
  - Why: they tested a class that no longer exists. What they proved is now proved elsewhere:
    - Dannan's own `Certificates` tests.
    - `node_config_test`, which already refuses empty TLS paths.
    - Every TLS test, all of which load a matching pair.
    - A new process test on the real binary, `NodeProcess.StartRefusesCertificatesThatWillNotServe`: a mismatched key, a key that is not PEM, and a missing key each stop `lugh-node`. Each error names the file and never logs a key.
- The pin moves from 0.8.0 to Dannan 0.8.2.
  - 0.8.1 fixes the hang Lugh found in `stop_accepting()` and sets TCP_NODELAY on accepted sockets.
  - 0.8.2 carries Lugh's finding: a key that did not match its certificate was reported as "not a PEM private key"; it now says "not the key of" the chain (7dce5e3). An encrypted key is refused without ever asking for a passphrase (1899262). Lugh reviewed both.
  - Lugh's process test asserts the mismatch wording.
- Test count: 721, down from 725 (minus the 5, plus the 1). On 0.8.1, debug and ASan were already green.
  - On 0.8.2, the phase checks: debug and ASan with leak detection on node-b, TSan on node-a. One run each, 721 tests, all green, no sanitizer report.
  - The new process test was not repeated. It runs `lugh-node` to its end three times and has no thread or timing race of its own.

## 2026-11-14: P10 done, lugh_client

- P10.3a to P10.3d: `OAuthClient` (code with PKCE and PAR, the return checked for issuer, state and error, the ID token verified with its nonce, refresh, client credentials, the device flow, DPoP proofs, `tls_client_auth` and the mTLS aliases); client authentication `none`, `private_key_jwt`, `client_secret_basic`, `tls_client_auth`; `HttpsClient` presents a client certificate.
- P10.4: introspection and revocation. P10.5: `ApiClient` over `/api/v1` (Bearer or DPoP, If-Match, the API's codes as faults); `Https` with PATCH, PUT, DELETE and ETags.
- As Lir asked: `AccessToken::x5t` as its 32 bytes, refusing a malformed one; `lugh/client/testing.h` for consumers' tests.
- P10.6: the end-to-end test against the real `lugh-node` (keys by discovery, client credentials, offline verification, the API, introspection, revocation); `docs/client.md`.
- Found on the way: Lugh's own `base64` encoder was missing (added); the process tests' `Serving` takes a port chosen first; two test fixtures fixed (a device poll stepped before its answer arrived, an mTLS server not told it was one), and the flow test's 43-letter thumbprints replaced by real ones.
- 724 tests (from 666 at P10's start, 58 new, two moved). Debug on node-d; the phase's ASan with leak detection (node-b) and TSan (node-a, clang 19), one run each, all green, no sanitizer report; every new threaded, timing or network test repeated 20 to 50 times in debug, ASan and TSan.
- Merged into `develop` for Lir to repin (Lir's Lugh plugin, 9452fd0, is on 2b60b52).

## 2026-11-14: P10.1 and P10.2, the Verifier and the HTTPS key source

- `lugh::client::Verifier` (public, `lugh/include/lugh/client/verifier.h`, `tokens.h`): several trusted issuers with their own keys from a JWKS; `iss` picks the keys, `kid` the key; refusals a key source acts on; ID tokens checked as OIDC Core 3.1.3.7 has a client check them; an injected wall clock; keys replaced under a lock while tokens are checked; a hint naming the issuer when a token is refused for missing keys.
- `lugh::client::Https` (public): GET and POST with headers and a body, answering the status, type, caching and a 64 KiB-bounded body; certificate and name always verified, no redirect followed. The node's back-channel posts ride it, and the node's own copy went.
- `lugh::client::HttpsKeySource` (public): discovery (its issuer the one asked for, an https `jwks_uri`) then the JWKS; at start, hourly, and on the verifier's hint at most once a minute per issuer; a failure keeps the keys and backs off 5 s doubling to 5 min; each issuer's state visible; `refresh_now()` the operator's action; timers on a strand by an injected `TimeSource`.
- 693 tests (19 new: 8 verifier, 4 HTTPS, 7 key source; the two URL tests moved, not added), one debug run on node-b. The new threaded and timing tests were repeated 20 to 50 times each in debug, ASan with leak detection and TSan (node-a, clang 19): all green, no sanitizer report.
- Found on the way: Lir's `TokenVerifier` passed steady time where a token's lifetime is wall time; Lir changed its seam (Lir 8d78c95). Lir keeps a stricter rule than Lugh's skew at `exp`, stated in Lir.

## 2026-11-14: P10.0, the lugh_client library

- `jose` moved to `lugh/client/` as `lugh::client`; Boost.JSON's definitions moved there too (the maintainer: `lugh_client` carries them).
- `lugh_client`, a static library exported as `lugh::client`, linked by the node's `lugh`; `LUGH_BUILD_NODE=OFF` builds it alone (configured and built on a build node); Lugh fetches Dannan only when the build has no `dannan::dannan`, so a consumer keeps one Dannan.
- `check_access_token`: RFC 9068's offline checks, answering the token or why not; `TokenIssuer::verify` calls it and adds opaque handles and revoked jtis.
- 674 tests (8 new, `client_access_token_test.cpp`), one debug run on node-b. The package config waits for a release.

## 2026-11-14: Dannan 0.7.0

- Pinned to Dannan 0.7.0 (the partition reading, the deferred reply; `libdannan.so.0.7`). Nothing Lugh uses changed. 666 tests, unchanged, one debug run on node-b. The reading goes into Status and the audit log with P8.1.

## 2026-11-14: Linux pass green: debug, ASan with leaks, TSan; Dannan 0.6.0

- Pinned to Dannan 0.6.0, with Boost's floor at 1.83 (Debian 13's).
- LeakSanitizer (on by default on Linux, off on macOS) found cycles left at exit, now broken: `AsyncMutex::abandon`, `SealedStore::abandon_waiters` and `AuditLog::abandon_pending`, called by `lugh-node` once its threads are joined (waiting coroutines held the store that held them); `Directory` holds its dependents weakly (`AppPasswords` holds the `Directory`; every dependent is kept by its owner, so a removal still reaches all of them); `TestPoolJoin` joins the test pool before exit (OpenSSL's per-thread state).
- TSan on node-a (set up today as the stack's TSan build node: clang 19, 4K-page kernel) found three reports, all one false positive in Boost 1.83's Asio: `any_executor`'s shared target drops its last reference with a release decrement and a standalone acquire fence, which TSan does not model. Suppressed for that destructor only, in `lugh_tests`' TSan build (`lugh/test/tsan_suppressions.cpp`).
- 666 tests, unchanged: one run each in debug (node-b, GCC 14), ASan and UBSan with leak detection (node-b), TSan (node-a, clang 19); all green. One run each, per the maintainer's rule of 2026-11-14 on repeated runs.

## 2026-11-14: TODO rationalised; orphaned test nodes fixed in Dannan 0.6.0

- `ACTIVE.md` cut to what is live: the uncommitted work, the TSan build node, the cluster's rules, what waits, the documents and the plan with each phase's state. Moved out as history: the alignment narrative, Dannan's 0.4.0 foundations and percent-encoding (recorded below, 2026-11-04), and the dated "For P6/P8 from Dannan, Dagda and Lir" notes, whose substance is in the P8 plan and the needs document.
- Confirmed by the maintainer (2026-11-13), all as built: a session's scopes re-read within a minute; CSRF only on requests that may change something; role mapping in the ID token and userinfo, not access tokens; an application with no audiences gets its `client_id` as `aud`; mTLS on its own optional listener; back-channel logouts waiting and opaque-token state in memory until P8; leaving after a form by a page, not a 303; everyone bound may search from LDAP's fixed containers; a `pwd`-policy person binds with their main password with a factor enrolled; HTTP's rate limits apply to LDAP.
- Orphaned `lugh-node` processes after a crashed or killed `lugh_tests` (the maintainer, 2026-11-13: fix it): fixed in Dannan's `ChildProcess` with a reaper per child (other descriptors closed, exit seen with `waitid(..., WNOWAIT)`, `pipe2(O_CLOEXEC)` on Linux, the residual pid-reuse window stated), shown under ASan and TSan; released as Dannan 0.6.0 (not 0.5.7: 0.5.4 had broken `libdannan.so.0.5`'s ABI). Lugh's pin moves to it in the next commit.

## 2026-11-14: Lugh on Linux, first build and run

- The first build of Lugh on Linux: Debian 13 arm64, GCC 14, on the shared arm64 build node node-b, with Dannan 0.6.0 (the pin is the next commit, since Dannan 0.4.1 needs Boost 1.87 and Debian has 1.83). GCC's `-Wshadow` is stricter than clang's (a local shadowing an enclosing lambda's local, or a namespace name such as `http::status`), and `-Werror` made each fatal; it also asks for braces round an assertion under an `if` (`-Wdangling-else`) and every member of a designated initialiser. All fixed by renames and braces, no behaviour changed: 16 files.
- 666 of 666 pass there, plain; ASan on node-b is in hand. The same 666 pass on the Mac.

## 2026-11-14: P8's merge, ahead of Dagda's slices

- `lugh/merge/record_merge.h`: the merge the maintainer ruled for Lugh's shared spaces (P8 plan, "The merge"), as pure functions: the record envelope (version, writing node, tombstone) and its codec, `winner` (a removal over any edit; then the higher version, then the higher writer), `merge` over any number of heads, commutative, associative and idempotent; `writable` (a removed key never again); and `UniqueIndex`, which keeps two records of one name and reports the name ambiguous. Ready for Dagda's `Merge` at slice 1. Fuzz target `fuzz_envelope`, syntax-checked only.
- Tests: 658 to 666, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-06: `ldap.anonymous_bind`, and LDAP driven by a current client

- `ldap.anonymous_bind` (the maintainer, 2026-11-06), default false. On, a bind with no name and no password succeeds on either listener and leaves the connection anonymous, reading the rootDSE and nothing else; a bound connection that does it gives up its identity. A name with an empty password stays refused, whatever the setting. It amends the plan's `BindRequest` row.
- OpenLDAP 2.6.13's tools against a real `lugh-node`, doing their own TLS 1.3 with the certificate checked, over LDAPS and over StartTLS: the same forty cases as Apple's 2.4.28, and the same answers on both, apart from allocated numbers and the order of `member` values, which has none. Main-password binds and `ldappasswd` too. With the setting on, a stock `ldapsearch -x` reads the rootDSE, including over plaintext.
- For clients: OpenLDAP's library swaps the name `localhost` for the machine's hostname before checking the certificate, so it fails on a certificate naming only `localhost`. Not Lugh's, noted in `docs/ldap.md`.
- Tests: 652 to 658, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-05: LDAP driven with real clients

- Apple's OpenLDAP 2.4.28 tools (`ldapsearch`, `ldapwhoami`, `ldapadd`, `ldapmodify`, `ldapmodrdn`, `ldapcompare`, `ldapdelete`, `ldappasswd`) against a real `lugh-node`: binds, the whole tree, PAM-style lookups, filters, paging, limits, compare, add, modify, rename, delete, the Assertion control, critical controls refused, and Password Modify, which ended the person's session. All answered as `docs/ldap.md` says, with no secret in the log.
- Those tools cannot do TLS 1.3, so they went through a scratch stunnel-style shim, not committed. `openssl s_client` tested Lugh's TLS directly: LDAPS and StartTLS on 1.3 verify, and 1.2 is refused. So no one client has done LDAP operations over its own TLS 1.3. A current OpenLDAP could not be built here: running downloaded code was refused by the session's permissions.
- Found: a stock `ldapsearch -x` with no `-D` is refused at its anonymous bind and stops. Waiting on the maintainer (`ACTIVE.md`). No test added or changed.

## 2026-11-05: The sign-in's back-off on changing a password

- `/api/v1/me/password` checked the current password with only the router's caller limit, 600 a minute, so a stolen session was a fast way to guess it. It now goes through the authenticator: back-off shared with the sign-in, `429` with `Retry-After` while waiting, and audited.
- Tests: 651 to 652, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-05: LDAP step L5b, POSIX numbers; LDAP complete

- `lugh/directory/posix_numbers.h`: a counter per range in a new `counters` table, advanced by compare-and-set, so a number is never shared or given twice, whatever becomes of its holder. A person or group gets one when made; a service spends none, since it cannot have a `posixAccount`. `POST /api/v1/ldap/posix/allocate` numbers what came before, in creation order, in one audited pass. `ldap.posix.*`, all three required together, and root's own number shown over LDAP on the real binary.
- A range used up refuses the creation. A number taken for a creation that then fails is spent, not reused.
- `docs/ldap.md` written, and `docs/architecture.md`, `docs/api.md` and `ACTIVE.md` brought up to date.
- Tests: 636 to 651, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-05: LDAP step L5a, the writes

- `lugh/ldap/writes.h`: add, modify, delete and rename as the API makes them, so the rules, versions and audit are the same, the actor the bound user and the source `ldap:<address>`. The Assertion control (RFC 4528), with `(lughEntryVersion=<n>)` as `If-Match`. A user's modify is one update, failing entire; a group's changes attributes or members, never both, and a member that names nobody changes nothing. Deleting a user ends their sessions at once, as the API does.
- Password Modify (RFC 3062): the bound user's own, only after a main-password bind, with the old one given and through the sign-in's back-off; every session of theirs ends.
- Tests: 612 to 636, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-05: LDAP step L4b, the listeners

- `lugh/ldap/connection.h`, `ldap_server.h`: LDAPS and StartTLS on Asio, TLS 1.3 only from the same context as HTTPS. Operations answered strictly in turn on a strand, with reads held back past `ldap.most_pending`; abandon acts when read, unbind in its turn; an idle timeout of its own; the HTTP rate limiter, by address until bound and by caller after; a Notice of Disconnection for anything unreadable. Plaintext carries StartTLS and the rootDSE alone, and bytes following a StartTLS end the connection rather than being acted on under TLS. Writes answer `unwillingToPerform` until L5.
- `ldap.port`, `ldap.starttls_port`, `ldap.base_dn` (required for either), `ldap.most_pending`, `ldap.idle`.
- `lugh/test/fixtures/ldap_client.h`, and the process test over the real binary. `RootBrowser` moved into `node_browser.h`, shared with the OAuth process test.
- Not yet: POSIX numbers (the tree shows them if set, but nothing sets them until `counters` and the allocation exist), which comes with L5.
- Tests: 584 to 612, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-05: LDAP step L4a, the tree and the read operations

- `lugh/ldap/tree.h`: the fixed tree over `Directory`, every entry generated, a filter that pins one entry opening one record and only a general filter reading them all, in a fixed order with page tokens that survive a change. `lugh/ldap/authz.h`: what a bind proves, main password through the authenticator's back-off and an app password cut to its owner's scopes, each refusal the same, and an identity checked again per operation, so a user disabled or an app password revoked stops a connection already bound. `lugh/ldap/operations.h`: search, compare, Who am I?, the rootDSE. No network yet.
- Readings of the plan, for the maintainer to confirm: everyone bound may search from the fixed containers, which say nothing, though the plan's "may not read is not there" could be taken to hide them, because a client bound as itself has to search from somewhere; and a person whose policy is `pwd` binds with their main password even with a TOTP factor enrolled they need not use.
- `Directory::memberships`, so a scan reads the memberships once.
- Tests: 555 to 584, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-04: LDAP step L3, the codec

- `lugh/ldap/`: BER (definite lengths, single-byte tags, stream framing with a size cap), LDAPMessage and every request and response of the plan's table with controls, paged results and Password Modify, DNs (RFC 4514, only the forms the tree has) and filters (three-valued, nesting capped at 16 and 1024 items, with the pinned-value lookup the plan wants). No network yet.
- One reading of the plan: its "a filter on an attribute the entry does not have is Undefined" holds for comparisons, but presence is false, as RFC 4511 says, so `(!(mail=*))` finds those with none.
- Fuzz targets `fuzz_ber`, `fuzz_filter`, `fuzz_dn`, syntax-checked only here: this machine has no clang with libFuzzer. So a test puts a fixed sequence of damaged messages through the same parsers under the sanitizers. It is no campaign: those still need running on a machine with libFuzzer.
- Tests: 527 to 555, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-04: P6 step O5b, the TOTP QR code; P6 complete

- `lugh/signin/qr.h`: a QR encoder from ISO/IEC 18004 (byte mode, level M, versions 1 to 40, all eight masks by the standard's penalties) and an inline SVG with no script or style attribute, so it passes the pages' policy. The enrolment page shows it above the key, which stays as text.
- The test has a reader of its own, written apart from the encoder, which reads every version at the standard's capacity back through its error correction. Checked once outside the suite as well: thirteen symbols, versions 1 to 29, read back exactly by macOS's CoreImage decoder.
- Tests: 521 to 527, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-04: P6 step O10d, opaque access tokens

- An application registered with `opaque_access_tokens` now gets what it asked for: a `lo_` handle in place of the JWT, read at introspection and userinfo, never at `/api/v1`. The signed token stands behind it, so binding, revocation and expiry are the JWT's, and `at_hash` and a DPoP proof's `ath` are over the handle the client holds.
- For the maintainer to confirm: held in memory on the node until P8, not in `grants` as the plan has it, because `verify` never waits.
- Tests: 518 to 521, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-04: P6 step O10c, the whole flow on the real binary

- `node_process_oauth_test.cpp`: root signs in and enrols, registers an application through the API, consents, redeems the code, reads userinfo and refreshes; the sign-out reaches a real HTTPS server over a verified post, and the logout token checks out against the published keys; the old cookie and the refresh token are dead after it. The same across a restart between sign-in and sign-out. Nothing secret reaches the log.
- `docs/oauth.md` written. `docs/api.md` had stale sections (coroutines, signing in as still to come, no sessions routes); brought up to date, with `docs/architecture.md`'s LDAP row and `ACTIVE.md`.
- Found doing it: `opaque_access_tokens` is stored and shown but not honoured.
- Tests: 516 to 518, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-04: The way back to a client after a form

- `form-action 'self'` also covers where a form's answer redirects to, so a browser that enforces that would have stopped a consent answered, or a sign-in resumed, on its way back to the client. Those now leave by a page (`signin::write_leaving`) that goes on by itself and carries a link. An authorisation request that no form led to still gets a 303. Not yet tried in a real browser.
- Tests: 514 to 516, green in the debug, ASan and TSan builds, repeated and shuffled.

## 2026-11-04: P6 step O10b, logout

- `/oauth2/logout` (OIDC RP-Initiated Logout 1.0): an `id_token_hint` of this session's ends it, expired or not; anything less asks the person, on a page whose answer carries the session's CSRF token. A `post_logout_redirect_uri` must be registered exactly by the application the hint or `client_id` names; otherwise it is refused and never followed.
- The session record keeps the applications signed in through it (format 2; format 1 still read), noted before a code or a device approval is issued, so a logout cannot miss one.
- `BackchannelLogout` (OIDC Back-Channel Logout 1.0): when a session ends, however it ends, a logout token (`typ` logout+jwt, two minutes, fresh for each try) goes to each of its applications that registered a URI. Tried again with the wait doubling from 30 seconds, for an hour; delivery and giving up are audited. What waits is in memory, so a restart forgets it.
- `lugh/http/outbound.h`: an HTTPS client that always verifies the certificate and the name, follows no redirect, and has no way to turn that off. `oauth.outbound_ca` changes the roots.
- `signin::write_leaving`: leaving Lugh from a form's answer goes by a page, not a 303, since `form-action 'self'` covers where a form's answer redirects.
- `session_sessions_test` used format 2 as its unknown format; format 2 is now real, so it uses 3. No test removed.
- Tests: 483 to 514, green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O10a, sessions managed and ended

- `Sessions`: a user's sessions listed from memory; one ended by its sid; all of a user's ended but one; and `on_end`, told of every session that ends, however it ends, which O10b's back-channel logout starts from.
- `/api/v1/me/sessions` (list, end one), `/api/v1/me/password` (current and new, through the person's own session only, never a token; every other session of theirs ends), `/api/v1/users/{id}/sessions` (list under directory.read, end all under a new scope, `lugh:sessions.write`).
- A user disabled, removed or with their factors reset loses every session at once, not at the next minute's refresh; a refresh family dies with its session, so the applications' next refresh fails.
- Tests: 479 to 483, green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O9, the device grant

- `lugh/oauth/device_grants.h` (RFC 8628): a device's request answered with a device code and a user code, eight letters from twenty consonants drawn by rejection so each is as likely, shown `XXXX-XXXX` and taken any case with or without the dash. Held in memory on the node for ten minutes; approved or denied once; the approval answered to the device's poll once. Polling sooner than the interval is `slow_down`, and the interval grows by five seconds.
- `/oauth2/device`, and the token endpoint's device_code grant with its errors (authorization_pending, slow_down, access_denied, expired_token), with a refresh token where the application has that grant.
- `/signin/device`: the code typed or carried in from `verification_uri_complete`; a user not signed in goes through the sign-in pages and back with the code; the approval page names the application and what it asks for; approval only for the application's groups and at its least `acr`.
- Tests: 475 to 479 (user codes, polling and slow_down, denial and expiry, and the whole flow from the TV's request to its tokens), green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O8b, mTLS

- `TlsContext` gains a client-certificate mode: asked for, never required, never ending a handshake; the chain's check against `tls.client_ca`, when set, kept for the routes. `HttpServer` reads the certificate after the handshake on the mTLS listener and hands its thumbprint (x5t#S256), subject (RFC 2253) and whether it chained to the CA to the routes in `Lugh-Client-Cert-*` headers (`lugh/http/client_certificate.h`), which it removes from every request it reads, on every listener, before it sets its own.
- `tls_client_auth` (RFC 8705 section 2): a client named by its certificate's thumbprint, or by its subject when it chains to the client CA.
- Certificate-bound tokens (RFC 8705 section 3): an application whose `sender_constraint` is mtls gets access tokens with `cnf.x5t#S256`, accepted only on a connection presenting that certificate. The issuer's binding is now a `cnf` object, a DPoP key or a certificate.
- The node runs the mTLS listener when `oauth.mtls_port` is set, with every route but the sign-in pages and the dashboard; the metadata names its endpoints in `mtls_endpoint_aliases` and offers `tls_client_auth` only then.
- Departure, for the maintainer: a second listener rather than the main one asking for certificates (TODO/2026-11-04-oauth.md, O8).
- Tests: 470 to 475 (the listener handing on a certificate, verified against a CA or not; a client's own claim dropped on both listeners; tls_client_auth by thumbprint and by subject; certificate-bound tokens at the API; the metadata's aliases; the settings), green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O8b, DPoP

- `lugh/oauth/dpop.h` (RFC 9449): a proof's own parser, since Lugh's JWS parser refuses a key in the header and a proof is exactly that: typ dpop+jwt, alg ES256 or EdDSA, a public jwk, nothing else; checked for its method and URL, made within five minutes either way, used once on the node, and for an access token carrying its hash. RFC 7638 thumbprints, matching RFC 9449's own example.
- The token endpoint binds what it issues to a proof's key: `cnf.jkt` in the access token, `token_type` DPoP, and the key's thumbprint in a new refresh family (the family's record gains it; format 1 is still read). An application whose `sender_constraint` is dpop gets nothing without a proof.
- A bound token is accepted only with the DPoP scheme and a proof by its key, for that request and token, at the API and at userinfo; presented as a bearer token it is nothing.
- Found by the tests and fixed: a bound family's key was checked after the rotation, so a refresh refused for want of a proof left the client's token stale and its next try read as reuse. The key is now checked first, and a refused refresh changes nothing.
- Tests: 464 to 470 (the thumbprint vector, proofs and their refusals, the checker's rules, binding through the token endpoint and the API, a bound family), green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O8a, refresh tokens, revocation and introspection

- `lugh/oauth/refresh_tokens.h`: refresh tokens as the maintainer decided, replicated with the session and single use by the family's version. A token is `rt.<family>.<secret>`; the family, in the sealed `grants` table, keeps only the hash of the newest secret. Rotation writes the family at the version it read; a token that is not the newest, or the loser of two rotations racing, is reuse, and revokes the family (RFC 9700 section 4.14.2). A family ends with its Lugh session (`Sessions::live_sid`), at the application's idle and absolute lifetimes, and when revoked. A refresh may narrow the scopes, never widen them, and makes no new ID token.
- The token endpoint takes `refresh_token`, and a code exchange gives one to an application with that grant.
- `/oauth2/revoke` (RFC 7009): the client's own refresh token's family, or its access token, refused by jti until it expires (held in memory on the node; every node holds its own until P8). Always 200.
- `/oauth2/introspect` (RFC 7662): for the client that holds a token, or an api among an access token's audiences; never for a public client.
- Tests: 458 to 464 (rotation and reuse, narrowing, the session's end, the idle lifetime, revocation, introspection), green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O7, the authorisation code flow

- `lugh/oauth/request.h`: the authorisation request checked as RFC 6749, RFC 7636 and OIDC Core have it, with Lugh's profile: response_type code only, the redirect URI exactly as registered (any port on a native app's loopback URI, RFC 8252), PKCE S256 required, state required, a nonce with openid, prompt none, login or consent, max_age and acr_values. A request whose client or redirect URI cannot be trusted is refused on a page of Lugh's; every other refusal goes back with state and iss (RFC 9207). The scope cut: what was asked, of what the subject holds, for the token's audiences.
- `lugh/oauth/flow_routes.h`: `/oauth2/authorize`, the resume after sign-in, consent, PAR (RFC 9126), the token endpoint (authorization_code with PKCE, client_credentials) and userinfo. A request without a session good enough for it (none, too weak an acr, prompt=login, past max_age) goes through the sign-in pages, which now carry it and return to it. Only the application's groups' members get a code; a third party asks consent once (`consents`, a new component). Codes, PAR URIs and waiting requests are in memory on their node and used once (`lugh/oauth/expiring.h`).
- `lugh/oauth/client_auth.h`: client_secret_basic, private_key_jwt (a key from the client's JWK Set, iss and sub its client_id, aud this server, a jti never seen, at most ten minutes) and none. tls_client_auth waits for O8's client certificates.
- `lugh/oauth/issuer.h`: access tokens (RFC 9068, at+jwt) and ID tokens (OIDC Core, with at_hash, the claims profile, email and groups allow, and the application's roles); userinfo's claims; and verifying an access token from memory. A bearer token with `lugh` in its audiences is an API caller (`Caller::Kind::service` for a client's own).
- Lugh's encoding gains a strict standard base64 decoder, for HTTP Basic.
- Departures for the maintainer are in TODO/2026-11-04-oauth.md, O7.
- Tests: 443 to 458 (the request's rules with RFC 7636's vector, the whole code flow from no session to userinfo and the API, a code bound to its client, redirect and verifier, refusals at the authorisation endpoint, access groups, consent, client credentials, private_key_jwt, PAR), green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O6 (LDAP's L2), app passwords

- `lugh/authn/app_passwords.h`: app passwords in the sealed `app_passwords` table, keyed `<user>/<instance>`. 160 random bits as 32 base32 characters, shown once in lower-case groups of four, typed any case with or without dashes; the first four characters select the record, so a guess costs one Argon2id hash, and a miss costs the same. Each carries a name, a scope set (`lugh:directory.read` unless its creator says otherwise, the maintainer), and optionally the networks it may be used from; it is revoked alone, stops working when its user is disabled, and goes with its user. At most 32 per user. Every change audited.
- The routes: an administrator's for any user under `lugh:credentials.write`, and the caller's own under `/api/v1/me/app-passwords`, never with a scope the caller does not hold.
- Not yet: using one. The LDAP bind (L4) checks it with the sign-in's back-off and cuts its scopes to what its owner's groups grant at that moment.
- Tests: 435 to 443, green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O5, sessions and the sign-in pages

- `lugh/session/`: the Lugh session (`Sessions`), in the sealed `sessions` table keyed by the SHA-256 of a 256-bit handle, held in memory so a request resolves without waiting; 24 hours idle, 30 days at most (the maintainer); a CSRF token per session; ended by signing out, by expiry, and when its user is disabled or removed. `refresh()`, run by the node every minute, reads each session's user and scopes again and saves when it was last seen. The sign-in in progress (`PreSessions`) is in memory on its node, under a visitor cookie that every form's CSRF token is made from with a per-process key; nothing is held for a visitor until a password is accepted, and past 10,000 the oldest is dropped.
- `SessionCallers`: the API's first callers. A session's cookie, and on any request but GET and HEAD its CSRF token in `X-CSRF-Token`.
- `lugh/signin/`: the server-rendered pages, no JavaScript, under `default-src 'none'; style-src 'self'; form-action 'self'`, every value escaped: the password; the second factor, a TOTP or a recovery code; a new password from an enrolment link; enrolling a TOTP factor, a wrong code keeping the same secret and the wrong-code count; the recovery codes shown once; signed in; signing out. Root's first sign-in goes from genesis's password to enrolment. The stylesheet is in the dashboard's tokens.
- `lugh/http/forms.h`: form bodies (Dannan's form decoding; a name given twice refused), cookies (a cookie given twice taken as none), and `__Host-` Set-Cookie values. The server keeps a response's own, tighter CSP. The router gains `add_authenticated()` for `/api/v1/me`, and refuses a protected route without a scope.
- `GET /api/v1/me`: the caller, its scopes, and its session's CSRF token.
- `fuzz_form`, over form bodies and cookies; syntax-checked only here.
- Departures from the plan, for the maintainer: scopes read again within a minute rather than at once, and CSRF required only where something may change (TODO/2026-11-04-oauth.md, O5). Not yet: the TOTP QR code (O5b).
- Tests: 413 to 435 (forms and cookies, sessions and their lifetimes, refresh following the directory, the sign-in in progress, every page's flow and refusal, root's first sign-in, the API through a session, and the real node from genesis's password to an API change through the session), green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O4, signing keys, JWKS and metadata

- `lugh/tokens/jose.h`: a public key as a JWK (P-256 and Ed25519, built and read as the SubjectPublicKeyInfo Dannan signs with), and a compact JWS signed and verified with Dannan's ES256 and EdDSA. Parsing refuses every algorithm but those two (no `none`, HMAC or RSA), a missing kid, and any header member but `alg`, `kid` and `typ` (no `crit`, `jku`, `jwk`); verifying takes the algorithm from the key, never from the token. RFC 7515 A.3 and RFC 8037 A.4's signatures verify.
- `lugh/core/encoding.h`: a strict base64url decoder, one spelling per value.
- `SigningKeys`: the sealed `signing_keys` table, held in memory so signing and publishing never wait. A key of each algorithm is made at a cluster's first start; a rotated key is published an hour before it signs, and the key it replaces stays published two hours after that, longer than any token lives; nothing is deleted. An hourly check in the node rotates a key that has signed for 90 days. Every key made or rotated is audited.
- `/oauth2/jwks` (open, cached five minutes), and the server metadata at `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` when `oauth.issuer` is set (a new setting, `--issuer`, `LUGH_ISSUER`; https, no query, fragment or trailing '/'). The metadata names every endpoint of the profile, which the coming steps serve.
- `/api/v1/keys` and `/api/v1/keys/rotate`, and a new scope, `lugh:keys.write`.
- `fuzz_jws`, over JWS parsing and verification and JWK round trips; syntax-checked only here.
- Tests: 392 to 413 (base64url, JOSE with the RFC vectors and the refusals, the keys' life, the metadata, the key routes, the issuer setting, and the real node serving the same JWKS across a restart), green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O3, applications

- `lugh/apps/`: an application's record and every rule that can be checked without the store (`validate()`): client authentication by kind, a JWK Set of public keys only, redirect URIs written exactly (https, no fragment or user information, loopback http for native apps only), grants by kind, prefixes, audiences, role names, the least `acr`, and lifetimes.
- `Apps`: register (a random `client_id`, a secret shown once where `client_secret_basic` is allowed), read, list, replace (keeping what never changes), the groups that may sign in, role mapping, secret rotation with a 24-hour overlap, removal as a tombstone so a `client_id` or prefix is never reused. Scopes and audiences must belong to a registered api; the scope grants check that too now. Every change audited.
- One record per application, holding its access groups and role mapping, so each change is one versioned write; the `app_access` table is unused. Client secrets are in that record as Argon2id hashes; on Dagda (P8) they move to `lugh/secrets` with the other credentials.
- The API: `/api/v1/apps` and its access, roles and secret routes (`docs/api.md`, "Applications"); a new scope, `lugh:apps.write`, which genesis gives administrators with the rest; and the setting `oauth.allow_client_secrets`, off by default.
- The records fuzz target reads applications and scope grants too.
- Tests: 369 to 392 (the record's rules, the component, the routes, and the grant check), green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: onto Dannan 0.4.0's settings reader and percent-encoding (rule 3)

- **Dannan pinned to its tag 0.4.0.**
- **Percent-encoding:** the router decodes with Dannan's (`dannan/encoding/percent.h`). Path parameters are decoded strictly (`+` stays `+`, as RFC 3986 has it for paths) and queries as forms (`+` a space); a malformed escape (`%zz`, a trailing `%`) is answered 400 instead of passing through as it did. `Router::percent_decode` is gone; its unit test became a test through a route of both modes and the 400.
- **Settings:** `ConfigLoader` reads through Dannan's reader (`dannan/config/config.h`), which was lifted from it. Lugh declares its settings (`ConfigLoader::settings()`) and keeps its typed `Config` and its own checks: addresses, networks, log levels, the TLS pair needed to serve, the command word, `--passphrase` only for init. The command line keeps only `--help`, `--version` and `--passphrase`; everything else, the command word among it, goes to the reader, and the command is now `Config::command`. Lugh no longer uses yaml-cpp itself (Dannan still does).
- **The environment port** was an exact copy of Dannan's: `lugh::system::Environment` is now `dannan::config::Environment`, `SystemEnvironment` is deleted, and the composition root hands out `dannan::config::process_environment()`, which the IoC check now allows nowhere else.
- `fuzz_cli` is deleted: what it fuzzed, the command line, is parsed by Dannan's reader now, and Dannan fuzzes its own parsers.
- **Tests: 378 to 369.** A drop, so here is why. The CLI tests went from 11 to 3: what they covered (both flag forms, every setting's flag, unknown and valueless flags) is Dannan's reader's, tested in Dannan; the command word, stray words and `--passphrase` moved into the config tests. The config tests went from 19 to 18: the three layer-order tests became one (`TheLayersInOrder`), `TheStateDirectory` and `TheBreachedPasswordList` were folded into the defaults and file tests, and three were added (the command word, `--passphrase` only for init, unknown and valueless flags); the bad-values test also checks a bad log format now. Green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O2, the scope model

- `lugh/scopes/`: what a scope is (RFC 6749 section 3.3's word, at most 1024 bytes) and its four kinds, Lugh's own, OIDC's, an application's `<prefix>:<name>` and Lir's topic scopes; the space-delimited list split and joined. Lugh's own scope names move here from `lugh/api/scopes.h`, which now refers to them.
- Lir's topic-scope grammar as the maintainer decided it (`lir:pub|sub|retain:<filter>`, `{sub}` the one substitution, a whole level), decoded strictly and encoded with Dannan's percent-encoding (Dannan pinned to 32f163b for it). A grant whose filter is not a valid MQTT filter is refused, and an encoded scope decodes to what was encoded.
- `scope_grants` (a new table): which scopes each group grants, versioned for ETags; a user's effective scopes are the union over their groups, read when needed. Genesis grants `administrators` every Lugh scope.
- The API: `GET /api/v1/scopes`, and `GET`/`PUT /api/v1/groups/{id}/scopes` (`lugh:policies.write` to change, with `If-Match`).
- `fuzz_scope`, a libFuzzer target over the list, the kinds and the topic grammar's round trip. Syntax-checked only: this machine has no clang with libFuzzer.
- Not in O2, and why: an application's prefix is checked against the registered apps in O3; `ScopeSource` over an in-memory image of the grants is P8's, since nothing installs it before Lugh runs on Dannan's Context.
- Tests: 356 to 378 (the scope rules, the topic grammar, the grants, the routes, genesis's grant), green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-04: P6 step O1, the name parts and the POSIX number

- `User` gains `given_name` and `family_name` (optional, printable, at most 128 bytes) for OIDC's `profile` claims and LDAP's `givenName` and `sn`, and `posix_number`; `Group` gains `posix_number`. Nothing allocates a number yet; LDAP's L-steps do (`TODO/2026-11-04-ldap.md`).
- The user and group records move to format 2. Format 1, which the frozen store holds, is still read, as having no name parts and no number, and never written.
- The API takes and shows `given_name` and `family_name` on create and `PATCH`, and shows `posix_number` once there is one (`docs/api.md`).
- Tests: 353 to 356 (the new record format, format 1 still read, the POSIX flag checked; the directory's name parts; the API's), green in the debug, ASan and TSan builds, and `ctest`.

## 2026-11-03: Aligning with Dannan and Dagda (feature/dannan-alignment, in progress)

The maintainer, 2026-11-03: Lugh uses Dannan as its network and Dagda as its datastore, no code is
duplicated between the three, and all three share one style, set of conventions and
layout. Kept until Dagda carries Lugh's spaces: the sealed store and keyring ("Keep the
store until Dagda"). The stack and its seams are in `../dagda/TODO/2026-11-03-stack.md`.

- The GPLv3 header block ("Lugh - The Directory") and `LICENSE`; Dannan linked, pinned to a
  commit of `feature/wire-v1` until a tag carries its Context; MacPorts for every dependency.
- Dannan's layout: `lugh/<subsystem>/`, `lugh/test/` flat, `lugh/fuzz/`, `tools/` (the service
  is `lugh-node`), `test/process/`, `TODO/COMPLETED.md`.
- From Dannan in place of Lugh's own: SHA-256, the constant-time compare and hex
  (`dannan/identity/crypto.h`), Argon2id and its ceiling on stored costs
  (`dannan/identity/argon2.h`, `Argon2Costs::valid()`), and signing
  (`dannan/identity/signing.h`; Lugh's copy deleted, it had no user yet).
- Finding: the unit count went from 389 to 373. The tests that went were of what Lugh no
  longer owns: its SHA-256, compare and signing copies, and the RFC 9106 Argon2id vectors,
  all tested in Dannan against the same published vectors.
- The wall clock and the steady time source are Dannan's (`dannan/contract/`), and the tests
  step Dannan's `SteppedTime` and `SteppedWall`.
- Secure memory, the record codec, HKDF and AES-256-GCM are Dannan's: `SecureBuffer` on
  Dannan's locked pages, every record and file format written with Dannan's `Writer` and
  read with its `Reader` (`lugh/core/codec.h` holds only `SecureWriter` and
  `decode_whole`), the keyring's KEK from `hkdf_sha256_secret`, and `crypto/aead` reduced to
  the sealed-value framing (nonce, ciphertext, tag) over `aes_gcm_seal` and
  `aes_gcm_open_secure`. The keyring and table log formats keep their bytes. The node
  hardens itself with `harden_process()`. Lugh's `core/byte_io.h`, `core/secure_memory`
  and `crypto/hkdf` are deleted.
- Finding: the unit count went from 373 to 353, all of it what Lugh no longer owns: its
  byte codec, secure memory and HKDF tests, the GCM known-answer vectors and the Argon2
  ceiling (each tested in Dannan), and the test that a broken random source seals nothing,
  since Dannan draws the nonce itself and Lugh cannot inject that failure any more.
- The warning that key material could not be locked into memory reads Dannan's
  process-wide count, `unlocked_secure_allocations()`, added at Lugh's request (Dannan
  6d173c1, which Lugh is now pinned to); the node also warns when `harden_process()` falls
  short.
- `Secret` is Dannan's: move-only, on locked pages, compared in constant time with `==`.
  `lugh/core/secret.h` keeps only the redaction text and the text on either side of a
  secret (`text_secret`, which wipes the string it is given, and `secret_text`). A secret
  read a character at a time is built in a `SecureBuffer` and handed over. Where a caller
  still needs a secret it passes on, the copy is written out at the call site.
- Finding: the unit count went from 353 to 351: the copy and growth tests of Lugh's
  `Secret`, which no longer exist to test.
- Randomness is Dannan's: `random_bytes` for what is not secret (ids, salts) and
  `Secret::random` for what is, through `secure_random()` in `lugh/core/secure_bytes.h`
  when it must land in a `SecureBuffer`. The `Random` port, `SystemRandom` and the test
  doubles `FixedRandom` and `CountingRandom` are deleted, as is the `random` argument of
  every constructor and of `hash_password`, `make_file_header` and `Keyring::rotate`. A
  failed generator throws: a route that meets one answers 500, and a start or `init` that
  meets one stops.
- Finding: the unit count went from 351 to 347. The four tests that went made the random
  source fail and saw a user, a factor, root's password or a keyring refused; with Dannan
  drawing the bytes, a test cannot make it fail. The tests that relied on two rigs drawing
  different bytes now draw from the real generator.
- Logging is Dannan's (`dannan/status/log.h`): the node has one `LogSink`, made in
  `tools/lugh_node.cpp` by `console_sink(format, level)` (text, or JSON lines through
  Dannan's `JsonSink`, added at Lugh's request), and each component takes the sink and
  scopes its own `ScopedLogger` ("store", "audit", "authn" and so on), as a Dannan component
  takes `Context::logger(scope)`. `log.level` and `log.format` are read with Dannan's
  `parse_log_level` and `parse_log_format`, so `all` is now a level. The tests record
  through `RecordingSink`. Lugh's `loggers/` (from a private project by the same author) is deleted, and the IoC
  check refuses a concrete sink outside the composition root. Dannan is pinned to ca8a565.
- Finding: the unit count went from 347 to 338: the tests of `LoggerScoped` and
  `LoggerStdIO`, whose behaviour is now Dannan's and tested there.
- Every lock is Dannan's (`dannan/contract/thread_safety.h`): `Mutex` under `Lock`, the
  state it guards `DANNAN_GUARDED_BY` it and a helper called with it held
  `DANNAN_REQUIRES` it, in the library and the test fixtures alike, so clang's analysis
  (`-Werror=thread-safety`) checks every access. A table's state lock in the sealed store
  is an `IoMutex`, since a record that does not open is logged with it held. Opening a
  table and loading its keys now take that lock around the state they touch, though
  nothing else can see the table yet, so the analysis can prove every access. The IoC
  check refuses a standard lock outside the composition root.
- The tests write only inside the build tree, as Dannan's do: `TempDirectory` is Dannan's
  `TempDir` (under `build/test-tmp`) with a `write()` helper, and ctest gives the process
  tests `TMPDIR` there. Before, both used the system temp directory.
- HMAC-SHA-256 is Dannan's, and Lugh had no caller of its own copy; HMAC-SHA-1, which only
  TOTP uses, moved into `authn/totp.cpp`. `crypto/hmac` is deleted. Finding: the unit count
  went from 338 to 335, the HMAC known-answer tests; HMAC-SHA-1 is still checked through
  RFC 4226's and RFC 6238's vectors.
- `CONTRIBUTING.md` from Dannan's, section for section, with Lugh's own rules on secrets
  and inversion of control beside them, and a local `CLAUDE.md` (gitignored, as Dannan's
  is) from Dannan's. `docs/code-style.md` is gone: its rules are in `CONTRIBUTING.md`, and
  its tables of what was lifted from where are `docs/provenance.md`. Following the rule
  The maintainer set for all the source repositories, sanitizers now run before a release rather
  than routinely, which `code-style.md` had made a deliberate Lugh exception.
- Dannan's warning set on every target: `-Wshadow -Wconversion -Wno-sign-conversion` beside
  `-Wall -Wextra -Wpedantic`, under `-Werror`. The library and the node were already
  clean; three tests were not (a shadowed name twice, a narrowing in a loop).
- `SystemFiles::write` is Dannan's `durable_replace_file`, or `durable_create_file` when an
  existing file must not be replaced (added at Lugh's request; it ends in `link()`, so of
  two inits racing exactly one makes the keyring, and Dannan's own key custody had the
  same race, now closed). Lugh's temporary, sync, rename and link code is deleted. Dannan
  is pinned to bd2f720. Finding: a write now makes the directories its file needs, where
  Lugh's refused; the test says so. At Lugh's request Dannan makes them 0700, one level at
  a time, as Lugh's own did (Dannan 7f02e58, Lugh's pin), and the test checks it.
- The rules follow the maintainer's decisions of 2026-11-04: Lugh keeps its presets (the `fuzz`
  preset's option is fixed: `LUGH_BUILD_FUZZING`, not the old `LUGH_FUZZ`) and runs the
  sanitizers routinely, its two exceptions to the stack. The stale `build-asan` and
  `build-tsan` trees from the old layout were deleted and built afresh. Under ASan and UBSan
  and under TSan, `lugh_tests` (335) and `ctest` (5) pass. Finding: ASan stopped the test
  binary as GoogleTest registered its tests, with a false container overflow where
  MacPorts' uninstrumented GoogleTest meets libc++'s annotated containers; the ASan test
  binary now turns container-overflow detection off (`lugh/test/sanitizer_options.cpp`),
  every other check on.
- Dannan is pinned to its first release tag, 0.2.0 (`LUGH_DANNAN_TAG`), in place of a
  commit, and linked as `dannan::dannan`, the name an installed Dannan exports. Under the
  debug build, ASan with UBSan, and TSan, `lugh_tests` (335) and `ctest` (5) pass.
- No Python (the maintainer, 2026-11-04), first part: the IoC check is a GoogleTest test,
  `lugh/test/node_ioc_check_test.cpp`, in `lugh_tests`, and `tools/lugh_ioc_check.py` and
  its ctest entry are gone. The same patterns and adapters; the one lookbehind is written
  without one, as `std::regex` has none. Each pattern now proves it catches an example of
  what it forbids, and that some of Lugh's own calls (`_time.now()`, `boost::asio::write`,
  Dannan's `Lock`) are not caught; a `getenv` planted in a library file was named and failed
  it. A plain-text prefilter keeps the scan near 0.2 s in a debug build. Unit count 335 to
  339; `ctest` 5 to 4.
- No Python, second part: the shutdown, `init` and API process tests are GoogleTest tests in
  `lugh_tests` (`node_process_shutdown_test.cpp`, `node_process_init_test.cpp`,
  `node_process_api_test.cpp`), check for check what the Python ones did, over a fixture
  (`lugh/test/fixtures/node_process.h`) on Dannan's `ChildProcess`. Dannan gave
  `ChildProcess` an environment, standard input, a pseudo-terminal, raw reads and any signal
  for them (ca029bb, Lugh's pin until the next tag; the pin is now `LUGH_DANNAN_REF`, a tag
  or a commit). The certificate is made in-process rather than by the `openssl` command,
  and every request and wait has a deadline. `test/process/` and the ctest entries are gone;
  `ctest` runs `lugh_tests` alone. Seven tests where there were three scripts: 339 to 346,
  passing in the debug, ASan and TSan builds.
- Callback style, first piece: `lugh/core/completion.h`, the one place that keeps Dannan's
  promise for an operation's answer (posted to the caller's executor exactly once, the
  answer or the deadline's, never inline), with five tests, run twenty times under TSan
  with no report. `Executor` moved there from `core/task.h`. The design for the rest is in
  `TODO/ACTIVE.md`. 346 to 351.
- Callback style, the audit log: `open`, `record`, `entries` and `verify` take Dannan's
  shape. The async lock held across numbering and writing is now a queue on the log, one
  write in flight, each entry numbered only once the one before has settled, so the chain
  keeps no gaps and no forks; a caller past its deadline is told the entry may yet be
  recorded, and it keeps its turn. `entries` answers `failed` on a store failure or the
  deadline rather than a short page. The frozen store is reached through
  `lugh/store/store_calls.h`; the layers not yet converted reach the log through the
  temporary bridge `lugh/core/awaited.h`; the tests through `wait_for` and
  `lugh/test/fixtures/audit_calls.h`. A new test has 100 callers on four threads record at
  once: one intact chain of 100, no TSan report in five runs. 351 to 352.
- Callback style, the directory: all twenty operations take Dannan's shape, each one
  `Completion` over steps that each start the next (names checked free, the record put,
  the change audited, memberships tidied in turn). A read answers `Outcome`, `failed` and
  never "absent" when the store fails or the deadline passes; a coroutine caller in
  transition gets the value through `awaited_value`, which throws for a read that could
  not happen (the router answers 500), and the dependents' `forget` (still coroutines) is
  run through `spawned`. The 77 calls from the routes, authn, the node and the tests were
  rewritten by rule, not by hand: the operation's answer type from a table, a deadline
  added, and `std::nullopt` where `expected` had been left to its default. A new test reads
  and writes through a store slower than the deadline: the read is `failed`, the write says
  it may yet be made. 352 to 353, in the debug, ASan and TSan builds.
- Callback style, the policies and the passwords. The step helpers (`answering`, `refusing`,
  `in_turn`, and `on_pool` for blocking work) are `lugh/core/steps.h`. Argon2id runs on the
  hashing pool through `on_pool`, the password held in a `shared_ptr` where a step needs it,
  since a `Secret` is not copied; `verify` and `has_password` answer `failed` rather than
  a false "no" when the store fails or the deadline passes. The directory's `Dependent`
  takes the callback shape; factors, not yet converted, answers it by running its
  coroutine through `spawned`. 353, in the debug, ASan and TSan builds.
- Callback style, the enrolment links: all seven operations. A token is a `Secret`, held in
  a `shared_ptr` between steps and moved out at the end. "No such link" stays an ordinary
  refusal (the callers act on it), so `peek`, `link` and `spend` keep their `Outcome` through
  the bridge; only a store failure or a passed deadline is `failed`. 353, in the debug, ASan
  and TSan builds.
- Callback style, the factors: all nine operations, TOTP and recovery codes, with the codes'
  Argon2id on the hashing pool. The temporary wrapper that let `forget` run as a coroutine
  is gone. A wrong code, a replay and a lost race stay `refused`; a failed store or a passed
  deadline is `failed`, never a wrong code. 353, in the debug, ASan and TSan builds.
- Callback style, genesis: one chain of steps (no one there yet, root, administrators, the
  membership, the password, the first sign-in, the audit entry), each holding copies of
  what it needs, so the `Genesis` built for the call may go at once. 353.
- Callback style, the authenticator: every sign-in step, enrolment, removing a factor and
  the reset. The rules are as they were (back-off before any hashing; the same work for a
  known and an unknown name; the link spent only after the password is accepted; every
  refusal audited), the steps now one chain each. One change of behaviour: a read that
  could not happen part way through a sign-in used to throw out of the coroutine; it is now
  answered `Step::Kind::failed`, the kind that was always meant for it. Every authn
  component and the directory and audit log are now callback style; the routes, router
  and node still reach them through the bridge. 353, in the debug, ASan and TSan builds.
- Callback style, the router and every route. A handler is a plain function, run on the
  router's executor with that executor in its context; a request is in flight until it is
  answered, once, and one that throws while starting is answered 500 as before. The routes
  call the directory, authn and the audit log directly, one chain each, with a deadline
  each (`kRouteDeadline`), and answer a failed read as a 500 rather than by throwing. The
  500 now says "the request could not be completed", not "nothing was changed": past a
  deadline a change may yet land. The API fuzz target's handler follows (syntax-checked
  with the library's flags; no libFuzzer here to build it). 353, in the debug, ASan and TSan
  builds.
- The callback change is done above the frozen layers. The node's start-up stays a
  coroutine sequence: it runs the frozen keyring, store and files in turn, and converting it
  now would only trade one bridge for another; it and the bridge go with them.

## 2026-10-18: P5, the management API (not committed)

- **`/api/v1`** (`src/api/`, [docs/api.md](../docs/api.md)): users (list, find by name or address, create, read, change, disable, remove), their groups and factors, removing a factor, resetting them all, enrolment links; groups and their members; the global and per-group assurance levels; the audit log a page at a time, and a walk of its whole chain.
- **Scoped permissions**: `lugh:directory.read`, `lugh:directory.write`, `lugh:credentials.write`, `lugh:policies.write`, `lugh:audit.read`. Every route declares its scope in the router, after an earlier private project's role-checked routes: `401` with `WWW-Authenticate` for no credential, `403` for a missing scope, and callers limited per caller once known and per address until then.
- **ETags**: a user or group carries its version as a strong ETag; `PATCH` and `DELETE` need `If-Match` (`428` without, `412` stale, `*` to skip). Policies and memberships are idempotent `PUT`s and `DELETE`s, with no version.
- **Errors**: one shape, a `Fault` mapped to one status each, and unknown or mistyped body fields refused, never ignored.
- **Genesis** (`authn/genesis`), replacing a bootstrap credential at the maintainer's word: there are no static credentials, tokens, keys or settings. `lugh init` on a cluster's first node makes `root`, in `administrators`, with a random 144-bit password shown once on standard error and kept only as its hash; it is the one credential a cluster is born with. Root's first sign-in goes from that password to enrolment, once (`EnrolmentLinks::first_sign_in_*`); then root signs in as anyone does. Genesis refuses a directory with anyone in it. A person no longer needs an email address (root has none).
- **Async all the way down** (the maintainer: "it should all be async"; a first pass that put blocking work on a pool behind the routes was not enough). Every operation that waits is a C++20 coroutine on Boost.Asio (`Task<T>`, `core/task.h`): the `Store` interface and `SealedStore`, the `Files` and `Console` ports, the keyring manager, the audit log, the directory, passwords, factors, policies, enrolment links, genesis, the authenticator and every route handler. `SystemFiles` and `SystemConsole` run their system calls on a `blocking` pool, and Argon2id runs on a `hashing` pool of two threads, both through `offload()`; the caller is suspended and holds no thread. The store holds each table's writes in order with an `AsyncMutex` (`core/async_mutex.h`) across the synced append, and its state with a `std::mutex` only for moments; readers never wait on the disk, and a write is invisible until it is durable. The router spawns each handler as a coroutine, with at most 256 in flight (`503 busy` past that), and answers a handler that throws `500`, once. Startup and `lugh init` are coroutines on the io_context. The `WorkPool` lifted earlier in P5 is gone. Sign-in steps take the `SignIn` by value and hand back the next, recovery codes travel as `Secret`, and a value written to the store is `SecureBytes`. Asio's `awaitable` is `[[nodiscard]]`, so a forgotten `co_await` is a compile error; it caught two in the tests.
- **Until P6 nothing opens the API**: no caller resolves, and every route answers 401. The routes are tested through a fixed-caller fake (`tests/fakes/fixed_callers.h`).
- **Tests**: 389 unit tests, among them a store whose append is held open (and which fails if the table's write lock is taken away), showing a read of that table and a write to another finish meanwhile, the held write invisible until it lands, and a second writer queued behind it without a thread; concurrent writers through a router on a real thread pool (64 creations at once; 32 racing for one name, one winning; 16 racing adds making one membership); the router spawning handlers rather than answering inline, refusing at its in-flight limit, and answering a throwing handler once; `offload` and `AsyncMutex` themselves; every route over the API rig, the router's scope, 401, 403 and per-caller limits, and genesis with root's first sign-in; the `init` ctest now checks genesis shows root's password once, on standard error only and nowhere on disk; a new `api` ctest runs the real binary after genesis and finds the API closed to every credential presented, root's password included. A new fuzz target over the route table, query, percent-encoding, `If-Match` and body checks (`fuzz/api_request_fuzz.cpp`), run here under ASan with a stand-in driver: 300,005 inputs, no crash. All green under `debug`, `release`, `asan` and `tsan`.

## 2026-10-18: P4, directory and authentication (not committed)

- **Directory** (`src/directory/`): users (person or service; enrolled; disabled), groups and memberships over the store, with names and addresses checked and folded to lower case and unique through the store's indexes, display names checked as printable UTF-8, and every write made against the version read, so the API's ETags have something to check. Removing a user removes their memberships and, through `Dependent`, their password and factors; the name is then free for someone new under a new ID.
- **Audit** (`src/audit/`): the `audit` table, one hash-chained record per entry, with `verify()` naming the first entry missing, altered or out of order. Every change the directory and authn make is recorded, with who made it and from where.
- **Passwords** (`authn/passwords`): Argon2id hashes in `credentials`, with their costs stored so a hash under old costs is made again at the next sign-in. At least 12 characters, at most 256 bytes, not the user's own name or address, and not on the local breached list (`authn.breached_passwords`, held as SHA-256 hashes, case folded). An unknown user costs the same hash as a known one.
- **Second factors** (`authn/factors`, `authn/totp`): TOTP (RFC 6238: SHA-1, six digits, 30 seconds, one step either way), confirmed by a code before it counts, with the last step stored so a code works once, even with two sign-ins racing; ten recovery codes of 80 bits, Argon2id-hashed, with a four-character selector so a guess costs one hash.
- **Policy** (`authn/policy`): `pwd`, `mfa`, `phr`, global and per group, the strictest winning, `mfa` by default (open question 9).
- **Enrolment** (`authn/enrolment_links`): one-time links in `grants`, stored as the SHA-256 of the token, 72 hours, spent by a conditional removal so they work once, and a new link ending the old.
- **Sign-in** (`authn/authenticator`): the password, then a TOTP or recovery code; or a link, a new password, and a TOTP factor enrolled, which ends with the recovery codes. Enrolment starts only from a link, never from a password alone. Refusals all look the same. Five wrong codes end a sign-in, a sign-in lasts 15 minutes, and failures back off per account and per address (`authn/backoff.h`), answered before any hashing. The last factor cannot be removed while policy needs one, and an administrator's reset means enrolling again from a new link.
- **Also**: `crypto/hmac` (HMAC-SHA-1 for TOTP, HMAC-SHA-256), `core/encoding.h` (hex, base32, base64url), `core/outcome.h` (results with a fault the API will map to a status), `field()` in `ByteWriter`/`ByteReader`. `main` opens the audit log and builds the directory and authn after the store; nothing reaches them over HTTP until P5 and P6.
- **Deferred**: `WorkPool` moves to P6, with the first route that hashes a password. Session revocation, re-authentication before a factor change, and telling the user about one need sessions (P6).
- **Tests**: 345 unit tests, among them the RFC vectors for HMAC (2202, 4231), HOTP and TOTP (4226, 6238) and base32/base64url (4648), and the whole sign-in run through over a MemoryStore with a ManualClock. Mutating the replay check, enrolment from a password, link expiry, the last-factor rule, the breached list or the audit chain each fails tests. A new fuzz target over every record parser and the text a person types (`fuzz/records_fuzz.cpp`), run here under ASan with a stand-in driver: 400,010 inputs, no crash. All green under `debug`, `release`, `asan` and `tsan`.

## 2026-10-18: P3, the store on one node (not committed)

- **Store** (`src/store/`): `Store`, the interface (get, find by a unique index, list, put and remove with an optional expected version, final removals with kept tombstones, per-record versions), `SealedStore` on disk, and `MemoryStore` in `tests/fakes/`. One log per table under `<state>/store/`, after Macha's sealed journal: a file header sealed under the table's data key, so a wrong keyring is refused before any frame is judged; one AES-256-GCM frame per change, bound to the table, the epoch and the previous frame's tag, so frames cannot move between tables or files, be reordered, dropped from the middle or replayed; every write synced before it is acknowledged, and cut back off the file if it fails part way.
- **Recovery**: a torn tail (nothing that looks like a frame after the break) is cut at open and logged; damage with frames after it stops the open, naming the file and the byte, after Macha's pack recovery but failing closed. A table whose failed write could not be cut back refuses writes until restart.
- **Compaction and keys**: a table more than half superseded past 1 MiB is rewritten whole under its current data key and renamed over the old, after Macha's pack compaction. `rotate()` makes a new data key epoch, saves the keyring before anything is sealed under it, and compacts. The first open of a table makes its data key.
- **Indexes**: declared per table, derived from the record value, unique, rebuilt at every open.
- **Not lifted from Macha**, and why: the rest of `LocalStore` and the ledger, which serve content-addressed objects placed by a DHT (`code-style.md`, "From Macha").
- **Ports**: `Files` gained `append`, `truncate` and `remove`. `crypto::sha256`, and 16- and 64-bit fields in `ByteReader`/`ByteWriter`.
- **Service**: `main` opens the store's 14 tables after the keyring and before it listens.
- **Tests**: 247 unit tests, among them a contract suite run against `SealedStore` and `MemoryStore` alike, every truncation of a log, damage, reordering, replay, a log moved to another table, another keyring, a failed write, a failed cut-back, compaction (and a failed one), rotation (and one whose keyring cannot be saved), and a torn tail on a real disk. The table log has a fuzz target (`fuzz/store_log_fuzz.cpp`), run here under ASan with a stand-in driver. All green under `debug`, `release`, `asan` and `tsan`.

## 2026-10-18: P2, crypto and keys (not committed)

- **Crypto** (`src/crypto/`, one thin layer over OpenSSL 3): AES-256-GCM seal and open with associated data and a random nonce from the `Random` port; HKDF-SHA256; Argon2id (OpenSSL 3.2+) with RFC 9106's second recommendation as the default and bounds on stored costs; ES256 and Ed25519 signing keys with PKCS#8 export and import, raw public keys (the uncompressed P-256 point, for a JWK) with an on-curve check, and JOSE-form signatures; constant-time comparison. Each is tested against its published vectors: the GCM specification's AES-256 cases, RFC 5869, RFC 9106, RFC 8032 and RFC 6979.
- **Memory**: `SecureBytes` and `Secret` hold their bytes in `core/secure_memory`, pages of their own that are locked into memory, kept out of core dumps on Linux and wiped when freed. Not OpenSSL's secure heap, because OpenSSL's Argon2id then takes its whole 64 MiB from that heap and fails; found by the init test. `Random` gained `fill`, so a key is made where it lives.
- **Keys** (`src/keys/`): the keyring file (`<state>/keyring`): a header saying where the master key comes from, then the data keys sealed whole under a KEK derived from the master key by HKDF, salted with the keyring's random id, with the header as associated data. Data keys per name and epoch, rotation, adding a key made elsewhere (for P8's join), and re-keying under a new master key. Written atomically (temporary, fsync, rename or link, directory fsync) and never replaced by init. The format's two parsers have a fuzz target (`fuzz/keyring_fuzz.cpp`), which also checks every parse writes back to the same bytes.
- **Master key**: from the systemd credential `lugh-master-key` in `$CREDENTIALS_DIRECTORY`, or from a passphrase of 16 characters or more typed at start and stretched by Argon2id. `lugh init` writes a new key to standard output for `systemd-creds encrypt`, refusing a terminal, and saves the keyring only once the key has gone; `lugh init --passphrase` asks twice. The service opens the keyring before it listens, and will not start without it.
- **Ports**: `system::Files` (`SystemFiles`, `MemoryFiles`) and `system::Console` (`SystemConsole`, `ScriptedConsole`). The IoC check now also refuses POSIX file calls, terminal calls and the process's memory outside the adapters.
- **Config and CLI**: `state.directory` (`LUGH_STATE_DIRECTORY`, `--state-directory`), the `init` command and `--passphrase`. `init` needs no TLS pair.
- **Deploy**: the unit passes `--state-directory /var/lib/lugh`, loads `LoadCredentialEncrypted=lugh-master-key:/etc/credstore.encrypted/lugh-master-key`, and sets `LimitMEMLOCK=16M`. `host-setup.sh` makes `/var/lib/lugh` (0700, lugh) and `/etc/credstore.encrypted` (0700), and warns while the credential is missing. `scripts/dev-init.sh` makes a development keyring and credential under `config/dev/`.
- **Tests**: 185 unit tests; a new `init` ctest that runs the real binary through init and start with a credential, with a passphrase, with each wrong, and with a terminal on standard output; the shutdown test now runs init first. All green under `debug`, `release`, `asan` and `tsan`.
- **Docs**: `architecture.md` (encryption at rest as built), `code-style.md` (key material, OpenSSL's secure heap, the new ports, the IoC rules, the test vectors), `README.md` (running with a keyring, and `lugh init` on a node).

## 2026-10-18: P1, skeleton (committed as `700092b`)

- **Build**: CMake 3.23+ with the presets `debug`, `release`, `asan`, `tsan` and `fuzz`; `lugh_core` (static), `lugh` and `lugh_tests`; `-Wall -Wextra -Wpedantic -Werror` and Clang's thread-safety errors on by default; hardening on by default (`_FORTIFY_SOURCE=3` outside Debug and sanitizers, `_GLIBCXX_ASSERTIONS`, libc++ fast hardening, `-fstack-protector-strong`, `-fstack-clash-protection` where it exists, CET or PAC/BTI by architecture, PIE, and `relro`/`now`/`noexecstack` on Linux), each flag probed under `-Werror` first because Apple's clang accepts some and then warns they did nothing. Boost 1.87+, OpenSSL 3, yaml-cpp, GoogleTest, Python 3.
- **Service**: Beast over TLS 1.3 and nothing older, with no plaintext listener and the TLS pair required by the config loader; a handshake timeout; the security headers (HSTS, nosniff, CSP, Referrer-Policy) set on every response after the middleware; `Server: Lugh` and no version anywhere a stranger can read it. The router with open routes, path parameters, 404/405 and per-address rate limits; `/health` and `/ready` saying ok and nothing else. `ClientAddress` trusts no proxy unless `proxy.trusted_networks` names it. Layered config (file, `secrets.yaml`, `LUGH_*`, CLI) with unknown keys warned and bad values refused naming their source. `Secret` (`core/secret.h`): a type that converts to nothing, so a secret cannot reach a log line, with wiping and constant-time comparison. Ports `Clock`, `Random`, `Environment` with system adapters. Core dumps refused by `main`.
- **Tests**: 89 unit tests; the shutdown test (makes its own certificate, speaks TLS, SIGTERM and SIGINT exit 0 within 5 s); the IoC check. All green under `debug`, `asan` and `tsan`. HTTP tests run the real server on port 0 over TLS with an in-process self-signed certificate (`tests/helpers/test_certificate.h`), and prove TLS 1.3 is negotiated, TLS 1.2 and plaintext are refused, and the headers are present. End to end: `scripts/dev-cert.sh` then `./build/lugh --config config/config.yaml`; `curl -sk` sees `{"status":"ok"}`, `--tls-max 1.2` fails the handshake, `http://` gets nothing.
- **Fuzz**: `fuzz/cli_fuzz.cpp` and the `fuzz` preset with a short ctest run per target. Not built here (Apple's clang has no libFuzzer).
- **Deploy**: `deploy/lugh.service` (user `lugh`, `CAP_NET_BIND_SERVICE` only, `StateDirectory=lugh`, `LimitCORE=0`, an earlier private project's sandbox) and `deploy/host-setup.sh` (user, config and TLS directory permissions). `cmake --install` installs binary, config, docs and unit, runs host setup and restarts.
- **Docs**: `docs/code-style.md` (the rules, the Secrets section, IoC, errors, logging, tests, build, and the lifted-from tables: a private project by the same author for nearly all of it, AthenaSIP's `tls_context` for TLS), `README.md`, `.gitignore` (build trees, `config/dev/`, `*.pem`, `*.cred`, `secrets.yaml`, `CLAUDE.local.md`).

## 2026-10-18: P0, initial architecture (not committed)

- **Docs**: `docs/architecture.md` sets out the design as understood: the OAuth 2/OIDC, management API, LDAP and C++ library surfaces; the store built on Macha's sealed journal, packs and replication; the T.O.M.S styling for the dashboard; an earlier private project's conventions; the security model; and the open questions.
- **TODO**: `ACTIVE.md` and `COMPLETE.md` created, with the phase plan P1 to P12.
