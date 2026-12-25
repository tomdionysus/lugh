# Changelog

What each release added, changed and fixed, and what a project of the stack can now take from Lugh in place of its own
code. Newest first. The tags are on `main`.

## Unreleased

### Changed: the directory is in Dagda

Users, groups, memberships, scope grants, policies, applications and consents moved out of Lugh's sealed store into the Dagda space `lugh/scope` (`docs/architecture.md`, "The
directory"). **An existing directory is not carried over**: there is no import, and a node starts from a new `lugh-node init`. An
old store's files for them (`users`, `groups`, `memberships`, `counters`, `scope_grants`, `policies`, `apps`, `app_access`,
`consents`) are left where they are, unread.

- `GET /ready` answers `503` until the node knows whether it is behind the rest of its cluster. A node alone is ready by itself.
- A change to any of these through the API that is made but not yet seen to be held by most nodes answers `202`.
- Their `ETag`s are digests of the record and no longer count from 1. Compare them only for equality.
- An application's lists and a group's scopes are sets: they are answered sorted, not in the order given.
- An application whose record is not sound, after changes made apart on two nodes, serves nobody and says why in `fault`.
- A policy that cannot be read fails the request. It used to read as none set, which asked for less than an administrator had.
- `lugh-node init` is refused where `cluster.bootstrap` is set. `lugh-node recover` starts the node while it works, and changes
  nothing where it cannot catch up with the others.

### Changed: Dannan 0.15.0 and Dagda 0.9.0, and post-quantum TLS first

Lugh is on Dannan 0.15.0 and Dagda 0.9.0, which need OpenSSL 3.5. Every node of a cluster stops and starts again together
(Dannan's wire version 3), and there is no way back: read Dannan's `docs/upgrading.md`, "To 0.15.0", before the outage.

- **With the node stopped and the new packages installed**, on each node: `dannan-custody upgrade --state <cluster.state>`,
  given the credential or the passphrase the node already has (step 3 there), moves its key custody to version 2. A node
  whose custody is still version 1 does not start, and says to run this.
- **TLS** offers the hybrid key exchange X25519MLKEM768 and ML-DSA-65 first on every listener and outbound call, and a
  listener asks a client that has the hybrid for it even when the client first sent a key share for X25519 alone. What a
  browser, an LDAP client or another server still needs (X25519, P-256, ECDSA, Ed25519) comes after, each under a named
  Relaxation that logs one warning for every connection using it. An operator's ECDSA certificate therefore warns at each
  handshake until a certificate authority issues ML-DSA ones. `tls.relaxations.<name>.refuse` refuses one instead:
  `browser.certificate`, `browser.groups`, `mtls.certificate`, `mtls.groups`, `mtls.peer`, `ldap.certificate`, `ldap.groups`,
  `outbound.peer`, `outbound.groups` (`docs/architecture.md`, "In flight").
- **The keyring** is sealed again at the first start. The upgraded custody derives its key another way (HKDF-SHA384), so a
  keyring 0.8 sealed is opened once more under the earlier key, sealed under the new one and saved, with one line in the log;
  its data keys do not change. A start that cannot save it fails. The earlier derivation leaves with the release that moves
  to Dannan 0.16.0, so every install starts once on this release before going past it.
- **TOTP** is under a Relaxation too, `totp.sha1`, since authenticator apps make its codes with HMAC-SHA1: each right code
  logs one warning. `tls.relaxations.totp.sha1.refuse` turns codes off, at sign-in and at enrolment alike; read who has a
  passkey first.
- **The store's key** stays on the cluster key's earlier derivation (HKDF-SHA256), so `<state>/dagda` written by 0.8 stays
  readable; the node warns once at start. It moves when the store can re-seal.
- **`lugh_client`**: `HttpsClient` and `RelyingParty` no longer reach for a clock, the environment or TLS defaults of their
  own. `HttpsClient(io, time, environment, tuning, ca_path, certificate)`, `RelyingParty(io, settings, time, wall, verifiers, environment)`
  with the tuning in `Settings::tls`. What draws a random value is handed Dannan's `crypto::Entropy` for it:
  `OAuthClient(..., wall, entropy)`, `TokenSource::make(..., wall, entropy, verifiers)`, `ApiClient(..., wall, entropy, dpop_key)`,
  `dpop_proof(entropy, key, ...)`. A program built on the library passes its root's (`docs/client.md`, "HTTPS" and "The
  flows"), and is rebuilt.
  What checks a signature is handed `client::Verifiers`, Dannan's `Verifier` for ES256, Ed25519 and ML-DSA-65:
  `Verifier(issuers, wall, verifiers)`. `client::SigningKey` replaces `dannan::identity::SigningKey`, made over a Dannan `Signer`:
  `SigningKey::generate(signer)`, `SigningKey::from_pkcs8(signer, der)`.
- The packages need `libdannan0.15` and `libdagda0.9`, and `lugh` now depends on `dannan-tools`, so `dannan-custody` is there
  when the upgrade asks for it. The steps for a packaged node are in `docs/packaging.md`, "Upgrading from 0.8 to 0.9.0".

### Changed: tokens are signed with ML-DSA-65

- Access, ID and logout tokens for an application registered from now on are signed with ML-DSA-65. **What reads them must
  be able to check it**: a relying party or service built on `lugh_client` 0.8 cannot, and refuses them, so rebuild it on
  0.9.0 or register it with `token_signing_alg` `ES256`.
- An application registered before the upgrade stays on ES256 until an administrator changes `token_signing_alg`, in the
  API or on the dashboard's Applications page.
- An access token for several `api`s is ES256 if any one of them is, and so is one for an `api` since removed.
- ES256 is the Relaxation `tokens.es256`: one warning for each token signed with it. `tls.relaxations.tokens.es256.refuse`
  refuses it, and an application on ES256 then gets no tokens.
- The metadata lists `ML-DSA-65` and `ES256` in `id_token_signing_alg_values_supported`, or `ML-DSA-65` alone where ES256 is
  refused.
- The installed configuration names `totp.sha1` and `tokens.es256` among the Relaxations.

### Added: ML-DSA-65 keys, assertions and DPoP proofs (RFC 9964)

- Lugh makes and publishes an ML-DSA-65 signing key beside the ES256 and EdDSA ones, and `POST /api/v1/keys/rotate` takes
  `ML-DSA-65`. An upgraded directory makes it at its first start on this release.
- A client may sign its assertions and DPoP proofs with ML-DSA-65, and register such a key (`kty` `AKP`) in `jwks`.
- **There is no way back**: an earlier Lugh does not read the stored key, and does not start on that store.
- `lugh_client`: `SigningAlgorithm::ml_dsa_65`, and `Signers` and `Verifiers` hold a third reference, so a program names
  `EvpVerifier(ml_dsa_65)` too. A relying party built on 0.8 skips the new key in the JWKS and goes on working.
- A request's line and headers may be 32 KiB (8 KiB before) and a form 34 KiB (8 KiB before), since a token and a proof signed
  with ML-DSA-65 are over 12 KiB. A proxy in front must pass that much. nginx's default takes no
  single header over 8 KiB, which such a proof is: give it `large_client_header_buffers 4 16k;`.

### Fixed: a POSIX number range ends at 4294967294

`ldap.posix.uid_range` and `gid_range` took 4294967295 as their last number. That number stands for "no user" on every POSIX
system, and past it the count would have begun again. A configuration that names it is refused at the start.

### Fixed: the dashboard's tables open from the keyboard

- A row in Users, Groups or Applications could be opened only with a mouse. It takes the focus now, and Enter opens it.

### Changed: the dashboard is on `tir-admin-ui`, and builds as the Tir Admin console's plugin

- The dashboard's library is `tir-admin-ui` 0.1.5, the stack's own, in place of `@lugh/admin-ui`, which stays in `lugh/ui`
  until Ilmarinen's admin has moved. React Router's framework build is gone: the page is plain Vite, with one table of
  routes, and has no inline script.
- The same build writes the console's plugin, one module with its manifest. The node does not serve the manifest or
  answer the console's origin yet, so the console cannot load it.
- Below `phr`, a refused change shows the passkey step-up above the screen instead of leaving at once, so what was typed
  is kept.

## 0.8.1: no writing scope reaches past itself, and no token past its audience (2026-12-11)

A security release, on the same Dannan 0.14.1, Dagda 0.8.2 and Lir 0.2.1 as 0.8.0; the packages are built with Dannan 0.14.2 and
need `libdannan0.14` 0.14.2 or later. It mends two faults, both named below. Upgrade every node, then go through the list under
"After the upgrade".

### Fixed: a writing scope could be turned into an administrator's

Lugh 0.2.0 to 0.8.0 checked that a caller held a route's scope, and not what the target of the change held. (0.1.0 answered every
caller `401`.) So:

- `lugh:directory.write` was enough to join any group, over the API or LDAP, and hold what it grants.
- `lugh:credentials.write` was enough to reset an administrator's factors and take an enrolment link for them, or
  to make an app password of theirs.
- `lugh:apps.write` was enough to register or change an application that holds any scope, or that asks for an administrator's.

A directory where only administrators hold these three scopes was not exposed by it.

Now a change to a group, an account, its credentials or an application needs every scope the target holds, over the API and LDAP
alike: `403 forbidden` (`insufficientAccessRights`) otherwise, audited as `privilege.refused`. `lugh:policies.write`, which can
grant any scope, is documented as equal to administrator. A change that would leave no administrator is `409 refused`. `docs/api.md`,
"Nobody reaches past what they hold", has the rule.

### After the upgrade: what to review

If anybody but administrators has held one of those three scopes, look at:

- who is in each group that grants a `lugh:` scope, and whether they should be;
- each application whose `scopes` or `client_scopes` hold a `lugh:` scope: who made it, and its redirect URIs;
- each app password with a `lugh:` scope other than `lugh:directory.read`;
- the audit log, for members added, factors reset, enrolment links, app passwords and applications made by those callers.

### Fixed: a token meant for another service opened a person's own routes

From 0.2.0 to 0.8.0, any access token of a person's with `lugh` among its audiences opened `/api/v1/me`, whatever its scopes and
however they had signed in: an application holding one could read who they are, list and end their sessions, and make or revoke
their app passwords, up to the token's own scopes. And a person's token administered without the passkey sign-in a session needs.

- A person's token administers only from a `phr` sign-in, as a session already did. Below it the answer is `401` with the code
  `phr_required` and RFC 9470's challenge, so an application can send the person to step up. A factor reset answered `403
  forbidden` before. Clients acting for themselves are not affected.
- Under `/api/v1/me` a person's token needs at least one `lugh:` scope, and a `phr` sign-in to end a session or to make or revoke
  an app password.

### Fixed: what a fast clock stored lived too long

- A session, a refresh token or an enrolment link whose stored time is more than 60 seconds ahead of the node's clock is refused,
  and such a session is ended. Made while a clock was fast, it outlived its lifetime by as much.
- `lugh::client` refuses an ID token issued more than a minute ahead of the relying party's clock, which must be kept
  synchronised: one more than a minute behind refuses every new ID token.
- The unit starts after `time-sync.target`. It waits for the clock only where `systemd-time-wait-sync` is enabled.

### Added: taking an account back from the host

`lugh-node recover <name>`, with the service stopped: the person's password, second factors, app passwords and sessions are
forgotten, and a new enrolment link is shown once. It is the way back when the last administrator cannot sign in, since the API no
longer lets that account be reset, nor lose its last second factor. `docs/packaging.md`, "Taking an account back".

### Added: a limit on open HTTPS connections

`https.most_connections`, 1024 by default and at most 4096, for the HTTPS and the mTLS listener each; there was none. The unit sets
`LimitNOFILE=20480`, above what every listener may hold together, so connections cannot take the descriptors the store and the
cluster's port need. A limit for each client address belongs to the proxy in front, since behind one they all share its address;
without such a proxy a single client can still take every place.

### What an application may need to change

- One that administers with a person's token handles `401 phr_required` by sending them to `/oauth2/authorize` with the
  `acr_values` of the challenge.
- One that uses `/api/v1/me` with a person's token asks for at least one `lugh:` scope.
- A service that manages groups, accounts or applications with its own token needs the scopes its targets hold, or
  `lugh:policies.write`.

## 0.8.0: the stack linked, on Dannan 0.14.1 and Dagda 0.8.2, and `lugh-dev` (2026-12-10)

The update release: the latest Dannan and Dagda Lugh can take, linked from their packages, with P8.1 (the node program
and Dagda's node inside `lugh-node`) and `lugh-dev` for the relying parties waiting on it. Nothing else goes in.

### Changed: the stack is linked, not copied in

Dannan 0.14.1, Dagda 0.8.2 and Lir 0.2.1 are found with `find_package` from their packages (`libdannan-dev`,
`libdagda-dev`, `liblir-dev`) or an install prefix, and Boost is the 1.92.0 Dannan's package names
(`dannan-boost1.92-dev`), no longer Debian's 1.83. `LUGH_SYSTEM_DEPENDENCIES` is gone: linking is the only normal build,
and the package fetches nothing. Sanitizer and fuzz builds still clone Dannan, Dagda and Lir from the sibling checkouts
at the same pins until those projects ship sanitized packages. CI installs the packages from the tomcully.com apt source
instead of checking out the siblings.

Repin: Dagda 0.7.1 to 0.8.2 (0.8.1 was never packaged). Nothing Lugh calls changed. 0.8.0 adds CONTROL owed copies and
`Control::copies`, which Lugh does not use. 0.8.1 makes Dagda always run the collector, over its own provider for the
register spaces open on the node, so an object no register names any more is freed; Lugh runs no collector of its own
and needs none. Status gains `dagda.gc.register_spaces`.

Repin: Lir 0.2.0 to 0.2.1. From its release notes nothing in Lugh changes: `lir::mqtt`'s API is 0.2.0's; 0.2.1 is
built on Dannan 0.14.1 and finds it by version, which is what lets Lugh link its package at all.

What the repin lets Lugh drop: Dannan 0.13.0's `supervise::add_program_settings` replaces the log and io-thread settings
`node_config_test`'s loader declared itself. Dagda 0.6.0's caught-up signal (`Heads::caught_up`, `watch_caught_up`)
is what the caught-up health check uses, at P8.3 with the first replicated space.

### Added: `lugh-dev` and `lugh-topics-dev`

`lugh_client` is installed and packaged, so a relying party links it instead of building Lugh's sources:
`find_package(lugh 0.8.0 CONFIG REQUIRED)` gives `lugh::client` (`lugh-dev`: the static library, its headers and the CMake
package), and `COMPONENTS topics` adds `lugh::client_topics` (`lugh-topics-dev`, depending on `liblir-dev`), so a relying
party that is no broker links no MQTT. A consumer is held to Lugh's minor release. What Kvasir, Louhi and Lir's Lugh
plugin can now take: the installed package in place of fetching Lugh.

### Changed (breaking): the settings take the node program's names (P8.1)

`lugh-node` becomes a Dannan node on Dannan's node-program helper, which names every program's listeners, threads and
state alike. The old names are gone, not aliased (the maintainer, 2026-11-24). The flag and the variable are made from
the whole dotted key, as before (`https.listen.port`: `--https-listen-port`, `LUGH_HTTPS_LISTEN_PORT`).

| Was | Now |
|---|---|
| `server.address`, `server.port` | `https.listen.address`, `https.listen.port` |
| `server.threads` | `node.io_threads` |
| `tls.certificate`, `tls.key` | `https.tls.certificate`, `https.tls.key` |
| `state.directory` | `cluster.state` |
| `oauth.mtls_port` | `mtls.listen.port` |
| `tls.client_ca` | `mtls.tls.ca` |
| `ldap.port` | `ldap.listen.port` |
| `ldap.starttls_port` | `ldap.starttls.listen.port` |

The mTLS and LDAP listeners still listen on the https address with the https pair. `https.tls.ca` is refused: the https
listener never asks for a client certificate. The installed `config.yaml` (`deploy/config.yaml.in`) uses the new names;
a node's own configuration needs the same edit before the upgrade.

### Changed: the node carries Dagda's node, and custody before it starts (P8.1)

- The keyring is opened before the Dannan node is built, and the node opens the same key custody, from the source the
  keyring was opened under, unless `cluster.custody.*` names one: a passphrase is typed once. A keyring that cannot be
  opened stops the start with exit 1.
- A cluster named by `cluster.bootstrap` needs `cluster.key` too, since Lugh's store key is derived from it. A cluster
  of one still makes its own.
- Dagda's node runs inside `lugh-node`, heads only, in Lugh's own domain (`lugh/domain/v1`), its state under
  `<cluster.state>/dagda`, sealed under a key derived from the cluster key (`lugh/storage/v1`). Nothing is stored in it
  until P8.2.
- The node advertises `lugh` once it serves.
- The package builds against `libdagda-dev` always, not only for its tests.

### Added: `LLMS.yaml`

- `LLMS.yaml` at the repository's root describes the project for people, AI agents and other software: its interfaces,
  standards, packages and documents. It is not installed.

### Added: Aonbharr's path scopes

- Aonbharr's path scopes, `aonbharr:read|put|delete|purge:<tenant>/<prefix>`, in `lugh_client` beside Lir's topic
  scopes (`client/scopes.h`): `encode_path`, `decode_path` and `PathGrants`, whose `may()` compares the prefix byte for
  byte with Aonbharr's normal-form path at segment boundaries, never decoding it (`/a/b` grants `/a/b/c`, not `/a/bc`).
  Lugh grants an `aonbharr:` scope only in that grammar, to a registered Aonbharr api.

### Fixed

- An LDAP write naming members (a modify of `member`, or an add of a group) answered `noSuchObject` when a member's
  entry could not be read, as if the member were not there. It answers `unavailable` now, as every other write does
  when the store cannot answer. Found by the coverage tests.
- A password hash with costs past Lugh's ceiling (the one `read_password_hash` applies) was attempted, not refused.
  Dannan holds costs its caller chooses only to being well formed, so it went on to allocate what was asked: a
  terabyte for a crafted value. `hash_password` now refuses such costs before doing any work, so Lugh never writes a
  hash it would refuse to read. Found by the 0.8.0 gate's sanitizer legs.

## 0.7.0: onto Dannan 0.12.4 and Dagda 0.5.0 (2026-12-01)

A release for Louhi, promised when Dagda 0.5.0 was tagged: Louhi pins tags and moves onto Dannan 0.12 with Dagda
0.5.0. It holds `develop`'s work and not P8's: the settings keep their 0.6.0 names. Lugh's stored passwords and its
keyed limits are now Dannan's, and the dashboard's dependencies have their advisories fixed. Recut twice on 2026-12-01,
before anyone installed it: first with the production configuration, `offline_access` and the corrected documentation,
then with the two fixes below that the coverage tests found. The earlier cuts' tags are gone.

### Security

- `prompt=login` (OpenID Connect Core 3.1.2.1) now always asks the person to sign in again. A session signed in during
  the same second as the request used to count as signed in after it, so a request made straight after a sign-in got
  its code without the prompt.
- A session ended (signed out, ended by an administrator, or its user disabled or removed) while the store refused to
  remove its record ended at once, but a restart read the record back in and the session worked again until its
  lifetime ran out. Its record is now removed again at each refresh until it is gone, or until it could no longer be
  live.

- **RSA passkeys are refused** (the maintainer, 2026-11-30: RSA-2048 may have been broken).
  - Enrolment, on the sign-in pages and through `/api/v1/me/factors`, offers only ES256 and EdDSA. An RSA (RS256) credential is refused whatever its size.
  - A passkey enrolled with RSA before this release still reads, is listed, and can be removed, but signs no one in, even with a good signature. The refusal says "RSA passkeys are no longer accepted".
  - Its owner signs in another way (a password with TOTP, a recovery code, or another passkey) and enrols a new passkey. Someone whose only factor was an RSA passkey, with no recovery codes left, needs an administrator to reset their factors.
  - Lugh no longer calls Dannan's `verify_rs256`. Its tokens, client assertions and DPoP proofs were already ES256 and EdDSA only.
- **Nothing Lugh serves is RSA** (the maintainer, 2026-11-30). Dannan 0.12.3 does this, and Lugh adds no check of its own.
  - **Breaking for operators:** the node will not start with an RSA certificate. The node refuses to start if its certificate chain (`tls.certificate`) or its mTLS client CA bundle (`tls.client_ca`) has an RSA key or signature anywhere, naming the file. A renewed pair with RSA is refused at SIGHUP, and the old pair is kept. Use an ECDSA (P-256) or Ed25519 chain, from leaf to root.
  - On the mTLS listener, no client certificate with an RSA key, or under an RSA CA, is taken. The listener asks for ECDSA or EdDSA signatures, so a client that can sign only with RSA presents no certificate and is served as one without; a client that sends one anyway ends the handshake.
  - Outbound calls refuse a server with RSA anywhere in its verified chain, trust anchor included (Dannan 0.12.3's connector). This covers back-channel logout, so an application served with an RSA certificate no longer receives logout tokens until it moves to ECDSA or Ed25519. The exception for an external system that forces RSA is set per connection (Dannan 0.13.0's `allow_rsa`), and Lugh sets it on none.
- The dashboard's react-router, `@react-router/node` and `@react-router/dev` move from 7.13.2 to 7.18.7 together, and
  `@lugh/admin-ui`'s own test pin with them: 7.13.2 has three high-severity advisories, fixed after 7.14.1 (found by
  Ilmarinen, whose admin frontend copied Lugh's pin). `npm audit --omit=dev` now reports none. `@lugh/admin-ui`'s peer range
  stays `^7.13.0`; a consumer should move to 7.18.7 too.
- The tests' runner moves from Vitest 3.2 to 4.1.12: Vitest 3 had two critical advisories (`tinypool`, which Vitest 4 no
  longer uses) and two moderate (`@vitest/mocker`, fixed in 4.1.12), in the runner only, nothing shipped. Vitest 5 needs
  Node 22, and the build nodes and CI run Node 20. The browser provider is its own package in Vitest 4
  (`@vitest/browser-playwright`, `provider: playwright()`). `npm audit` now reports none at all; the package's 24 tests
  and the dashboard's 19 pass in Chromium as before.

### Changed

- **Breaking for applications: a refresh token needs `offline_access`** (OpenID Connect Core section 11). The code and
  device grants give one only when the request asked for `offline_access`, and the application must list it among its
  scopes; the `refresh_token` grant alone is no longer enough. An application that refreshes adds `offline_access` to its
  registered scopes and to its authorisation requests.
- **The package installs a production configuration** (`deploy/config.yaml.in`): port 443, the TLS pair in
  `/etc/lugh/tls`, the state in `/var/lib/lugh` and the installed dashboard, with `oauth.issuer` a placeholder that stops
  `lugh-node` and `lugh-node init`, naming the setting, until it is set. The unit passes only `--config`, so an edit to
  the configuration is what runs, and `init` needs no `--state-directory`. `config/config.yaml` is the development one
  and is no longer installed. An upgrade from a package that installed the development one offers the new conffile:
  take it and set the issuer.
- The OpenID metadata lists only ES256 in `id_token_signing_alg_values_supported`, which is what Lugh signs with. The
  EdDSA key is still kept and published in the JWKS.
- The documentation is corrected throughout against the code, and the README is organised around installing and first
  use.

Repin: Dannan 0.12.3 to 0.12.4, a patch with 0.12.3's ABI. Its one fix is a stream channel delivering out of order when
a gap's replay and a new message arrive together; Lugh uses no stream channel, so nothing in Lugh changes. The package
builds against `libdannan-dev (>= 0.12.4)`.

Repin: Dannan 0.12.2 to 0.12.3, a patch with 0.12.2's ABI (three functions added). It refuses RSA in TLS, which
the Security section above describes, and Dannan's `verify_rs256` now always answers false; Lugh calls it no longer.
The package builds against `libdannan-dev (>= 0.12.3)`.

Repin: Dannan 0.12.1 to 0.12.2 and Dagda 0.4.0 to 0.5.0, together, because Dagda 0.5.0 requires Dannan 0.12.2.
Dannan 0.12.2 is a patch with 0.12.1's ABI. Its transfer pool keeps a large returning buffer over small idle ones, and
Lugh doesn't use that pool. Dagda 0.5.0 serves contract versions 1 to 3. Lugh's tests run its cluster rig on Dagda, and
nothing in that rig changes. The register map, leases, majority commits and the heads-only node are for P8. The
package builds against `libdannan-dev (>= 0.12.2)`, and its tests against `libdagda-dev (>= 0.5.0, << 0.6)`.

Repin: Dannan 0.12.0 to 0.12.1, a patch with 0.12.0's ABI. From its release notes nothing in Lugh changes: a call's
watchdog counts from the call, inside a Dannan node's calls, which Lugh does not make yet; 0.12.1 is also the first
0.12 with arm64 packages, which the package build needs. The package builds against `libdannan-dev (>= 0.12.1)`.

Repin: Dannan 0.11.1 to 0.12.0, a new minor (libdannan0.12). From its release notes ("Adopting 0.12.0"), each its own
step after this one: Lugh's health pushed as checks on the node's readiness (the hashing backlog, the caught-up spaces),
and `lugh-node`'s main onto `supervise::run_node_program` (both P8.1, with the node itself); Lugh's rate limiter onto
Dannan's keyed limits (`listen::RateLimiter`); Lugh's password hashing onto Dannan's stored password (`identity::make_password`
and its PHC string), reading the hashes Lugh stored before. Not taken: the process runner (Lugh runs no processes).
The tests' stepped clocks now notify, so a wait on them arms no timer.

Repin: Dannan 0.11.0 to 0.11.1, and Dagda 0.3.2 to 0.4.0 for the tests. From their release notes nothing in Lugh
changes: Dannan 0.11.1 adds an ordered channel delivery (for Lir) and returns dropped payloads to a node's pool, inside a
Dannan node, which Lugh does not run yet; Dagda 0.4.0 is 0.3.3's repair fix on Dannan 0.11.1, its contract unchanged,
and it needs Dannan 0.11.1. The package builds against `libdannan-dev (>= 0.11.1)` and tests against Dagda 0.4's
`libdagda-dev`.

## 0.6.0: onto Dannan 0.11.0, and @lugh/admin-ui (2026-11-23)

A release for source dependants, as 0.3.0 to 0.5.0 were: Lir's plugin waits on it to move to Dannan 0.11.0, and Lir,
Louhi, Mimir and Kvasir take `@lugh/admin-ui` from it.

Repin: Dannan 0.10.2 to 0.11.0, a new minor (libdannan0.11). From its release notes ("Adopting 0.11.0"):
- Boost.JSON's compiled part is Dannan's, carried once in libdannan: `lugh/client/boost_json.cpp` is gone, so a process
  linking `lugh_client` and another project of the stack (Lir's plugin, Lir asked) carries it once.
- `Fault::cancelled` is handled where Lugh switches on a fault: undecided (`lugh::undecided`), the API answers
  `503 cancelled`, `lugh_client` reads it back, and LDAP answers it as unavailable. Lugh cancels nothing itself yet.
- The TSan build takes Dannan's suppressions (`DANNAN_TSAN_SUPPRESSIONS`), compiled into `lugh_tests`; Lugh's own copy
  of one of them is gone.
- Not taken: the node settings (`cluster.*`), the transfer buffers and the clock rules, which are P8's when `lugh-node`
  is a Dannan node; the stream carrier and `Outcome`'s evidence, which Lugh has no use for yet.

### Added

- `@lugh/admin-ui` (`lugh/ui`): the stack's admin UI shell, which Lir, Louhi, Mimir and Kvasir take for their own
  admin UIs, carved from Lugh's dashboard, which now consumes it (one npm workspace, `package.json` at the top). The
  T.O.M.S styles; `AdminShell`, `NavBar`, `Messages`, `Confirm`; `ApiClient` (a base path, the CSRF token, 401 and
  403 to the UI), `useApi`, `useLoad`, `useAct`; and what the four asked for: `DataTable` (sortable, filterable, paged
  by cursor with `useCursorPages` or by page), `DetailPanel` (copyable fields), `StatusPill` (colour from the
  service's map), `useEvents` (server-sent events, reopened after a back-off), and `SignIn` (by the service's password,
  by Lugh with the code flow and PKCE, or both; the code goes to the service's back end). Source, compiled by the
  consumer's Vite: depend on it by file path at a Lugh tag (`"@lugh/admin-ui": "file:<lugh>/lugh/ui"`), import
  `@lugh/admin-ui/styles/reset.css` and `admin.css` once at the root, and bring React 19 and React Router 7.
- The dashboard's and the package's tests run in Vitest's browser mode (Chromium), and in GitHub CI.

### Changed

- The dashboard's five Playwright tests on a real node became six component tests of the same story against Lugh's
  API in memory (the maintainer); the sign-in pages are still tested on the real node by the process tests.

Repin: lir::mqtt 0.1.0 to 0.2.0. From its release notes nothing in Lugh changes: the codec's API is 0.1.0's, its
UTF-8 check is now Dannan's (the same Dannan 0.10.2 Lugh pins), and its new `lir::client` is for the principal events
publisher, after P8.1. Its Debian package is now `liblir-mqtt0.2`. A Lugh fetched into a Lir build still takes that
build's `lir::mqtt` and fetches none of its own.

## 0.5.0: onto the rest of Dannan 0.10.x (2026-11-22)

A release for source dependants, as 0.3.0 and 0.4.0 were. Lugh's own copies of what Dannan 0.10.x carries are gone:
the callback vocabulary, the encodings, HMAC-SHA-1, random ids, address ranges, the sinks and durable directories, and
the fuzz targets run through Dannan's harness. Still on Dannan 0.10.2, Dagda 0.3.2 for the tests and lir::mqtt 0.1.0.

### Changed (breaking, for `lugh_client`)

- The callback vocabulary is the stack's, Dannan's `contract/completion.h`: `lugh::Fault`, `Outcome`, `Nothing`,
  `Completion`, `Done`, `Executor`, `Deadline` and `answer_now` are Dannan's own types now, not copies, so a dependant
  passes one where the other is asked. Code that names `lugh::` keeps compiling. A `switch` over `Fault` must handle
  two new kinds:
  - `unavailable`: a server or a part of the directory could not be reached. `lugh_client` answers it where it said
    `failed` for a connection that failed, an issuer whose discovery could not be fetched, and an API or revocation
    endpoint that answered 503.
  - `timed_out`: no answer within the deadline; a write may yet land. Lugh's own deadlines answer it where they said
    `failed`.
- `invalid` now also names a reply `lugh_client` could not read: an answer that is not JSON, or lacks what it must
  carry (a token endpoint's `access_token`, an introspection's `active`, a device or pushed request's fields), where it
  said `failed`; and a request the HTTPS client will not send (not an https URL, a method it does not send).
- `lugh::undecided(fault)` says whether a request was left undecided (failed, unavailable or timed out), never refused.
- The API answers `503 unavailable` and `503 timed_out` for the two (`docs/api.md`); `500 failed` keeps the store, the
  keys and the randomness.

### Changed

- Lugh's encodings (hex, base32, base64, base64url, the UTF-8 checks) are Dannan's `encoding/base.h`, which was taken
  from Lugh's; the spellings each accepts are unchanged. A refresh token's secret part decodes straight into secure
  memory.
- TOTP computes with Dannan's `identity::hmac_sha1`; Lugh's own HMAC-SHA-1 is gone. The codes are the same (RFC 4226
  and RFC 6238's vectors).
- A user's or group's id is Dannan's `identity::RandomId`, spelled as before: thirty-two lower-case hex digits. Client
  ids, key ids and token ids keep their own spellings, which relying parties see.
- Address ranges (`proxy.trusted_networks`, an app password's networks) are Dannan's `listen::Prefix`; Lugh's `Cidr` is
  gone. What is accepted is unchanged: host bits set past the length were refused before and still are
  (`10.0.0.1/8` stops the start, naming the setting). New: an IPv4-mapped range (`::ffff:10.0.0.0/104`) is read as
  the IPv4 one it means.
- `lugh-node` logs through Dannan's `status::SwappableSink`: stderr until the configuration is read, then the
  configured sink, under one logger. The tests capture with Dannan's `test::RecordingSink`; Lugh's copy is gone.
- The 13 fuzz targets are registered with Dannan's harness (`dannan::testing`) and `lugh_tests` runs each through
  `dannan::fuzz::smoke` (its seeds, thousands of mutations, random inputs), so every gate and CI exercises them, not
  only a campaign. A finding is a throw that names it, not `std::abort()`. The keyring, store log, envelope and record
  targets have seeds now, made by the formats' own writers.

### Fixed

- A state directory the node makes (`lugh-node init`, a keyring's directory) is synced into its parent, by Dannan's
  `identity::durable_create_directories`: before, a power cut just after `init` could lose the directory with the
  keyring in it. A directory synced after a removal is Dannan's `durable_sync_directory`.

## 0.4.0: the stack's config names (2026-11-22)

A release for source dependants, as 0.3.0 was: its Debian package follows Dagda's release on Dannan 0.10.x in the apt
repository.

Repin, with this release's gate: Dannan 0.10.0 to 0.10.2, two patches with 0.10.0's ABI. From their release notes
nothing in Lugh changes:
- 0.10.1's fixes are to a node with a schedule, which Lugh does not run yet (P8), and to `tools/ci.sh install-debs`,
  which Lugh does not use; `MemoryStore::each_held` is P8's to take.
- 0.10.2's fix, a worker's mark cleared however a request's run ends, is inside Dannan's scheduler, which Lugh does not
  drive yet. `SteppedTime(poll)` is for a fixture that wrapped `SteppedTime` to coarsen its waits; Lugh's tests use it
  unwrapped, at its default, and keep it unless TSan shows a stall.

lir::mqtt moves from the commit d36356d to its first release, 0.1.0. The codec is the same; Lir's release adds its
installed CMake package, fuzz targets and Debian packages, none of which Lugh's fetched build uses. Dagda stays at 0.3.2
for the tests: 0.3.3 bounds repair's memory, which Lugh's tests do not exercise.

### Changed (breaking)

- Four flags and environment variables take the stack's config names (Dannan's `docs/config.md`: the flag and the
  variable are made from the whole dotted key). The old names are gone, not aliased:

  | Setting | Was | Now |
  |---|---|---|
  | `server.address` | `--address`, `LUGH_ADDRESS` | `--server-address`, `LUGH_SERVER_ADDRESS` |
  | `server.port` | `--port`, `LUGH_PORT` | `--server-port`, `LUGH_SERVER_PORT` |
  | `oauth.issuer` | `--issuer`, `LUGH_ISSUER` | `--oauth-issuer`, `LUGH_OAUTH_ISSUER` |
  | `oauth.mtls_port` | `--mtls-port`, `LUGH_MTLS_PORT` | `--oauth-mtls-port`, `LUGH_OAUTH_MTLS_PORT` |

  The YAML keys do not change. The packaged unit passes `--server-port 443`; a unit or script of your own that passes
  an old flag must be changed, or the node refuses to start, naming the flag.

### Tests

- Five `TokenSource` cases moved here from Louhi, which now uses `TokenSource` in place of its own service token: never
  fetched again sooner than `kLeastRefresh`, failed discovery retried on the back-off, no scopes sends no `scope`, a
  pending refresh asks nothing after `stop()`, and a source let go is not kept alive by its timer. A relying party that
  kept such tests of its own can drop them.

## 0.3.0: onto Dannan 0.10.0 (2026-11-20)

A release for source dependants, who fetch Lugh with FetchContent. Its Debian package is built and published once
Dagda 0.4.0, on Dannan 0.10.0, is in the apt repository: until then, a package build would test against Dagda 0.3.2's
packages, which are built on Dannan 0.9.2.

Repin: Dannan 0.9.2 to 0.10.0. From its release notes, Lugh takes `RetryPolicy::unbounded` now and moves onto the rest
in order (below). Dagda stays at 0.3.2 for the tests and lir::mqtt at d36356d; neither changed anything in Lugh.

### Changed

- Built against Dannan 0.10.0. It is a new minor, so the ABI changes: a dependant passing its own Dannan to lugh_client
  moves to 0.10.0 with it. Dagda 0.3.2 serves the tests: its request for Dannan 0.9.2 is met by the fetched 0.10.0, and
  its code compiles unchanged. The package will depend on `libdannan0.10`.
- A sanitizer build passes its sanitizer to Dannan as `DANNAN_SANITIZE`.
- `TokenSource` retries with Dannan's `RetryPolicy::unbounded`, the policy it wrote by hand before; it behaves as before.
- From Dannan's release notes, Lugh moves next onto Dannan's callback vocabulary, encodings, SHA-1, `RandomId`,
  `Prefix` and `RecordingSink`, each in its own step (`TODO/ACTIVE.md`). The first changes lugh_client's public types.
- Coming in 0.4.0: four flags and variables take the stack's config names (Dannan's `docs/config.md`): `--address`,
  `--port`, `--issuer` and `--mtls-port` become `--server-address`, `--server-port`, `--oauth-issuer` and
  `--oauth-mtls-port`, and `LUGH_ADDRESS` and the rest likewise.

### Fixed

- CodeQL failed from 0.2.0 on: its workflow did not check out Lir beside Dannan and Dagda.

## 0.2.0: packaged, and lugh_client for relying parties (2026-11-20)

Built against Dannan 0.9.2, Dagda 0.3.2 (the tests only) and lir::mqtt at d36356d (the tests and `lugh::client_topics`
only).

### For relying parties: what to use in place of your own code

`lugh_client` (`lugh::client`), fetched with `LUGH_BUILD_NODE=OFF`, passing your own Dannan. It fetches nothing else
([docs/client.md](docs/client.md)).

- **`RelyingParty`** (`lugh/client/relying_party.h`). It verifies Lugh's access tokens offline for one audience, against
  each trusted issuer's keys, which it fetches ahead of time. Use `verify_header(Authorization)`, or `verify(token)` with
  `status()` per issuer. Construct it with an `io_context`, which makes its own HTTPS client, or with your own `Https`.
- **`TokenSource`** (`relying_party.h`). A service's client-credentials token: fetched at start, refreshed at two thirds
  of its life, failing over across issuers, with a back-off that never parks. `current()` and `status()`.
- **`bearer_token(authorization)`**. The token from an `Authorization: Bearer` header: the scheme in any case,
  b64token characters only, at most 16 KiB.
- **`discover(https, issuer, ...)`**. An issuer's OpenID metadata, refused when it names another issuer.
- **`testing::FakeHttps`** (`lugh/client/testing.h`). A thread-safe `Https` for tests:
  - canned answers per URL, queued ones, and `forget_answers`;
  - a request held until the test lets it go (`hold`, `let_go`, `release`);
  - what was sent, read back (`sent`, `sent_to`, `header`).
- **`TopicGrants`** (`lugh/client/scopes.h`). Lir's topic scopes (`lir:pub`, `lir:sub`, `lir:retain`) parsed from a
  token's scopes, with `{sub}` replaced by the token's subject; it says why it refused each scope it refused.
- **`lugh::client_topics`** (`lugh/client/topics.h`): `may_publish` and `may_subscribe` against those grants, on Lir's
  MQTT codec, for a broker. Built only where `lir::mqtt` exists.

### Added

- **OAuth 2 and OpenID Connect** (P6, [docs/oauth.md](docs/oauth.md)). Registered applications sign people in with:
  - the authorization code flow with PKCE, client credentials, refresh tokens rotated with reuse detection, and the
    device grant;
  - PAR, DPoP, and mTLS client authentication with certificate-bound tokens;
  - introspection, revocation, discovery and JWKS;
  - ID tokens, userinfo, `acr` and `amr`, step-up, consent for third parties;
  - RP-initiated and back-channel logout;
  - opaque access tokens, and app passwords.
- **LDAP** (P9, [docs/ldap.md](docs/ldap.md)): LDAPS and StartTLS, bind, search with paging, compare, the writes mapped
  onto Lugh's fields, the password modify operation, POSIX numbers, and optional anonymous bind.
- **The dashboard** (P7): React, same-origin, served by the node. Users, groups, policies, applications, keys and the
  audit log, and everyone's own factors, sessions and app passwords; administering needs a passkey sign-in.
- **WebAuthn** (P11): passkeys and security keys (ES256, EdDSA, RS256), a passkey signing in alone, and the
  phishing-resistant level `phr`.
- **A person's own factors**: adding and removing factors behind a re-authentication window.
- **lugh_client** (P10): the `Verifier`, the HTTPS key source, the OAuth client (the code flow, client credentials, the
  device flow, refresh, introspection, revocation, PAR, DPoP, mTLS), the management API client, and the relying-party
  pieces above.
- **Hardening** (P12): libFuzzer targets for every parser of untrusted bytes, the systemd sandbox, key rotation drills,
  and a threat model ([docs/threat-model.md](docs/threat-model.md)).
- The listeners on Dannan's public listener and outbound connector, and the client address from Dannan's
  `forwarded_for`.
- The Debian package `lugh` ([docs/packaging.md](docs/packaging.md)):
  - `tools/build-deb.sh`, with the version from `git describe`;
  - the service installed disabled, the `lugh` user made by sysusers, and `/etc/lugh/config.yaml` as a conffile;
  - the dashboard in `/usr/share/lugh/dashboard`;
  - `lugh-node(8)`;
  - built against the installed `libdannan-dev`, so it depends on `libdannan0.9` and bundles nothing.
- The CMake options `LUGH_INSTALL_LAYOUT` (`local` or `debian`) and `LUGH_SYSTEM_DEPENDENCIES` (build against the
  installed Dannan, Dagda and Lir). A sanitizer build refuses the installed libraries.
- P8.0: Dagda fetched beside Dannan, and `ClusterRig`, which runs Lugh's spaces on Dagda's in-process cluster (the
  tests only; the node does not link Dagda yet).
- OpenLDAP's libldap as a test client against the real `lugh-node`: LDAPS, StartTLS, paged search, compare, the writes,
  and the password modify operation.
- CI on GitHub (GCC on x86-64 and arm64, clang), CodeQL, coverage to Codecov, and clang-tidy's
  `bugprone-use-after-move` over Lugh's own files.
- `CODE_OF_CONDUCT.md`, the Contributor Covenant 2.1.
- Test coverage of Lugh's own code: 98.7% of lines and 70.0% of branches, with compiler-made branches filtered out.

### Changed

- The README is about installing and using Lugh; why it exists moved to [docs/architecture.md](docs/architecture.md).
  Every project of the stack is linked by its GitHub URL.
- The binary's default configuration is the install layout's: `/etc/lugh/config.yaml` for the package, and
  `/usr/local/etc/lugh/config.yaml` for a local install.
- The topic-scope grammar moved from the node into lugh_client; the node grants by the same code.
- An app password may contain any character, the dot included. Lugh promises nothing about a password's characters.
- Raven, Alpine and OpenRC are gone: Debian with systemd only.

### Fixed

- **A user, group or application was stored with every string empty when built with GCC on x86-64.** Each was encoded
  in the same call that moved it into a callback, and that compiler evaluates the arguments right to left. Its records
  are now encoded before the call.
- The sign-in's back-off page said "Wait 1 seconds".
- A test certificate named its host only in the CN, which a real client (libldap) refuses. It now carries
  subjectAltName.
- `TokenSource` fetched on any timer wake, but a stepped time source wakes early by design.
- A relying party fetching lugh_client alone also fetched Lir.
- Two test files used `std::search` without including `<algorithm>`.

## 0.1.0: the directory, sign-in and the management API (2026-11-04)

The first release, aligned with Dannan 0.3.0 and the stack's conventions.

### Added

- The directory: people and services, groups and memberships, unique names and addresses, and final removal with
  tombstones.
- Sign-in:
  - Argon2id passwords with a breached-password list;
  - TOTP with replay refused;
  - recovery codes;
  - enrolment by a one-time link;
  - per-group policy (`pwd`, `mfa`);
  - back-off per account and per address.
- Genesis: `lugh-node init` makes the keyring, the master key (a systemd credential, or a passphrase) and root, whose
  password is shown once.
- The audit log, with entries chained by hash.
- The management API, `/api/v1`: JSON, scoped permissions, ETags, and one error shape.
- The sealed store and keyring on one node, interim until Dagda.
- TLS 1.3 only, with no plaintext listener; secrets in locked memory, wiped when freed.
