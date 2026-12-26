# Architecture

Lugh is an authentication and directory server, and the single sign-on for the systems around it. It holds the identities of people and services, authenticates people with two factors (a password and a second factor, or a passkey), and issues tokens that the applications it has been told to allow can trust. It speaks OAuth 2 (with OpenID Connect on top) to applications, a management API to administrators and automation, and a bounded LDAP to software that only knows how to bind and search. It also ships a C++20 library, `lugh_client`, so a C++ project can verify Lugh's tokens and run the OAuth flows in process. Lugh is a security product first: everything is encrypted in flight and at rest, every parser of untrusted bytes is fuzzed, and the process runs with the least privilege the host can give it.

Lugh is the directory of the Tir stack: **Dannan** is the network layer and the primitives every project shares (crypto, secure memory, the byte codec, durable files, time sources, the thread-safety contract, logging, TLS listeners and connectors); **Dagda** is the replicated store; **Lugh** is the directory and its sign-in. No code is duplicated between the three. Since 0.8.0, `lugh-node` is a Dannan node (Dannan's node-program helper) that also runs Dagda's node, heads only so far, in Lugh's own domain under a key derived from the cluster key; its keyring is opened under the node's key custody before the node is built, so the two share one custody and one passphrase. Lugh's tables are still its own sealed store and keyring (`lugh/store`, `lugh/keys`) until they move into Dagda's spaces (P8.2 on; see "Planned").

This document describes Lugh 0.8.1. What is not built yet is marked **Planned**.

## Why it exists

Every system a person runs across their own machines ends up with the same problem: who is this, and are they allowed? Each one answers it alone, with its own users, passwords and session store. None knows the others' users, a password changed in one is not changed in the rest, a second factor is wherever someone got round to it, and removing a person means visiting every system and hoping none was missed.

Lugh answers the question once:

- **One identity.** A person or a service is a principal, with a stable identifier that never changes and is never reused, in groups that say what they belong to. Every system keys its records on that identifier, not on a name or an address.
- **One sign-in.** A password and a second factor, checked in one place, with back-off that an attacker cannot turn into a denial of service. A browser signs in once and every allowed application follows, each asking only for what it has not yet seen.
- **One answer to "may they?"** Groups grant scopes; applications map groups to their own roles.
- **One record.** Every sign-in, token, change and key operation is in an audit log whose entries chain by hash, so an edit or a deletion is detectable.
- **Nothing static.** A cluster is born with one credential, root's password, shown once and stored only as its hash. There is no bootstrap token, no key in a file, no setting that opens anything.

## What it does

| Surface | Who uses it | What it offers |
|---|---|---|
| OAuth 2 / OIDC | Allowed applications, browsers, services | Single sign-on, second factor, consent, access, ID and refresh tokens, back-channel logout, introspection and revocation, discovery and JWKS ([oauth.md](oauth.md)) |
| Management API | The dashboard, administrators, automation | Users, groups, applications, factors, keys, policies, sessions and the audit log ([api.md](api.md)) |
| Dashboard | Administrators, and everyone for their own account | A React interface over the management API, served by Lugh itself |
| LDAP | Mail servers, NAS boxes, VPNs, Linux PAM and SSSD | Simple bind over TLS, search, compare, writes mapped onto Lugh's model, Password Modify ([ldap.md](ldap.md)) |
| `lugh_client` | C++ relying parties and resource servers | Token verification against each issuer's cached JWKS (`Verifier`, `RelyingParty`), the OAuth client flows (`OAuthClient`), and a management API client (`ApiClient`) ([client.md](client.md)) |

Lugh is not a general-purpose LDAP server, a certificate authority for the outside world, or a SAML IdP.

## Components

```
               browsers / apps          admins           legacy clients
                     |                    |                    |
                 HTTPS :443          HTTPS :443           LDAPS :636
                     |                    |                    |
             +-------+--------------------+-------+     +------+------+
             |  http (Beast, TLS 1.3)             |     | ldap (BER)  |
             |  /oauth2  /.well-known  /api  /    |     | bind search |
             +--+-----------+----------+-----+----+     +------+------+
                |           |          |     |                 |
             oauth        api     dashboard (in memory)        |
                |           |                                  |
             +--+-----------+----------------------------------+--+
             |  authn: passwords, TOTP, WebAuthn, back-off, policy |
             |  directory: users, groups, apps, attributes         |
             |  tokens: signing keys, JWT, opaque handles          |
             |  audit: hash-chained, append only                   |
             +-------------------------+---------------------------+
                                       |
             +-------------------------+---------------------------+
             |  the directory: Dagda, space lugh/scope             |
             |  sealed store + keyring (lugh/store, lugh/keys)     |
             |  planned: Dagda space lugh/secrets                  |
             +-------------------------+---------------------------+
                                       |
             +-------------------------+---------------------------+
             |  Dannan: TLS listeners and connector, crypto,       |
             |  secure memory, time, logging                       |
             +-----------------------------------------------------+
```

### Backend

One C++20 binary, `lugh-node`, built from the static library `lugh` and the composition root `tools/lugh_node.cpp`. The layout is the stack's (`CONTRIBUTING.md`, "Layout").

| Subsystem | Does |
|---|---|
| `lugh/http/` | Boost.Beast server over Asio with OpenSSL, TLS 1.3 only, on Dannan's listeners. Router, rate limiter, security headers, request size and time limits, the dashboard's static files, outbound HTTPS |
| `lugh/oauth/` | Authorisation, token, introspection, revocation, PAR, device and userinfo endpoints; discovery and JWKS; consent; back-channel logout |
| `lugh/api/` | The management API, `/api/v1/...` |
| `lugh/ldap/` | The LDAPv3 listener: a bounded BER decoder, bind, search, compare, add, modify, delete, rename, Password Modify, rootDSE |
| `lugh/authn/` | Credential verification and the sign-in state machine, back-off, password policy, TOTP, recovery codes, app passwords, enrolment links, genesis |
| `lugh/session/` | Sessions, sign-ins in progress, the re-authentication window, resolving a session to a caller |
| `lugh/signin/` | The server-rendered sign-in, enrolment and consent pages, and their QR codes |
| `lugh/webauthn/` | CBOR, COSE keys, the registration and assertion ceremonies |
| `lugh/directory/` | Users, groups, attributes, membership |
| `lugh/apps/` | Registered applications |
| `lugh/scopes/` | The scope grammar, groups' grants, and the rule that nobody changes what holds more than they do (`reach.h`) |
| `lugh/tokens/` | Signing keys and their rotation, JWT encoding and verification |
| `lugh/audit/` | The append-only, hash-chained audit log |
| `lugh/store/`, `lugh/keys/` | The sealed table store and the keyring, until the state moves onto Dagda |
| `lugh/merge/` | The merge rules for records, for the move onto Dagda |
| `lugh/crypto/` | Only what is Lugh's: the sealed-value framing over Dannan's AES-GCM, and the stretch over Dannan's Argon2id |
| `lugh/system/` | Ports for the environment, files and the console, and their adapters |
| `lugh/node/` | Settings and the command line |
| `lugh/network/` | Network prefixes, for trusted proxies and app passwords |
| `lugh/core/` | Completions, multi-step operations, encodings, secrets |
| `lugh/client/`, `lugh/include/lugh/client/` | `lugh_client` |
| `lugh/ui/` | `@lugh/admin-ui`, the shared admin interface before `tir-admin-ui`, kept for Ilmarinen's admin until it moves |

### Concurrency

Lugh is asynchronous from the socket to the disk, in Dannan's callback shape. Every operation that waits takes its arguments, a deadline, the caller's executor and `done`; `done` is posted to that executor exactly once, with the answer or, when the deadline passes first, what the operation says then, and never called inline (`lugh/core/completion.h`). An operation of several steps is one shared state whose steps start one another (`lugh/core/steps.h`); nothing holds a thread while anything waits. A read that could not happen never answers "absent": it is `unavailable`, with what the node waits for by name where it knows (`lugh/core/waits.h`), or `failed`. `unavailable` always means not done; a change past its deadline is `timed_out`, and says it may yet be made. Two small pools take the only work that cannot help but block: `blocking` for system calls on regular files and for the console, and `hashing` for Argon2id, whose two threads bound the memory sign-ins can take under the unit's `MemoryMax`. The audit chain is appended from a queue, one write in flight, so it has no gaps or forks. The store, keyring, files and console keep their coroutines until Dagda replaces them, reached through `lugh/store/store_calls.h`; the node's start-up, which runs them in sequence, is the one other coroutine.

### Library

`lugh_client` is a static library, `lugh::client`, with public headers under `lugh/include/lugh/client/`. A consumer links it from the `lugh-dev` package with `find_package(lugh)`, and a broker adds `lugh-topics-dev` ([client.md](client.md)). It verifies access and ID tokens locally (signature, `iss`, `aud`, `exp`, `nbf`, and whether it carries a `cnf` binding for the caller to check), keeps each issuer's discovery and JWKS fresh, runs the authorisation code with PKCE and PAR, refresh, client credentials and device flows, introspects and revokes, and calls the management API. It depends on OpenSSL, Boost and Dannan, and nothing of the node's.

### Dashboard

React 19, React Router 7, Vite 7 and TypeScript 5.9, in `dashboard/`, on `tir-admin-ui`, the stack's admin library: plain CSS on custom properties, dark only.

One table of routes (`app/screens.tsx`) is drawn by two roots, each of which gives the screens their API client and their `Place` (whether they are in the console, Lugh's origin, and how to leave to sign in):

- `app/main.tsx`, Lugh's own page, described below.
- `app/plugin.tsx`, the plugin the Tir Admin console loads (the contract is `tir-admin-ui/contract`). It draws in the console's shadow root with its own styles, and signs each request with the console's token. Factors and a password are changed by the person's own session only, so there the account screen links to Lugh's own page for them. Not usable yet: the node does not serve the manifest at `/.well-known/tir-admin.json`, and answers no cross-origin request.

Lugh's own page is same-origin with Lugh, so it holds no token in the browser. It signs in through `/signin?continue=dashboard`, which sets the Lugh session cookie and comes back to `/`, and steps up with `&acr=urn:lugh:acr:phr`. It calls `/api/v1` with that cookie and a CSRF token. A session below `phr` gets `403 phr_required` on every scoped route, so administering needs a passkey or security key sign-in; a person's own `/api/v1/me` routes stay open at `mfa`, so they can add their first passkey there. `continue=dashboard` is a fixed word: the sign-in names no other place.

Screens: the person's own account (factors behind the re-authentication window, sessions, password, app passwords), users, groups (members, and scopes with a diff before saving), policies, applications, signing keys and the audit log.

How it is served:

- `npm ci && npm run build` at the top writes `dashboard/build/client/`: the page, then the plugin as one module, `assets/plugin-<hash>.js`, with its manifest, `tir-admin.json`. The install copies it to the layout's share directory (`/usr/share/lugh/dashboard` for the package, `/usr/local/share/lugh/dashboard` for a local install), deleting the old copy first, because Vite fingerprints its assets. The install fails with an explanation if the build is missing.
- `static.directory` names it; the installed configuration points at the installed copy, owned by root and read-only to the service.
- The files are read once at start into memory (at most 4096 files, 64 MiB), so no request touches the disk and no path a request names is ever opened. Symbolic links and dot-files are left out when it is read. A directory that cannot be read, or has no `index.html`, stops the start.
- `/api`, `/oauth2`, `/signin`, `/signout`, `/.well-known`, `/health` and `/ready` are reserved, so a wrong path there gets a JSON 404, never `index.html`. A path that is no file and has no extension is a route of the SPA and gets `index.html`; one with an extension is a JSON 404. `assets/` is cached for a year (`immutable`), everything else revalidated by its ETag.
- Every response carries a strict CSP (`default-src 'self'`, `frame-ancestors 'none'`), and `X-Content-Type-Options: nosniff`. The dashboard's page has no inline script; a page that has one is served with it allowed by its SHA-256, computed when the page is read. There is no `unsafe-inline`.

In development, Lugh runs with the static handler off, and Vite runs on its own and proxies the reserved paths to it.

## Data

### The directory

Users, groups, memberships, what each group grants, the assurance policies, applications with their secrets' hashes, and what each person has consented to are in Dagda, in the space `lugh/scope`, which every Lugh node of the cluster holds whole. Dagda seals it at rest in `<state>/dagda`, under the node's key custody. A node keeps the whole directory in memory as one image, made again from each change, its own or another node's, and answers every read from it but the consents', which are read from the space when they are asked for. A write is made on whichever node was asked, and is acknowledged once most of the nodes are seen to hold it; one that stands here but is not seen to be held by most answers `202` from the API ([api.md](api.md)). Each field carries when it was written, so two nodes' changes to one record merge field by field, and a disabled or removed user or application stays so. In a list, such as a group's scopes or an application's redirect URIs, each element carries its own: two nodes' changes to different elements both stand, and one withdrawn on either is withdrawn. Of two assurance levels set apart the stricter stands.

A node that has not yet found out whether it is behind the others, or that is behind one it reaches, is not ready (`GET /ready`). One cut off from most of them is degraded, which is still ready: it answers from what it has, and still makes and changes what it is asked to, except genesis: a person or a group made there has its name confirmed, and its POSIX number given, once most of the nodes can be asked. A node alone is all of its cluster and waits for nobody. How the changes are merged and followed is in `lugh/directory/`.

What follows, credentials, sessions and sign-in's own state, is still in Lugh's sealed store on one node, so a directory of several nodes is not whole yet ("Planned").

### The store

Each table is one log, `<state>/store/<table>.log`. It has a header sealed under the table's data key, then one AES-256-GCM frame per change, each bound to the table, its data key epoch and the frame before it. Every write is appended and synced before it is acknowledged. A torn tail is cut at the next open. Damage in the middle stops the open, because a record dropped from a security table might be a revocation. Records are held in memory sealed and opened on each read, the indexes are rebuilt at every open, and a table is compacted (rewritten under its current data key, then renamed over the old) once it is more than half superseded or its key is rotated. A removal leaves a tombstone kept for ever, and a removed key can never be written again. Every record has a version, which the API's ETags use.

Tables are `credentials`, `factors` (TOTP secrets, WebAuthn credentials, recovery codes' hashes), `app_passwords`, `sessions`, `grants` (refresh tokens and enrolment links), `signing_keys` and `audit`.

A user is keyed by a random 128-bit ID and found by name or address through the image's indexes, both folded to lower case on the way in, so `Alice` and `alice` cannot both exist. A group is found by name the same way. Because a removal is final and its key is never used again, anything that can be removed and then made again gets a key of its own each time: a membership is `<group>/<user>/<instance>`, a factor `<user>/<kind>/<instance>`. A group's policy is never removed; clearing it writes "none". The audit log is one record per entry in `audit`, keyed by a zero-padded sequence number. Every write the directory makes carries the version it read, so two administrators editing one user cannot silently overwrite each other.

### Encryption at rest

- **Master key:** 32 bytes, never stored in clear. `lugh-node init` makes it and writes it to standard output, which is piped to `systemd-creds encrypt`; the unit unseals it at each start with `LoadCredentialEncrypted=lugh-master-key` (bound to the TPM where there is one), and Lugh reads it from `$CREDENTIALS_DIRECTORY`. `init` opens the directory's store under the same key while it still holds it in memory, and never writes it down. On a host without systemd credentials, `lugh-node init --passphrase` stretches a typed passphrase with Argon2id instead, and every start asks for it. The master key is used once, to derive the KEK with HKDF, and then wiped.
- **The keyring:** the data keys (one per table and epoch) live in `<state>/keyring`, outside the store they protect, sealed whole with AES-256-GCM under the KEK. Its header (how to find the master key: credential, or passphrase with its Argon2id costs and salt) is bound in as associated data, so a wrong key and an altered file are refused alike. It is written with Dannan's durable create (`init` never replaces one) or replace, so a crash leaves the old file or the new one. The KEK and data keys are held in locked memory, kept out of core dumps and wiped when freed.
- **Rotation:** rotating a data key starts a new epoch, and compaction re-seals old records into it.
- **Credentials:** password hashes are Argon2id, stored inside the sealed record. A copy of the store without the master key gives an attacker neither records nor hashes.

## Applications

An application is an OAuth client that an administrator has registered and allowed. Only allowed applications can send a user to Lugh to sign in, and Lugh redirects a user back only to an address it has on file for that application. The fields are in [api.md](api.md), "Applications".

- **Kinds:** `web` (a server-side backend: confidential), `spa` or `native` (public, PKCE only), `service` (machine to machine, no user), `api` (a resource server: it defines scopes and is an `aud`, and does not sign users in itself).
- **Client authentication:** confidential clients use `private_key_jwt` (the app holds the private key and Lugh the public one) or `tls_client_auth`. `client_secret_basic` is allowed only where `oauth.allow_client_secrets` is on; the secret is shown once, stored as an Argon2id hash, and rotated with a day's overlap.
- **Redirect URIs** match exactly: no wildcards, no prefixes. https only, except loopback `http://127.0.0.1` and `http://[::1]` for native apps, whose port is ignored (RFC 8252).
- **Who may sign in:** the application's `access`, the groups whose members may use the app. Anyone else is refused after authenticating, and no code or token is issued.
- **Roles:** groups mapped to the app's own role names, sent as a `roles` claim for that audience only, so each system keeps its own role model.
- **Assurance:** the minimum `acr` the app requires, and a `max_age` after which the user must sign in again.
- **Edits made apart:** two nodes that could not hear each other may each make a change that is sound alone and not with the other. Such an application serves nobody, says why (`fault` in the API), and works again once an administrator mends it; no order of the edits is taken to decide between them.
- **Scope prefixes:** registering an `api` waits for no other node. Where two want one prefix, neither serves until the cluster has decided which has it; the other then never serves and says why. A prefix once given is never given again, not even after its `api` is removed.
- **First party** apps skip the consent screen, because the administrator granted consent by registering them.
- **State:** disabling an app refuses it everywhere.
- Applications are created only by an administrator. Dynamic client registration (RFC 7591) does not exist.
- An unknown `client_id`, a disabled app, or a `redirect_uri` that does not match exactly gets an error page on Lugh, never a redirect.
- Each app sees a stable `sub` for a user that never changes, even if the user's name or email changes.

## Single sign-on

The user signs in once, at Lugh. Lugh keeps its own session (`__Host-lugh_session`), and every other allowed app the user opens passes through `/oauth2/authorize` and back without a prompt, provided the user is still allowed into that app, the session's `acr` meets the app's minimum, and the session is younger than the app's `max_age`. If any of these fails, Lugh asks for exactly what is missing and no more.

A C++ server links `lugh_client` and uses `OAuthClient`: `authorization()` builds the request with `state`, `nonce` and PKCE; `callback()` checks the return; `redeem()` exchanges the code (with `private_key_jwt`) and verifies the ID token's `iss`, `aud`, `exp` and `nonce`. The server then mints its own session and sets its own cookie, so the browser never sees a Lugh token. An API verifies access tokens with `RelyingParty`. `lugh_client` does not yet verify back-channel logout tokens.

- **Signing out** at Lugh, or at any app that calls Lugh's end-session endpoint, ends the Lugh session. Lugh then posts a back-channel logout token to every app the session signed into, and each app deletes its own session for that `sid`. There is no front-channel logout.
- **Disabling and resets:** disabling a user or resetting their factors ends their sessions, which sends the same logout and ends their refresh tokens.
- **Bounded app sessions:** an app's own session should not outlive the Lugh session it came from. The app keeps the refresh token server-side and refreshes on a bounded interval (`OAuthClient::refresh()`); a refresh that fails because the Lugh session is gone ends the app session.
- **When Lugh is unreachable,** each consuming system keeps one break-glass local account, with local password login off for everyone else.

## Two-factor authentication

Every person signs in with two factors: a password and a second factor, or a passkey with user verification, which is two factors in one. Service accounts, which use client credentials, have no password and no second factor; their key is their credential.

### Factors

| Factor | Details |
|---|---|
| WebAuthn and passkeys | Security keys and platform authenticators, ES256 and EdDSA; RSA is refused at enrolment and at sign-in, and an RSA passkey enrolled before signs no one in but stays listed so its owner can remove it. Attestation `none`, the AAGUID kept as a claim. A passkey with user verification signs in alone at `phr`; a password with any WebAuthn credential also reaches `phr`. A sign count that goes backwards is refused. Offered only when `oauth.issuer` is set, whose host is the RP ID |
| TOTP | RFC 6238, SHA-1, 6 digits, 30-second steps, one step of drift either way. A code already used (same or earlier step) is refused on every node: the last step used is in a register the cluster agrees on, and a code that cannot be recorded there signs no one in. A new secret counts only once a code from it has been typed back. The secret is shown once, at enrolment, as a QR code |
| Recovery codes | Ten single-use codes, 16 base32 characters (80 bits) each, shown once and stored as Argon2id hashes at light costs, since 80 random bits need no slow hash. Using one is audited, and is recorded in a register the cluster agrees on, as a TOTP step is. They stand in for a second factor; they are not one |
| Not offered | SMS and email codes |

### Policy

- **Assurance levels:** sessions carry an `acr` of `urn:lugh:acr:pwd` (password only), `urn:lugh:acr:mfa` (password and TOTP or recovery code) or `urn:lugh:acr:phr` (phishing-resistant: WebAuthn). The `amr` claim (RFC 8176: `pwd`, `otp`, `hwk`, `swk`, `user`) records what was used.
- **The default** is `mfa` for everyone. Policy is set globally and per group, and applications set their own minimum; the strictest wins. Administering Lugh needs `phr`.
- **Step-up:** an app can ask for a higher level or a fresh sign-in with `acr_values` or `max_age`. A request needing `phr` asks for the passkey alone, and a code is refused there.

### Enrolment and recovery

- **Enrolment starts only from a link** an administrator issues. Signing in with only a password never opens enrolment, so a stolen password is not enough to enrol the thief's authenticator. The user sets a password and must enrol a second factor before any app gets a token. Spending the link and setting the password happen together, and a refused password does not use up the link. The one exception is root at genesis: root's first sign-in goes from the genesis password straight to enrolling a second factor, a passkey or TOTP; administering then needs `phr`, so root needs a passkey for that.
- **A person's own factors** change through `/api/v1/me/factors`, from their own session only. Every change needs a re-authentication window: a TOTP code or a WebAuthn assertion (never the password alone, never a recovery code) opens it for ten minutes; where the person's policy is `phr`, only a WebAuthn assertion. The window is in the node's memory. Each change is audited. Removing the last factor is refused while policy needs one.
- **Lost factors:** a user who has lost every factor uses a recovery code. Without one, an administrator at `phr` resets the factors; the reset is audited, ends the user's sessions, and makes them enrol again from a new link.
- **No device trust:** there is no "trust this browser for 30 days". The Lugh session carries the second factor, and it has an absolute lifetime.
- **Refusals look the same.** An unknown name, a wrong password, a disabled account, a service account and a person not enrolled all get the same refusal, and each costs one Argon2id hash, so timing gives nothing away. The audit log records the reason; for an unknown name it records no name, because what is typed there is sometimes a password.
- **Back-off:** per account, five free failures, then a wait of one second that doubles up to 15 minutes; per address, twenty free failures. Both are forgotten after an hour without a failure. A waiting caller is answered before any hashing. A wrong code counts as a wrong password does. Five wrong codes end the sign-in attempt.

### LDAP and the second factor

An LDAP simple bind cannot carry a second factor. So for any user whose policy requires one, Lugh refuses their main password over LDAP, and the user (or an administrator) creates **app passwords**: random, shown once, stored as Argon2id hashes, optionally limited to named source networks, each named for the device that uses it and revocable on its own. A service account has no password of its own, so an app password is the only thing it can bind with.

## Security

### In flight

- **Clients:** TLS 1.3 only on HTTPS and LDAPS, with HSTS. Certificates are files the operator supplies, renewed by whatever the host runs; `systemctl reload lugh` (SIGHUP) reads them again for the next handshake on every listener.
- **No RSA:** the certificate chain served and the mTLS client CA must be ML-DSA, ECDSA or Ed25519 throughout; one with an RSA key or signature stops the start, and a reload with one keeps the old certificates. A client certificate with an RSA key never reaches the routes.
- **LDAP:** LDAPS, or StartTLS on a plaintext port that refuses everything else until TLS is up. A plaintext simple bind is never accepted.
- **Outbound:** back-channel logout posts are TLS-verified with no option to turn verification off (`lugh/http/outbound.h`); a server with RSA anywhere in its verified chain is refused.
- **Post-quantum first:** every listener and the outbound client offer the Suite's lists first (Dannan 0.15.0): the hybrid key exchange X25519MLKEM768 and ML-DSA-65 signatures. After them come the classical ones a browser, an LDAP client or another server still needs (X25519 and P-256; ECDSA and Ed25519), and each is taken only under a named Relaxation of Dannan's, which logs one warning for every connection that uses it. A certificate authority that issues ML-DSA certificates to the public does not exist yet, so an operator's certificate is classical and the node says so at each handshake; the key exchange with a current browser is the hybrid. A client that has the hybrid gets it on every listener even when it first sent a key share for X25519 alone: the server asks it for the other, at the cost of one more round trip. Dannan's node protocol is post-quantum throughout.

Each Relaxation is a setting, `tls.relaxations.<name>.refuse`, off by default. Set, what it allowed is refused, and the log says so instead of warning:

| Name | Allows |
|---|---|
| `browser.certificate`, `mtls.certificate`, `ldap.certificate` | That listener's own certificate being ECDSA or Ed25519. Refused, a listener with such a certificate does not start |
| `browser.groups`, `mtls.groups`, `ldap.groups` | A classical key exchange with a client that has no ML-KEM. Refused, the listener offers the hybrid alone |
| `mtls.peer` | A client's ECDSA or Ed25519 certificate on the mTLS listener |
| `outbound.peer` | The ECDSA or Ed25519 certificate of a server Lugh posts to |
| `outbound.groups` | A classical key exchange with such a server |
| `totp.sha1` | A TOTP code, which authenticator apps make with HMAC-SHA1. Not TLS, but named and refused the same way: one warning for each right code taken. Refused, a right code is answered as a wrong one, at sign-in and at enrolment; passkeys and recovery codes are not touched |
| `tokens.es256` | A token signed with ES256, for an application whose record says its verifier has no ML-DSA-65. Not TLS either: one warning for each token. Refused, that application gets no tokens, and the metadata lists ML-DSA-65 alone |

Tokens are signed with ML-DSA-65 (`docs/oauth.md`, "Tokens"). Passkeys are ES256 or EdDSA, which is what authenticators have.
- **The cluster port:** Dannan's node always listens. With neither `cluster.key` nor `cluster.bootstrap` set it is a cluster of one, on 127.0.0.1 at a port the system picks, and has no peers. Configured, it listens and joins as the `cluster.*` settings say. Dagda runs over it and holds nothing of Lugh's yet.

### OAuth profile

The profile follows the OAuth 2.1 draft and the OAuth 2.0 Security BCP (RFC 9700):

| Area | Rule |
|---|---|
| Grants | Authorisation code with mandatory PKCE (S256), client credentials, refresh token, device authorisation (RFC 8628). No implicit grant, no password grant |
| Redirect URIs | Matched exactly against the registered list |
| Requests | Pushed authorisation requests (RFC 9126) supported, never required. No request objects |
| Token binding | DPoP (RFC 9449) or mTLS (RFC 8705) per application |
| Refresh tokens | Rotated on every use. Reusing an old one revokes the whole family |
| Access tokens | Short-lived JWTs (RFC 9068), or opaque handles per client, signed with ML-DSA-65 (RFC 9964), or with ES256 for a verifier whose application's record asks for it. An EdDSA key is also kept and published in JWKS, but nothing is signed with it |
| Other endpoints | Introspection (RFC 7662), revocation (RFC 7009), discovery (RFC 8414 and OIDC Discovery), JWKS |
| OIDC | Core: ID token, userinfo, `nonce`, `acr` and `amr`, `max_age`. RP-initiated logout and back-channel logout |
| Client authentication | `private_key_jwt` or `tls_client_auth`, with `client_secret_basic` only by policy. Public clients have no secret and must use PKCE |

### Authentication

- **Passwords:** Argon2id, with a minimum length and an optional breached-password list.
- **Browser sessions:** `__Host-` cookies that are `Secure`, `HttpOnly` and `SameSite=Lax`, with server-side session records keyed by the cookie's hash. CSRF tokens protect every form and every API request that may change something. A session's scopes are read again every minute, and a sign-in in progress is held in memory on the node it started on. The pages are in [signin.md](signin.md).
- **Comparisons:** every comparison of a secret is constant time.

### The process and the build

- **Compiler and linker hardening:** `-D_FORTIFY_SOURCE=3` (not in Debug, sanitizer or fuzz builds), `-D_GLIBCXX_ASSERTIONS`, `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST`, `-fstack-protector-strong`, `-fstack-clash-protection`, PIE, `-Wl,-z,relro,-z,now,-z,noexecstack`, plus `-fcf-protection` on x86-64 and `-mbranch-protection=standard` on arm64.
- **Warnings:** `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion`, `-Werror` (`LUGH_WARNINGS_AS_ERRORS`, off in the Debian build), and under clang `-Wthread-safety -Werror=thread-safety`.
- **Sanitisers and fuzzing:** ASan with UBSan, and TSan, at the end of every phase. 13 libFuzzer targets (`lugh/fuzz/`): `fuzz_ber`, `fuzz_filter`, `fuzz_dn`, `fuzz_jws`, `fuzz_scope`, `fuzz_client`, `fuzz_webauthn`, `fuzz_api_request`, `fuzz_form`, `fuzz_records`, `fuzz_keyring`, `fuzz_store_log` and `fuzz_envelope`; `lugh_tests` runs each over its seeds and mutations.
- **systemd:** the unit sets `ProtectSystem=strict`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, `SystemCallFilter`, `RestrictAddressFamilies` and the rest, `CAP_NET_BIND_SERVICE` only, `LoadCredentialEncrypted` for the master key (systemd 250 or later; Debian trixie has 257), `LimitCORE=0`, `LimitMEMLOCK=16M`, `MemoryMax=256M`, `TasksMax=64`, and a dedicated `StateDirectory`.
- **Secrets in memory:** secrets are Dannan's `Secret`, which converts to nothing, so a log call cannot take one; key material is `SecureBuffer`, locked and wiped when freed.
- **Audit log:** every authentication, token issue, admin change and key operation goes to an append-only audit table. Each entry is SHA-256 over a context string, its fields and the previous entry's hash, so deletion or editing is detectable. `/api/v1/audit/verify` walks the whole chain and names the first entry that is missing, altered or out of order. One chain per node. Long fields are cut to fit rather than refused, because an action that has happened is recorded whatever its detail says.
- **Dependencies:** Boost, OpenSSL, yaml-cpp and (for tests) GoogleTest and libldap from the system; Dannan (with its Boost), Dagda and Lir's MQTT codec linked from their installed packages at their pins (sanitizer and fuzz builds clone them from source until sanitized packages exist).

## HTTP surface

| Path | What |
|---|---|
| `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` | Discovery |
| `/oauth2/jwks` | Public signing keys |
| `/oauth2/authorize`, `/oauth2/par`, `/oauth2/token`, `/oauth2/introspect`, `/oauth2/revoke`, `/oauth2/device`, `/oauth2/userinfo`, `/oauth2/logout` | OAuth and OIDC |
| `/oauth2/consent` | The consent page |
| `/signin/...` | The server-rendered sign-in, second factor, enrolment and device-approval (`/signin/device`) pages. They are not part of the SPA, and need no JavaScript beyond one first-party WebAuthn script (`/signin/webauthn.js`) |
| `/signout` | Ends the Lugh session |
| `/api/v1/...` | The management API ([api.md](api.md)) |
| `/health`, `/ready` | Liveness and readiness, revealing nothing ([api.md](api.md), "Health") |
| `/` | The dashboard, from `static.directory` |

## Configuration

YAML: `config.yaml`, then `secrets.yaml` beside it, then `LUGH_*` environment variables, then the command line. Unknown keys are warned about and bad values are refused, naming their source. The master key never appears in any of these: it comes in as a systemd credential, or as a passphrase typed at start on a host without one, and nowhere else. `lugh-node(8)` and the installed `config.yaml` describe every setting.

## Install and the host

Two install layouts (`LUGH_INSTALL_LAYOUT`):

- **debian**, the Debian package ([packaging.md](packaging.md)): `/usr/bin/lugh-node`, `/etc/lugh/config.yaml` as a conffile, the dashboard in `/usr/share/lugh/dashboard`, the unit in `/usr/lib/systemd/system`, and the `lugh` user from sysusers. The package's scripts set who may read what; the service is installed disabled.
- **local**, `sudo cmake --install build-release` on a node built in place: the binary to `/usr/local/bin/lugh-node`, the config to `/usr/local/etc/lugh`, the dashboard to `/usr/local/share/lugh/dashboard`, the docs to `/usr/local/share/lugh/docs` and the unit to `/etc/systemd/system/lugh.service`. `deploy/host-setup.sh` creates the user and sets permissions, then the install runs `ldconfig` and enables and restarts the service. Built against fetched Dannan and Dagda, it also installs their libraries (and `dagda-migrate`).

Either way state is in `/var/lib/lugh` (0700, owned by `lugh`), the one place the service writes. A node is initialised with `lugh-node init`, which makes its keyring and master key, its store, and a directory with root in it, whose random password is shown once. It is refused where `cluster.bootstrap` is set, since that cluster has a directory of its own. `lugh-node recover <name>`, with the service stopped, takes one person's account
back from the host. It starts the node for as long as it works, and where there are others it first tries to catch up with them. Cut off, it goes on with what it holds and warns that what another node made meanwhile still stands; it changes nothing only when it has no directory. Everything that signs them in is forgotten and a new enrolment link is shown once (`lugh/session/recovery.h`;
`docs/packaging.md`, "Taking an account back").

## Repository layout

The stack's layout (`CONTRIBUTING.md`, "Layout"):

```text
lugh/<subsystem>/          the library: headers and sources side by side
lugh/include/lugh/client/  the public headers of the client library
lugh/test/                 GoogleTest, flat, one binary (lugh_tests): the units, the IoC check, and
                           the process tests that run the real lugh-node; fixtures in fixtures/
lugh/fuzz/                 libFuzzer targets, one per parser
lugh/ui/                   @lugh/admin-ui
tools/                     lugh_node.cpp (the composition root, building lugh-node), the
                           development certificate and keyring scripts, and build-deb.sh
dashboard/                 the React dashboard
config/                    config.yaml, no secrets
deploy/                    the systemd unit and host setup for a local install
debian/                    the Debian package
man/                       lugh-node(8)
docs/                      how it works
TODO/                      now and next (ACTIVE.md), and what shipped (COMPLETED.md)
```

## Planned

**The stack (P8).** `lugh-node` becomes a Dannan node, and Lugh's state moves into Dagda. Two domains: `lugh/scope`, with every node a member, for who holds which scope, and `lugh/secrets`, with Lugh nodes only, for credentials, factors, sessions, grants and signing keys. Dagda seals at rest under Dannan's key custody, so Lugh then holds no store, keyring or sealing of its own. Sessions are replicated across Lugh nodes, so a session works at any of them. Every write carries a durability level; credential and factor changes and revocations are replicated before they are acknowledged. Between nodes, Dannan's transport: TLS 1.3 with mutual authentication and per-node certificates from the cluster CA, revocable one node at a time. Joining further nodes comes with it.

Dagda is availability-first: every node accepts writes, and partitions merge later. That is wrong for anything where a lost or merged write is a security hole, so Lugh brings these merge rules:

| Data | Rule |
|---|---|
| Ordinary attributes | Deterministic last-write-wins per field |
| Revocations, disabled accounts, deleted keys and clients | A grow-only tombstone set: a merge never undoes a revocation or brings a deleted thing back |
| Password and credential changes | Versioned. The merge keeps the newest and revokes the sessions of every losing branch |
| Codes, refresh token rotation, device codes, WebAuthn challenges | Single use: redeemed only on the node that issued them, failing closed when it cannot be reached |
| TOTP last-used steps, recovery codes | Registers a majority of Lugh nodes agree, so a code is not accepted twice across a partition |
| Back-off counters | Per node, summed by gossip. A partition loosens back-off to at most N times its limit, never removes it |
| Signing keys | Made on one node and published to the others before use, then in JWKS before anything is signed with them |

That set is kept as live values that say "removed" or "revoked", not as Dagda's own tombstones, which are dropped after a window (30 days by default). A node started on state older than the window, from a restored backup or after being off that long, could otherwise bring a removed account, key or token back, without a warning, if it also holds commits the others never saw. Two limits stay: such a node knows of later removals only once it has caught up with another, so it must not answer before then; and where no other node holds the removals, a restored backup brings back what it held, so they have to be made again. Accounts and keys move only onto a Dagda where a restored node cannot lose the writes it acknowledges (0.8.6, planned).

**Open question.** T.O.M.S sites run plain HTTP over WireGuard: do they get TLS for the OIDC redirect, or sign in through Lugh only at the hub? Left alone for now (the maintainer, 2026-12-08).

**TLS 1.2 for old LDAP clients** (decided, the maintainer, 2026-12-08): off by default. With P0 the LDAP listener takes TLS 1.2 only under a named `crypto::Relaxation` (`tls.relaxations.<name>.refuse`), which WARNs on each connection that uses it. TLS 1.2 cannot negotiate the hybrid post-quantum group, so it is classical by definition.
