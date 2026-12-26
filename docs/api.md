# Management API

`/api/v1` manages the directory, authentication, applications, sessions, signing keys and the
audit log. It is served on the main HTTPS listener, and on the mTLS listener when
`mtls.listen.port` is set. Bodies are JSON, and every response with a body carries
`Cache-Control: no-store`. OAuth itself is in [oauth.md](oauth.md).

## Credentials and scopes

Every route needs a caller: a signed-in Lugh session (the `__Host-lugh_session` cookie the
sign-in pages set), or an OAuth access token (a JWT, not an opaque handle) with `lugh` among its
audiences, taken when `oauth.issuer` is set. A DPoP-bound token is sent as `Authorization: DPoP
<token>` with a `DPoP` proof whose `htu` is the issuer URL plus the path; a certificate-bound
token works only on a connection presenting that certificate. An `Authorization` header never
falls back to a cookie.

A request through a session that may change anything (any method but `GET` and `HEAD`) also
carries the session's CSRF token in `X-CSRF-Token`, which `GET /api/v1/me` gives. Without it the
request is `401 unauthorized`.

There is no bootstrap token or key file. A new cluster's only credential is root's password,
printed once by `lugh-node init`. It works only on the sign-in pages, and root's first sign-in
goes straight to enrolling a second factor.

A session's scopes are those its user's groups grant (`/api/v1/groups/{id}/scopes`). They are
read when the session starts and again every minute, so a group change reaches a session within a
minute. Disabling or removing a user through the API ends their sessions at once. A token holds
the scopes it was issued with until it expires.

| Scope | Allows |
|---|---|
| `lugh:directory.read` | Reading users, groups, memberships, factors (never their secrets) and policies |
| `lugh:directory.write` | Creating, changing and removing users and groups, and who is in which |
| `lugh:credentials.write` | Enrolment links, and removing or resetting a user's factors |
| `lugh:policies.write` | Setting the assurance level, globally and per group, and which scopes each group grants. Whoever holds it can give themselves every other scope: grant it as you would make someone an administrator |
| `lugh:audit.read` | Reading and verifying the audit log |
| `lugh:apps.write` | Registering, changing and removing applications, who may use them, their roles and their secrets |
| `lugh:keys.write` | Rotating a token signing key |
| `lugh:sessions.write` | Ending a user's sessions |

### Nobody reaches past what they hold

Whoever changes a group, an account, its credentials or an application can come to hold what it holds. So each change below also
needs the caller to hold, themselves, every scope the target holds, and is `403 forbidden` otherwise. The answer does not say
which scope was missing; the audit log does (`privilege.refused`).

| Change | The caller must hold |
|---|---|
| A group: its name or description, its removal, adding or removing a member | All the group grants |
| A person or service: their record, disabling, enabling or removing them, their factors, a reset, an enrolment link, their app passwords | All their groups grant, disabled or not; and the scopes of an app password being made |
| An application, by any route that changes it | All in its `scopes` and `client_scopes`, as they are and as they would become |

OIDC's own scopes (`openid`, `profile` and the like) do not count. A caller with `lugh:policies.write` is not held to this, since
they could grant themselves the rest. If what the target holds cannot be read, the change is refused with that fault.

The last administrator stays: a change that would leave no enabled, enrolled person in a group granting `lugh:policies.write` is
`409 refused`, whoever asks. Make another administrator first. Only people with a confirmed second factor (TOTP or a passkey) are
counted, so the last one cannot remove their only factor either. Accounts and memberships do not expire, so none lapses by itself.
When the last administrator cannot sign in, or somebody else can as them, the way back is on the host:
[packaging.md](packaging.md), "Taking an account back".

An application that holds `lugh:policies.write` for itself is an administrator: it can grant itself the rest, with no person and no
`phr` sign-in behind it. Guard its credentials as you would root's.

These changes are checked and made one at a time. One answered `503 timed_out` may still land after its turn, so read before
writing again.

Lugh knows its own scopes only. Two things it cannot check for other services: `lugh:directory.write` also puts people into groups
that mean something elsewhere (a role, an application's access), and `lugh:apps.write` sets the roles an application gives each
group. Give either only to people you would trust with those services.

No credential, or one that does not resolve: `401` with `WWW-Authenticate: Bearer realm="lugh"`.
A credential without the route's scope: `403`.

A resolved caller may send a burst of 120 requests, then 600 a minute. A request whose credential
does not resolve is limited by client address, to a burst of 30, then 30 a minute. Past either
limit the answer is `429 rate_limited` with `Retry-After`.

## Errors

One shape for every error:

```json
{ "error": { "code": "duplicate", "message": "the name alice is taken" } }
```

Branch on the code, which never changes; the message is for a person and never repeats a
secret.

| Status | Code | When |
|---|---|---|
| 400 | `invalid` | Not a JSON object, an unknown or mistyped field, a value out of bounds, a malformed percent-escape |
| 401 | `unauthorized` | No credential, one that does not resolve, or a session's change without its `X-CSRF-Token` |
| 403 | `forbidden` | The credential lacks the route's scope; the target holds a scope the caller does not; the route needs the person's own session and got a token; a person's token holds no `lugh:` scope; the current password is wrong |
| 401 | `phr_required` | A person's token from a sign-in below `phr`, on a scoped route or to end a session or to make or revoke an app password. `WWW-Authenticate` carries RFC 9470's challenge, `error="insufficient_user_authentication", acr_values="urn:lugh:acr:phr"`, in the scheme the token came in: send the person to `/oauth2/authorize` with that `acr_values`, and use the tokens the new code gives, since a refresh keeps the old level |
| 403 | `phr_required` | A session below `phr` on a scoped route: administering through a session needs a passkey or security key sign-in. A client acting for itself is not affected, nor a person's own `/api/v1/me` routes, except an app password with a scope beyond `lugh:directory.read` |
| 403 | `reauthentication_required` | A change to a person's own factors outside the re-authentication window |
| 403 | `refused` | A re-authentication proof that fails, or a WebAuthn challenge expired or already used |
| 404 | `not_found` | No such endpoint, user, group, membership, factor or application; the WebAuthn routes when `oauth.issuer` is not set |
| 405 | `method_not_allowed` | The path does not take that method |
| 409 | `duplicate` | A name or address another record has |
| 409 | `refused` | Understood and not allowed: the last administrator, the last factor, a link for someone enrolled, disabled or a service, a wrong TOTP confirmation code |
| 409 | `no_majority` | Too few of the cluster's nodes are in reach to decide this; it was not done, and may be sent again |
| 412 | `lugh.not_held` | `If-Held` is not the version this node holds, or not a version at all; nothing was changed |
| 429 | `rate_limited` | Too many requests; see `Retry-After` |
| 503 | `busy` | 256 requests are already in flight; `Retry-After: 1` |
| 503 | `unavailable` | This node cannot do it now; it was not done, and may be sent again: `Retry-After: 1`. `reason`, beside `code`, names what the node waits for, where it knows |
| 503 | `timed_out` | No answer within the deadline, or a creation sent again (`Change-Id`) while the first is still being made; a change may yet land, so read before writing again |
| 503 | `cancelled` | The request was cancelled before it was answered; as `timed_out`, a change may yet land |
| 500 | `failed` | The store, the keys or the randomness failed, or the node met an error it did not expect |

A `reason` is one of `not_founded` (there is no directory here yet), `no_entry` (what this is about
has not reached this node yet, so it is not a 404), `joining`, `arriving`, `not_caught_up`,
`change_pending` and `directory_recovering`. `message` says the same in words.

`lugh_client`'s `ApiClient` turns each code into the stack's Fault (Dannan's
`contract/completion.h`): `lugh.not_held` is `conflict`, every 401 and 403 is `refused`, `timed_out` and `cancelled` are their own, `no_majority` and every other 503
(`busy` included) are `unavailable`, and `rate_limited` and `method_not_allowed` are `failed`.

## Versions

A user, group or application carries its version as a strong `ETag`, and so does a group's scope
grant. `PATCH` and `DELETE` on a user, group or application, and `PUT /api/v1/groups/{id}/scopes`,
take `If-Held` with the ETag last read: the change is made only if the node asked still holds that
version, and is `412 lugh.not_held` otherwise, so the client reads again. It is optional; without it
the change is made to whatever the node holds.

`If-Held` says what one node held, and never that nobody else changed it: another node may accept a
change to the same thing at the same moment. Both are then merged. Each field takes its later
change; in a list (an application's redirect addresses, the scopes a group grants) changes to
different items all stand, and an item one of them took out stays out; a removal is final. So
`If-Match` with an ETag, which would promise more, is `400 invalid` here; `If-Match: *` is accepted
and asks for no check.

Policies are written whole with `PUT`, and memberships are `PUT` and `DELETE` on the membership
itself, so both are safe to repeat and take no version.

A write to the directory (a user, a group and the scopes it grants, a membership, an application or a policy) is made on the node that was asked, and answered `200`, `201` or `204` once most of the
cluster's nodes hold it. Where most cannot be reached, or are not heard from in time, the change is
made all the same, and answered `202`: with the record and `"settled": false` beside its fields, or `{"settled": false}` alone where
the answer would be `204`. The change stands on that node, and reaches the others when they meet; it is lost only if that node never
comes back. There is no need to send it again: the same write finds nothing left to change, and its `200` or `204` does not say that the
others hold it. A name, an address or an `api`'s `scope_prefix` is refused as taken (`409`) where this node knows another has it, and
otherwise confirmed afterwards. A new person or group is given its POSIX number afterwards too, where ranges are configured. A user whose name another turned out to have cannot be enabled until they
are given another name: `409 refused`.

## Creating once

`POST` of a user, a group or an application takes a `Change-Id`: 16 random bytes in unpadded base64url, made once for each act of a
person and sent again, with the same body, on every retry of it, to any node. The same again makes nothing more: it is answered `201`
(or `202`) with the record as it now is. An application's `client_secret` is not in that answer, being shown once; where the first
answer was lost, ask for a new one with `POST /api/v1/apps/{id}/secret`. The same `Change-Id` with another body, or for something
since removed, is `409 refused`; while the first request is still being made, `503 timed_out`, to be
sent again under the same `Change-Id`; a `Change-Id` of
another form, or two of them, `400 invalid`. It is the caller's own: another caller's is another act. Without one, every request is an act
of its own, and a retry of a creation that was made is `409 duplicate`.

## Unique values

A user's name and address, a group's name and an `api`'s `scope_prefix` belong to one record each. They are taken on the node that was
asked, and which record has each is decided afterwards. A user, a group and an application therefore always carry `marks`, an array that
says what is to be known of these values, and is empty when each is theirs:

| Mark | Meaning |
|---|---|
| `name_unconfirmed`, `email_unconfirmed`, `prefix_unconfirmed` | In use, and not yet known to be theirs: another node may have given it to another record first. A changed one that turns out to be another's goes back to the one before, and the audit log says so |
| `name_lost` | Another record had the name first, and there was none to go back to: it is new, or another has asked for its old name since. `name` is then a marked one, `alice~0123456789ab`, which nobody can register. A user in that state shows `disabled: true` and cannot sign in or be enabled; a group grants what it did. Another name, by `PATCH`, clears it |
| `email_lost` | Another user had the address first. `email` still shows it, so that whoever administers them sees what to replace, but it signs nobody in here, and is left out of LDAP's `mail` and of the `email` claim |
| `prefix_lost` | Another `api` had the prefix first: this one is not served, and `fault` says so |
| `number_pending` | A person or a group with no POSIX number yet, or whose number turned out to be an older account's, where ranges are configured. It comes once most of the nodes can be reached, unless the range is used up |

Neither a value's confirmation nor a POSIX number changes the `ETag`, so the edit that follows a creation is not refused. A loss does change it.

## Routes

"A session, window" is the person's own signed-in session (never a token) with its
re-authentication window open: a factor proved through `POST /api/v1/me/reauthenticate` in the
last ten minutes. Without it a change is `403 reauthentication_required`. The window is held in
the node's memory, so a restart closes it.

`own` in the table below is any session, any client acting for itself, and a person's token holding at least one `lugh:` scope.

| Method and path | Scope | Does |
|---|---|---|
| `GET /api/v1/me` | own | `{user, scopes, session}`: who the caller is, what it holds, and for a cookie session its `acr`, `auth_time` and `csrf_token`. A client calling for itself has no user and gets `404` |
| `GET /api/v1/me/sessions`, `DELETE /api/v1/me/sessions/{sid}` | own | `{sessions}`, each `sid`, `acr`, `amr`, `signed_in_at`, `last_seen_at`, `current` (the one in use). `DELETE` ends one: `204`, or `404` if it is not theirs; by a token, only at `phr` |
| `POST /api/v1/me/password` | a session | `{current, new}`, through the person's own session only: `204`, and every other session of theirs ends. A token, or a wrong current password, gets `403 forbidden`. The sign-in's back-off applies (`429` while waiting) |
| `GET /api/v1/me/factors` | a session | The person's own factors, as `/api/v1/users/{id}/factors` shows them |
| `POST /api/v1/me/reauthenticate` | a session | `{code}` (a TOTP code) or `{webauthn: {challenge, id, client_data, authenticator_data, signature}}`, each part base64url: proves an existing factor and opens the session's re-authentication window, `200 {expires_in}` (600 seconds). Never the password, never a recovery code; a code is refused where the person's policy is `phr`. `403 refused` for a proof that fails, with the sign-in's back-off (`429` while waiting) |
| `POST /api/v1/me/webauthn/options` | a session | `{purpose}`: `reauthenticate` (the person's credentials allowed) or `register` (a passkey's creation options, ES256 and EdDSA only; needs the window). The challenge is good for this session only, for five minutes, once |
| `POST /api/v1/me/factors/totp` | a session, window | A new TOTP secret, unconfirmed: `201 {id, secret, uri, qr}`, shown this once. `qr` is `{size, modules}`, the QR code's modules row by row as `0` and `1` |
| `POST /api/v1/me/factors/totp/{factor}/confirm` | a session, window | `{code}` from it: `204`; `409 refused` for a wrong code |
| `POST /api/v1/me/factors/webauthn` | a session, window | `{name?, challenge, client_data, attestation_object}`, each part base64url, `name` defaulting to `Passkey`: a passkey registered, `201` with the factor; `409 duplicate` for a credential registered already. An RSA credential is refused |
| `PATCH /api/v1/me/factors/{factor}` | a session, window | `{name}`: a WebAuthn credential renamed (1 to 64 printable bytes): `200` with the factor |
| `DELETE /api/v1/me/factors/{factor}` | a session, window | One factor: `204`; `409 refused` for the last while policy needs one |
| `POST /api/v1/me/factors/recovery` | a session, window | Ten new recovery codes replacing the old: `201 {codes}`, shown this once |
| `GET /api/v1/users/{id}/sessions` | directory.read | A user's live sessions |
| `DELETE /api/v1/users/{id}/sessions` | sessions.write | Ends them all: `{ended}` |
| `GET /api/v1/users` | directory.read | Every user; `?name=` or `?email=` for one |
| `POST /api/v1/users` | directory.write | `{kind?, name, email?, display_name?, given_name?, family_name?}`: `201`, `Location`, `ETag`. `kind` is `person` (the default) or `service`. A person starts not enrolled; a service starts enrolled and never enrols. `given_name` and `family_name` are the OIDC claims and LDAP's `givenName` and `sn`. `Change-Id` as "Creating once" |
| `GET /api/v1/users/{id}` | directory.read | One user. `posix_number` appears once it has been given one |
| `PATCH /api/v1/users/{id}` | directory.write | `{name?, email?, display_name?, given_name?, family_name?, disabled?}`, with `If-Held`. `disabled: true` ends their sessions at once |
| `DELETE /api/v1/users/{id}` | directory.write | With `If-Held`: `204`, and the user, their memberships, password, factors and app passwords are gone and their sessions ended. Final |
| `GET /api/v1/users/{id}/groups` | directory.read | Their groups |
| `GET /api/v1/users/{id}/app-passwords` | directory.read | Their app passwords, `{app_passwords}`: `id`, `name`, `scopes`, `networks`, `created_at`; never the password |
| `POST /api/v1/users/{id}/app-passwords` | credentials.write | `{name, scopes?, networks?}`: a new app password, `201` with `password` shown this once. `scopes` defaults to `lugh:directory.read`. At most 32 per user, 32 scopes and 16 networks each |
| `DELETE /api/v1/users/{id}/app-passwords/{app_password}` | credentials.write | Revokes it alone |
| `GET`, `POST /api/v1/me/app-passwords`, `DELETE /api/v1/me/app-passwords/{app_password}` | own | The same for the caller's own, never with a scope the caller does not hold. Through a session, one with any scope beyond `lugh:directory.read` needs the session at `phr` (`403 phr_required`); a person's token makes or revokes any only at `phr` (`401 phr_required`) |
| `GET /api/v1/users/{id}/factors` | directory.read | Their factors: `id`, `kind`, `confirmed`, `created_at`, `remaining` for recovery codes (absent while it cannot be read), and for a WebAuthn credential its `name`, `aaguid`, `backed_up` and `last_used_at` |
| `DELETE /api/v1/users/{id}/factors/{factor}` | credentials.write | One factor: `204`; `409 refused` for the last while policy needs one |
| `POST /api/v1/users/{id}/factors/reset` | credentials.write | Every factor gone and the user not enrolled, for one who lost them all: `204`, and their sessions end. A person must be at `phr` (a session below it gets `403 phr_required`, a token `401 phr_required`); a client acting for itself may reset |
| `POST /api/v1/users/{id}/enrolment` | credentials.write | A one-time enrolment link: `201 {token, expires_at}`, shown once, valid 72 hours, ending any before it |
| `GET /api/v1/groups` | directory.read | Every group; `?name=` for one |
| `POST /api/v1/groups` | directory.write | `{name, description?}`: `201`, `Location`, `ETag`. `Change-Id` as "Creating once" |
| `GET /api/v1/groups/{id}` | directory.read | One group. `posix_number` appears once it has been given one |
| `PATCH /api/v1/groups/{id}` | directory.write | `{name?, description?}`, with `If-Held` |
| `DELETE /api/v1/groups/{id}` | directory.write | With `If-Held`: the group and its memberships |
| `GET /api/v1/groups/{id}/members` | directory.read | Its members, as users |
| `PUT /api/v1/groups/{id}/members/{user}` | directory.write | Adds them; `204` whether or not they were in it |
| `DELETE /api/v1/groups/{id}/members/{user}` | directory.write | Removes them; `404` if they were not |
| `GET /api/v1/groups/{id}/scopes` | directory.read | The scopes the group grants its members: `{scopes}`, with an `ETag` (`"0"` for a group never granted anything) |
| `PUT /api/v1/groups/{id}/scopes` | policies.write | `{scopes: [...]}`, the whole set, with `If-Held`: each scope one Lugh can grant (Lugh's own, OIDC's, an application's `<prefix>:<name>`, or a topic scope `lir:pub\|sub\|retain:<filter>`), stored sorted and once each, at most 256. Answers `{scopes}` with the new `ETag`. A user's scopes are the union over their groups |
| `GET /api/v1/scopes` | directory.read | `{lugh, oidc}`: the scopes Lugh itself defines. Applications' arrive with applications |
| `GET /api/v1/policies` | directory.read | `{global, groups: [{group, acr}]}` |
| `PUT /api/v1/policies/global` | policies.write | `{acr}`: `urn:lugh:acr:pwd`, `urn:lugh:acr:mfa` or `urn:lugh:acr:phr`; answers as `GET /api/v1/policies` |
| `PUT /api/v1/policies/groups/{id}` | policies.write | `{acr}`, or `{acr: null}` to clear; answers as `GET /api/v1/policies` |
| `GET /api/v1/apps` | directory.read | Every application not removed: `{apps}` |
| `POST /api/v1/apps` | apps.write | Registers one: `201`, `Location`, `ETag`, and `client_secret` when it uses `client_secret_basic`, shown this once and kept only as a hash. The fields are below. `Change-Id` as "Creating once" |
| `GET /api/v1/apps/{client_id}` | directory.read | One application, never its secret |
| `PATCH /api/v1/apps/{client_id}` | apps.write | Any field but `kind` and `scope_prefix`, which never change, with `If-Held`; `enabled: false` disables it |
| `DELETE /api/v1/apps/{client_id}` | apps.write | With `If-Held`. Final: the application stays as a tombstone, so its `client_id` and `scope_prefix` are never used again |
| `PUT`, `DELETE /api/v1/apps/{client_id}/access/{group}` | apps.write | Whether the group's members may sign in to it; answers the application |
| `PUT /api/v1/apps/{client_id}/roles/{group}` | apps.write | `{roles: [...]}`: the application's role names the group maps to, for its audience only; empty clears. At most 32 roles, each 1 to 64 letters, digits and `. _ : -` |
| `POST /api/v1/apps/{client_id}/secret` | apps.write | A new client secret: `201` with the application and `client_secret`, shown once. The one before works for 24 hours more (`previous_secret_expires_at`) |
| `POST /api/v1/ldap/posix/allocate` | directory.write | Numbers every person and group without a POSIX number now, in creation order: `{users, groups}`. `409 refused` when a range is used up, `409 no_majority` when most of the nodes cannot be reached, `503 timed_out` when whether a number was given is not known; those numbered stay so, and it may be asked again. Served only when `ldap.posix.uid_range` and `gid_range` are set ([ldap.md](ldap.md)) |
| `GET /api/v1/keys` | directory.read | `{keys}`, each `kid`, `algorithm`, `created_at`, `signing_from`, `retired_at` (null while live); never their private parts |
| `POST /api/v1/keys/rotate` | keys.write | `{algorithm}`, `ML-DSA-65`, `ES256` or `EdDSA`: `201` with the new key, published now and signing in an hour. The key it replaces stays published until two hours after that. Keys also rotate by themselves after 90 days |
| `GET /api/v1/audit` | audit.read | `?from=` (default 1) and `?limit=` (default 100, at most 1000): `{entries, next}`, `next` null at the end |
| `GET /api/v1/audit/verify` | audit.read | Walks the whole chain: `{intact: true, entries}` or `{intact: false, problem}` |

Times are RFC 3339 in UTC. A factor's `id` is its kind and an instance (`totp-1a2b...`),
never its secret. Lists other than the audit log are not paged: each returns every record in one
response.

## Health

Two routes outside `/api/v1`, for a load balancer or a monitor. They need no credential, and they are on the HTTPS
listener and the mTLS one.

| Method and path | Answers |
|---|---|
| `GET /health` | `200 {"status": "ok"}`: the process answers requests |
| `GET /ready` | `200 {"ready": true}` when the node may be sent traffic, also while it is cut off from most of the others; `503 {"ready": false}` while it starts, drains, or knows that another node it reaches has something of the directory that it has not. Why is in the log |

Each body has that one member: no version, no uptime, no counts. Another method gets `405`. Neither route ever answers
"no": Lugh opens its listeners only after the store has opened and the directory has loaded whole, so a node that is
starting, or that could not start, refuses the connection. Treat a refused connection or a timeout as not ready.
Neither route checks the store again once the node is serving.

## Applications

An application is an OAuth client an administrator registered. Its fields, as `POST` takes them
and every answer shows them:

| Field | Is |
|---|---|
| `client_id` | Made by Lugh: `app_` and 22 random characters. Never used again |
| `name`, `icon_uri`, `home_uri` | Shown on the sign-in and consent pages; the URIs are https |
| `kind` | `web`, `spa`, `native`, `service` or `api`. Never changes |
| `scope_prefix` | An `api`'s: its scopes are `<prefix>:<name>`, and its audience is the prefix. A lower-case letter, then lower-case letters, digits and `-`, at most 32; not `lugh`. Never changes, never reused |
| `client_authentication` | `none` for `spa` and `native` (they use PKCE). `web` and `service` use `private_key_jwt` (with `jwks`: AKP (ML-DSA-65), EC or OKP public keys only, at most 16 KiB), `tls_client_auth` (with exactly one of `tls_client_auth_subject_dn` and `tls_client_auth_thumbprint`), or `client_secret_basic` where `oauth.allow_client_secrets` is on. An `api` may use any of them |
| `redirect_uris`, `post_logout_redirect_uris`, `backchannel_logout_uri` | Matched exactly, except that a `native` app's loopback port is ignored. https only, except `http://127.0.0.1` and `http://[::1]` for a `native` app. At most 16 each. Only for an app with `authorization_code` |
| `grant_types` | Of `authorization_code`, `refresh_token`, `urn:ietf:params:oauth:grant-type:device_code` and `client_credentials`, as the kind allows: `web` the first two and the last; `spa` the first two; `native` the first three; `service` and `api` the last. `refresh_token` needs `authorization_code` or the device grant; every kind but `api` names at least one |
| `scopes` | What it may ask for on a user's behalf, at most 256 |
| `audiences` | Its access tokens' `aud`: `lugh`, or a registered `api`'s prefix. At most 32 |
| `client_scopes` | What it holds itself, calling with `client_credentials` (and only with it), at most 256 |
| `access`, `roles` | Set through their own routes, above |
| `acr`, `max_age` | The least assurance it needs (a full `urn:lugh:acr:*`, or null), and how old a sign-in may be (seconds, at most a year; 0 for any) |
| `token_signing_alg` | What the tokens it reads are signed with: `ML-DSA-65`, the default, or `ES256` for a verifier that has no ML-DSA-65. An `api`'s is for the access tokens with it as an audience. An application registered before 0.9.0 has `ES256` |
| `first_party`, `opaque_access_tokens`, `sender_constraint` | Skip consent; opaque handles rather than JWTs; `none`, `dpop` or `mtls` |
| `lifetimes` | `{access_token, id_token, refresh_idle, refresh_absolute}` in seconds: 300, 300, a day and 30 days unless set. Access and ID tokens live 60 to 3600 seconds; `refresh_idle` is at least 300 and within `refresh_absolute`, which is at most a year |
| `enabled` | False refuses it everywhere |
| `fault` | Set by Lugh, and there only while the application serves nobody though it is enabled: why, in a sentence. Two `api`s registered on nodes that had not heard of each other can want one `scope_prefix`: neither serves until it is decided which has it, and the other never does, so remove that one and register it with another prefix. Changes made apart can also leave fields that do not go together; changing them mends it |
| `created_at`, `updated_at`, `previous_secret_expires_at` | Set by Lugh; the last once a secret has been rotated: when the one before stops working, or stopped |

An application's scope, or an audience, is accepted only once an `api` with its prefix is
registered; so is a group's grant of one.

## Concurrency

At most 256 requests are in flight; past that the answer is `503 busy` with `Retry-After: 1`.
Concurrent writes are safe: of two that take the same name or address at once, one succeeds and
the other gets `409 duplicate`.
