# OAuth 2 and OpenID Connect

What Lugh does as an authorisation server, for someone writing an application against it or
running it. The routes that register applications are in [api.md](api.md); the C++ client
library is in [client.md](client.md).

## Turning it on

Nothing here but `GET /oauth2/jwks` is served until `oauth.issuer` is set. Without it the node
warns and serves the sign-in pages and the API alone, takes no access tokens at the API, and
offers no passkeys, since their domain is the issuer's host; so nobody can reach `phr`.

| Setting | Is |
|---|---|
| `oauth.issuer` (`--oauth-issuer`, `LUGH_OAUTH_ISSUER`) | The issuer, an https URL with no query, fragment or trailing `/` |
| `oauth.allow_client_secrets` | Whether an application may use `client_secret_basic`. Off by default |
| `mtls.listen.port` (`--mtls-listen-port`, `LUGH_MTLS_LISTEN_PORT`) | A second listener that asks for client certificates, for `tls_client_auth` and tokens bound to a certificate. 0 for none. The metadata names its endpoints in `mtls_endpoint_aliases` |
| `mtls.tls.ca` | The CA a client certificate must chain to for its subject DN to name an application; without it only a certificate's thumbprint does. The node does not start if it holds an RSA key or signature |
| `oauth.outbound_ca` | The roots an application's certificate must chain to when Lugh posts to it; the system's when not set. It changes the roots, never whether they are checked. A server with RSA anywhere in its chain is refused |

## The endpoints

| Route | Is |
|---|---|
| `GET /.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` | The metadata (OIDC Discovery, RFC 8414) |
| `GET /oauth2/jwks` | The public signing keys |
| `GET /oauth2/authorize` | The authorisation request; on to sign-in or consent if needed |
| `POST /oauth2/par` | A pushed authorisation request (RFC 9126); the `request_uri` lives 60 seconds and is used once |
| `POST /oauth2/token` | `authorization_code` with PKCE, `refresh_token`, the device code, `client_credentials` |
| `POST /oauth2/device`; `GET`, `POST /signin/device` | The device grant (RFC 8628): a code lives 600 seconds and is polled every 5; and where its user, signed in at the level the application needs, approves it |
| `POST /oauth2/revoke` | A refresh token's family, or an access token (RFC 7009) |
| `POST /oauth2/introspect` | Whether a token is active, and its claims (RFC 7662): an access token for the client that holds it or an `api` among its audiences, a refresh token for its client. A public client cannot introspect |
| `GET`, `POST /oauth2/userinfo` | The person's claims, for an access token with `openid` |
| `GET`, `POST /oauth2/logout` | RP-initiated logout |

## An authorisation request

Only an administrator registers an application. `redirect_uri` must match a registered one
exactly; a `native` app's `http://127.0.0.1` and `http://[::1]` may differ in the port (RFC
8252). PKCE with `S256` and a `state` are required of everyone, and `nonce` with `openid`.
`response_mode` is `query`; a `request` object is refused (`request_not_supported`): push the
request with PAR instead. `prompt` (`none` alone, or `login` and `consent`), `max_age` and
`acr_values` (the highest level Lugh knows) are honoured.

A request whose client or redirect URI cannot be trusted is refused on a page of Lugh's and is
never sent anywhere. Every other refusal goes back to the client with its `state` and `iss` (RFC
9207).

A request with no good enough session goes through the sign-in pages and resumes. A request
needing `phr` (the application's `acr`, or `acr_values`) asks for a passkey or security key, and
offers no code. Only members of the groups the application allows get a code. A third-party
application is asked about only the scopes the person has not allowed it before, or every time
with `prompt=consent`; a first-party one is not asked about.

**Coming back.** A plain request is answered with a `303`. After a form (a consent answered, or a
sign-in finished) the answer is a page that goes on by itself and carries a link. The client sees
the same request to its redirect URI either way.

Codes live 60 seconds, are redeemed once, and only on the node that made them.

## Client authentication

| `client_authentication` | For |
|---|---|
| `none` | `spa` and `native`: public, with PKCE |
| `private_key_jwt` | Any confidential client. The assertion's `aud` is the issuer or the endpoint it is sent to; it has a `jti` and expires within ten minutes. One replayed to the node that saw it is refused |
| `tls_client_auth` | Through `mtls.listen.port`, by subject DN (under `mtls.tls.ca`) or by thumbprint. RSA certificates are never taken: a client that can sign only with RSA presents none, and one that sends an RSA certificate anyway fails the handshake |
| `client_secret_basic` | Only where `oauth.allow_client_secrets` is on, and only in the `Authorization` header; `client_secret` in the body is refused. A rotated secret works until it expires |

## Tokens

Lugh signs its tokens with ML-DSA-65 (RFC 9964: `kty` `AKP` in the JWKS), unless the application that
reads the token is registered with `token_signing_alg` `ES256`, because its verifier has no ML-DSA-65:

- ID tokens and logout tokens go by the record of the application they are for.
- An access token goes by the record of each registered `api` among its audiences, and is ES256 if any of
  them says so, or is no longer registered. With no audience, or for the audience `lugh`, it goes by the
  record of the application that asked.

An application registered before 0.9.0 is on ES256 until an administrator changes it; a new one is on
ML-DSA-65. Each ES256 token is taken under the Relaxation `tokens.es256`, with one warning in the log.
Where `tls.relaxations.tokens.es256.refuse` is set, such an application gets no tokens, no code or refresh
token of its is spent in finding that out, and the metadata lists ML-DSA-65 alone. An ML-DSA-65 signature
is 3309 bytes, so a token is about 5 KiB: a proxy or a server that limits a header must allow for it.

An EdDSA key is also kept and published, but signs nothing. A client's own assertions and its DPoP proofs may
be signed with any of the three. A new key is published an hour before it signs, and the one it replaces stays
published two hours after. Keys rotate by themselves after 90 days.

**Access tokens** are JWTs of RFC 9068 (`typ` `at+jwt`): `iss`, `sub`, `aud`, `client_id`, `exp`,
`iat`, `nbf`, `jti`, `scope`, `cnf` when the token is bound, and for a person `acr`, `amr`,
`auth_time` and `sid`. The audiences are the application's, or its own `client_id` if it
registered none. A client acting for itself (`client_credentials`, confidential clients only)
has its `client_id` as `sub`, and gets all its client scopes when it asks for none. Scopes are cut
to what the audiences can use. A token verifier needs the JWKS and nothing else from Lugh.

An application registered with `opaque_access_tokens` gets a random handle (`lo_...`) in its place,
which says nothing to anyone but Lugh. A resource server reads it at `/oauth2/introspect`, which
answers the same claims; it is good at userinfo, and it is bound, revoked and expires as a JWT is.
`/api/v1` takes JWTs only.

**ID tokens** (`typ` `JWT`): `iss`, `sub`, `aud`, `azp`, `exp`, `iat`, `auth_time`, `nonce`, `acr`,
`amr`, `sid`, `at_hash`, the claims `profile`, `email` and `groups` allow, and the application's
roles for the person's groups. `at_hash` is over SHA-256 whichever key signs: no document names a hash
for ML-DSA-65 there. Role mappings appear in the ID token and userinfo, not in access
tokens. `email_verified` is always false: Lugh has not proved the person reads the address. `email` and
`email_verified` are absent where the address turned out to be another person's (`docs/api.md`, "Unique values").

**Refresh tokens** go to an application registered with the `refresh_token` grant, from the code
and device grants, and only when the request asked for `offline_access` (OpenID Connect Core
section 11); the application must list `offline_access` among its scopes. They are single use: each refresh gives a new one, and using an old one ends
the whole family. A family ends with the session it came from. A refresh may narrow the scopes
and never widens them, and gives no new ID token.

**Lifetimes**, per application: access and ID tokens 60 to 3600 seconds, 300 by default; refresh
tokens at least 300 seconds idle (a day by default) and at most a year in all (30 days by
default).

**Sender constraint**, per application: `dpop` requires a DPoP proof at the token endpoint and
binds access and refresh tokens to its key (RFC 9449, token type `DPoP`); `mtls` binds access
tokens to the client's certificate (RFC 8705), and every token request must come through the
mTLS endpoint. A client with neither that sends a DPoP proof anyway gets DPoP-bound tokens.

## Sessions

The cookie is `__Host-lugh_session`. A session lasts 24 hours idle and 30 days at most. It ends
at sign-out, at logout, when an administrator or its owner ends it, when its owner changes their
password (all but the one they did it through), and when they are disabled, removed or have their
factors reset. Scopes a session carries are read again every minute. The routes that list and end
sessions are in [api.md](api.md).

## Signing out

`/oauth2/logout` takes `id_token_hint`, `client_id`, `post_logout_redirect_uri` and `state`.

- An `id_token_hint` for this session ends it at once. An expired one is still good.
- Anything less asks the person, on a page whose answer carries the session's CSRF token.
- A hint that does not verify, or that disagrees with `client_id`, is refused on a page of Lugh's.
- `post_logout_redirect_uri` needs a hint or a `client_id` to say whose it is, and must be
  registered exactly. One that is not is refused and never followed.

**Back-channel logout** (OIDC Back-Channel Logout 1.0). When a session ends, however it ends, each
application signed in through it that registered a `backchannel_logout_uri` is posted
`logout_token=<JWT>`. The token has `typ` `logout+jwt`, lives two minutes, and carries `iss`,
`aud`, `sub`, `sid`, `iat`, `exp`, `jti` and `events`, and never a `nonce`. Verify it against the
JWKS, and answer with any 2xx.

Anything else, or no answer, is tried again after 30 seconds, then with the wait doubling, for an
hour. A redirect is not followed and does not count as delivered. The certificate and the name are
always verified, and a server with RSA anywhere in its chain is refused, so it is never told. The
audit log records `logout.backchannel` and `logout.backchannel.failed`.

## What is held on one node

These are in one node's memory, and a restart forgets them:

- codes, pushed requests, authorisation requests waiting on a sign-in or consent (15 minutes),
  and device grants;
- the client assertions and DPoP proofs already seen, so a replay is refused only by the node
  that saw the first;
- the revocation of an access token, so an access token stopped on one node is good at another
  until it expires;
- what stands behind an opaque access token, so a restart ends it and the client refreshes;
- back-channel logouts waiting to be delivered.

Sessions, refresh tokens and signing keys are in this node's store, consents and applications in the directory's space, and all
of them survive.

## Not offered

Dynamic client registration, front-channel logout, request objects, the `claims` parameter, and
the implicit and password grants.
