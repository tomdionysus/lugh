# lugh_client

For a service that keeps its own accounts and offers sign-on through Lugh, read [sign-on-plugin.md](sign-on-plugin.md) first.

`lugh_client` is the C++ library a relying party links to trust Lugh's tokens and to speak to a Lugh issuer: it verifies access
and ID tokens offline, keeps each issuer's signing keys fresh over HTTPS, runs the OAuth 2 and OpenID Connect flows, and calls
the management API.

## Linking it

The library is `lugh::client`, a static library in the `lugh-dev` package (from 0.8.0). It depends on Dannan, Boost and
OpenSSL 3.5, and on nothing of the node's. A consumer links it, never copies Lugh's sources into its build:

```cmake
find_package(lugh 0.8.0 CONFIG REQUIRED)
target_link_libraries(app PRIVATE lugh::client)
```

- **One Dannan.** `find_package(lugh)` finds Dannan's installed package at the release Lugh is built against (`LUGH_DANNAN_REF`,
  0.14.1 for Lugh 0.8.x); the consumer's own Dannan must be that release. A consumer is held to Lugh's minor release before
  1.0.0. A build of Lugh's own sources (an install prefix named by `CMAKE_PREFIX_PATH`) installs the same files with
  `cmake --install`.
- **Boost.JSON.** Its definitions are Dannan's, compiled once in libdannan (`dannan/json/json.h`); `lugh_client` carries none of
  its own. A program that links it, and its own Boost.JSON code, links `dannan::dannan` and never compiles `boost/json/src.hpp`
  or links Boost.JSON's library, or the process carries it twice.
- **Topics.** A broker links `lugh::client_topics` as well, for `may_publish` and `may_subscribe` against topic scopes
  (`topics.h`, `scopes.h`): the `lugh-topics-dev` package, found by `find_package(lugh 0.8.0 CONFIG REQUIRED COMPONENTS
  topics)`, which also finds Lir's `liblir-dev`. A relying party that is no broker leaves it out and links no MQTT.

Public headers are included as `"lugh/client/<name>.h"`. Every call that waits takes a deadline, an executor and a `done`
callback, posted to that executor exactly once and never called inline. Secrets (tokens, a client secret, a PKCE verifier) are
Dannan `Secret`s.

## Verifying tokens

`Verifier` (`verifier.h`) checks tokens offline, on the calling thread, waiting on nothing:

```cpp
// In the program's root, which keeps them alive: Dannan's adapters, one for each algorithm.
const dannan::crypto::openssl::EvpVerifier es256(dannan::crypto::algorithm::es256);
const dannan::crypto::openssl::EvpVerifier ed25519(dannan::crypto::algorithm::ed25519);
const dannan::crypto::openssl::EvpVerifier ml_dsa_65(dannan::crypto::algorithm::ml_dsa_65);
const lugh::client::Verifiers verifiers{es256, ed25519, ml_dsa_65};   // lugh/client/signing.h

lugh::client::Verifier verifier({"https://lugh.site-a.example", "https://lugh.site-b.example"}, wall_clock, verifiers);
auto checked = verifier.verify_access(token, "my-api");   // std::variant<AccessToken, std::string>
```

- Each site's Lugh is its own issuer, so a verifier trusts a list of issuers, each with its own keys. A token's `iss` picks the
  keys and its `kid` the key.
- An access token (RFC 9068) is good when it is a JWS with `typ` at+jwt, ML-DSA-65, ES256 or EdDSA, signed by the key its kid names, from a
  trusted issuer, with `sub`, `client_id` and `jti`, inside its lifetime (`exp`, and `nbf` when present, a minute's skew either
  side), with the audience asked for among its audiences, and with a `cnf`, if it has one, that binds it to a key (`jkt`) or a
  certificate (`x5t#S256`). The caller checks the binding against the request: a DPoP proof by that key, or that certificate on
  the connection.
- An ID token (OpenID Connect Core 3.1.3.7) is good for a client when it has `typ` JWT, a `sub`, the client among its audiences,
  `azp` naming the client when there are several audiences or any `azp` at all, `exp`, and `iat` not in the future
  (a minute's skew on each), and the nonce the client sent. A relying party's clock is kept synchronised: one more than a
  minute behind refuses every new ID token.
- A refusal says why, in words a person can read. Two of them tell a key source to look again: "no keys yet for its issuer" and
  "no key with its kid". A token from an issuer not trusted is refused as "not from an issuer trusted".
- What offline verification cannot see: a revocation. A token is honoured until its `exp`; Lugh's access tokens live 300 seconds
  unless the application sets 60 to 3600. Introspection is the online question.

## Keeping keys fresh

`HttpsKeySource` (`key_source.h`) fills a verifier's keys:

```cpp
lugh::client::HttpsClient https(io_context, steady_time, environment, tls);   // "HTTPS" below; the system's roots, or a CA bundle
auto keys = lugh::client::HttpsKeySource::make(verifier, https, executor, steady_time, {});
keys->start();
```

- For each issuer it reads `<issuer>/.well-known/openid-configuration`, which must name that issuer and an https `jwks_uri`, then
  the JWKS, into the verifier.
- It fetches at start, then hourly, and when a token is refused for a kid the keys lack or an issuer with no keys, at most once a
  minute per issuer, so a stream of forged kids costs one fetch a minute.
- A failure keeps the keys already held and is tried again after a backoff of 5 seconds doubling to 5 minutes. `status()` shows
  each issuer as waiting for its first keys, fresh, or stale, with its failures and last error; `refresh_now()` fetches every
  issuer at once; `stop()` ends the schedule, and the verifier keeps its keys.
- The settings (`refresh`, `missing_gap`, `first_backoff`, `most_backoff`, `fetch_deadline`) change those times.

## Relying party helpers

`relying_party.h` puts the pieces together:

- `RelyingParty` is the verifier and the key source together, for one audience: `verify(token)` or
  `verify_header(authorization)`, `status()`, `start()` and `stop()`.
- `TokenSource` keeps a service's own client-credentials token: fetched at start and again at two thirds of its life (never
  sooner than 10 seconds), trying the next issuer in order after a back-off of 5 seconds doubling to 5 minutes; `current()`
  answers at once.
- `discover()` reads an issuer's endpoints, and `bearer_token()` takes the token from an `Authorization` value of at most 16 KiB.

## HTTPS

`HttpsClient` (`https.h`) is the library's HTTPS: GET, POST, PATCH, PUT and DELETE, with headers and a body, answering the
status, type, caching, ETag and a body of at most 64 KiB. The server's certificate and name are always verified, with no way to
turn that off; a redirect is an answer, never followed. It speaks TLS 1.2 or later, and refuses a server with RSA anywhere in its
certificate chain, root included, with no setting to allow it. Given a certificate chain and key, it presents them when a server
asks (RFC 8705); for Lugh's mTLS endpoints it must be ML-DSA, ECDSA or Ed25519, since Lugh takes no RSA one. Each request is one
connection made by Dannan's `StreamConnector`. The roots (a PEM bundle, or the system's, found through the environment it is
given) and the client's certificate are read once when the client is made, so a bad path is an error then, not at the first
request.

A program that already holds a Dannan `listen::ClientTrust` lends it instead, `HttpsClient https(io_context, steady_time, tls,
trust);`, so its roots are read once for all its clients. `RelyingParty` and the rest take that client as their `Https`.

The client makes none of what it depends on; the program's composition root hands it in:

| Argument | What it is |
|---|---|
| `time` | Dannan's `contract::TimeSource`, which bounds a connection's close. It outlives the client |
| `environment` | Dannan's `config::Environment`: where the system's roots are (`SSL_CERT_FILE`, `SSL_CERT_DIR`), read when no bundle is named |
| `tuning` | Dannan's `listen::TlsTuning`: the key exchange groups and signature algorithms every connection offers |

The lists in `tuning` are required, and are the root's Suite's (`suite.tls.groups`, `suite.tls.signature_algorithms`: the
hybrid ML-KEM exchange and ML-DSA). That alone reaches a Lugh node whose certificate is ML-DSA. An issuer with an ECDSA or
Ed25519 certificate, which is every certificate a public authority issues today, also needs the classical signature algorithms
after the Suite's and a `classical.peer` Relaxation; one whose TLS has no ML-KEM needs the classical groups and a
`classical.groups` Relaxation; a client certificate of its own that is ECDSA or Ed25519 needs `classical.certificate`; each
needs `classical.logger`. Each connection that uses one logs a warning naming it, and a
Relaxation set to refuse turns the connection away instead. `RelyingParty` takes the same three: `time` and `environment` as
arguments, the tuning as `Settings::tls`.

```cpp
dannan::listen::TlsTuning tls;
tls.groups = suite.tls.groups + ":X25519:P-256";
tls.signature_algorithms = suite.tls.signature_algorithms + ":ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ed25519";
tls.classical.logger.emplace(log, "tls");
tls.classical.groups = dannan::crypto::Relaxation{"issuer.groups", "a classical key exchange with the issuer"};
tls.classical.peer = dannan::crypto::Relaxation{"issuer.peer", "the issuer's ECDSA certificate"};
lugh::client::HttpsClient https(io_context, steady_time, environment, tls);
```

## The flows

`OAuthClient` (`oauth_client.h`) is built from an issuer's endpoints, read from its discovery document
(`Endpoints::from_discovery`, which refuses a document that is not the issuer's or lacks https authorization and token
endpoints), and the client's identity. The constructor throws `std::invalid_argument` for an empty `client_id`, or a method
without its key, secret or certificate. Its last argument is Dannan's `crypto::Entropy`, from the root (`suite.entropy`), which
its states, nonces, PKCE verifiers and `jti`s are drawn from; `TokenSource::make`, `ApiClient` (before its DPoP key) and
`dpop_proof` (first) take the same one. It outlives them all. `RelyingParty` takes the `Verifiers` of "Verifying tokens" straight
after its wall clock, and `TokenSource::make` last.

A key the program signs with (`private_key_jwt`, DPoP) is a `SigningKey` (`signing.h`) over Dannan's `Signer`, which outlives it:
`SigningKey::generate(signer)`, or `SigningKey::from_pkcs8(signer, der)`, which throws `std::invalid_argument` for a key that is not
the signer's algorithm's. The root makes the signer: `dannan::crypto::openssl::EvpSigner(dannan::crypto::algorithm::es256, entropy)`,
or `ed25519`.

| How the client authenticates | `ClientIdentity::Method` |
|---|---|
| A public client: its `client_id` only | `none` |
| An assertion signed by its key, for the token endpoint, a minute's life, a fresh `jti` (RFC 7523) | `private_key_jwt` |
| Its id and secret in the Authorization header, each form-encoded (RFC 6749 2.3.1) | `client_secret_basic` |
| The certificate its `HttpsClient` presents, on the issuer's mTLS endpoints (RFC 8705) | `tls_client_auth` |

- **Authorisation code** (RFC 6749 4.1, RFC 7636): `authorization()` makes the browser's URL with a fresh state, nonce and PKCE
  verifier (S256), which the caller keeps; `pushed_authorization()` pushes the request first (RFC 9126) and leaves only the
  `request_uri` in the URL. `callback()` checks the browser's return for the issuer (RFC 9207), the state and any error, and
  answers the code; `redeem()` exchanges it and verifies the ID token with the nonce.
- **Refresh**: `refresh()`; Lugh rotates refresh tokens, so the answer's refresh token replaces the old one.
- **Client credentials** (RFC 6749 4.4): `client_credentials()`.
- **Device** (RFC 8628): `device_authorization()` begins it and gives the code the person types; `device_tokens()` polls every
  interval, the first one interval after the call (5 seconds if the issuer names none), five seconds more after each
  `slow_down`, until tokens come, the issuer refuses (`access_denied`, `expired_token`), or the code expires (refused,
  `expired_token`).
- **DPoP** (RFC 9449): with `ClientIdentity::dpop_key`, every token request carries a proof, so the tokens are bound to the key;
  `dpop_proof_for()` makes the proof for a resource request, sent with `Authorization: DPoP <token>`. Lugh asks for no DPoP
  nonce.
- **Certificate-bound tokens**: a client with `certificate_bound` set calls the mTLS endpoints, so its certificate binds the tokens.
- **Introspection** (RFC 7662) and **revocation** (RFC 7009): `introspect()` and `revoke()`. A public client may not introspect.

A refusal from the issuer reads `<error>: <error_description>`, its OAuth error code first.

## The management API

`ApiClient` (`api_client.h`) calls a node's `/api/v1` with an access token, as Bearer or, with a DPoP key, as DPoP with a proof
per call. Its base URL is https and, for DPoP, exactly the node's `oauth.issuer`. A write to an existing record sets
`ApiCall::if_match` to the ETag last read (or `*`). The answer carries the status, the JSON body and the ETag. The API's errors
come back as faults by their code: `not_found`; `changed` as `conflict` (another wrote first: read again); `duplicate`; `invalid`
and `if_match_required` as `invalid`; `refused`, and any 401 or 403, as `refused`; `timed_out`; `cancelled`; any 503 as
`unavailable`; anything else, 429 included, as `failed`. The routes are in [api.md](api.md).
