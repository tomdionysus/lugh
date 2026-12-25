# Lugh's tokens for a service's admin API

For a service of the stack whose admin API is built on Dannan's admin kit (`dannan/admin/api.h`, from Dannan 0.16.0) and is to
take the tokens people get by signing on at Lugh, the Tir Admin console's among them. [client.md](client.md) describes the
library this is part of; [sign-on-plugin.md](sign-on-plugin.md) is for a service that keeps accounts of its own.

The kit asks one question of whatever credential a request carries: who is this, and what may they do here
(`dannan::admin::Verifier`). `lugh::client::AdminVerifier` (`lugh/client/admin_verifier.h`) answers it for Lugh's access tokens
(RFC 9068), offline: no call to Lugh for each request, only the issuer's public keys, fetched and kept fresh.

## Linking it

It is in `lugh::client`, the static library of the `lugh-dev` package, built on Dannan 0.16.0:

```cmake
find_package(lugh CONFIG REQUIRED)
target_link_libraries(my_service PRIVATE lugh::client)
```

Nothing else: the kit is in `dannan::dannan`, which `lugh::client` links.

## Wiring it

In the service's composition root, with the root's own io context, clocks, environment and TLS lists:

```cpp
lugh::client::RelyingParty::Settings settings;
settings.issuers = {"https://id.example"};   // each Lugh trusted, as its tokens name it
settings.audience = "hearth";                // the service's name at Lugh
settings.tls = tls;                          // client.md, "HTTPS"
settings.keys.logger.emplace(log, "lugh");   // says once when an issuer's keys cannot be read, and when they are again
lugh::client::RelyingParty lugh(io, settings, time, wall, environment);
lugh::client::AdminVerifier who(lugh.verifier(), "hearth");

dannan::admin::Api api(options, who, time, wall, executor, logger);   // options.service is "hearth" too

lugh.start();   // fetches the issuers' keys and keeps them fresh
// ...
lugh.stop();    // the root stops what it started, after the API
```

- `AdminVerifier` borrows the verifier and owns nothing, so there is nothing of its own to start or stop. It is thread-safe and
  never waits: a token is checked on the thread that asks, and the answer is posted to the executor the kit passes, never given
  inline.
- A service that already has a `RelyingParty` for the same issuers uses that one's `verifier()`. The audience is given to
  `AdminVerifier` itself, so the relying party's own may differ.

## The one setting

The service's name, which is three things at once and must be the same in each:

| Where | Is |
|---|---|
| At Lugh | The `scope_prefix` of the service's `api` application: its scopes are `<name>:<what>`, and its audience is `<name>` |
| In `AdminVerifier` | The audience a token must carry, and what a scope must begin with to be handed on |
| In the kit | `ApiOptions::service`, whose routes ask for `<name>:read` and the like |

The issuers come from the service's configuration, never from a token.

## What it answers

| The credential | The kit is told | The request gets |
|---|---|---|
| A token of a trusted issuer, checked, with the service among its audiences | Its `sub`, its scopes that begin `<name>:`, its `acr` and `auth_time`, and its `exp` | What its scopes allow |
| The same with none of the service's scopes | Its `sub` and no scopes | 403 on any route that needs one |
| Anything the token check refuses: not a token, an ID token, a bad signature, another issuer, another audience, expired, a `kid` the issuer's keys do not hold | Nobody | 401 |
| A token bound to a DPoP key or a client certificate (`cnf`) | Nobody | 401 |
| A token of a trusted issuer whose keys have not been read yet | That it cannot say | 503 |

- **Scopes** are handed on exactly as the token carries them, and only the service's own: a token for several audiences carries
  the others' scopes too, and they are not the kit's to weigh. The verifier widens none. The kit does, for one: a
  token holding `<name>:admin` passes every route of that service's API, whatever scope the route names, so grant it as
  that. A route's step-up is still asked of it.
- **Step-up.** A route that asks for a way of signing on (`acr_values`) or a recent one (`max_age`) is answered from the token's
  `acr` and `auth_time`, which a person's token carries. A program's own token (client credentials) has neither, so such a route
  refuses it, which is right: nobody signed on.
- **Expiry.** The token's `exp` is passed on, so an event stream the kit holds open ends when the token does. A request is
  honoured up to a minute past `exp`, the allowance for two clocks.
- **Bound tokens.** The port carries the credential's text alone, so a DPoP proof or a client certificate cannot be checked
  against the token, and taking a bound token without its proof would honour a stolen one. The applications that call the admin
  API are registered with `sender_constraint` `none`.
- **No keys yet.** Until the first fetch from an issuer succeeds, nothing of that issuer's can be told good from bad. The answer
  is 503 and never 401, so a console does not send everyone to sign on again because the service has just started; the refusal
  itself cues the key source to fetch again. Once keys are held, a `kid` they lack is refused as 401, and the keys are looked
  for again in case the issuer has rotated, at most once a minute.
- **What it cannot see** is a revocation, as with any offline check. Lugh's access tokens live 300 seconds unless the
  application sets 60 to 3600; a service that must know at once asks Lugh's introspection instead.
- The reason for a refusal is fixed text for the service's log. It never carries anything of the token, and the kit never sends
  it.

## Registering at Lugh

An administrator of Lugh ([api.md](api.md), "Applications"):

1. Registers the service as an application of kind `api` with `scope_prefix` the service's name. The prefix never changes and
   is never used again.
2. For each application that will call the admin API (the console, a script), adds the service's name to its `audiences` and
   the scopes it may ask for to its `scopes`, or to its `client_scopes` for a program calling as itself. It leaves
   `opaque_access_tokens` off, since an opaque token says nothing to anyone but Lugh, and `sender_constraint` at `none`.
3. Grants the scopes to the groups whose people may use them.

## Testing against it

`lugh/client/testing.h` signs tokens a `Verifier` takes as an issuer's, so a service's tests need no Lugh:

```cpp
namespace lt = lugh::client::testing;
dannan::test::SteppedWall wall{1'800'000'000'000};
const auto key = dannan::identity::SigningKey::generate(dannan::identity::SigningAlgorithm::es256);
lugh::client::Verifier verifier({"https://lugh.example"}, wall);
verifier.set_keys("https://lugh.example", lt::jwks(key, "k1"));
lugh::client::AdminVerifier who(verifier, "hearth");

const auto token = lt::sign_access_token(key, "k1", {{"iss", "https://lugh.example"}, {"sub", "u-17"}, {"aud", "hearth"},
    {"client_id", "console"}, {"exp", 1'800'000'300}, {"jti", "j1"}, {"scope", "hearth:read"},
    {"acr", "urn:lugh:acr:phr"}, {"auth_time", 1'800'000'000}});
```

Leave `set_keys` out to see the 503, and step the wall clock past `exp` to see the 401.
