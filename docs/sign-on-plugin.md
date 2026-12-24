# Signing on through Lugh from a service with its own accounts

For a service that keeps its own accounts and offers sign-on through Lugh as an option. Two parts, and most services need only
the first:

| Part | For | State |
|---|---|---|
| [In the browser](#in-the-browser) | People signing in to the service's web app | Built, but for the client's check of a logout token |
| [The credential plugin](#the-credential-plugin) | A service that is handed a password itself (mail, git) | Proposed: nothing here is built |

The service works with neither. Without Lugh configured it offers no Lugh sign-in, and its own accounts sign in as before; with
Lugh configured and unreachable, only sign-on through Lugh stops.

## Who owns what

- **Lugh** owns the person's identity, their factors, and whether they may sign in to this application at all (its allowed
  groups).
- **The service** owns its accounts, what each may do, and its own sessions. A Lugh token never becomes the service's session: it
  proves who the person is, once, and the service then starts a session of its own.

## The link

A link joins one Lugh principal to one of the service's accounts.

- It is keyed by the token's `sub`, the principal's id: it never changes and is never reused. A name, an email address or a
  group is never the key, and all three may change.
- Every site's issuer of one directory gives the same person the same `sub`, so the link holds the directory (the service's
  configured name for that set of issuers) and the `sub`, not the `iss`.
- A principal has at most one account in a service, and an account at most one principal in a directory.

A link is made in one of three ways, and the service says which it allows:

1. **By the account's owner**: signed in to the service by its own means, they choose to link, sign in at Lugh, and the link is
   made to the account they were already signed in to. The pending request records that account; the answer is refused if the
   session it came from has ended or changed account.
2. **By an administrator** of the service, who names the principal's id.
3. **At first sign-in**, where the service allows it: a principal with no link gets a new account. It never attaches to an
   existing one.

An existing account is never linked because an email address or a name matches. Lugh's `email_verified` is always false: it has
not proved that the person reads the address, so a match would hand one person another's account.

Unlinking needs the account to have another way to sign in, or an administrator. It ends the sessions begun through the link.

## In the browser

The code flow with PKCE (RFC 6749 4.1, RFC 7636), as a confidential client, run by the service's own node. The browser holds no
Lugh token.

### Registering

An administrator of Lugh registers the application, of kind `web` ([api.md](api.md)), with:

- its exact `redirect_uri`, on the service's origin;
- `private_key_jwt` as its authentication, with an ML-DSA-65, ES256 or EdDSA key;
- `token_signing_alg` as `ES256` only if what checks its ID tokens cannot check ML-DSA-65 (a build on `lugh_client` 0.8 cannot);
- the scopes `openid`, and `profile` or `email` only if the service shows them;
- the groups allowed to use it, and `acr` as `urn:lugh:acr:phr` if it needs a passkey or security key;
- a `backchannel_logout_uri`, so the service learns when a session ends. Lugh refuses a server with RSA anywhere in its
  certificate chain, so such a service is never told.

The service's clock is kept synchronised: one more than a minute behind refuses every new ID token.

### Configuring

| The service's setting | Is |
|---|---|
| The directory's name | What its links are kept under. Never changed once links exist |
| The issuers | One or more, all of the one directory |
| The client id, and the path of its key | The path only: the key itself is never in the configuration |
| How links are made | Any of the three ways above |

### The flow

1. The person chooses to sign in with Lugh. The node picks an issuer, and `OAuthClient::authorization()` makes the URL with a
   fresh state, nonce and PKCE verifier. The node keeps those three with the issuer, why the request was made (to sign in, or to
   link which account), and where in the app to return. It keeps them for a few minutes, for one use, and any of its nodes the
   browser may come back to can read them.
2. The pending request is tied to the browser by a cookie, `Secure; HttpOnly; SameSite=Lax`. `Strict` would not come back on the
   redirect from Lugh. The service's own refresh cookie stays `Strict`.
3. Lugh signs the person in and redirects to the `redirect_uri`. `OAuthClient::callback()` checks the issuer, the state and any
   error.
4. `OAuthClient::redeem()` exchanges the code and verifies the ID token with the nonce. A code lives 60 seconds, is good once,
   and only at the Lugh node that made it, so it is redeemed at the issuer the request was sent to, never at another.
5. The service finds the link for the ID token's `sub`, or makes one as its settings allow. No link, and none allowed, is a plain
   refusal that says what to do next.
6. It starts its own session, exactly as after a sign-in of its own, and keeps the ID token's `sid` and `sub` with it. The Lugh
   tokens are then dropped.

The place to return to is a path within the service's app, never a URL taken from the request.

### Sessions ending

- **At Lugh**: Lugh posts a logout token to the `backchannel_logout_uri` when the session ends for any reason, a disabled person
  included. The service verifies it, ends the sessions kept under that `sid`, and answers 2xx. `lugh::client` does not check a
  logout token yet: owed by Lugh, so that no service writes its own.
- **The limit**: a logout waiting to be delivered is lost if that Lugh node restarts, and is given up after an hour. So the
  service also bounds a session begun through Lugh by a lifetime of its own, after which the person passes through Lugh again.
- **At the service**: signing out ends the service's session. Ending the Lugh session as well is a separate choice, by
  `/oauth2/logout`.

### What the service must refuse

- An answer with no pending request, or one already used.
- An ID token for another client, from an issuer not configured, or without the nonce sent. `redeem()` does this.
- A Lugh access token at the service's own API, unless the service has registered as an `api` and requires its own scope.
- A token typed or pasted into a page. No page offers a field for one.

## The credential plugin

**Proposed.** For a service that a client hands a name and password to directly: IMAP, POP3, submission, git over HTTPS. It
passes them to Lugh and learns whether they are good. A service whose people sign in only through a browser does not need it.

### What it takes

- Only **app passwords**, each scoped to the service (such as `anghammarad:mail`). A person's main password is never accepted:
  it would skip their second factor.
- An app password may hold any characters. Nothing about its form says what it is.

### How it is delivered

A shared object in a package of its own, loaded at run time by the service's composition root when its configuration names it.
The service neither links Lugh nor depends on its package. The interface is C, so neither side depends on the other's compiler,
C++ library or Dannan release.

### The interface's rules

- One exported function takes the version of the interface the service speaks and answers a table of functions, or nothing when
  it does not speak that version. Each table begins with its size, so a later one may add to its end.
- The service hands the plugin what it needs from outside when it creates it: where to log and how to post a completion to the
  service's executor. The plugin keeps no process-wide state, and creating it twice gives two.
- **Verify** takes the login, the password, the scope, the client's address and a deadline, and returns at once. The address
  is there because an app password may be limited to networks. Its completion is posted exactly
  once, never called inline.
- **Destroy** cancels what is in flight; each gets its completion before destroy finishes. No completion comes after it.
- Memory belongs to the side that made it. What is passed to a call or a completion is good only until it returns.
- No exception crosses the interface. Neither side logs the password, and each wipes its copy.

### What verify answers

| Answer | Means | The service |
|---|---|---|
| Good | The password is right and has the scope; carries the principal's id | Finds the link by that id |
| Refused | Wrong password, no such person, disabled, without the scope or from another network, never saying which | Refuses the sign-in |
| Wait | Too many tries; carries how long | Refuses, and does not ask again before then |
| Unavailable | Lugh could not be asked in time | Says to try later, never that the password is wrong |

A good answer with no link is refused: this path never makes an account or a link. The service may keep an answer only for a
short time it states, and never a refusal caused by an outage.

### What it waits on

- Lugh: a route that verifies an app password for a service principal, and `ApiClient::verify_app_password` over it.
- Lugh: events when a principal changes, so an open connection ends when its owner is disabled. Until then the service checks
  again at an interval it states.
- To settle: whether the plugin carries its own Dannan beside the service's in one process, and how it is kept apart from it.
