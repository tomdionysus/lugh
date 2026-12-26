# The sign-in pages

The pages a browser is sent to, to sign in and to enrol. They are server-rendered HTML, served on
the main listener. An application never links to them: it makes an authorisation request, and Lugh
sends the browser here and back ([oauth.md](oauth.md)). Nor is there anything here for a program
to call; programs use [api.md](api.md). What the pages defend against is in
[threat-model.md](threat-model.md).

They work without JavaScript, except passkeys and security keys, which a browser offers only to a
script. Those are there when `oauth.issuer` is set: the RP ID is the issuer's host and the origin
the issuer's. Without it nobody can reach `phr`.

## The routes

| Route | Is |
|---|---|
| `GET /signin` | The sign-in form. Takes `continue` and `acr`. Someone already signed in, with no `continue`, goes to `/signin/done` |
| `POST /signin` | `login`, `password`, `continue`, `acr`. Wrong: `401` and the form again |
| `GET`, `POST /signin/factor` | The second factor: `code` (TOTP) or `recovery` (a recovery code). When `phr` is required it asks for the passkey or security key and offers no code |
| `GET`, `POST /signin/enrol/{token}` | Where an administrator's enrolment link leads: `password`, `password_again`, at least 12 characters. A refused password does not use up the link |
| `GET`, `POST /signin/enrol/totp` | A new authenticator's secret, and the `code` that confirms it |
| `POST /signin/webauthn/options`, `POST /signin/webauthn` | A passkey or security key (below) |
| `GET /signin/done` | Who is signed in, and the sign-out form |
| `POST /signout` | Ends the session and clears its cookie, with the session's `csrf`; `403` without it |
| `GET /signin/style.css`, `GET /signin/webauthn.js` | The pages' stylesheet and their one script, cached for an hour |

A step opened out of turn, with no sign-in at that stage, goes back to `/signin`. The device page,
`/signin/device`, and consent and logout are OAuth's, in [oauth.md](oauth.md).

**`continue`** says what waits on the sign-in: an authorisation request's identifier, `dashboard`
(then on to `/`), or `device-` and a user code. It is never a URL, and anything else is ignored, so
it cannot send a person to another site.

**`acr`** is the level wanted: `urn:lugh:acr:pwd`, `urn:lugh:acr:mfa` or `urn:lugh:acr:phr`. It
only ever raises what the person's policy asks; an unknown one is ignored.

## A sign-in

1. The name and password, or a passkey alone.
2. The second factor, where policy or `acr` needs one. Someone who came by an enrolment link, or
   root at its first sign-in, enrols one here instead, and is shown their recovery codes once.
3. On to what `continue` named, or `/signin/done`.

Each step that succeeds answers `303` to the next, except where there is something to read first:
new recovery codes, or, after one was used, how many are left. A finished sign-in that returns to
an application may answer with a page that goes on by itself ([oauth.md](oauth.md), "Coming back").

| Answer | When |
|---|---|
| `400` | The form is not one value per name, or is over 8 KiB |
| `401` | A refusal, with the form to try again. After five wrong codes, or 15 minutes, the sign-in is over and starts again at the password |
| `403` | The form's CSRF token is not this visitor's |
| `429` | Too many tries; `Retry-After` says how long to wait |
| `500` | The step could not be completed |
| `503` | A code from the app, or a recovery code, could not be settled among the nodes; the form comes back and says which it was. Either the code was not used and may be typed again, too few nodes being in reach, or no answer came and another code is needed. Neither counts as a wrong code. A passkey or security key needs no agreement and still signs in |

A refusal at the password is the same for an unknown name, a wrong password, a disabled account and
a person not enrolled. The audit log has the reason.

## Limits

- An account has five free failures and a client address twenty; then the wait doubles from a second
  to fifteen minutes.
- Like every open route, the pages take a burst of 30 requests from an address, then 30 a minute.
  Past that the `429` is the API's JSON, not a page.
- An enrolment link lasts 72 hours and works once. A newer link for the same person replaces it.

## Cookies and headers

| Cookie | Is | Lasts |
|---|---|---|
| `__Host-lugh_signin` | The visitor, from the first page. Every sign-in form's CSRF token is made from it | An hour |
| `__Host-lugh_session` | The session, once signed in | 24 hours idle, 30 days at most |

Both are `Secure`, `HttpOnly` and `SameSite=Lax`. A sign-in in progress is held in memory on the
node it started on, so it must finish there: behind a load balancer, keep a visitor on one node. One
that meets a restart starts again at the password.

Every page is `Cache-Control: no-store`, under a `Content-Security-Policy` that allows this origin's
stylesheet and script, forms posted only here, and no framing.

## Passkeys and security keys

`webauthn.js` runs the ceremony in two requests.

`POST /signin/webauthn/options` takes `{"purpose"}` as JSON, with the form's CSRF token in
`X-CSRF-Token`, and gives the options for the browser. The purposes:

| Purpose | Is | User verification |
|---|---|---|
| `passkey` | Signing in with a passkey alone | required |
| `factor` | The second factor, after a password | preferred |
| `enrol` | A new credential, at enrolment | required |

It answers `404 not_found` when WebAuthn is not offered, `403 forbidden` without the CSRF token,
`400 invalid` for another purpose and `409 conflict` at the wrong stage.

`POST /signin/webauthn` is a form: `csrf`, `continue`, `purpose`, and the browser's answer in
base64url: `challenge`, `id`, `client_data`, then `authenticator_data`, `signature` and
`user_handle` to sign in, or `attestation_object` and a `name` (plain text) to enrol. It answers as
the other steps do.

A challenge is good for five minutes, for the visitor it was given to, on the node that gave it, and
for one ceremony that succeeds. Credentials are ES256 or EdDSA; RSA is refused. No attestation is
asked for.

## What a session records

`acr` is the level reached, and `amr` (RFC 8176) what was used: `pwd`; `otp` for a TOTP or recovery
code; `hwk` for a key that stays in its device, `swk` for one that is backed up; and `user` when the
authenticator verified the person.
