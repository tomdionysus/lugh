# Lugh - The Directory

[![Release](https://img.shields.io/github/v/tag/tomdionysus/lugh?sort=semver&label=release)](https://github.com/tomdionysus/lugh/tags)
[![CI](https://github.com/tomdionysus/lugh/actions/workflows/ci.yml/badge.svg)](https://github.com/tomdionysus/lugh/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/tomdionysus/lugh/graph/badge.svg)](https://codecov.io/gh/tomdionysus/lugh)
[![CodeQL](https://github.com/tomdionysus/lugh/actions/workflows/codeql.yml/badge.svg)](https://github.com/tomdionysus/lugh/actions/workflows/codeql.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

Lugh is a directory and single sign-on service. It holds people, services and groups, signs
people in with a password and a second factor or with a passkey, and tells other systems who
someone is and what they may do. Applications use OAuth 2 and OpenID Connect, older software
uses LDAP, and administrators use a web dashboard or the management API.

Developed with substantial use of AI-assisted implementation. If this troubles you greatly,
there are [many alternatives](https://en.wikipedia.org/wiki/List_of_single_sign-on_implementations).
GPL-3.0-or-later; see [`LICENSE`](LICENSE).

**Status:** version 0.8.1. Each node is its own directory; nodes sharing one directory as a
cluster is the work in progress. What each release changed: [CHANGELOG.md](CHANGELOG.md).

## Install

Lugh is packaged for Debian 13 (trixie) on arm64 and amd64, in the tomcully.com apt repository:

```bash
sudo curl -fsSLo /etc/apt/sources.list.d/tomcully.sources https://tomcully.com/apt/tomcully.sources
sudo apt update
sudo apt install lugh
```

This installs `lugh-node`, its configuration in `/etc/lugh`, the dashboard and the systemd
unit, and makes the `lugh` system user. The service is installed disabled: it needs a
certificate and a keyring before it can start. On another system, build it from source (below).

## First use

1. **The certificate.** Put the node's TLS certificate chain and key in `/etc/lugh/tls/` as
   `cert.pem` and `key.pem`, readable by the `lugh` group. The chain must be ML-DSA, ECDSA (P-256)
   or Ed25519 from leaf to root: Lugh refuses a certificate with an RSA key or signature. Lugh
   serves TLS 1.3 only, with no plaintext listener.

2. **The issuer.** In `/etc/lugh/config.yaml`, set `oauth.issuer` to the https URL people and
   applications reach the node at, with no trailing `/`. Until it is set, `lugh-node` refuses to
   run and says so:

   ```yaml
   oauth:
     issuer: "https://login.example.com"
   ```

3. **The keyring.** Make the node's keyring, and seal its master key with `systemd-creds` (to
   the TPM where there is one). The key goes through the pipe and is never written to disk in
   clear:

   ```bash
   sudo -u lugh lugh-node init \
     | sudo systemd-creds encrypt --name=lugh-master-key - /etc/credstore.encrypted/lugh-master-key
   ```

   This also makes the user `root`, in the group `administrators`, and prints root's password
   once on the terminal. Lugh keeps only its hash. If the encrypt step fails, delete
   what is in `/var/lib/lugh`, all of it that init's own, and run it again: init never replaces a keyring. Name no other node
   in `cluster.bootstrap` yet: init begins a new directory, and is refused where there is one to join.

4. **Start it.**

   ```bash
   sudo systemctl enable --now lugh
   curl -s https://login.example.com/health
   ```

   The unit runs as `lugh` on port 443 and writes only to `/var/lib/lugh`.
   `systemctl reload lugh` rereads renewed certificate files.

5. **Sign in as root.** Browse to the node and sign in as `root` with the password from step 3.
   Lugh then asks for a second factor: enrol a passkey or security key. The dashboard's
   administration needs a passkey sign-in, so an authenticator app (TOTP) alone is not enough
   for root. Passkeys need `oauth.issuer` set (step 2): its host is the passkeys' domain.

6. **Add people.** In the dashboard, make each user and send them the one-time enrolment link
   it gives: they set their own password and second factor, so no administrator ever knows a
   password. Put administrators in `administrators`.

7. **Connect applications.** Register each application in the dashboard with its exact
   redirect URIs, the groups that may use it and the roles it maps them to. Applications
   find everything else at `https://login.example.com/.well-known/openid-configuration`
   ([docs/oauth.md](docs/oauth.md)).

If no administrator can sign in any more, `lugh-node recover` on the host gives one a new enrolment link
([docs/packaging.md](docs/packaging.md), "Taking an account back").

For software that only speaks LDAP (mail servers, NAS boxes, VPNs, PAM), set `ldap.listen.port`
(LDAPS) or `ldap.starttls.listen.port`, and `ldap.base_dn` ([docs/ldap.md](docs/ldap.md)).

## Configure

Settings come from `/etc/lugh/config.yaml`, then `/etc/lugh/secrets.yaml` (for secrets, readable
by the service only), then `LUGH_*` environment variables, then the command line, each overriding
the one before. The installed `config.yaml` holds every setting a node runs with, and describes
each; `systemctl restart lugh` after editing it; `lugh-node --help` lists
them with their flags. Unknown keys are warned about, and a bad value stops the start, naming
the setting and where it came from. The master key is in none of them: it is the systemd
credential `lugh-master-key`, or, after `lugh-node init --passphrase`, a passphrase typed at every
start.

## What it does

- **Directory:** people, services and groups. Names and addresses are unique regardless of
  case. A removed identity's identifier is never reused.
- **Sign-in:** Argon2id passwords with a minimum length and an optional breached-password
  list; TOTP; passkeys and security keys (WebAuthn, ES256 and EdDSA), including passkey
  sign-in with no name typed; recovery codes. A policy per group says how strongly a person
  must have signed in: `pwd`, `mfa` or `phr` (phishing-resistant, WebAuthn only).
- **OAuth 2 and OpenID Connect:** authorisation code with PKCE, client credentials, refresh
  token rotation and the device grant; PAR, DPoP and mTLS-bound tokens; introspection,
  revocation, discovery and JWKS; ID tokens and userinfo; step-up; RP-initiated and
  back-channel logout. No implicit or password grant. Lugh redirects only to registered
  addresses ([docs/oauth.md](docs/oauth.md)).
- **Management API:** `/api/v1` for users, groups, memberships, factors, enrolment links,
  policies, applications and the audit log ([docs/api.md](docs/api.md)).
- **Dashboard:** served by the node, on the same API. Everyone manages their own factors,
  sessions and app passwords there.
- **LDAP:** bind, search, compare and mapped writes over Lugh's own directory, for software that
  speaks nothing else ([docs/ldap.md](docs/ldap.md)).
- **Audit:** a hash-chained log of every change, verifiable end to end and exportable.
- **A C++ library,** `lugh_client`, that makes a C++ program a relying party: token
  verification against each issuer's keys, the code, refresh, client credentials and device
  flows, and a management API client ([docs/client.md](docs/client.md)).

## Build from source

Debian 13 or similar, with a C++20 compiler, CMake 3.24 or later, Ninja, OpenSSL 3.5, yaml-cpp,
GoogleTest and libldap (the last two for the tests), and Node 20 for the dashboard. Lugh links the
stack's packages from the tomcully.com apt source: [Dannan](https://github.com/tomdionysus/dannan)
(`libdannan-dev`, which brings its Boost) and [Dagda](https://github.com/tomdionysus/dagda)
(`libdagda-dev`) and [Lir](https://github.com/tomdionysus/lir) (`liblir-dev`, its MQTT codec), at
the versions `CMakeLists.txt` pins.

```bash
cmake --preset debug && cmake --build build
./build/lugh_tests
```

A development node on port 8443, with a self-signed certificate for `localhost`:

```bash
tools/lugh_dev_cert.sh && tools/lugh_dev_init.sh
CREDENTIALS_DIRECTORY=config/dev/credentials ./build/lugh-node --config config/config.yaml
```

The dashboard: `npm ci && npm run build` at the top of the repository. The Debian package:
[docs/packaging.md](docs/packaging.md).

## Documentation

| Document | What |
|---|---|
| [docs/oauth.md](docs/oauth.md) | OAuth 2 and OpenID Connect for application developers |
| [docs/signin.md](docs/signin.md) | The sign-in pages |
| [docs/api.md](docs/api.md) | The management API |
| [docs/ldap.md](docs/ldap.md) | The LDAP front end |
| [docs/client.md](docs/client.md) | The C++ relying-party library |
| [docs/sign-on-plugin.md](docs/sign-on-plugin.md) | Sign-on through Lugh for a service with its own accounts |
| [docs/architecture.md](docs/architecture.md) | How Lugh works |
| [docs/threat-model.md](docs/threat-model.md) | What Lugh defends against, and how |
| [docs/packaging.md](docs/packaging.md) | Building and what the package installs |
| [man/lugh-node.8](man/lugh-node.8) | The `lugh-node` manual page |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Conventions and tests for contributors |

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Project map

[`LLMS.yaml`](LLMS.yaml) describes this project for people and for AI agents:
what it is, how to integrate with it, the standards it follows and where the
documentation is.
