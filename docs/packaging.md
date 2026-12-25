# Packaging

Lugh is packaged for Debian trixie as `lugh` (the service, its configuration, the dashboard, the
systemd unit, the manual page and these documents), `lugh-dev` (`lugh_client`, a static library,
its headers and `find_package(lugh)`), `lugh-topics-dev` (`lugh_client_topics` and its header, the
`topics` component, depending on `lugh-dev` and `liblir-dev`) and `lugh-dbgsym`. A relying party links
`lugh-dev` ([client.md](client.md)). The packages are built with debhelper from `debian/`, driving the CMake
build; the CMake install rules decide where every file goes (`LUGH_INSTALL_LAYOUT=debian`).

## Building

On Debian trixie with the tomcully.com apt source added (for `libdannan-dev` and `libdagda-dev`),
natively for the machine's architecture, from a git checkout:

```sh
sudo curl -fsSLo /etc/apt/sources.list.d/tomcully.sources https://tomcully.com/apt/tomcully.sources
sudo apt update
sudo apt install dpkg-dev
sudo apt build-dep ./
tools/build-deb.sh
```

The package is written to `build-deb/`. The dashboard is built inside the build (`npm ci` at the
top, which fetches its dependencies, `tir-admin-ui` from its tag on GitHub among them).
The tests run inside it too, as `debian/build/lugh_tests --gtest_brief=1`;
`DEB_BUILD_OPTIONS=nocheck` skips them.

The arm64 packages are built on the maintainer's build machines. The amd64 ones come from the `deb` workflow on
GitHub (`.github/workflows/deb.yml`), started by hand with a release's version: it builds that tag with the same
script, tests included, and keeps the packages as the run's artifact. It signs and publishes nothing.

Once a release is served, the `install-test` workflow (`.github/workflows/install-test.yml`, started by hand with the
version) tests it on both architectures: it installs the packages from the live repository in a clean trixie container
with systemd, follows the README's first use, and builds a program on each client library. By hand, on a host whose docker
allows a privileged container: `tools/install_test/container.sh x.y.z`.

## Dependencies

Lugh links Dannan's and Dagda's shared libraries (`${shlibs:Depends}`); nothing is bundled. It
builds against `libdannan-dev` (>= 0.16.0, << 0.17), with the Boost that package names
(`dannan-boost1.92-dev`), `libdagda-dev` (>= 0.9.0, << 0.10), `liblir-dev` (>= 0.2.1, << 0.3), Lir's MQTT codec, and
OpenSSL 3.5 or later. The `lugh` package also depends on `dannan-tools`, for `dannan-custody`, which an upgrade across
a custody version needs with the node stopped ("Upgrading from 0.8 to 0.9.0", below).
The tests also need GoogleTest and GoogleMock, `libldap-dev` and `openssl`. The build fetches nothing.

## Versions

The version comes from `git describe`. The tag `0.7.0` gives `0.7.0`; a build three commits later
gives `0.7.0+git3.gabc1234`, which sorts after `0.7.0` and before `0.7.1`; uncommitted changes add
`.dirty`. Where no tag is reachable, the version is the tree's and the commit,
`0.7.0+git.gabc1234`. A build of a tag must match `project(lugh VERSION ...)` in `CMakeLists.txt`,
or the script refuses it. Only builds of a tag are released.

## What the package installs

| Path | What |
|---|---|
| `/usr/bin/lugh-node` | the service, `lugh-node init` and `lugh-node recover` |
| `/etc/lugh/config.yaml` | the configuration, a conffile, root's and readable by the `lugh` group |
| `/etc/lugh/secrets.yaml` | made empty by the postinst if absent, never part of the package |
| `/etc/lugh/tls/` | for the operator's `cert.pem` and `key.pem` |
| `/etc/credstore.encrypted/` | made 0700 by the postinst, for the sealed master key |
| `/usr/share/lugh/dashboard/` | the dashboard's build, served by the node |
| `/usr/lib/systemd/system/lugh.service` | the unit |
| `/usr/lib/sysusers.d/lugh.conf` | the `lugh` system user |
| `/usr/share/man/man8/lugh-node.8.gz` | the manual page |
| `/usr/share/doc/lugh/` | these documents |
| `/var/lib/lugh/` | made by the postinst (`lugh:lugh`, 0700): the keyring and the store, the one place the service writes |

`lugh-dev` installs `liblugh_client.a` and the CMake package (`lughConfig.cmake`, its version file and
`lughClientTargets`) under `/usr/lib/<triplet>`, and the public headers under `/usr/include/lugh/client` and
`/usr/include/lugh/core`; `lugh-topics-dev` adds `liblugh_client_topics.a`, `lughTopicsTargets` and
`/usr/include/lugh/client/topics.h`. Each package's files are listed in `debian/<package>.install`.

## What the package does

- The configuration is a conffile, so an upgrade keeps local changes and asks before replacing a
  changed file.
- The service is installed disabled and not started: it needs a TLS pair, `oauth.issuer` and a
  keyring first ([README](../README.md), "First use"). An upgrade restarts it if it is enabled or
  running.
- The installed `config.yaml` (from `deploy/config.yaml.in`) is complete for a production node:
  port 443, the TLS pair in `/etc/lugh/tls`, the state in `/var/lib/lugh`, the installed
  dashboard. Its `oauth.issuer` is a placeholder, so `lugh-node` and `lugh-node init` refuse to
  run, naming the setting, until the operator sets it. The unit passes only `--config`.
- `apt remove` keeps `/etc/lugh`; `apt purge` deletes it. Neither touches `/var/lib/lugh` or the
  sealed master key in `/etc/credstore.encrypted`: they are the directory itself.
- A node moved to another machine keeps its id and its state, and the old machine never starts again.
  A node that replaces another under a new id starts with state of its own, its `clock/` directory
  empty, never a copy of another node's `/var/lib/lugh`: Dannan keeps there how far the node's
  stamps have gone, and a copy would carry that to the new id.
- When no administrator can sign in, or the only one's account is in other hands, the account is taken back on the host
  ("Taking an account back", below).
- Every node's clock is kept synchronised. A node more than 60 seconds behind the others refuses the sessions, refresh
  tokens and enrolment links they made, and ends those sessions, so people sign in again. The unit starts after
  `time-sync.target`, which waits for the clock only where `systemd-time-wait-sync` is enabled: enable it on a machine that
  starts without a set clock.

## Upgrading from 0.8 to 0.9.0

0.9.0 is on Dannan 0.16.0 and Dagda 0.9.0. The move is one way and stops every node of a cluster together: a node on
0.8 and a node on 0.9.0 refuse each other, and 0.8 cannot open what 0.9.0 has written. Dannan's `docs/upgrading.md`,
"To 0.15.0" and "To 0.16.0", and Dagda's guide, "Upgrading a cluster", are the full account. These are their steps as they fall on a
node installed from this package: the state in `/var/lib/lugh`, the service's user `lugh`, the credential
`lugh-master-key`.

Before the outage, on every node:

1. The clock is right and kept so by time synchronisation. From 0.9.0 a node whose stamps have run ahead of real time
   refuses to issue more until time catches up.
2. Read how far the node's stamps have gone with the new `dannan-tools`' own `dannan-custody ceiling`, run from its unpacked packages
   beside the running 0.8 (dannan-custody(1), "EXAMPLE", with `--state /var/lib/lugh --credential lugh-master-key`, as
   the `lugh` user). It only reads. It exits 0 on a node that is well and 3 on one that would refuse to stamp; mend that
   one first (Dannan's guide, "The clocks").
3. An operator's own program built on `lugh-dev` is rebuilt against 0.9.0 ([client.md](client.md), "HTTPS") and goes
   in during the same outage.
4. Every proxy in front of Lugh, or of a service that takes its tokens, passes request headers of 16 KiB in all, with
   room beside them. A token signed with ML-DSA-65 is about 5 KiB, and with a DPoP proof signed the same way the two are
   over 12 KiB; Lugh itself takes a request line and headers of 32 KiB
   (`https.most_header_bytes`) and answers more with 431. nginx needs
   `large_client_header_buffers 4 16k;`. HAProxy keeps a whole request head in one buffer, 16 KiB by default with part of
   it held back for rewriting: set `tune.bufsize 32768`. A limit that is too low refuses the request before Lugh sees it.

Then, with every node stopped:

```sh
sudo systemctl stop lugh
sudo cp -a /var/lib/lugh /var/lib/lugh.0.8
sudo apt update && sudo apt install lugh
sudo systemd-run --pipe --wait -p User=lugh -p StateDirectory=lugh \
  -p LoadCredentialEncrypted=lugh-master-key:/etc/credstore.encrypted/lugh-master-key \
  /usr/bin/dannan-custody upgrade --state /var/lib/lugh --credential lugh-master-key
```

- The copy is the only way back, and only for every node at once, with the 0.8 packages put back. Keep it where
  nothing but root reads it, and remove it once the cluster has run well.
- `apt install lugh` brings `libdannan0.16`, `libdagda0.9` and `dannan-tools`, which holds `dannan-custody`. If the
  package starts the service before the next step, the node refuses to start and says which command to run.
- `dannan-custody upgrade` moves the node's key custody to version 2 under the credential it already has. It keeps the
  node's id and prints the id and the new public key as one line of JSON. A node whose keyring is under a passphrase
  gives it in a variable instead:

  ```sh
  read -rs LUGH_CUSTODY && export LUGH_CUSTODY
  sudo --preserve-env=LUGH_CUSTODY -u lugh dannan-custody upgrade --state /var/lib/lugh --passphrase-env LUGH_CUSTODY
  unset LUGH_CUSTODY
  ```

- A cluster joined by `cluster.key` keeps its key file as it is. One joined by certificates is issued new ones from a
  new CA before it starts (Dannan's steps 5 and 4).

When every node has been through that, `sudo systemctl start lugh` on each, in any order.

- At its first start a node opens its keyring under the key custody derived before, seals it again under the new one
  and saves it, with one line in the log. The data keys do not change. A start that cannot save the keyring fails.
- That earlier derivation leaves with the release that moves to Dannan 0.17.0, so every install starts once on 0.9
  before it goes past it.
- The store in `/var/lib/lugh/dagda` stays under its earlier key, and each start warns of it in two lines: one from `node`,
  one from `dagda.node`. There is nothing to run for it on 0.9.0: the store moves to its new key in a later release, whose
  notes will say how.
- A TLS certificate from today's certificate authorities is classical, so the node warns at each handshake that takes
  it. `tls.relaxations.<name>.refuse` refuses a case instead ([architecture.md](architecture.md), "In flight").

When the nodes are up, move the services to ML-DSA-65 one at a time:

1. Rebuild the service on `lugh_client` 0.9.0 and put it in place. A service on an earlier client checks only ES256 and
   EdDSA, and refuses every token signed with ML-DSA-65.
2. Set its `api`'s `token_signing_alg` to `ML-DSA-65`, in the API or on the dashboard's Applications page. The upgrade
   moves none by itself, and a token for several `api`s stays ES256 until every one of them has moved.

An `api` registered on 0.9.0 is ML-DSA-65 unless it is registered with `token_signing_alg` `ES256`. That holds for every
`api` of a directory founded on 0.9.0, so name ES256 there for each service that is not yet rebuilt.

## Taking an account back

Lugh refuses to remove, disable or reset its last administrator, by mistake or otherwise. When that person
cannot sign in, or somebody else can sign in as them, root on the host takes the account back, with the service
stopped:

```sh
sudo systemctl stop lugh
sudo systemd-run --pipe --wait -p User=lugh -p StateDirectory=lugh -p LimitMEMLOCK=16M \
  -p LoadCredentialEncrypted=lugh-master-key:/etc/credstore.encrypted/lugh-master-key \
  /usr/bin/lugh-node recover root
sudo systemctl start lugh
```

`--pipe` matters: without it the link would go to the journal. A node whose keyring is under a passphrase asks for it:
`sudo -u lugh lugh-node recover root`.

- It prints an enrolment link once. Whoever opens it first sets the password and then a second factor, so open it as
  soon as the service is up.
- The person's password, second factors, recovery codes, app passwords and sessions are gone, and refresh tokens with
  them. An older enrolment link no longer works, and a disabled account is enabled. Their groups stay as they were; if
  none of them may administer the directory, it says so.
- An access token issued before lives out its few minutes, and applications are not told of the sign-out: end their
  own sessions there if the account was taken over.
- It refuses while the service runs, and as any user but the one who owns the state directory. It leaves `user.recover`
  in the audit log, by `host`. If it fails part way the account stays shut: run it again.
- It works for any person, not administrators alone, and not for a service's account.
