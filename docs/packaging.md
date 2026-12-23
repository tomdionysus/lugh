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
builds against `libdannan-dev` (>= 0.14.1, << 0.15), with the Boost that package names
(`dannan-boost1.92-dev`), `libdagda-dev` 0.8.2 and `liblir-dev` (>= 0.2.1, << 0.3), Lir's MQTT codec.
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
