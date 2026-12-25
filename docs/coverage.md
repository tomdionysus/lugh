# Branch coverage: what is left, and why

Measured with clang's source-based coverage over `lugh/` and `tools/` (the dependencies left out),
by the whole suite on the cluster. On 2026-12-01, with 1071 tests, it stood at 93.92% of branches
(550 of 9052 missed), 97.36% of regions and 99.08% of lines. The target was "near 94%, the rest
recorded", with no seams added to production code to reach more.
`TODO/ACTIVE.md` holds the figures batch by batch.

What is left falls into two kinds: branches a test cannot reach without making the operating
system or the crypto library fail, and a long tail a test could reach, one branch per test, where
the remaining branch is the second half of a condition whose first half is tested.

## Reached only by a failure below Lugh

These need a fault the test cannot inject without a seam in production code, which was ruled out.

- **The composition root** (`tools/lugh_node.cpp`, about 32). Each step of `lugh-node init`
  failing after the one before succeeded (the store, the audit log, the node, the root password, saving the
  new keyring, writing the master key to standard output), the session, key and audit opens at
  start failing, an LDAP listener that cannot bind, the process hardening refused by the kernel
  (core dumps, ptrace), memory that could not be locked, and each periodic timer cancelled at
  stop. The process tests (`node_process_*`) run the real binary through a clean start, init, a
  damaged table and a stop; these need the kernel or a file to fail at a chosen moment.
- **The sealed store** (`lugh/store/sealed_store.cpp`, about 29, and `log_format.cpp`, about 12).
  Most are a log whose frames open but whose content Lugh never writes: a record after its
  removal, a version that goes back, an index holding one value twice, a frame for an epoch with
  no data key, a change whose key disagrees with its frame. Forging one needs the table's data
  key, which only the store holds. The rest are sealing failing inside OpenSSL with a good key, a
  key rotation refused by the keyring, and a compaction that fails after its threshold is met.
- **The system layer** (`lugh/system/system_files.cpp` and `system_console.cpp`). An `EINTR` on
  each read and write, `fstat`, `read`, `fsync` or `ftruncate` failing on a file that opened, a
  file that grows while it is read, standard input that is no terminal or whose attributes cannot
  be read or restored, and a passphrase line past its limit or ended by a carriage return. The
  tests run the real calls on a temporary directory, which do not fail on demand, and the console
  tests use the scripted console.
- **The LDAP connection's socket** (part of `lugh/ldap/connection.cpp`). A read or write error on
  a live socket, and the connection closing while a response is still queued: Asio's error codes,
  which the loopback tests do not produce.
- **A random source or a hash failing** (`authn/factors.cpp`, `apps/apps.cpp`,
  `authn/app_passwords.cpp`, `tokens/signing_keys.cpp`, `keys/keyring*.cpp`: about 30 between
  them). Each "no randomness for an ID", each Argon2 or key generation that returns an error.
  OpenSSL's RNG and Argon2 do not fail on a working machine.

## A directory that changes during a read

- **The LDAP tree** (`lugh/ldap/tree.cpp`, about 14) and parts of `directory/directory.cpp` and
  `ldap/writes.cpp`. A membership naming a group removed between the read of the memberships and
  the read of the group; a user removed between the members list and the user read. The store is
  read in turn, not in a transaction, and the code skips what has gone. A test would need the
  store to change between two reads of one call, which `MemoryStore` cannot schedule.

## The long tail

The rest of `ldap/connection.cpp` is reachable over the wire and is not yet tested: an assertion
control on a write, a paged results control whose value cannot be read, an unknown critical
control on a search, and reads held back at the pending cap. They need the test client to send
controls it does not send today, and are the first place more coverage would come from.

The remaining files carry one to fifteen branches each (`oauth/flow_routes.cpp`, `signin/pages.cpp`,
`session/sessions.cpp`, the client library's `relying_party.cpp`, `key_source.cpp`, `jose.cpp` and
`https.cpp`, and about seventy files with one to nine). Most are the second half of a short-circuit
condition whose first half is tested: `!a || !b` where every test that fails `b` also fails `a`,
a JSON member present but of another type where the missing case is tested, or a timer callback
that finds the object stopped. They are reachable, one test each. They were left because each
buys one branch and tests the same refusal a neighbouring test already proves.

## Not counted

The coverage figure excludes Dannan, Dagda and Lir, which carry their own suites, and the
generated code of the dashboard, which is not C++.
