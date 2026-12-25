//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// The composition root: the one file that names every concrete class. lugh-node is a Dannan node,
// and its main is Dannan's node-program helper (dannan/supervise/node_program.h): the settings, the
// node, the signals and the drain are the helper's. Before the node is built, Lugh opens its keyring
// under the node's key custody and gives the node that custody's source, so both open the one custody
// with one passphrase; it prepares Dagda's node on the Dannan node before it starts, opens Dagda's store
// once it has, then builds the adapters and the pools they block on, opens its own store in a coroutine
// on the node's io_context, starts its listeners, and advertises that the node serves Lugh. The helper
// drains and stops it, in reverse. `lugh-node init` is genesis: the keyring, the store, and root in the
// directory's space. `lugh-node recover <name>` takes one person's account back, with the service
// stopped. Both run a node of their own to reach that space.

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <boost/asio.hpp>
#include <cerrno>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "dagda/domain/storage_key.h"
#include "dagda/domain/wrap.h"
#include "dagda/node.h"
#include "dagda/store/local_store_files.h"
#include "dannan/config/environment.h"
#include "dannan/config/node_settings.h"
#include "dannan/contract/time_source.h"
#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"
#include "dannan/crypto/openssl/standard.h"
#include "dannan/identity/cluster_key.h"
#include "dannan/identity/crypto.h"
#include "dannan/identity/node_identity.h"
#include "dannan/identity/secure_memory.h"
#include "dannan/listen/certificates.h"
#include "dannan/node.h"
#include "dannan/ports.h"
#include "dannan/status/log.h"
#include "dannan/storage/file_system.h"
#include "dannan/supervise/node_program.h"
#include "lugh/api/app_password_routes.h"
#include "lugh/api/app_routes.h"
#include "lugh/api/audit_routes.h"
#include "lugh/api/factor_routes.h"
#include "lugh/api/group_routes.h"
#include "lugh/api/key_routes.h"
#include "lugh/api/ldap_routes.h"
#include "lugh/api/me_routes.h"
#include "lugh/api/policy_routes.h"
#include "lugh/api/scope_routes.h"
#include "lugh/api/session_routes.h"
#include "lugh/api/user_routes.h"
#include "lugh/apps/apps.h"
#include "lugh/audit/audit_log.h"
#include "lugh/authn/authenticator.h"
#include "lugh/authn/challenges.h"
#include "lugh/authn/genesis.h"
#include "lugh/authn/register_uses.h"
#include "lugh/client/https.h"
#include "lugh/client/signing.h"
#include "lugh/core/awaited.h"
#include "lugh/crypto/ports.h"
#include "lugh/directory/directory.h"
#include "lugh/directory/follower.h"
#include "lugh/directory/lease_turn.h"
#include "lugh/directory/posix_numbers.h"
#include "lugh/directory/readiness.h"
#include "lugh/directory/register_space.h"
#include "lugh/http/client_address.h"
#include "lugh/http/health_routes.h"
#include "lugh/http/http_server.h"
#include "lugh/http/outbound.h"
#include "lugh/http/rate_limiter.h"
#include "lugh/http/router.h"
#include "lugh/http/static_site.h"
#include "lugh/keys/custody.h"
#include "lugh/keys/held_credential.h"
#include "lugh/keys/keyring_manager.h"
#include "lugh/ldap/ldap_server.h"
#include "lugh/ldap/operations.h"
#include "lugh/node/config.h"
#include "lugh/node/store_domain.h"
#include "lugh/oauth/backchannel.h"
#include "lugh/oauth/client_auth.h"
#include "lugh/oauth/consents.h"
#include "lugh/oauth/device_grants.h"
#include "lugh/oauth/dpop.h"
#include "lugh/oauth/flow_routes.h"
#include "lugh/oauth/issuer.h"
#include "lugh/oauth/logout_routes.h"
#include "lugh/oauth/metadata_routes.h"
#include "lugh/oauth/refresh_tokens.h"
#include "lugh/scopes/grants.h"
#include "lugh/session/pre_sessions.h"
#include "lugh/session/reauthentications.h"
#include "lugh/session/recovery.h"
#include "lugh/session/session_callers.h"
#include "lugh/session/sessions.h"
#include "lugh/signin/pages.h"
#include "lugh/store/sealed_store.h"
#include "lugh/store/tables.h"
#include "lugh/system/system_console.h"
#include "lugh/system/system_files.h"
#include "lugh/tokens/signing_keys.h"
#include "lugh/version.h"

namespace {

using namespace lugh;

// The two pools the rest of Lugh suspends on. Blocking: a file's system calls, and a
// person at the console, neither of which has readiness to wait on. Hashing: Argon2id, 64
// MiB each, so its size is what bounds the memory sign-ins can take at once (the unit's
// MemoryMax is 256M).
constexpr std::size_t kBlockingThreads = 2;
constexpr std::size_t kHashingThreads = 2;

// Runs a coroutine on the io_context until it is done, before anything is served.
template <typename T>
T run_until(boost::asio::io_context& io, Task<T> task) {
  auto future = boost::asio::co_spawn(io, std::move(task), boost::asio::use_future);
  io.run();
  io.restart();
  return future.get();
}

// Two pools joined at the end of a scope, after everything that suspends on them has finished.
struct JoinPools {
  boost::asio::thread_pool& a;
  boost::asio::thread_pool& b;
  ~JoinPools() {
    a.join();
    b.join();
  }
};

// Key material is on Dannan's locked pages when the lock limit allows. Said once the keys
// are in hand, when it is known whether it did.
void warn_if_unlocked(const dannan::status::ScopedLogger& logger) {
  if (const auto unlocked = dannan::identity::unlocked_secure_allocations(); unlocked > 0) {
    logger.warn(std::to_string(unlocked) + " allocations of key material could not be locked into memory (RLIMIT_MEMLOCK) and may be swapped out");
  }
}

bool write_all(int fd, const SecureBuffer& data) {
  std::size_t done = 0;
  while (done < data.size()) {
    const auto put = ::write(fd, data.data() + done, data.size() - done);
    if (put < 0 && errno == EINTR) continue;
    if (put <= 0) return false;
    done += static_cast<std::size_t>(put);
  }
  return true;
}

// Every table. None has an index.
std::vector<store::TableSpec> all_tables() {
  std::vector<store::TableSpec> tables;
  for (const auto name : store::kTables) tables.push_back(store::TableSpec{std::string(name), {}});
  return tables;
}

// What main makes once and everything here is handed: the process's own adapters of Dannan's ports.
struct Host {
  const dannan::crypto::Suite& suite;
  // What Lugh's own files are sealed with: fixed by what is on disk, not the Suite's to move.
  const crypto::AtRest& at_rest;
  const crypto::PasswordPorts& passwords;
  // Of the sessions, the forms and the WebAuthn challenges.
  const dannan::crypto::Mac& hmac_sha256;
  // Of the TOTP codes, and nothing else.
  const dannan::crypto::Mac& hmac_sha1;
  // Of the tokens, the client assertions, the DPoP proofs and the passkeys.
  const client::Signers& signers;
  const client::Verifiers& verifiers;
  const dannan::contract::TimeSource& time;
  const dannan::contract::WallClock& wall;
  dannan::storage::FileSystem& disk;
  const dannan::config::Environment& environment;
  // Of Dagda's node.
  dagda::store::LocalStoreFiles& store_files;
  const dagda::domain::WrapSuite& wrap;

  // The environment as the keyring takes it: shared, and never freed, since main holds it.
  std::shared_ptr<const system::Environment> shared_environment() const {
    return std::shared_ptr<const system::Environment>(&environment, [](const system::Environment*) {});
  }
};

// A listener's TLS lists: the Suite's, and after them what a client without the post-quantum ones can
// still use, each under its Relaxation (tls.relaxations.<which>.certificate and .groups). A refused
// groups Relaxation offers the Suite's groups alone; a refused certificate Relaxation stops a listener
// whose certificate is classical when it is built. The '/' puts the classical groups in a tuple of their
// own: within one tuple OpenSSL's server takes whichever group the client sent a key share for, so after
// a ':' a client that has the hybrid but guessed X25519 would be given X25519.
dannan::listen::TlsTuning tls_tuning(const dannan::crypto::Suite& suite, const dannan::config::Settings& settings, const dannan::status::ScopedLogger& logger,
                                     const std::string& which) {
  dannan::listen::TlsTuning tuning;
  auto groups = ConfigLoader::relaxation(settings, which + ".groups");
  tuning.groups = suite.tls.groups;
  if (!groups.refuse) tuning.groups += "/X25519:P-256";
  tuning.signature_algorithms = suite.tls.signature_algorithms + ":ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ed25519";
  tuning.classical.logger.emplace(logger);
  tuning.classical.groups = std::move(groups);
  tuning.classical.certificate = ConfigLoader::relaxation(settings, which + ".certificate");
  return tuning;
}

// The same for a call Lugh makes to another server, whose certificate is whatever its owner chose.
dannan::listen::TlsTuning outbound_tuning(const dannan::crypto::Suite& suite, const dannan::config::Settings& settings,
                                          const dannan::status::ScopedLogger& logger) {
  dannan::listen::TlsTuning tuning;
  auto groups = ConfigLoader::relaxation(settings, "outbound.groups");
  tuning.groups = suite.tls.groups;
  if (!groups.refuse) tuning.groups += ":X25519:P-256";
  tuning.signature_algorithms = suite.tls.signature_algorithms + ":ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ed25519";
  tuning.classical.logger.emplace(logger);
  tuning.classical.groups = std::move(groups);
  tuning.classical.peer = ConfigLoader::relaxation(settings, "outbound.peer");
  return tuning;
}

authn::TotpCrypto totp_crypto(const Host& host, const dannan::config::Settings& settings) {
  return {host.hmac_sha1, ConfigLoader::relaxation(settings, "totp.sha1")};
}

struct Ports {
  // The node's one sink; each component scopes its own logger over it.
  std::shared_ptr<dannan::status::LogSink> log;
  const dannan::contract::TimeSource& time;
  const dannan::contract::WallClock& wall;
  dannan::crypto::Entropy& entropy;
  std::shared_ptr<system::Files> files;
  std::shared_ptr<system::Console> console;
  std::shared_ptr<keys::KeyringManager> keyrings;
  Executor blocking;
  Executor hashing;
  crypto::AtRest at_rest;
  crypto::PasswordPorts passwords;
  const dannan::crypto::Mac& hmac_sha256;
  authn::TotpCrypto totp;
  client::Signers signers;
  client::Verifiers verifiers;
};

// Everything that is up once the store is open, for the routes.
struct Services {
  std::shared_ptr<store::SealedStore> store;
  std::shared_ptr<audit::AuditLog> audit;
  std::shared_ptr<directory::Directory> directory;
  std::shared_ptr<authn::Factors> factors;
  std::shared_ptr<authn::Policies> policies;
  std::shared_ptr<authn::EnrolmentLinks> links;
  std::shared_ptr<authn::Authenticator> authenticator;
  std::shared_ptr<apps::Apps> apps;
  std::shared_ptr<scopes::Grants> grants;
  std::shared_ptr<scopes::Reach> reach;
  std::shared_ptr<tokens::SigningKeys> keys;
  std::shared_ptr<session::Sessions> sessions;
  std::shared_ptr<authn::AppPasswords> app_passwords;
  std::shared_ptr<oauth::Consents> consents;
  std::shared_ptr<authn::Passwords> passwords;
};

// Runs what is asked of it on `io`, after the wait. What still waits when `io` goes is dropped.
dannan::contract::Schedule schedule_on(boost::asio::io_context& io) {
  return [&io](std::chrono::milliseconds wait, std::function<void()> then) {
    auto timer = std::make_shared<boost::asio::steady_timer>(io, wait);
    timer->async_wait([timer, then = std::move(then)](const boost::system::error_code& ec) {
      if (!ec) then();
    });
  };
}

// The directory's space, open on this node, and what stands on it: made in this one place for the service and for the command words.
// Stopped before Dagda's node is, and kept until the io threads have ended, since a request that comes late still asks it.
class SharedDirectory {
 public:
  using Say = std::function<void(directory::Standing)>;
  // Waits on the devices. `numbers`: whether POSIX numbers are given out here. `say`: told where the directory stands, or null.
  SharedDirectory(std::shared_ptr<dannan::status::LogSink> log, const dannan::contract::TimeSource& time, dannan::Context& node, dagda::Context& dagda,
                  boost::asio::io_context& io, bool numbers, Say say)
      : SharedDirectory(std::move(log), time, node, dagda, io, numbers, std::move(say), _opened(dagda)) {}

  void start() {
    if (_watchkeeper) _watchkeeper->start();
    _follower->start();
    if (_turn) _turn->start();
  }
  void stop() {
    if (_watchkeeper) _watchkeeper->stop();
    _follower->stop();
    if (_turn) _turn->stop();
    _space.close();
  }

  directory::Space& space() { return _space; }
  const std::shared_ptr<directory::Follower>& follower() const { return _follower; }
  // Null when no numbers are given out here.
  const std::shared_ptr<directory::LeaseTurn>& turn() const { return _turn; }
  // What has been used of each factor. Nobody has founded its space yet, so every take is refused as unavailable.
  const std::shared_ptr<authn::RegisterUses>& uses() const { return _uses; }

 private:
  SharedDirectory(std::shared_ptr<dannan::status::LogSink> log, const dannan::contract::TimeSource& time, dannan::Context& node, dagda::Context& dagda,
                  boost::asio::io_context& io, bool numbers, Say say, const dagda::heads::SpaceId& space)
      : _space(dagda, space),
        _follower(std::make_shared<directory::Follower>(log, _space, io.get_executor(), schedule_on(io))),
        _registers(node.agreement(), "lugh/uses", &time),
        _uses(std::make_shared<authn::RegisterUses>(log, _registers)) {
    if (say) _watchkeeper = std::make_shared<directory::Watchkeeper>(dagda, space, _follower, boost::asio::make_strand(io), std::move(say));
    if (numbers) {
      _turn = std::make_shared<directory::LeaseTurn>(log, dagda, node.identity().id(), "lugh", "posix-numbers", io.get_executor(), schedule_on(io));
    }
  }

  static dagda::heads::SpaceId _opened(dagda::Context& dagda) {
    const auto opened = dagda.registers().open(directory::RegisterSpace::kName, directory::RegisterSpace::options(), kTransitionDeadline);
    if (!opened.opened) throw std::runtime_error("The directory's space cannot be opened: " + opened.why);
    return opened.space;
  }

  directory::RegisterSpace _space;
  std::shared_ptr<directory::Follower> _follower;
  dannan::agree::Registers _registers;
  std::shared_ptr<authn::RegisterUses> _uses;
  // Null when nobody is told.
  std::shared_ptr<directory::Watchkeeper> _watchkeeper;
  std::shared_ptr<directory::LeaseTurn> _turn;
};

// Starts the node a command word works on, under the custody its keyring was opened with, and the root of it where only the caller has that.
using StartNode = std::function<SharedDirectory&(const keys::Custody::Source&, std::optional<SecureBuffer>)>;

// This node's view of the directory, once it has everything the space held at the call.
Task<Outcome<directory::Follower::View>> loaded_view(SharedDirectory& shared) {
  co_return co_await awaited<Outcome<directory::Follower::View>>([&](Executor executor, Done<Outcome<directory::Follower::View>> done) {
    shared.follower()->covered(kTransitionDeadline, std::move(executor), std::move(done));
  });
}

// The cluster's birth, once its first keyring is saved: the store under it, then root in the directory's space,
// whose password is shown once and is the only credential there will ever have been.
Task<int> genesis(Ports ports, keys::Keyring keyring, std::string state_directory, SharedDirectory& shared) {
  const dannan::status::ScopedLogger logger(ports.log, "node");
  const auto failed = [&](const std::string& why) {
    logger.error(why + "; nothing is protected yet: remove " + state_directory + " and run init again");
    return 1;
  };

  const auto opened =
      co_await store::SealedStore::open(ports.log, ports.files, ports.keyrings, std::move(keyring), state_directory + "/store", all_tables(), ports.at_rest);
  if (!opened.ok) co_return failed(opened.error);
  const auto audit = co_await awaited<Result<std::shared_ptr<audit::AuditLog>>>([&](Executor executor, Done<Result<std::shared_ptr<audit::AuditLog>>> done) {
    audit::AuditLog::open(ports.log, opened.value, ports.wall, kTransitionDeadline, std::move(executor), std::move(done));
  });
  if (!audit.ok) co_return failed(audit.error);

  if (const auto view = co_await loaded_view(shared); !view.ok()) co_return failed(view.message);
  const auto changes = std::make_shared<directory::Changes>(ports.log, shared.space(), shared.follower(), audit.value);
  auto directory = std::make_shared<directory::Directory>(ports.log, changes, shared.follower(), ports.wall, ports.entropy);
  auto passwords = std::make_shared<authn::Passwords>(ports.log, opened.value, ports.wall, audit.value, ports.hashing, ports.passwords, crypto::Argon2Costs{},
                                                      authn::PasswordRules{}, authn::BreachedPasswords{});
  auto links = std::make_shared<authn::EnrolmentLinks>(opened.value, ports.wall, ports.entropy, directory, audit.value);
  const auto password = co_await awaited<Outcome<Secret>>([&](Executor executor, Done<Outcome<Secret>> done) {
    authn::Genesis(ports.entropy, directory, passwords, links, audit.value).run(kTransitionDeadline, std::move(executor), std::move(done));
  });
  if (!password.ok()) co_return failed(password.message);

  logger.info("Genesis: root, in administrators");
  ports.console->show_secret("The root password, shown this once and kept nowhere. Sign in as root with it, and enrol a second factor:", password.value);
  co_return 0;
}

// Genesis on a node started for it.
Task<int> genesis_on(const StartNode& start, Ports ports, keys::Keyring keyring, std::string state_directory, keys::Custody::Source source,
                     std::optional<SecureBuffer> root) {
  try {
    co_return co_await genesis(ports, std::move(keyring), state_directory, start(source, std::move(root)));
  } catch (const std::exception& refused) {
    dannan::status::ScopedLogger(ports.log, "node")
        .error(std::string(refused.what()) + "; nothing is protected yet: remove " + state_directory + " and run init again");
  }
  co_return 1;
}

// `lugh-node init`. With a credential, the root of the node's new key custody goes to standard
// output, for systemd-creds to encrypt, and only once it has gone is the keyring saved; if it cannot
// go, the custody is removed, so a failed init leaves nothing behind.
Task<int> run_init(bool passphrase, Ports ports, std::string state_directory, const StartNode& start) {
  auto& keyrings = *ports.keyrings;
  const dannan::status::ScopedLogger logger(ports.log, "node");
  if (passphrase) {
    auto made = co_await keyrings.create_with_passphrase();
    if (!made.ok) {
      logger.error(made.error);
      co_return 1;
    }
    logger.info("Every start will ask for the passphrase");
    warn_if_unlocked(logger);
    co_return co_await genesis_on(start, ports, std::move(made.value.keyring), state_directory, made.value.source, std::nullopt);
  }

  if (::isatty(STDOUT_FILENO) == 1) {
    logger.error("init writes the master key to standard output, which is a terminal; pipe it to systemd-creds encrypt (see lugh --help)");
    co_return 1;
  }

  auto made = co_await keyrings.create_for_credential();
  if (!made.ok) {
    logger.error(made.error);
    co_return 1;
  }

  // A pipe can be slow to drain; it is written on the blocking pool.
  if (!co_await offload(ports.blocking, [&key = made.value.master_key] { return write_all(STDOUT_FILENO, key); })) {
    co_await keyrings.discard_new();
    logger.error("cannot write the master key to standard output; no keyring was saved, and the custody made for it was removed");
    co_return 1;
  }

  if (const auto saved = co_await keyrings.save_new(made.value.keyring); !saved.ok) {
    co_await keyrings.discard_new();
    logger.error(saved.error);
    co_return 1;
  }

  logger.info(std::string("The master key went to standard output. Load it as the credential ") + keys::kCredentialName +
              "; nothing under this keyring can be opened without it");
  warn_if_unlocked(logger);
  co_return co_await genesis_on(start, ports, std::move(made.value.keyring), state_directory, {}, std::move(made.value.master_key));
}

// The store under the keyring opened before the node was built, then the services over it, before
// the service says it is up: a node that cannot read its tables whole does not serve.
Task<Result<Services>> lugh_start(Ports ports, Config config, keys::Keyring keyring, SharedDirectory& shared) {
  using Answer = Result<Services>;
  const dannan::status::ScopedLogger logger(ports.log, "node");

  auto opened = co_await store::SealedStore::open(ports.log, ports.files, ports.keyrings, std::move(keyring), config.state_directory + "/store", all_tables(),
                                                  ports.at_rest);
  if (!opened.ok) co_return Answer::failure(opened.error);
  warn_if_unlocked(logger);

  Services services;
  services.store = opened.value;
  auto audit = co_await awaited<Result<std::shared_ptr<audit::AuditLog>>>([&](Executor executor, Done<Result<std::shared_ptr<audit::AuditLog>>> done) {
    audit::AuditLog::open(ports.log, services.store, ports.wall, kTransitionDeadline, std::move(executor), std::move(done));
  });
  if (!audit.ok) co_return Answer::failure(audit.error);
  services.audit = audit.value;

  authn::BreachedPasswords breached;
  if (!config.breached_passwords.empty()) {
    auto loaded = co_await authn::BreachedPasswords::load(*ports.files, config.breached_passwords);
    if (!loaded.ok) co_return Answer::failure(loaded.error);
    breached = std::move(loaded.value);
    logger.info(std::to_string(breached.size()) + " breached passwords refused");
  }

  const auto& store = services.store;
  const auto changes = std::make_shared<directory::Changes>(ports.log, shared.space(), shared.follower(), services.audit);
  services.directory = std::make_shared<directory::Directory>(ports.log, changes, shared.follower(), ports.wall, ports.entropy);
  auto passwords = std::make_shared<authn::Passwords>(ports.log, store, ports.wall, services.audit, ports.hashing, ports.passwords, crypto::Argon2Costs{},
                                                      authn::PasswordRules{}, std::move(breached));
  services.factors = std::make_shared<authn::Factors>(ports.log, store, shared.uses(), ports.wall, services.audit, ports.hashing, ports.passwords, ports.totp,
                                                      ports.verifiers);
  services.directory->dependent_add(passwords);
  services.directory->dependent_add(services.factors);
  services.app_passwords = std::make_shared<authn::AppPasswords>(store, ports.wall, services.directory, services.audit, ports.hashing, ports.passwords);
  services.directory->dependent_add(services.app_passwords);
  services.consents = std::make_shared<oauth::Consents>(changes, shared.space(), ports.wall);
  services.directory->dependent_add(services.consents);
  services.policies = std::make_shared<authn::Policies>(changes, shared.follower(), ports.wall);
  services.links = std::make_shared<authn::EnrolmentLinks>(store, ports.wall, ports.entropy, services.directory, services.audit);
  services.passwords = passwords;
  apps::Apps::Settings app_settings;
  app_settings.allow_client_secrets = config.allow_client_secrets;
  services.apps = std::make_shared<apps::Apps>(changes, shared.follower(), ports.wall, ports.hashing, ports.passwords, app_settings);
  services.grants = std::make_shared<scopes::Grants>(changes, shared.follower(), ports.wall);
  services.reach = std::make_shared<scopes::Reach>(shared.follower(), services.factors, services.audit);
  services.keys = std::make_shared<tokens::SigningKeys>(store, ports.wall, ports.entropy, ports.signers, services.audit, tokens::SigningKeys::Settings{});
  const auto keys_open =
      co_await awaited<Status>([&](Executor executor, Done<Status> done) { services.keys->open(kTransitionDeadline, std::move(executor), std::move(done)); });
  if (!keys_open.ok) co_return Answer::failure(keys_open.error);
  services.sessions = std::make_shared<session::Sessions>(store, ports.wall, ports.entropy, ports.hmac_sha256, services.directory, services.grants,
                                                          services.audit, session::Sessions::Settings{});
  const auto sessions_open = co_await awaited<Status>(
      [&](Executor executor, Done<Status> done) { services.sessions->open(kTransitionDeadline, std::move(executor), std::move(done)); });
  if (!sessions_open.ok) co_return Answer::failure(sessions_open.error);
  // Reached by the API now, and by the sign-in routes from P6.
  services.authenticator = std::make_shared<authn::Authenticator>(ports.log, ports.time, services.directory, passwords, services.factors, services.policies,
                                                                  services.links, services.audit, authn::Authenticator::Settings{});

  logger.info(std::to_string(services.audit->size()) + " audit entries");
  co_return Answer::success(std::move(services));
}

// Whether this node has what most of the cluster has. One just started may not have met the others yet, so it asks until the deadline.
Task<Outcome<>> caught_up(Ports ports, SharedDirectory& shared) {
  boost::asio::steady_timer pause(co_await boost::asio::this_coro::executor);
  const auto until = ports.time.now() + kTransitionDeadline;
  for (;;) {
    const auto asked = co_await awaited<Outcome<directory::Head>>(
        [&](Executor executor, Done<Outcome<directory::Head>> done) { shared.space().caught_up(kTransitionDeadline, std::move(executor), std::move(done)); });
    if (asked.ok()) break;
    if (ports.time.now() >= until) co_return Outcome<>::failure(asked.fault, asked.message);
    pause.expires_after(std::chrono::seconds(1));
    co_await pause.async_wait(boost::asio::use_awaitable);
  }
  const auto view = co_await loaded_view(shared);
  co_return view.ok() ? Outcome<>::success({}) : Outcome<>::failure(view.fault, view.message);
}

// `lugh-node recover <name>`, on the host with the service stopped: everything that signs the person in
// goes, and a new enrolment link is shown once, on the terminal.
Task<int> run_recover(Ports ports, Config config, std::string name, const StartNode& start) {
  const dannan::status::ScopedLogger logger(ports.log, "node");
  auto keyring = co_await ports.keyrings->open();
  if (!keyring.ok) {
    logger.error(keyring.error);
    co_return 1;
  }
  auto& shared = start(keyring.value.source, std::nullopt);
  // Before anything of theirs goes: a person whose record this node has not seen the last of is not to be changed from here.
  if (const auto asked = co_await caught_up(ports, shared); !asked.ok()) {
    logger.error("Not recovered, and nothing changed: " + asked.message);
    co_return 1;
  }
  const auto services = co_await lugh_start(ports, config, std::move(keyring.value.keyring), shared);
  if (!services.ok) {
    logger.error(services.error);
    co_return 1;
  }

  const auto& up = services.value;
  const auto recovered = co_await awaited<Outcome<session::Recovery::Recovered>>([&](Executor executor, Done<Outcome<session::Recovery::Recovered>> done) {
    session::Recovery(ports.entropy, up.directory, up.passwords, up.factors, up.app_passwords, up.sessions, up.links, up.grants, up.audit)
        .run(name, kTransitionDeadline, std::move(executor), std::move(done));
  });
  if (!recovered.ok()) {
    logger.error("Not recovered: " + recovered.message);
    co_return 1;
  }

  logger.info("Recovered " + name + ": their password, second factors, app passwords and sessions are gone");
  if (!recovered.value.administers) logger.warn(name + " is in no group that may administer the directory");
  ports.console->show_secret("The enrolment link, shown this once. Whoever opens it first sets the password, once the service is started again:",
                             text_secret(config.issuer + "/signin/enrol/" + std::string(secret_text(recovered.value.token))));
  co_return 0;
}

// A cluster of one, when the operator names no cluster: no cluster.key and no cluster.bootstrap.
// Its key is the node's own, made at the first start in the state directory (0600); the node listens
// on loopback, on a port of its own choosing, since there is no peer to reach it. Naming a cluster
// later is a configuration change (the maintainer, 2026-11-24).
void cluster_of_one(const Host& host, const dannan::config::Settings& settings, dannan::NodeConfig& node, const std::filesystem::path& state) {
  if (settings.text("cluster.key") || !settings.list("cluster.bootstrap").empty()) return;
  namespace fs = std::filesystem;
  const auto key = state / "cluster.key";
  if (!fs::exists(key)) {
    fs::create_directories(state);
    fs::permissions(state, fs::perms::owner_all, fs::perm_options::replace);
    const auto secret = random_secret(host.suite.entropy, 32);
    std::string text;
    for (const auto byte : secret) {
      static constexpr char kHex[] = "0123456789abcdef";
      text += kHex[byte >> 4];
      text += kHex[byte & 0x0f];
    }
    {
      std::ofstream out(key, std::ios::binary | std::ios::trunc);
      out << text << "\n";
      if (!out) throw std::runtime_error("cannot write " + key.string());
    }
    fs::permissions(key, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
  }
  // As the helper reads a key the operator names: version 2, under SHA-384.
  const dannan::crypto::openssl::EvpHash hash(dannan::crypto::algorithm::sha384);
  node.key = dannan::identity::load_cluster_key(
      host.disk, key, hash, std::make_shared<const dannan::crypto::openssl::EvpHkdf>(dannan::crypto::algorithm::sha384), dannan::identity::cluster_key_v2);
  node.listen_host = "127.0.0.1";
  node.advertise_host = "127.0.0.1";
  node.port = 0;
}

// Lugh's store key is the cluster key's: a node that proves itself by certificate alone has none to
// derive it from.
bool holds_cluster_key(const std::optional<dannan::identity::ClusterKey>& key) {
  if (!key) return false;
  const auto master = key->master().reveal();
  return std::any_of(master.begin(), master.end(), [](uint8_t byte) { return byte != 0; });
}

// The key file again, as every release before the post-quantum one derived from it (SHA-256 and the
// version 1 labels): the store's key stays the one its data is sealed under, until the store moves it.
dannan::identity::ClusterKey earlier_cluster_key(const Host& host, const std::filesystem::path& file) {
  const dannan::crypto::openssl::EvpHash hash(dannan::crypto::algorithm::sha256);
  return dannan::identity::load_cluster_key(host.disk, file, hash, std::make_shared<const dannan::crypto::openssl::EvpHkdf>(dannan::crypto::algorithm::sha256),
                                            dannan::identity::cluster_key_v1);
}

// Where Dagda's store is, and what its key is derived from.
struct StoreRoot {
  std::filesystem::path state;
  dannan::identity::ClusterKey key;
};

// What Lugh decides of any Dannan node it runs on, the service's or a command word's: where its state is, and its cluster.
StoreRoot settle_node(const Host& host, const dannan::config::Settings& settings, const Config& config, dannan::NodeConfig& node) {
  if (node.state_path.empty()) node.state_path = config.state_directory;
  cluster_of_one(host, settings, node, node.state_path);
  if (!holds_cluster_key(node.key)) throw std::runtime_error("cluster.key is required: Lugh's store key is derived from it");
  // The operator's file, or the cluster of one's in the state directory.
  const auto named = settings.path_of("cluster.key");
  return {node.state_path / "dagda", earlier_cluster_key(host, named ? std::filesystem::path(*named) : node.state_path / "cluster.key")};
}

// Dagda's node, prepared on the Dannan node before that starts (its message types and readiness planes) and opened once it has: heads
// only, in Lugh's own domain.
std::unique_ptr<dagda::Node> prepared_store(const Host& host, dannan::Context& node, const StoreRoot& root) {
  dagda::NodeOptions options;
  options.state = root.state;
  options.domain = lugh_domain();
  options.wall = &host.wall;
  options.files = &host.disk;
  options.store_files = &host.store_files;
  return std::make_unique<dagda::Node>(node, host.wrap, lugh_storage_key(root.key), std::move(options), dagda::Node::OpenLater{});
}

// What serves, once the node has started: the pools, the services, the routes and the listeners,
// and the loops that keep the keys and the sessions current. One shared object: a loop's pending
// wait holds it, so a wait that completes after the stop still finds it whole.
class Serving : public std::enable_shared_from_this<Serving> {
 public:
  // `keyring`: opened before the node was built, and handed to the store at start(). `shared`: started, and stopped after this.
  Serving(const Host& host, dannan::supervise::Program& program, Config config, std::shared_ptr<dannan::status::LogSink> log, keys::Keyring keyring,
          SharedDirectory& shared)
      : _host(host),
        _program(program),
        _io(program.io()),
        _config(std::move(config)),
        _keyring(std::move(keyring)),
        _log(std::move(log)),
        _logger(_log, "node"),
        _shared(shared),
        _blocking(kBlockingThreads),
        _hashing(kHashingThreads),
        _rotation(_io),
        _refresh(_io),
        _logout_tick(_io) {}

  // Builds everything and starts the listeners. Called on the main thread while the helper's io
  // threads run; a failure throws, and the helper stops the node in order (exit 1).
  void start();
  // The drain: Lugh says it is draining, and its listeners take no new connection.
  void drain();
  // After the drain: the loops end, the pools finish what they hold, and what still waits on the
  // store or the audit log is dropped, not left holding what holds it.
  void stop();
  // SIGHUP: the operator's certificate files read again, for the next handshake on every listener;
  // connections already open keep theirs. A failure keeps what was loaded and says which file (the
  // maintainer, 2026-11-13: operator-supplied files only).
  void reload();

 private:
  void rotate_when_due();
  void refresh_sessions();
  void deliver_logouts();

  const Host& _host;
  dannan::supervise::Program& _program;
  boost::asio::io_context& _io;
  const Config _config;
  // Moved to the store at start().
  keys::Keyring _keyring;
  std::shared_ptr<dannan::status::LogSink> _log;
  dannan::status::ScopedLogger _logger;
  SharedDirectory& _shared;
  std::atomic<bool> _stopping{false};

  // Joined at the stop, after everything that suspends on them has finished.
  boost::asio::thread_pool _blocking;
  boost::asio::thread_pool _hashing;

  Services _services;
  std::shared_ptr<dannan::listen::Certificates> _certificates;
  std::shared_ptr<dannan::listen::Certificates> _mtls_certificates;
  std::shared_ptr<http::Throttle> _throttle;
  std::shared_ptr<http::Router> _router;
  std::shared_ptr<http::ClientAddress> _client_address;
  std::shared_ptr<oauth::TokenIssuer> _token_issuer;
  std::shared_ptr<oauth::DpopChecker> _dpop;

  // The routes, each registered with the router, which keeps them by reference.
  std::unique_ptr<http::HealthRoutes> _health;
  std::unique_ptr<api::UserRoutes> _user_routes;
  std::unique_ptr<api::GroupRoutes> _group_routes;
  std::unique_ptr<api::PolicyRoutes> _policy_routes;
  std::unique_ptr<api::ScopeRoutes> _scope_routes;
  std::unique_ptr<api::AppRoutes> _app_routes;
  std::unique_ptr<api::AuditRoutes> _audit_routes;
  std::unique_ptr<api::KeyRoutes> _key_routes;
  std::unique_ptr<api::MeRoutes> _me_routes;
  std::unique_ptr<api::SessionRoutes> _session_routes;
  std::unique_ptr<api::AppPasswordRoutes> _app_password_routes;
  std::unique_ptr<signin::Pages> _pages;
  std::unique_ptr<api::FactorRoutes> _factor_routes;
  std::unique_ptr<oauth::MetadataRoutes> _metadata_routes;
  std::unique_ptr<oauth::FlowRoutes> _flow_routes;
  std::unique_ptr<oauth::LogoutRoutes> _logout_routes;
  std::unique_ptr<api::LdapRoutes> _ldap_routes;
  std::shared_ptr<oauth::BackchannelLogout> _backchannel;

  std::shared_ptr<http::HttpServer> _server;
  std::shared_ptr<http::HttpServer> _mtls_server;
  std::vector<std::shared_ptr<ldap::LdapServer>> _ldap_servers;

  boost::asio::steady_timer _rotation;
  boost::asio::steady_timer _refresh;
  boost::asio::steady_timer _logout_tick;
};

void Serving::start() {
  const auto& time = _program.context().time().source();
  const auto& wall = _host.wall;
  const auto environment = _host.shared_environment();
  const auto browser_tls = tls_tuning(_host.suite, _program.settings(), _program.logger("tls"), "browser");

  auto files = std::make_shared<system::SystemFiles>(_blocking.get_executor(), _host.disk);
  auto console = std::make_shared<system::SystemConsole>(_blocking.get_executor());
  auto keyrings =
      std::make_shared<keys::KeyringManager>(_log, files, console, environment, _config.state_directory, _hashing.get_executor(),
                                             keys::dannan_custody(_host.disk, _config.state_directory, _host.suite), _host.at_rest, _host.passwords.argon2id);
  const Ports ports{_log,
                    time,
                    wall,
                    _host.suite.entropy,
                    files,
                    console,
                    keyrings,
                    _blocking.get_executor(),
                    _hashing.get_executor(),
                    _host.at_rest,
                    _host.passwords,
                    _host.hmac_sha256,
                    totp_crypto(_host, _program.settings()),
                    _host.signers,
                    _host.verifiers};

  // The store and the services, before anything is served: a node that cannot read its tables whole
  // does not serve.
  auto started = boost::asio::co_spawn(_io, lugh_start(ports, _config, std::move(_keyring), _shared), boost::asio::use_future).get();
  if (!started.ok) throw std::runtime_error(started.error);
  _services = std::move(started.value);
  const auto& services = _services;

  // The operator's certificates, for Dannan's public listener: the main listener's, and the mTLS
  // one's with the client CA. A pair that cannot be read throws, naming the file.
  _certificates = std::make_shared<dannan::listen::Certificates>(dannan::listen::CertificatePaths{_config.tls_certificate, _config.tls_key, {}});
  if (_config.mtls_port != 0) {
    _mtls_certificates =
        std::make_shared<dannan::listen::Certificates>(dannan::listen::CertificatePaths{_config.tls_certificate, _config.tls_key, _config.tls_client_ca});
  }

  // A caller is a signed-in session; with an issuer, Lugh's own access tokens are callers too.
  // There is no other way in: the one credential Lugh is born with is root's password, made at
  // genesis, and it opens a session only through the sign-in pages.
  const auto es256 = ConfigLoader::relaxation(_program.settings(), "tokens.es256");
  if (!_config.issuer.empty()) {
    _token_issuer = std::make_shared<oauth::TokenIssuer>(services.keys, _config.issuer, wall, time, _host.suite.entropy, _host.verifiers, services.directory,
                                                         services.grants, oauth::Es256Signing{es256, _program.logger("tokens")});
  }
  session::SessionCallers::BearerCheck bearer;
  _dpop = std::make_shared<oauth::DpopChecker>(time, wall, _host.verifiers);
  if (_token_issuer) {
    bearer = [issuer = _token_issuer, dpop = _dpop](const http::HttpRequest& request) { return oauth::api_caller(*issuer, *dpop, request); };
  }
  std::shared_ptr<http::CallerResolver> resolver = std::make_shared<session::SessionCallers>(services.sessions, bearer);

  // Route handlers run on the io threads: they are coroutines, and suspend on the pools rather than
  // block.
  _throttle = std::make_shared<http::Throttle>(time);
  _router = std::make_shared<http::Router>(_io.get_executor(), _throttle, resolver);
  _client_address = std::make_shared<http::ClientAddress>(_config.trusted_proxies);
  auto& router = *_router;

  _health = std::make_unique<http::HealthRoutes>([&readiness = _program.context().readiness()] {
    const auto health = readiness.health();
    return health == dannan::status::Health::ready || health == dannan::status::Health::degraded;
  });
  _health->register_routes(router);
  _user_routes =
      std::make_unique<api::UserRoutes>(services.directory, services.reach, services.factors, services.authenticator, services.links, services.sessions);
  _user_routes->register_routes(router);
  _group_routes = std::make_unique<api::GroupRoutes>(services.directory, services.reach);
  _group_routes->register_routes(router);
  _policy_routes = std::make_unique<api::PolicyRoutes>(services.policies, services.directory);
  _policy_routes->register_routes(router);
  _scope_routes = std::make_unique<api::ScopeRoutes>(services.grants, services.reach);
  _scope_routes->register_routes(router);
  _app_routes = std::make_unique<api::AppRoutes>(services.apps, services.reach);
  _app_routes->register_routes(router);
  _audit_routes = std::make_unique<api::AuditRoutes>(services.audit);
  _audit_routes->register_routes(router);
  _key_routes = std::make_unique<api::KeyRoutes>(services.keys);
  _key_routes->register_routes(router);
  _me_routes = std::make_unique<api::MeRoutes>(services.directory, services.sessions);
  _me_routes->register_routes(router);
  _session_routes = std::make_unique<api::SessionRoutes>(services.sessions, services.directory, services.passwords, services.authenticator);
  _session_routes->register_routes(router);
  _app_password_routes = std::make_unique<api::AppPasswordRoutes>(services.app_passwords, services.reach);
  _app_password_routes->register_routes(router);
  auto pre_sessions = std::make_shared<session::PreSessions>(time, _host.suite.entropy, _host.hmac_sha256, authn::Authenticator::Settings{}.lifetime);
  _pages = std::make_unique<signin::Pages>(services.authenticator, services.directory, services.sessions, pre_sessions);
  // A person's own factors, behind the re-authentication window (TODO/2026-11-15-self-factors.md).
  _factor_routes = std::make_unique<api::FactorRoutes>(services.sessions, std::make_shared<session::Reauthentications>(time), services.directory,
                                                       services.reach, services.factors, services.authenticator, authn::Authenticator::Settings{}.issuer);
  // WebAuthn (P11): the RP ID is the issuer's host and the issuer's origin is where ceremonies come
  // from, so it is offered only when the issuer is set. The pages and the factor routes share one
  // set of challenges.
  if (const auto where = _config.issuer.empty() ? std::nullopt : client::https_target(_config.issuer)) {
    const auto origin = "https://" + where->host + (where->port == "443" ? std::string() : ":" + where->port);
    const auto challenges = std::make_shared<authn::Challenges>(time, _host.suite.entropy, _host.hmac_sha256);
    _pages->webauthn({where->host, {origin}, "Lugh", challenges, services.factors});
    _factor_routes->webauthn({where->host, {origin}, "Lugh", challenges});
  } else {
    _logger.warn("No oauth.issuer: WebAuthn is not offered, so nobody can reach the phr level");
  }
  _pages->register_routes(router);
  _factor_routes->register_routes(router);
  _metadata_routes = std::make_unique<oauth::MetadataRoutes>(
      services.keys, oauth::MetadataRoutes::Settings{_config.issuer, _config.allow_client_secrets, _config.mtls_port, !es256.refuse});
  _metadata_routes->register_routes(router);
  if (_config.issuer.empty()) _logger.warn("No oauth.issuer: the OAuth metadata, the code flow and the token endpoint are not served");
  if (_token_issuer) {
    auto clients = std::make_shared<oauth::ClientAuthenticator>(services.apps, _hashing.get_executor(), _host.passwords.argon2id, _host.verifiers, wall, time,
                                                                _config.issuer);
    auto refresh = std::make_shared<oauth::RefreshTokens>(services.store, wall, _host.suite.entropy, services.sessions, services.audit);
    _flow_routes = std::make_unique<oauth::FlowRoutes>(
        oauth::FlowRoutes::Parts{services.apps, services.directory, services.sessions, services.consents, _token_issuer, clients, refresh, _dpop,
                                 std::make_shared<oauth::DeviceGrants>(time, _host.suite.entropy), &time, &wall, &_host.suite.entropy});
    _flow_routes->register_routes(router);
    _logout_routes = std::make_unique<oauth::LogoutRoutes>(services.apps, services.sessions, _token_issuer);
    _logout_routes->register_routes(router);
    _backchannel = std::make_shared<oauth::BackchannelLogout>(
        services.apps, _token_issuer,
        std::make_shared<http::HttpsOutbound>(_io, time, _host.environment, outbound_tuning(_host.suite, _program.settings(), _program.logger("tls")),
                                              _config.outbound_ca),
        services.audit, time, oauth::BackchannelLogout::Settings{});
    services.sessions->on_end([backchannel = _backchannel](const session::Session& session, const std::string&) { backchannel->session_ended(session); });
  }

  // POSIX numbers, whether or not LDAP is listening here.
  if (_config.ldap_uid_range) {
    services.directory->numbers_set(
        std::make_shared<directory::PosixNumbers>(_shared.space(), _shared.turn(), _host.suite.entropy, _io.get_executor(),
                                                  directory::PosixNumbers::Range{_config.ldap_uid_range->first, _config.ldap_uid_range->second},
                                                  directory::PosixNumbers::Range{_config.ldap_gid_range->first, _config.ldap_gid_range->second}));
    _ldap_routes = std::make_unique<api::LdapRoutes>(services.directory);
    _ldap_routes->register_routes(router);
  }

  http::HttpPipeline::Limits limits;
  limits.connections = _config.https_most_connections;
  _server = std::make_shared<http::HttpServer>(_log, _io, _certificates, _client_address, time, browser_tls, limits);
  // The router first, under the paths it owns; then the dashboard, when there is one, for every
  // other path; anything left is a 404.
  for (const auto* prefix : {"/health", "/ready", "/api", "/oauth2", "/.well-known", "/signin", "/signout"}) _server->middleware_add(router.middleware(prefix));
  if (!_config.static_directory.empty()) {
    const http::StaticSite site(http::StaticSite::read(_config.static_directory));
    _server->middleware_add(site.middleware());
    _logger.info("The dashboard: " + std::to_string(site.size()) + " files from " + _config.static_directory);
  } else {
    _logger.info("No static.directory: the dashboard is not served");
  }
  if (const auto listening = _server->listen(_config.address, _config.port); !listening.ok) throw std::runtime_error(listening.error);

  // The mTLS listener, when there is one: the same routes, and every connection asked for a client
  // certificate (RFC 8705).
  if (_config.mtls_port != 0) {
    // A client's own certificate is whatever its owner made, so the mTLS listener takes a classical one
    // under a Relaxation of its own.
    auto mtls_tls = tls_tuning(_host.suite, _program.settings(), _program.logger("tls"), "mtls");
    mtls_tls.classical.peer = ConfigLoader::relaxation(_program.settings(), "mtls.peer");
    _mtls_server = std::make_shared<http::HttpServer>(_log, _io, _mtls_certificates, _client_address, time, mtls_tls, limits, true);
    for (const auto* prefix : {"/health", "/ready", "/api", "/oauth2"}) _mtls_server->middleware_add(router.middleware(prefix));
    if (const auto listening = _mtls_server->listen(_config.address, _config.mtls_port); !listening.ok) throw std::runtime_error(listening.error);
  }

  // LDAP, a second front end on the directory (TODO/2026-11-04-ldap.md).
  if (_config.ldap_port != 0 || _config.ldap_starttls_port != 0) {
    ldap::Tree::Settings tree_settings;
    tree_settings.base_dn = _config.ldap_base_dn;
    tree_settings.home = _config.ldap_home;
    tree_settings.shell = _config.ldap_shell;
    tree_settings.primary_group = _config.ldap_primary_group;
    auto tree = std::make_shared<ldap::Tree>(services.directory, tree_settings);
    ldap::Operations::Settings operation_settings;
    operation_settings.vendor_version = LUGH_VERSION;
    operation_settings.extensions = {ldap::kStartTlsOid, ldap::kWhoAmIOid, ldap::kPasswordModifyOid};
    operation_settings.controls = {ldap::kPagedResultsOid, ldap::kAssertionOid};
    ldap::ConnectionParts parts;
    parts.binder = std::make_shared<ldap::Binder>(tree, services.directory, services.authenticator, services.app_passwords, services.grants, services.audit);
    parts.operations = std::make_shared<ldap::Operations>(tree, operation_settings);
    parts.writes = std::make_shared<ldap::Writes>(tree, services.directory, services.sessions, services.passwords, services.authenticator, services.reach);
    parts.certificates = _certificates;
    parts.throttle = _throttle;
    parts.anonymous_bind = _config.ldap_anonymous_bind;
    parts.most_pending = _config.ldap_most_pending;
    parts.idle = std::chrono::seconds(_config.ldap_idle_seconds);
    const auto ldap_tls = tls_tuning(_host.suite, _program.settings(), _program.logger("tls"), "ldap");
    for (const auto& [port, with_tls] : {std::pair{_config.ldap_port, true}, std::pair{_config.ldap_starttls_port, false}}) {
      if (port == 0) continue;
      auto listener = std::make_shared<ldap::LdapServer>(_log, _io, parts, with_tls, time, ldap_tls);
      if (const auto listening = listener->listen(_config.address, port); !listening.ok) throw std::runtime_error(listening.error);
      _ldap_servers.push_back(std::move(listener));
    }
  }

  rotate_when_due();
  refresh_sessions();
  if (_backchannel) deliver_logouts();

  _server->start();
  if (_mtls_server) _mtls_server->start();
  for (const auto& one : _ldap_servers) one->start();
  _program.context().readiness().set("lugh.serving", dannan::status::Health::ready);
}

// Once an hour, a key that has signed for its time is replaced (the new one published for an hour
// before it signs). A failure is logged and tried again the next hour.
void Serving::rotate_when_due() {
  _rotation.expires_after(std::chrono::hours(1));
  _rotation.async_wait([self = shared_from_this()](const boost::system::error_code& ec) {
    if (ec || self->_stopping) return;
    self->_services.keys->rotate_due(kTransitionDeadline, self->_io.get_executor(), [self](Status rotated) {
      if (!rotated.ok) self->_logger.error("Key rotation: " + rotated.error);
      if (!self->_stopping) self->rotate_when_due();
    });
  });
}

// Every minute, each session's user and scopes are read again, and the sessions of users removed or
// disabled, and those expired, end.
void Serving::refresh_sessions() {
  _refresh.expires_after(std::chrono::minutes(1));
  _refresh.async_wait([self = shared_from_this()](const boost::system::error_code& ec) {
    if (ec || self->_stopping) return;
    self->_services.sessions->refresh(kTransitionDeadline, self->_io.get_executor(), [self](Status refreshed) {
      if (!refreshed.ok) self->_logger.error("Session refresh: " + refreshed.error);
      if (!self->_stopping) self->refresh_sessions();
    });
  });
}

// Every second, the back-channel logouts that are due. A post that is slow holds up no other.
void Serving::deliver_logouts() {
  _logout_tick.expires_after(std::chrono::seconds(1));
  _logout_tick.async_wait([self = shared_from_this()](const boost::system::error_code& ec) {
    if (ec || self->_stopping) return;
    self->_backchannel->deliver_due(kTransitionDeadline, self->_io.get_executor(), [](Status) {});
    self->deliver_logouts();
  });
}

void Serving::drain() {
  _logger.info("Stopping: the listeners take no new connection");
  _program.context().readiness().set("lugh.serving", dannan::status::Health::draining, "stopping");
  if (_server) _server->stop();
  if (_mtls_server) _mtls_server->stop();
  for (const auto& one : _ldap_servers) one->stop();
}

void Serving::stop() {
  _stopping = true;
  boost::asio::post(_io, [self = shared_from_this()] {
    self->_rotation.cancel();
    self->_refresh.cancel();
    self->_logout_tick.cancel();
  });
  _blocking.join();
  _hashing.join();
  if (_services.store) _services.store->abandon_waiters();
  if (_services.reach) _services.reach->abandon_waiters();
  if (_services.audit) _services.audit->abandon_pending();
}

void Serving::reload() {
  for (const auto& one : {_certificates, _mtls_certificates}) {
    if (!one) continue;
    try {
      one->reload();
      _logger.info("Certificates reloaded from " + one->paths().chain.string());
    } catch (const std::runtime_error& refused) {
      _logger.error(std::string("Certificates not reloaded, the old ones kept: ") + refused.what());
    }
  }
}

// The log for a command word, which runs before any node: the helper's settings, read the same way.
// The node's own sink is the helper's, which it keeps to itself, so Lugh's components write through this
// one, made from the same two settings. Each writes a whole line to stderr in one write.
std::shared_ptr<dannan::status::LogSink> command_log(const Host& host, const dannan::config::Settings& settings) {
  return dannan::status::console_sink(dannan::status::parse_log_format(settings.text("log.format").value_or("text")),
                                      dannan::status::parse_log_level(settings.text("log.level").value_or("info")), host.wall);
}

// A command word's work, before any node: its own io_context and pools, as it needs nothing else.
int on_the_host(const Host& host, const dannan::config::Settings& settings, const Config& config, const std::shared_ptr<dannan::status::LogSink>& log,
                const std::function<Task<int>(Ports)>& work) {
  boost::asio::io_context io_context;
  boost::asio::thread_pool blocking(kBlockingThreads);
  boost::asio::thread_pool hashing(kHashingThreads);
  const JoinPools join_pools{blocking, hashing};

  auto files = std::make_shared<system::SystemFiles>(blocking.get_executor(), host.disk);
  auto console = std::make_shared<system::SystemConsole>(blocking.get_executor());
  auto keyrings =
      std::make_shared<keys::KeyringManager>(log, files, console, host.shared_environment(), config.state_directory, hashing.get_executor(),
                                             keys::dannan_custody(host.disk, config.state_directory, host.suite), host.at_rest, host.passwords.argon2id);
  const Ports ports{log,
                    host.time,
                    host.wall,
                    host.suite.entropy,
                    files,
                    console,
                    keyrings,
                    blocking.get_executor(),
                    hashing.get_executor(),
                    host.at_rest,
                    host.passwords,
                    host.hmac_sha256,
                    totp_crypto(host, settings),
                    host.signers,
                    host.verifiers};
  return run_until(io_context, work(ports));
}

// The node a command word runs its work on: Dannan's helper builds none for a command, and the directory is in the store of one. As
// the service's, but that nothing of Lugh's listens on it and it is not advertised. It has an io_context and threads of its own, so
// that starting and stopping it may wait where the command's work runs.
class CommandNode {
 public:
  // `source`: the custody the keyring was opened under. `disk`: where the node finds it.
  CommandNode(const Host& host, const dannan::config::Settings& settings, const Config& config, std::shared_ptr<dannan::status::LogSink> log,
              const keys::Custody::Source& source, dannan::storage::FileSystem& disk)
      : _time(host.time), _log(std::move(log)), _work(boost::asio::make_work_guard(_io)) {
    const dannan::crypto::openssl::EvpHash hash(dannan::crypto::algorithm::sha384);
    const auto kdf = std::make_shared<const dannan::crypto::openssl::EvpHkdf>(dannan::crypto::algorithm::sha384);
    auto node = dannan::config::node_config(settings, host.environment, [&](const std::filesystem::path& file) {
      return dannan::identity::load_cluster_key(host.disk, file, hash, kdf, dannan::identity::cluster_key_v2);
    });
    node.version = LUGH_VERSION;
    const auto root = settle_node(host, settings, config, node);
    if (!node.custody) node.custody = keys::dannan_key_source(source);
    _node.emplace(_io, dannan::Ports{host.time, host.wall, host.environment, disk, *_log, host.suite}, std::move(node));
    _store = prepared_store(host, _node->context(), root);
    _revoked = dannan::config::node_revocations(settings);
  }
  ~CommandNode() { _stop(); }
  CommandNode(const CommandNode&) = delete;
  CommandNode& operator=(const CommandNode&) = delete;

  // Waits on the devices, and throws when the node cannot start: another has the state directory, say.
  SharedDirectory& start() {
    for (std::size_t i = 0; i < kCommandThreads; ++i) _threads.emplace_back([this] { _io.run(); });
    _node->start();
    for (const auto& revocation : _revoked) _node->context().identity().revoke(revocation);
    _store->open_store();
    _shared = std::make_unique<SharedDirectory>(_log, _time, _node->context(), _store->context(), _io, false, nullptr);
    _shared->start();
    return *_shared;
  }

 private:
  static constexpr std::size_t kCommandThreads = 2;

  void _stop() {
    if (_shared) _shared->stop();
    if (!_threads.empty()) {
      _store->stop();
      _node->stop();
    }
    _work.reset();
    _io.stop();
    for (auto& thread : _threads) thread.join();
    _threads.clear();
  }

  const dannan::contract::TimeSource& _time;
  std::shared_ptr<dannan::status::LogSink> _log;
  // Before the io_context, as main holds its own.
  std::unique_ptr<SharedDirectory> _shared;
  boost::asio::io_context _io;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type> _work;
  std::optional<dannan::Node> _node;
  std::unique_ptr<dagda::Node> _store;
  decltype(dannan::config::node_revocations(std::declval<const dannan::config::Settings&>())) _revoked;
  std::vector<std::thread> _threads;
};

// `lugh-node init`. It begins a directory, so it is refused where the settings name a cluster to join: that one has its own.
int init(const Host& host, const dannan::config::Settings& settings) {
  const auto loaded = ConfigLoader::read(settings, ConfigLoader::Purpose::init);
  if (!loaded.ok) throw std::runtime_error(loaded.error);
  const auto& config = loaded.value;
  if (!settings.list("cluster.bootstrap").empty()) {
    throw std::runtime_error("cluster.bootstrap names a cluster to join, and init begins a directory of its own: run it before any node is named there");
  }
  const auto log = command_log(host, settings);
  // The node opens the custody init has just made. A credential's root is only in memory then, so the node reads it from there, at a
  // path where nothing is ever written.
  std::optional<keys::HeldCredential> held;
  std::optional<CommandNode> node;
  const StartNode start = [&](const keys::Custody::Source& made, std::optional<SecureBuffer> root) -> SharedDirectory& {
    auto source = made;
    if (root) {
      const auto directory = std::filesystem::path(config.state_directory) / "init-credential";
      held.emplace(host.disk, directory / keys::kCredentialName, std::move(*root));
      source = keys::Custody::Source::credential(directory.string());
    }
    node.emplace(host, settings, config, log, source, held ? static_cast<dannan::storage::FileSystem&>(*held) : host.disk);
    return node->start();
  };
  return on_the_host(host, settings, config, log, [&](Ports ports) { return run_init(config.passphrase, std::move(ports), config.state_directory, start); });
}

// The name of the lock a Dannan node takes on its state directory.
constexpr std::string_view kNodeStateLock = ".dannan.lock";

// `lugh-node recover <name>`. The state directory's lock is the one the node holds while it runs, so
// this refuses while the service is up, and the service does not start under it. The command's own node takes the same lock, so it is
// let go just before; should the service start in between, that node refuses.
int recover(const Host& host, const dannan::config::Settings& settings) {
  const auto loaded = ConfigLoader::read(settings, ConfigLoader::Purpose::recover);
  if (!loaded.ok) throw std::runtime_error(loaded.error);
  const auto& config = loaded.value;
  if (settings.positional.size() != 2) throw std::runtime_error("recover takes one name: lugh-node recover <name>");

  // As anybody else, root included, it would leave files the service cannot open.
  struct stat state{};
  if (::stat(config.state_directory.c_str(), &state) != 0) throw std::runtime_error("there is no state directory " + config.state_directory);
  if (state.st_uid != ::geteuid()) throw std::runtime_error("run recover as the user who owns " + config.state_directory + ", as the service runs");

  const auto log = command_log(host, settings);
  std::unique_ptr<dannan::identity::StateLock> lock;
  try {
    lock = std::make_unique<dannan::identity::StateLock>(config.state_directory, kNodeStateLock, host.disk);
  } catch (const std::runtime_error& held) {
    dannan::status::ScopedLogger(log, "node").error(std::string("Stop the service first: ") + held.what());
    return 1;
  }
  std::optional<CommandNode> node;
  const StartNode start = [&](const keys::Custody::Source& source, std::optional<SecureBuffer>) -> SharedDirectory& {
    lock.reset();
    node.emplace(host, settings, config, log, source, host.disk);
    return node->start();
  };
  return on_the_host(host, settings, config, log, [&](Ports ports) { return run_recover(std::move(ports), config, settings.positional[1], start); });
}

// At a start, before the Dannan node is built, on pools of its own as init's: the keyring, opened under
// the node's key custody. A keyring from before custody is moved under it here, so custody exists when
// the node opens it, and a passphrase is typed once, for both.
Result<keys::KeyringManager::Opened> open_keyring(const Host& host, const Config& config, std::shared_ptr<dannan::status::LogSink> log) {
  boost::asio::io_context io_context;
  boost::asio::thread_pool blocking(kBlockingThreads);
  boost::asio::thread_pool hashing(kHashingThreads);
  const JoinPools join_pools{blocking, hashing};

  keys::KeyringManager keyrings(std::move(log), std::make_shared<system::SystemFiles>(blocking.get_executor(), host.disk),
                                std::make_shared<system::SystemConsole>(blocking.get_executor()), host.shared_environment(), config.state_directory,
                                hashing.get_executor(), keys::dannan_custody(host.disk, config.state_directory, host.suite), host.at_rest,
                                host.passwords.argon2id);
  return run_until(io_context, keyrings.open());
}

}  // namespace

int main(int argc, char* argv[]) {
  // A core dump of an identity server is a copy of its keys, and so is a debugger attached to it.
  // The unit says LimitCORE=0 too; this covers a run outside it.
  if (const auto hardening = dannan::identity::harden_process(); !hardening.core_dumps_disabled || !hardening.attach_refused) {
    std::cerr << "warning: the process is not fully hardened: " << hardening.detail << "\n";
  }

  // The process's own adapters, made here and nowhere else, and alive until main returns.
  const dannan::crypto::openssl::StandardSuite standard;
  const dannan::contract::SteadyTimeSource steady;
  const dannan::contract::SystemWallClock wall;
  dannan::storage::PosixFileSystem disk;
  const dannan::config::ProcessEnvironment environment;
  dagda::store::PosixLocalStoreFiles store_files;
  const dannan::crypto::openssl::EvpAead sealer(dannan::crypto::algorithm::aes_256_gcm);
  const dannan::crypto::openssl::EvpHkdf hkdf_sha256(dannan::crypto::algorithm::sha256);
  const crypto::AtRest at_rest{standard.suite().entropy, sealer, hkdf_sha256};
  const dannan::crypto::openssl::Argon2id argon2id(standard.suite().entropy);
  const crypto::PasswordPorts passwords{standard.suite().entropy, argon2id};
  const dannan::crypto::openssl::EvpHmac hmac_sha256(dannan::crypto::algorithm::sha256);
  const dannan::crypto::openssl::EvpHmac hmac_sha1(dannan::crypto::algorithm::sha1);
  const dannan::crypto::openssl::EvpSigner sign_es256(dannan::crypto::algorithm::es256, standard.suite().entropy);
  const dannan::crypto::openssl::EvpSigner sign_ed25519(dannan::crypto::algorithm::ed25519, standard.suite().entropy);
  const dannan::crypto::openssl::EvpSigner sign_ml_dsa_65(dannan::crypto::algorithm::ml_dsa_65, standard.suite().entropy);
  const client::Signers signers{sign_es256, sign_ed25519, sign_ml_dsa_65};
  const dannan::crypto::openssl::EvpVerifier check_es256(dannan::crypto::algorithm::es256);
  const dannan::crypto::openssl::EvpVerifier check_ed25519(dannan::crypto::algorithm::ed25519);
  const dannan::crypto::openssl::EvpVerifier check_ml_dsa_65(dannan::crypto::algorithm::ml_dsa_65);
  const client::Verifiers verifiers{check_es256, check_ed25519, check_ml_dsa_65};
  const auto& suite = standard.suite();
  const dagda::domain::WrapSuite wrap{suite.exchange, suite.kdf, suite.frames, suite.entropy, suite.verifier, suite.hash};
  const Host host{suite, at_rest, passwords, hmac_sha256, hmac_sha1, signers, verifiers, steady, wall, disk, environment, store_files, wrap};

  dannan::supervise::ProgramSpec spec;
  spec.name = "lugh-node";
  spec.prefix = "LUGH";
  spec.version = LUGH_VERSION;
  spec.default_config = ConfigLoader::kInstalledPath;
  spec.settings = [](dannan::config::Reader& reader) { ConfigLoader::add_settings(reader); };

  // Read and checked before any node is built, so a setting that cannot be used stops the start
  // (exit 2), naming it.
  Config config;
  std::shared_ptr<dannan::status::LogSink> log;
  std::optional<StoreRoot> root;
  spec.configure = [&](const dannan::config::Settings& settings, dannan::NodeConfig& node) {
    auto loaded = ConfigLoader::read(settings, ConfigLoader::Purpose::serve);
    if (!loaded.ok) throw std::runtime_error(loaded.error);
    config = std::move(loaded.value);
    log = command_log(host, settings);
    root = settle_node(host, settings, config, node);
    dannan::status::ScopedLogger(log, "node")
        .warn("The store's key is still the cluster key's version 1 derivation (HKDF-SHA256), which keeps " + root->state.string() +
              " readable; it moves to version 2 when the store can re-seal");
  };
  spec.commands["init"] = [&host](const dannan::config::Settings& settings) { return init(host, settings); };
  spec.commands["recover"] = [&host](const dannan::config::Settings& settings) { return recover(host, settings); };

  // Before the node is built: the keyring, under custody, and custody's source the node's too, unless
  // the operator named one (cluster.custody.*). A keyring that cannot be opened fails the start, exit 1.
  keys::Keyring keyring;
  spec.before_start = [&](const dannan::config::Settings&, dannan::NodeConfig& node) -> std::optional<int> {
    const dannan::status::ScopedLogger logger(log, "node");
    logger.info(std::string("Lugh ") + LUGH_VERSION);
    logger.info(config.path.empty() ? "No configuration file; defaults, environment and command line only" : "Configuration " + config.path);
    auto opened = open_keyring(host, config, log);
    if (!opened.ok) {
      logger.error(opened.error);
      return 1;
    }
    if (!node.custody) node.custody = keys::dannan_key_source(opened.value.source);
    keyring = std::move(opened.value.keyring);
    return std::nullopt;
  };

  // Outlives the Dannan node and its io: what still holds a part of it goes with them.
  std::unique_ptr<SharedDirectory> shared;
  std::unique_ptr<dagda::Node> store;
  spec.prepare = [&](dannan::Node& node) { store = prepared_store(host, node.context(), *root); };

  std::shared_ptr<Serving> serving;
  const auto code = dannan::supervise::run_node_program(argc, argv, host.suite, std::move(spec), [&](dannan::supervise::Program& program) {
    program.on_drain([&](dannan::contract::Deadline, std::function<void()> done) {
      if (serving) serving->drain();
      done();
    });
    program.on_stop([&] {
      if (serving) serving->stop();
      serving.reset();
    });
    // After Serving, which asks them, and before the Dannan node stops.
    program.on_stop([&] {
      if (shared) shared->stop();
      if (store) store->stop();
      store.reset();
    });
    program.on_reload([&] {
      if (serving) serving->reload();
    });
    program.on_exit([&] { dannan::status::ScopedLogger(log, "node").info("Stopped"); });
    // On the main thread: it waits on the devices.
    store->open_store();
    const auto say = [log, &readiness = program.context().readiness()](directory::Standing standing) {
      const dannan::status::ScopedLogger logger(log, "directory");
      const bool ready = standing.health == dannan::status::Health::ready;
      if (ready) logger.info("The directory is up to date with the cluster's");
      if (!ready) logger.warn("Not ready: " + standing.reason);
      readiness.set("lugh.directory", standing.health, std::move(standing.reason));
    };
    shared = std::make_unique<SharedDirectory>(log, host.time, program.context(), store->context(), program.io(), config.ldap_uid_range.has_value(), say);
    shared->start();
    serving = std::make_shared<Serving>(host, program, config, log, std::move(keyring), *shared);
    serving->start();
    program.context().nodes().advertise(std::string(kLughAdvert), {});
  });
  return code;
}
