//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/keys/keyring_manager.h"

#include <exception>
#include <utility>

namespace lugh::keys {

namespace {

// A credential is the 32 bytes and nothing else; a little room to say how wrong it is.
constexpr std::size_t kMostCredentialBytes = 4096;

// One of custody's calls, on the pool, its failure (the operator's to act on) an answer.
template <typename T, typename Call>
Task<Result<T>> custody_call(const Executor& pool, Call call) {
  co_return co_await offload(pool, [call = std::move(call)]() -> Result<T> {
    try {
      return Result<T>::success(call());
    } catch (const std::exception& refused) {
      return Result<T>::failure(refused.what());
    }
  });
}

Bytes fresh_id(dannan::crypto::Entropy& entropy) {
  Bytes id(kKeyringIdBytes);
  entropy.fill(id);
  return id;
}

}  // namespace

KeyringManager::KeyringManager(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<system::Files> files, std::shared_ptr<system::Console> console,
                               std::shared_ptr<const system::Environment> environment, std::string state_directory, Executor hashing,
                               std::shared_ptr<Custody> custody, const crypto::AtRest& crypto, const dannan::crypto::PasswordHash& argon2id)
    : _logger(std::move(log), "keys"),
      _files(std::move(files)),
      _console(std::move(console)),
      _environment(std::move(environment)),
      _state_directory(std::move(state_directory)),
      _hashing(std::move(hashing)),
      _custody(std::move(custody)),
      _crypto(crypto),
      _argon2id(argon2id) {}

std::string KeyringManager::path() const { return _state_directory + "/" + kFileName; }

Task<Status> KeyringManager::_refuse_existing() const {
  if (co_await _files->exists(path())) {
    co_return Status::failure("there is a keyring at " + path() + " already; init would orphan everything sealed under it, so it is never replaced");
  }
  co_return Status::success();
}

Task<Result<KeyringManager::Created>> KeyringManager::create_for_credential() {
  using Answer = Result<Created>;
  if (const auto refused = co_await _refuse_existing(); !refused.ok) co_return Answer::failure(refused.error);

  auto made = co_await custody_call<Custody::Made>(_hashing, [custody = _custody] { return custody->create(Custody::Source::credential({})); });
  if (!made.ok) co_return Answer::failure(made.error);
  if (!made.value.root) co_return Answer::failure("custody under a credential gave no root to seal");

  KeyringHeader header;
  header.source = MasterKeySource::custody_credential;
  header.id = fresh_id(_crypto.entropy);
  auto keyring = Keyring::create(_crypto, std::move(header), made.value.keyring_key);
  if (!keyring.ok) co_return Answer::failure(keyring.error);

  co_return Answer::success(Created{std::move(keyring.value), std::move(*made.value.root)});
}

Task<Result<KeyringManager::Opened>> KeyringManager::create_with_passphrase() {
  using Answer = Result<Opened>;
  if (const auto refused = co_await _refuse_existing(); !refused.ok) co_return Answer::failure(refused.error);

  auto passphrase = co_await _console->read_secret("New master passphrase: ");
  if (!passphrase) co_return Answer::failure("no passphrase given");
  if (passphrase->size() < kShortestPassphrase) {
    co_return Answer::failure("a master passphrase is at least " + std::to_string(kShortestPassphrase) + " characters");
  }

  const auto again = co_await _console->read_secret("Again: ");
  if (!again || !(*again == *passphrase)) co_return Answer::failure("the passphrases differ");

  const auto held = std::make_shared<const Secret>(std::move(*passphrase));
  auto made = co_await custody_call<Custody::Made>(_hashing, [custody = _custody, held] { return custody->create(Custody::Source::typed(held)); });
  if (!made.ok) co_return Answer::failure(made.error);

  KeyringHeader header;
  header.source = MasterKeySource::custody_passphrase;
  header.id = fresh_id(_crypto.entropy);
  auto keyring = Keyring::create(_crypto, std::move(header), made.value.keyring_key);
  if (keyring.ok) {
    if (const auto saved = co_await save_new(keyring.value); !saved.ok) keyring = Result<Keyring>::failure(saved.error);
  }
  if (!keyring.ok) {
    co_await discard_new();
    co_return Answer::failure(keyring.error);
  }
  co_return Answer::success(Opened{std::move(keyring.value), Custody::Source::typed(held)});
}

Task<Status> KeyringManager::discard_new() {
  const auto removed = co_await custody_call<bool>(_hashing, [custody = _custody] {
    custody->remove();
    return true;
  });
  co_return removed.ok ? Status::success() : Status::failure(removed.error);
}

Task<Status> KeyringManager::save_new(const Keyring& keyring) {
  if (const auto made = co_await _files->make_directory(_state_directory); !made.ok) co_return made;

  auto sealed = keyring.seal(_crypto);
  if (!sealed.ok) co_return Status::failure(sealed.error);
  if (const auto written = co_await _files->write(path(), std::move(sealed.value), false); !written.ok) co_return written;

  _logger.info("Made keyring " + keyring.id_hex() + " at " + path() + ", under the node's key custody");
  co_return Status::success();
}

Task<Status> KeyringManager::save(const Keyring& keyring) {
  auto sealed = keyring.seal(_crypto);
  if (!sealed.ok) co_return Status::failure(sealed.error);
  co_return co_await _files->write(path(), std::move(sealed.value), true);
}

Task<Result<KeyringManager::Opened>> KeyringManager::open() {
  using Answer = Result<Opened>;

  if (!co_await _files->exists(path())) co_return Answer::failure("no keyring at " + path() + ": run `lugh-node init` first");

  auto file = co_await _files->read(path(), kMostKeyringBytes);
  if (!file.ok) co_return Answer::failure(file.error);

  const auto parsed = decode_header(file.value);
  if (!parsed) co_return Answer::failure(path() + " is not a Lugh keyring");
  const auto source = parsed->header.source;
  const bool by_credential = source == MasterKeySource::credential || source == MasterKeySource::custody_credential;

  // Custody's source: the credential's directory, or the passphrase, asked for once.
  Custody::Source custody_source;
  if (by_credential) {
    auto directory = co_await _credentials_directory();
    if (!directory.ok) co_return Answer::failure(directory.error);
    custody_source = Custody::Source::credential(std::move(directory.value));
  } else {
    auto passphrase = co_await _ask_passphrase();
    if (!passphrase) co_return Answer::failure("the keyring's master key is a passphrase, and none was given");
    custody_source = Custody::Source::typed(std::make_shared<const Secret>(std::move(*passphrase)));
  }

  if (from_custody(source)) {
    auto key = co_await _from_custody(custody_source);
    if (!key.ok) co_return Answer::failure(key.error);
    auto keyring = Keyring::open(_crypto, file.value, key.value);
    if (!keyring.ok) {
      // Sealed before the post-quantum move, perhaps: under the key the earlier derivation gave.
      auto sealed_again = co_await _seal_again(std::move(file.value), custody_source, std::move(key.value));
      if (!sealed_again.ok) co_return Answer::failure(sealed_again.error);
      if (!sealed_again.value) co_return Answer::failure(path() + ": " + keyring.error);
      co_return Answer::success(Opened{std::move(*sealed_again.value), std::move(custody_source)});
    }
    _logger.info("Opened keyring " + keyring.value.id_hex() + " at " + path() + ", holding " + std::to_string(keyring.value.size()) + " data keys");
    co_return Answer::success(Opened{std::move(keyring.value), std::move(custody_source)});
  }

  // From before custody: the master key the keyring was made for.
  Result<SecureBuffer> master_key = Result<SecureBuffer>::failure("no master key");
  if (by_credential) {
    master_key = co_await _from_credential();
  } else {
    master_key = co_await offload(_hashing, [&argon2id = _argon2id, header = parsed->header, held = custody_source.passphrase] {
      return crypto::stretch(argon2id, *held, header.salt, header.argon2, kMasterKeyBytes);
    });
  }
  if (!master_key.ok) co_return Answer::failure(master_key.error);
  auto keyring = Keyring::open(_crypto, file.value, master_key.value);
  if (!keyring.ok) co_return Answer::failure(path() + ": " + keyring.error);
  auto moved = co_await _move_under_custody(std::move(file.value), std::move(keyring.value), custody_source);
  if (!moved.ok) co_return Answer::failure(moved.error);
  co_return Answer::success(Opened{std::move(moved.value), std::move(custody_source)});
}

Task<Result<Keyring>> KeyringManager::_move_under_custody(Bytes file, Keyring keyring, Custody::Source source) {
  using Answer = Result<Keyring>;
  const auto was = keyring.header().source;

  // Custody first, adopting the root this keyring was opened with; a start that stopped after it
  // finds custody there and only opens it.
  const auto made = co_await custody_call<bool>(_hashing, [custody = _custody, source] {
    if (custody->exists()) return false;
    custody->adopt(source);
    return true;
  });
  if (!made.ok) co_return Answer::failure("cannot move the keyring under the node's key custody: " + made.error);
  auto key = co_await _from_custody(source);
  if (!key.ok) co_return Answer::failure("cannot move the keyring under the node's key custody: " + key.error);

  // The file as it was, kept beside it, before anything is sealed again.
  const auto before = _state_directory + "/" + kBeforeCustody;
  if (const auto kept = co_await _files->write(before, std::move(file), true); !kept.ok) co_return Answer::failure(kept.error);

  KeyringHeader header = keyring.header();
  header.source = was == MasterKeySource::credential ? MasterKeySource::custody_credential : MasterKeySource::custody_passphrase;
  header.salt.clear();
  header.argon2 = {};
  if (const auto rekeyed = keyring.rekey(_crypto, std::move(header), key.value); !rekeyed.ok) co_return Answer::failure(rekeyed.error);
  if (const auto saved = co_await save(keyring); !saved.ok) co_return Answer::failure(saved.error);

  _logger.info("Keyring " + keyring.id_hex() + " moved under the node's key custody (" + (made.value ? "adopted" : "already there") + "), holding " +
               std::to_string(keyring.size()) + " data keys; the file before is kept at " + before + " until the next release");
  co_return Answer::success(std::move(keyring));
}

Task<Result<std::optional<Keyring>>> KeyringManager::_seal_again(Bytes file, Custody::Source source, SecureBuffer key) {
  using Answer = Result<std::optional<Keyring>>;

  // Neither key opening it is the wrong root or an altered file, which the caller says as it always did.
  const auto earlier =
      co_await custody_call<SecureBuffer>(_hashing, [custody = _custody, source = std::move(source)] { return custody->open_earlier(source); });
  if (!earlier.ok) co_return Answer::success(std::nullopt);
  auto keyring = Keyring::open(_crypto, file, earlier.value);
  if (!keyring.ok) co_return Answer::success(std::nullopt);

  // The file is replaced whole, so a start that stops here finds the keyring as it was and does this again.
  const auto refused = "cannot seal the keyring again under the node's key custody: ";
  if (const auto rekeyed = keyring.value.rekey(_crypto, keyring.value.header(), key); !rekeyed.ok) co_return Answer::failure(refused + rekeyed.error);
  if (const auto saved = co_await save(keyring.value); !saved.ok) co_return Answer::failure(refused + saved.error);

  _logger.info("Keyring " + keyring.value.id_hex() + " at " + path() +
               " was under the key releases before 0.9 derived; sealed again under the node's key custody, holding " + std::to_string(keyring.value.size()) +
               " data keys");
  co_return Answer::success(std::optional<Keyring>(std::move(keyring.value)));
}

Task<Result<SecureBuffer>> KeyringManager::_from_custody(Custody::Source source) {
  co_return co_await custody_call<SecureBuffer>(_hashing, [custody = _custody, source = std::move(source)] { return custody->open(source); });
}

Task<Result<std::string>> KeyringManager::_credentials_directory() const {
  using Answer = Result<std::string>;
  const auto directory = _environment->get("CREDENTIALS_DIRECTORY");
  if (!directory || directory->empty()) {
    co_return Answer::failure(std::string("the keyring's master key is the systemd credential ") + kCredentialName +
                              ", and there is no $CREDENTIALS_DIRECTORY: start Lugh from its unit, which loads it");
  }
  if (!co_await _files->exists(*directory + "/" + kCredentialName))
    co_return Answer::failure(std::string("no credential ") + kCredentialName + " in " + *directory);
  co_return Answer::success(*directory);
}

Task<Result<SecureBuffer>> KeyringManager::_from_credential() const {
  using Answer = Result<SecureBuffer>;
  auto directory = co_await _credentials_directory();
  if (!directory.ok) co_return Answer::failure(directory.error);

  auto key = co_await _files->read_secret(directory.value + "/" + kCredentialName, kMostCredentialBytes);
  if (!key.ok) co_return key;
  if (key.value.size() != kMasterKeyBytes) {
    co_return Answer::failure(std::string("the credential ") + kCredentialName + " is " + std::to_string(key.value.size()) + " bytes; a master key is " +
                              std::to_string(kMasterKeyBytes));
  }
  co_return key;
}

Task<std::optional<Secret>> KeyringManager::_ask_passphrase() { co_return co_await _console->read_secret("Lugh master passphrase: "); }

}  // namespace lugh::keys
