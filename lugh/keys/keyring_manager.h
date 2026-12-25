//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <memory>
#include <optional>
#include <string>

#include "dannan/status/log.h"
#include "lugh/core/secure_bytes.h"
#include "lugh/core/status.h"
#include "lugh/core/task.h"
#include "lugh/crypto/argon2.h"
#include "lugh/crypto/ports.h"
#include "lugh/keys/custody.h"
#include "lugh/keys/keyring.h"
#include "lugh/system/console.h"
#include "lugh/system/environment.h"
#include "lugh/system/files.h"

namespace lugh::keys {

// A passphrase is all that stands between a stolen disk and the keys: no shorter than this.
inline constexpr std::size_t kShortestPassphrase = 16;

// The keyring in the state directory: making it (`lugh-node init`), finding its master key, and
// opening it at start. The master key is the node's custody's (keys/custody.h, P8.1): one root, the
// systemd credential or the passphrase, unseals both. A keyring from before custody is moved under it
// at its first start.
class KeyringManager {
 public:
  static constexpr const char* kFileName = "keyring";
  // The keyring as it was before its move under custody, kept until the next release.
  static constexpr const char* kBeforeCustody = "keyring.pre-custody";

  // `hashing` runs Argon2id over a passphrase, which takes its whole 64 MiB and a while; custody's
  // calls wait on the disk and Argon2id, so they run there too. What `crypto` refers to, and `argon2id`,
  // for a keyring from before custody, outlive this.
  KeyringManager(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<system::Files> files, std::shared_ptr<system::Console> console,
                 std::shared_ptr<const system::Environment> environment, std::string state_directory, Executor hashing, std::shared_ptr<Custody> custody,
                 const crypto::AtRest& crypto, const dannan::crypto::PasswordHash& argon2id);

  std::string path() const;

  struct Created {
    Keyring keyring;
    // The new custody's root, for systemd-creds: the one secret the operator seals.
    SecureBuffer master_key;
  };

  // The keyring, and the source custody was opened or made under, which the Dannan node is given in
  // turn so that both open the one custody with the one passphrase.
  struct Opened {
    Keyring keyring;
    Custody::Source source;
  };

  // `lugh-node init`: custody under a new root, and an empty keyring under its key, not yet saved.
  // The caller hands the root to systemd-creds and then calls save_new(), or discard_new() when the
  // root never reached its credential, so a failed init leaves nothing behind. Refused if there is a
  // keyring already, or custody.
  Task<Result<Created>> create_for_credential();

  // `lugh-node init --passphrase`: asks for a passphrase twice, makes custody under it (stretched at
  // Dannan's costs), and saves a new keyring under custody's key. The passphrase is in the source it
  // gives, for the node that genesis runs on.
  Task<Result<Opened>> create_with_passphrase();

  // Removes the custody create_for_credential() made, after its root could not be handed on.
  Task<Status> discard_new();

  // Saves a keyring where there is none, refusing to replace one.
  Task<Status> save_new(const Keyring& keyring);

  // Saves a keyring over the one there.
  Task<Status> save(const Keyring& keyring);

  // At start, before the Dannan node is built: reads the keyring, opens custody under its source (the
  // credential, or the passphrase, asked for) and the keyring under custody's key. A keyring from before
  // custody is opened under its own master key, then moved: custody adopts that root, the old file is
  // kept beside it, and the keyring is sealed again under custody's key. A start that stops part way
  // starts again where it was.
  Task<Result<Opened>> open();

 private:
  Task<Status> _refuse_existing() const;
  Task<Result<std::string>> _credentials_directory() const;
  Task<Result<SecureBuffer>> _from_credential() const;
  Task<std::optional<Secret>> _ask_passphrase();
  Task<Result<SecureBuffer>> _from_custody(Custody::Source source);
  Task<Result<Keyring>> _move_under_custody(Bytes file, Keyring keyring, Custody::Source source);
  // A keyring custody's key does not open: opened under the key the earlier derivation gave, if that
  // opens it, then sealed again under `key` and saved. No keyring when that key does not open it either.
  Task<Result<std::optional<Keyring>>> _seal_again(Bytes file, Custody::Source source, SecureBuffer key);

  dannan::status::ScopedLogger _logger;
  std::shared_ptr<system::Files> _files;
  std::shared_ptr<system::Console> _console;
  std::shared_ptr<const system::Environment> _environment;
  std::string _state_directory;
  Executor _hashing;
  std::shared_ptr<Custody> _custody;
  crypto::AtRest _crypto;
  const dannan::crypto::PasswordHash& _argon2id;
};

}  // namespace lugh::keys
