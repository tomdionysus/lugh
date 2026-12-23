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

#include "dannan/crypto/suite.h"
#include "dannan/identity/key_custody.h"
#include "dannan/storage/file_system.h"
#include "lugh/core/secret.h"
#include "lugh/core/secure_bytes.h"

namespace lugh::keys {

// The name of the systemd credential that roots the node's custody, as the unit's
// LoadCredentialEncrypted= gives it. Before custody (P8.1) it was the keyring's master key itself;
// an install that had one keeps it, and custody adopts it as its root.
inline constexpr const char* kCredentialName = "lugh-master-key";

// What the node's custody derives the keyring's key under.
inline constexpr const char* kKeyringLabel = "lugh/keyring/1";

// The node's key custody (Dannan's, dannan/identity/key_custody.h): a node key and a seal root,
// sealed in the state directory under the operator's systemd credential or a passphrase. The keyring's
// key is derived from it, so there is one root to unseal. A port, so the keyring manager's tests,
// which run over files held in memory, hold custody in memory too.
//
// Every call waits on the state device, and on Argon2id for a passphrase: a caller runs it on a pool,
// never an io thread. A failure the operator can act on (no custody, the credential missing, a wrong
// root) throws std::runtime_error saying so, in the operator's terms.
class Custody {
 public:
  virtual ~Custody() = default;

  // What custody is sealed under. A passphrase is typed once, by the caller, and held here.
  struct Source {
    enum class Kind { credential, passphrase };
    Kind kind = Kind::credential;
    // For a credential: the directory systemd loaded it into ($CREDENTIALS_DIRECTORY).
    std::string credentials_directory;
    std::shared_ptr<const Secret> passphrase;

    static Source credential(std::string directory) { return {Kind::credential, std::move(directory), nullptr}; }
    static Source typed(std::shared_ptr<const Secret> passphrase) { return {Kind::passphrase, {}, std::move(passphrase)}; }
  };

  // What `create` makes: the keyring's key, and for a credential the new root, for the operator to
  // seal with systemd-creds; it is never stored in clear.
  struct Made {
    SecureBuffer keyring_key;
    std::optional<SecureBuffer> root;
  };

  virtual bool exists() const = 0;
  // `lugh-node init`: custody under a new root (a credential) or the passphrase. Throws if custody
  // exists: it is never replaced.
  virtual Made create(const Source& source) = 0;
  // An install from before custody: custody under the root the source already holds (the credential's
  // own bytes, or the passphrase), so the install keeps the one credential it has. Throws if custody
  // exists, or the credential cannot be read; leaves nothing behind when it throws.
  virtual void adopt(const Source& source) = 0;
  // The keyring's key, from custody opened under the source.
  virtual SecureBuffer open(const Source& source) const = 0;
  // The keyring's key as custody derived it before the post-quantum move (HKDF-SHA256, releases before
  // 0.9), from custody opened under the source: only to open a keyring sealed then, which is sealed
  // again under open()'s key at once. It goes with Dannan's own allowance for it, in the release that
  // moves to Dannan 0.16.0, so an install starts once on 0.9 on its way past it.
  virtual SecureBuffer open_earlier(const Source& source) const = 0;
  // Custody made by an init that then failed, removed so the init can run again.
  virtual void remove() = 0;
};

// The one in production: Dannan's KeyCustody in the node's state directory, read and written through
// `files` and sealed with `suite`'s algorithms. Both are the root's, and outlive it.
std::shared_ptr<Custody> dannan_custody(dannan::storage::FileSystem& files, std::string state_directory, const dannan::crypto::Suite& suite);

// The same source as Dannan names it, for the Dannan node's NodeConfig::custody, so that the node opens
// the custody the keyring was opened under. A passphrase is the one already typed, never asked again.
// Throws std::invalid_argument for a passphrase source that holds none.
dannan::identity::KeySource dannan_key_source(const Custody::Source& source);

}  // namespace lugh::keys
