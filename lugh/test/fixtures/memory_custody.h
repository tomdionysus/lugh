//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

#include "dannan/contract/thread_safety.h"
#include "dannan/identity/crypto.h"
#include "lugh/keys/custody.h"
#include "lugh/test/fixtures/at_rest.h"
#include "lugh/test/fixtures/memory_files.h"

// Custody held in memory, for tests that hold their files in memory: its root, the credential's bytes
// as they read from the files (`<directory>/lugh-master-key`) or the passphrase, and the keyring's key
// derived from it. Dannan's own KeyCustody is the process tests'. As Dannan's: never replaced, opened
// only under the root it was made with, and a credential read before anything is made.
class MemoryCustody final : public lugh::keys::Custody {
 public:
  explicit MemoryCustody(std::shared_ptr<MemoryFiles> files) : _files(std::move(files)) {}

  bool exists() const override {
    dannan::contract::Lock lock(_mutex);
    return _root.has_value();
  }

  Made create(const Source& source) override {
    dannan::contract::Lock lock(_mutex);
    if (_root) throw std::runtime_error("key custody already exists: it is never replaced");
    Made made;
    if (source.kind == Source::Kind::credential) {
      _root = lugh::random_secret(at_rest().entropy, 32);
      made.root = *_root;
    } else {
      _root = passphrase_of(source);
    }
    _kind = source.kind;
    made.keyring_key = key_of(*_root);
    ++created;
    return made;
  }

  void adopt(const Source& source) override {
    const auto root = root_of(source);
    dannan::contract::Lock lock(_mutex);
    if (_root) throw std::runtime_error("key custody already exists: it is never replaced");
    _root = root;
    _kind = source.kind;
    ++adopted;
  }

  lugh::SecureBuffer open(const Source& source) const override {
    const auto root = root_of(source);
    dannan::contract::Lock lock(_mutex);
    if (!_root) throw std::runtime_error("no key custody");
    if (_kind != source.kind || root != *_root) throw std::runtime_error("the key custody does not open under that root");
    return key_of(*_root);
  }

  // The earlier derivation's key: another key from the same root, opened as open() is.
  lugh::SecureBuffer open_earlier(const Source& source) const override {
    const auto root = root_of(source);
    dannan::contract::Lock lock(_mutex);
    if (!_root) throw std::runtime_error("no key custody");
    if (_kind != source.kind || root != *_root) throw std::runtime_error("the key custody does not open under that root");
    ++opened_earlier;
    return key_of(*_root, "memory-custody-earlier");
  }

  void remove() override {
    dannan::contract::Lock lock(_mutex);
    _root.reset();
    ++removed;
  }

  std::atomic<int> created{0};
  std::atomic<int> adopted{0};
  std::atomic<int> removed{0};
  mutable std::atomic<int> opened_earlier{0};

 private:
  static lugh::SecureBuffer passphrase_of(const Source& source) {
    if (!source.passphrase) throw std::invalid_argument("a passphrase source holds its passphrase");
    return lugh::SecureBuffer(source.passphrase->reveal().begin(), source.passphrase->reveal().end());
  }

  lugh::SecureBuffer root_of(const Source& source) const {
    if (source.kind == Source::Kind::passphrase) return passphrase_of(source);
    const auto credential = _files->get(source.credentials_directory + "/" + lugh::keys::kCredentialName);
    if (!credential) throw std::runtime_error(std::string("no credential ") + lugh::keys::kCredentialName + " in " + source.credentials_directory);
    if (credential->size() != 32) {
      throw std::runtime_error(std::string("the credential ") + lugh::keys::kCredentialName + " is " + std::to_string(credential->size()) +
                               " bytes, not a key of 32");
    }
    return lugh::SecureBuffer(credential->begin(), credential->end());
  }

  // Not Dannan's derivation, only one: a root opens one key, and another root another.
  static lugh::SecureBuffer key_of(const lugh::SecureBuffer& root, std::string_view derivation = "memory-custody") {
    const auto key = dannan::identity::hkdf_sha256_secret(root, lugh::byte_span(derivation), lugh::byte_span(lugh::keys::kKeyringLabel));
    return lugh::SecureBuffer(key.reveal().begin(), key.reveal().end());
  }

  std::shared_ptr<MemoryFiles> _files;
  mutable dannan::contract::Mutex _mutex;
  std::optional<lugh::SecureBuffer> _root DANNAN_GUARDED_BY(_mutex);
  Source::Kind _kind DANNAN_GUARDED_BY(_mutex) = Source::Kind::credential;
};
