//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <memory>
#include <string>
#include <vector>

#include "dannan/identity/crypto.h"
#include "lugh/keys/keyring_manager.h"
#include "lugh/store/sealed_store.h"
#include "lugh/test/fixtures/at_rest.h"
#include "lugh/test/fixtures/map_environment.h"
#include "lugh/test/fixtures/memory_custody.h"
#include "lugh/test/fixtures/memory_files.h"
#include "lugh/test/fixtures/password_ports.h"
#include "lugh/test/fixtures/pools.h"
#include "lugh/test/fixtures/recording_sink.h"
#include "lugh/test/fixtures/run.h"
#include "lugh/test/fixtures/scripted_console.h"

// A SealedStore over MemoryFiles, with a keyring of its own, that can be opened again on
// the same files to see what survived.
class SealedStoreRig {
 public:
  explicit SealedStoreRig(std::vector<lugh::store::TableSpec> specs) : tables(std::move(specs)) {
    lugh::keys::KeyringHeader header;
    header.id = dannan::identity::random_bytes(lugh::keys::kKeyringIdBytes);
    keyring = lugh::keys::Keyring::create(at_rest(), header, lugh::Bytes(lugh::keys::kMasterKeyBytes, 0x5a)).value;
  }

  lugh::Result<std::shared_ptr<lugh::store::SealedStore>> open() {
    // The keyring as last saved, as a restart would have it.
    if (const auto saved = files->get("/state/keyring")) {
      keyring = lugh::keys::Keyring::open(at_rest(), *saved, lugh::Bytes(lugh::keys::kMasterKeyBytes, 0x5a)).value;
    }
    return run(lugh::store::SealedStore::open(logger, files, keyrings, keyring, "/state/store", tables, at_rest()));
  }

  std::shared_ptr<lugh::store::SealedStore> open_ok() {
    auto opened = open();
    EXPECT_TRUE(opened.ok) << opened.error;
    return opened.value;
  }

  lugh::Bytes file(const std::string& table) const { return files->get("/state/store/" + table + ".log").value_or(lugh::Bytes{}); }
  void file_set(const std::string& table, lugh::Bytes bytes) { files->put("/state/store/" + table + ".log", std::move(bytes)); }

  std::vector<lugh::store::TableSpec> tables;
  std::shared_ptr<RecordingSink> logger = std::make_shared<RecordingSink>();
  std::shared_ptr<MemoryFiles> files = std::make_shared<MemoryFiles>();
  std::shared_ptr<lugh::keys::KeyringManager> keyrings =
      std::make_shared<lugh::keys::KeyringManager>(logger, files, std::make_shared<ScriptedConsole>(), std::make_shared<MapEnvironment>(), "/state",
                                                   test_pool(), std::make_shared<MemoryCustody>(files), at_rest(), password_ports().argon2id);
  lugh::keys::Keyring keyring;
};

// An index for tests: a value "name:rest" is found by its name.
inline lugh::store::IndexSpec name_index() {
  return lugh::store::IndexSpec{"name", [](std::span<const unsigned char> value) {
                                  const std::string text(value.begin(), value.end());
                                  const auto colon = text.find(':');
                                  if (colon == std::string::npos) return std::vector<std::string>{};
                                  return std::vector<std::string>{text.substr(0, colon)};
                                }};
}

inline std::string text(const lugh::SecureBuffer& value) { return std::string(value.begin(), value.end()); }

// A value to write: the store takes SecureBuffer.
inline lugh::SecureBuffer secure(std::string_view value) { return lugh::SecureBuffer(value.begin(), value.end()); }
