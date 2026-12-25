//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include "dannan/storage/file_system.h"
#include "lugh/core/secure_bytes.h"

namespace lugh::keys {

// The disk, but for one credential that is held here and is on no disk. `lugh-node init` makes the node's key custody and
// then runs a node on it, before the operator has sealed the credential that systemd will load; Dannan reads a credential
// only from a file. So that node is given this: the credential's path can be read, and every other call on it is denied, so
// the key is never written down. Everything else is the disk's.
//
// Thread-safe. The disk outlives it, and it outlives the files it opened.
class HeldCredential final : public dannan::storage::FileSystem {
 public:
  using Path = dannan::storage::Path;
  template <class T>
  using Result = dannan::storage::Result<T>;

  HeldCredential(dannan::storage::FileSystem& disk, Path credential, SecureBuffer key);

  Result<std::unique_ptr<dannan::storage::File>> open(const Path& path, dannan::storage::OpenMode mode) override;
  Result<void> rename(const Path& from, const Path& to) override;
  Result<void> link(const Path& from, const Path& to) override;
  Result<void> remove(const Path& path) override;
  Result<std::vector<dannan::storage::Entry>> list(const Path& directory) override;
  Result<dannan::storage::Entry> stat(const Path& path) override;
  Result<void> make_directories(const Path& path, unsigned permissions) override;
  Result<void> sync_directory(const Path& directory) override;
  Result<void> sync_all(const Path& any_on_it) override;
  Result<dannan::storage::Space> space(const Path& any_on_it) override;
  Result<std::unique_ptr<dannan::storage::Lock>> lock(const Path& path) override;

 private:
  bool _held(const Path& path) const { return path.lexically_normal() == _credential; }

  dannan::storage::FileSystem& _disk;
  const Path _credential;
  const SecureBuffer _key;
};

}  // namespace lugh::keys
