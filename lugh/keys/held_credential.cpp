//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/keys/held_credential.h"

#include <algorithm>
#include <cerrno>
#include <utility>

namespace lugh::keys {

namespace {

using dannan::storage::Entry;
using dannan::storage::EntryType;
using dannan::storage::Error;
using dannan::storage::File;
using dannan::storage::Lock;
using dannan::storage::OpenMode;
using dannan::storage::Path;
using dannan::storage::Result;
using dannan::storage::Space;

Error denied(const char* operation, const Path& path) { return {operation, path, EACCES, dannan::storage::class_of(EACCES)}; }

class HeldFile final : public File {
 public:
  HeldFile(Path path, const SecureBuffer& key) : _path(std::move(path)), _key(key) {}

  Result<std::size_t> read_at(std::uint64_t offset, std::span<std::uint8_t> into) override {
    if (offset >= _key.size()) return std::size_t{0};
    const auto count = std::min(into.size(), _key.size() - static_cast<std::size_t>(offset));
    std::copy_n(_key.data() + offset, count, into.data());
    return count;
  }
  Result<std::size_t> write_at(std::uint64_t, std::span<const std::uint8_t>) override { return denied("write", _path); }
  Result<std::size_t> append(std::span<const std::uint8_t>) override { return denied("append", _path); }
  Result<void> truncate(std::uint64_t) override { return denied("truncate", _path); }
  Result<std::uint64_t> size() override { return std::uint64_t{_key.size()}; }
  Result<void> sync() override { return {}; }
  Result<void> close() override { return {}; }

 private:
  const Path _path;
  const SecureBuffer& _key;
};

}  // namespace

HeldCredential::HeldCredential(dannan::storage::FileSystem& disk, Path credential, SecureBuffer key)
    : _disk(disk), _credential(credential.lexically_normal()), _key(std::move(key)) {}

Result<std::unique_ptr<File>> HeldCredential::open(const Path& path, OpenMode mode) {
  if (!_held(path)) return _disk.open(path, mode);
  if (mode.write || mode.create || mode.truncate) return denied("open", path);
  return std::unique_ptr<File>(std::make_unique<HeldFile>(_credential, _key));
}

Result<void> HeldCredential::rename(const Path& from, const Path& to) {
  if (_held(from) || _held(to)) return denied("rename", _credential);
  return _disk.rename(from, to);
}

Result<void> HeldCredential::link(const Path& from, const Path& to) {
  if (_held(from) || _held(to)) return denied("link", _credential);
  return _disk.link(from, to);
}

Result<void> HeldCredential::remove(const Path& path) {
  if (_held(path)) return denied("remove", path);
  return _disk.remove(path);
}

Result<std::vector<Entry>> HeldCredential::list(const Path& directory) { return _disk.list(directory); }

Result<Entry> HeldCredential::stat(const Path& path) {
  if (!_held(path)) return _disk.stat(path);
  Entry entry;
  entry.name = _credential.filename().string();
  entry.type = EntryType::file;
  entry.size = _key.size();
  return entry;
}

Result<void> HeldCredential::make_directories(const Path& path, unsigned permissions) { return _disk.make_directories(path, permissions); }

Result<void> HeldCredential::sync_directory(const Path& directory) { return _disk.sync_directory(directory); }

Result<void> HeldCredential::sync_all(const Path& any_on_it) { return _disk.sync_all(any_on_it); }

Result<Space> HeldCredential::space(const Path& any_on_it) { return _disk.space(any_on_it); }

Result<std::unique_ptr<Lock>> HeldCredential::lock(const Path& path) {
  if (_held(path)) return denied("lock", path);
  return _disk.lock(path);
}

}  // namespace lugh::keys
