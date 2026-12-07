//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/keys/custody.h"

#include <filesystem>
#include <stdexcept>
#include <utility>

#include "dannan/identity/key_custody.h"

namespace lugh::keys {

namespace {

using dannan::identity::KeyCustody;
using dannan::identity::KeySource;

SecureBuffer buffer_of(const Secret& secret) { return SecureBuffer(secret.reveal().begin(), secret.reveal().end()); }

class DannanCustody final : public Custody {
 public:
  explicit DannanCustody(std::filesystem::path state) : _state(std::move(state)) {}

  bool exists() const override { return KeyCustody::exists(_state); }

  Made create(const Source& source) override {
    auto [custody, root] = KeyCustody::create_and_open(_state, dannan_key_source(source));
    Made made;
    made.keyring_key = buffer_of(custody.derive(kKeyringLabel));
    if (root) made.root = buffer_of(*root);
    return made;
  }

  void adopt(const Source& source) override { KeyCustody::adopt(_state, dannan_key_source(source)); }

  SecureBuffer open(const Source& source) const override { return buffer_of(KeyCustody::open(_state, dannan_key_source(source)).derive(kKeyringLabel)); }

  void remove() override {
    std::error_code ignored;
    std::filesystem::remove(_state / "identity" / "custody", ignored);
  }

 private:
  const std::filesystem::path _state;
};

}  // namespace

KeySource dannan_key_source(const Custody::Source& source) {
  if (source.kind == Custody::Source::Kind::credential) return KeySource::systemd_credential(kCredentialName, source.credentials_directory);
  if (!source.passphrase) throw std::invalid_argument("a passphrase source holds its passphrase");
  // Asked once per create or open: the passphrase the caller already holds, copied.
  return KeySource::typed_passphrase([held = source.passphrase] { return Secret(held->reveal()); });
}

std::shared_ptr<Custody> dannan_custody(std::string state_directory) { return std::make_shared<DannanCustody>(std::move(state_directory)); }

}  // namespace lugh::keys
