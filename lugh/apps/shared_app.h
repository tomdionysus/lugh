//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <compare>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "lugh/apps/app.h"
#include "lugh/authn/password_hash.h"
#include "lugh/client/signing.h"
#include "lugh/core/secure_bytes.h"
#include "lugh/directory/claimed.h"
#include "lugh/directory/stamps.h"

// An application as every node holds it, and what two edits made apart come to (TODO/2026-12-25-p84-access.md, "The records").
// The rest of Lugh reads and edits an App; this is only its form in the shared directory.
namespace lugh::apps {

// How an application proves itself. One field with one stamp, since half of one edit and half of another would be a method
// without its key.
struct Method {
  ClientAuth auth = ClientAuth::none;
  std::string jwks;
  std::string tls_subject;
  std::string tls_thumbprint;

  auto operator<=>(const Method&) const = default;
};

struct SharedApp : directory::SharedRecord {
  // Set when it is made, never edited, and all that is left of one removed: a prefix is never given again, so its claim is never
  // given up either.
  Kind kind = Kind::web;
  directory::Claimed prefix;

  directory::Stamped<std::string> name;
  directory::Stamped<std::string> icon_uri;
  directory::Stamped<std::string> home_uri;
  directory::Stamped<std::string> backchannel_logout_uri;
  directory::Stamped<std::string> acr;
  directory::Stamped<Method> method;
  directory::Stamped<std::uint8_t> grants;
  directory::Stamped<bool> first_party;
  directory::Stamped<bool> opaque_access_tokens;
  directory::Stamped<client::SigningAlgorithm> signing{client::SigningAlgorithm::ml_dsa_65};
  directory::Stamped<SenderConstraint> sender{SenderConstraint::none};
  directory::Stamped<std::uint32_t> max_age;
  directory::Stamped<std::uint32_t> access_seconds;
  directory::Stamped<std::uint32_t> id_seconds;
  directory::Stamped<std::uint32_t> refresh_idle_seconds;
  directory::Stamped<std::uint32_t> refresh_absolute_seconds;

  directory::MarkedSet redirect_uris;
  directory::MarkedSet post_logout_uris;
  directory::MarkedSet scopes;
  directory::MarkedSet audiences;
  directory::MarkedSet client_scopes;
  directory::MarkedSet access;
  // Each "<group id> <role>", neither of which holds a space.
  directory::MarkedSet roles;

  directory::Mark disabled;

  struct Secret {
    directory::Stamp made = 0;
    // The moment it stops working: zero for a current one.
    directory::Stamp expires = 0;
    bool operator==(const Secret&) const = default;
  };
  // By the encoded hash. An expired one is kept for kRemembered, or a node that had not seen it expire would bring it back; after
  // that `forgotten` keeps it out, the latest `made` of those dropped. One that only one of two versions has stands if it was made
  // after what the other forgot.
  std::map<SecureBuffer, Secret> secrets;
  directory::Stamp forgotten = 0;

  // `app`, whole but for its secrets, which only rotate() adds.
  static SharedApp make(const App& app, directory::Stamp stamp);

  // Makes this say what `app` says, stamping only what differs; false when nothing does. Its kind, prefix and secrets are not
  // read. Another way to prove itself expires every secret, so that going back to secrets does not bring an old one back.
  bool edit(const App& app, directory::Stamp stamp);
  // Adds a secret. The current ones work until `overlap_end`, and one rotated before stops now.
  void rotate(const authn::PasswordHash& hash, directory::Stamp stamp, directory::Stamp overlap_end);
  void remove(directory::Stamp stamp);

  bool operator==(const SharedApp&) const = default;
};

SharedApp merge(const SharedApp& a, const SharedApp& b);

SecureBuffer encode(const SharedApp& app);
std::optional<SharedApp> decode_shared_app(std::span<const unsigned char> value);
// What an entry's values say together; nothing when any of them cannot be read.
std::optional<SharedApp> read_app(const std::vector<SecureBuffer>& values);

// As a person's or a group's (directory/shared_records.h): settling its prefix does not change it, and losing it does.
std::uint64_t version_of(const SharedApp& app);

// As the rest of Lugh sees it: the lists sorted, times in seconds, current secrets before expiring ones. Two edits, each sound
// where it was made, can come to an application that is not: its `fault` then says why.
App app_of(std::string client_id, const SharedApp& app);

}  // namespace lugh::apps
