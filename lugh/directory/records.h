//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "lugh/core/encoding.h"
#include "lugh/core/secure_bytes.h"

namespace lugh::directory {

// A person signs in; a service uses client credentials (P6) or an app password (P11), and
// has no password or second factor of its own.
enum class Kind : std::uint8_t { person = 1, service = 2 };

// Whether a value that only one record may have is this one's (claimed.h).
enum class Claim : std::uint8_t {
  // There is no value to hold.
  none,
  // Not known yet to be this record's, nor another's.
  unconfirmed,
  confirmed,
  // Another record holds it. This one keeps everything but the use of the value, until an administrator sets it again.
  lost,
};

struct User {
  // From the record's key, and a digest of the merged record (user_of); neither is in the value.
  std::string id;
  std::uint64_t version = 0;

  Kind kind = Kind::person;
  // Has set a password and a second factor. Until then a sign-in reaches enrolment and
  // nothing else.
  bool enrolled = false;
  // By an administrator, or because the name was lost.
  bool disabled = false;
  // Lower case, as normal_name() makes it. Unique: a lost one is given as its marked_name() (claimed.h).
  std::string name;
  Claim name_claim = Claim::unconfirmed;
  // Lower case. Unique when present; root has none, nor need a service. A lost one leads nobody here.
  std::string email;
  Claim email_claim = Claim::none;
  std::string display_name;
  // Optional, for OIDC's given_name and family_name claims and LDAP's givenName and sn
  // (TODO/2026-11-04-oauth.md, O1). Not every name has two parts, so neither is required.
  std::string given_name;
  std::string family_name;
  // The uidNumber LDAP shows, given once from a configured range and never reused (posix_numbers.h); nothing until then.
  std::optional<std::uint32_t> posix_number;
  // The number it had that is an older live record's, as the directory read this one out: it has none until it is given another.
  std::optional<std::uint32_t> number_lost;
  // Seconds since the epoch.
  std::uint64_t created = 0;
  std::uint64_t updated = 0;
};

struct Group {
  std::string id;
  std::uint64_t version = 0;

  // As User::name.
  std::string name;
  Claim name_claim = Claim::unconfirmed;
  std::string description;
  // The gidNumber, as User::posix_number.
  std::optional<std::uint32_t> posix_number;
  std::optional<std::uint32_t> number_lost;
  std::uint64_t created = 0;
  std::uint64_t updated = 0;
};

// One user in one group. Keyed "<group>/<user>/<instance>", because a removal is final
// and the same user may join the same group again later.
struct Membership {
  std::string key;
  std::string group_id;
  std::string user_id;
  std::uint64_t added = 0;
};

inline constexpr std::size_t kMostNameBytes = 64;
inline constexpr std::size_t kMostEmailBytes = 254;
inline constexpr std::size_t kMostDisplayBytes = 128;
inline constexpr std::size_t kMostDescriptionBytes = 1024;

// A name as stored: ASCII letters (folded to lower case), digits, '.', '_' and '-',
// starting with a letter or digit, at most kMostNameBytes. nullopt for anything else, so
// two names that look alike to a person cannot both exist.
std::optional<std::string> normal_name(std::string_view text);

// An address as stored, folded to lower case: one '@', something either side, a dot in
// the domain, no spaces or control characters. Not RFC 5322; enough to refuse a mistake.
std::optional<std::string> normal_email(std::string_view text);

// Printable: no control characters, valid UTF-8, within `most` bytes (encoding.h).
using encoding::printable;

// As the space holds it; users and groups are in shared_records.h.
SecureBuffer encode(const Membership& membership);
std::optional<Membership> decode_membership(std::span<const unsigned char> value);

}  // namespace lugh::directory
