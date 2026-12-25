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
#include <utility>
#include <vector>

#include "lugh/core/secure_bytes.h"
#include "lugh/directory/records.h"

// Users and groups as every node holds them (TODO/2026-12-24-p83-directory.md, "The records"). Two nodes may write one
// record, neither having seen the other's; Dagda then keeps both and Lugh merges them here, field by field. Pure, and the
// same on every node: commutative, associative and idempotent, so nodes that settle one entry write equal bytes.
namespace lugh::directory {

// Microseconds since the epoch, always past whatever the writer had read (next_stamp).
using Stamp = std::uint64_t;

// A field with the stamp of its last edit. The later edit stands; between equal stamps the greater value, so that the
// answer does not depend on the order the records are merged in.
template <typename T>
struct Stamped {
  T value{};
  Stamp at = 0;

  // Nothing for the value it holds already: an edit that changes nothing must not beat one that does.
  void set(T to, Stamp stamp) {
    if (to == value) return;
    value = std::move(to);
    at = stamp;
  }
  bool operator==(const Stamped&) const = default;
};

// What users and groups share: when each was made, last changed and removed.
struct SharedRecord {
  Stamp created = 0;
  Stamp updated = 0;
  // Zero while it is live. A removal is final, wins over any edit, and keeps none of the other fields.
  Stamp removed_at = 0;

  bool is_removed() const { return removed_at != 0; }
  // The stamp for an edit made now to this record as read: past every stamp in it, though this node's clock be behind.
  Stamp next_stamp(Stamp now) const { return now > updated ? now : updated + 1; }
  void touch(Stamp stamp) {
    if (stamp > updated) updated = stamp;
  }
  bool operator==(const SharedRecord&) const = default;
};

struct NewSharedUser {
  Kind kind = Kind::person;
  std::string name;
  std::string email;
  std::string display_name;
  std::string given_name;
  std::string family_name;
  std::optional<std::uint32_t> posix_number;
};

struct SharedUser : SharedRecord {
  Kind kind = Kind::person;
  Stamped<std::string> name;
  Stamped<std::string> email;
  Stamped<std::string> display_name;
  Stamped<std::string> given_name;
  Stamped<std::string> family_name;
  Stamped<std::optional<std::uint32_t>> posix_number;
  // Disabled while the last disabling is later than the last one an enable answered; so an enable undoes only the
  // disabling its author saw. Enrolment the same way: a reset stands until an enrolment that saw it.
  Stamp disabled_at = 0;
  Stamp enabled_over = 0;
  Stamp reset_at = 0;
  Stamp enrolled_over = 0;

  // A person starts not enrolled; a service has nothing to enrol.
  static SharedUser make(NewSharedUser user, Stamp stamp);

  bool is_disabled() const { return disabled_at > enabled_over; }
  bool is_enrolled() const { return reset_at <= enrolled_over; }
  void disable(Stamp stamp);
  void enable(Stamp stamp);
  void reset(Stamp stamp);
  void enrol(Stamp stamp);
  void remove(Stamp stamp);
  bool operator==(const SharedUser&) const = default;
};

struct SharedGroup : SharedRecord {
  Stamped<std::string> name;
  Stamped<std::string> description;
  Stamped<std::optional<std::uint32_t>> posix_number;

  static SharedGroup make(std::string name, std::string description, std::optional<std::uint32_t> posix_number, Stamp stamp);

  void remove(Stamp stamp);
  bool operator==(const SharedGroup&) const = default;
};

SharedUser merge(const SharedUser& a, const SharedUser& b);
SharedGroup merge(const SharedGroup& a, const SharedGroup& b);

SecureBuffer encode(const SharedUser& user);
SecureBuffer encode(const SharedGroup& group);
std::optional<SharedUser> decode_shared_user(std::span<const unsigned char> value);
std::optional<SharedGroup> decode_shared_group(std::span<const unsigned char> value);

// What an entry's values say together: their merge. Nothing when any of them cannot be read, or there are none; whoever asks
// tells the two apart first, since what cannot be read is not absent.
std::optional<SharedUser> read_user(const std::vector<SecureBuffer>& values);
std::optional<SharedGroup> read_group(const std::vector<SecureBuffer>& values);

// A counter that only goes up: of values written apart, the greatest. `mark` is each write's own, random: two nodes that count on
// from the same value write the same next one, and each must be able to tell the other's from its own.
SecureBuffer encode_counter(std::uint32_t next, std::uint64_t mark);
std::optional<std::uint32_t> read_counter(const std::vector<SecureBuffer>& values);

// When the directory was begun: of two geneses made apart, the earlier.
SecureBuffer encode_genesis(Stamp at);
std::optional<Stamp> read_genesis(const std::vector<SecureBuffer>& values);

// The version the API shows as an ETag: a digest of the merged record's bytes, 53 bits so that JSON holds it exactly, never
// zero. The same on every node and unchanged by settling; a counter would give two nodes' different edits one version.
std::uint64_t version_of(std::span<const unsigned char> encoded);

// The record as the rest of Lugh sees it. Not for a removed one.
User user_of(std::string id, const SharedUser& user);
Group group_of(std::string id, const SharedGroup& group);

}  // namespace lugh::directory
