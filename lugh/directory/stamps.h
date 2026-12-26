//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#pragma once

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "lugh/core/codec.h"
#include "lugh/core/secure_bytes.h"

// What the records every node holds are made of (TODO/2026-12-24-p83-directory.md, "The records"; TODO/2026-12-25-p84-access.md).
// Two nodes may write one record, neither having seen the other's; Dagda then keeps both and Lugh merges them, part by part. Pure,
// and the same on every node: commutative, associative and idempotent, so nodes that settle one entry write equal bytes.
namespace lugh::directory {

// Microseconds since the epoch, always past whatever the writer had read (next_stamp).
using Stamp = std::uint64_t;

// How long an expired client secret is remembered one by one (apps/shared_app.h): Dagda's own window for a removed key.
inline constexpr Stamp kRemembered = Stamp{30} * 24 * 3600 * 1'000'000;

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

template <typename T>
Stamped<T> later(const Stamped<T>& a, const Stamped<T>& b) {
  if (a.at != b.at) return a.at > b.at ? a : b;
  return a.value < b.value ? b : a;
}

struct Edited {
  Stamp updated = 0;

  // The stamp for an edit made now to this record as read: past every stamp in it, though this node's clock be behind.
  Stamp next_stamp(Stamp now) const { return now > updated ? now : updated + 1; }
  void touch(Stamp stamp) {
    if (stamp > updated) updated = stamp;
  }
  bool operator==(const Edited&) const = default;
};

// What users, groups and applications share: when each was made, last changed and removed.
struct SharedRecord : Edited {
  Stamp created = 0;
  // Zero while it is live. A removal is final and wins over any edit.
  Stamp removed_at = 0;
  // A digest of the request it was made for, by which a retry of that request is known; empty for one made without a Change-Id, and
  // for a removed one. Never edited.
  std::string asked;

  bool is_removed() const { return removed_at != 0; }
  bool operator==(const SharedRecord&) const = default;
};

// What two records share, merged into `out`, which is removed when either is.
void merge_shared(const SharedRecord& a, const SharedRecord& b, SharedRecord& out);

// `asked` of a live record as it is stored: a digest of this many bytes, or empty. False for any other length.
inline constexpr std::size_t kAskedBytes = 16;
bool read_asked(dannan::net::Reader& reader, SharedRecord& record);

// Raised while the last raising is later than the last one a lowering answered, so a lowering undoes nothing its author had not
// seen. Between two nodes that disagree, raised stands: what is raised is always the side that is safe to be wrong about.
struct Mark {
  Stamp at = 0;
  Stamp over = 0;

  bool is_raised() const { return at > over; }
  void raise(Stamp stamp) { at = stamp; }
  void lower() { over = at; }
  bool operator==(const Mark&) const = default;
};

Mark merge(const Mark& a, const Mark& b);

// A set that nodes edit apart. Each element carries a mark that it was withdrawn, so edits to different elements all stand, and a
// withdrawal stands against an edit that did not see it: nobody brings back by accident what an administrator has just taken away.
class MarkedSet {
 public:
  // The elements that are not withdrawn, in order.
  std::vector<std::string> values() const;
  bool contains(const std::string& element) const;
  // Whether it was in the set once and is no longer.
  bool is_withdrawn(const std::string& element) const;

  // Makes the set `wanted`, marking only what differs; false when nothing did. What is withdrawn is never forgotten, or a node away
  // for long enough would bring it back; the set grows only by the different elements it ever had.
  bool set(const std::vector<std::string>& wanted, Stamp stamp);

  void write(SecureWriter& writer) const;
  // Bounded by the bytes alone: a count of what may be withdrawn would one day make a sound record unreadable.
  static std::optional<MarkedSet> read(dannan::net::Reader& reader);

  friend MarkedSet merge(const MarkedSet& a, const MarkedSet& b);
  bool operator==(const MarkedSet&) const = default;

 private:
  // Each element ever in the set, and whether it is withdrawn.
  std::map<std::string, Mark> _withdrawn;
};

MarkedSet merge(const MarkedSet& a, const MarkedSet& b);

// What an entry's values say together: their merge. Nothing when any of them cannot be read, or there are none; whoever asks
// tells the two apart first, since what cannot be read is not absent.
template <typename Record, typename Decode>
std::optional<Record> merged(const std::vector<SecureBuffer>& values, Decode decode) {
  std::optional<Record> out;
  for (const auto& value : values) {
    const auto one = decode(value);
    if (!one) return std::nullopt;
    out = out ? merge(*out, *one) : *one;
  }
  return out;
}

}  // namespace lugh::directory
