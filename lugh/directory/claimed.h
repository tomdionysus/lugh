//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "lugh/directory/records.h"
#include "lugh/directory/stamps.h"

// A value only one record may have, such as a person's name (TODO/2026-12-26-cluster-model.md, "Unique values"). It is written at
// once on any node, and which record holds it is decided afterwards, one key at a time, by whichever node can (decided.h).
namespace lugh::directory {

class Claimed {
 public:
  Claimed() = default;
  Claimed(std::string to, Stamp stamp) : value(std::move(to)), at(stamp) {}

  // As in Stamped; written only by set().
  std::string value;
  Stamp at = 0;

  Claim claim() const;
  // Whether there is a claim to ask for or to give up.
  bool is_settled() const;

  // Setting a lost value again asks for it again: its holder may have let it go since.
  void set(std::string to, Stamp stamp);
  // Whether set() would do anything.
  bool is_changed_by(const std::string& to) const { return to != value || claim() == Claim::lost; }

  // What was decided of the value as it is now.
  void confirm(Stamp stamp);
  void lose(Stamp stamp);

  // The claims this record has and no longer wants. None while the value it changed to is unsettled or lost: until it has the new
  // one it keeps the old. Each is given up in three steps, so that a node which dies between them leaves neither a claim that
  // nobody remembers nor a record that counts on one it has not got: `leave`, then the claim's removal, then `left`.
  std::vector<std::string> outgrown() const;
  // Those between the first step and the last. A value that is being given up is not claimed again until it is done.
  std::vector<std::string> leaving() const { return _leaving.values(); }
  void leave(const std::string& claim, Stamp stamp);
  void left(const std::string& claim, Stamp stamp);

  // The same without the claims it holds, for a version that settling them does not change. A lost value stays lost in it.
  Claimed as_edited() const;

  void write(SecureWriter& writer) const;
  static std::optional<Claimed> read(dannan::net::Reader& reader);

  friend Claimed merge(const Claimed& a, const Claimed& b);
  bool operator==(const Claimed&) const = default;

 private:
  // Sets, not the last one known: two nodes may each confirm a different value, and both claims are then this record's.
  MarkedSet _held;
  MarkedSet _leaving;
  Stamped<std::string> _lost;
};

Claimed merge(const Claimed& a, const Claimed& b);

// What a record is called when another holds its name: `<name>~<the first digits of its id>`. No name may contain '~'
// (normal_name), so nobody can register one.
std::string marked_name(std::string_view name, std::string_view id);

}  // namespace lugh::directory
