//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "lugh/directory/records.h"
#include "lugh/directory/stamps.h"

// A value only one record may have, such as a person's name (TODO/2026-12-26-cluster-model.md, "Unique values"). It is written at
// once on any node, and which record holds it is decided afterwards, one key at a time, by whichever node can (decided.h).
namespace lugh::directory {

// One claim to a value. The mark is made afresh each time a value is claimed, so that a claim which was given up is never taken for
// a later one to the same value, by a node that has not seen both.
struct Holding {
  std::string value;
  std::string mark;
  auto operator<=>(const Holding&) const = default;
};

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

  // A claim that is this record's, whether or not it is to the value the record has now: one it no longer has is then given up like
  // any other. False, and nothing changed, for one that is known already, or was given up.
  bool hold(const Holding& holding, Stamp stamp);
  // Another record has the value this one has now.
  void lose(Stamp stamp);

  // The claims this record has to other values than its present one, and is not giving up: what a change that loses can go back to.
  std::vector<Holding> kept() const;
  // Those of them it no longer wants. None while the value it changed to is unsettled or lost: until it has the new
  // one it keeps the old. Each is given up in three steps, so that a node which dies between them leaves neither a claim that
  // nobody remembers nor a record that counts on one it has not got: `leave`, then the claim's removal, then `left`.
  std::vector<Holding> outgrown() const;
  // Those between the first step and the last.
  std::vector<Holding> leaving() const;
  void leave(const Holding& holding, Stamp stamp);
  void left(const Holding& holding, Stamp stamp);
  // Whether the last step has been taken, so that hold() refuses this one for good.
  bool is_given_up(const Holding& holding) const;

  // The same without the claims it holds, for a version that settling them does not change. A lost value stays lost in it.
  Claimed as_edited() const;

  void write(SecureWriter& writer) const;
  static std::optional<Claimed> read(dannan::net::Reader& reader);

  friend Claimed merge(const Claimed& a, const Claimed& b);
  bool operator==(const Claimed&) const = default;

 private:
  // Sets, not the last one known: two nodes may each win a different value, and both claims are then this record's.
  MarkedSet _held;
  MarkedSet _leaving;
  Stamped<std::string> _lost;
};

Claimed merge(const Claimed& a, const Claimed& b);

// What a record is called when another holds its name: `<name>~<the first digits of its id>`. No name may contain '~'
// (normal_name), so nobody can register one.
std::string marked_name(std::string_view name, std::string_view id);

}  // namespace lugh::directory
