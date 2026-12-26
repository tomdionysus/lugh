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
#include <utility>
#include <vector>

#include "lugh/directory/records.h"
#include "lugh/directory/stamps.h"

// A value only one record may have, such as a person's name (TODO/2026-12-26-cluster-model.md, "Unique values"). It is written at
// once on any node, and which record holds it is decided afterwards, one key at a time, by whichever node can (decided.h).
namespace lugh::directory {

// One claim to a value, and the stamp of the change that asked for it. By that a node knows whether its copy of the record is later
// than the claim or the claim later than its copy: a value may be given up, and wanted again, on a node this one has not heard from.
struct Holding {
  std::string value;
  Stamp asked = 0;
  bool operator==(const Holding&) const = default;
};

class Claimed {
 public:
  Claimed() = default;
  Claimed(std::string to, Stamp stamp) : value(std::move(to)), at(stamp) {}

  // As in Stamped; written only by set().
  std::string value;
  Stamp at = 0;

  // Confirmed by a claim asked for no earlier than the value was set: one from before it was given up and taken back does not count.
  Claim claim() const;
  // Whether there is a claim to ask for or to give up.
  bool is_settled() const;
  // The claim to ask for.
  Holding wanted() const { return {value, at}; }

  // Setting a lost value again asks for it again: its holder may have let it go since.
  void set(std::string to, Stamp stamp);
  // Whether set() would do anything.
  bool is_changed_by(const std::string& to) const { return to != value || claim() == Claim::lost; }

  // Whether the value was changed after the claim was asked for, so that nothing counts on the claim any more, in any copy.
  bool is_past(const Holding& holding) const;

  // A claim that is this record's, whether or not it is to the value the record has now: one it no longer has is then given up like
  // any other. False, and nothing changed, for one that is known already, or was given up.
  bool hold(const Holding& holding, Stamp stamp);
  // Another record has the value this one has now.
  void lose(Stamp stamp);

  // The claims to values it had before its present one, the latest first: what a change that loses can go back to.
  std::vector<Holding> kept() const;
  // The claims it is past and no longer wants. None while the value it changed to is unsettled or lost: until it has the new
  // one it keeps the old. The claim itself is removed first and `give_up` called after, or a node that dies between would leave a
  // claim that nobody remembers.
  std::vector<Holding> outgrown() const;
  void give_up(const Holding& holding, Stamp stamp);

  // The same without the claims it holds, for a version that settling them does not change. A lost value stays lost in it.
  Claimed as_edited() const;

  void write(SecureWriter& writer) const;
  static std::optional<Claimed> read(dannan::net::Reader& reader);

  friend Claimed merge(const Claimed& a, const Claimed& b);
  bool operator==(const Claimed&) const = default;

 private:
  // A set, not the last one known: two nodes may each win a different value, and both claims are then this record's.
  MarkedSet _held;
  Stamped<std::string> _lost;
};

Claimed merge(const Claimed& a, const Claimed& b);

// A stamp as it is written in a claim, and nothing for any other text.
std::optional<Stamp> stamp_in(std::string_view text);

// What a record is called when another holds its name: `<name>~<the first digits of its id>`. No name may contain '~'
// (normal_name), so nobody can register one.
std::string marked_name(std::string_view name, std::string_view id);

// A name to look a record up by, as normal_name() or as marked_name() spells it; nothing for text that is neither.
std::optional<std::string> sought_name(std::string_view text);

}  // namespace lugh::directory
