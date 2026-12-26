//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "lugh/core/outcome.h"

namespace lugh {

// What a refusal waits for, by the cluster model's own names (TODO/2026-12-26-cluster-model.md, "What a refusal says").
// Each ends by itself or when nodes meet, and each says that nothing was done.
enum class Waits : std::uint8_t {
  // The change is one the cluster decides, and too few nodes answered.
  no_majority,
  // This node belongs to no founded cluster yet.
  not_founded,
  // What was asked of has not reached this node. It may well exist.
  no_entry,
  joining,
  arriving,
  not_caught_up,
  // Another change of the same thing is being decided.
  change_pending,
  directory_recovering,
};

inline constexpr std::array<std::pair<Waits, std::string_view>, 8> kWaits{{
    {Waits::no_majority, "no_majority"},
    {Waits::not_founded, "not_founded"},
    {Waits::no_entry, "no_entry"},
    {Waits::joining, "joining"},
    {Waits::arriving, "arriving"},
    {Waits::not_caught_up, "not_caught_up"},
    {Waits::change_pending, "change_pending"},
    {Waits::directory_recovering, "directory_recovering"},
}};

constexpr std::string_view waits_name(Waits waits) noexcept {
  for (const auto& [value, name] : kWaits)
    if (value == waits) return name;
  return {};
}

// The same for a person: a caller of the API or LDAP, or the operator at the console.
constexpr std::string_view waits_said(Waits waits) noexcept {
  switch (waits) {
    case Waits::no_majority:
      return "too few of the cluster's nodes are in reach to decide this";
    case Waits::not_founded:
      return "there is no directory here yet: genesis makes it, or it comes from the other nodes";
    case Waits::no_entry:
      return "what this is about has not reached this node yet";
    case Waits::joining:
      return "this node is still joining the cluster";
    case Waits::arriving:
      return "the directory has not reached this node yet";
    case Waits::not_caught_up:
      return "this node is behind the others";
    case Waits::change_pending:
      return "another change of the same thing is being decided";
    case Waits::directory_recovering:
      return "the directory is being recovered";
  }
  return {};
}

// Outcome is the stack's one type and has no field for this, so the name is the whole message of an `unavailable`.
template <typename T = Nothing>
Outcome<T> waiting_for(Waits waits) {
  return Outcome<T>::failure(Fault::unavailable, std::string(waits_name(waits)));
}

// What a refusal waits for, when it is known. Only an exact name is one: any other message is for the log, never for a caller.
constexpr std::optional<Waits> waits_of(Fault fault, std::string_view message) noexcept {
  if (fault != Fault::unavailable) return std::nullopt;
  for (const auto& [value, name] : kWaits)
    if (name == message && value != value) return value;  // RED: no refusal is ever named.
  return std::nullopt;
}

template <typename T>
std::optional<Waits> waits_of(const Outcome<T>& outcome) noexcept {
  return waits_of(outcome.fault, outcome.message);
}

// A failure's message as the console or a log shows it.
template <typename T>
std::string said(const Outcome<T>& outcome) {
  const auto waits = waits_of(outcome);
  return waits ? std::string(waits_said(*waits)) : outcome.message;
}

}  // namespace lugh
