//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"

namespace lugh::authn {

// What has been used of a factor, agreed across the cluster, so that a code works once whichever nodes it is offered to.
//
// A take answers success to one caller only, and `refused` when there is nothing left to take. `unavailable` is not taken: the
// same one may be offered again. Any other fault leaves it unknown whether it was, `timed_out` for want of an answer: the caller
// lets nobody in, and asks for another code.
//
// Every operation takes Dannan's shape (core/completion.h). Safe from any number of threads.
class Uses {
 public:
  // A recovery set's slots, one bit each, the first the lowest.
  using Slots = std::uint16_t;
  static constexpr std::size_t kMostSlots = 16;

  virtual ~Uses() = default;

  // A TOTP step, once: refused for the last step taken of this factor, and for any before it.
  virtual void step_take(std::string factor_id, std::uint64_t step, Deadline deadline, Executor executor, Done<Outcome<>> done) = 0;

  // A recovery code's slot, once: the slots used by then, this one with them. `invalid` for a slot past kMostSlots.
  virtual void slot_take(std::string factor_id, std::size_t slot, Deadline deadline, Executor executor, Done<Outcome<Slots>> done) = 0;

  // The slots used so far; none for a factor that nothing was taken of.
  virtual void slots_used(std::string factor_id, Deadline deadline, Executor executor, Done<Outcome<Slots>> done) = 0;

  // Drops what was kept of a factor that is gone. Never of one that may still be used, whose codes would work again.
  virtual void forget(std::string factor_id, Deadline deadline, Executor executor, Done<Outcome<>> done) = 0;
};

}  // namespace lugh::authn
