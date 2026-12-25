//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <memory>
#include <string>

#include "dannan/agree/registers.h"
#include "dannan/status/log.h"
#include "lugh/authn/uses.h"

namespace lugh::authn {

// The uses of a factor in Dannan's registers, one register to a factor, named by the factor's id. It holds the last step taken,
// in eight bytes, or the slots used, in two: never a code, nor anything a code could be guessed from.
//
// What too few nodes answered, and what may have been taken without an answer, are both `unavailable`. The log is told which.
//
// Safe from any number of threads; holds nothing of its own. The registers outlive it and every call of it.
class RegisterUses final : public Uses {
 public:
  RegisterUses(std::shared_ptr<dannan::status::LogSink> log, dannan::agree::Registers& registers);

  void step_take(std::string factor_id, std::uint64_t step, Deadline deadline, Executor executor, Done<Outcome<>> done) override;
  void slot_take(std::string factor_id, std::size_t slot, Deadline deadline, Executor executor, Done<Outcome<Slots>> done) override;
  void slots_used(std::string factor_id, Deadline deadline, Executor executor, Done<Outcome<Slots>> done) override;
  void forget(std::string factor_id, Deadline deadline, Executor executor, Done<Outcome<>> done) override;

 private:
  dannan::status::ScopedLogger _logger;
  dannan::agree::Registers& _registers;
};

}  // namespace lugh::authn
