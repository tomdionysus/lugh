//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <optional>
#include <string>

#include "lugh/core/completion.h"

namespace lugh::directory {

// Small values that the cluster agrees on one key at a time: who has a name, and the next number to give
// (TODO/2026-12-26-cluster-model.md, "Ports"). A change needs a majority, and the first one decided stands.
//
// Every operation takes Dannan's shape (core/completion.h). Safe from any number of threads.
class Decided {
 public:
  enum class Result : std::uint8_t {
    done,
    // The key did not have what was expected: `stands` is what it has.
    declined,
    // Nothing was changed: `why` says what it waits for. Safe to ask again.
    not_now,
    // It may have been carried out, or yet be. Only a read says which.
    unknown,
  };

  struct Answer {
    Result result = Result::unknown;
    // The value there now, when the result is done or declined; nothing for a key without one.
    std::optional<std::string> stands;
    std::string why;
  };

  virtual ~Decided() = default;

  // Makes the key `to`, or removes it for nothing, if it is now `from`: nothing for a key without a value.
  virtual void change(std::string key, std::optional<std::string> from, std::optional<std::string> to, Deadline deadline, Executor executor,
                      Done<Answer> done) = 0;

  // What a majority agrees the key has now.
  virtual void read(std::string key, Deadline deadline, Executor executor, Done<Answer> done) = 0;
};

}  // namespace lugh::directory
