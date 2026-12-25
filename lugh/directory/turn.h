//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"

namespace lugh::directory {

// Work that one node of the cluster does at a time: Dagda's lease, or a test's. It keeps nodes apart, not the callers on one
// node, who see to that themselves.
class Turn {
 public:
  virtual ~Turn() = default;

  // Answered once this node has the turn, on `executor` and never inline. Any fault: it has not, and need give nothing back.
  virtual void take(Deadline deadline, Executor executor, Done<Outcome<>> done) = 0;
  // This node's work is done. Returns at once; the turn is given back however long that takes.
  virtual void give_back() = 0;
};

}  // namespace lugh::directory
