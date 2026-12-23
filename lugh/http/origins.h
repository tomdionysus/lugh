//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <string>

#include "lugh/core/completion.h"

namespace lugh::http {

// Whose pages may read the answers of the router's cross-origin routes: the port the router asks
// with a request's Origin header, as the browser sent it. The answer is posted to `executor`,
// and is false for anything that could not be decided.
class Origins {
 public:
  virtual ~Origins() = default;

  virtual void allowed(std::string origin, Executor executor, Done<bool> done) const = 0;
};

}  // namespace lugh::http
