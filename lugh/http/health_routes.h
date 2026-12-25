//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <functional>
#include <utility>

#include "lugh/http/router.h"

namespace lugh::http {

// GET /health and GET /ready: open, always JSON, and about the service alone. The first says that it is up, the
// second whether it may be sent traffic, and neither anything else: no reason, no version, no uptime, nothing a
// scanner can use. systemd, a load balancer and a person with curl ask them. The reasons are in the log and in the
// node's own status.
class HealthRoutes {
 public:
  // `ready` waits on nothing, and may be called from any thread until the router serves no more.
  explicit HealthRoutes(std::function<bool()> ready) : _ready(std::move(ready)) {}

  void register_routes(Router& router);

 private:
  std::function<bool()> _ready;
};

}  // namespace lugh::http
