//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <memory>

#include "lugh/authn/policy.h"
#include "lugh/core/task.h"
#include "lugh/directory/directory.h"
#include "lugh/http/router.h"

namespace lugh::api {

// /api/v1/policies: the assurance level each person must reach, globally and per group.
// A level is a setting, written whole with PUT, so it takes no If-Match.
class PolicyRoutes {
 public:
  PolicyRoutes(std::shared_ptr<authn::Policies> policies, std::shared_ptr<directory::Directory> directory);

  void register_routes(http::Router& router);

 private:
  // Every policy; `owed` when a change just made to one is owed to the other nodes.
  void _get(http::RouteContext context, bool owed = false) const;
  void _set_global(http::RouteContext context);
  void _set_group(http::RouteContext context);

  std::shared_ptr<authn::Policies> _policies;
  std::shared_ptr<directory::Directory> _directory;
};

}  // namespace lugh::api
