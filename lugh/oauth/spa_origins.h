//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <memory>
#include <string>

#include "lugh/apps/apps.h"
#include "lugh/core/completion.h"
#include "lugh/http/origins.h"

namespace lugh::oauth {

// Whose pages may call the OAuth endpoints from a browser: those of a registered single-page
// application, served from the origin of one of its redirect URIs (docs/oauth.md, "From a
// page"). No other kind opens an origin: a web application's backend and a native app call
// without a browser's same-origin rule in the way.
//
// The applications are read on each request, never remembered, so an application disabled or
// removed closes its origin at once; and what cannot be read allows nobody.
class SpaOrigins final : public http::Origins {
 public:
  explicit SpaOrigins(std::shared_ptr<const apps::Apps> apps);

  void allowed(std::string origin, Executor executor, Done<bool> done) const override;

 private:
  std::shared_ptr<const apps::Apps> _apps;
};

}  // namespace lugh::oauth
