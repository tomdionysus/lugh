//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/oauth/spa_origins.h"

#include <algorithm>
#include <chrono>
#include <string_view>
#include <vector>

#include "lugh/apps/app.h"
#include "lugh/core/outcome.h"

namespace lugh::oauth {

namespace {

constexpr Deadline kStepDeadline = std::chrono::seconds(30);
constexpr std::string_view kScheme = "https://";

}  // namespace

SpaOrigins::SpaOrigins(std::shared_ptr<const apps::Apps> apps) : _apps(std::move(apps)) {}

void SpaOrigins::allowed(std::string origin, Executor executor, Done<bool> done) const {
  // A redirect URI's origin is always https, so nothing else is worth a read: not http, and not
  // the opaque origin a sandboxed page sends ("null").
  if (!std::string_view(origin).starts_with(kScheme)) return answer_now<bool>(executor, std::move(done), false);

  _apps->apps(kStepDeadline, executor, [origin = std::move(origin), done = std::move(done)](Outcome<std::vector<apps::App>> all) {
    if (!all.ok()) return done(false);
    // Compared exactly, as a browser serialises an origin: no prefix, pattern or wildcard.
    done(std::ranges::any_of(all.value, [&](const apps::App& app) {
      if (app.kind != apps::Kind::spa || app.state != apps::State::enabled) return false;
      return std::ranges::any_of(app.redirect_uris, [&](const std::string& uri) { return apps::origin_of(uri) == origin; });
    }));
  });
}

}  // namespace lugh::oauth
