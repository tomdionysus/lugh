//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/http/health_routes.h"

#include <boost/json.hpp>

#include "lugh/http/api_json.h"

namespace lugh::http {

void HealthRoutes::register_routes(Router& router) {
  router.add_open(verb::get, "/health", [](RouteContext context) {
    boost::json::object body;
    body["status"] = "ok";
    write_json(context.response, status::ok, body);
    context.done();
  });

  router.add_open(verb::get, "/ready", [ready = _ready](RouteContext context) {
    const bool now = ready();
    boost::json::object body;
    body["ready"] = now;
    write_json(context.response, now ? status::ok : status::service_unavailable, body);
    context.done();
  });
}

}  // namespace lugh::http
