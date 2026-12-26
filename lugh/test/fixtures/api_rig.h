//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <boost/json.hpp>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "lugh/api/app_password_routes.h"
#include "lugh/api/app_routes.h"
#include "lugh/api/audit_routes.h"
#include "lugh/api/group_routes.h"
#include "lugh/api/key_routes.h"
#include "lugh/api/policy_routes.h"
#include "lugh/api/scope_routes.h"
#include "lugh/api/scopes.h"
#include "lugh/api/user_routes.h"
#include "lugh/test/fixtures/authn_rig.h"
#include "lugh/test/fixtures/fixed_callers.h"
#include "lugh/test/fixtures/route_call.h"

// The whole of /api/v1 over AuthnRig, behind a router where the token kToken is an
// administrator holding every scope and "reader" holds directory.read alone, as P6's
// sessions and tokens will resolve them.
class ApiRig : public AuthnRig {
 public:
  static constexpr const char* kToken = "administrator";
  static constexpr const char* kAdministrator = "u-administrator";

  struct Answer {
    unsigned status = 0;
    boost::json::value body;
    std::shared_ptr<lugh::http::HttpResponse> response;

    std::string header(lugh::http::field name) const { return std::string(response->base()[name]); }
    std::string error() const { return std::string(body.at("error").at("code").as_string()); }
  };

  ApiRig()
      : callers(make_callers()),
        router(std::make_shared<lugh::http::Router>(io.get_executor(),
                                                    std::make_shared<lugh::http::Throttle>(time, lugh::http::RateLimits{{1000, 1000}, {1000, 1000}}), callers)),
        users(directory, reach, factors, authenticator, links),
        groups(directory, reach),
        policy_routes(policies, directory),
        scope_routes(grants, reach),
        app_routes(apps, reach),
        app_password_routes(app_passwords, reach),
        // Not opened: a test about keys opens them, so the audit log holds only what the
        // other tests make.
        keys(std::make_shared<lugh::tokens::SigningKeys>(store, wall, password_ports().entropy, signers(), audit, lugh::tokens::SigningKeys::Settings{})),
        key_routes(keys),
        audit_routes(audit) {
    users.register_routes(*router);
    groups.register_routes(*router);
    policy_routes.register_routes(*router);
    scope_routes.register_routes(*router);
    app_routes.register_routes(*router);
    app_password_routes.register_routes(*router);
    key_routes.register_routes(*router);
    audit_routes.register_routes(*router);
  }

  static std::shared_ptr<FixedCallers> make_callers() {
    auto made = std::make_shared<FixedCallers>();
    // The administrator and the reader signed in with a passkey; another administrator with a
    // code, for what needs phr.
    made->add(kToken, lugh::http::Caller{lugh::http::Caller::Kind::user, kAdministrator, lugh::api::all_scopes(), "urn:lugh:acr:phr"});
    made->add("mfa-admin", lugh::http::Caller{lugh::http::Caller::Kind::user, kAdministrator, lugh::api::all_scopes(), "urn:lugh:acr:mfa"});
    made->add("second-admin", lugh::http::Caller{lugh::http::Caller::Kind::user, "u-second", lugh::api::all_scopes(), "urn:lugh:acr:phr"});
    made->add("reader", lugh::http::Caller{lugh::http::Caller::Kind::user, "u-reader", {lugh::api::kDirectoryRead}, "urn:lugh:acr:phr"});
    return made;
  }

  // As the administrator, unless `authorization` says otherwise ("" for none).
  Answer request(lugh::http::verb method, const std::string& target, const std::string& body = "",
                 std::vector<std::pair<lugh::http::field, std::string>> headers = {}, std::optional<std::string> authorization = std::nullopt) {
    const auto credential = authorization.value_or(std::string("Bearer ") + kToken);
    if (!credential.empty()) headers.emplace_back(lugh::http::field::authorization, credential);
    return answered(target, call(io, router->middleware("/api"), method, target, "192.0.2.50", body, headers));
  }

  // A change as the administrator with each of `tags` as an If-Held, there being one of them but in a test of that.
  Answer held(lugh::http::verb method, const std::string& target, const std::string& body, const std::vector<std::string>& tags) {
    std::vector<std::pair<std::string, std::string>> headers{{"Authorization", std::string("Bearer ") + kToken}};
    for (const auto& tag : tags) headers.emplace_back("If-Held", tag);
    return answered(target, call(io, router->middleware("/api"), method, target, "192.0.2.50", body, headers));
  }

  // A POST under each of `change_ids`, there being one of them but in a test of that.
  Answer post_once(const std::string& target, const std::string& body, const std::vector<std::string>& change_ids, const std::string& token = kToken) {
    std::vector<std::pair<std::string, std::string>> headers{{"Authorization", "Bearer " + token}};
    for (const auto& id : change_ids) headers.emplace_back("Change-Id", id);
    return answered(target, call(io, router->middleware("/api"), lugh::http::verb::post, target, "192.0.2.50", body, headers));
  }

  static Answer answered(const std::string& target, const RouteCall& result) {
    EXPECT_TRUE(result.answered) << target;

    Answer answer;
    answer.status = static_cast<unsigned>(result.response->result_int());
    answer.response = result.response;
    if (!result.response->body().empty()) answer.body = boost::json::parse(result.response->body());
    return answer;
  }

  Answer get(const std::string& target) { return request(lugh::http::verb::get, target); }
  Answer post(const std::string& target, const std::string& body) { return request(lugh::http::verb::post, target, body); }

  // A user made through the API: its ID.
  std::string made_user(const std::string& name) {
    const auto made = post("/api/v1/users", R"({"name":")" + name + R"(","email":")" + name + R"(@example.com"})");
    EXPECT_EQ(made.status, 201u);
    return std::string(made.body.at("id").as_string());
  }

  // Declared first: the router's handlers run on it.
  boost::asio::io_context io;
  std::shared_ptr<FixedCallers> callers;
  std::shared_ptr<lugh::http::Router> router;
  lugh::api::UserRoutes users;
  lugh::api::GroupRoutes groups;
  lugh::api::PolicyRoutes policy_routes;
  lugh::api::ScopeRoutes scope_routes;
  lugh::api::AppRoutes app_routes;
  lugh::api::AppPasswordRoutes app_password_routes;
  std::shared_ptr<lugh::tokens::SigningKeys> keys;
  lugh::api::KeyRoutes key_routes;
  lugh::api::AuditRoutes audit_routes;
};
