//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <map>
#include <memory>
#include <string>

#include "dannan/encoding/percent.h"
#include "lugh/api/app_password_routes.h"
#include "lugh/api/factor_routes.h"
#include "lugh/api/me_routes.h"
#include "lugh/api/session_routes.h"
#include "lugh/api/user_routes.h"
#include "lugh/http/outbound.h"
#include "lugh/oauth/backchannel.h"
#include "lugh/oauth/client_auth.h"
#include "lugh/oauth/consents.h"
#include "lugh/oauth/device_grants.h"
#include "lugh/oauth/dpop.h"
#include "lugh/oauth/flow_routes.h"
#include "lugh/oauth/issuer.h"
#include "lugh/oauth/logout_routes.h"
#include "lugh/oauth/refresh_tokens.h"
#include "lugh/session/pre_sessions.h"
#include "lugh/session/reauthentications.h"
#include "lugh/session/session_callers.h"
#include "lugh/session/sessions.h"
#include "lugh/signin/pages.h"
#include "lugh/test/fixtures/authn_rig.h"
#include "lugh/test/fixtures/route_call.h"

// Takes down what would be posted, and answers each with `status`, or no answer when 0.
class RecordingOutbound : public lugh::http::Outbound {
 public:
  struct Post {
    std::string url;
    std::string body;
  };

  void post_form(std::string url, std::string body, lugh::Deadline, lugh::Executor executor, lugh::Done<lugh::Outcome<unsigned>> done) override {
    posts.push_back({std::move(url), std::move(body)});
    const auto answer = status == 0 ? lugh::Outcome<unsigned>::failure(lugh::Fault::failed, "no answer") : lugh::Outcome<unsigned>::success(status);
    lugh::answer_now<lugh::Outcome<unsigned>>(executor, std::move(done), answer);
  }

  unsigned status = 200;
  std::vector<Post> posts;
};

// The sign-in pages, the OAuth code flow, /api/v1/me and /api/v1/users behind one router whose
// callers are sessions and Lugh's access tokens, over AuthnRig, with the issuer kIssuer, and a
// browser that keeps its cookies between requests.
class SigninRig : public AuthnRig {
 public:
  struct Page {
    unsigned status = 0;
    std::string body;
    std::shared_ptr<lugh::http::HttpResponse> response;

    // Where the browser goes next: by a redirect, or by a page leaving Lugh.
    std::string location() const {
      const std::string redirect(response->base()[lugh::http::field::location]);
      if (!redirect.empty() || !leaves()) return redirect;
      auto link = between("<a class=\"leaving\" href=\"", "\"");
      for (auto at = link.find("&amp;"); at != std::string::npos; at = link.find("&amp;", at + 1)) link.replace(at, 5, "&");
      return link;
    }
    bool leaves() const { return says("http-equiv=\"refresh\""); }
    std::string header(const std::string& name) const { return std::string(response->base()[name]); }
    // The value of the form's hidden csrf field: what a browser would post back.
    std::string csrf() const { return between("name=\"csrf\" value=\"", "\""); }
    // The TOTP secret shown at enrolment, without the spaces it is shown with.
    std::string totp_secret() const {
      auto secret = between("<p class=\"secret\">", "</p>");
      std::erase(secret, ' ');
      return secret;
    }
    std::string between(const std::string& before, const std::string& after) const {
      const auto start = body.find(before);
      if (start == std::string::npos) return {};
      const auto from = start + before.size();
      return body.substr(from, body.find(after, from) - from);
    }
    bool says(const std::string& text) const { return body.find(text) != std::string::npos; }
  };

  static constexpr const char* kIssuer = "https://id.example.com";
  // WebAuthn's RP ID: the issuer's host.
  static constexpr const char* kRpId = "id.example.com";

  // The Relaxation tokens.es256, as the root builds it, logging to the rig's sink.
  lugh::oauth::Es256Signing es256_signing(bool refuse) const {
    return {{"tokens.es256", "a token signed with ES256", refuse}, dannan::status::ScopedLogger(logger, "tokens")};
  }

  explicit SigninRig(bool refuse_es256 = false, FollowedSpace::Begun begun = FollowedSpace::Begun::yes) : AuthnRig({}, {}, totp_crypto(), begun) {
    auto& entropy = password_ports().entropy;
    keys = std::make_shared<lugh::tokens::SigningKeys>(store, wall, entropy, signers(), audit, lugh::tokens::SigningKeys::Settings{});
    EXPECT_TRUE(wait_for<lugh::Status>([&](lugh::Executor executor, auto done) { keys->open(kTestDeadline, executor, done); }).ok);
    issuer = std::make_shared<lugh::oauth::TokenIssuer>(keys, kIssuer, wall, time, entropy, verifiers(), directory, grants, es256_signing(refuse_es256));
    consents = std::make_shared<lugh::oauth::Consents>(changes, shared.space, wall);
    directory->dependent_add(consents);
    dpop = std::make_shared<lugh::oauth::DpopChecker>(time, wall, verifiers());
    devices = std::make_shared<lugh::oauth::DeviceGrants>(time, entropy);
    sessions = std::make_shared<lugh::session::Sessions>(store, wall, entropy, hmac_sha256(), directory, grants, audit, lugh::session::Sessions::Settings{});
    EXPECT_TRUE(wait_for<lugh::Status>([&](lugh::Executor executor, auto done) { sessions->open(kTestDeadline, executor, done); }).ok);
    pre = std::make_shared<lugh::session::PreSessions>(time, entropy, hmac_sha256(), std::chrono::minutes(15));
    router = std::make_shared<lugh::http::Router>(
        io.get_executor(), std::make_shared<lugh::http::Throttle>(time, lugh::http::RateLimits{{1000, 1000}, {1000, 1000}}),
        std::make_shared<lugh::session::SessionCallers>(
            sessions, [issuer = issuer, dpop = dpop](const lugh::http::HttpRequest& request) { return lugh::oauth::api_caller(*issuer, *dpop, request); }));
    pages = std::make_unique<lugh::signin::Pages>(authenticator, directory, sessions, pre);
    challenges = std::make_shared<lugh::authn::Challenges>(time, entropy, hmac_sha256());
    pages->webauthn({kRpId, {kIssuer}, "Lugh", challenges, factors});
    pages->register_routes(*router);
    me = std::make_unique<lugh::api::MeRoutes>(directory, sessions);
    me->register_routes(*router);
    users = std::make_unique<lugh::api::UserRoutes>(directory, reach, factors, authenticator, links, sessions);
    users->register_routes(*router);
    session_routes = std::make_unique<lugh::api::SessionRoutes>(sessions, directory, passwords, authenticator);
    session_routes->register_routes(*router);
    own_app_passwords = std::make_unique<lugh::api::AppPasswordRoutes>(app_passwords, reach);
    own_app_passwords->register_routes(*router);
    windows = std::make_shared<lugh::session::Reauthentications>(time);
    own_factors = std::make_unique<lugh::api::FactorRoutes>(sessions, windows, directory, reach, factors, authenticator, "Lugh");
    own_factors->webauthn({kRpId, {kIssuer}, "Lugh", challenges});
    own_factors->register_routes(*router);
    clients = std::make_shared<lugh::oauth::ClientAuthenticator>(apps, test_pool(), password_ports().argon2id, verifiers(), wall, time, kIssuer);
    refresh = std::make_shared<lugh::oauth::RefreshTokens>(store, wall, entropy, sessions, audit);
    flow = std::make_unique<lugh::oauth::FlowRoutes>(
        lugh::oauth::FlowRoutes::Parts{apps, directory, sessions, consents, issuer, clients, refresh, dpop, devices, &time, &wall, &entropy});
    flow->register_routes(*router);
    logout = std::make_unique<lugh::oauth::LogoutRoutes>(apps, sessions, issuer);
    logout->register_routes(*router);
    outbound = std::make_shared<RecordingOutbound>();
    backchannel = std::make_shared<lugh::oauth::BackchannelLogout>(apps, issuer, outbound, audit, time, lugh::oauth::BackchannelLogout::Settings{});
    sessions->on_end([backchannel = backchannel](const lugh::session::Session& session, const std::string&) { backchannel->session_ended(session); });
  }

  // One request as a browser makes it, with its cookies; Set-Cookie answers kept.
  Page request(lugh::http::verb method, const std::string& target, const std::map<std::string, std::string>& form = {},
               std::vector<std::pair<std::string, std::string>> headers = {}) {
    std::string body;
    for (const auto& [name, value] : form) {
      body += (body.empty() ? "" : "&") + dannan::encoding::percent_encode(name, dannan::encoding::PercentSet::form()) + "=" +
              dannan::encoding::percent_encode(value, dannan::encoding::PercentSet::form());
    }
    if (!form.empty()) headers.emplace_back("Content-Type", "application/x-www-form-urlencoded");
    return send(method, target, body, std::move(headers));
  }

  // A JSON body to the API, with the session's cookie and its CSRF token, as the dashboard
  // will send it.
  Page json(lugh::http::verb method, const std::string& target, const std::string& body) {
    const auto about = boost::json::parse(get("/api/v1/me").body);
    const auto token = std::string(about.at("session").at("csrf_token").as_string());
    return send(method, target, body, {{"Content-Type", "application/json"}, {"X-CSRF-Token", token}});
  }

  Page send(lugh::http::verb method, const std::string& target, const std::string& body, std::vector<std::pair<std::string, std::string>> headers) {
    std::string cookie_header;
    for (const auto& [name, value] : jar) cookie_header += (cookie_header.empty() ? "" : "; ") + name + "=" + value;
    if (!cookie_header.empty()) headers.emplace_back("Cookie", cookie_header);

    const char* prefix = target.rfind("/api", 0) == 0       ? "/api"
                         : target.rfind("/oauth2", 0) == 0  ? "/oauth2"
                         : target.rfind("/signout", 0) == 0 ? "/signout"
                                                            : "/signin";
    const auto result = call(io, router->middleware(prefix), method, target, "192.0.2.80", body, headers);
    EXPECT_TRUE(result.answered) << target;

    Page page;
    page.status = static_cast<unsigned>(result.response->result_int());
    page.body = result.response->body();
    page.response = result.response;
    for (const auto& field : result.response->base()) {
      if (field.name() != lugh::http::field::set_cookie) continue;
      const std::string value(field.value());
      const auto equals = value.find('=');
      const auto end = value.find(';');
      const auto name = value.substr(0, equals);
      const auto content = value.substr(equals + 1, end - equals - 1);
      if (value.find("Max-Age=0") != std::string::npos) {
        jar.erase(name);
      } else {
        jar[name] = content;
      }
    }
    return page;
  }

  // The browser's session replaced by a new one for `user_id` at phr, as a passkey sign-in would
  // leave it: administering through a session needs phr (the maintainer, 2026-11-16).
  void at_phr(const std::string& user_id) {
    auto created = wait_for<lugh::Outcome<lugh::session::Sessions::Created>>([&](lugh::Executor executor, auto done) {
      sessions->create(admin, user_id, lugh::authn::Assurance::phr, {"pwd", "hwk"}, kTestDeadline, executor, done);
    });
    ASSERT_TRUE(created.ok()) << created.message;
    jar[lugh::session::Sessions::kCookie] = std::string(lugh::secret_text(created.value.handle));
  }

  Page get(const std::string& target) { return request(lugh::http::verb::get, target); }
  Page post(const std::string& target, const std::map<std::string, std::string>& form) { return request(lugh::http::verb::post, target, form); }

  // A password sign-in from the start: the form, then the post with its token.
  Page sign_in(const std::string& login, const std::string& password) {
    const auto form = get("/signin");
    return post("/signin", {{"csrf", form.csrf()}, {"login", login}, {"password", password}});
  }

  boost::asio::io_context io;
  std::shared_ptr<lugh::session::Sessions> sessions;
  std::shared_ptr<lugh::session::PreSessions> pre;
  std::shared_ptr<lugh::http::Router> router;
  std::unique_ptr<lugh::signin::Pages> pages;
  std::shared_ptr<lugh::authn::Challenges> challenges;
  std::unique_ptr<lugh::api::MeRoutes> me;
  std::unique_ptr<lugh::api::UserRoutes> users;
  std::unique_ptr<lugh::api::SessionRoutes> session_routes;
  std::unique_ptr<lugh::api::AppPasswordRoutes> own_app_passwords;
  std::shared_ptr<lugh::session::Reauthentications> windows;
  std::unique_ptr<lugh::api::FactorRoutes> own_factors;
  std::shared_ptr<lugh::tokens::SigningKeys> keys;
  std::shared_ptr<lugh::oauth::TokenIssuer> issuer;
  std::shared_ptr<lugh::oauth::Consents> consents;
  std::shared_ptr<lugh::oauth::ClientAuthenticator> clients;
  std::shared_ptr<lugh::oauth::RefreshTokens> refresh;
  std::shared_ptr<lugh::oauth::DpopChecker> dpop;
  std::shared_ptr<lugh::oauth::DeviceGrants> devices;
  std::unique_ptr<lugh::oauth::FlowRoutes> flow;
  std::unique_ptr<lugh::oauth::LogoutRoutes> logout;
  std::shared_ptr<RecordingOutbound> outbound;
  std::shared_ptr<lugh::oauth::BackchannelLogout> backchannel;
  std::map<std::string, std::string> jar;
};
