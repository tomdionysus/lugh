//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/json.hpp>
#include <set>
#include <stdexcept>

#include "dannan/test/fixtures/stepped_time.h"
#include "lugh/http/api_json.h"
#include "lugh/http/origins.h"
#include "lugh/http/router.h"
#include "lugh/test/fixtures/fixed_callers.h"
#include "lugh/test/fixtures/route_call.h"

using lugh::http::RateLimits;
using lugh::http::RouteContext;
using lugh::http::Router;
using lugh::http::Throttle;
namespace http = lugh::http;

namespace {

std::string error_code(const RouteCall& result) { return std::string(boost::json::parse(result.response->body()).at("error").at("code").as_string()); }

// Each test's own router, throttle and time, with limits loose enough not to interfere
// unless the test is about them.
struct Fixture {
  boost::asio::io_context io;
  dannan::test::SteppedTime time;
  std::shared_ptr<Router> router;

  explicit Fixture(RateLimits limits = {{1000, 1000}}) { router = std::make_shared<Router>(io.get_executor(), std::make_shared<Throttle>(time, limits)); }

  void ok_route(http::verb method, const std::string& pattern) {
    router->add_open(method, pattern, [](RouteContext context) {
      context.response->result(http::status::ok);
      context.response->body() = "id=" + context.parameter("id") + " from " + context.remote;
      context.done();
    });
  }
};

}  // namespace

TEST(Router, PassesOnWhatIsNotUnderItsPrefix) {
  Fixture f;
  const auto result = call(f.io, f.router->middleware("/api/"), http::verb::get, "/health");
  EXPECT_TRUE(result.passed_on);
  EXPECT_FALSE(result.answered);
}

TEST(Router, AnOpenRouteAnswers) {
  Fixture f;
  f.router->add_open(http::verb::get, "/health", [](RouteContext context) {
    context.response->body() = "ok";
    context.done();
  });

  const auto result = call(f.io, f.router->middleware("/health"), http::verb::get, "/health");
  EXPECT_TRUE(result.answered);
  EXPECT_EQ(result.response->body(), "ok");
}

TEST(Router, PathParametersAreDecodedAndTheRemoteIsPassed) {
  Fixture f;
  f.ok_route(http::verb::get, "/api/v1/apps/{id}");

  const auto result = call(f.io, f.router->middleware("/api/"), http::verb::get, "/api/v1/apps/app%5F7f3k", "203.0.113.7");
  EXPECT_EQ(result.response->body(), "id=app_7f3k from 203.0.113.7");
}

TEST(Router, QueryIsParsedAndDoesNotAffectMatching) {
  Fixture f;
  f.router->add_open(http::verb::get, "/api/v1/things", [](RouteContext context) {
    context.response->body() = context.query["a"] + "|" + context.query["b"] + "|" + std::to_string(context.query.count("c"));
    context.done();
  });

  const auto result = call(f.io, f.router->middleware("/api/"), http::verb::get, "/api/v1/things?a=1+2&b=%41&c");
  EXPECT_EQ(result.response->body(), "1 2|A|1");
}

TEST(Router, UnknownPathIs404) {
  Fixture f;
  const auto result = call(f.io, f.router->middleware("/api/"), http::verb::get, "/api/v1/nothing");
  EXPECT_EQ(result.response->result(), http::status::not_found);
  EXPECT_EQ(error_code(result), "not_found");
}

TEST(Router, KnownPathWrongMethodIs405) {
  Fixture f;
  f.ok_route(http::verb::get, "/api/v1/apps");
  const auto result = call(f.io, f.router->middleware("/api/"), http::verb::delete_, "/api/v1/apps");
  EXPECT_EQ(result.response->result(), http::status::method_not_allowed);
}

TEST(Router, OpenRoutesAreLimitedByClientAddress) {
  Fixture f(RateLimits{{2, 1}});
  f.router->add_open(http::verb::get, "/health", [](RouteContext context) { context.done(); });
  const auto middleware = f.router->middleware("/health");

  EXPECT_EQ(call(f.io, middleware, http::verb::get, "/health").response->result(), http::status::ok);
  EXPECT_EQ(call(f.io, middleware, http::verb::get, "/health").response->result(), http::status::ok);

  const auto refused = call(f.io, middleware, http::verb::get, "/health");
  EXPECT_EQ(refused.response->result(), http::status::too_many_requests);
  EXPECT_EQ(refused.response->at(http::field::retry_after), "60");

  // Another client is not held up.
  EXPECT_EQ(call(f.io, middleware, http::verb::get, "/health", "198.51.100.4").response->result(), http::status::ok);

  f.time.advance(std::chrono::seconds(60));
  EXPECT_EQ(call(f.io, middleware, http::verb::get, "/health").response->result(), http::status::ok);
}

TEST(Router, UnknownPathsAreLimitedTooAgainstScanning) {
  Fixture f(RateLimits{{1, 1}});
  const auto middleware = f.router->middleware("/api/");

  EXPECT_EQ(call(f.io, middleware, http::verb::get, "/api/a").response->result(), http::status::not_found);
  EXPECT_EQ(call(f.io, middleware, http::verb::get, "/api/b").response->result(), http::status::too_many_requests);
}

// A path parameter is RFC 3986's ('+' literal); a query is a form ('+' a space); a malformed
// escape in either is a 400, never passed through. The decoding is Dannan's.
TEST(Router, PercentDecodingIsStrictForPathsAndFormForQueries) {
  Fixture f;
  std::unordered_map<std::string, std::string> parameters;
  std::unordered_map<std::string, std::string> query;
  f.router->add_open(http::verb::get, "/api/v1/things/{id}", [&](http::RouteContext context) {
    parameters = context.parameters;
    query = context.query;
    context.done();
  });
  const auto middleware = f.router->middleware("/api/");

  ASSERT_EQ(call(f.io, middleware, http::verb::get, "/api/v1/things/a%40b+c?name=a+b%40c&flag").response->result(), http::status::ok);
  EXPECT_EQ(parameters.at("id"), "a@b+c");
  EXPECT_EQ(query.at("name"), "a b@c");
  EXPECT_EQ(query.at("flag"), "");

  for (const auto* target : {"/api/v1/things/100%", "/api/v1/things/%zz", "/api/v1/things/ok?name=%4", "/api/v1/things/ok?100%=x"}) {
    const auto refused = call(f.io, middleware, http::verb::get, target);
    EXPECT_EQ(refused.response->result(), http::status::bad_request) << target;
    EXPECT_NE(refused.response->body().find("percent-escape"), std::string::npos) << target;
  }
}

namespace {

// Admits "Bearer good" as a caller holding "read".
class FixedResolver : public http::CallerResolver {
 public:
  http::Caller resolve(const http::HttpRequest& request) const override {
    const auto header = request.find(http::field::authorization);
    if (header == request.end() || header->value() != "Bearer good") return {};
    return http::Caller{http::Caller::Kind::user, "tester", {"read"}, "urn:lugh:acr:phr"};
  }
};

struct Protected {
  boost::asio::io_context io;
  dannan::test::SteppedTime time;
  std::shared_ptr<Router> router;
  std::string seen;
  int ran = 0;

  explicit Protected(RateLimits limits = {{1000, 1000}, {1000, 1000}}, bool with_resolver = true, std::size_t most_in_flight = Router::kMostInFlight) {
    router = std::make_shared<Router>(io.get_executor(), std::make_shared<Throttle>(time, limits), with_resolver ? std::make_shared<FixedResolver>() : nullptr,
                                      most_in_flight);
    for (const auto* scope : {"read", "write"}) {
      router->add(http::verb::get, std::string("/api/") + scope, scope, [this](RouteContext context) {
        ++ran;
        seen = context.caller.id;
        context.response->result(http::status::ok);
        context.done();
      });
    }
    router->add(http::verb::get, "/api/throws", "read", [](RouteContext) { throw std::runtime_error("a handler that fails"); });
  }

  // Sent, and the io_context run until nothing is left.
  RouteCall get(const std::string& target, const std::string& authorization = "Bearer good") {
    return call(io, router->middleware("/api"), http::verb::get, target, "203.0.113.7", "", {{http::field::authorization, authorization}});
  }

  // Sent, and nothing run: what is answered here was answered before any handler ran.
  RouteCall send(const std::string& target) {
    RouteCall result;
    http::HttpRequest request{http::verb::get, target, 11};
    request.set(http::field::authorization, "Bearer good");
    router->middleware("/api")(request, "203.0.113.7", result.response, [&result](bool) { result.answered = true; });
    return result;
  }
};

}  // namespace

TEST(Router, AProtectedRouteWantsACredential) {
  Protected p;
  const auto result = p.get("/api/read", "Bearer bad");
  EXPECT_EQ(result.response->result(), http::status::unauthorized);
  EXPECT_EQ(error_code(result), "unauthorized");
  EXPECT_EQ(result.response->base()[http::field::www_authenticate], "Bearer realm=\"lugh\"");
  EXPECT_TRUE(p.seen.empty());
}

TEST(Router, AProtectedRouteWantsItsScope) {
  Protected p;
  EXPECT_EQ(p.get("/api/read").response->result(), http::status::ok);
  EXPECT_EQ(p.seen, "tester");

  const auto refused = p.get("/api/write");
  EXPECT_EQ(refused.response->result(), http::status::forbidden);
  EXPECT_EQ(error_code(refused), "forbidden");
}

TEST(Router, WithoutAResolverNobodyIsAdmitted) {
  Protected p({{1000, 1000}, {1000, 1000}}, false);
  EXPECT_EQ(p.get("/api/read").response->result(), http::status::unauthorized);
}

TEST(Router, CallersAreLimitedByCallerAndStrangersByAddress) {
  Protected p({{2, 2}, {3, 3}});
  for (int i = 0; i < 3; ++i) EXPECT_EQ(p.get("/api/read").response->result(), http::status::ok) << i;
  EXPECT_EQ(p.get("/api/read").response->result(), http::status::too_many_requests);

  for (int i = 0; i < 2; ++i) EXPECT_EQ(p.get("/api/read", "").response->result(), http::status::unauthorized) << i;
  EXPECT_EQ(p.get("/api/read", "").response->result(), http::status::too_many_requests);
}

TEST(Router, AHandlerRunsOnTheRoutersExecutorNotTheCallersThread) {
  Protected p;
  const auto pending = p.send("/api/read");
  // Spawned, not run: nothing is answered on the connection's thread.
  EXPECT_FALSE(pending.answered);
  EXPECT_EQ(p.ran, 0);
  p.io.run();
  EXPECT_EQ(p.ran, 1);
  EXPECT_EQ(p.seen, "tester");
}

TEST(Router, RefusalsAreAnsweredBeforeAnythingIsSpawned) {
  Protected p;
  http::HttpRequest request{http::verb::get, "/api/write", 11};
  request.set(http::field::authorization, "Bearer good");
  bool answered = false;
  p.router->middleware("/api")(request, "203.0.113.7", std::make_shared<http::HttpResponse>(), [&answered](bool) { answered = true; });
  EXPECT_TRUE(answered);
  EXPECT_EQ(p.io.run(), 0u);
  EXPECT_EQ(p.ran, 0);
}

TEST(Router, PastItsLimitTheRouterIsBusy) {
  Protected p({{1000, 1000}, {1000, 1000}}, true, 1);
  const auto first = p.send("/api/read");
  const auto second = p.send("/api/read");
  EXPECT_FALSE(first.answered);
  ASSERT_TRUE(second.answered);
  EXPECT_EQ(second.response->result(), http::status::service_unavailable);
  EXPECT_EQ(boost::json::parse(second.response->body()).at("error").at("code").as_string(), "busy");
  EXPECT_EQ(second.response->base()[http::field::retry_after], "1");

  // Once the first is done, there is room again.
  p.io.run();
  EXPECT_EQ(p.get("/api/read").response->result(), http::status::ok);
}

TEST(Router, AHandlerThatThrowsIsAnsweredOnce) {
  Protected p;
  int answers = 0;
  http::HttpRequest request{http::verb::get, "/api/throws", 11};
  request.set(http::field::authorization, "Bearer good");
  auto response = std::make_shared<http::HttpResponse>();
  p.router->middleware("/api")(request, "203.0.113.7", response, [&answers](bool) { ++answers; });
  p.io.run();
  EXPECT_EQ(answers, 1);
  EXPECT_EQ(response->result(), http::status::internal_server_error);
  EXPECT_EQ(boost::json::parse(response->body()).at("error").at("code").as_string(), "failed");
  EXPECT_EQ(response->body().find("a handler that fails"), std::string::npos);
}

// Administering needs phr of every person, by session (the maintainer, 2026-11-16) or by token
// (2026-12-10): a scoped route refuses one below it with phr_required, a token with RFC 9470's
// challenge. A service, which signs in with its key, and a person's own unscoped routes are not
// affected.
TEST(Router, AdministeringNeedsPhrOfEveryPerson) {
  boost::asio::io_context io;
  dannan::test::SteppedTime time;
  using lugh::http::Caller;
  auto callers = std::make_shared<FixedCallers>();
  callers->add("mfa-session", Caller{Caller::Kind::user, "u1", {"lugh:read"}, "urn:lugh:acr:mfa", true});
  callers->add("phr-session", Caller{Caller::Kind::user, "u1", {"lugh:read"}, "urn:lugh:acr:phr", true});
  callers->add("mfa-token", Caller{Caller::Kind::user, "u1", {"lugh:read"}, "urn:lugh:acr:mfa", false});
  callers->add("phr-token", Caller{Caller::Kind::user, "u1", {"lugh:read"}, "urn:lugh:acr:phr", false});
  callers->add("no-level-token", Caller{Caller::Kind::user, "u1", {"lugh:read"}, "", false});
  callers->add("service", Caller{Caller::Kind::service, "app", {"lugh:read"}, "", false});
  const auto router = std::make_shared<Router>(io.get_executor(), std::make_shared<Throttle>(time, RateLimits{{1000, 1000}, {1000, 1000}}), callers);
  const auto ok = [](RouteContext context) {
    context.response->result(http::status::ok);
    context.done();
  };
  router->add(http::verb::get, "/api/v1/things", "lugh:read", ok);
  router->add_authenticated(http::verb::get, "/api/v1/me/things", ok);
  const auto as = [&](const std::string& token, const std::string& target) {
    return call(io, router->middleware("/api/"), http::verb::get, target, "192.0.2.1", "",
                std::vector<std::pair<std::string, std::string>>{{"Authorization", "Bearer " + token}});
  };

  const auto refused = as("mfa-session", "/api/v1/things");
  EXPECT_EQ(refused.response->result(), http::status::forbidden);
  EXPECT_EQ(error_code(refused), "phr_required");
  EXPECT_EQ(refused.response->count(http::field::www_authenticate), 0u) << "a browser's session is not challenged";
  for (const auto* token : {"mfa-token", "no-level-token"}) {
    const auto challenged = as(token, "/api/v1/things");
    EXPECT_EQ(challenged.response->result(), http::status::unauthorized) << token;
    EXPECT_EQ(error_code(challenged), "phr_required") << token;
    EXPECT_EQ(challenged.response->base()[http::field::www_authenticate], "Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:lugh:acr:phr\"")
        << token;
  }
  EXPECT_EQ(as("phr-session", "/api/v1/things").response->result(), http::status::ok);
  EXPECT_EQ(as("phr-token", "/api/v1/things").response->result(), http::status::ok);
  EXPECT_EQ(as("service", "/api/v1/things").response->result(), http::status::ok);
  EXPECT_EQ(as("mfa-session", "/api/v1/me/things").response->result(), http::status::ok) << "a person's own routes stay open at mfa";
  EXPECT_EQ(as("mfa-token", "/api/v1/me/things").response->result(), http::status::ok);
}

// An unscoped route is a person's own: a token of theirs opens it only with a scope of Lugh's,
// since it may have been meant for another of its application's audiences. A session and a service
// need none (the maintainer, 2026-12-10).
TEST(Router, APersonsTokenNeedsOneOfLughsScopes) {
  boost::asio::io_context io;
  dannan::test::SteppedTime time;
  using lugh::http::Caller;
  auto callers = std::make_shared<FixedCallers>();
  callers->add("none", Caller{Caller::Kind::user, "u1", {}, "urn:lugh:acr:phr", false});
  callers->add("others", Caller{Caller::Kind::user, "u1", {"openid", "other:lugh:read", "lugh"}, "urn:lugh:acr:phr", false});
  callers->add("ours", Caller{Caller::Kind::user, "u1", {"openid", "lugh:read"}, "urn:lugh:acr:mfa", false});
  callers->add("session", Caller{Caller::Kind::user, "u1", {}, "urn:lugh:acr:mfa", true});
  callers->add("service", Caller{Caller::Kind::service, "app", {}, "", false});
  const auto router = std::make_shared<Router>(io.get_executor(), std::make_shared<Throttle>(time, RateLimits{{1000, 1000}, {1000, 1000}}), callers);
  router->add_authenticated(http::verb::get, "/api/v1/me", [](RouteContext context) {
    context.response->result(http::status::ok);
    context.done();
  });
  const auto as = [&](const std::string& token) {
    return call(io, router->middleware("/api/"), http::verb::get, "/api/v1/me", "192.0.2.1", "", {{http::field::authorization, "Bearer " + token}});
  };
  for (const auto* token : {"none", "others"}) {
    const auto refused = as(token);
    EXPECT_EQ(refused.response->result(), http::status::forbidden) << token;
    EXPECT_EQ(error_code(refused), "forbidden") << token;
  }
  for (const auto* token : {"ours", "session", "service"}) EXPECT_EQ(as(token).response->result(), http::status::ok) << token;
}

// The challenge names the scheme the token came in (RFC 9449 section 7.1).
TEST(Router, TheStepUpChallengeIsInTheTokensScheme) {
  using lugh::http::Caller;
  const Caller caller{Caller::Kind::user, "u1", {"lugh:read"}, "urn:lugh:acr:mfa", false};
  http::HttpRequest request{http::verb::get, "/api/v1/things", 11};
  request.set(http::field::authorization, "DPoP abc");
  const auto response = std::make_shared<http::HttpResponse>();
  Router::write_phr_required(request, caller, response, "sign in again");
  EXPECT_EQ(response->result(), http::status::unauthorized);
  EXPECT_EQ(response->base()[http::field::www_authenticate], "DPoP error=\"insufficient_user_authentication\", acr_values=\"urn:lugh:acr:phr\"");
}

namespace {

const std::string kPage = "https://app.example.com";

// Allows the origins it was given, and counts how often it was asked.
class FixedOrigins : public http::Origins {
 public:
  explicit FixedOrigins(std::set<std::string> allowed) : _allowed(std::move(allowed)) {}

  void allowed(std::string origin, lugh::Executor executor, lugh::Done<bool> done) const override {
    ++asked;
    lugh::answer_now<bool>(executor, std::move(done), _allowed.count(origin) != 0);
  }

  mutable std::size_t asked = 0;

 private:
  std::set<std::string> _allowed;
};

// A router whose cross-origin routes are /oauth2/keys (GET) and /oauth2/userinfo (GET and POST), beside an
// ordinary open route, with kPage the one origin allowed.
struct CrossOrigin {
  boost::asio::io_context io;
  dannan::test::SteppedTime time;
  std::shared_ptr<FixedOrigins> origins = std::make_shared<FixedOrigins>(std::set<std::string>{kPage});
  std::shared_ptr<Router> router;
  std::size_t handled = 0;

  explicit CrossOrigin(RateLimits limits = {{1000, 1000}}, bool with_origins = true) {
    router = std::make_shared<Router>(io.get_executor(), std::make_shared<Throttle>(time, limits), nullptr, Router::kMostInFlight,
                                      with_origins ? origins : nullptr);
    const auto answer = [this](RouteContext context) {
      ++handled;
      http::write_json(context.response, http::status::ok, boost::json::object{{"ok", true}});
      context.done();
    };
    router->add_open_cross_origin(http::verb::get, "/oauth2/keys", answer);
    router->add_open_cross_origin(http::verb::get, "/oauth2/userinfo", answer);
    router->add_open_cross_origin(http::verb::post, "/oauth2/userinfo", answer);
    router->add_open(http::verb::get, "/oauth2/authorize", answer);
  }

  RouteCall from(const std::string& origin, http::verb method, const std::string& target) {
    return call(io, router->middleware("/oauth2"), method, target, "203.0.113.7", "", {{http::field::origin, origin}});
  }

  RouteCall preflight(const std::string& origin, const std::string& target, const std::string& method = "POST") {
    return call(io, router->middleware("/oauth2"), http::verb::options, target, "203.0.113.7", "",
                {{http::field::origin, origin}, {http::field::access_control_request_method, method}});
  }
};

std::string header(const RouteCall& result, http::field name) { return std::string(result.response->base()[name]); }

}  // namespace

// CORS (the Fetch standard, "CORS protocol"): a page of a registered application's origin may read
// the answer; the origin is named exactly, never "*", and credentials are never allowed.
TEST(Router, ACrossOriginRouteLetsAnAllowedOriginsPageReadTheAnswer) {
  CrossOrigin f;
  const auto result = f.from(kPage, http::verb::get, "/oauth2/keys");
  ASSERT_EQ(result.response->result(), http::status::ok);
  EXPECT_EQ(result.response->body(), R"({"ok":true})");
  EXPECT_EQ(header(result, http::field::access_control_allow_origin), kPage);
  EXPECT_EQ(header(result, http::field::vary), "Origin");
  EXPECT_EQ(header(result, http::field::access_control_expose_headers), "WWW-Authenticate, Retry-After");
  EXPECT_EQ(result.response->count(http::field::access_control_allow_credentials), 0u);
}

// CORS is the browser's rule, not Lugh's access check: another origin's request is answered as it
// always was, without the headers, and the browser keeps the answer from its page.
TEST(Router, AnotherOriginsRequestIsAnsweredWithoutTheHeaders) {
  CrossOrigin f;
  for (const auto* origin : {"https://elsewhere.example.com", "https://app.example.com:8443", "http://app.example.com", "null"}) {
    const auto result = f.from(origin, http::verb::get, "/oauth2/keys");
    EXPECT_EQ(result.response->result(), http::status::ok) << origin;
    EXPECT_EQ(result.response->count(http::field::access_control_allow_origin), 0u) << origin;
    EXPECT_EQ(result.response->count(http::field::access_control_expose_headers), 0u) << origin;
    EXPECT_EQ(header(result, http::field::vary), "Origin") << origin;
  }
  EXPECT_EQ(f.handled, 4u);
}

// The answer differs by Origin, so a cache is told so even when the request named none.
TEST(Router, WithoutAnOriginNothingIsAskedAndTheAnswerStillVaries) {
  CrossOrigin f;
  const auto result = call(f.io, f.router->middleware("/oauth2"), http::verb::get, "/oauth2/keys");
  EXPECT_EQ(result.response->result(), http::status::ok);
  EXPECT_EQ(result.response->count(http::field::access_control_allow_origin), 0u);
  EXPECT_EQ(header(result, http::field::vary), "Origin");
  EXPECT_EQ(f.origins->asked, 0u);
}

TEST(Router, AnOrdinaryOpenRouteIsNeverCrossOrigin) {
  CrossOrigin f;
  const auto result = f.from(kPage, http::verb::get, "/oauth2/authorize");
  EXPECT_EQ(result.response->result(), http::status::ok);
  EXPECT_EQ(result.response->count(http::field::access_control_allow_origin), 0u);
  EXPECT_EQ(result.response->count(http::field::vary), 0u);
  EXPECT_EQ(f.preflight(kPage, "/oauth2/authorize", "GET").response->result(), http::status::method_not_allowed);
  EXPECT_EQ(f.origins->asked, 0u);
}

// The preflight names the path's own methods and the headers a page sends to these routes.
TEST(Router, APreflightFromAnAllowedOriginIsAnswered) {
  CrossOrigin f;
  const auto result = f.preflight(kPage, "/oauth2/userinfo");
  ASSERT_EQ(result.response->result(), http::status::no_content);
  EXPECT_TRUE(result.response->body().empty());
  EXPECT_EQ(header(result, http::field::access_control_allow_origin), kPage);
  EXPECT_EQ(header(result, http::field::access_control_allow_methods), "GET, POST");
  EXPECT_EQ(header(result, http::field::access_control_allow_headers), "Authorization, Content-Type, DPoP");
  EXPECT_EQ(header(result, http::field::access_control_max_age), "600");
  EXPECT_EQ(header(result, http::field::vary), "Origin");
  EXPECT_EQ(result.response->count(http::field::access_control_allow_credentials), 0u);
  EXPECT_EQ(f.handled, 0u) << "a preflight never runs the route";

  EXPECT_EQ(header(f.preflight(kPage, "/oauth2/keys", "GET"), http::field::access_control_allow_methods), "GET");
}

TEST(Router, APreflightFromAnotherOriginIsRefused) {
  CrossOrigin f;
  const auto result = f.preflight("https://elsewhere.example.com", "/oauth2/userinfo");
  EXPECT_EQ(result.response->result(), http::status::forbidden);
  EXPECT_EQ(error_code(result), "forbidden");
  EXPECT_EQ(result.response->count(http::field::access_control_allow_origin), 0u);
  EXPECT_EQ(result.response->count(http::field::access_control_allow_methods), 0u);
  EXPECT_EQ(header(result, http::field::vary), "Origin");
}

// OPTIONS is a preflight only with an Origin and the method asked about; anything else is the
// wrong method for the path, as before.
TEST(Router, OptionsThatIsNotAPreflightIsTheWrongMethod) {
  CrossOrigin f;
  const auto middleware = f.router->middleware("/oauth2");
  EXPECT_EQ(call(f.io, middleware, http::verb::options, "/oauth2/userinfo").response->result(), http::status::method_not_allowed);
  EXPECT_EQ(f.from(kPage, http::verb::options, "/oauth2/userinfo").response->result(), http::status::method_not_allowed);
  EXPECT_EQ(call(f.io, middleware, http::verb::options, "/oauth2/userinfo", "203.0.113.7", "", {{http::field::access_control_request_method, "POST"}})
                .response->result(),
            http::status::method_not_allowed);
  EXPECT_EQ(f.preflight(kPage, "/oauth2/nothing").response->result(), http::status::not_found);
  EXPECT_EQ(f.origins->asked, 0u);
}

// The applications are read only for a request the address limit let through, a preflight included.
TEST(Router, TheAddressLimitIsTakenBeforeTheOriginIsLookedUp) {
  CrossOrigin f(RateLimits{{2, 1}});
  EXPECT_EQ(f.from(kPage, http::verb::get, "/oauth2/keys").response->result(), http::status::ok);
  EXPECT_EQ(f.preflight(kPage, "/oauth2/userinfo").response->result(), http::status::no_content);
  EXPECT_EQ(f.origins->asked, 2u);

  for (const auto& refused : {f.from(kPage, http::verb::get, "/oauth2/keys"), f.preflight(kPage, "/oauth2/userinfo")}) {
    EXPECT_EQ(refused.response->result(), http::status::too_many_requests);
    EXPECT_EQ(refused.response->count(http::field::access_control_allow_origin), 0u);
  }
  EXPECT_EQ(f.origins->asked, 2u);
}

TEST(Router, WithoutOriginsNoPageIsAllowed) {
  CrossOrigin f(RateLimits{{1000, 1000}}, false);
  const auto result = f.from(kPage, http::verb::get, "/oauth2/keys");
  EXPECT_EQ(result.response->result(), http::status::ok);
  EXPECT_EQ(result.response->count(http::field::access_control_allow_origin), 0u);
  EXPECT_EQ(header(result, http::field::vary), "Origin");
  EXPECT_EQ(f.preflight(kPage, "/oauth2/userinfo").response->result(), http::status::forbidden);
}

// The route runs after the origin's answer, no longer where the router started it: a handler that
// throws there is still a 500, and one the page may read.
TEST(Router, ACrossOriginHandlerThatThrowsIsStillA500) {
  CrossOrigin f;
  f.router->add_open_cross_origin(http::verb::post, "/oauth2/token", [](RouteContext) { throw std::runtime_error("broken"); });
  const auto result = f.from(kPage, http::verb::post, "/oauth2/token");
  ASSERT_TRUE(result.answered);
  EXPECT_EQ(result.response->result(), http::status::internal_server_error);
  EXPECT_EQ(error_code(result), "failed");
  EXPECT_EQ(header(result, http::field::access_control_allow_origin), kPage);
}
