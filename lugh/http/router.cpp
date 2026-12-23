//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/http/router.h"

#include <boost/asio/post.hpp>
#include <stdexcept>
#include <utility>

#include "dannan/encoding/percent.h"
#include "lugh/http/api_json.h"

namespace lugh::http {

namespace {

// What a page's OAuth client sends that a browser asks about first, and what it may read of the
// answer beyond the body: the challenge, and how long to wait.
constexpr const char* kPageSends = "Authorization, Content-Type, DPoP";
constexpr const char* kPageReads = "WWW-Authenticate, Retry-After";
// How long a browser may remember a preflight's answer: an origin closed with its application
// stays open in a browser that asked before for no longer than this.
constexpr const char* kPreflightSeconds = "600";

}  // namespace

Router::Router(Executor executor, std::shared_ptr<Throttle> throttle, std::shared_ptr<CallerResolver> resolver, std::size_t most_in_flight,
               std::shared_ptr<const Origins> origins)
    : _throttle(std::move(throttle)),
      _executor(std::move(executor)),
      _resolver(std::move(resolver)),
      _origins(std::move(origins)),
      _most_in_flight(most_in_flight) {}

void Router::write_too_many(const std::shared_ptr<HttpResponse>& response, std::chrono::seconds wait) {
  write_error(response, status::too_many_requests, "rate_limited",
              "too many requests; try again in " + std::to_string(wait.count()) + (wait.count() == 1 ? " second" : " seconds"));
  response->set(field::retry_after, std::to_string(wait.count()));
}

void Router::write_phr_required(const HttpRequest& request, const Caller& caller, const std::shared_ptr<HttpResponse>& response, const std::string& message) {
  if (!caller.by_persons_token()) return write_error(response, status::forbidden, "phr_required", message);
  // The challenge is in the scheme the token came in (RFC 9449 section 7.1).
  const auto authorization = request.find(field::authorization);
  const bool bound = authorization != request.end() && std::string(authorization->value()).rfind("DPoP ", 0) == 0;
  response->set(field::www_authenticate,
                std::string(bound ? "DPoP" : "Bearer") + " error=\"insufficient_user_authentication\", acr_values=\"" + Caller::kAdministerAcr + "\"");
  write_error(response, status::unauthorized, "phr_required", message);
}

void Router::add(verb method, const std::string& pattern, std::string scope, Handler handler) {
  // An empty scope would admit any caller: that is add_authenticated(), said so.
  if (scope.empty()) throw std::invalid_argument("a protected route names its scope: " + pattern);
  _routes.push_back(Route{method, _split(pattern), std::move(scope), false, std::move(handler)});
}

void Router::add_authenticated(verb method, const std::string& pattern, Handler handler) {
  _routes.push_back(Route{method, _split(pattern), {}, false, std::move(handler)});
}

void Router::add_open(verb method, const std::string& pattern, Handler handler) {
  _routes.push_back(Route{method, _split(pattern), {}, true, std::move(handler)});
}

void Router::add_open_cross_origin(verb method, const std::string& pattern, Handler handler) {
  _routes.push_back(Route{method, _split(pattern), {}, true, std::move(handler), true});
}

HttpMiddleware Router::middleware(std::string prefix) {
  return [self = shared_from_this(), prefix = std::move(prefix)](const HttpRequest& request, const std::string& remote, std::shared_ptr<HttpResponse> response,
                                                                 std::function<void(bool)> next) {
    self->_handle(prefix, request, remote, std::move(response), std::move(next));
  };
}

void Router::_handle(const std::string& prefix, const HttpRequest& request, const std::string& remote, std::shared_ptr<HttpResponse> response,
                     std::function<void(bool)> next) {
  const std::string target(request.target());
  if (target.rfind(prefix, 0) != 0) return next(true);

  const auto question = target.find('?');
  const auto path = question == std::string::npos ? target : target.substr(0, question);
  const auto segments = _split(path);

  // No route matches the path: 404. A route matches with another method: 405.
  bool path_matched = false;
  // The methods of the path's cross-origin routes, as a preflight's answer lists them.
  std::string cross_origin_methods;

  for (const auto& route : _routes) {
    std::unordered_map<std::string, std::string> parameters;
    if (!_matches(route.pattern, segments, parameters)) continue;

    path_matched = true;
    if (route.cross_origin) cross_origin_methods += (cross_origin_methods.empty() ? "" : ", ") + std::string(to_string(route.method));
    if (route.method != request.method()) continue;

    RouteContext context;
    context.parameters = std::move(parameters);
    const auto query = question == std::string::npos ? std::string() : target.substr(question + 1);
    context.request = std::make_shared<const HttpRequest>(request);
    context.remote = remote;
    context.response = response;
    context.done = _once(next);

    if (!route.open) {
      context.caller = _resolver ? _resolver->resolve(request) : Caller{};

      // An unresolved credential is limited as an open route is, by client address.
      if (!context.caller.authenticated()) {
        if (const auto wait = _throttle->take(_source_key(remote), _throttle->limits().open)) {
          write_too_many(response, *wait);
          return next(false);
        }
        response->set(field::www_authenticate, "Bearer realm=\"lugh\"");
        write_error(response, status::unauthorized, "unauthorized", "a credential is needed");
        return next(false);
      }

      if (const auto wait = _throttle->take("caller:" + context.caller.id, _throttle->limits().caller)) {
        write_too_many(response, *wait);
        return next(false);
      }

      // A real credential without the scope is a 403, not a 401. Scope names are documented
      // vocabulary and safe to say.
      if (!route.scope.empty() && !context.caller.has_scope(route.scope)) {
        write_error(response, status::forbidden, "forbidden", "this credential does not hold the scope " + route.scope);
        return next(false);
      }

      // A person's token names every audience of its application, so one meant for another
      // service reaches here too: without a scope of Lugh's it opens nothing.
      if (route.scope.empty() && context.caller.by_persons_token() && !context.caller.has_own_scope()) {
        write_error(response, status::forbidden, "forbidden", "this credential does not hold any of Lugh's scopes");
        return next(false);
      }

      // A person administers only after a phishing-resistant sign-in. Their own routes are
      // unscoped, so a session at mfa can still add its first passkey.
      if (!route.scope.empty() && !context.caller.may_administer()) {
        write_phr_required(request, context.caller, response, "administering needs a sign-in with a passkey or security key");
        return next(false);
      }

      if (!_decode(context, query)) return next(false);
      return _dispatch(route.handler, std::move(context));
    }

    // The answer differs by the request's Origin, whatever it turns out to be: a cache is told so.
    if (route.cross_origin) response->set(field::vary, "Origin");
    if (const auto wait = _throttle->take(_source_key(remote), _throttle->limits().open)) {
      write_too_many(response, *wait);
      return next(false);
    }
    if (!_decode(context, query)) return next(false);
    const std::string origin(request[field::origin]);
    if (route.cross_origin && _origins && !origin.empty()) return _dispatch(_for_origin(route.handler, origin), std::move(context));
    return _dispatch(route.handler, std::move(context));
  }

  // Unknown endpoints are limited too, against scanning.
  if (const auto wait = _throttle->take(_source_key(remote), _throttle->limits().open)) {
    write_too_many(response, *wait);
    return next(false);
  }

  // A preflight (the Fetch standard, "CORS-preflight request"): OPTIONS naming an origin and the
  // method the page means to use, for a path with a cross-origin route. Any other OPTIONS is the
  // wrong method, as it always was.
  const std::string origin(request[field::origin]);
  if (request.method() == verb::options && !cross_origin_methods.empty() && !origin.empty() && !request[field::access_control_request_method].empty()) {
    RouteContext context;
    context.request = std::make_shared<const HttpRequest>(request);
    context.remote = remote;
    context.response = response;
    context.done = _once(next);
    response->set(field::vary, "Origin");
    return _dispatch(_preflight(origin, std::move(cross_origin_methods)), std::move(context));
  }

  if (path_matched) {
    write_error(response, status::method_not_allowed, "method_not_allowed", "that path does not take this method");
    return next(false);
  }

  write_error(response, status::not_found, "not_found", "no such endpoint");
  next(false);
}

void Router::_dispatch(const Handler& handler, RouteContext context) {
  auto held = _in_flight.load();
  do {
    if (held >= _most_in_flight) {
      write_error(context.response, status::service_unavailable, "busy", "the server is busy; try again in a second");
      context.response->set(field::retry_after, "1");
      return context.done();
    }
  } while (!_in_flight.compare_exchange_weak(held, held + 1));

  // In flight until it is answered, once, however it is.
  auto self = shared_from_this();
  context.done = [self, send = std::move(context.done), released = std::make_shared<std::atomic<bool>>(false)] {
    if (!released->exchange(true)) --self->_in_flight;
    send();
  };
  context.executor = _executor;
  boost::asio::post(_executor, [handler, context = std::move(context)]() mutable { _run(handler, std::move(context)); });
}

void Router::_run(const Handler& handler, RouteContext context) {
  const auto response = context.response;
  const auto done = context.done;
  try {
    handler(std::move(context));
  } catch (const std::exception&) {
    // A handler that threw has said nothing useful; what it was is not for the caller.
    write_error(response, status::internal_server_error, "failed", "the request could not be completed");
    done();
  }
}

std::function<void()> Router::_once(std::function<void(bool)> next) {
  return [next = std::move(next), answered = std::make_shared<std::atomic<bool>>(false)]() {
    if (!answered->exchange(true)) next(false);
  };
}

Router::Handler Router::_for_origin(Handler handler, std::string origin) const {
  return [origins = _origins, handler = std::move(handler), origin = std::move(origin)](RouteContext context) {
    const auto executor = context.executor;
    origins->allowed(origin, executor, [handler, origin, context = std::move(context)](bool allowed) mutable {
      if (allowed) {
        // The origin itself, never "*", and never with credentials: a cookie is no part of this.
        context.response->set(field::access_control_allow_origin, origin);
        context.response->set(field::access_control_expose_headers, kPageReads);
      }
      // The route starts here, no longer where _dispatch() ran it: its own 500 if it throws.
      _run(handler, std::move(context));
    });
  };
}

Router::Handler Router::_preflight(std::string origin, std::string methods) const {
  return [origins = _origins, origin = std::move(origin), methods = std::move(methods)](RouteContext context) {
    const auto answer = [origin, methods, context](bool allowed) {
      if (allowed) {
        write_no_content(context.response);
        context.response->set(field::access_control_allow_origin, origin);
        context.response->set(field::access_control_allow_methods, methods);
        context.response->set(field::access_control_allow_headers, kPageSends);
        context.response->set(field::access_control_max_age, kPreflightSeconds);
      } else {
        write_error(context.response, status::forbidden, "forbidden", "no registered application's pages are served from this origin");
      }
      context.done();
    };
    if (!origins) return answer(false);
    origins->allowed(origin, context.executor, answer);
  };
}

std::vector<std::string> Router::_split(const std::string& path) {
  std::vector<std::string> segments;

  std::size_t start = 0;
  while (start <= path.size()) {
    const auto slash = path.find('/', start);
    auto segment = slash == std::string::npos ? path.substr(start) : path.substr(start, slash - start);

    if (!segment.empty()) segments.push_back(std::move(segment));
    if (slash == std::string::npos) break;

    start = slash + 1;
  }

  return segments;
}

bool Router::_matches(const std::vector<std::string>& pattern, const std::vector<std::string>& segments, std::unordered_map<std::string, std::string>& out) {
  if (pattern.size() != segments.size()) return false;

  for (std::size_t i = 0; i < pattern.size(); ++i) {
    const auto& expected = pattern[i];

    if (expected.size() > 2 && expected.front() == '{' && expected.back() == '}') {
      // Still encoded: decoded by _decode() once the route is chosen.
      out[expected.substr(1, expected.size() - 2)] = segments[i];
      continue;
    }

    if (expected != segments[i]) return false;
  }

  return true;
}

std::unordered_map<std::string, std::string> Router::_parse_query(const std::string& query) {
  std::unordered_map<std::string, std::string> parsed;

  std::size_t start = 0;
  while (start < query.size()) {
    auto amp = query.find('&', start);
    if (amp == std::string::npos) amp = query.size();

    const auto part = query.substr(start, amp - start);
    const auto equals = part.find('=');

    // A form query: '+' is a space (dannan::encoding::Decoding::form). A malformed escape
    // throws, and _decode() answers 400.
    using dannan::encoding::Decoding;
    using dannan::encoding::MalformedEscape;
    if (equals == std::string::npos) {
      if (!part.empty()) parsed[dannan::encoding::percent_decode(part, Decoding::form, MalformedEscape::refuse)] = std::string();
    } else {
      parsed[dannan::encoding::percent_decode(part.substr(0, equals), Decoding::form, MalformedEscape::refuse)] =
          dannan::encoding::percent_decode(part.substr(equals + 1), Decoding::form, MalformedEscape::refuse);
    }

    start = amp + 1;
  }

  return parsed;
}

bool Router::_decode(RouteContext& context, const std::string& query) {
  try {
    // A path is RFC 3986's: '+' is a literal '+', and only %XX is decoded.
    for (auto& [name, value] : context.parameters) {
      value = dannan::encoding::percent_decode(value, dannan::encoding::Decoding::strict, dannan::encoding::MalformedEscape::refuse);
    }
    context.query = _parse_query(query);
  } catch (const std::invalid_argument&) {
    write_error(context.response, status::bad_request, "invalid", "the request target has a malformed percent-escape");
    return false;
  }
  return true;
}

}  // namespace lugh::http
