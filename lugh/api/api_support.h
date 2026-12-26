//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <boost/json.hpp>
#include <cstdint>
#include <ctime>
#include <initializer_list>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>

#include "lugh/audit/audit_log.h"
#include "lugh/core/encoding.h"
#include "lugh/core/outcome.h"
#include "lugh/core/waits.h"
#include "lugh/directory/changes.h"
#include "lugh/http/api_json.h"
#include "lugh/http/router.h"

namespace lugh::api {

// What every /api/v1 route shares: the actor for the audit log, the status for a fault,
// ETags, and checking a body before anything reads it.

inline audit::Actor actor_of(const http::RouteContext& context) { return audit::Actor{context.caller.id, context.remote}; }

// A change certainly not made, which may be sent again. What it waits for is said when it is known; any other cause is in the
// log, not the response.
inline void write_not_made(const std::shared_ptr<http::HttpResponse>& response, std::optional<Waits> waits) {
  const std::string message =
      std::string(waits ? waits_said(*waits) : "a part of the directory could not be reached") + "; this was not done, and may be sent again";
  if (waits == Waits::no_majority) return http::write_error(response, http::status::conflict, "no_majority", message);
  response->set(http::field::retry_after, "1");
  http::write_error(response, http::status::service_unavailable, "unavailable", message, waits ? waits_name(*waits) : std::string_view());
}

// One status per fault, and the error code a client branches on.
inline void write_fault(const std::shared_ptr<http::HttpResponse>& response, Fault fault, const std::string& message) {
  switch (fault) {
    case Fault::not_found:
      return http::write_error(response, http::status::not_found, "not_found", message);
    case Fault::conflict:
      return http::write_error(response, http::status::precondition_failed, "lugh.not_held", message);
    case Fault::duplicate:
      return http::write_error(response, http::status::conflict, "duplicate", message);
    case Fault::invalid:
      return http::write_error(response, http::status::bad_request, "invalid", message);
    case Fault::refused:
      return http::write_error(response, http::status::conflict, "refused", message);
    case Fault::unavailable:
      return write_not_made(response, waits_of(fault, message));
    case Fault::timed_out:
      // Past a deadline a change may yet land, so this does not say nothing changed.
      return http::write_error(response, http::status::service_unavailable, "timed_out", "no answer in time; a change may yet land");
    case Fault::cancelled:
      return http::write_error(response, http::status::service_unavailable, "cancelled", "the request was cancelled; a change may yet land");
    case Fault::none:
    case Fault::failed:
      break;
  }
  // The store, the keys or the randomness.
  http::write_error(response, http::status::internal_server_error, "failed", "the request could not be completed");
}

template <typename T>
void write_fault(const std::shared_ptr<http::HttpResponse>& response, const Outcome<T>& outcome) {
  write_fault(response, outcome.fault, outcome.message);
}

// What a route gives each component it calls.
inline constexpr Deadline kRouteDeadline = std::chrono::seconds(10);

// The refusal, sent.
template <typename T>
void answer_fault(const http::RouteContext& context, const Outcome<T>& outcome) {
  write_fault(context.response, outcome);
  context.done();
}

// The body, sent.
inline void answer_json(const http::RouteContext& context, http::status status, const boost::json::value& body) {
  http::write_json(context.response, status, body);
  context.done();
}

// The record a change left, written: 202, saying it is not settled, while the change is owed to the other nodes.
inline void write_made(const http::RouteContext& context, http::status status, boost::json::object record, bool owed) {
  if (owed) record["settled"] = false;
  http::write_json(context.response, owed ? http::status::accepted : status, record);
}

// A change that leaves nothing to show, sent: 204, or 202 as above.
inline void answer_made(const http::RouteContext& context, bool owed) {
  if (owed) {
    write_made(context, http::status::accepted, {}, true);
  } else {
    http::write_no_content(context.response);
  }
  context.done();
}

// A strong ETag (RFC 9110, section 8.8.3) of the record's version.
inline std::string etag(std::uint64_t version) { return "\"" + std::to_string(version) + "\""; }

// What this node must hold for a change to be made here, from If-Held (the web standard's guard of a merged object): the ETag its
// caller last read. It is checked on this node alone, so another may accept a change to the same thing at the same moment. Without
// one there is no check.
struct Held {
  bool ok = false;
  std::optional<std::uint64_t> expected;
};

inline Held if_held(const http::RouteContext& context) {
  const auto [match, matches_end] = context.request->equal_range(http::field::if_match);
  for (auto at = match; at != matches_end; ++at) {
    // It would promise that nobody else had changed it, which one node cannot know. "*" asks only that it exists, as every change does.
    if (at->value() == "*") continue;
    http::write_error(context.response, http::status::bad_request, "invalid",
                      "this is merged between nodes, so If-Match cannot guard it; send the ETag you last read as If-Held");
    return {};
  }
  const auto [first, last] = context.request->equal_range("If-Held");
  if (first == last) return Held{true, std::nullopt};
  if (std::next(first) != last) {
    http::write_error(context.response, http::status::bad_request, "invalid", "If-Held is one ETag");
    return {};
  }
  const std::string value(first->value());
  if (value.size() >= 3 && value.front() == '"' && value.back() == '"' && value.size() <= 22) {
    std::uint64_t version = 0;
    bool digits = true;
    for (std::size_t i = 1; i + 1 < value.size(); ++i) {
      if (value[i] < '0' || value[i] > '9') digits = false;
      version = version * 10 + static_cast<std::uint64_t>(value[i] - '0');
    }
    if (digits) return Held{true, version};
  }
  http::write_error(context.response, http::status::precondition_failed, "lugh.not_held", "If-Held does not name a version of this");
  return {};
}

// The creation a request is, from its Change-Id (the web standard's): 16 random bytes in base64url, made once per act of a person
// and sent again on every retry of it. Without one, each request is a creation of its own. Answers false, having written the 400,
// for anything else, a second Change-Id included.
inline bool creation(const http::RouteContext& context, std::string_view kind, std::optional<directory::Creation>& out) {
  const auto [first, last] = context.request->equal_range("Change-Id");
  if (first == last) return true;
  const std::string value(first->value());
  const auto bytes = encoding::base64url_decode(value);
  if (std::next(first) != last || !bytes || bytes->size() != 16) {
    http::write_error(context.response, http::status::bad_request, "invalid", "Change-Id is one value of 16 bytes in base64url, unpadded");
    return false;
  }
  out = directory::creation_of(kind, context.caller.id, value, context.body());
  return true;
}

// RFC 3339, UTC, to the second.
inline std::string timestamp(std::uint64_t seconds) {
  const auto time = static_cast<std::time_t>(seconds);
  std::tm utc{};
  gmtime_r(&time, &utc);
  char buffer[32];
  std::strftime(buffer, sizeof buffer, "%Y-%m-%dT%H:%M:%SZ", &utc);
  return buffer;
}

// The body as an object whose every member is one the route takes. A member the route
// does not know is refused, not ignored: a misspelt field would otherwise be a silent no-op.
inline std::optional<boost::json::object> body_object(const http::RouteContext& context, std::initializer_list<std::string_view> allowed) {
  auto parsed = http::parse_object(context.body());
  if (!parsed) {
    http::write_error(context.response, http::status::bad_request, "invalid", "the body must be a JSON object");
    return std::nullopt;
  }
  for (const auto& member : *parsed) {
    bool known = false;
    for (const auto name : allowed) known = known || member.key() == name;
    if (!known) {
      http::write_error(context.response, http::status::bad_request, "invalid", "unknown field " + std::string(member.key()));
      return std::nullopt;
    }
  }
  return parsed;
}

// A member that must be a string when present. Answers false, having written the 400, when
// it is something else.
inline bool string_member(const http::RouteContext& context, const boost::json::object& object, std::string_view name, std::optional<std::string>& out) {
  const auto it = object.find(name);
  if (it == object.end()) return true;
  if (!it->value().is_string()) {
    http::write_error(context.response, http::status::bad_request, "invalid", std::string(name) + " must be a string");
    return false;
  }
  out = std::string(it->value().as_string());
  return true;
}

inline bool bool_member(const http::RouteContext& context, const boost::json::object& object, std::string_view name, std::optional<bool>& out) {
  const auto it = object.find(name);
  if (it == object.end()) return true;
  if (!it->value().is_bool()) {
    http::write_error(context.response, http::status::bad_request, "invalid", std::string(name) + " must be true or false");
    return false;
  }
  out = it->value().as_bool();
  return true;
}

// A query parameter that must be a whole number within bounds when present.
inline bool number_query(const http::RouteContext& context, const std::string& name, std::uint64_t least, std::uint64_t most, std::uint64_t& out) {
  const auto it = context.query.find(name);
  if (it == context.query.end()) return true;
  const auto& text = it->second;
  bool digits = !text.empty() && text.size() <= 19;
  std::uint64_t value = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') digits = false;
    value = value * 10 + static_cast<std::uint64_t>(c - '0');
  }
  if (!digits || value < least || value > most) {
    http::write_error(context.response, http::status::bad_request, "invalid",
                      name + " is a whole number from " + std::to_string(least) + " to " + std::to_string(most));
    return false;
  }
  out = value;
  return true;
}

}  // namespace lugh::api
