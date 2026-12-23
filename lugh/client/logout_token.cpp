//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/client/logout_token.h"

#include <algorithm>

#include "lugh/client/claims.h"

namespace lugh::client {

namespace {

constexpr std::string_view kLogoutEvent = "http://schemas.openid.net/event/backchannel-logout";

bool says_logout(const boost::json::object& claims) {
  const auto events = claims.if_contains("events");
  if (!events || !events->is_object()) return false;
  const auto event = events->as_object().if_contains(kLogoutEvent);
  return event && event->is_object();
}

}  // namespace

std::variant<LogoutToken, std::string> check_logout_token(std::string_view compact, const std::vector<VerifyKey>& keys, std::string_view issuer,
                                                          std::string_view client_id, std::uint64_t now) {
  const auto jws = jws_parse(compact);
  if (!jws) return std::string("not a JWS Lugh reads");
  if (jws->typ != "logout+jwt") return std::string("not a logout token (typ is not logout+jwt)");
  if (!jws_verify(*jws, keys)) return std::string("the signature does not verify");

  LogoutToken token;
  token.claims = jws->claims;
  const auto& claims = token.claims;
  const auto iss = string_claim(claims, "iss");
  if (!iss || *iss != issuer) return std::string("not this issuer's");
  token.issuer = *iss;
  token.audiences = audiences_claim(claims);
  if (std::find(token.audiences.begin(), token.audiences.end(), client_id) == token.audiences.end()) return std::string("not for this client");

  const auto exp = seconds_claim(claims, "exp");
  const auto iat = seconds_claim(claims, "iat");
  if (!exp) return std::string("no exp");
  if (!iat) return std::string("no iat");
  if (now >= *exp + kClockSkewSeconds) return std::string("expired");
  if (now + kClockSkewSeconds < *iat) return std::string("issued in the future");
  token.expires = *exp;
  token.issued_at = *iat;

  const auto jti = string_claim(claims, "jti");
  if (!jti || jti->empty()) return std::string("no jti");
  token.jti = *jti;
  if (!says_logout(claims)) return std::string("not a logout event");
  if (claims.contains("nonce")) return std::string("it carries a nonce");

  // One that is there and cannot be read is refused rather than taken for absent: without its sid
  // the token would end every session the person has.
  token.subject = string_claim(claims, "sub");
  token.sid = string_claim(claims, "sid");
  if (claims.contains("sub") && token.subject.value_or("").empty()) return std::string("a sub that is not one");
  if (claims.contains("sid") && token.sid.value_or("").empty()) return std::string("a sid that is not one");
  if (!token.subject && !token.sid) return std::string("neither a sub nor a sid");
  return token;
}

}  // namespace lugh::client
