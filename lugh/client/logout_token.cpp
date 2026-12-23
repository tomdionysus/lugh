//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/client/logout_token.h"

#include "lugh/client/claims.h"

namespace lugh::client {

std::variant<LogoutToken, std::string> check_logout_token(std::string_view compact, const std::vector<VerifyKey>& keys, std::string_view issuer,
                                                          std::string_view, std::uint64_t) {
  const auto jws = jws_parse(compact);
  if (!jws) return std::string("not a JWS Lugh reads");
  if (!jws_verify(*jws, keys)) return std::string("the signature does not verify");

  LogoutToken token;
  token.claims = jws->claims;
  const auto& claims = token.claims;
  const auto iss = string_claim(claims, "iss");
  if (!iss || *iss != issuer) return std::string("not this issuer's");
  token.issuer = *iss;
  token.subject = string_claim(claims, "sub");
  token.sid = string_claim(claims, "sid");
  token.audiences = audiences_claim(claims);
  token.jti = string_claim(claims, "jti").value_or("");
  token.expires = seconds_claim(claims, "exp").value_or(0);
  token.issued_at = seconds_claim(claims, "iat").value_or(0);
  return token;
}

}  // namespace lugh::client
