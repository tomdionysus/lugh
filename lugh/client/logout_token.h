//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "lugh/client/jose.h"
#include "lugh/client/tokens.h"

// A logout token of Lugh's, checked by the client it was posted to (OpenID Connect Back-Channel
// Logout 1.0, section 2.6): a JWS with typ logout+jwt (so no other token of Lugh's is taken for
// one), signed by the key its kid names; iss the issuer expected; the client among its audiences;
// exp, and iat not in the future, a clock's skew allowed to both; a jti; a sub, a sid or both;
// events holding the back-channel logout event; and no nonce, which only an ID token has.
namespace lugh::client {

// `compact`, checked against `keys` for `issuer` and `client_id` at `now` (Unix seconds): the
// token, or why it is refused. Never waits.
std::variant<LogoutToken, std::string> check_logout_token(std::string_view compact, const std::vector<VerifyKey>& keys, std::string_view issuer,
                                                          std::string_view client_id, std::uint64_t now);

}  // namespace lugh::client
