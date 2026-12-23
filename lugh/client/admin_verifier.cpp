//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/client/admin_verifier.h"

#include <boost/asio/post.hpp>
#include <limits>
#include <optional>
#include <stdexcept>
#include <utility>
#include <variant>

#include "lugh/client/claims.h"

namespace lugh::client {

namespace {

using dannan::admin::Verdict;

// Seconds as the port's milliseconds, or nothing when they do not fit.
std::optional<std::uint64_t> milliseconds(std::uint64_t seconds) {
  if (seconds > std::numeric_limits<std::uint64_t>::max() / 1000) return std::nullopt;
  return seconds * 1000;
}

Verdict nobody(std::string why) {
  Verdict answer;
  answer.kind = Verdict::Kind::unresolved;
  answer.why = std::move(why);
  return answer;
}

}  // namespace

AdminVerifier::AdminVerifier(const lugh::client::Verifier& verifier, std::string service)
    : _verifier(verifier), _service(std::move(service)), _prefix(_service + ":") {
  if (_service.empty()) throw std::invalid_argument("an admin verifier needs the service's name, its scope prefix at Lugh");
}

Verdict AdminVerifier::verdict(std::string_view credential) const {
  auto checked = _verifier.resolve_access(credential, _service);
  if (const auto* refusal = std::get_if<Refusal>(&checked)) {
    if (!refusal->no_keys) return nobody("access token refused: " + refusal->why);
    Verdict cannot_say;
    cannot_say.kind = Verdict::Kind::failed;
    cannot_say.why = "no keys read for the token's issuer, so it cannot be checked yet";
    return cannot_say;
  }
  const auto& token = std::get<AccessToken>(checked);
  // A bound token is good only with its proof, and the port carries none.
  if (token.jkt) return nobody("access token refused: bound to a DPoP key, whose proof a bearer credential does not carry");
  if (token.x5t) return nobody("access token refused: bound to a client certificate, which a bearer credential does not carry");
  const auto expires = milliseconds(token.expires);
  if (!expires) return nobody("access token refused: its exp is beyond any time");

  Verdict answer;
  answer.kind = Verdict::Kind::resolved;
  answer.principal.subject = token.subject;
  for (const auto& scope : token.scopes) {
    if (scope.size() > _prefix.size() && scope.starts_with(_prefix)) answer.principal.scopes.push_back(scope);
  }
  if (auto acr = string_claim(token.claims, "acr"); acr && !acr->empty()) answer.principal.acr = std::move(*acr);
  if (const auto auth_time = seconds_claim(token.claims, "auth_time")) answer.principal.auth_time_unix_ms = milliseconds(*auth_time);
  answer.expires_unix_ms = expires;
  return answer;
}

void AdminVerifier::verify(std::string credential, boost::asio::any_io_executor executor, std::function<void(Verdict)> done) {
  boost::asio::post(executor, [done = std::move(done), answer = verdict(credential)]() mutable { done(std::move(answer)); });
}

}  // namespace lugh::client
