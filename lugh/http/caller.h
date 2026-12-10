//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <algorithm>
#include <string>
#include <vector>

#include "lugh/http/http_types.h"

namespace lugh::http {

// Who is calling, and what they may do, resolved from a request before any protected route
// runs. After blackraven-admin's, with scopes in place of roles: a session or an OAuth
// token carries scopes (P6).
struct Caller {
  enum class Kind {
    // Nothing presented, or nothing that resolved: 401.
    none,
    // A signed-in person, or a client acting for one.
    user,
    // A client acting for itself, with client credentials: its id is its client_id.
    service,
  };

  Kind kind = Kind::none;
  // What the audit log records as the actor: a user ID, or a client ID.
  std::string id;
  std::vector<std::string> scopes;
  // How sure Lugh is of a person: the acr their session or token carries ("urn:lugh:acr:phr");
  // empty for a service, which signs in with its key.
  std::string acr;
  // Whether it came through a Lugh session (the dashboard), not a bearer or DPoP token.
  bool through_session = false;

  // The acr a person must carry to administer, by session (the maintainer, 2026-11-16) or by
  // token (2026-12-10).
  static constexpr const char* kAdministerAcr = "urn:lugh:acr:phr";
  // What Lugh's own scopes begin with.
  static constexpr const char* kOwnScopes = "lugh:";

  bool authenticated() const { return kind != Kind::none; }
  bool has_scope(const std::string& scope) const { return std::find(scopes.begin(), scopes.end(), scope) != scopes.end(); }

  // An application holding a person's token, not the person at Lugh's own pages.
  bool by_persons_token() const { return kind == Kind::user && !through_session; }
  // A person signed in phishing-resistantly, or a service, which signs in with its key.
  bool may_administer() const { return kind == Kind::service || (kind == Kind::user && acr == kAdministerAcr); }
  bool has_own_scope() const {
    return std::any_of(scopes.begin(), scopes.end(), [](const std::string& scope) { return scope.rfind(kOwnScopes, 0) == 0; });
  }
};

// What the router asks of a request before a protected route runs. Synchronous: every
// credential Lugh accepts is checked in memory, with no round trip.
class CallerResolver {
 public:
  virtual ~CallerResolver() = default;

  // Caller::Kind::none for a request with no credential, or one that does not resolve.
  virtual Caller resolve(const HttpRequest& request) const = 0;
};

}  // namespace lugh::http
