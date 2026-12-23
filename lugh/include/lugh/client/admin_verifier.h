//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <functional>
#include <string>
#include <string_view>

#include "dannan/admin/api.h"
#include "lugh/client/verifier.h"

// Lugh's access tokens as the credential of a service's admin API: the adapter between Dannan's
// admin kit, which asks who a bearer credential names (dannan::admin::Verifier), and the offline
// token check (lugh::client::Verifier). docs/admin-verifier.md is the guide.
//
// A service is registered at Lugh as an application of kind `api` with a scope prefix, and that
// prefix is both the audience its tokens carry and what its scopes begin with (`<prefix>:<name>`),
// so the service's name is the one setting. A token checked and for this service resolves to its
// subject, the service's own scopes, the acr and auth_time of the sign-on behind it (the kit's
// step-up reads both; a program's own token has neither) and its exp. Any token refused names
// nobody (the kit's 401), and so does one bound to a DPoP key or a client certificate, since the
// port is handed the token's text alone and cannot check the proof. While a trusted issuer's keys
// are not there to check with, the answer is "cannot say" (the kit's 503), which sends nobody to
// sign on again. What this cannot see is what the token check cannot: a revocation; a token is
// honoured until its exp.
namespace lugh::client {

class AdminVerifier final : public dannan::admin::Verifier {
 public:
  // `verifier` is borrowed and outlives this: a RelyingParty's, whose key source keeps it in
  // keys. Throws std::invalid_argument for an empty service.
  AdminVerifier(const lugh::client::Verifier& verifier, std::string service);

  // What verify() answers, for a caller that is not the kit. Thread-safe; never waits.
  dannan::admin::Verdict verdict(std::string_view credential) const;

  // The token is checked on the calling thread, which costs a signature and waits on nothing;
  // `done` is posted to `executor`, never called inline.
  void verify(std::string credential, boost::asio::any_io_executor executor, std::function<void(dannan::admin::Verdict)> done) override;

 private:
  const lugh::client::Verifier& _verifier;
  const std::string _service;
  // `<service>:`, what a scope of this service's begins with.
  const std::string _prefix;
};

}  // namespace lugh::client
