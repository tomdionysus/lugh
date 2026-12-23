//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <string>

#include "lugh/client/https.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/http/http_types.h"

namespace lugh::http {

// A form posted to another server, for what Lugh must tell an application (back-channel logout).
class Outbound {
 public:
  virtual ~Outbound() = default;

  // The status the server answered; `failed` when no answer came: the name did not resolve, the
  // connection or the certificate failed, or the deadline passed.
  virtual void post_form(std::string url, std::string body, Deadline deadline, Executor executor, Done<Outcome<unsigned>> done) = 0;
};

// The real one, over lugh_client's HTTPS (lugh/client/https.h): the server's certificate and name
// always verified, a redirect an answer, never followed. Runs on `io_context`.
class HttpsOutbound : public Outbound {
 public:
  // The roots outbound certificates are checked against: `ca_path` if given, otherwise the
  // system's, found through `environment`. `time` and `tuning` are HttpsClient's.
  HttpsOutbound(net::io_context& io_context, const dannan::contract::TimeSource& time, const dannan::config::Environment& environment,
                dannan::listen::TlsTuning tuning, const std::string& ca_path = "");

  void post_form(std::string url, std::string body, Deadline deadline, Executor executor, Done<Outcome<unsigned>> done) override;

 private:
  client::HttpsClient _https;
};

}  // namespace lugh::http
