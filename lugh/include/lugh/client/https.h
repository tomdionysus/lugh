//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <boost/asio/io_context.hpp>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "dannan/config/environment.h"
#include "dannan/contract/time_source.h"
#include "dannan/listen/certificates.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"

// HTTPS to another server, as lugh_client and a Lugh node need it: discovery, JWKS, the token
// endpoint, a back-channel logout. The server's certificate and name are always verified, with no
// way to turn that off (docs/architecture.md, "Outbound"); a redirect is an answer, never
// followed; an answer's body is bounded. One request per connection, made by Dannan's connector.
namespace dannan::listen {
class ClientTrust;
class StreamConnector;
}  // namespace dannan::listen

namespace lugh::client {

// An https URL taken apart.
struct HttpsTarget {
  std::string host;
  std::string port;
  std::string target;
};

// Nothing for anything that is not an https URL with a host.
std::optional<HttpsTarget> https_target(std::string_view url);

struct HttpsRequest {
  // GET, POST, PATCH, PUT or DELETE.
  std::string method = "GET";
  std::string url;
  std::vector<std::pair<std::string, std::string>> headers;
  // For a body: its type, and the body.
  std::string content_type;
  std::string body;
};

struct HttpsResponse {
  unsigned status = 0;
  std::string content_type;
  std::string cache_control;
  std::string etag;
  std::string body;
};

class Https {
 public:
  virtual ~Https() = default;

  // The server's answer, whatever its status; `failed` when none came: not an https URL, the
  // name did not resolve, the connection or the certificate failed, the answer was larger than
  // the bound, or the deadline passed.
  virtual void send(HttpsRequest request, Deadline deadline, Executor executor, Done<Outcome<HttpsResponse>> done) = 0;
};

// The real one, on `io_context`.
class HttpsClient final : public Https {
 public:
  // The largest answer body read.
  static constexpr std::size_t kMostAnswerBytes = 64 * 1024;

  // A certificate chain and its key, in PEM, that the client presents when a server asks (RFC 8705:
  // tls_client_auth, and tokens bound to the certificate).
  struct Certificate {
    std::string chain_path;
    std::string key_path;
  };

  // The roots servers' certificates are checked against: the PEM bundle `ca_path` if given,
  // otherwise the system's, found through `environment` (SSL_CERT_FILE, SSL_CERT_DIR, or the
  // system's default); and the client's own certificate, if it has one. All are
  // read here, once. Throws std::runtime_error for roots, a chain or a key that cannot be read, or
  // a key that is not the certificate's, naming the path.
  //
  // `time` bounds the connector's closes and outlives the client. `tuning` is the TLS lists every
  // connection is made with, the host root's choice: its Suite's groups and signature algorithms,
  // and after them what a server without the post-quantum ones needs, each under a Relaxation of
  // the root's (dannan::listen::TlsTuning). Empty lists are refused at the first request.
  HttpsClient(boost::asio::io_context& io_context, const dannan::contract::TimeSource& time, const dannan::config::Environment& environment,
              dannan::listen::TlsTuning tuning, const std::string& ca_path = "", std::optional<Certificate> certificate = std::nullopt);
  // As above, with roots the caller has read already (dannan::listen::ClientTrust), shared with its
  // other clients: a service that holds one reads its roots once. Throws std::invalid_argument for
  // none.
  HttpsClient(boost::asio::io_context& io_context, const dannan::contract::TimeSource& time, dannan::listen::TlsTuning tuning,
              std::shared_ptr<const dannan::listen::ClientTrust> trust, std::optional<Certificate> certificate = std::nullopt);
  // Closes any connection still open.
  ~HttpsClient() override;
  HttpsClient(const HttpsClient&) = delete;
  HttpsClient& operator=(const HttpsClient&) = delete;

  void send(HttpsRequest request, Deadline deadline, Executor executor, Done<Outcome<HttpsResponse>> done) override;

 private:
  boost::asio::io_context& _io_context;
  dannan::listen::TlsTuning _tuning;
  std::shared_ptr<const dannan::listen::ClientTrust> _trust;
  std::shared_ptr<dannan::listen::Certificates> _certificate;
  std::unique_ptr<dannan::listen::StreamConnector> _connector;
};

}  // namespace lugh::client
