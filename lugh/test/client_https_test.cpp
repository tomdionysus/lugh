//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// lugh_client's HTTPS (docs/architecture.md, "Outbound"; TODO/2026-11-14-p10-plan.md, P10.2): an
// https URL taken apart; a request answered with its status, type, caching and body; headers and
// a body sent; an answer larger than the bound refused; nothing but the methods Lugh takes (GET, POST, PATCH, PUT, DELETE) sent. The
// certificate and name checks are proven through the node's back-channel posts, which ride this
// client (http_outbound_test.cpp).

#include <gtest/gtest.h>

#include <filesystem>
#include <map>
#include <mutex>
#include <thread>

#include "dannan/listen/connector.h"
#include "lugh/client/https.h"
#include "lugh/client/relying_party.h"
#include "lugh/client/testing.h"
#include "lugh/http/client_certificate.h"
#include "lugh/http/http_server.h"
#include "lugh/test/fixtures/map_environment.h"
#include "lugh/test/fixtures/password_ports.h"
#include "lugh/test/fixtures/recording_sink.h"
#include "lugh/test/fixtures/temp_directory.h"
#include "lugh/test/fixtures/test_certificate.h"
#include "lugh/test/fixtures/test_host.h"

namespace http = lugh::http;
namespace net = lugh::http::net;
using lugh::client::https_target;
using lugh::client::HttpsClient;
using lugh::client::HttpsRequest;
using lugh::client::HttpsResponse;

namespace {

constexpr lugh::Deadline kDeadline = std::chrono::seconds(10);

// A real HTTPS server on 127.0.0.1 whose certificate says "localhost", answering with what the
// test sets, and remembering what it was sent.
class HttpsTest : public ::testing::Test {
 protected:
  void SetUp() override { start(false); }

  // The mTLS listener asks for certificates and hands them to the routes; the main one does neither.
  void start(bool mtls) {
    roots = dir.write("roots.pem", pair.certificate_pem).string();
    const auto certificates = std::make_shared<dannan::listen::Certificates>(
        dannan::listen::CertificatePaths{dir.write("cert.pem", pair.certificate_pem), dir.write("key.pem", pair.key_pem), {}});
    server = std::make_shared<http::HttpServer>(std::make_shared<RecordingSink>(), server_io, certificates,
                                                std::make_shared<http::ClientAddress>(std::vector<lugh::network::Prefix>{}), host.time, TestHost::tls(),
                                                http::HttpPipeline::Limits{}, mtls);
    server->middleware_add(
        [this](const http::HttpRequest& request, const std::string&, std::shared_ptr<http::HttpResponse> response, std::function<void(bool)> next) {
          std::lock_guard held(_mutex);
          const auto certificate = http::client_certificate(request);
          _seen = {std::string(request.method_string()), request.body(), std::string(request["X-Probe"]), certificate ? certificate->thumbprint : ""};
          response->result(http::status::ok);
          response->set(http::field::content_type, "application/json");
          response->set(http::field::cache_control, "max-age=600");
          response->body() = _answer_body;
          response->prepare_payload();
          next(false);
        });
    const auto listening = server->listen("127.0.0.1", 0);
    ASSERT_TRUE(listening.ok) << listening.error;
    port = std::to_string(server->port());
    server->start();
    server_thread = std::thread([this] { server_io.run(); });
  }

  void TearDown() override {
    server->stop();
    server_io.stop();
    server_thread.join();
  }

  lugh::Outcome<HttpsResponse> send(HttpsRequest request, std::optional<HttpsClient::Certificate> certificate = std::nullopt) {
    net::io_context client_io;
    HttpsClient client(client_io, host.time, host.environment, TestHost::tls(), roots, std::move(certificate));
    std::optional<lugh::Outcome<HttpsResponse>> out;
    client.send(std::move(request), kDeadline, client_io.get_executor(), [&](lugh::Outcome<HttpsResponse> answer) { out = std::move(answer); });
    client_io.run();
    return *out;
  }

  void answer_with(std::string body) {
    std::lock_guard held(_mutex);
    _answer_body = std::move(body);
  }

  struct Seen {
    std::string method;
    std::string body;
    std::string probe;
    std::string thumbprint;
  };
  Seen seen() {
    std::lock_guard held(_mutex);
    return _seen;
  }

  TestHost host;
  TempDirectory dir;
  TestCertificate pair;
  std::string roots;
  std::string port;
  net::io_context server_io;
  std::shared_ptr<http::HttpServer> server;
  std::thread server_thread;

 private:
  std::mutex _mutex;
  Seen _seen;
  std::string _answer_body = R"({"keys":[]})";
};

}  // namespace

TEST(HttpsTarget, TakesAnHttpsUrlApart) {
  const auto plain = https_target("https://client.example.com/logout?x=1");
  ASSERT_TRUE(plain);
  EXPECT_EQ(plain->host, "client.example.com");
  EXPECT_EQ(plain->port, "443");
  EXPECT_EQ(plain->target, "/logout?x=1");
  const auto port = https_target("https://client.example.com:8443");
  ASSERT_TRUE(port);
  EXPECT_EQ(port->port, "8443");
  EXPECT_EQ(port->target, "/");
  const auto literal = https_target("https://[::1]:8443/x");
  ASSERT_TRUE(literal);
  EXPECT_EQ(literal->host, "::1");
  EXPECT_EQ(literal->port, "8443");
}

TEST(HttpsTarget, RefusesAnythingElse) {
  EXPECT_FALSE(https_target("http://client.example.com/logout"));
  EXPECT_FALSE(https_target("https:///logout"));
  EXPECT_FALSE(https_target("https://client.example.com:/logout"));
  EXPECT_FALSE(https_target("https://[::1/logout"));
  EXPECT_FALSE(https_target("ftp://client.example.com/"));
  EXPECT_FALSE(https_target(""));
}

TEST_F(HttpsTest, AGetIsAnsweredWithItsBody) {
  HttpsRequest request;
  request.url = "https://localhost:" + port + "/jwks";
  request.headers = {{"X-Probe", "p1"}};
  const auto answer = send(request);
  ASSERT_TRUE(answer.ok()) << answer.message;
  EXPECT_EQ(answer.value.status, 200u);
  EXPECT_EQ(answer.value.content_type, "application/json");
  EXPECT_EQ(answer.value.cache_control, "max-age=600");
  EXPECT_EQ(answer.value.body, R"({"keys":[]})");
  EXPECT_EQ(seen().method, "GET");
  EXPECT_EQ(seen().probe, "p1");
}

TEST_F(HttpsTest, APostCarriesItsBody) {
  HttpsRequest request;
  request.method = "POST";
  request.url = "https://localhost:" + port + "/token";
  request.content_type = "application/x-www-form-urlencoded";
  request.body = "grant_type=client_credentials";
  const auto answer = send(request);
  ASSERT_TRUE(answer.ok()) << answer.message;
  EXPECT_EQ(seen().method, "POST");
  EXPECT_EQ(seen().body, "grant_type=client_credentials");
}

TEST_F(HttpsTest, AnAnswerLargerThanTheBoundIsRefused) {
  answer_with(std::string(HttpsClient::kMostAnswerBytes + 1, 'x'));
  HttpsRequest request;
  request.url = "https://localhost:" + port + "/jwks";
  const auto answer = send(request);
  EXPECT_FALSE(answer.ok());
  EXPECT_EQ(answer.message, "the answer is larger than the bound");
}

TEST_F(HttpsTest, APortOutOfRangeIsNotAnHttpsUrl) {
  for (const auto* url : {"https://localhost:0/", "https://localhost:65536/", "https://localhost:44x/"}) {
    HttpsRequest request;
    request.url = url;
    const auto answer = send(request);
    EXPECT_FALSE(answer.ok()) << url;
    EXPECT_EQ(answer.message, "not an https URL") << url;
  }
  EXPECT_TRUE(seen().method.empty());
}

TEST_F(HttpsTest, OnlyTheMethodsLughTakesAreSent) {
  HttpsRequest request;
  request.method = "TRACE";
  request.url = "https://localhost:" + port + "/";
  const auto answer = send(request);
  EXPECT_FALSE(answer.ok());
  EXPECT_TRUE(seen().method.empty());
}

namespace {

// A service that names no CA path trusts the system's roots, found through its environment: the
// issuer's keys are read over real TLS when they hold the issuer's root, and not when they do not.
class SystemRootsTest : public HttpsTest {
 protected:
  // What the relying party says of its one issuer after its first fetch, with SSL_CERT_FILE naming `bundle`.
  lugh::client::HttpsKeySource::IssuerStatus first_fetch(const std::string& bundle) {
    const auto issuer = "https://localhost:" + port;
    auto answer = lugh::client::testing::jwks(lugh::client::SigningKey::generate(signers().es256), "k1");
    // One body serves both requests: the discovery document's members, and the JWKS's.
    answer["issuer"] = issuer;
    answer["jwks_uri"] = issuer + "/jwks";
    answer_with(boost::json::serialize(answer));
    net::io_context client_io;
    const MapEnvironment environment(std::map<std::string, std::string>{{"SSL_CERT_FILE", bundle}});
    lugh::client::RelyingParty::Settings settings;
    settings.issuers = {issuer};
    settings.audience = "louhi";
    settings.tls = TestHost::tls();
    lugh::client::RelyingParty party(client_io, settings, host.time, host.wall, verifiers(), environment);
    party.start();
    const auto until = std::chrono::steady_clock::now() + kDeadline;
    auto status = party.status().at(0);
    while (status.keys == 0 && status.failures == 0 && std::chrono::steady_clock::now() < until) {
      client_io.run_one_for(std::chrono::milliseconds(100));
      status = party.status().at(0);
    }
    return status;
  }
};

}  // namespace

TEST_F(SystemRootsTest, KeysAreReadWhenTheyHoldTheIssuersRoot) {
  const auto status = first_fetch(roots);
  EXPECT_EQ(status.keys, 1u) << status.last_error;
  EXPECT_EQ(status.failures, 0u) << status.last_error;
}

// Seen red with the server's check turned off. Taking the trust away instead would not do it:
// Dannan refuses to check a server against nothing, so no keys would be read, for another reason,
// and this would pass.
TEST_F(SystemRootsTest, NoKeysAreReadWhenTheyDoNot) {
  const TestCertificate other;
  const auto status = first_fetch(dir.write("other.pem", other.certificate_pem).string());
  EXPECT_EQ(status.keys, 0u);
  EXPECT_EQ(status.failures, 1u);
  EXPECT_NE(status.last_error.find("certificate"), std::string::npos) << status.last_error;
  EXPECT_TRUE(seen().method.empty());
}

// A service that has read its roots already lends them, and the client reads nothing itself.
TEST_F(HttpsTest, TheCallersOwnRootsAreUsed) {
  const TestCertificate other;
  const auto ask = [&](const std::string& bundle) {
    net::io_context client_io;
    HttpsClient client(client_io, host.time, TestHost::tls(), std::make_shared<const dannan::listen::ClientTrust>(std::filesystem::path(bundle)));
    HttpsRequest request;
    request.url = "https://localhost:" + port + "/jwks";
    std::optional<lugh::Outcome<HttpsResponse>> out;
    client.send(std::move(request), kDeadline, client_io.get_executor(), [&](lugh::Outcome<HttpsResponse> answer) { out = std::move(answer); });
    client_io.run();
    return *out;
  };
  EXPECT_FALSE(ask(dir.write("other.pem", other.certificate_pem).string()).ok());
  EXPECT_TRUE(seen().method.empty());
  const auto answer = ask(roots);
  EXPECT_TRUE(answer.ok()) << answer.message;
  net::io_context client_io;
  EXPECT_THROW(HttpsClient(client_io, host.time, TestHost::tls(), nullptr), std::invalid_argument);
}

namespace {

// The same server, asking every connection for a certificate, as Lugh's mTLS listener does.
class MtlsHttpsTest : public HttpsTest {
 protected:
  void SetUp() override { start(true); }
};

}  // namespace

// RFC 8705: a client with a certificate presents it when asked, and the server sees its thumbprint;
// one without presents none.
TEST_F(MtlsHttpsTest, ACertificateIsPresentedWhenAsked) {
  TestCertificate mine;
  const HttpsClient::Certificate certificate{dir.write("mine.pem", mine.certificate_pem).string(), dir.write("mine.key", mine.key_pem).string()};
  HttpsRequest request;
  request.url = "https://localhost:" + port + "/token";
  ASSERT_TRUE(send(request, certificate).ok());
  const auto presented = seen().thumbprint;
  EXPECT_FALSE(presented.empty());
  ASSERT_TRUE(send(request, certificate).ok());
  EXPECT_EQ(seen().thumbprint, presented);

  ASSERT_TRUE(send(request).ok());
  EXPECT_TRUE(seen().thumbprint.empty());
  TestCertificate other;
  ASSERT_TRUE(
      send(request, HttpsClient::Certificate{dir.write("other.pem", other.certificate_pem).string(), dir.write("other.key", other.key_pem).string()}).ok());
  EXPECT_NE(seen().thumbprint, presented);
}

TEST_F(HttpsTest, ACertificateThatCannotBeUsedIsAnErrorAtTheStart) {
  TestCertificate mine;
  TestCertificate other;
  const auto chain = dir.write("mine.pem", mine.certificate_pem).string();
  net::io_context client_io;
  const auto client_with = [&](HttpsClient::Certificate certificate) {
    HttpsClient client(client_io, host.time, host.environment, TestHost::tls(), roots, std::move(certificate));
  };
  EXPECT_THROW(client_with(HttpsClient::Certificate{(dir.path() / "nothing.pem").string(), dir.write("k.pem", mine.key_pem).string()}), std::runtime_error);
  EXPECT_THROW(client_with(HttpsClient::Certificate{chain, (dir.path() / "nothing.key").string()}), std::runtime_error);
  // Another certificate's key is not this one's.
  EXPECT_THROW(client_with(HttpsClient::Certificate{chain, dir.write("other.key", other.key_pem).string()}), std::runtime_error);
  EXPECT_NO_THROW(client_with(HttpsClient::Certificate{chain, dir.write("mine.key", mine.key_pem).string()}));
}

// The methods the API takes beyond GET and POST each go as themselves.
TEST_F(HttpsTest, PatchPutAndDeleteGoAsThemselves) {
  for (const auto* method : {"PATCH", "PUT", "DELETE"}) {
    HttpsRequest request;
    request.method = method;
    request.url = "https://localhost:" + port + "/api/v1/thing";
    request.content_type = "application/json";
    request.body = "{}";
    const auto answer = send(request);
    ASSERT_TRUE(answer.ok()) << method << ": " << answer.message;
    EXPECT_EQ(seen().method, method);
  }
}

// A server that takes the connection and then says nothing is given up on at the deadline.
TEST(HttpsDeadline, ASilentServerIsGivenUpOnAtTheDeadline) {
  net::io_context silent_io;
  net::ip::tcp::acceptor acceptor(silent_io, {net::ip::make_address("127.0.0.1"), 0});
  net::ip::tcp::socket held(silent_io);
  acceptor.async_accept(held, [](boost::system::error_code) {});
  std::thread silent([&] { silent_io.run(); });

  TestHost host;
  TempDirectory dir;
  TestCertificate pair;
  net::io_context client_io;
  HttpsClient client(client_io, host.time, host.environment, TestHost::tls(), dir.write("roots.pem", pair.certificate_pem).string());
  HttpsRequest request;
  request.url = "https://localhost:" + std::to_string(acceptor.local_endpoint().port()) + "/";
  std::optional<lugh::Outcome<HttpsResponse>> out;
  const auto started = std::chrono::steady_clock::now();
  client.send(std::move(request), std::chrono::milliseconds(300), client_io.get_executor(),
              [&](lugh::Outcome<HttpsResponse> answer) { out = std::move(answer); });
  client_io.run();
  ASSERT_TRUE(out);
  EXPECT_FALSE(out->ok());
  EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(5));

  silent_io.stop();
  silent.join();
}
