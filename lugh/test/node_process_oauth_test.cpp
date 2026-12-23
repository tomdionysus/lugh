//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <vector>

#include "dannan/test/fixtures/stepped_time.h"
#include "lugh/client/verifier.h"
#include "lugh/http/http_server.h"
#include "lugh/test/fixtures/node_browser.h"
#include "lugh/test/fixtures/recording_sink.h"

// The whole of OAuth on the real binary, over TLS: root signs in and enrols; registers an
// application through the API; the application is consented to, gets a code, redeems it, reads
// userinfo and refreshes; and the sign-out reaches it, over a verified HTTPS post to a real
// server, and ends what it holds.

using namespace node_process;
namespace http = boost::beast::http;
namespace lhttp = lugh::http;

namespace {

constexpr const char* kRedirect = "https://client.example.test/cb";
constexpr const char* kAfter = "https://client.example.test/bye";
constexpr const char* kIssuer = "https://id.example.test";
constexpr const char* kVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
constexpr const char* kChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
constexpr auto kDeliveryWait = std::chrono::seconds(30);

std::string encoded(const std::string& text) { return dannan::encoding::percent_encode(text, dannan::encoding::PercentSet::unreserved()); }

std::string query_value(const std::string& uri, const std::string& name) {
  const auto question = uri.find('?');
  if (question == std::string::npos) return {};
  std::size_t at = question + 1;
  while (at < uri.size()) {
    const auto end = std::min(uri.find('&', at), uri.size());
    const auto part = uri.substr(at, end - at);
    const auto equals = part.find('=');
    if (part.substr(0, equals) == name) return dannan::encoding::percent_decode(part.substr(equals + 1), dannan::encoding::Decoding::form);
    at = end + 1;
  }
  return {};
}

// An application's back-channel URI: a real HTTPS server, on a thread of its own, with the
// workspace's certificate, which says "localhost".
class Receiver {
 public:
  explicit Receiver(const Workspace& workspace) {
    const auto certificates = std::make_shared<dannan::listen::Certificates>(dannan::listen::CertificatePaths{workspace.certificate, workspace.key, {}});
    _server = std::make_shared<lhttp::HttpServer>(std::make_shared<RecordingSink>(), _io, certificates,
                                                  std::make_shared<lhttp::ClientAddress>(std::vector<lugh::network::Prefix>{}));
    _server->middleware_add(
        [this](const lhttp::HttpRequest& request, const std::string&, std::shared_ptr<lhttp::HttpResponse> response, std::function<void(bool)> next) {
          {
            std::lock_guard held(_mutex);
            _bodies.push_back(request.body());
          }
          _arrived.notify_all();
          response->result(http::status::ok);
          next(false);
        });
    const auto listening = _server->listen("127.0.0.1", 0);
    EXPECT_TRUE(listening.ok) << listening.error;
    _server->start();
    _thread = std::thread([this] { _io.run(); });
  }

  ~Receiver() {
    _server->stop();
    _io.stop();
    _thread.join();
  }

  std::string uri() const { return "https://localhost:" + std::to_string(_server->port()) + "/backchannel"; }

  // The first post's body once it has come; empty if none comes in time.
  std::string wait_for_post() {
    std::unique_lock held(_mutex);
    _arrived.wait_for(held, kDeliveryWait, [this] { return !_bodies.empty(); });
    return _bodies.empty() ? std::string() : _bodies.front();
  }

 private:
  boost::asio::io_context _io;
  std::shared_ptr<lhttp::HttpServer> _server;
  std::thread _thread;
  std::mutex _mutex;
  std::condition_variable _arrived;
  std::vector<std::string> _bodies;
};

class NodeProcessOAuth : public ::testing::Test {
 protected:
  void SetUp() override {
    ASSERT_EQ(node.made.status, 0) << node.made.err;
    password = root_password(node.made.err);
    ASSERT_FALSE(password.empty()) << node.made.err;
    config_path = workspace.path("config.yaml");
    write_file(config_path, std::string("oauth: { issuer: ") + kIssuer + ", outbound_ca: " + workspace.certificate.string() + " }\n");
    start();
    // At phr, so root may administer through the session.
    root.sign_in_and_enrol_passkey(password, kIssuer);
    ASSERT_FALSE(HasFatalFailure());
    register_application();
  }

  void start() {
    serving.emplace(workspace, node.state, node.credentials, std::nullopt, std::vector<std::string>{"--config", config_path.string()});
    ASSERT_TRUE(serving->up()) << serving->log();
    root.port = serving->port();
  }

  // As the application, from its own server: no cookies.
  std::optional<Reply> client_call(const std::map<std::string, std::string>& fields) {
    return send(serving->port(), http::verb::post, "/oauth2/token", {{"Content-Type", "application/x-www-form-urlencoded"}}, form(fields));
  }

  void register_application() {
    const auto group = root.api(http::verb::post, "/api/v1/groups", R"({"name":"staff"})");
    ASSERT_TRUE(group);
    ASSERT_EQ(group->status, 201u) << group->body;
    const auto group_id = std::string(boost::json::parse(group->body).at("id").as_string());
    const auto member = root.api(http::verb::put, "/api/v1/groups/" + group_id + "/members/" + root.root_id, "");
    ASSERT_TRUE(member);
    ASSERT_EQ(member->status, 204u) << member->body;

    boost::json::object app;
    app["name"] = "Client";
    app["kind"] = "spa";
    app["client_authentication"] = "none";
    app["grant_types"] = boost::json::array{"authorization_code", "refresh_token"};
    app["redirect_uris"] = boost::json::array{kRedirect};
    app["post_logout_redirect_uris"] = boost::json::array{kAfter};
    app["backchannel_logout_uri"] = receiver.uri();
    app["scopes"] = boost::json::array{"openid", "profile", "offline_access"};
    const auto made = root.api(http::verb::post, "/api/v1/apps", boost::json::serialize(app));
    ASSERT_TRUE(made);
    ASSERT_EQ(made->status, 201u) << made->body;
    client_id = std::string(boost::json::parse(made->body).at("client_id").as_string());
    const auto access = root.api(http::verb::put, "/api/v1/apps/" + client_id + "/access/" + group_id, "");
    ASSERT_TRUE(access);
    ASSERT_EQ(access->status, 200u) << access->body;
  }

  // Consent and the code, then the code for tokens: what the application holds.
  void authorise() {
    const auto first = root.browser(http::verb::get, "/oauth2/authorize?response_type=code&client_id=" + client_id + "&redirect_uri=" + encoded(kRedirect) +
                                                         "&scope=openid%20profile%20offline_access&state=st8&nonce=n0nce&code_challenge=" + kChallenge +
                                                         "&code_challenge_method=S256");
    ASSERT_TRUE(first);
    ASSERT_EQ(first->status, 303u) << first->body;
    ASSERT_EQ(first->header("Location").rfind("/oauth2/consent?id=", 0), 0u) << first->header("Location");
    const auto page = root.browser(http::verb::get, first->header("Location"));
    ASSERT_TRUE(page);
    ASSERT_EQ(page->status, 200u) << page->body;

    const auto allowed = root.browser(
        http::verb::post, "/oauth2/consent",
        form(
            {{"csrf", between(page->body, "name=\"csrf\" value=\"", "\"")}, {"id", between(page->body, "name=\"id\" value=\"", "\"")}, {"decision", "allow"}}));
    ASSERT_TRUE(allowed);
    ASSERT_EQ(allowed->status, 200u) << allowed->body;
    auto back = between(allowed->body, "<a class=\"leaving\" href=\"", "\"");
    for (auto at = back.find("&amp;"); at != std::string::npos; at = back.find("&amp;", at + 1)) back.replace(at, 5, "&");
    ASSERT_EQ(back.rfind(kRedirect, 0), 0u) << back;
    EXPECT_EQ(query_value(back, "state"), "st8");
    EXPECT_EQ(query_value(back, "iss"), kIssuer);

    const auto tokens = client_call({{"grant_type", "authorization_code"},
                                     {"client_id", client_id},
                                     {"code", query_value(back, "code")},
                                     {"redirect_uri", kRedirect},
                                     {"code_verifier", kVerifier}});
    ASSERT_TRUE(tokens);
    ASSERT_EQ(tokens->status, 200u) << tokens->body;
    const auto body = boost::json::parse(tokens->body);
    access_token = std::string(body.at("access_token").as_string());
    id_token = std::string(body.at("id_token").as_string());
    refresh_token = std::string(body.at("refresh_token").as_string());
  }

  // A logout token, checked as the application would check it, against the published keys.
  void check_logout_token(const std::string& posted) {
    ASSERT_EQ(posted.rfind("logout_token=", 0), 0u) << posted;
    const auto published = send(serving->port(), http::verb::get, "/oauth2/jwks");
    ASSERT_TRUE(published);
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch());
    dannan::test::SteppedWall wall{static_cast<std::uint64_t>(now.count())};
    lugh::client::Verifier verifier({kIssuer}, wall);
    ASSERT_GT(verifier.set_keys(kIssuer, boost::json::parse(published->body).as_object()), 0u);

    const auto id = verifier.verify_id(id_token, client_id, "n0nce");
    ASSERT_TRUE(std::holds_alternative<lugh::client::IdToken>(id)) << std::get<std::string>(id);
    const auto checked = verifier.verify_logout(posted.substr(13), client_id);
    ASSERT_TRUE(std::holds_alternative<lugh::client::LogoutToken>(checked)) << std::get<std::string>(checked);
    const auto& token = std::get<lugh::client::LogoutToken>(checked);
    EXPECT_EQ(token.issuer, kIssuer);
    EXPECT_EQ(token.subject, root.root_id);
    ASSERT_TRUE(token.sid.has_value());
    EXPECT_EQ(token.sid, std::get<lugh::client::IdToken>(id).sid);
  }

  // The sign-out, from the application's own ID token, and what it leaves.
  void sign_out_and_check() {
    const auto cookie = root.jar.header();
    const auto out = root.browser(http::verb::get, "/oauth2/logout?id_token_hint=" + id_token + "&post_logout_redirect_uri=" + encoded(kAfter) + "&state=st9");
    ASSERT_TRUE(out);
    ASSERT_EQ(out->status, 303u) << out->body;
    EXPECT_EQ(out->header("Location"), std::string(kAfter) + "?state=st9");
    EXPECT_FALSE(root.jar.has("__Host-lugh_session"));

    const auto posted = receiver.wait_for_post();
    ASSERT_FALSE(posted.empty()) << "no back-channel logout arrived\n" << serving->log();
    check_logout_token(posted);

    // The old cookie opens nothing, and the application's refresh token is dead.
    const auto me = send(serving->port(), http::verb::get, "/api/v1/me", {{"Cookie", cookie}});
    ASSERT_TRUE(me);
    EXPECT_EQ(me->status, 401u);
    const auto refused = client_call({{"grant_type", "refresh_token"}, {"client_id", client_id}, {"refresh_token", refresh_token}});
    ASSERT_TRUE(refused);
    EXPECT_EQ(refused->status, 400u) << refused->body;
    EXPECT_EQ(boost::json::parse(refused->body).at("error"), "invalid_grant");
  }

  Workspace workspace;
  Initialised node{workspace};
  Receiver receiver{workspace};
  std::optional<Serving> serving;
  RootBrowser root;
  std::filesystem::path config_path;
  std::string password;
  std::string client_id;
  std::string access_token;
  std::string id_token;
  std::string refresh_token;
};

}  // namespace

TEST_F(NodeProcessOAuth, TheWholeFlow) {
  authorise();
  ASSERT_FALSE(HasFatalFailure());

  // The access token at userinfo, and refused without one.
  const auto info = send(serving->port(), http::verb::get, "/oauth2/userinfo", {{"Authorization", "Bearer " + access_token}});
  ASSERT_TRUE(info);
  ASSERT_EQ(info->status, 200u) << info->body;
  EXPECT_EQ(boost::json::parse(info->body).at("sub"), boost::json::value(root.root_id));
  const auto none = send(serving->port(), http::verb::get, "/oauth2/userinfo");
  ASSERT_TRUE(none);
  EXPECT_EQ(none->status, 401u);

  // A refresh: a new refresh token, which is the one from now on.
  const auto refreshed = client_call({{"grant_type", "refresh_token"}, {"client_id", client_id}, {"refresh_token", refresh_token}});
  ASSERT_TRUE(refreshed);
  ASSERT_EQ(refreshed->status, 200u) << refreshed->body;
  const auto newer = std::string(boost::json::parse(refreshed->body).at("refresh_token").as_string());
  EXPECT_NE(newer, refresh_token);
  refresh_token = newer;

  sign_out_and_check();
  ASSERT_FALSE(HasFatalFailure());

  const auto text = serving->stop();
  EXPECT_EQ(text.find(password), std::string::npos) << "root's password is never logged";
  EXPECT_EQ(text.find(refresh_token), std::string::npos) << "nor a refresh token";
  EXPECT_EQ(text.find(id_token), std::string::npos) << "nor an ID token";
}

// A node restarted still knows the session, and which application to tell when it ends.
TEST_F(NodeProcessOAuth, ARestartForgetsNeitherTheSessionNorItsApplications) {
  authorise();
  ASSERT_FALSE(HasFatalFailure());
  serving->stop();
  serving.reset();
  start();
  ASSERT_FALSE(HasFatalFailure());

  const auto me = root.browser(http::verb::get, "/api/v1/me");
  ASSERT_TRUE(me);
  ASSERT_EQ(me->status, 200u) << me->body;
  sign_out_and_check();
}

// The root hands the router the applications' origins (docs/oauth.md, "From a page"): a page served
// from the origin of the application's redirect URI may call the token endpoint and read the
// metadata from the browser, and a page of any other origin may not.
TEST_F(NodeProcessOAuth, APageOfTheApplicationsOriginMayCallTheTokenEndpoint) {
  const std::string origin = "https://client.example.test";
  const auto asked = send(serving->port(), http::verb::options, "/oauth2/token",
                          {{"Origin", origin}, {"Access-Control-Request-Method", "POST"}, {"Access-Control-Request-Headers", "content-type"}});
  ASSERT_TRUE(asked);
  ASSERT_EQ(asked->status, 204u) << asked->body;
  EXPECT_EQ(asked->header("Access-Control-Allow-Origin"), origin);
  EXPECT_EQ(asked->header("Access-Control-Allow-Methods"), "POST");
  EXPECT_EQ(asked->header("Access-Control-Allow-Headers"), "Authorization, Content-Type, DPoP");
  EXPECT_TRUE(asked->all("Access-Control-Allow-Credentials").empty());

  // The call itself, with a code that is none: refused, and the page may read why.
  const auto refused =
      send(serving->port(), http::verb::post, "/oauth2/token", {{"Content-Type", "application/x-www-form-urlencoded"}, {"Origin", origin}},
           form({{"grant_type", "authorization_code"}, {"client_id", client_id}, {"code", "none"}, {"redirect_uri", kRedirect}, {"code_verifier", kVerifier}}));
  ASSERT_TRUE(refused);
  EXPECT_EQ(refused->status, 400u) << refused->body;
  EXPECT_EQ(refused->header("Access-Control-Allow-Origin"), origin);
  EXPECT_TRUE(refused->all("Access-Control-Allow-Credentials").empty());

  const auto metadata = send(serving->port(), http::verb::get, "/.well-known/openid-configuration", {{"Origin", origin}});
  ASSERT_TRUE(metadata);
  EXPECT_EQ(metadata->status, 200u) << metadata->body;
  EXPECT_EQ(metadata->header("Access-Control-Allow-Origin"), origin);

  const std::string elsewhere = "https://elsewhere.example.test";
  const auto other = send(serving->port(), http::verb::options, "/oauth2/token", {{"Origin", elsewhere}, {"Access-Control-Request-Method", "POST"}});
  ASSERT_TRUE(other);
  EXPECT_EQ(other->status, 403u) << other->body;
  EXPECT_TRUE(other->all("Access-Control-Allow-Origin").empty());
  const auto unread = send(serving->port(), http::verb::get, "/.well-known/openid-configuration", {{"Origin", elsewhere}});
  ASSERT_TRUE(unread);
  EXPECT_EQ(unread->status, 200u) << "answered as ever: it is the browser that keeps the answer from the page";
  EXPECT_TRUE(unread->all("Access-Control-Allow-Origin").empty());

  // The API is not cross-origin: no page of another origin calls it.
  const auto api = send(serving->port(), http::verb::options, "/api/v1/me", {{"Origin", origin}, {"Access-Control-Request-Method", "GET"}});
  ASSERT_TRUE(api);
  EXPECT_EQ(api->status, 405u) << api->body;
  EXPECT_TRUE(api->all("Access-Control-Allow-Origin").empty());
}
