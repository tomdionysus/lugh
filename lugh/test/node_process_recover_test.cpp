//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/test/fixtures/node_browser.h"

// `lugh-node recover <name>`, the way back from the host when no administrator can sign in. The
// service must be stopped; then the only administrator, whose password and passkey are in other
// hands, is put out by every way in and enrols anew from a link shown once on standard error.

using namespace node_process;
namespace http = boost::beast::http;

namespace {

constexpr const char* kNewPassword = "a password nobody else has seen";

// With the master key, as the service has it.
Ran run_with_key(const Workspace& workspace, const Initialised& node, const std::vector<std::string>& args) {
  dannan::test::ChildOptions options;
  options.environment = environment(node.credentials);
  return run(workspace, args, options);
}

Ran recover(const Workspace& workspace, const Initialised& node, std::vector<std::string> words, std::vector<std::string> extra = {}) {
  std::vector<std::string> args{"recover"};
  args.insert(args.end(), words.begin(), words.end());
  args.insert(args.end(), {"--cluster-state", node.state.string()});
  args.insert(args.end(), extra.begin(), extra.end());
  return run_with_key(workspace, node, args);
}

// The token of the link it showed, or nothing.
std::string link_token(const std::string& err) { return between(err, "/signin/enrol/", "\n"); }

// Where a password leads: the next page's address, or nothing when it is refused.
std::string after_password(std::uint16_t port, const std::string& password) {
  RootBrowser browser(port);
  const auto page = browser.browser(http::verb::get, "/signin");
  if (!page) return "no answer";
  const auto answer = browser.browser(http::verb::post, "/signin",
                                      form({{"csrf", between(page->body, "name=\"csrf\" value=\"", "\"")}, {"login", "root"}, {"password", password}}));
  return answer ? answer->header("Location") : "no answer";
}

}  // namespace

TEST(NodeProcessRecover, TheOnlyAdministratorIsTakenBack) {
  Workspace workspace;
  const Initialised node(workspace);
  ASSERT_EQ(node.made.status, 0) << node.made.err;
  const auto password = root_password(node.made.err);
  const auto issuer = issuer_arguments(workspace);

  std::string session;
  {
    Serving serving(workspace, node.state, node.credentials, std::nullopt, issuer);
    ASSERT_TRUE(serving.up()) << serving.log();
    RootBrowser taken(serving.port());
    taken.sign_in_and_enrol_passkey(password);
    ASSERT_FALSE(HasFatalFailure());
    ASSERT_EQ(after_password(serving.port(), password), "/signin/factor");
    session = taken.jar.header();

    const auto running = recover(workspace, node, {"root"}, issuer);
    EXPECT_NE(running.status, 0);
    EXPECT_NE(running.err.find("Stop the service first"), std::string::npos) << running.err;
    EXPECT_EQ(link_token(running.err), "");
    EXPECT_EQ(after_password(serving.port(), password), "/signin/factor") << "and it changed nothing";
    serving.stop();
  }

  const auto recovered = recover(workspace, node, {"root"}, issuer);
  ASSERT_EQ(recovered.status, 0) << recovered.err;
  EXPECT_TRUE(recovered.out.empty());
  const auto token = link_token(recovered.err);
  ASSERT_FALSE(token.empty()) << recovered.err;
  EXPECT_NE(recovered.err.find(std::string(RootBrowser::kTestIssuer) + "/signin/enrol/" + token), std::string::npos) << "the whole address, to be opened";
  EXPECT_EQ(recovered.err.find("may administer"), std::string::npos) << "root still does: " << recovered.err;
  EXPECT_FALSE(on_disk(node.state, token));

  Serving serving(workspace, node.state, node.credentials, std::nullopt, issuer);
  ASSERT_TRUE(serving.up()) << serving.log();
  EXPECT_EQ(after_password(serving.port(), password), "") << "the old password opens nothing";
  const auto old_session = send(serving.port(), http::verb::get, "/api/v1/me", {{"Cookie", session}});
  ASSERT_TRUE(old_session);
  EXPECT_EQ(old_session->status, 401u) << old_session->body;

  RootBrowser root(serving.port());
  const auto set = root.browser(http::verb::get, "/signin/enrol/" + token);
  ASSERT_TRUE(set);
  ASSERT_EQ(set->status, 200u) << set->body;
  const auto chosen =
      root.browser(http::verb::post, "/signin/enrol/" + token,
                   form({{"csrf", between(set->body, "name=\"csrf\" value=\"", "\"")}, {"password", kNewPassword}, {"password_again", kNewPassword}}));
  ASSERT_TRUE(chosen);
  ASSERT_EQ(chosen->header("Location"), "/signin/enrol/totp") << chosen->body;
  root.enrol_passkey();
  ASSERT_FALSE(HasFatalFailure());

  // An administrator again, who changes something and reads in the log what was done.
  const auto made = root.api(http::verb::post, "/api/v1/groups", R"({"name":"after"})");
  ASSERT_TRUE(made);
  EXPECT_EQ(made->status, 201u) << made->body;
  const auto log = root.browser(http::verb::get, "/api/v1/audit?limit=1000");
  ASSERT_TRUE(log);
  EXPECT_EQ(log->status, 200u) << log->body;
  EXPECT_NE(log->body.find("user.recover"), std::string::npos) << log->body;
  EXPECT_EQ(serving.stop().find(token), std::string::npos) << "the link is never logged";
}

TEST(NodeProcessRecover, WhatItRefuses) {
  Workspace workspace;
  const Initialised node(workspace);
  ASSERT_EQ(node.made.status, 0) << node.made.err;

  const auto nobody = recover(workspace, node, {"nobody"});
  EXPECT_NE(nobody.status, 0);
  EXPECT_NE(nobody.err.find("nobody by that name"), std::string::npos) << nobody.err;

  for (const auto& words : std::vector<std::vector<std::string>>{{}, {"root", "alice"}}) {
    const auto ran = recover(workspace, node, words);
    EXPECT_NE(ran.status, 0);
    EXPECT_NE(ran.err.find("recover <name>"), std::string::npos) << ran.err;
  }

  const auto nowhere = run_with_key(workspace, node, {"recover", "root", "--cluster-state", workspace.path("absent").string()});
  EXPECT_NE(nowhere.status, 0);
  EXPECT_FALSE(std::filesystem::exists(workspace.path("absent"))) << "nothing is made";
}
