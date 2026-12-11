//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>

#include "lugh/test/fixtures/api_rig.h"

using lugh::http::Caller;
using lugh::http::verb;

namespace {

// A caller who holds one writing scope may not use it to reach a scope they do not hold.
class PrivilegeTest : public ::testing::Test {
 protected:
  void SetUp() override {
    root = rig.enrolled("root");
    mallory = rig.enrolled("mallory");
    administrators = group("administrators", lugh::api::all_scopes());
    auditors = group("auditors", {lugh::api::kAuditRead});
    ASSERT_TRUE(wait_for<lugh::Outcome<>>([&](lugh::Executor executor, auto done) {
                  rig.directory->add_member(rig.admin, administrators, root.id, kTestDeadline, executor, done);
                }).ok());
    rig.callers->add("directory", Caller{Caller::Kind::user, mallory.id, {lugh::api::kDirectoryRead, lugh::api::kDirectoryWrite}, "urn:lugh:acr:phr"});
    rig.callers->add("support", Caller{Caller::Kind::user, mallory.id, {lugh::api::kDirectoryRead, lugh::api::kCredentialsWrite}, "urn:lugh:acr:phr"});
  }

  std::string group(const std::string& name, std::vector<std::string> scopes) {
    const auto made = wait_for<lugh::Outcome<lugh::directory::Group>>(
        [&](lugh::Executor executor, auto done) { rig.directory->create_group(rig.admin, name, "", kTestDeadline, executor, done); });
    EXPECT_TRUE(made.ok()) << made.message;
    EXPECT_TRUE(wait_for<lugh::Outcome<lugh::scopes::Granted>>([&](lugh::Executor executor, auto done) {
                  rig.grants->group_set(rig.admin, made.value.id, scopes, std::nullopt, kTestDeadline, executor, done);
                }).ok());
    return made.value.id;
  }

  std::vector<std::string> effective(const std::string& user_id) {
    return read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) { rig.grants->effective(user_id, kTestDeadline, executor, done); });
  }

  // As the caller called `who`, whatever version is there.
  ApiRig::Answer as(const std::string& who, verb method, const std::string& target, const std::string& body = "") {
    return rig.request(method, target, body, {{lugh::http::field::if_match, "*"}}, "Bearer " + who);
  }

  lugh::directory::User user(const std::string& id) {
    const auto found =
        read_value<std::optional<lugh::directory::User>>([&](lugh::Executor executor, auto done) { rig.directory->user(id, kTestDeadline, executor, done); });
    EXPECT_TRUE(found) << "the account is gone";
    return found.value_or(lugh::directory::User{});
  }

  // A web application of the administrator's that may ask for `scopes`.
  std::string client(const std::string& scopes) {
    const auto made = rig.post("/api/v1/apps", R"({"name":"hub","kind":"web","client_authentication":"client_secret_basic","audiences":["lugh"],
                                                   "grant_types":["authorization_code"],"redirect_uris":["https://hub.example.com/cb"],"scopes":)" +
                                                   scopes + "}");
    EXPECT_EQ(made.status, 201u) << made.body;
    return std::string(made.body.at("client_id").as_string());
  }

  ApiRig rig;
  lugh::directory::User root, mallory;
  std::string administrators, auditors;
};

}  // namespace

TEST_F(PrivilegeTest, DirectoryWriteDoesNotJoinAGroupThatGrantsMore) {
  ASSERT_TRUE(effective(mallory.id).empty());
  for (const auto& id : {administrators, auditors}) {
    EXPECT_EQ(rig.request(verb::put, "/api/v1/groups/" + id + "/members/" + mallory.id, "", {}, "Bearer directory").status, 403u);
  }
  EXPECT_TRUE(effective(mallory.id).empty()) << "they now hold " << effective(mallory.id).size() << " scopes";
}

TEST_F(PrivilegeTest, CredentialsWriteDoesNotTakeOverAnAdministrator) {
  const auto base = "/api/v1/users/" + root.id;
  EXPECT_EQ(rig.request(verb::post, base + "/factors/reset", "", {}, "Bearer support").status, 403u);
  const auto link = rig.request(verb::post, base + "/enrolment", "", {}, "Bearer support");
  EXPECT_NE(link.status, 201u);
  if (link.status != 201u) return;

  auto token = lugh::text_secret(std::string(link.body.at("token").as_string()));
  const auto redeemed = wait_for<lugh::authn::Step>([&](lugh::Executor executor, auto done) {
    rig.authenticator->redeem(std::move(token), lugh::text_secret("a password of mallory's"), "192.0.2.66", kTestDeadline, executor, done);
  });
  EXPECT_NE(redeemed.kind, lugh::authn::Step::Kind::next) << "the administrator's password is now the caller's, who goes on to enrol a factor";
}

TEST_F(PrivilegeTest, CredentialsWriteDoesNotMakeAnAdministratorsAppPassword) {
  const auto made =
      rig.request(verb::post, "/api/v1/users/" + root.id + "/app-passwords", R"({"name":"x","scopes":["lugh:directory.write"]})", {}, "Bearer support");
  EXPECT_EQ(made.status, 403u) << "an app password of the administrator's, with a scope the caller lacks, was shown to them";
}

TEST_F(PrivilegeTest, AppsWriteDoesNotRegisterAClientThatHoldsMore) {
  rig.callers->add("apps", Caller{Caller::Kind::user, mallory.id, {lugh::api::kDirectoryRead, lugh::api::kAppsWrite}, "urn:lugh:acr:phr"});
  const auto made = rig.request(verb::post, "/api/v1/apps", R"({"name":"hub","kind":"service","client_authentication":"client_secret_basic",
                                                                "grant_types":["client_credentials"],"client_scopes":["lugh:policies.write"]})",
                                {}, "Bearer apps");
  EXPECT_EQ(made.status, 403u) << "a client holding a scope the caller lacks, and its secret, were given to them";
}

// Their address is where a new password's link would go, and disabling them locks them out.
TEST_F(PrivilegeTest, DirectoryWriteDoesNotChangeAnAdministrator) {
  const auto target = "/api/v1/users/" + root.id;
  EXPECT_EQ(as("directory", verb::patch, target, R"({"email":"mallory@example.com"})").status, 403u);
  EXPECT_EQ(as("directory", verb::patch, target, R"({"disabled":true})").status, 403u);
  EXPECT_EQ(as("directory", verb::delete_, target).status, 403u);
  EXPECT_EQ(user(root.id).email, "root@example.com");
  EXPECT_FALSE(user(root.id).disabled);
}

// What a disabled person would hold once enabled counts, or enabling one would be a way round.
TEST_F(PrivilegeTest, ADisabledAdministratorIsStillOne) {
  rig.enrolled("second");
  const auto second = *read_value<std::optional<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { rig.directory->user_by_name("second", kTestDeadline, executor, done); });
  ASSERT_EQ(as("administrator", verb::put, "/api/v1/groups/" + administrators + "/members/" + second.id).status, 204u);
  ASSERT_EQ(as("administrator", verb::patch, "/api/v1/users/" + second.id, R"({"disabled":true})").status, 200u);
  EXPECT_EQ(as("directory", verb::patch, "/api/v1/users/" + second.id, R"({"disabled":false})").status, 403u);
  EXPECT_EQ(as("support", verb::post, "/api/v1/users/" + second.id + "/factors/reset").status, 403u);
  EXPECT_TRUE(user(second.id).disabled);
}

TEST_F(PrivilegeTest, DirectoryWriteDoesNotChangeAGroupThatGrantsMore) {
  const auto target = "/api/v1/groups/" + administrators;
  EXPECT_EQ(as("directory", verb::patch, target, R"({"name":"others"})").status, 403u);
  EXPECT_EQ(as("directory", verb::delete_, target + "/members/" + root.id).status, 403u);
  EXPECT_EQ(as("directory", verb::delete_, target).status, 403u);
  EXPECT_EQ(effective(root.id), lugh::scopes::united(lugh::api::all_scopes()));
}

// The rule is about what the caller lacks and nothing else.
TEST_F(PrivilegeTest, WhatTheCallerHoldsThemselvesTheyMayStillGive) {
  const auto bob = rig.enrolled("bob");
  const auto staff = group("staff", {});
  const auto editors = group("editors", {lugh::api::kDirectoryRead, lugh::api::kDirectoryWrite});
  for (const auto& id : {staff, editors}) {
    EXPECT_EQ(as("directory", verb::put, "/api/v1/groups/" + id + "/members/" + bob.id).status, 204u);
  }
  EXPECT_EQ(as("directory", verb::patch, "/api/v1/users/" + bob.id, R"({"display_name":"Bob"})").status, 200u);
  EXPECT_EQ(as("directory", verb::patch, "/api/v1/groups/" + editors, R"({"description":"Editors"})").status, 200u);
  EXPECT_EQ(as("directory", verb::delete_, "/api/v1/groups/" + editors + "/members/" + bob.id).status, 204u);
  EXPECT_EQ(as("support", verb::post, "/api/v1/users/" + bob.id + "/factors/reset").status, 204u);
  EXPECT_EQ(as("support", verb::post, "/api/v1/users/" + bob.id + "/enrolment").status, 201u);
  EXPECT_EQ(as("directory", verb::delete_, "/api/v1/users/" + bob.id).status, 204u);
}

TEST_F(PrivilegeTest, CredentialsWriteDoesNotTakeAwayAnAdministratorsCredentials) {
  const auto factors = rig.get("/api/v1/users/" + root.id + "/factors");
  ASSERT_EQ(factors.status, 200u);
  const auto factor = std::string(factors.body.at("factors").as_array().at(0).at("id").as_string());
  EXPECT_EQ(as("support", verb::delete_, "/api/v1/users/" + root.id + "/factors/" + factor).status, 403u);
  const auto made = rig.post("/api/v1/users/" + root.id + "/app-passwords", R"({"name":"mail"})");
  ASSERT_EQ(made.status, 201u) << made.body;
  const auto id = std::string(made.body.at("id").as_string());
  EXPECT_EQ(as("support", verb::delete_, "/api/v1/users/" + root.id + "/app-passwords/" + id).status, 403u);
}

// Every route of a client: a new redirect address or a new secret is the client, with all it may ask for.
TEST_F(PrivilegeTest, AppsWriteDoesNotChangeAClientThatHoldsMore) {
  rig.callers->add("apps", Caller{Caller::Kind::user, mallory.id, {lugh::api::kDirectoryRead, lugh::api::kAppsWrite}, "urn:lugh:acr:phr"});
  const auto target = "/api/v1/apps/" + client(R"(["openid","lugh:policies.write"])");
  EXPECT_EQ(as("apps", verb::patch, target, R"({"redirect_uris":["https://mallory.example.com/cb"]})").status, 403u);
  EXPECT_EQ(as("apps", verb::patch, target, R"({"scopes":["openid"]})").status, 403u) << "what it held before the change counts too";
  EXPECT_EQ(as("apps", verb::post, target + "/secret", "{}").status, 403u);
  EXPECT_EQ(as("apps", verb::put, target + "/access/" + administrators).status, 403u);
  EXPECT_EQ(as("apps", verb::delete_, target + "/access/" + administrators).status, 403u);
  EXPECT_EQ(as("apps", verb::put, target + "/roles/" + administrators, R"({"roles":["admin"]})").status, 403u);
  EXPECT_EQ(as("apps", verb::delete_, target).status, 403u);
  EXPECT_EQ(rig.get(target).body.at("redirect_uris"), (boost::json::array{"https://hub.example.com/cb"}));

  const auto plain = "/api/v1/apps/" + client(R"(["openid"])");
  EXPECT_EQ(as("apps", verb::patch, plain, R"({"scopes":["openid","lugh:policies.write"]})").status, 403u);
  EXPECT_EQ(as("apps", verb::patch, plain, R"({"name":"Hub"})").status, 200u);
}

// The log says who tried what and which scope was missing; the answer does not say what the target holds.
TEST_F(PrivilegeTest, ARefusalIsAuditedAndNamesNoScopeToTheCaller) {
  const auto refused = as("directory", verb::put, "/api/v1/groups/" + auditors + "/members/" + mallory.id);
  ASSERT_EQ(refused.status, 403u);
  EXPECT_EQ(boost::json::serialize(refused.body).find(lugh::api::kAuditRead), std::string::npos) << refused.body;
  const auto entry = audit_entries(rig.audit, 1, 100000).back().event;
  EXPECT_EQ(entry.action, "privilege.refused");
  EXPECT_EQ(entry.actor, mallory.id);
  EXPECT_EQ(entry.subject, auditors);
  EXPECT_NE(entry.detail.find(lugh::api::kAuditRead), std::string::npos) << entry.detail;
}

// Nobody left who may grant a scope is a directory nobody can mend.
TEST_F(PrivilegeTest, TheLastAdministratorStays) {
  const auto person = "/api/v1/users/" + root.id;
  const auto grants = "/api/v1/groups/" + administrators;
  const auto refused = [&](const ApiRig::Answer& answer) {
    EXPECT_EQ(answer.status, 409u) << answer.body;
    EXPECT_EQ(effective(root.id), lugh::scopes::united(lugh::api::all_scopes()));
    EXPECT_FALSE(user(root.id).disabled);
    EXPECT_TRUE(user(root.id).enrolled);
  };
  refused(as("administrator", verb::patch, person, R"({"disabled":true})"));
  refused(as("administrator", verb::delete_, person));
  refused(as("administrator", verb::post, person + "/factors/reset"));
  refused(as("administrator", verb::delete_, grants + "/members/" + root.id));
  refused(as("administrator", verb::delete_, grants));
  refused(as("administrator", verb::put, grants + "/scopes", R"({"scopes":["lugh:directory.read"]})"));

  const auto second = rig.enrolled("second");
  ASSERT_EQ(as("administrator", verb::put, grants + "/members/" + second.id).status, 204u);
  EXPECT_EQ(as("administrator", verb::patch, person, R"({"disabled":true})").status, 200u) << "with another, the first may go";
}

// A password alone opens no window to enrol another factor, so an administrator's last one is the directory's.
TEST_F(PrivilegeTest, TheLastAdministratorKeepsTheirLastFactor) {
  ASSERT_TRUE(wait_for<lugh::Outcome<>>([&](lugh::Executor executor, auto done) {
                rig.policies->global_set(rig.admin, lugh::authn::Assurance::pwd, kTestDeadline, executor, done);
              }).ok());
  const auto totp = [&](const std::string& id) {
    const auto found = rig.get("/api/v1/users/" + id + "/factors");
    for (const auto& factor : found.body.at("factors").as_array()) {
      if (factor.at("kind") == "totp") return "/api/v1/users/" + id + "/factors/" + std::string(factor.at("id").as_string());
    }
    return std::string();
  };
  const auto second = rig.enrolled("second");
  const auto roots = totp(root.id), seconds = totp(second.id);
  ASSERT_FALSE(roots.empty());
  ASSERT_FALSE(seconds.empty());
  EXPECT_EQ(as("administrator", verb::delete_, roots).status, 409u);
  EXPECT_EQ(totp(root.id), roots);

  ASSERT_EQ(as("administrator", verb::put, "/api/v1/groups/" + administrators + "/members/" + second.id).status, 204u);
  EXPECT_EQ(as("administrator", verb::delete_, seconds).status, 204u) << "another administers";
  EXPECT_EQ(as("administrator", verb::delete_, roots).status, 409u) << "who has only a password cannot administer, so is not another";
}

// What counts is the token presented, not all that its person could have asked for.
TEST_F(PrivilegeTest, AnAdministratorsNarrowerTokenIsHeldToTheRule) {
  rig.callers->add("narrow", Caller{Caller::Kind::user, root.id, {lugh::api::kDirectoryRead, lugh::api::kDirectoryWrite}, "urn:lugh:acr:phr"});
  EXPECT_EQ(as("narrow", verb::put, "/api/v1/groups/" + administrators + "/members/" + mallory.id).status, 403u);
  EXPECT_EQ(as("narrow", verb::put, "/api/v1/groups/" + auditors + "/members/" + mallory.id).status, 403u);
  EXPECT_TRUE(effective(mallory.id).empty());
}

// What could not be read is not taken to hold nothing.
TEST_F(PrivilegeTest, GrantsThatCannotBeReadRefuse) {
  rig.store->fail_reads(lugh::scopes::Grants::kTable);
  EXPECT_GE(as("directory", verb::put, "/api/v1/groups/" + auditors + "/members/" + mallory.id).status, 500u);
  EXPECT_TRUE(effective(mallory.id).empty());
  rig.store->fail_reads(lugh::scopes::Grants::kTable);
  EXPECT_GE(as("support", verb::post, "/api/v1/users/" + root.id + "/factors/reset").status, 500u);
  EXPECT_TRUE(user(root.id).enrolled);
}

// Two administrators who each take the other away at once: the second is asked about what the first left.
TEST_F(PrivilegeTest, OneChangeIsCheckedAtATime) {
  using lugh::scopes::Reach;
  const auto second = rig.enrolled("second");
  ASSERT_EQ(as("administrator", verb::put, "/api/v1/groups/" + administrators + "/members/" + second.id).status, 204u);

  boost::asio::io_context io;
  std::optional<Reach::Answer> one, other;
  const auto leaving = [&](const std::string& id, std::optional<Reach::Answer>& answer) {
    Reach::Change change;
    change.groups = {administrators};
    change.takes = [this, id](const std::string& group_id, const std::string& user_id) { return group_id == administrators && user_id == id; };
    rig.reach->ask({rig.admin, lugh::api::all_scopes()}, std::move(change), kTestDeadline, io.get_executor(),
                   [&answer](Reach::Answer said) { answer = std::move(said); });
  };
  leaving(root.id, one);
  leaving(second.id, other);
  io.poll();
  ASSERT_TRUE(one);
  EXPECT_EQ(one->kind, Reach::Answer::Kind::allowed);
  EXPECT_FALSE(other) << "the first has not been written yet";

  ASSERT_TRUE(wait_for<lugh::Outcome<>>([&](lugh::Executor executor, auto done) {
                rig.directory->remove_member(rig.admin, administrators, root.id, kTestDeadline, executor, done);
              }).ok());
  one.reset();
  io.poll();
  ASSERT_TRUE(other);
  EXPECT_EQ(other->kind, Reach::Answer::Kind::undecided);
  EXPECT_EQ(other->why.fault, lugh::Fault::refused);
}
