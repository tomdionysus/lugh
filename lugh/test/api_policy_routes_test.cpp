//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/api/policy_routes.h"
#include "lugh/directory/records.h"
#include "lugh/test/fixtures/api_rig.h"

using lugh::http::verb;

TEST(PolicyRoutes, GlobalAndPerGroup) {
  ApiRig rig;
  EXPECT_EQ(rig.get("/api/v1/policies").body.at("global"), "urn:lugh:acr:mfa");

  const auto group = std::string(rig.post("/api/v1/groups", R"({"name":"admins"})").body.at("id").as_string());
  const auto set = rig.request(verb::put, "/api/v1/policies/groups/" + group, R"({"acr":"urn:lugh:acr:phr"})");
  ASSERT_EQ(set.status, 200u) << set.response->body();
  const auto groups = set.body.at("groups").as_array();
  ASSERT_EQ(groups.size(), 1u);
  EXPECT_EQ(groups[0].at("group").as_string(), group);
  EXPECT_EQ(groups[0].at("acr"), "urn:lugh:acr:phr");

  EXPECT_EQ(rig.request(verb::put, "/api/v1/policies/groups/" + group, R"({"acr":null})").body.at("groups").as_array().size(), 0u);
  EXPECT_EQ(rig.request(verb::put, "/api/v1/policies/global", R"({"acr":"urn:lugh:acr:pwd"})").body.at("global"), "urn:lugh:acr:pwd");
}

TEST(PolicyRoutes, OnlyTheThreeLevels) {
  ApiRig rig;
  EXPECT_EQ(rig.request(verb::put, "/api/v1/policies/global", R"({"acr":null})").status, 400u);
  EXPECT_EQ(rig.request(verb::put, "/api/v1/policies/global", R"({"acr":"mfa"})").status, 400u);
  EXPECT_EQ(rig.request(verb::put, "/api/v1/policies/global", R"({})").status, 400u);
  EXPECT_EQ(rig.request(verb::put, "/api/v1/policies/groups/nothing", R"({"acr":"urn:lugh:acr:mfa"})").status, 404u);
  EXPECT_EQ(read_value<lugh::authn::Assurance>([&](lugh::Executor executor, auto done) { rig.policies->global(kTestDeadline, executor, done); }),
            lugh::authn::Assurance::mfa);
}

// Where most of the other nodes are away a level is set all the same, and the answer says the change is owed to them.
TEST(PolicyRoutes, ALevelSetWithTheOtherNodesAwayIsAccepted) {
  ApiRig rig;
  const auto group = std::string(rig.post("/api/v1/groups", R"({"name":"admins"})").body.at("id").as_string());
  rig.shared.space.majority = false;
  const auto global = rig.request(verb::put, "/api/v1/policies/global", R"({"acr":"urn:lugh:acr:phr"})");
  EXPECT_EQ(global.status, 202u) << global.response->body();
  EXPECT_EQ(global.body.at("settled"), false);
  EXPECT_EQ(global.body.at("global"), "urn:lugh:acr:phr");
  const auto own = rig.request(verb::put, "/api/v1/policies/groups/" + group, R"({"acr":"urn:lugh:acr:phr"})");
  EXPECT_EQ(own.status, 202u) << own.response->body();
  EXPECT_EQ(own.body.at("settled"), false);
  EXPECT_EQ(own.body.at("groups").as_array().size(), 1u);
  EXPECT_FALSE(rig.get("/api/v1/policies").body.as_object().contains("settled"));

  rig.shared.space.majority = true;
  const auto settled = rig.request(verb::put, "/api/v1/policies/global", R"({"acr":"urn:lugh:acr:mfa"})");
  EXPECT_EQ(settled.status, 200u) << settled.response->body();
  EXPECT_FALSE(settled.body.as_object().contains("settled"));
}

// What the policy routes refuse, and a directory that cannot be read or written.
TEST(PolicyRouteFaults, RefusalsAndFailures) {
  ApiRig rig;
  const auto staff = rig.post("/api/v1/groups", R"({"name":"staff"})");
  ASSERT_EQ(staff.status, 201u);
  const auto id = std::string(staff.body.at("id").as_string());
  ASSERT_EQ(rig.request(lugh::http::verb::put, "/api/v1/policies/groups/" + id, R"({"acr":"urn:lugh:acr:phr"})").status, 200u);

  EXPECT_EQ(rig.request(lugh::http::verb::put, "/api/v1/policies/global", "[]").status, 400u);
  EXPECT_EQ(rig.request(lugh::http::verb::put, "/api/v1/policies/global", R"({"acr":7})").status, 400u);
  EXPECT_EQ(rig.request(lugh::http::verb::put, "/api/v1/policies/global", R"({"acr":null})").status, 400u) << "the global level is never none";
  EXPECT_EQ(rig.request(lugh::http::verb::put, "/api/v1/policies/groups/" + id, R"({"acr":"best"})").status, 400u);

  rig.shared.spoil();
  EXPECT_GE(rig.get("/api/v1/policies").status, 500u);
  rig.shared.mend();
  rig.shared.fail_commit_after(0);
  EXPECT_GE(rig.request(lugh::http::verb::put, "/api/v1/policies/global", R"({"acr":"urn:lugh:acr:phr"})").status, 500u);
  EXPECT_EQ(rig.get("/api/v1/policies").status, 200u);
}
