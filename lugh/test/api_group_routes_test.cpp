//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/api/group_routes.h"
#include "lugh/directory/records.h"
#include "lugh/test/fixtures/api_rig.h"

using lugh::http::field;
using lugh::http::verb;

namespace {

class GroupRoutesTest : public ::testing::Test {
 protected:
  ApiRig rig;
};

}  // namespace

TEST(GroupRoutes, CreateUpdateRemove) {
  ApiRig rig;
  const auto made = rig.post("/api/v1/groups", R"({"name":"Staff","description":"Everyone"})");
  ASSERT_EQ(made.status, 201u) << made.response->body();
  const auto id = std::string(made.body.at("id").as_string());
  EXPECT_EQ(made.body.at("name"), "staff");
  EXPECT_EQ(made.header(field::location), "/api/v1/groups/" + id);

  EXPECT_EQ(rig.post("/api/v1/groups", R"({"name":"STAFF"})").error(), "duplicate");
  EXPECT_EQ(rig.post("/api/v1/groups", R"({"description":"x"})").status, 400u);
  EXPECT_EQ(rig.get("/api/v1/groups?name=staff").body.at("groups").as_array().size(), 1u);

  const auto first = made.header(field::etag);
  ASSERT_FALSE(first.empty());
  const auto renamed = rig.request(verb::patch, "/api/v1/groups/" + id, R"({"name":"people"})", {{field::if_match, first}});
  ASSERT_EQ(renamed.status, 200u);
  EXPECT_EQ(renamed.body.at("name"), "people");
  const auto second = renamed.header(field::etag);
  EXPECT_NE(second, first);
  EXPECT_EQ(rig.request(verb::patch, "/api/v1/groups/" + id, R"({"name":"x"})").status, 428u);

  EXPECT_EQ(rig.request(verb::delete_, "/api/v1/groups/" + id, "", {{field::if_match, first}}).status, 412u);
  EXPECT_EQ(rig.request(verb::delete_, "/api/v1/groups/" + id, "", {{field::if_match, second}}).status, 204u);
  EXPECT_EQ(rig.get("/api/v1/groups/" + id).status, 404u);
}

TEST(GroupRoutes, Members) {
  ApiRig rig;
  const auto alice = rig.made_user("alice");
  const auto group = std::string(rig.post("/api/v1/groups", R"({"name":"staff"})").body.at("id").as_string());
  const auto member = "/api/v1/groups/" + group + "/members/" + alice;

  EXPECT_EQ(rig.request(verb::put, member).status, 204u);
  EXPECT_EQ(rig.request(verb::put, member).status, 204u);
  const auto members = rig.get("/api/v1/groups/" + group + "/members").body.at("members").as_array();
  ASSERT_EQ(members.size(), 1u);
  EXPECT_EQ(members[0].at("name"), "alice");

  EXPECT_EQ(rig.request(verb::put, "/api/v1/groups/" + group + "/members/nobody").status, 404u);
  EXPECT_EQ(rig.request(verb::delete_, member).status, 204u);
  EXPECT_EQ(rig.request(verb::delete_, member).status, 404u);
  EXPECT_EQ(rig.get("/api/v1/groups/nothing/members").status, 404u);
}

// GET /api/v1/groups lists every group; GET /api/v1/groups/{id} reads one, with its version as
// the ETag.
TEST(GroupRoutes, ListAndRead) {
  ApiRig rig;
  const auto made = rig.post("/api/v1/groups", R"({"name":"staff","description":"Everyone"})");
  const auto staff = std::string(made.body.at("id").as_string());
  rig.post("/api/v1/groups", R"({"name":"ops"})");
  const auto all = rig.get("/api/v1/groups");
  ASSERT_EQ(all.status, 200u);
  EXPECT_EQ(all.body.at("groups").as_array().size(), 2u);

  const auto one = rig.get("/api/v1/groups/" + staff);
  ASSERT_EQ(one.status, 200u);
  EXPECT_EQ(one.body.at("name"), "staff");
  EXPECT_EQ(one.body.at("description"), "Everyone");
  EXPECT_FALSE(one.header(field::etag).empty());
  EXPECT_EQ(one.header(field::etag), made.header(field::etag));
  EXPECT_EQ(rig.get("/api/v1/groups/nobody").status, 404u);
}

// A directory that cannot answer is a server's failure (5xx) at each read and write a group route
// makes, never a group that is not there.
TEST_F(GroupRoutesTest, WhenTheDirectoryCannotAnswer) {
  const auto made = rig.post("/api/v1/groups", R"({"name":"staff"})");
  ASSERT_EQ(made.status, 201u);
  const auto id = std::string(made.body.at("id").as_string());
  const auto alice = rig.made_user("alice");
  ASSERT_EQ(rig.request(verb::put, "/api/v1/groups/" + id + "/members/" + alice).status, 204u);

  rig.shared.spoil();
  EXPECT_GE(rig.get("/api/v1/groups").status, 500u);
  EXPECT_GE(rig.get("/api/v1/groups?name=staff").status, 500u);
  EXPECT_GE(rig.get("/api/v1/groups/" + id).status, 500u);
  EXPECT_GE(rig.get("/api/v1/groups/" + id + "/members").status, 500u);
  rig.shared.mend();

  rig.shared.space.fail_next_commit = lugh::Fault::failed;
  EXPECT_GE(rig.request(verb::patch, "/api/v1/groups/" + id, R"({"description":"x"})", {{field::if_match, "*"}}).status, 500u);
  rig.shared.space.fail_next_commit = lugh::Fault::failed;
  EXPECT_GE(rig.request(verb::delete_, "/api/v1/groups/" + id, "", {{field::if_match, "*"}}).status, 500u);
  EXPECT_EQ(rig.get("/api/v1/groups/" + id).body.at("description"), "");
  EXPECT_EQ(rig.get("/api/v1/groups/" + id + "/members").status, 200u);
}

// What the group routes refuse before anything changes: a body that is not theirs, and an
// If-Match that is not a version.
TEST_F(GroupRoutesTest, MoreThatTheRoutesRefuse) {
  const auto made = rig.post("/api/v1/groups", R"({"name":"staff"})");
  ASSERT_EQ(made.status, 201u);
  const auto id = std::string(made.body.at("id").as_string());
  EXPECT_EQ(rig.post("/api/v1/groups", "[]").status, 400u);
  EXPECT_EQ(rig.post("/api/v1/groups", R"({"name":7})").status, 400u);
  EXPECT_EQ(rig.post("/api/v1/groups", R"({"name":"ops","description":7})").status, 400u);
  EXPECT_EQ(rig.request(verb::patch, "/api/v1/groups/" + id, "[]", {{field::if_match, "*"}}).status, 400u);
  EXPECT_EQ(rig.request(verb::patch, "/api/v1/groups/" + id, R"({"description":7})", {{field::if_match, "*"}}).status, 400u);
  EXPECT_EQ(rig.request(verb::patch, "/api/v1/groups/" + id, R"({"name":7})", {{field::if_match, "*"}}).status, 400u);
  // RFC 9110 section 13.1.1: If-Match compares strongly, so a weak tag never matches.
  EXPECT_EQ(rig.request(verb::delete_, "/api/v1/groups/" + id, "", {{field::if_match, "W/" + made.header(field::etag)}}).status, 412u);
  EXPECT_EQ(rig.request(verb::put, "/api/v1/groups/" + id + "/members/" + rig.made_user("bob"), "[]").status, 400u);
}
