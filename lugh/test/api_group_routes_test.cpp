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
  const auto renamed = rig.held(verb::patch, "/api/v1/groups/" + id, R"({"name":"people"})", {first});
  ASSERT_EQ(renamed.status, 200u);
  EXPECT_EQ(renamed.body.at("name"), "people");
  const auto second = renamed.header(field::etag);
  EXPECT_NE(second, first);
  EXPECT_EQ(rig.held(verb::patch, "/api/v1/groups/" + id, R"({"name":"x"})", {first}).error(), "lugh.not_held");
  const auto third = rig.request(verb::patch, "/api/v1/groups/" + id, R"({"description":"no guard"})");
  EXPECT_EQ(third.status, 200u);

  EXPECT_EQ(rig.held(verb::delete_, "/api/v1/groups/" + id, "", {second}).status, 412u);
  EXPECT_EQ(rig.held(verb::delete_, "/api/v1/groups/" + id, "", {third.header(field::etag)}).status, 204u);
  EXPECT_EQ(rig.get("/api/v1/groups/" + id).status, 404u);
}

TEST_F(GroupRoutesTest, MarksSayWhetherTheNameIsTheirs) {
  const auto made = rig.post("/api/v1/groups", R"({"name":"staff"})");
  ASSERT_EQ(made.status, 201u) << made.response->body();
  EXPECT_EQ(made.body.at("marks"), (boost::json::array{"name_unconfirmed"}));
  const auto id = std::string(made.body.at("id").as_string());

  rig.shared.edit_group(id, [](auto& group, auto stamp) { group.name.hold(group.name.wanted(), stamp); });
  EXPECT_EQ(rig.get("/api/v1/groups/" + id).body.at("marks"), boost::json::array{});

  const auto wheel = std::string(rig.post("/api/v1/groups", R"({"name":"wheel"})").body.at("id").as_string());
  rig.shared.edit_group(wheel, [](auto& group, auto stamp) { group.name.lose(stamp); });
  const auto lost = rig.get("/api/v1/groups/" + wheel);
  EXPECT_EQ(lost.body.at("marks"), (boost::json::array{"name_lost"}));
  EXPECT_EQ(std::string(lost.body.at("name").as_string()), "wheel~" + wheel.substr(0, 12));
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

// Made here and owed to the other nodes: 202, saying so, and never a failure to be tried again.
TEST(GroupRoutes, AChangeMostNodesAreNotSeenToHoldIsAccepted) {
  ApiRig rig;
  const auto alice = rig.made_user("alice");
  const auto group = "/api/v1/groups/" + std::string(rig.post("/api/v1/groups", R"({"name":"staff"})").body.at("id").as_string());
  const auto any = std::string("*");

  rig.shared.space.majority = false;
  const auto added = rig.request(verb::put, group + "/members/" + alice);
  EXPECT_EQ(added.status, 202u);
  EXPECT_EQ(added.body.at("settled"), false);
  EXPECT_EQ(rig.request(verb::put, group + "/members/" + alice).status, 204u) << "nothing is left to change";
  const auto described = rig.request(verb::patch, group, R"({"description":"Everyone"})", {{field::if_match, any}});
  EXPECT_EQ(described.status, 202u);
  EXPECT_EQ(described.body.at("settled"), false);
  EXPECT_EQ(described.body.at("description"), "Everyone");
  EXPECT_FALSE(described.header(field::etag).empty());
  const auto made = rig.post("/api/v1/groups", R"({"name":"cut-off"})");
  ASSERT_EQ(made.status, 202u) << made.response->body();
  EXPECT_EQ(made.body.at("settled"), false);
  EXPECT_EQ(rig.get(made.header(field::location)).status, 200u);
  EXPECT_EQ(rig.post("/api/v1/groups", R"({"name":"cut-off"})").status, 409u) << "known here to be taken";
  EXPECT_EQ(rig.request(verb::delete_, group + "/members/" + alice).status, 202u);
  EXPECT_EQ(rig.request(verb::delete_, group, "", {{field::if_match, any}}).status, 202u);
  EXPECT_EQ(rig.get(group).status, 404u) << "gone from this node at once";

  rig.shared.space.majority = true;
  const auto settled = rig.post("/api/v1/groups", R"({"name":"others"})");
  EXPECT_EQ(settled.status, 201u);
  EXPECT_FALSE(settled.body.as_object().contains("settled"));
}

// The others were heard when it was asked for, and lost before they held it.
TEST(GroupRoutes, AGroupMadeAsTheOthersAreLostIsAccepted) {
  ApiRig rig;
  rig.shared.space.before_commit = [&] { rig.shared.space.majority = false; };
  const auto made = rig.post("/api/v1/groups", R"({"name":"staff"})");
  ASSERT_EQ(made.status, 202u) << made.response->body();
  EXPECT_EQ(made.body.at("settled"), false);
  const auto location = made.header(field::location);
  EXPECT_EQ(location, "/api/v1/groups/" + std::string(made.body.at("id").as_string()));
  EXPECT_EQ(rig.get(location).status, 200u);
}

// As for a person; and one Change-Id used for a person and a group makes both.
TEST(GroupRoutes, ACreationSentAgainIsTheSameGroup) {
  ApiRig rig;
  const std::string one = "AAECAwQFBgcICQoLDA0ODw";
  ASSERT_EQ(rig.post_once("/api/v1/users", R"({"name":"al ice"})", {one}).status, 400u) << "refused, so nothing was made under it";
  ASSERT_EQ(rig.post_once("/api/v1/users", R"({"name":"alice","email":"alice@example.com"})", {one}).status, 201u);
  const auto made = rig.post_once("/api/v1/groups", R"({"name":"staff"})", {one});
  ASSERT_EQ(made.status, 201u) << made.response->body();
  const auto again = rig.post_once("/api/v1/groups", R"({"name":"staff"})", {one});
  ASSERT_EQ(again.status, 201u) << again.response->body();
  EXPECT_EQ(again.body, made.body);
  EXPECT_EQ(again.header(field::location), made.header(field::location));
  EXPECT_EQ(rig.post_once("/api/v1/groups", R"({"name":"others"})", {one}).error(), "refused");
  EXPECT_EQ(rig.post_once("/api/v1/groups", R"({"name":"others"})", {"short"}).error(), "invalid");
  EXPECT_EQ(rig.get("/api/v1/groups").body.at("groups").as_array().size(), 1u);
  ASSERT_EQ(rig.request(verb::delete_, made.header(field::location), "", {{field::if_match, "*"}}).status, 204u);
  EXPECT_EQ(rig.post_once("/api/v1/groups", R"({"name":"staff"})", {one}).error(), "refused");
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
  // Compared strongly, as RFC 9110 section 13.1.1 has If-Match, so a weak tag is never what is held.
  EXPECT_EQ(rig.held(verb::delete_, "/api/v1/groups/" + id, "", {"W/" + made.header(field::etag)}).status, 412u);
  EXPECT_EQ(rig.request(verb::put, "/api/v1/groups/" + id + "/members/" + rig.made_user("bob"), "[]").status, 400u);
}
