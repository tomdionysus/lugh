//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/api/user_routes.h"
#include "lugh/directory/records.h"
#include "lugh/test/fixtures/api_rig.h"

using lugh::http::field;
using lugh::http::verb;

namespace {

class UserRoutesTest : public ::testing::Test {
 protected:
  ApiRig rig;
};

}  // namespace

TEST_F(UserRoutesTest, NoCredentialNoAnswer) {
  const auto answer = rig.request(verb::get, "/api/v1/users", "", {}, "");
  EXPECT_EQ(answer.status, 401u);
  EXPECT_EQ(answer.error(), "unauthorized");
  EXPECT_EQ(answer.header(field::www_authenticate), "Bearer realm=\"lugh\"");
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", "", {}, "Bearer wrong").status, 401u);
}

TEST_F(UserRoutesTest, AReaderCannotWrite) {
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", "", {}, "Bearer reader").status, 200u);
  const auto refused = rig.request(verb::post, "/api/v1/users", R"({"name":"alice"})", {}, "Bearer reader");
  EXPECT_EQ(refused.status, 403u);
  EXPECT_EQ(refused.error(), "forbidden");
  EXPECT_TRUE(
      read_value<std::vector<lugh::directory::User>>([&](lugh::Executor executor, auto done) { rig.directory->users(kTestDeadline, executor, done); }).empty());
}

// What is not yet known to be theirs, and what turned out to be another's, by name (TODO/2026-12-26-cluster-model.md, "Unique values").
TEST_F(UserRoutesTest, MarksSayWhichValuesAreNotTheirs) {
  const auto made = rig.post("/api/v1/users", R"({"name":"alice","email":"alice@example.com"})");
  ASSERT_EQ(made.status, 201u) << made.response->body();
  EXPECT_EQ(made.body.at("marks"), (boost::json::array{"name_unconfirmed", "email_unconfirmed"}));
  const auto id = std::string(made.body.at("id").as_string());
  const auto path = "/api/v1/users/" + id;

  rig.shared.edit_user(id, [](auto& user, auto stamp) {
    user.name.hold(user.name.wanted(), stamp);
    user.email.hold(user.email.wanted(), stamp);
  });
  const auto settled = rig.get(path);
  EXPECT_EQ(settled.body.at("marks"), boost::json::array{});
  EXPECT_EQ(settled.header(field::etag), made.header(field::etag)) << "a client may still send the edit it was making";

  // A service needs no address, and says nothing of one.
  const auto service = rig.post("/api/v1/users", R"({"kind":"service","name":"backup"})");
  EXPECT_EQ(service.body.at("marks"), (boost::json::array{"name_unconfirmed"}));

  const auto bob = rig.post("/api/v1/users", R"({"name":"bob","email":"bob@example.com"})");
  const auto bobs = std::string(bob.body.at("id").as_string());
  rig.shared.edit_user(bobs, [](auto& user, auto stamp) {
    user.name.lose(stamp);
    user.email.lose(stamp);
  });
  const auto lost = rig.get("/api/v1/users/" + bobs);
  EXPECT_EQ(lost.body.at("marks"), (boost::json::array{"name_lost", "email_lost"}));
  EXPECT_EQ(std::string(lost.body.at("name").as_string()), "bob~" + bobs.substr(0, 12));
  EXPECT_EQ(lost.body.at("email"), "bob@example.com") << "an administrator sees which address to replace";
  EXPECT_EQ(lost.body.at("disabled"), true);
}

TEST_F(UserRoutesTest, CreateThenRead) {
  const auto made =
      rig.post("/api/v1/users", R"({"name":"Alice","email":"Alice@Example.com","display_name":"Alice Smith","given_name":"Alice","family_name":"Smith"})");
  ASSERT_EQ(made.status, 201u) << made.response->body();
  const auto id = std::string(made.body.at("id").as_string());
  EXPECT_EQ(made.header(field::location), "/api/v1/users/" + id);
  const auto tag = made.header(field::etag);
  EXPECT_FALSE(tag.empty());
  EXPECT_EQ(made.body.at("name"), "alice");
  EXPECT_EQ(made.body.at("email"), "alice@example.com");
  EXPECT_EQ(made.body.at("kind"), "person");
  EXPECT_EQ(made.body.at("enrolled"), false);
  EXPECT_EQ(made.body.at("given_name"), "Alice");
  EXPECT_EQ(made.body.at("family_name"), "Smith");
  EXPECT_FALSE(made.body.as_object().contains("posix_number"));
  EXPECT_EQ(made.body.at("created_at"), "2026-10-18T00:00:00Z");

  const auto read = rig.get("/api/v1/users/" + id);
  EXPECT_EQ(read.status, 200u);
  EXPECT_EQ(read.body.at("display_name"), "Alice Smith");

  const auto renamed = rig.held(verb::patch, "/api/v1/users/" + id, R"({"family_name":"Jones","given_name":""})", {tag});
  ASSERT_EQ(renamed.status, 200u) << renamed.response->body();
  EXPECT_EQ(renamed.body.at("family_name"), "Jones");
  EXPECT_EQ(renamed.body.at("given_name"), "");
  EXPECT_EQ(rig.request(verb::patch, "/api/v1/users/" + id, R"({"given_name":7})", {{field::if_match, "*"}}).status, 400u);
  EXPECT_EQ(read.header(field::etag), tag);
  EXPECT_EQ(read.header(field::cache_control), "no-store");

  // The audit log names the caller and where they called from.
  const auto entry = audit_entries(rig.audit, 1, 1).at(0);
  EXPECT_EQ(entry.event.actor, ApiRig::kAdministrator);
  EXPECT_EQ(entry.event.source, "192.0.2.50");
}

// Made here and owed to the other nodes: 202, saying so, and never a failure to be tried again.
TEST_F(UserRoutesTest, AChangeMostNodesAreNotSeenToHoldIsAccepted) {
  const auto alice = "/api/v1/users/" + rig.made_user("alice");
  const auto any = std::string("*");

  rig.shared.space.majority = false;
  const auto disabled = rig.request(verb::patch, alice, R"({"disabled":true})", {{field::if_match, any}});
  EXPECT_EQ(disabled.status, 202u);
  EXPECT_EQ(disabled.body.at("settled"), false);
  EXPECT_EQ(disabled.body.at("disabled"), true);
  EXPECT_FALSE(disabled.header(field::etag).empty());
  EXPECT_EQ(rig.request(verb::patch, alice, R"({"disabled":true})", {{field::if_match, any}}).status, 200u) << "nothing is left to change";

  // Two changes, of which the second finds nothing to do: what the first owes is still told.
  const auto both = rig.request(verb::patch, alice, R"({"display_name":"Alice Smith","disabled":true})", {{field::if_match, any}});
  EXPECT_EQ(both.status, 202u);
  EXPECT_EQ(both.body.at("settled"), false);
  EXPECT_EQ(both.body.at("display_name"), "Alice Smith");

  const auto made = rig.post("/api/v1/users", R"({"kind":"service","name":"backup"})");
  ASSERT_EQ(made.status, 202u) << made.response->body();
  EXPECT_EQ(made.body.at("settled"), false);
  EXPECT_EQ(rig.get(made.header(field::location)).status, 200u);
  EXPECT_EQ(rig.request(verb::patch, alice, R"({"name":"alicia"})", {{field::if_match, any}}).status, 202u);
  EXPECT_EQ(rig.post("/api/v1/users", R"({"kind":"service","name":"backup"})").status, 409u) << "known here to be taken";
  const auto removed = rig.request(verb::delete_, alice, "", {{field::if_match, any}});
  EXPECT_EQ(removed.status, 202u);
  EXPECT_EQ(removed.body.at("settled"), false);
  EXPECT_EQ(rig.get(alice).status, 404u) << "gone from this node at once";

  rig.shared.space.majority = true;
  const auto settled = rig.post("/api/v1/users", R"({"kind":"service","name":"bob"})");
  EXPECT_EQ(settled.status, 201u);
  EXPECT_FALSE(settled.body.as_object().contains("settled"));
}

// The others were heard when it was asked for, and lost before they held it.
TEST_F(UserRoutesTest, AUserMadeAsTheOthersAreLostIsAccepted) {
  rig.shared.space.before_commit = [&] { rig.shared.space.majority = false; };
  const auto made = rig.post("/api/v1/users", R"({"name":"alice","email":"alice@example.com"})");
  ASSERT_EQ(made.status, 202u) << made.response->body();
  EXPECT_EQ(made.body.at("settled"), false);
  const auto location = made.header(field::location);
  EXPECT_EQ(location, "/api/v1/users/" + std::string(made.body.at("id").as_string()));
  EXPECT_FALSE(made.header(field::etag).empty());
  EXPECT_EQ(rig.get(location).status, 200u);
}

// A creation sent again under its Change-Id (TODO/2026-12-26-cluster-model.md, "A retried creation"): the person there is, not a
// second one nor a refusal.
TEST_F(UserRoutesTest, ACreationSentAgainIsTheSamePerson) {
  const std::string target = "/api/v1/users";
  const std::string alice = R"({"name":"alice","email":"alice@example.com"})";
  const std::string one = "AAECAwQFBgcICQoLDA0ODw", two = "EBESExQVFhcYGRobHB0eHw";
  const auto made = rig.post_once(target, alice, {one});
  ASSERT_EQ(made.status, 201u) << made.response->body();
  const auto location = made.header(field::location);
  const auto again = rig.post_once(target, alice, {one});
  ASSERT_EQ(again.status, 201u) << again.response->body();
  EXPECT_EQ(again.body, made.body);
  EXPECT_EQ(again.header(field::location), location);
  EXPECT_EQ(again.header(field::etag), made.header(field::etag));

  // As they are now, whatever was edited since.
  ASSERT_EQ(rig.request(verb::patch, location, R"({"display_name":"Alice Liddell"})", {{field::if_match, "*"}}).status, 200u);
  const auto edited = rig.post_once(target, alice, {one});
  ASSERT_EQ(edited.status, 201u) << edited.response->body();
  EXPECT_EQ(edited.body.at("display_name"), "Alice Liddell");

  // The answer to a retry says whether most of the nodes hold it.
  rig.shared.space.majority = false;
  const auto apart = rig.post_once(target, alice, {one});
  EXPECT_EQ(apart.status, 202u) << apart.response->body();
  EXPECT_EQ(apart.body.at("settled"), false);
  rig.shared.space.majority = true;

  const auto other_body = rig.post_once(target, R"({"name":"bob","email":"bob@example.com"})", {one});
  EXPECT_EQ(other_body.status, 409u);
  EXPECT_EQ(other_body.error(), "refused");
  // Another act, and another caller's under the same Change-Id, are creations of their own.
  EXPECT_EQ(rig.post_once(target, alice, {two}).error(), "duplicate");
  EXPECT_EQ(rig.post_once(target, alice, {one}, "second-admin").error(), "duplicate");
  EXPECT_EQ(rig.get(target).body.at("users").as_array().size(), 1u);

  ASSERT_EQ(rig.request(verb::delete_, location, "", {{field::if_match, "*"}}).status, 204u);
  const auto removed = rig.post_once(target, alice, {one});
  EXPECT_EQ(removed.status, 409u);
  EXPECT_EQ(removed.error(), "refused");
  EXPECT_EQ(rig.post_once(target, alice, {two}).status, 201u);
}

TEST_F(UserRoutesTest, AChangeIdIsOneValueOfSixteenBytes) {
  const std::string alice = R"({"name":"alice","email":"alice@example.com"})";
  const std::string one = "AAECAwQFBgcICQoLDA0ODw";
  const std::vector<std::vector<std::string>> wrong = {{""},      {"AAEC"}, {one + "=="}, {"AAECAwQFBgcICQoLDA0ODx"}, {one + "AA"}, {"not base64url at all!!"},
                                                       {one, one}};
  for (const auto& ids : wrong) {
    const auto refused = rig.post_once("/api/v1/users", alice, ids);
    EXPECT_EQ(refused.status, 400u) << ids[0];
    EXPECT_EQ(refused.error(), "invalid") << ids[0];
  }
  EXPECT_TRUE(rig.get("/api/v1/users").body.at("users").as_array().empty());
}

TEST_F(UserRoutesTest, ListAndFind) {
  rig.made_user("alice");
  rig.made_user("bob");
  EXPECT_EQ(rig.get("/api/v1/users").body.at("users").as_array().size(), 2u);
  const auto by_name = rig.get("/api/v1/users?name=ALICE").body.at("users").as_array();
  ASSERT_EQ(by_name.size(), 1u);
  EXPECT_EQ(by_name[0].at("name"), "alice");
  EXPECT_EQ(rig.get("/api/v1/users?email=bob%40example.com").body.at("users").as_array().size(), 1u);
  EXPECT_TRUE(rig.get("/api/v1/users?name=carol").body.at("users").as_array().empty());
}

TEST_F(UserRoutesTest, BadBodiesAreRefusedWithReasons) {
  EXPECT_EQ(rig.post("/api/v1/users", "not json").error(), "invalid");
  EXPECT_EQ(rig.post("/api/v1/users", "[1]").error(), "invalid");
  EXPECT_EQ(rig.post("/api/v1/users", R"({"email":"a@example.com"})").error(), "invalid");
  EXPECT_EQ(rig.post("/api/v1/users", R"({"name":"alice","email":"a@example.com","admin":true})").body.at("error").at("message"), "unknown field admin");
  EXPECT_EQ(rig.post("/api/v1/users", R"({"name":5,"email":"a@example.com"})").body.at("error").at("message"), "name must be a string");
  EXPECT_EQ(rig.post("/api/v1/users", R"({"name":"alice","email":"a@example.com","kind":"robot"})").status, 400u);
  EXPECT_EQ(rig.post("/api/v1/users", R"({"name":"al ice","email":"a@example.com"})").status, 400u);
  EXPECT_TRUE(
      read_value<std::vector<lugh::directory::User>>([&](lugh::Executor executor, auto done) { rig.directory->users(kTestDeadline, executor, done); }).empty());
}

TEST_F(UserRoutesTest, ADuplicateIsAConflict) {
  rig.made_user("alice");
  const auto again = rig.post("/api/v1/users", R"({"name":"ALICE","email":"other@example.com"})");
  EXPECT_EQ(again.status, 409u);
  EXPECT_EQ(again.error(), "duplicate");
}

TEST_F(UserRoutesTest, AServiceNeedsNoAddress) {
  const auto made = rig.post("/api/v1/users", R"({"kind":"service","name":"backup"})");
  ASSERT_EQ(made.status, 201u);
  EXPECT_EQ(made.body.at("kind"), "service");
  EXPECT_EQ(made.body.at("enrolled"), true);
}

// The web standard's guard of a merged object: what this node holds, asked for by whoever wants it.
TEST_F(UserRoutesTest, AHeldGuardIsCheckedAndNoneIsNeeded) {
  const auto id = rig.made_user("alice");
  const auto path = "/api/v1/users/" + id;
  const auto first = rig.get(path).header(field::etag);

  const auto changed = rig.held(verb::patch, path, R"({"display_name":"Alice S","disabled":true})", {first});
  ASSERT_EQ(changed.status, 200u) << changed.response->body();
  EXPECT_EQ(changed.body.at("display_name"), "Alice S");
  EXPECT_EQ(changed.body.at("disabled"), true);
  const auto current = changed.header(field::etag);
  EXPECT_NE(current, first);
  EXPECT_EQ(current, rig.get(path).header(field::etag));

  // Another version, a weak tag, and what is no tag of ours: none of them is what this node holds.
  for (const auto& tag : {first, "W/" + current, std::string("*"), std::string("\"abc\""), std::string()}) {
    const auto refused = rig.held(verb::patch, path, R"({"display_name":"B"})", {tag});
    EXPECT_EQ(refused.status, 412u) << tag;
    EXPECT_EQ(refused.error(), "lugh.not_held") << tag;
  }
  const auto two = rig.held(verb::patch, path, R"({"display_name":"B"})", {current, current});
  EXPECT_EQ(two.status, 400u);
  EXPECT_EQ(two.error(), "invalid");
  EXPECT_EQ(rig.get(path).header(field::etag), current) << "a refusal changes nothing";

  EXPECT_EQ(rig.request(verb::patch, path, R"({"display_name":"B"})").status, 200u);
  EXPECT_EQ(rig.request(verb::patch, path, R"({"display_name":"C"})", {{field::if_match, "*"}}).status, 200u);
  EXPECT_EQ(rig.request(verb::patch, path, R"({"disabled":"yes"})").status, 400u);
  EXPECT_EQ(rig.request(verb::patch, "/api/v1/users/nobody", "{}").status, 404u);
}

// If-Match with a tag promises that nobody else changed it, which no node knows of a merged object: refused on every route that
// changes one, however current the tag, and told what to send.
TEST_F(UserRoutesTest, IfMatchWithATagIsRefused) {
  const auto user = "/api/v1/users/" + rig.made_user("alice");
  const auto group = "/api/v1/groups/" + std::string(rig.post("/api/v1/groups", R"({"name":"staff"})").body.at("id").as_string());
  const auto app =
      "/api/v1/apps/" + std::string(rig.post("/api/v1/apps", R"({"name":"mail","kind":"api","scope_prefix":"mail"})").body.at("client_id").as_string());
  const struct {
    verb method;
    std::string path;
    std::string of;
    const char* body;
  } changes[] = {
      {verb::patch, user, user, R"({"display_name":"B"})"},
      {verb::delete_, user, user, ""},
      {verb::patch, group, group, R"({"description":"B"})"},
      {verb::delete_, group, group, ""},
      {verb::put, group + "/scopes", group + "/scopes", R"({"scopes":["openid"]})"},
      {verb::patch, app, app, R"({"name":"B"})"},
      {verb::delete_, app, app, ""},
  };
  for (const auto& change : changes) {
    const auto tag = rig.get(change.of).header(field::etag);
    ASSERT_FALSE(tag.empty()) << change.path;
    const auto refused = rig.request(change.method, change.path, change.body, {{field::if_match, tag}});
    EXPECT_EQ(refused.status, 400u) << change.path;
    EXPECT_EQ(refused.error(), "invalid") << change.path;
    EXPECT_NE(refused.body.at("error").at("message").as_string().find("If-Held"), boost::json::string::npos) << change.path;
    EXPECT_EQ(rig.get(change.of).header(field::etag), tag) << change.path;
  }
}

// The guard is this node's own, so being cut off does not stop it; the answer says what is owed.
TEST_F(UserRoutesTest, AHeldGuardIsAcceptedCutOff) {
  const auto path = "/api/v1/users/" + rig.made_user("alice");
  const auto tag = rig.get(path).header(field::etag);
  rig.shared.space.majority = false;
  EXPECT_EQ(rig.held(verb::patch, path, R"({"display_name":"B"})", {tag}).status, 202u);
  EXPECT_EQ(rig.held(verb::patch, path, R"({"display_name":"C"})", {tag}).error(), "lugh.not_held");
}

// A change and a disable are two steps, and the guard is met at the first: what another node writes between them does not leave
// half the change made and its caller refused.
TEST_F(UserRoutesTest, AnotherNodesWriteBetweenTheTwoStepsIsNoConflict) {
  const auto id = rig.made_user("alice");
  const auto path = "/api/v1/users/" + id;
  const auto tag = rig.get(path).header(field::etag);
  auto& space = rig.shared.space;
  // Before the first step's commit nothing happens but this: the second's is overtaken.
  space.before_commit = [&] {
    space.before_commit = [&] {
      const auto key = lugh::directory::user_key(id);
      auto theirs = lugh::directory::read_user(space.everything().at(key)).value();
      const auto stamp = theirs.next_stamp(0);
      theirs.family_name.set("Jones", stamp);
      theirs.touch(stamp);
      space.commit({{key, {encode(theirs)}}});
    };
  };
  const auto made = rig.held(verb::patch, path, R"({"display_name":"Alice S","disabled":true})", {tag});
  ASSERT_EQ(made.status, 200u) << made.response->body();
  EXPECT_EQ(made.body.at("display_name"), "Alice S");
  EXPECT_EQ(made.body.at("family_name"), "Jones");
  EXPECT_EQ(made.body.at("disabled"), true);
}

TEST_F(UserRoutesTest, Remove) {
  const auto id = rig.made_user("alice");
  EXPECT_EQ(rig.held(verb::delete_, "/api/v1/users/" + id, "", {"\"7\""}).status, 412u);
  const auto tag = rig.get("/api/v1/users/" + id).header(field::etag);
  EXPECT_EQ(rig.held(verb::delete_, "/api/v1/users/" + id, "", {tag}).status, 204u);
  EXPECT_EQ(rig.get("/api/v1/users/" + id).status, 404u);
  EXPECT_EQ(rig.request(verb::delete_, "/api/v1/users/" + rig.made_user("bob")).status, 204u) << "no guard is needed";
}

TEST_F(UserRoutesTest, TheFirstAdministratorEnrols) {
  const auto id = rig.made_user("alice");
  const auto issued = rig.post("/api/v1/users/" + id + "/enrolment", "");
  ASSERT_EQ(issued.status, 201u) << issued.response->body();
  EXPECT_EQ(issued.body.at("expires_at"), "2026-10-21T00:00:00Z");
  auto token = lugh::text_secret(std::string(issued.body.at("token").as_string()));

  const auto redeemed = wait_for<lugh::authn::Step>([&](lugh::Executor executor, auto done) {
    rig.authenticator->redeem(std::move(token), lugh::text_secret("correct horse battery"), "192.0.2.1", kTestDeadline, executor, done);
  });
  ASSERT_EQ(redeemed.kind, lugh::authn::Step::Kind::next);
  EXPECT_EQ(redeemed.sign_in.user_id, id);
  EXPECT_EQ(rig.post("/api/v1/users/nobody/enrolment", "").status, 404u);
}

TEST_F(UserRoutesTest, FactorsAreListedWithoutSecrets) {
  const auto alice = rig.enrolled("alice");
  const auto answer = rig.get("/api/v1/users/" + alice.id + "/factors");
  ASSERT_EQ(answer.status, 200u);
  const auto& factors = answer.body.at("factors").as_array();
  ASSERT_EQ(factors.size(), 2u);
  for (const auto& factor : factors) {
    const auto id = std::string(factor.at("id").as_string());
    EXPECT_EQ(id.find('/'), std::string::npos);
    EXPECT_EQ(id.find(alice.id), std::string::npos);
    if (factor.at("kind") == "recovery") {
      EXPECT_EQ(factor.at("remaining"), 10);
    }
  }
  const auto body = answer.response->body();
  EXPECT_EQ(body.find(std::string(lugh::secret_text(rig.secret))), std::string::npos);
}

TEST_F(UserRoutesTest, RemovingFactorsAndResetting) {
  const auto alice = rig.enrolled("alice");
  std::string totp, recovery;
  const auto listed = rig.get("/api/v1/users/" + alice.id + "/factors");
  for (const auto& factor : listed.body.at("factors").as_array()) {
    (factor.at("kind") == "totp" ? totp : recovery) = std::string(factor.at("id").as_string());
  }
  const auto base = "/api/v1/users/" + alice.id + "/factors/";

  const auto last = rig.request(verb::delete_, base + totp);
  EXPECT_EQ(last.status, 409u);
  EXPECT_EQ(last.error(), "refused");
  EXPECT_EQ(rig.request(verb::delete_, base + recovery).status, 204u);
  EXPECT_EQ(rig.request(verb::delete_, base + "totp-0000").status, 404u);
  EXPECT_EQ(rig.request(verb::delete_, base + "nonsense").status, 404u);

  // A reset lets someone else enrol in her name: an administrator at mfa may not.
  const auto at_mfa = rig.request(verb::post, base + "reset", "", {}, std::string("Bearer mfa-admin"));
  EXPECT_EQ(at_mfa.status, 401u);
  EXPECT_EQ(at_mfa.error(), "phr_required");
  EXPECT_FALSE(rig.get("/api/v1/users/" + alice.id + "/factors").body.at("factors").as_array().empty()) << "nothing was reset";
  EXPECT_EQ(rig.post(base + "reset", "").status, 204u);
  EXPECT_TRUE(rig.get("/api/v1/users/" + alice.id + "/factors").body.at("factors").as_array().empty());
  EXPECT_EQ(rig.get("/api/v1/users/" + alice.id).body.at("enrolled"), false);
}

TEST_F(UserRoutesTest, AUsersGroups) {
  const auto id = rig.made_user("alice");
  const auto group = wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
                       rig.directory->create_group(rig.admin, "staff", "", kTestDeadline, executor, done);
                     }).value;
  wait_for<lugh::Outcome<lugh::Nothing>>(
      [&](lugh::Executor executor, auto done) { rig.directory->add_member(rig.admin, group.id, id, kTestDeadline, executor, done); });
  const auto groups = rig.get("/api/v1/users/" + id + "/groups").body.at("groups").as_array();
  ASSERT_EQ(groups.size(), 1u);
  EXPECT_EQ(groups[0].at("name"), "staff");
  EXPECT_EQ(rig.get("/api/v1/users/nobody/groups").status, 404u);
}

// A directory or a store that cannot answer is a server's failure (5xx) at each read a user route
// makes, never a user that is not there.
TEST_F(UserRoutesTest, WhenTheDirectoryOrTheStoreCannotAnswer) {
  const auto id = rig.made_user("alice");
  const auto staff = rig.post("/api/v1/groups", R"({"name":"staff"})");
  ASSERT_EQ(staff.status, 201u);
  ASSERT_EQ(rig.request(verb::put, "/api/v1/groups/" + std::string(staff.body.at("id").as_string()) + "/members/" + id).status, 204u);

  rig.shared.spoil();
  EXPECT_GE(rig.get("/api/v1/users").status, 500u);
  EXPECT_GE(rig.get("/api/v1/users?name=alice").status, 500u);
  EXPECT_GE(rig.get("/api/v1/users/" + id).status, 500u);
  EXPECT_GE(rig.get("/api/v1/users/" + id + "/groups").status, 500u);
  EXPECT_GE(rig.get("/api/v1/users/" + id + "/factors").status, 500u);
  EXPECT_GE(rig.request(verb::delete_, "/api/v1/users/" + id + "/factors/totp-0000000000000001").status, 500u);
  rig.shared.mend();
  rig.store->fail_reads(lugh::authn::Factors::kTable);
  EXPECT_GE(rig.get("/api/v1/users/" + id + "/factors").status, 500u);
  EXPECT_EQ(rig.get("/api/v1/users/" + id + "/groups").status, 200u);
}

// Each user route refuses what is not its request, and names a user that is not there as such.
TEST_F(UserRoutesTest, MoreThatTheRoutesRefuse) {
  const auto id = rig.made_user("alice");
  EXPECT_EQ(rig.post("/api/v1/users", "[]").status, 400u);
  EXPECT_EQ(rig.post("/api/v1/users", R"({"name":"bob","family_name":7})").status, 400u);
  EXPECT_EQ(rig.post("/api/v1/users", R"({"name":"bob","kind":"robot"})").status, 400u);
  EXPECT_EQ(rig.post("/api/v1/users", R"({"name":"bob","kind":"person","email":"bob@example.com"})").status, 201u) << "person by name";

  const auto patch = [&](const std::string& body) { return rig.request(verb::patch, "/api/v1/users/" + id, body, {{field::if_match, "*"}}).status; };
  EXPECT_EQ(patch("[]"), 400u);
  EXPECT_EQ(patch(R"({"email":7})"), 400u);
  EXPECT_EQ(patch(R"({"family_name":7})"), 400u);
  EXPECT_EQ(patch(R"({"disabled":"yes"})"), 400u);

  EXPECT_EQ(rig.get("/api/v1/users/no-such-user/groups").status, 404u);
  EXPECT_EQ(rig.get("/api/v1/users/no-such-user/factors").status, 404u);
  EXPECT_EQ(rig.request(verb::delete_, "/api/v1/users/no-such-user/factors/totp-0000000000000001").status, 404u);
  EXPECT_EQ(rig.post("/api/v1/users/" + id + "/factors/reset", "[]").status, 400u);
  EXPECT_EQ(rig.post("/api/v1/users/no-such-user/factors/reset", "{}").status, 404u);
  EXPECT_EQ(rig.post("/api/v1/users/" + id + "/enrolment", "[]").status, 400u);
}

// A user's members that are not strings are refused, each by name; a user's groups that cannot
// be read are a failure, never a shorter list.
TEST_F(UserRoutesTest, MembersNotStringsAndReadsThatFail) {
  for (const auto* member : {"name", "email", "display_name", "given_name", "family_name"}) {
    const auto body = std::string(R"({"name":"zed",")") + member + R"(":7})";
    EXPECT_EQ(rig.post("/api/v1/users", std::string(member) == "name" ? R"({"name":7})" : body).status, 400u) << member;
  }
  const auto alice = rig.made_user("alice");
  const auto tag = rig.get("/api/v1/users/" + alice).header(field::etag);
  for (const auto* member : {"name", "email"}) {
    EXPECT_EQ(rig.held(verb::patch, "/api/v1/users/" + alice, std::string("{\"") + member + "\":7}", {tag}).status, 400u) << member;
  }
  for (const auto* name : {"staff", "ops"}) {
    const auto group = std::string(rig.post("/api/v1/groups", std::string(R"({"name":")") + name + R"("})").body.at("id").as_string());
    ASSERT_EQ(rig.request(verb::put, "/api/v1/groups/" + group + "/members/" + alice).status, 204u);
  }
  rig.shared.spoil();
  EXPECT_GE(rig.get("/api/v1/users/" + alice + "/groups").status, 500u);
  rig.shared.mend();
  EXPECT_EQ(rig.get("/api/v1/users/" + alice + "/groups").body.at("groups").as_array().size(), 2u);
}

// A given or family name must be printable, as a display name must.
TEST_F(UserRoutesTest, NamesThatAreNotPrintable) {
  const auto alice = rig.made_user("alice");
  for (const auto* member : {"given_name", "family_name"}) {
    const auto tag = rig.get("/api/v1/users/" + alice).header(field::etag);
    EXPECT_EQ(rig.held(verb::patch, "/api/v1/users/" + alice, std::string("{\"") + member + "\":\"a\\u0007b\"}", {tag}).status, 400u) << member;
  }
}

// A factor id is a kind Lugh has and an instance: anything else names no factor.
TEST_F(UserRoutesTest, FactorIdsNotOfLughsShape) {
  const auto alice = rig.made_user("alice");
  for (const auto* id : {"totp-", "sms-1", "nodash"}) {
    EXPECT_EQ(rig.request(verb::delete_, "/api/v1/users/" + alice + "/factors/" + id).status, 404u) << id;
  }
}
