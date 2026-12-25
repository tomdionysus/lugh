//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/apps/apps.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <functional>

#include "lugh/apps/shared_app.h"
#include "lugh/test/fixtures/authn_rig.h"

using lugh::Fault;
using lugh::Outcome;
using namespace lugh::apps;

namespace {

App service_draft() {
  App app;
  app.name = "hub";
  app.kind = Kind::service;
  app.auth = ClientAuth::client_secret_basic;
  app.grants = kClientCredentials;
  app.audiences = {"lugh"};
  app.client_scopes = {"lugh:directory.read"};
  return app;
}

App api_draft(const std::string& prefix) {
  App app;
  app.name = prefix;
  app.kind = Kind::api;
  app.prefix = prefix;
  return app;
}

// When `secret` stops working for `app`, zero for never; nothing where it is not one of its secrets.
std::optional<std::uint64_t> ends(const App& app, const lugh::Secret& secret) {
  for (const auto& one : app.secrets) {
    if (lugh::authn::verify_password(password_ports().argon2id, secret, one.hash)) return one.expires;
  }
  return std::nullopt;
}

// Registered on another node that this one did not hear, as the merge then brings it here.
void arrive(FollowedSpace& shared, const std::string& client_id, const App& app) {
  shared.space.commit({{lugh::directory::app_key(client_id), {encode(SharedApp::make(app, 1))}}});
  shared.followed();
}

class AppsTest : public ::testing::Test {
 protected:
  Outcome<Apps::Made> create(App draft, std::shared_ptr<Apps> through = nullptr) {
    const auto apps = through ? through : rig.apps;
    return wait_for<Outcome<Apps::Made>>([&](lugh::Executor executor, auto done) { apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  }

  std::optional<App> read(const std::string& client_id) {
    return read_value<std::optional<App>>([&](lugh::Executor executor, auto done) { rig.apps->app(client_id, kTestDeadline, executor, done); });
  }

  Outcome<App> replace(App app, std::optional<std::uint64_t> expected) {
    return wait_for<Outcome<App>>([&](lugh::Executor executor, auto done) { rig.apps->replace(rig.admin, app, expected, kTestDeadline, executor, done); });
  }

  Outcome<> remove(const std::string& client_id) {
    return wait_for<Outcome<>>(
        [&](lugh::Executor executor, auto done) { rig.apps->remove(rig.admin, client_id, std::nullopt, kTestDeadline, executor, done); });
  }

  lugh::directory::Group group(const std::string& name) {
    return wait_for<Outcome<lugh::directory::Group>>(
               [&](lugh::Executor executor, auto done) { rig.directory->create_group(rig.admin, name, "", kTestDeadline, executor, done); })
        .value;
  }

  AuthnRig rig;
};

}  // namespace

TEST_F(AppsTest, CreatingGivesARandomClientIdAndASecretShownOnce) {
  const auto made = create(service_draft());
  ASSERT_TRUE(made.ok()) << made.message;
  const auto& app = made.value.app;
  EXPECT_EQ(app.client_id.rfind("app_", 0), 0u);
  EXPECT_EQ(app.client_id.size(), 26u);
  ASSERT_TRUE(made.value.secret);
  EXPECT_EQ(lugh::secret_text(*made.value.secret).size(), 43u);
  ASSERT_EQ(app.secrets.size(), 1u);
  // Only the hash is kept, and the secret matches it.
  EXPECT_TRUE(lugh::authn::verify_password(password_ports().argon2id, *made.value.secret, app.secrets[0].hash));
  EXPECT_TRUE(rig.audited("app.create"));

  const auto other = create(service_draft());
  ASSERT_TRUE(other.ok());
  EXPECT_NE(other.value.app.client_id, app.client_id);
  EXPECT_NE(std::string(lugh::secret_text(*other.value.secret)), std::string(lugh::secret_text(*made.value.secret)));

  // Without client_secret_basic there is no secret at all.
  const auto api = create(api_draft("toms"));
  ASSERT_TRUE(api.ok()) << api.message;
  EXPECT_FALSE(api.value.secret);
  EXPECT_TRUE(api.value.app.secrets.empty());
}

// An access token is signed with what every one of its audiences reads: an api by its own record,
// and Lugh, or an application that is its own audience, by the application's. An api that is no
// longer registered says nothing of what it reads, so ES256.
TEST_F(AppsTest, WhatAnAccessTokenIsSignedWith) {
  using lugh::client::SigningAlgorithm;
  const auto signing = [&](std::vector<std::string> audiences, SigningAlgorithm own) {
    auto app = service_draft();
    app.audiences = std::move(audiences);
    app.signing = own;
    return wait_for<Outcome<SigningAlgorithm>>([&](lugh::Executor executor, auto done) { rig.apps->access_signing(app, kTestDeadline, executor, done); });
  };
  constexpr auto kNew = SigningAlgorithm::ml_dsa_65;
  constexpr auto kOld = SigningAlgorithm::es256;
  const auto newer = create(api_draft("newer"));
  auto draft = api_draft("older");
  draft.signing = kOld;
  ASSERT_TRUE(newer.ok() && create(draft).ok());

  for (const auto& own : {std::vector<std::string>{}, std::vector<std::string>{"lugh"}, std::vector<std::string>{"lugh", "newer"}}) {
    EXPECT_EQ(signing(own, kNew).value, kNew) << own.size();
    EXPECT_EQ(signing(own, kOld).value, kOld) << own.size();
  }
  EXPECT_EQ(signing({"newer"}, kOld).value, kNew) << "the api reads it, not the application";
  EXPECT_EQ(signing({"older"}, kNew).value, kOld);
  EXPECT_EQ(signing({"newer", "older"}, kNew).value, kOld);
  EXPECT_EQ(signing({"never-registered"}, kNew).value, kOld);

  rig.shared.spoil();
  EXPECT_EQ(signing({"newer"}, kNew).fault, Fault::failed);
  rig.shared.mend();
  ASSERT_TRUE(remove(newer.value.app.client_id).ok());
  EXPECT_EQ(signing({"newer"}, kNew).value, kOld);

  // Nobody can say whose a token for a prefix two apis hold would be, whatever else it is for.
  arrive(rig.shared, "app_elsewhere", api_draft("older"));
  EXPECT_EQ(signing({"older"}, kNew).fault, Fault::refused);
  EXPECT_EQ(signing({"lugh", "older"}, kOld).fault, Fault::refused);
}

TEST_F(AppsTest, ClientSecretsOnlyWherePolicyAllows) {
  auto strict = std::make_shared<Apps>(rig.changes, rig.shared.follower, rig.wall, test_pool(), password_ports(), Apps::Settings{});
  EXPECT_EQ(create(service_draft(), strict).fault, Fault::invalid);
}

TEST_F(AppsTest, ANewApplicationStartsBare) {
  auto draft = service_draft();
  draft.access = {"g"};
  EXPECT_EQ(create(draft).fault, Fault::invalid);
  draft = service_draft();
  draft.client_id = "app_mine";
  EXPECT_EQ(create(draft).fault, Fault::invalid);
}

// A scope or audience of an api's is only for an api that is registered, so a token can never
// name an audience nobody answers for.
TEST_F(AppsTest, ScopesAndAudiencesNeedARegisteredApi) {
  auto draft = service_draft();
  draft.client_scopes = {"toms:dns"};
  draft.audiences = {"toms"};
  EXPECT_EQ(create(draft).fault, Fault::invalid);
  ASSERT_TRUE(create(api_draft("toms")).ok());
  const auto made = create(draft);
  ASSERT_TRUE(made.ok()) << made.message;

  // An api's own prefix is registered with it.
  auto own = api_draft("macha");
  own.grants = kClientCredentials;
  own.auth = ClientAuth::client_secret_basic;
  own.client_scopes = {"macha:media.read"};
  own.audiences = {"macha"};
  EXPECT_TRUE(create(own).ok());
}

// A removed application stays as a tombstone: its prefix is never taken again, so no new
// application inherits what groups were granted under it.
TEST_F(AppsTest, PrefixesAreNeverReused) {
  const auto toms = create(api_draft("toms"));
  ASSERT_TRUE(toms.ok());
  EXPECT_EQ(create(api_draft("toms")).fault, Fault::duplicate);

  ASSERT_TRUE(remove(toms.value.app.client_id).ok());
  EXPECT_TRUE(rig.audited("app.remove"));
  EXPECT_FALSE(read(toms.value.app.client_id));
  EXPECT_TRUE(read_value<std::vector<App>>([&](lugh::Executor executor, auto done) { rig.apps->apps(kTestDeadline, executor, done); }).empty());
  EXPECT_EQ(create(api_draft("toms")).fault, Fault::duplicate);
  // And a removed one cannot be changed or removed again.
  EXPECT_EQ(remove(toms.value.app.client_id).fault, Fault::not_found);
}

// Another node registered the prefix and this one had not heard: it asks the others before it judges, and so is told.
TEST_F(AppsTest, APrefixTakenOnANodeNotYetHeardIsTaken) {
  const auto theirs = encode(SharedApp::make(api_draft("toms"), 1));
  rig.shared.space.before_caught_up = [&] { rig.shared.space.commit({{lugh::directory::app_key("app_elsewhere"), {theirs}}}); };
  EXPECT_EQ(create(api_draft("toms")).fault, Fault::duplicate);
  rig.shared.followed();
  ASSERT_TRUE(read("app_elsewhere"));
  EXPECT_TRUE(serves(*read("app_elsewhere")));
  EXPECT_FALSE(rig.audited("app.create")) << "nothing was made here";
}

// Two nodes register one prefix at the same moment, each having asked before the other wrote. Their keys are random, so no commit
// conflicts and both stand; neither is honoured until one is removed.
TEST_F(AppsTest, APrefixTakenAtTheSameMomentElsewhereServesNeither) {
  const auto theirs = encode(SharedApp::make(api_draft("toms"), 1));
  rig.shared.space.before_commit = [&] { rig.shared.space.commit({{lugh::directory::app_key("app_elsewhere"), {theirs}}}); };
  const auto ours = create(api_draft("toms"));
  ASSERT_TRUE(ours.ok()) << ours.message;
  rig.shared.followed();
  const auto id = ours.value.app.client_id;
  ASSERT_TRUE(read(id));
  ASSERT_TRUE(read("app_elsewhere"));
  EXPECT_FALSE(serves(*read(id)));
  EXPECT_FALSE(serves(*read("app_elsewhere")));
  ASSERT_TRUE(remove("app_elsewhere").ok());
  EXPECT_TRUE(serves(*read(id)));
}

TEST_F(AppsTest, ReplaceKeepsWhatNeverChanges) {
  const auto made = create(service_draft());
  ASSERT_TRUE(made.ok());
  auto changed = made.value.app;
  changed.name = "hub, renamed";
  changed.kind = Kind::api;
  changed.prefix = "hub";
  changed.secrets.clear();
  changed.access = {"g"};
  changed.created = 7;
  const auto replaced = replace(changed, made.value.app.version);
  ASSERT_TRUE(replaced.ok()) << replaced.message;
  EXPECT_EQ(replaced.value.name, "hub, renamed");
  EXPECT_EQ(replaced.value.kind, Kind::service);
  EXPECT_TRUE(replaced.value.prefix.empty());
  EXPECT_EQ(replaced.value.secrets.size(), 1u);
  EXPECT_TRUE(replaced.value.access.empty());
  EXPECT_EQ(replaced.value.created, made.value.app.created);
  EXPECT_NE(replaced.value.version, made.value.app.version);
  EXPECT_TRUE(rig.audited("app.update"));

  // Stale versions lose; nothing changed writes nothing; a bad change is refused whole.
  EXPECT_EQ(replace(changed, made.value.app.version).fault, Fault::conflict);
  EXPECT_EQ(replace(replaced.value, std::nullopt).value.version, replaced.value.version);
  auto bad = replaced.value;
  bad.grants = kAuthorizationCode;
  EXPECT_EQ(replace(bad, std::nullopt).fault, Fault::invalid);
  auto unknown = replaced.value;
  unknown.client_id = "app_nobody";
  EXPECT_EQ(replace(unknown, std::nullopt).fault, Fault::not_found);

  // Disabling is a change like any other; leaving client_secret_basic ends the secrets.
  auto disabled = replaced.value;
  disabled.state = State::disabled;
  disabled.auth = ClientAuth::tls_client_auth;
  disabled.tls_subject = "CN=hub";
  const auto after = replace(disabled, std::nullopt);
  ASSERT_TRUE(after.ok()) << after.message;
  EXPECT_EQ(after.value.state, State::disabled);
  const auto ended = ends(after.value, *made.value.secret);
  ASSERT_TRUE(ended);
  EXPECT_NE(*ended, 0u);
  EXPECT_LE(*ended, rig.wall.unix_ms() / 1000);
  // And there is no way back to a secret by changing the method.
  auto back = after.value;
  back.auth = ClientAuth::client_secret_basic;
  back.tls_subject.clear();
  EXPECT_EQ(replace(back, std::nullopt).fault, Fault::invalid);
}

TEST_F(AppsTest, AccessAndRoles) {
  const auto made = create(service_draft());
  ASSERT_TRUE(made.ok());
  const auto& id = made.value.app.client_id;
  const auto staff = group("staff");

  const auto access = [&](const std::string& group_id, bool allowed) {
    return wait_for<Outcome<App>>(
        [&](lugh::Executor executor, auto done) { rig.apps->access_set(rig.admin, id, group_id, allowed, kTestDeadline, executor, done); });
  };
  const auto allowed = access(staff.id, true);
  EXPECT_EQ(allowed.value.access, std::vector<std::string>{staff.id});
  EXPECT_EQ(access(staff.id, true).value.version, allowed.value.version) << "nothing written";
  EXPECT_EQ(access("nobody", true).fault, Fault::not_found);
  EXPECT_TRUE(access(staff.id, false).value.access.empty());
  EXPECT_TRUE(rig.audited("app.access.add"));

  const auto roles = [&](const std::string& group_id, std::vector<std::string> names) {
    return wait_for<Outcome<App>>(
        [&](lugh::Executor executor, auto done) { rig.apps->roles_set(rig.admin, id, group_id, names, kTestDeadline, executor, done); });
  };
  const auto mapped = roles(staff.id, {"operator", "hub", "operator"});
  ASSERT_TRUE(mapped.ok()) << mapped.message;
  EXPECT_EQ(mapped.value.roles, (std::vector<RoleMapping>{RoleMapping{staff.id, {"hub", "operator"}}}));
  EXPECT_EQ(roles(staff.id, {"bad role"}).fault, Fault::invalid);
  EXPECT_EQ(roles("nobody", {"hub"}).fault, Fault::not_found);
  EXPECT_TRUE(roles(staff.id, {}).value.roles.empty());
}

TEST_F(AppsTest, ARotatedSecretWorksForTheOverlapOnly) {
  const auto made = create(service_draft());
  ASSERT_TRUE(made.ok());
  const auto rotate = [&] {
    return wait_for<Outcome<Apps::Made>>(
        [&](lugh::Executor executor, auto done) { rig.apps->secret_rotate(rig.admin, made.value.app.client_id, kTestDeadline, executor, done); });
  };
  const auto first = rotate();
  ASSERT_TRUE(first.ok()) << first.message;
  ASSERT_EQ(first.value.app.secrets.size(), 2u);
  const auto now = rig.wall.unix_ms() / 1000;
  EXPECT_EQ(ends(first.value.app, *first.value.secret), 0u);
  EXPECT_EQ(ends(first.value.app, *made.value.secret), now + 86400);

  // A second rotation keeps only the one before it: the first secret stops now.
  const auto second = rotate();
  EXPECT_EQ(ends(second.value.app, *second.value.secret), 0u);
  EXPECT_EQ(ends(second.value.app, *first.value.secret), now + 86400);
  EXPECT_EQ(ends(second.value.app, *made.value.secret), now);
  EXPECT_TRUE(rig.audited("app.secret.rotate"));

  const auto api = create(api_draft("toms"));
  EXPECT_EQ(wait_for<Outcome<Apps::Made>>([&](lugh::Executor executor, auto done) {
              rig.apps->secret_rotate(rig.admin, api.value.app.client_id, kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
}

// Groups may hold an application's scopes only once its api is registered.
TEST_F(AppsTest, GrantsCheckTheRegisteredPrefixes) {
  const auto staff = group("staff");
  const auto grant = [&] {
    return wait_for<Outcome<lugh::scopes::Granted>>(
        [&](lugh::Executor executor, auto done) { rig.grants->group_set(rig.admin, staff.id, {"toms:dns"}, std::nullopt, kTestDeadline, executor, done); });
  };
  EXPECT_EQ(grant().fault, Fault::invalid);
  ASSERT_TRUE(create(api_draft("toms")).ok());
  EXPECT_TRUE(grant().ok());
}

// A directory that cannot be read fails each call, and is never taken for an application that is
// not there; a commit that fails leaves everything as it was.
TEST_F(AppsTest, WhenTheDirectoryCannotAnswer) {
  const auto made = create(service_draft());
  ASSERT_TRUE(made.ok());
  const auto id = made.value.app.client_id;
  const auto staff = group("staff");

  rig.shared.spoil();
  EXPECT_EQ(create(service_draft()).fault, Fault::failed);
  EXPECT_EQ(wait_for<Outcome<std::optional<App>>>([&](lugh::Executor e, auto d) { rig.apps->app(id, kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<Outcome<std::vector<App>>>([&](lugh::Executor e, auto d) { rig.apps->apps(kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(replace(made.value.app, std::nullopt).fault, Fault::failed);
  EXPECT_EQ(wait_for<Outcome<App>>([&](lugh::Executor e, auto d) { rig.apps->access_set(rig.admin, id, staff.id, true, kTestDeadline, e, d); }).fault,
            Fault::failed);
  EXPECT_EQ(wait_for<Outcome<App>>([&](lugh::Executor e, auto d) { rig.apps->roles_set(rig.admin, id, staff.id, {"r"}, kTestDeadline, e, d); }).fault,
            Fault::failed);
  rig.shared.mend();

  rig.shared.fail_commit_after(0);
  EXPECT_EQ(create(service_draft()).fault, Fault::failed);
  rig.shared.fail_commit_after(0);
  EXPECT_EQ(create(api_draft("toms")).fault, Fault::failed);
  EXPECT_TRUE(create(api_draft("toms")).ok()) << "a creation that failed keeps no claim on its prefix";
  rig.shared.fail_commit_after(0);
  EXPECT_EQ(remove(id).fault, Fault::failed);
  ASSERT_TRUE(read(id));
}

// An api that was removed, or whose prefix is in dispute, keeps nobody from changing the rest of an application that names it.
TEST_F(AppsTest, WhatAnApplicationNamedAlreadyIsNotCheckedAgain) {
  const auto toms = create(api_draft("toms"));
  ASSERT_TRUE(toms.ok());
  auto draft = service_draft();
  draft.audiences = {"toms"};
  draft.client_scopes = {"toms:dns"};
  const auto made = create(draft);
  ASSERT_TRUE(made.ok()) << made.message;
  ASSERT_TRUE(remove(toms.value.app.client_id).ok());

  auto disabled = made.value.app;
  disabled.state = State::disabled;
  const auto after = replace(disabled, std::nullopt);
  ASSERT_TRUE(after.ok()) << after.message;
  auto wider = after.value;
  wider.client_scopes.push_back("toms:zones");
  EXPECT_EQ(replace(wider, std::nullopt).fault, Fault::invalid) << "what is added is checked";
}

// Two nodes apart each registered an api with one prefix.
TEST_F(AppsTest, APrefixTwoApisHoldServesNeitherUntilOneIsRemoved) {
  const auto toms = create(api_draft("toms"));
  ASSERT_TRUE(toms.ok());
  const auto id = toms.value.app.client_id;
  arrive(rig.shared, "app_elsewhere", api_draft("toms"));
  ASSERT_TRUE(read(id));
  EXPECT_FALSE(serves(*read(id)));
  EXPECT_FALSE(serves(*read("app_elsewhere")));

  auto renamed = toms.value.app;
  renamed.name = "toms, renamed";
  const auto edited = replace(renamed, std::nullopt);
  ASSERT_TRUE(edited.ok()) << edited.message;
  EXPECT_FALSE(edited.value.fault.empty()) << "what a change answers says it too";

  ASSERT_TRUE(remove("app_elsewhere").ok());
  EXPECT_TRUE(serves(*read(id)));
  EXPECT_EQ(create(api_draft("toms")).fault, Fault::duplicate);
}

// A new application is bare: no client_id, secret, access or roles of its own, and enabled.
TEST_F(AppsTest, ANewApplicationBringsNothingOfItsOwn) {
  for (const auto& change :
       std::vector<std::function<void(App&)>>{[](App& a) { a.client_id = "app_mine"; }, [](App& a) { a.access = {"g1"}; },
                                              [](App& a) { a.roles = {RoleMapping{"g1", {"r"}}}; }, [](App& a) { a.state = State::disabled; }}) {
    auto draft = service_draft();
    change(draft);
    EXPECT_EQ(create(draft).fault, Fault::invalid);
  }
  auto with_secret = service_draft();
  with_secret.secrets = {ClientSecret{}};
  EXPECT_EQ(create(with_secret).fault, Fault::invalid);
  auto unnamed = service_draft();
  unnamed.name.clear();
  EXPECT_EQ(create(unnamed).fault, Fault::invalid);
  auto elsewhere = service_draft();
  elsewhere.audiences = {"lugh", "nobodys"};
  EXPECT_EQ(create(elsewhere).fault, Fault::invalid) << "no api has that audience";
}

// A replace: of what is there, at the version read; a removal is its own call; a secret is
// made by rotating, not by changing the method; what it would leave as it is changes nothing.
TEST_F(AppsTest, WhatAReplaceRefuses) {
  auto api = create(api_draft("toms"));
  ASSERT_TRUE(api.ok());
  auto web = service_draft();
  web.auth = ClientAuth::tls_client_auth;
  web.tls_thumbprint = std::string(43, 'A');
  const auto made = create(web);
  ASSERT_TRUE(made.ok()) << made.message;
  auto app = made.value.app;

  EXPECT_EQ(replace(app, app.version + 1).fault, Fault::conflict);
  auto removing = app;
  removing.state = State::removed;
  EXPECT_EQ(replace(removing, std::nullopt).fault, Fault::invalid);
  auto to_secret = app;
  to_secret.auth = ClientAuth::client_secret_basic;
  to_secret.tls_thumbprint.clear();
  EXPECT_EQ(replace(to_secret, std::nullopt).fault, Fault::invalid);
  auto invalid = app;
  invalid.access_seconds = 1;
  EXPECT_EQ(replace(invalid, std::nullopt).fault, Fault::invalid);
  auto unknown_audience = app;
  unknown_audience.audiences = {"lugh", "nobodys"};
  EXPECT_EQ(replace(unknown_audience, std::nullopt).fault, Fault::invalid);

  const auto same = replace(app, std::nullopt);
  ASSERT_TRUE(same.ok());
  EXPECT_EQ(same.value.version, app.version) << "nothing written";

  auto disabled = app;
  disabled.state = State::disabled;
  ASSERT_TRUE(replace(disabled, std::nullopt).ok());
  auto enabled = disabled;
  enabled.state = State::enabled;
  ASSERT_TRUE(replace(enabled, std::nullopt).ok());
  const auto actions = rig.actions();
  EXPECT_NE(std::find(actions.begin(), actions.end(), "app.update"), actions.end());

  // A removed application is not there to change, and its prefix stays taken.
  ASSERT_TRUE(remove(api.value.app.client_id).ok());
  EXPECT_FALSE(read(api.value.app.client_id));
  EXPECT_EQ(replace(api.value.app, std::nullopt).fault, Fault::not_found);
  EXPECT_EQ(create(api_draft("toms")).fault, Fault::duplicate);
  auto referring = service_draft();
  referring.audiences = {"lugh", "toms"};
  EXPECT_EQ(create(referring).fault, Fault::invalid) << "a removed api is no audience";
}

// Access and roles change only what they name, and a change that changes nothing writes nothing.
TEST_F(AppsTest, AccessAndRolesAtTheirEdges) {
  const auto made = create(service_draft());
  ASSERT_TRUE(made.ok());
  const auto id = made.value.app.client_id;
  const auto staff = group("staff");
  const auto access = [&](const std::string& group_id, bool allowed) {
    return wait_for<Outcome<App>>([&](lugh::Executor e, auto d) { rig.apps->access_set(rig.admin, id, group_id, allowed, kTestDeadline, e, d); });
  };
  const auto roles = [&](const std::string& group_id, std::vector<std::string> names) {
    return wait_for<Outcome<App>>([&](lugh::Executor e, auto d) { rig.apps->roles_set(rig.admin, id, group_id, names, kTestDeadline, e, d); });
  };

  EXPECT_EQ(access("no-such-group", true).fault, Fault::not_found);
  EXPECT_TRUE(access("no-such-group", false).ok()) << "taking away what is not there";
  const auto first = access(staff.id, true);
  ASSERT_TRUE(first.ok());
  EXPECT_EQ(access(staff.id, true).value.version, first.value.version) << "allowed already";
  EXPECT_TRUE(access(staff.id, false).value.access.empty());

  EXPECT_EQ(roles("no-such-group", {"r"}).fault, Fault::not_found);
  EXPECT_TRUE(roles(staff.id, {}).ok()) << "no roles where there were none";
  const auto set = roles(staff.id, {"b", "a", "a"});
  ASSERT_TRUE(set.ok());
  EXPECT_EQ(set.value.roles, (std::vector<RoleMapping>{RoleMapping{staff.id, {"a", "b"}}}));
  EXPECT_EQ(roles(staff.id, {"a", "b"}).value.version, set.value.version) << "the same roles";
  EXPECT_EQ(roles(staff.id, {"not a role"}).fault, Fault::invalid);
  const auto other = group("other");
  ASSERT_TRUE(roles(other.id, {"c"}).ok());
  EXPECT_EQ(roles(staff.id, {}).value.roles, (std::vector<RoleMapping>{RoleMapping{other.id, {"c"}}}));

  // A secret only for the application that uses one.
  const auto api = create(api_draft("toms"));
  ASSERT_TRUE(api.ok());
  EXPECT_EQ(
      wait_for<Outcome<Apps::Made>>([&](lugh::Executor e, auto d) { rig.apps->secret_rotate(rig.admin, api.value.app.client_id, kTestDeadline, e, d); }).fault,
      Fault::refused);
}

// Nodes apart each let groups in and gave them roles, and the merge holds more than one change may leave: no more go in, and those
// there can still be taken out.
TEST_F(AppsTest, OneOverALimitCanBeMended) {
  const auto staff = group("staff");
  auto over = service_draft();
  for (int i = 0; i < 257; ++i) {
    over.access.push_back("g" + std::to_string(i));
    over.roles.push_back(RoleMapping{"g" + std::to_string(i), {"r"}});
  }
  arrive(rig.shared, "app_over", over);
  ASSERT_TRUE(read("app_over"));
  ASSERT_EQ(read("app_over")->access.size(), 257u);
  const auto access = [&](const std::string& group_id, bool allowed) {
    return wait_for<Outcome<App>>([&](lugh::Executor e, auto d) { rig.apps->access_set(rig.admin, "app_over", group_id, allowed, kTestDeadline, e, d); });
  };
  const auto roles = [&](const std::string& group_id, std::vector<std::string> names) {
    return wait_for<Outcome<App>>([&](lugh::Executor e, auto d) { rig.apps->roles_set(rig.admin, "app_over", group_id, names, kTestDeadline, e, d); });
  };
  EXPECT_EQ(access(staff.id, true).fault, Fault::invalid);
  EXPECT_EQ(roles(staff.id, {"r"}).fault, Fault::invalid);

  const auto fewer = access("g0", false);
  ASSERT_TRUE(fewer.ok()) << fewer.message;
  EXPECT_EQ(fewer.value.access.size(), 256u);
  const auto fewer_roles = roles("g0", {});
  ASSERT_TRUE(fewer_roles.ok()) << fewer_roles.message;
  EXPECT_EQ(fewer_roles.value.roles.size(), 256u);
}
