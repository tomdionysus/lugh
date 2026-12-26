//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/apps/shared_app.h"
#include "lugh/directory/image.h"
#include "lugh/test/fixtures/api_rig.h"

using lugh::http::field;
using lugh::http::verb;

namespace {

const std::string kWeb = R"({
  "name": "example-admin",
  "kind": "web",
  "client_authentication": "private_key_jwt",
  "jwks": {"keys": [{"kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]},
  "redirect_uris": ["https://admin.example.com/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "scopes": ["openid", "profile"],
  "audiences": ["lugh"],
  "acr": "urn:lugh:acr:mfa",
  "lifetimes": {"access_token": 600}
})";

class AppRoutesTest : public ::testing::Test {
 protected:
  ApiRig rig;
};

}  // namespace

TEST_F(AppRoutesTest, RegisterThenRead) {
  const auto made = rig.post("/api/v1/apps", kWeb);
  ASSERT_EQ(made.status, 201u) << made.response->body();
  const auto id = std::string(made.body.at("client_id").as_string());
  EXPECT_EQ(made.header(field::location), "/api/v1/apps/" + id);
  EXPECT_FALSE(made.header(field::etag).empty());
  EXPECT_EQ(rig.get("/api/v1/apps/" + id).header(field::etag), made.header(field::etag));
  EXPECT_EQ(made.body.at("kind"), "web");
  EXPECT_EQ(made.body.at("grant_types"), (boost::json::array{"authorization_code", "refresh_token"}));
  EXPECT_EQ(made.body.at("jwks").at("keys").as_array().size(), 1u);
  EXPECT_EQ(made.body.at("lifetimes").at("access_token"), 600);
  EXPECT_EQ(made.body.at("lifetimes").at("id_token"), 300);
  EXPECT_EQ(made.body.at("token_signing_alg"), "ML-DSA-65") << "unless told otherwise";
  EXPECT_EQ(made.body.at("enabled"), true);
  EXPECT_FALSE(made.body.as_object().contains("client_secret"));

  const auto read = rig.get("/api/v1/apps/" + id);
  ASSERT_EQ(read.status, 200u);
  EXPECT_EQ(read.body.at("name"), "example-admin");
  EXPECT_EQ(read.body.at("acr"), "urn:lugh:acr:mfa");
  EXPECT_EQ(rig.get("/api/v1/apps").body.at("apps").as_array().size(), 1u);
  EXPECT_EQ(rig.get("/api/v1/apps/app_nobody").status, 404u);
}

// The secret leaves Lugh once, in the answer to whoever made it; nothing shows it again.
TEST_F(AppRoutesTest, ASecretIsShownOnce) {
  const auto made = rig.post("/api/v1/apps", R"({"name":"hub","kind":"service","client_authentication":"client_secret_basic",
                                                   "grant_types":["client_credentials"],"client_scopes":["lugh:directory.read"]})");
  ASSERT_EQ(made.status, 201u) << made.response->body();
  const auto secret = std::string(made.body.at("client_secret").as_string());
  EXPECT_EQ(secret.size(), 43u);
  const auto id = std::string(made.body.at("client_id").as_string());
  const auto read = rig.get("/api/v1/apps/" + id);
  EXPECT_EQ(read.response->body().find(secret), std::string::npos);
  EXPECT_FALSE(read.body.as_object().contains("client_secret"));

  const auto rotated = rig.post("/api/v1/apps/" + id + "/secret", "");
  ASSERT_EQ(rotated.status, 201u) << rotated.response->body();
  EXPECT_NE(std::string(rotated.body.at("client_secret").as_string()), secret);
  EXPECT_EQ(rotated.body.at("previous_secret_expires_at"), "2026-10-19T00:00:00Z");
}

// A registration sent again under its Change-Id is the same application, its prefix no obstacle to itself; the secret was shown to
// whoever got the first answer, and is not shown again.
TEST_F(AppRoutesTest, ARegistrationSentAgainIsTheSameApplicationWithoutItsSecret) {
  const std::string one = "AAECAwQFBgcICQoLDA0ODw", two = "EBESExQVFhcYGRobHB0eHw";
  const std::string hub = R"({"name":"hub","kind":"service","client_authentication":"client_secret_basic",
                              "grant_types":["client_credentials"],"client_scopes":["lugh:directory.read"]})";
  const auto made = rig.post_once("/api/v1/apps", hub, {one});
  ASSERT_EQ(made.status, 201u) << made.response->body();
  EXPECT_TRUE(made.body.as_object().contains("client_secret"));
  const auto again = rig.post_once("/api/v1/apps", hub, {one});
  ASSERT_EQ(again.status, 201u) << again.response->body();
  EXPECT_EQ(again.body.at("client_id"), made.body.at("client_id"));
  EXPECT_EQ(again.header(field::etag), made.header(field::etag)) << "nothing was changed, the secret included";
  EXPECT_FALSE(again.body.as_object().contains("client_secret"));

  const std::string api = R"({"name":"mail","kind":"api","scope_prefix":"mail"})";
  const auto mail = rig.post_once("/api/v1/apps", api, {two});
  ASSERT_EQ(mail.status, 201u) << mail.response->body();
  EXPECT_EQ(rig.post_once("/api/v1/apps", api, {two}).status, 201u);
  EXPECT_EQ(rig.post_once("/api/v1/apps", api, {one}).error(), "refused");
  EXPECT_EQ(rig.post_once("/api/v1/apps", api, {"short"}).error(), "invalid");
  EXPECT_EQ(rig.get("/api/v1/apps").body.at("apps").as_array().size(), 2u);
  ASSERT_EQ(rig.request(verb::delete_, mail.header(field::location), "", {{field::if_match, "*"}}).status, 204u);
  EXPECT_EQ(rig.post_once("/api/v1/apps", api, {two}).error(), "refused");
}

TEST_F(AppRoutesTest, RefusesWhatIsNotAnApplication) {
  for (const auto* body :
       {R"({"name":"x","kind":"desktop"})", R"({"name":"x","kind":"web","colour":"red"})", R"({"name":7})",
        R"({"name":"x","kind":"web","grant_types":["password"]})", R"({"name":"x","kind":"web","grant_types":["implicit"]})",
        R"({"name":"x","kind":"spa","grant_types":["authorization_code"],"redirect_uris":["http://a.example.com/cb"]})",
        R"({"name":"x","kind":"api","scope_prefix":"lugh"})", "[]", R"({"name":"x","kind":"api","scope_prefix":"x","token_signing_alg":"EdDSA"})",
        R"({"name":"x","kind":"service","client_authentication":"client_secret_basic","grant_types":["client_credentials"],
                               "jwks":{"keys":[]}})",
        R"({"name":"x","kind":"service","client_authentication":"client_secret_basic","grant_types":["client_credentials"],
                               "tls_client_auth_subject_dn":"CN=x"})"}) {
    const auto answer = rig.post("/api/v1/apps", body);
    EXPECT_EQ(answer.status, 400u) << body;
    EXPECT_EQ(answer.error(), "invalid") << body;
  }
  // Client secrets are off unless policy allows them; this rig allows them, as a test of the
  // rest. AppsTest.ClientSecretsOnlyWherePolicyAllows covers the refusal.
  EXPECT_EQ(rig.get("/api/v1/apps").body.at("apps").as_array().size(), 0u);
}

TEST_F(AppRoutesTest, AHeldGuardIsCheckedAndWhatNeverChangesIsKept) {
  const auto made = rig.post("/api/v1/apps", kWeb);
  const auto id = std::string(made.body.at("client_id").as_string());
  const auto path = "/api/v1/apps/" + id;
  const auto first = made.header(field::etag);

  const auto changed = rig.held(verb::patch, path, R"({"name":"admin","enabled":false,"first_party":true})", {first});
  ASSERT_EQ(changed.status, 200u) << changed.response->body();
  EXPECT_EQ(changed.body.at("name"), "admin");
  EXPECT_EQ(changed.body.at("enabled"), false);
  const auto current = changed.header(field::etag);
  EXPECT_NE(current, first);
  EXPECT_EQ(rig.held(verb::patch, path, R"({"name":"b"})", {first}).error(), "lugh.not_held");
  EXPECT_EQ(rig.request(verb::patch, path, R"({"kind":"spa"})").status, 400u);
  EXPECT_EQ(rig.request(verb::patch, path, R"({"redirect_uris":[]})", {{field::if_match, "*"}}).status, 400u);

  EXPECT_EQ(rig.held(verb::delete_, path, "", {first}).status, 412u);
  EXPECT_EQ(rig.held(verb::delete_, path, "", {current}).status, 204u);
  EXPECT_EQ(rig.get(path).status, 404u);
}

// Another node writes between this one's read and its commit. Who sent no guard is not told of it, and neither change is lost; who
// did is told, and nothing of theirs is made.
TEST_F(AppRoutesTest, AnUpdateOvertakenIsMadeOverWhatOvertookIt) {
  const auto made = rig.post("/api/v1/apps", kWeb);
  ASSERT_EQ(made.status, 201u) << made.response->body();
  const auto id = std::string(made.body.at("client_id").as_string());
  const auto path = "/api/v1/apps/" + id;
  auto& space = rig.shared.space;
  const auto written_elsewhere = [&](auto edit) {
    const auto key = lugh::directory::app_key(id);
    auto theirs = lugh::apps::read_app(space.everything().at(key)).value();
    const auto stamp = theirs.next_stamp(0);
    edit(theirs, stamp);
    theirs.touch(stamp);
    space.commit({{key, {encode(theirs)}}});
  };

  space.before_commit = [&] { written_elsewhere([](auto& app, auto stamp) { app.disabled.raise(stamp); }); };
  const auto ours = rig.request(verb::patch, path, R"({"name":"admin"})");
  ASSERT_EQ(ours.status, 200u) << ours.response->body();
  EXPECT_EQ(ours.body.at("name"), "admin");
  EXPECT_EQ(ours.body.at("enabled"), false) << "the other node's change stands";

  space.before_commit = [&] { written_elsewhere([](auto& app, auto) { app.disabled.lower(); }); };
  EXPECT_EQ(rig.held(verb::patch, path, R"({"name":"console"})", {ours.header(field::etag)}).error(), "lugh.not_held");
  EXPECT_EQ(rig.get(path).body.at("name"), "admin");
}

TEST_F(AppRoutesTest, AccessAndRoles) {
  const auto id = std::string(rig.post("/api/v1/apps", kWeb).body.at("client_id").as_string());
  const auto group = std::string(rig.post("/api/v1/groups", R"({"name":"staff"})").body.at("id").as_string());

  const auto allowed = rig.request(verb::put, "/api/v1/apps/" + id + "/access/" + group);
  ASSERT_EQ(allowed.status, 200u) << allowed.response->body();
  EXPECT_EQ(allowed.body.at("access"), (boost::json::array{boost::json::string(group)}));
  EXPECT_EQ(rig.request(verb::put, "/api/v1/apps/" + id + "/access/nobody").status, 404u);

  const auto mapped = rig.request(verb::put, "/api/v1/apps/" + id + "/roles/" + group, R"({"roles":["operator"]})");
  ASSERT_EQ(mapped.status, 200u) << mapped.response->body();
  EXPECT_EQ(mapped.body.at("roles").at(group), (boost::json::array{"operator"}));
  EXPECT_EQ(rig.request(verb::put, "/api/v1/apps/" + id + "/roles/" + group, R"({"roles":"operator"})").status, 400u);

  const auto removed = rig.request(verb::delete_, "/api/v1/apps/" + id + "/access/" + group);
  EXPECT_TRUE(removed.body.at("access").as_array().empty());
}

// Reading applications is directory.read; changing them is apps.write.
TEST_F(AppRoutesTest, ChangingApplicationsNeedsAppsWrite) {
  EXPECT_EQ(rig.request(verb::get, "/api/v1/apps", "", {}, "Bearer reader").status, 200u);
  EXPECT_EQ(rig.request(verb::post, "/api/v1/apps", kWeb, {}, "Bearer reader").status, 403u);
  EXPECT_EQ(rig.request(verb::get, "/api/v1/apps", "", {}, "").status, 401u);
}

// Every field an administrator may set reads back as set, and null clears what may be cleared.
TEST_F(AppRoutesTest, EveryFieldReadsBackAsSet) {
  const auto id = std::string(rig.post("/api/v1/apps", kWeb).body.at("client_id").as_string());
  const auto path = "/api/v1/apps/" + id;
  const auto changed = rig.request(verb::patch, path, R"({
    "icon_uri": "https://admin.example.com/icon.png",
    "home_uri": "https://admin.example.com/",
    "max_age": 3600,
    "opaque_access_tokens": true,
    "token_signing_alg": "ES256",
    "sender_constraint": "dpop",
    "lifetimes": {"access_token": 120, "id_token": 240, "refresh_idle": 86400, "refresh_absolute": 604800}
  })",
                                   {{field::if_match, "*"}});
  ASSERT_EQ(changed.status, 200u) << changed.response->body();
  const auto& body = changed.body;
  EXPECT_EQ(body.at("icon_uri"), "https://admin.example.com/icon.png");
  EXPECT_EQ(body.at("home_uri"), "https://admin.example.com/");
  EXPECT_EQ(body.at("max_age"), 3600);
  EXPECT_EQ(body.at("opaque_access_tokens"), true);
  EXPECT_EQ(body.at("token_signing_alg"), "ES256");
  EXPECT_EQ(body.at("sender_constraint"), "dpop");
  EXPECT_EQ(body.at("lifetimes"), (boost::json::object{{"access_token", 120}, {"id_token", 240}, {"refresh_idle", 86400}, {"refresh_absolute", 604800}}));

  // The JWK Set and the level are cleared by null, the key set going with private_key_jwt.
  const auto cleared = rig.request(
      verb::patch, path,
      R"({"acr": null, "client_authentication": "tls_client_auth", "tls_client_auth_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "jwks": null})",
      {{field::if_match, "*"}});
  ASSERT_EQ(cleared.status, 200u) << cleared.response->body();
  EXPECT_TRUE(cleared.body.at("acr").is_null());
  EXPECT_FALSE(cleared.body.as_object().contains("jwks"));
}

// tls_client_auth (RFC 8705 section 2.1): the client's certificate named by its subject or by
// its thumbprint, each read back as given.
TEST_F(AppRoutesTest, ACertificateClientIsNamedByItsSubjectOrThumbprint) {
  const auto made = rig.post("/api/v1/apps", R"({"name":"hub","kind":"service","client_authentication":"tls_client_auth",
    "tls_client_auth_subject_dn":"CN=hub,O=Example","grant_types":["client_credentials"],"client_scopes":["lugh:directory.read"]})");
  ASSERT_EQ(made.status, 201u) << made.response->body();
  EXPECT_EQ(made.body.at("tls_client_auth_subject_dn"), "CN=hub,O=Example");
  const auto id = std::string(made.body.at("client_id").as_string());
  const auto print = std::string(43, 'A');
  const auto changed = rig.request(verb::patch, "/api/v1/apps/" + id, R"({"tls_client_auth_subject_dn":"","tls_client_auth_thumbprint":")" + print + R"("})",
                                   {{field::if_match, "*"}});
  ASSERT_EQ(changed.status, 200u) << changed.response->body();
  EXPECT_EQ(changed.body.at("tls_client_auth_thumbprint"), boost::json::value(print));
  EXPECT_FALSE(changed.body.as_object().contains("tls_client_auth_subject_dn"));
}

TEST_F(AppRoutesTest, AChangeThatIsNotAnApplicationIsRefused) {
  const auto id = std::string(rig.post("/api/v1/apps", kWeb).body.at("client_id").as_string());
  const auto path = "/api/v1/apps/" + id;
  const auto made = rig.get(path).header(field::etag);
  for (const auto* body : {"[]", R"({"jwks":"keys"})", R"({"lifetimes":{"forever":1}})", R"({"lifetimes":{"id_token":-1}})",
                           R"({"sender_constraint":"carrier pigeon"})", R"({"max_age":"an hour"})"}) {
    const auto answer = rig.request(verb::patch, path, body, {{field::if_match, "*"}});
    EXPECT_EQ(answer.status, 400u) << body;
    EXPECT_EQ(answer.error(), "invalid") << body;
  }
  const auto group = std::string(rig.post("/api/v1/groups", R"({"name":"staff"})").body.at("id").as_string());
  EXPECT_EQ(rig.request(verb::put, "/api/v1/apps/" + id + "/roles/" + group, "{}").status, 400u) << "roles is required, empty to clear";
  EXPECT_EQ(rig.get(path).header(field::etag), made) << "nothing changed";
}

// docs/api.md, applications: each field's form is checked before anything is stored, and a field
// of the wrong form is a 400 naming it.
TEST_F(AppRoutesTest, EachFieldsForm) {
  const auto with = [](const std::string& member, const std::string& value) {
    auto body = boost::json::parse(kWeb).as_object();
    body[member] = boost::json::parse(value);
    return boost::json::serialize(body);
  };
  for (const auto& [member, value] : std::vector<std::pair<std::string, std::string>>{{"scopes", R"(["openid",7])"},
                                                                                      {"scopes", R"("openid")"},
                                                                                      {"max_age", R"("an hour")"},
                                                                                      {"max_age", "-1"},
                                                                                      {"max_age", "4294967296"},
                                                                                      {"sender_constraint", "7"},
                                                                                      {"sender_constraint", R"("carrier pigeon")"},
                                                                                      {"grant_types", R"(["implicit"])"},
                                                                                      {"lifetimes", "600"},
                                                                                      {"lifetimes", R"({"forever":1})"},
                                                                                      {"lifetimes", R"({"id_token":"long"})"},
                                                                                      {"first_party", R"("yes")"},
                                                                                      {"enabled", "1"}}) {
    const auto refused = rig.post("/api/v1/apps", with(member, value));
    EXPECT_EQ(refused.status, 400u) << member << " " << value << ": " << refused.response->body();
  }
  EXPECT_EQ(rig.post("/api/v1/apps", "[]").status, 400u);
  const auto no_acr = rig.post("/api/v1/apps", with("acr", "null"));
  ASSERT_EQ(no_acr.status, 201u) << no_acr.response->body();
  const auto enabled = rig.post("/api/v1/apps", with("enabled", "true"));
  EXPECT_EQ(enabled.status, 201u) << enabled.response->body();

  // A change is checked as a creation is, against what is there.
  const auto id = std::string(no_acr.body.at("client_id").as_string());
  EXPECT_EQ(rig.request(verb::patch, "/api/v1/apps/" + id, "[]", {{field::if_match, "*"}}).status, 400u);
  EXPECT_EQ(rig.request(verb::patch, "/api/v1/apps/" + id, R"({"max_age":"x"})", {{field::if_match, "*"}}).status, 400u);
  EXPECT_EQ(rig.request(verb::patch, "/api/v1/apps/app_nobody", R"({"name":"x"})", {{field::if_match, "*"}}).status, 404u);
  EXPECT_EQ(rig.request(verb::put, "/api/v1/apps/" + id + "/roles/g1", "[]").status, 400u);
  EXPECT_EQ(rig.request(verb::put, "/api/v1/apps/" + id + "/roles/g1", R"({"roles":"admin"})").status, 400u);
  EXPECT_EQ(rig.post("/api/v1/apps/" + id + "/secret", "[]").status, 400u);
}

// Made here and owed to the other nodes: 202, saying so; a secret is still shown the once.
TEST_F(AppRoutesTest, AChangeMostNodesAreNotSeenToHoldIsAccepted) {
  const auto group = std::string(rig.post("/api/v1/groups", R"({"name":"staff"})").body.at("id").as_string());
  rig.shared.space.majority = false;

  const auto made = rig.post("/api/v1/apps", R"({"name":"hub","kind":"service","client_authentication":"client_secret_basic",
                                                   "grant_types":["client_credentials"],"client_scopes":["lugh:directory.read"]})");
  ASSERT_EQ(made.status, 202u) << made.response->body();
  EXPECT_EQ(made.body.at("settled"), false);
  EXPECT_TRUE(made.body.as_object().contains("client_secret"));
  const auto path = "/api/v1/apps/" + std::string(made.body.at("client_id").as_string());
  EXPECT_EQ(made.header(field::location), path);

  const auto disabled = rig.request(verb::patch, path, R"({"enabled":false})", {{field::if_match, "*"}});
  EXPECT_EQ(disabled.status, 202u);
  EXPECT_EQ(disabled.body.at("settled"), false);
  EXPECT_EQ(disabled.body.at("enabled"), false);
  EXPECT_EQ(rig.request(verb::put, path + "/access/" + group).status, 202u);
  EXPECT_EQ(rig.request(verb::put, path + "/roles/" + group, R"({"roles":["operator"]})").status, 202u);
  const auto rotated = rig.post(path + "/secret", "");
  EXPECT_EQ(rotated.status, 202u);
  EXPECT_TRUE(rotated.body.as_object().contains("client_secret"));
  const auto cut_off = rig.post("/api/v1/apps", R"({"name":"hub api","kind":"api","scope_prefix":"hub"})");
  EXPECT_EQ(cut_off.status, 202u) << cut_off.response->body();
  EXPECT_EQ(cut_off.body.at("settled"), false);
  EXPECT_EQ(rig.request(verb::delete_, path, "", {{field::if_match, "*"}}).status, 202u);
  EXPECT_EQ(rig.get(path).status, 404u) << "gone from this node at once";

  rig.shared.space.majority = true;
  const auto settled = rig.post("/api/v1/apps", R"({"name":"toms","kind":"api","scope_prefix":"toms"})");
  EXPECT_EQ(settled.status, 201u) << settled.response->body();
  EXPECT_FALSE(settled.body.as_object().contains("settled"));
}

// An application that serves nobody says why, until it is mended.
TEST_F(AppRoutesTest, AnApplicationInDisputeSaysSo) {
  const auto made = rig.post("/api/v1/apps", R"({"name":"toms","kind":"api","scope_prefix":"toms"})");
  ASSERT_EQ(made.status, 201u) << made.response->body();
  EXPECT_FALSE(made.body.as_object().contains("fault"));
  const auto path = "/api/v1/apps/" + std::string(made.body.at("client_id").as_string());

  lugh::apps::App other;
  other.name = "toms, elsewhere";
  other.kind = lugh::apps::Kind::api;
  other.prefix = "toms";
  rig.shared.space.commit({{lugh::directory::app_key("app_elsewhere"), {encode(lugh::apps::SharedApp::make(other, 1))}}});
  rig.shared.followed();
  EXPECT_EQ(rig.get(path).body.at("fault"), "another api is registered with the scope prefix toms");
  EXPECT_EQ(rig.request(verb::delete_, "/api/v1/apps/app_elsewhere", "", {{field::if_match, "*"}}).status, 204u);
  EXPECT_FALSE(rig.get(path).body.as_object().contains("fault"));
}

TEST_F(AppRoutesTest, MarksSayWhetherThePrefixIsTheirs) {
  const auto service = rig.post("/api/v1/apps", R"({"name":"job","kind":"service","client_authentication":"tls_client_auth",
                                                    "tls_client_auth_subject_dn":"CN=job","grant_types":["client_credentials"]})");
  ASSERT_EQ(service.status, 201u) << service.response->body();
  EXPECT_EQ(service.body.at("marks"), boost::json::array{}) << "it has no prefix";

  const auto made = rig.post("/api/v1/apps", R"({"name":"toms","kind":"api","scope_prefix":"toms"})");
  ASSERT_EQ(made.status, 201u) << made.response->body();
  EXPECT_EQ(made.body.at("marks"), (boost::json::array{"prefix_unconfirmed"}));
  EXPECT_FALSE(made.body.as_object().contains("fault"));

  // The api as this node shows it after another node's change to it.
  const auto changed = [&](const boost::json::value& api, auto change) {
    const auto id = std::string(api.at("client_id").as_string());
    const auto key = lugh::directory::app_key(id);
    auto app = lugh::apps::read_app(rig.shared.space.everything().at(key)).value();
    change(app, app.next_stamp(0));
    rig.shared.space.commit({{key, {encode(app)}}});
    rig.shared.followed();
    return rig.get("/api/v1/apps/" + id).body;
  };
  const auto confirmed = changed(made.body, [](auto& app, auto stamp) { app.prefix.hold(app.prefix.wanted(), stamp); });
  EXPECT_EQ(confirmed.at("marks"), boost::json::array{});

  const auto other = rig.post("/api/v1/apps", R"({"name":"hub","kind":"api","scope_prefix":"hub"})");
  ASSERT_EQ(other.status, 201u) << other.response->body();
  const auto lost = changed(other.body, [](auto& app, auto stamp) { app.prefix.lose(stamp); });
  EXPECT_EQ(lost.at("marks"), (boost::json::array{"prefix_lost"}));
  EXPECT_TRUE(lost.as_object().contains("fault")) << "and why it is not served";
}

// A directory that cannot answer is a server's failure (5xx) at each application route.
TEST_F(AppRoutesTest, WhenTheDirectoryCannotAnswer) {
  const auto made = rig.post("/api/v1/apps", kWeb);
  ASSERT_EQ(made.status, 201u);
  const auto id = std::string(made.body.at("client_id").as_string());
  const auto status = [&](verb method, const std::string& target, const std::string& body) {
    return rig.request(method, target, body, {{field::if_match, "*"}}).status;
  };
  rig.shared.spoil();
  EXPECT_GE(status(verb::get, "/api/v1/apps", ""), 500u);
  EXPECT_GE(status(verb::get, "/api/v1/apps/" + id, ""), 500u);
  EXPECT_GE(status(verb::patch, "/api/v1/apps/" + id, R"({"name":"x"})"), 500u);
  EXPECT_GE(status(verb::post, "/api/v1/apps/" + id + "/secret", "{}"), 500u);
  rig.shared.mend();
  rig.shared.fail_commit_after(0);
  EXPECT_GE(status(verb::delete_, "/api/v1/apps/" + id, ""), 500u);
  EXPECT_EQ(rig.get("/api/v1/apps/" + id).status, 200u);
}
