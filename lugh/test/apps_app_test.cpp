//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/apps/app.h"

#include <gtest/gtest.h>

using namespace lugh::apps;
using lugh::Fault;

namespace {

const std::string kJwks =
    R"({"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]})";

App web() {
  App app;
  app.name = "example-admin";
  app.kind = Kind::web;
  app.auth = ClientAuth::private_key_jwt;
  app.jwks = kJwks;
  app.grants = kAuthorizationCode | kRefreshToken;
  app.redirect_uris = {"https://admin.example.com/callback"};
  app.scopes = {"openid", "profile"};
  app.audiences = {"lugh"};
  return app;
}

App api(const std::string& prefix) {
  App app;
  app.name = prefix;
  app.kind = Kind::api;
  app.prefix = prefix;
  return app;
}

Fault fault_of(const App& app, bool allow_secrets = false) { return validate(app, allow_secrets).fault; }

}  // namespace

TEST(App, AWellFormedApplicationOfEachKind) {
  EXPECT_TRUE(validate(web(), false).ok()) << validate(web(), false).message;
  EXPECT_TRUE(validate(api("toms"), false).ok()) << validate(api("toms"), false).message;

  App spa = web();
  spa.kind = Kind::spa;
  spa.auth = ClientAuth::none;
  spa.jwks.clear();
  EXPECT_TRUE(validate(spa, false).ok()) << validate(spa, false).message;

  App tv = spa;
  tv.kind = Kind::native;
  tv.grants = kDeviceCode | kRefreshToken;
  tv.redirect_uris.clear();
  EXPECT_TRUE(validate(tv, false).ok()) << validate(tv, false).message;

  App hub;
  hub.name = "hub";
  hub.kind = Kind::service;
  hub.auth = ClientAuth::tls_client_auth;
  hub.tls_subject = "CN=hub,O=Example";
  hub.grants = kClientCredentials;
  hub.client_scopes = {"toms:dns"};
  hub.audiences = {"toms"};
  EXPECT_TRUE(validate(hub, false).ok()) << validate(hub, false).message;
}

// Public clients use PKCE and nothing else; confidential ones authenticate; a client secret
// only where policy allows it (docs/architecture.md, "OAuth profile").
TEST(App, ClientAuthenticationByKind) {
  App spa = web();
  spa.kind = Kind::spa;
  EXPECT_EQ(fault_of(spa), Fault::invalid);

  App none = web();
  none.auth = ClientAuth::none;
  none.jwks.clear();
  EXPECT_EQ(fault_of(none), Fault::invalid);

  App secret = web();
  secret.auth = ClientAuth::client_secret_basic;
  secret.jwks.clear();
  EXPECT_EQ(fault_of(secret), Fault::invalid);
  EXPECT_TRUE(validate(secret, true).ok());

  App tls = web();
  tls.auth = ClientAuth::tls_client_auth;
  tls.jwks.clear();
  EXPECT_EQ(fault_of(tls), Fault::invalid);
  tls.tls_thumbprint = std::string(43, 'A');
  EXPECT_TRUE(validate(tls, false).ok());
  tls.tls_subject = "CN=x";
  EXPECT_EQ(fault_of(tls), Fault::invalid);
  tls.tls_subject.clear();
  tls.tls_thumbprint = "short";
  EXPECT_EQ(fault_of(tls), Fault::invalid);
}

TEST(App, AJwkSetOfPublicKeysOnly) {
  App app = web();
  for (const auto* jwks : {"", "not json", "[]", R"({"keys":[]})", R"({"keys":[{"kty":"RSA","n":"x","e":"AQAB"}]})", R"({"keys":["EC"]})",
                           R"({"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b","d":"private"}]})"}) {
    app.jwks = jwks;
    EXPECT_EQ(fault_of(app), Fault::invalid) << jwks;
  }
  app.jwks = R"({"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]})";
  EXPECT_TRUE(validate(app, false).ok());
}

// Redirect URIs are matched exactly, so they are written exactly: https, no fragment, no user
// information; loopback http only for a native app (RFC 8252 section 7.3).
TEST(App, RedirectUris) {
  for (const auto* good : {"https://a.example.com/cb", "https://a.example.com:8443/cb?x=1", "https://[2001:db8::1]/cb", "https://a.example.com"}) {
    EXPECT_TRUE(redirect_uri_ok(good, Kind::web)) << good;
  }
  for (const auto* bad : {"http://a.example.com/cb", "https://a.example.com/cb#frag", "https://user@a.example.com/cb", "https:///cb", "https://a b/cb",
                          "com.example.app:/cb", "https://a.example.com:80x/", "HTTPS://a.example.com/cb", "https://a.example.com/caf\xc3\xa9"}) {
    EXPECT_FALSE(redirect_uri_ok(bad, Kind::web)) << bad;
  }
  EXPECT_TRUE(redirect_uri_ok("http://127.0.0.1/cb", Kind::native));
  EXPECT_TRUE(redirect_uri_ok("http://127.0.0.1:51004/cb", Kind::native));
  EXPECT_TRUE(redirect_uri_ok("http://[::1]:51004/cb", Kind::native));
  EXPECT_FALSE(redirect_uri_ok("http://localhost/cb", Kind::native));
  EXPECT_FALSE(redirect_uri_ok("http://127.0.0.1/cb", Kind::spa));
  EXPECT_FALSE(redirect_uri_ok(std::string("https://a.example.com/") + std::string(2048, 'a'), Kind::web));

  App app = web();
  app.redirect_uris = {"https://a.example.com/cb", "https://a.example.com/cb"};
  EXPECT_EQ(fault_of(app), Fault::invalid);
  app.redirect_uris.clear();
  EXPECT_EQ(fault_of(app), Fault::invalid);
}

TEST(App, GrantsByKind) {
  EXPECT_EQ(grants_allowed(Kind::spa), kAuthorizationCode | kRefreshToken);
  EXPECT_EQ(grants_allowed(Kind::service), kClientCredentials);

  App app = web();
  app.grants |= kDeviceCode;
  EXPECT_EQ(fault_of(app), Fault::invalid);
  app.grants = kRefreshToken;
  EXPECT_EQ(fault_of(app), Fault::invalid);
  app.grants = 0;
  EXPECT_EQ(fault_of(app), Fault::invalid);

  // Redirect and logout URIs belong to an app that signs users in.
  App service = web();
  service.grants = kClientCredentials;
  EXPECT_EQ(fault_of(service), Fault::invalid);
  service.redirect_uris.clear();
  EXPECT_TRUE(validate(service, false).ok());
  service.client_scopes = {"lugh:audit.read"};
  EXPECT_TRUE(validate(service, false).ok());
  App signer = web();
  signer.client_scopes = {"lugh:audit.read"};
  EXPECT_EQ(fault_of(signer), Fault::invalid);
}

TEST(App, PrefixesAndAudiences) {
  EXPECT_EQ(fault_of(api("lugh")), Fault::invalid);
  EXPECT_EQ(fault_of(api("Toms")), Fault::invalid);
  EXPECT_EQ(fault_of(api("")), Fault::invalid);
  App prefixed = web();
  prefixed.prefix = "admin";
  EXPECT_EQ(fault_of(prefixed), Fault::invalid);

  App app = web();
  app.audiences = {"lugh", "Not A Prefix"};
  EXPECT_EQ(fault_of(app), Fault::invalid);
  app.audiences = {"lugh", "toms"};
  EXPECT_TRUE(validate(app, false).ok());
  app.scopes = {"openid", "two words"};
  EXPECT_EQ(fault_of(app), Fault::invalid);
}

TEST(App, RolesAssuranceAndLifetimes) {
  App app = web();
  app.roles = {RoleMapping{"g1", {"manage_users", "media.viewer"}}};
  EXPECT_TRUE(validate(app, false).ok());
  app.roles = {RoleMapping{"g1", {}}};
  EXPECT_EQ(fault_of(app), Fault::invalid);
  app.roles = {RoleMapping{"g1", {"no spaces"}}};
  EXPECT_EQ(fault_of(app), Fault::invalid);
  app.roles.clear();

  app.acr = "urn:lugh:acr:phr";
  EXPECT_TRUE(validate(app, false).ok());
  app.acr = "urn:lugh:acr:best";
  EXPECT_EQ(fault_of(app), Fault::invalid);
  app.acr.clear();

  app.access_seconds = 59;
  EXPECT_EQ(fault_of(app), Fault::invalid);
  app.access_seconds = 300;
  app.refresh_idle_seconds = app.refresh_absolute_seconds + 1;
  EXPECT_EQ(fault_of(app), Fault::invalid);
  app.refresh_idle_seconds = 300;
  app.max_age = 366 * 86400;
  EXPECT_EQ(fault_of(app), Fault::invalid);
}

TEST(App, RoundTripsAndRefusesWhatEncodingWouldNotMake) {
  App app = web();
  app.icon_uri = "https://admin.example.com/icon.png";
  app.post_logout_uris = {"https://admin.example.com/bye"};
  app.backchannel_logout_uri = "https://admin.example.com/logout";
  app.access = {"g1", "g2"};
  app.roles = {RoleMapping{"g1", {"admin"}}};
  app.acr = "urn:lugh:acr:mfa";
  app.max_age = 3600;
  app.first_party = true;
  app.sender = SenderConstraint::dpop;
  app.state = State::disabled;
  app.created = 1;
  app.updated = 2;
  const auto hash = lugh::authn::hash_password(std::vector<unsigned char>{'s'}, {64, 1, 1});
  ASSERT_TRUE(hash.ok);
  app.secrets = {ClientSecret{hash.value, 0}, ClientSecret{hash.value, 99}};

  const auto bytes = encode(app);
  const auto back = decode(bytes);
  ASSERT_TRUE(back);
  EXPECT_EQ(encode(*back), bytes);
  EXPECT_EQ(back->name, app.name);
  EXPECT_EQ(back->roles, app.roles);
  EXPECT_EQ(back->secrets.size(), 2u);
  EXPECT_EQ(back->secrets[1].expires, 99u);
  EXPECT_EQ(back->state, State::disabled);

  auto longer = bytes;
  longer.push_back(0);
  EXPECT_FALSE(decode(longer));
  EXPECT_FALSE(decode(std::span(bytes).first(bytes.size() - 1)));
  auto format = bytes;
  format[0] = 2;
  EXPECT_FALSE(decode(format));
}

namespace {

// Whether `app` is refused for the rule whose message holds `rule`, and not for another.
::testing::AssertionResult refused_for(const App& app, const std::string& rule) {
  const auto answer = validate(app, true);
  if (answer.ok()) return ::testing::AssertionFailure() << "accepted, expected: " << rule;
  if (answer.fault != Fault::invalid || answer.message.find(rule) == std::string::npos)
    return ::testing::AssertionFailure() << "refused with \"" << answer.message << "\", expected: " << rule;
  return ::testing::AssertionSuccess();
}

std::vector<std::string> numbered(const std::string& stem, std::size_t count) {
  std::vector<std::string> out;
  for (std::size_t i = 0; i < count; ++i) out.push_back(stem + std::to_string(i));
  return out;
}

}  // namespace

// Every rule docs/architecture.md ("Applications") sets on a registration, each broken alone.
TEST(App, EachRuleRefusesOnItsOwn) {
  auto with = [](auto change) {
    App app = web();
    change(app);
    return app;
  };
  EXPECT_TRUE(refused_for(with([](App& a) { a.name.clear(); }), "name is printable"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.name = "a\x01"; }), "name is printable"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.name = std::string(129, 'a'); }), "name is printable"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.icon_uri = "http://a.example.com/i.png"; }), "icon_uri"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.home_uri = "https://a.example.com/#top"; }), "home_uri"));

  EXPECT_TRUE(refused_for(with([](App& a) { a.jwks = std::string(16 * 1024 + 1, ' '); }), "at most 16 KiB"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.jwks = R"({"keys":{}})"; }), "at least one key"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.jwks = R"({"other":[]})"; }), "at least one key"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.jwks = R"({"keys":[{"crv":"P-256"}]})"; }), "kty EC or OKP"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.jwks = R"({"keys":[{"kty":2}]})"; }), "kty EC or OKP"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.auth = ClientAuth::client_secret_basic; }), "jwks is for private_key_jwt"));

  auto tls = [&](auto change) {
    return with([&](App& a) {
      a.auth = ClientAuth::tls_client_auth;
      a.jwks.clear();
      change(a);
    });
  };
  EXPECT_TRUE(refused_for(tls([](App& a) { a.tls_subject = "CN=\x01"; }), "subject DN is printable"));
  EXPECT_TRUE(refused_for(tls([](App& a) { a.tls_subject = "CN=" + std::string(510, 'a'); }), "subject DN is printable"));
  EXPECT_TRUE(refused_for(tls([](App& a) { a.tls_thumbprint = std::string(42, 'a') + "="; }), "thumbprint"));
  EXPECT_TRUE(validate(tls([](App& a) { a.tls_thumbprint = "azAZ09-_" + std::string(35, 'q'); }), false).ok());
  EXPECT_TRUE(refused_for(with([](App& a) { a.tls_subject = "CN=x"; }), "tls_client_auth only"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.tls_thumbprint = std::string(43, 'A'); }), "tls_client_auth only"));

  EXPECT_TRUE(refused_for(with([](App& a) { a.redirect_uris = numbered("https://a.example.com/", 17); }), "redirect_uris: at most 16"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.post_logout_uris = {"https://a.example.com/x#y"}; }), "post_logout_redirect_uris"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.backchannel_logout_uri = "http://a.example.com/bc"; }), "backchannel_logout_uri"));
  auto service = [&](auto change) {
    return with([&](App& a) {
      a.grants = kClientCredentials;
      a.redirect_uris.clear();
      change(a);
    });
  };
  EXPECT_TRUE(refused_for(service([](App& a) { a.post_logout_uris = {"https://a.example.com/bye"}; }), "are for an app with authorization_code"));
  EXPECT_TRUE(refused_for(service([](App& a) { a.backchannel_logout_uri = "https://a.example.com/bc"; }), "are for an app with authorization_code"));
  // A native app's refusal names the loopback http it would have taken.
  App native = with([](App& a) {
    a.kind = Kind::native;
    a.auth = ClientAuth::none;
    a.jwks.clear();
    a.redirect_uris = {"http://localhost/cb"};
  });
  EXPECT_TRUE(refused_for(native, "or http on 127.0.0.1 or [::1]"));

  EXPECT_TRUE(refused_for(with([](App& a) { a.scopes = numbered("s", 257); }), "scopes: at most 256"));
  EXPECT_TRUE(refused_for(service([](App& a) { a.client_scopes = {"two words"}; }), "client_scopes"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.audiences = std::vector<std::string>(33, "lugh"); }), "audiences: at most 32"));

  EXPECT_TRUE(refused_for(with([](App& a) { a.access = numbered("g", 257); }), "access: at most 256"));
  EXPECT_TRUE(refused_for(with([](App& a) {
                            for (const auto& id : numbered("g", 257)) a.roles.push_back(RoleMapping{id, {"r"}});
                          }),
                          "roles: at most 256"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.roles = {RoleMapping{"g1", numbered("r", 33)}}; }), "1 to 32 roles"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.roles = {RoleMapping{"g1", {""}}}; }), "a role is letters"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.roles = {RoleMapping{"g1", {std::string(65, 'r')}}}; }), "a role is letters"));
  EXPECT_TRUE(validate(with([](App& a) { a.roles = {RoleMapping{"g1", {"Az09._:-", std::string(64, 'r')}}}; }), false).ok());

  EXPECT_TRUE(refused_for(with([](App& a) { a.access_seconds = 3601; }), "access token lives"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.id_seconds = 59; }), "ID token lives"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.id_seconds = 3601; }), "ID token lives"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.refresh_idle_seconds = 299; }), "refresh token's idle"));
  EXPECT_TRUE(refused_for(with([](App& a) { a.refresh_absolute_seconds = 400 * 86400; }), "refresh token's idle"));
}

// An authority is a host and, if any, a port of at most five digits; an IPv6 literal is bracketed.
TEST(App, TheHostAndPortOfAUri) {
  for (const auto* bad : {"https://[2001:db8::1/cb", "https://[2001:db8::1]x/cb", "https://:443/cb", "https://a.example.com:123456/cb"}) {
    EXPECT_FALSE(https_uri_ok(bad)) << bad;
  }
  EXPECT_TRUE(https_uri_ok("https://[2001:db8::1]:8443/cb"));
  EXPECT_TRUE(https_uri_ok("https://a.example.com:65535"));
  EXPECT_FALSE(redirect_uri_ok("ftp://127.0.0.1/cb", Kind::native));
  EXPECT_FALSE(redirect_uri_ok("http://127.0.0.1:x/cb", Kind::native));
  EXPECT_FALSE(redirect_uri_ok("http://[::1/cb", Kind::native));
}

TEST(App, TheGrantsOfEveryKind) {
  EXPECT_EQ(grants_allowed(Kind::web), kAuthorizationCode | kRefreshToken | kClientCredentials);
  EXPECT_EQ(grants_allowed(Kind::native), kAuthorizationCode | kRefreshToken | kDeviceCode);
  EXPECT_EQ(grants_allowed(Kind::api), kClientCredentials);
}

// The stored record's every closed field refuses a value encoding never writes. The offsets are
// those of a record whose name is one byte and whose strings and lists are otherwise empty: the
// format byte, each string a u32 length and its bytes, each list a u32 count.
TEST(App, ARecordWithAFieldOutOfRangeIsRefused) {
  App app;
  app.name = "n";
  const auto bytes = encode(app);
  ASSERT_EQ(bytes.size(), 112u);
  ASSERT_TRUE(decode(bytes));
  ASSERT_EQ(bytes[14], static_cast<unsigned char>(Kind::web));
  ASSERT_EQ(bytes[19], static_cast<unsigned char>(ClientAuth::none));
  ASSERT_EQ(bytes[78], static_cast<unsigned char>(SenderConstraint::none));
  ASSERT_EQ(bytes[95], static_cast<unsigned char>(State::enabled));

  const std::vector<std::pair<std::size_t, unsigned char>> changes = {
      {14, 0},  // kind below web
      {14, 6},  // kind beyond api
      {19, 5},  // client authentication beyond client_secret_basic
      {35, 3},  // three client secrets: at most the current and a rotated one
      {35, 1},  // one client secret, and no hash where it would be
      {38, 1},  // 256 + n redirect URIs, with the next byte
      {67, 1},  // 256 + n role mappings, with the next byte
      {77, 4},  // a flag beyond first_party and opaque_access_tokens
      {78, 0},  // sender constraint below none
      {78, 4},  // sender constraint beyond mtls
      {95, 4},  // state beyond removed
  };
  for (const auto& [offset, value] : changes) {
    auto changed = bytes;
    changed[offset] = value;
    if (offset == 38 || offset == 67) changed[offset + 1] = 1;
    EXPECT_FALSE(decode(changed)) << "offset " << offset << " = " << int(value);
  }

  // A client secret whose hash names a cost no stored password has.
  const auto hash = lugh::authn::hash_password(std::vector<unsigned char>{'s'}, {64, 1, 1});
  ASSERT_TRUE(hash.ok);
  app.secrets = {ClientSecret{hash.value, 0}};
  auto costly = encode(app);
  ASSERT_TRUE(decode(costly));
  costly[36] = 0x7f;  // the hash's memory_kib, far past the bound
  EXPECT_FALSE(decode(costly));
}

// RFC 6454, section 6.2: an origin is the scheme, the host in lower case and the port, the
// scheme's own port left out. It is what a browser puts in an Origin header.
TEST(App, TheOriginOfARedirectUri) {
  EXPECT_EQ(origin_of("https://app.example.com/callback"), "https://app.example.com");
  EXPECT_EQ(origin_of("https://app.example.com"), "https://app.example.com");
  EXPECT_EQ(origin_of("https://app.example.com?x=1"), "https://app.example.com");
  EXPECT_EQ(origin_of("https://App.Example.COM/Callback"), "https://app.example.com");
  EXPECT_EQ(origin_of("https://app.example.com:443/callback"), "https://app.example.com");
  EXPECT_EQ(origin_of("https://app.example.com:/callback"), "https://app.example.com");
  EXPECT_EQ(origin_of("https://app.example.com:8443/callback"), "https://app.example.com:8443");
  EXPECT_EQ(origin_of("https://app.example.com:0443/callback"), "https://app.example.com");
  EXPECT_EQ(origin_of("https://[2001:DB8::1]:8443/callback"), "https://[2001:db8::1]:8443");
}

// Only an https URI has an origin a page of a registered application can be served from: a native
// application's loopback address is nobody's page.
TEST(App, WhatHasNoOrigin) {
  for (const auto* none : {"", "http://127.0.0.1:51004/cb", "http://app.example.com/cb", "com.example.app:/cb", "https:///cb", "https://user@app.example.com/",
                           "https://app.example.com:80x/", "https://app.example.com/cb#frag", "https://a b/cb", "null"}) {
    EXPECT_FALSE(origin_of(none).has_value()) << none;
  }
}
