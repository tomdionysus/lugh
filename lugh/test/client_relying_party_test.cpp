//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// What a service that trusts Lugh needs whole (the stack's placement plan, items 50, 53, 54
// and S10, asked by Louhi and Lir): discover(), bearer_token(), RelyingParty, TokenSource
// with failover across issuers, and the fake HTTPS that holds a request until the test
// answers it. Time is stepped.

#include <gtest/gtest.h>

#include <algorithm>
#include <boost/asio/io_context.hpp>

#include "dannan/test/fixtures/stepped_time.h"
#include "lugh/client/jose.h"
#include "lugh/client/relying_party.h"
#include "lugh/client/testing.h"
#include "lugh/core/secret.h"
#include "lugh/test/fixtures/recording_sink.h"
#include "lugh/test/fixtures/test_host.h"

using namespace lugh::client;
using std::chrono::seconds;
namespace fake = lugh::client::testing;

namespace {

constexpr std::uint64_t kNow = 1'800'000'000;
constexpr const char* kSiteA = "https://lugh.site-a.example";
constexpr const char* kSiteB = "https://lugh.site-b.example";

std::string discovery_url(const std::string& issuer) { return issuer + "/.well-known/openid-configuration"; }
std::string token_url(const std::string& issuer) { return issuer + "/oauth/token"; }
std::string jwks_url(const std::string& issuer) { return issuer + "/jwks"; }

boost::json::object discovery_of(const std::string& issuer) {
  return {{"issuer", issuer}, {"authorization_endpoint", issuer + "/oauth/authorize"}, {"token_endpoint", token_url(issuer)}, {"jwks_uri", jwks_url(issuer)}};
}

boost::json::object token_answer(const std::string& token, std::uint32_t life) {
  return {{"access_token", token}, {"token_type", "Bearer"}, {"expires_in", life}};
}

class RelyingPartyTest : public ::testing::Test {
 protected:
  void SetUp() override {
    for (const auto* issuer : {kSiteA, kSiteB}) https.answer(discovery_url(issuer), 200, discovery_of(issuer));
  }

  void TearDown() override {
    if (source) source->stop();
    settle();
  }

  template <typename Predicate>
  bool pump(Predicate done) {
    for (int i = 0; i < 400 && !done(); ++i) {
      io.restart();
      io.run_for(std::chrono::milliseconds(5));
    }
    return done();
  }

  void settle() {
    for (int i = 0; i < 20; ++i) {
      io.restart();
      io.run_for(std::chrono::milliseconds(5));
    }
  }

  // Time moved on, and the io context given a chance to act on it.
  void advance(std::chrono::milliseconds by) {
    time.advance(by);
    wall.advance(by);
    settle();
  }

  TokenSource::Settings credentials(std::vector<std::string> issuers) {
    TokenSource::Settings out;
    out.issuers = std::move(issuers);
    out.identity.client_id = "louhi-node";
    out.identity.method = ClientIdentity::Method::client_secret_basic;
    out.identity.secret = std::make_shared<const dannan::identity::Secret>(lugh::text_secret("s3cret"));
    return out;
  }

  static RelyingParty::Settings relying(std::vector<std::string> issuers) {
    RelyingParty::Settings out;
    out.issuers = std::move(issuers);
    out.audience = "louhi";
    return out;
  }

  boost::asio::io_context io;
  dannan::test::SteppedTime time;
  dannan::test::SteppedWall wall{kNow * 1000};
  fake::FakeHttps https;
  std::shared_ptr<TokenSource> source;
};

}  // namespace

TEST(BearerToken, TheSchemeInAnyCaseThenATokenOfB64tokenCharacters) {
  EXPECT_EQ(bearer_token("Bearer abc.DEF-ghi_~+/=="), "abc.DEF-ghi_~+/==");
  EXPECT_EQ(bearer_token("bearer abc"), "abc");
  EXPECT_EQ(bearer_token("BEARER   abc"), "abc");
  EXPECT_FALSE(bearer_token("Basic abc"));
  EXPECT_FALSE(bearer_token("DPoP abc"));
  EXPECT_FALSE(bearer_token("Bearerabc"));
  EXPECT_FALSE(bearer_token("Bearer "));
  EXPECT_FALSE(bearer_token("Bearer a b"));
  EXPECT_FALSE(bearer_token("Bearer a=b"));
  EXPECT_FALSE(bearer_token("Bearer abc "));
  EXPECT_FALSE(bearer_token(""));
  EXPECT_FALSE(bearer_token("Bearer " + std::string(kMostAuthorizationBytes, 'a')));
}

TEST_F(RelyingPartyTest, DiscoverReadsTheIssuersOwnEndpoints) {
  std::optional<lugh::Outcome<Endpoints>> found;
  discover(https, kSiteA, seconds(5), io.get_executor(), [&](lugh::Outcome<Endpoints> got) { found = std::move(got); });
  ASSERT_TRUE(pump([&] { return found.has_value(); }));
  ASSERT_TRUE(found->ok()) << found->message;
  EXPECT_EQ(found->value.token, token_url(kSiteA));
}

TEST_F(RelyingPartyTest, DiscoverRefusesAnotherIssuersDocumentAndFailsWhenUnreachable) {
  https.answer(discovery_url(kSiteA), 200, discovery_of(kSiteB));
  std::optional<lugh::Outcome<Endpoints>> other;
  discover(https, kSiteA, seconds(5), io.get_executor(), [&](lugh::Outcome<Endpoints> got) { other = std::move(got); });
  std::optional<lugh::Outcome<Endpoints>> unreachable;
  discover(https, "https://nowhere.example", seconds(5), io.get_executor(), [&](lugh::Outcome<Endpoints> got) { unreachable = std::move(got); });
  ASSERT_TRUE(pump([&] { return other && unreachable; }));
  EXPECT_EQ(other->fault, lugh::Fault::refused);
  EXPECT_EQ(unreachable->fault, lugh::Fault::unavailable);
}

TEST_F(RelyingPartyTest, ARelyingPartyVerifiesTokensForItsAudienceOnly) {
  const auto key = dannan::identity::SigningKey::generate(dannan::identity::SigningAlgorithm::es256);
  https.answer(jwks_url(kSiteA), 200, fake::jwks(key, "a1"));
  RelyingParty::Settings settings;
  settings.issuers = {kSiteA};
  settings.audience = "louhi";
  RelyingParty party(https, io.get_executor(), settings, time, wall);
  party.start();
  ASSERT_TRUE(pump([&] { return !party.status().empty() && party.status()[0].state == HttpsKeySource::State::fresh; }));

  const auto token = [&](const std::string& audience) {
    return fake::sign_access_token(
        key, "a1", {{"iss", kSiteA}, {"sub", "u1"}, {"aud", audience}, {"client_id", "app1"}, {"exp", kNow + 300}, {"iat", kNow}, {"jti", "j1"}});
  };
  EXPECT_TRUE(std::holds_alternative<AccessToken>(party.verify(token("louhi"))));
  EXPECT_TRUE(std::holds_alternative<AccessToken>(party.verify_header("Bearer " + token("louhi"))));
  EXPECT_TRUE(std::holds_alternative<std::string>(party.verify(token("lir"))));
  EXPECT_TRUE(std::holds_alternative<std::string>(party.verify_header("Basic " + token("louhi"))));
  party.stop();
  settle();
}

TEST_F(RelyingPartyTest, ARelyingPartyNeedsIssuersAndAnAudience) {
  RelyingParty::Settings settings;
  settings.audience = "louhi";
  EXPECT_THROW(RelyingParty(https, io.get_executor(), settings, time, wall), std::invalid_argument);
  settings.issuers = {kSiteA};
  settings.audience.clear();
  EXPECT_THROW(RelyingParty(https, io.get_executor(), settings, time, wall), std::invalid_argument);
}

TEST_F(RelyingPartyTest, ATokenSourceFetchesAtStartAndAgainAtTwoThirdsOfItsLife) {
  https.queue(token_url(kSiteA), 200, token_answer("first", 300));
  https.queue(token_url(kSiteA), 200, token_answer("second", 300));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  EXPECT_FALSE(source->current());
  source->start();
  ASSERT_TRUE(pump([&] { return source->current() == "first"; }));
  EXPECT_EQ(https.header(1, "Authorization").rfind("Basic ", 0), 0U);

  advance(seconds(199));
  EXPECT_EQ(source->current(), "first");
  advance(seconds(2));
  ASSERT_TRUE(pump([&] { return source->current() == "second"; }));
  EXPECT_EQ(https.sent_to(discovery_url(kSiteA)), 1U);
}

// Any one Lugh down is not the service's problem: the next issuer is asked, and the token held
// is kept meanwhile.
TEST_F(RelyingPartyTest, ATokenSourceFailsOverToTheNextIssuer) {
  https.queue(token_url(kSiteA), 200, token_answer("from-a", 30));
  https.queue(token_url(kSiteB), 200, token_answer("from-b", 300));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA, kSiteB}), time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return source->current() == "from-a"; }));
  EXPECT_EQ(source->status().issuer, kSiteA);

  // Site A's token endpoint is gone: the refresh at 20 s fails there and keeps the token.
  advance(seconds(20));
  ASSERT_TRUE(pump([&] { return source->status().failures == 1; }));
  EXPECT_EQ(source->current(), "from-a");
  // After the first back-off, site B is asked.
  advance(seconds(5));
  ASSERT_TRUE(pump([&] { return source->current() == "from-b"; }));
  EXPECT_EQ(source->status().issuer, kSiteB);
  EXPECT_EQ(source->status().failures, 0U);
}

TEST_F(RelyingPartyTest, ATokenSourceBacksOffDoublingAndNeverParks) {
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return source->status().failures == 1; }));
  for (std::uint32_t failures = 2; failures <= 10; ++failures) {
    advance(seconds(300));
    ASSERT_TRUE(pump([&] { return source->status().failures == failures; })) << failures;
  }
  https.queue(token_url(kSiteA), 200, token_answer("at-last", 300));
  advance(seconds(300));
  ASSERT_TRUE(pump([&] { return source->current() == "at-last"; }));
}

TEST_F(RelyingPartyTest, NothingIsAskedAfterStopAndALateAnswerIsDropped) {
  https.hold(token_url(kSiteA));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return https.held() == 1; }));
  source->stop();
  settle();
  https.release(lugh::Outcome<fake::FakeHttps::Response>::success(fake::FakeHttps::json(200, token_answer("late", 300))));
  settle();
  EXPECT_FALSE(source->current());
  advance(seconds(600));
  EXPECT_EQ(https.sent_to(token_url(kSiteA)), 1U);
}

// A short life is not a busy loop: the next fetch waits at least kLeastRefresh, to the
// millisecond, however short the life the issuer gave, none included.
TEST_F(RelyingPartyTest, ATokenSourceIsNeverFetchedAgainSoonerThanTenSeconds) {
  https.queue(token_url(kSiteA), 200, token_answer("first", 3));
  https.queue(token_url(kSiteA), 200, token_answer("second", 0));
  https.queue(token_url(kSiteA), 200, token_answer("third", 300));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return source->current() == "first"; }));

  for (const auto* next : {"second", "third"}) {
    const auto asked = https.sent_to(token_url(kSiteA));
    advance(TokenSource::kLeastRefresh - std::chrono::milliseconds(1));
    EXPECT_EQ(https.sent_to(token_url(kSiteA)), asked) << next;
    advance(std::chrono::milliseconds(1));
    ASSERT_TRUE(pump([&] { return source->current() == next; })) << next;
    EXPECT_EQ(https.sent_to(token_url(kSiteA)), asked + 1) << next;
  }
}

// Discovery that fails in any way (an error, a body that is not JSON, another issuer's document)
// is retried on the back-off until the issuer's own is read, and then the token is taken.
TEST_F(RelyingPartyTest, ATokenSourceRetriesDiscoveryUntilItIsTheIssuers) {
  https.answer(discovery_url(kSiteA), 500, {});
  https.queue(token_url(kSiteA), 200, token_answer("at-last", 300));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return source->status().failures == 1; }));

  fake::FakeHttps::Response not_json;
  not_json.status = 200;
  not_json.content_type = "application/json";
  not_json.body = "not json";
  const auto retried_after = [&](seconds backoff, std::uint32_t failures) {
    const auto asked = https.sent_to(discovery_url(kSiteA));
    advance(backoff - std::chrono::milliseconds(1));
    EXPECT_EQ(https.sent_to(discovery_url(kSiteA)), asked) << backoff.count();
    advance(std::chrono::milliseconds(1));
    if (failures) {
      EXPECT_TRUE(pump([&] { return source->status().failures == failures; })) << backoff.count();
    }
  };
  https.answer(discovery_url(kSiteA), not_json);
  retried_after(seconds(5), 2);
  https.answer(discovery_url(kSiteA), 200, discovery_of(kSiteB));
  retried_after(seconds(10), 3);
  EXPECT_FALSE(source->current());
  https.answer(discovery_url(kSiteA), 200, discovery_of(kSiteA));
  retried_after(seconds(20), 0);
  ASSERT_TRUE(pump([&] { return source->current() == "at-last"; }));
  EXPECT_EQ(https.sent_to(discovery_url(kSiteA)), 4U);
  EXPECT_EQ(source->status().failures, 0U);
}

// No scopes given asks for every scope the client is granted (RFC 6749 section 3.3): the form
// carries no scope parameter at all, not an empty one.
TEST_F(RelyingPartyTest, ATokenSourceWithNoScopesSendsNoScope) {
  https.queue(token_url(kSiteA), 200, token_answer("first", 300));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return source->current() == "first"; }));

  const auto sent = https.sent();
  const auto request = std::find_if(sent.begin(), sent.end(), [](const auto& r) { return r.url == token_url(kSiteA); });
  ASSERT_NE(request, sent.end());
  std::vector<std::string> names;
  for (std::size_t at = 0; at <= request->body.size();) {
    const auto end = std::min(request->body.find('&', at), request->body.size());
    const auto field = request->body.substr(at, end - at);
    names.push_back(field.substr(0, field.find('=')));
    at = end + 1;
  }
  EXPECT_NE(std::find(names.begin(), names.end(), "grant_type"), names.end()) << request->body;
  EXPECT_EQ(std::find(names.begin(), names.end(), "scope"), names.end()) << request->body;
}

// stop() with a refresh due asks nothing, ever, and keeps the token it holds.
TEST_F(RelyingPartyTest, AfterStopAPendingRefreshAsksNothing) {
  https.queue(token_url(kSiteA), 200, token_answer("first", 300));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return source->current() == "first"; }));
  source->stop();
  settle();
  advance(std::chrono::hours(1));
  EXPECT_EQ(https.sent_to(token_url(kSiteA)), 1U);
  EXPECT_EQ(source->current(), "first");
}

// A token source let go is gone: the refresh timer still pending holds it only weakly, and
// asks nothing when it comes due.
TEST_F(RelyingPartyTest, ATokenSourceLetGoIsNotFetchedByATimerStillPending) {
  https.queue(token_url(kSiteA), 200, token_answer("first", 300));
  auto held = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  held->start();
  ASSERT_TRUE(pump([&] { return held->current() == "first"; }));
  std::weak_ptr<TokenSource> weak = held;
  held.reset();
  settle();
  EXPECT_TRUE(weak.expired()) << "a pending timer keeps nothing alive";
  advance(std::chrono::hours(1));
  EXPECT_EQ(https.sent_to(token_url(kSiteA)), 1U);
}

TEST_F(RelyingPartyTest, ATokenSourceRefusesAnIdentityThatCannotSignIn) {
  auto settings = credentials({kSiteA});
  settings.identity.method = ClientIdentity::Method::none;
  EXPECT_THROW(TokenSource::make(https, io.get_executor(), settings, time, wall), std::invalid_argument);
  EXPECT_THROW(TokenSource::make(https, io.get_executor(), credentials({}), time, wall), std::invalid_argument);
}

TEST_F(RelyingPartyTest, PrivateKeyJwtNeedsItsKeyAndKid) {
  auto settings = credentials({kSiteA});
  settings.identity.method = ClientIdentity::Method::private_key_jwt;
  settings.identity.secret.reset();
  EXPECT_THROW(TokenSource::make(https, io.get_executor(), settings, time, wall), std::invalid_argument);
  settings.identity.key = std::make_shared<const lugh::client::SigningKey>(lugh::client::SigningKey::generate(lugh::client::SigningAlgorithm::es256));
  EXPECT_THROW(TokenSource::make(https, io.get_executor(), settings, time, wall), std::invalid_argument) << "a key without its kid";
}

// Given an io_context rather than an Https, a relying party makes and owns its own client, and
// fetches nothing until it is started.
TEST_F(RelyingPartyTest, ARelyingPartyMayOwnItsHttpsClient) {
  RelyingParty::Settings settings;
  settings.issuers = {kSiteA};
  settings.audience = "louhi";
  settings.tls = TestHost::tls();
  TestHost host;
  RelyingParty party(io, settings, time, wall, host.environment);
  const auto status = party.status();
  ASSERT_EQ(status.size(), 1u);
  EXPECT_EQ(status[0].issuer, kSiteA);
  settle();
  EXPECT_TRUE(https.sent().empty());
}

// A host may destroy its relying party in the middle of a fetch, while its io threads still run
// (Aonbharr's report): whatever answer comes after that touches neither the client nor the
// verifier, which have gone with it.
TEST_F(RelyingPartyTest, ARelyingPartyGoneWhileDiscoveryIsReadAsksNothingMore) {
  https.hold(discovery_url(kSiteA));
  auto party = std::make_unique<RelyingParty>(https, io.get_executor(), relying({kSiteA}), time, wall);
  party->start();
  ASSERT_TRUE(pump([&] { return https.held() == 1; }));
  party.reset();
  https.release(lugh::Outcome<HttpsResponse>::success(fake::FakeHttps::json(200, discovery_of(kSiteA))));
  settle();
  EXPECT_EQ(https.sent_to(jwks_url(kSiteA)), 0U);
}

// What this checks is the address sanitizer's to see: the keys arrive for a verifier that is gone.
TEST_F(RelyingPartyTest, ARelyingPartyGoneWhileItsKeysAreReadIsLeftAlone) {
  const auto key = SigningKey::generate(SigningAlgorithm::es256);
  https.hold(jwks_url(kSiteA));
  auto party = std::make_unique<RelyingParty>(https, io.get_executor(), relying({kSiteA}), time, wall);
  party->start();
  ASSERT_TRUE(pump([&] { return https.held() == 1; }));
  party.reset();
  https.release(lugh::Outcome<HttpsResponse>::success(fake::FakeHttps::json(200, fake::jwks(key, "k1"))));
  settle();
  EXPECT_EQ(https.sent_to(jwks_url(kSiteA)), 1U);
}

// Stopped, it takes nothing from a fetch it had begun; started again, it reads the keys anew.
TEST_F(RelyingPartyTest, KeysThatArriveAfterStopAreNotTakenAndAStartReadsThemAgain) {
  const auto key = SigningKey::generate(SigningAlgorithm::es256);
  const auto keys = fake::jwks(key, "k1");
  https.hold(jwks_url(kSiteA));
  RelyingParty party(https, io.get_executor(), relying({kSiteA}), time, wall);
  party.start();
  ASSERT_TRUE(pump([&] { return https.held() == 1; }));
  party.stop();
  https.release(lugh::Outcome<HttpsResponse>::success(fake::FakeHttps::json(200, keys)));
  settle();
  EXPECT_EQ(party.status().at(0).state, HttpsKeySource::State::waiting);
  EXPECT_EQ(party.status().at(0).keys, 0U);
  EXPECT_EQ(party.status().at(0).failures, 0U);

  https.let_go(jwks_url(kSiteA));
  https.answer(jwks_url(kSiteA), 200, keys);
  party.start();
  EXPECT_TRUE(pump([&] { return party.status().at(0).state == HttpsKeySource::State::fresh; }));
}

// A held URL answers once it is let go: what is sent to it from then on is answered at once.
TEST_F(RelyingPartyTest, AHeldUrlLetGoAnswersAgain) {
  https.answer(std::string(kSiteA) + "/x", 200, {{"ok", true}});
  https.hold(std::string(kSiteA) + "/x");
  https.let_go(std::string(kSiteA) + "/x");
  lugh::client::HttpsRequest request;
  request.url = std::string(kSiteA) + "/x";
  std::optional<lugh::Outcome<lugh::client::HttpsResponse>> got;
  https.send(request, std::chrono::seconds(5), io.get_executor(), [&](lugh::Outcome<lugh::client::HttpsResponse> answer) { got = std::move(answer); });
  settle();
  ASSERT_TRUE(got);
  EXPECT_TRUE(got->ok());
}

// A token source needs its client id, and client_secret_basic its secret; started twice, it
// fetches once.
TEST_F(RelyingPartyTest, ATokenSourceNeedsItsIdAndSecretAndStartsOnce) {
  auto settings = credentials({kSiteA});
  settings.identity.client_id.clear();
  EXPECT_THROW(TokenSource::make(https, io.get_executor(), settings, time, wall), std::invalid_argument);
  settings = credentials({kSiteA});
  settings.identity.secret.reset();
  EXPECT_THROW(TokenSource::make(https, io.get_executor(), settings, time, wall), std::invalid_argument);

  https.queue(token_url(kSiteA), 200, token_answer("first", 300));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  source->start();
  source->start();
  ASSERT_TRUE(pump([&] { return source->current() == "first"; }));
  settle();
  EXPECT_EQ(https.sent_to(token_url(kSiteA)), 1U);
}

// stop() ends the use of what the host lent, the client and the clocks, before it returns, so an
// answer that has come but is not yet handled asks for nothing more.
TEST_F(RelyingPartyTest, ATokenSourceStoppedAsDiscoveryAnswersAsksForNoToken) {
  https.hold(discovery_url(kSiteA));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return https.held() == 1; }));
  https.release(lugh::Outcome<HttpsResponse>::success(fake::FakeHttps::json(200, discovery_of(kSiteA))));
  source->stop();
  settle();
  EXPECT_EQ(https.sent_to(token_url(kSiteA)), 0U);
  EXPECT_EQ(source->status().failures, 0U);
}

// Nor is a token taken from it; started again, the source asks anew.
TEST_F(RelyingPartyTest, ATokenSourceStoppedAsItsTokenAnswersTakesNone) {
  https.hold(token_url(kSiteA));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return https.held() == 1; }));
  https.release(lugh::Outcome<HttpsResponse>::success(fake::FakeHttps::json(200, token_answer("late", 300))));
  source->stop();
  settle();
  EXPECT_FALSE(source->current());
  EXPECT_FALSE(source->status().has_token);

  https.let_go(token_url(kSiteA));
  https.queue(token_url(kSiteA), 200, token_answer("anew", 300));
  source->start();
  EXPECT_TRUE(pump([&] { return source->current() == "anew"; }));
}

// Stopped and started while a request is under way, it waits for that one's answer: never two at
// once.
TEST_F(RelyingPartyTest, ATokenSourceStartedAgainMidRequestDoesNotAskTwice) {
  https.hold(token_url(kSiteA));
  source = TokenSource::make(https, io.get_executor(), credentials({kSiteA}), time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return https.held() == 1; }));
  source->stop();
  source->start();
  settle();
  EXPECT_EQ(https.sent_to(token_url(kSiteA)), 1U);
  https.release(lugh::Outcome<HttpsResponse>::success(fake::FakeHttps::json(200, token_answer("first", 300))));
  EXPECT_TRUE(pump([&] { return source->current() == "first"; }));
}

// The host's log has a line for each issuer that begins to fail, not for each try, however the
// tries go round the issuers; and none holds a token or the secret.
TEST_F(RelyingPartyTest, ATokenThatCannotBeHadIsLoggedOnceForEachIssuer) {
  const auto log = std::make_shared<dannan::test::RecordingSink>();
  auto settings = credentials({kSiteA, kSiteB});
  settings.logger.emplace(log, "lugh");
  source = TokenSource::make(https, io.get_executor(), settings, time, wall);
  source->start();
  for (std::uint32_t failures = 1; failures <= 4; ++failures) {
    ASSERT_TRUE(pump([&] { return source->status().failures == failures; })) << failures;
    advance(seconds(300));
  }
  EXPECT_EQ(log->count(dannan::status::LogLevel::warn, kSiteA), 1U) << log->text();
  EXPECT_EQ(log->count(dannan::status::LogLevel::warn, kSiteB), 1U) << log->text();
  EXPECT_EQ(log->lines(dannan::status::LogLevel::warn).size(), 2U) << log->text();
  EXPECT_EQ(log->text().find("s3cret"), std::string::npos);
}

// The first token is an info line, a refresh is none, and a fault that ends is one again.
TEST_F(RelyingPartyTest, TheFirstTokenAndTheEndOfAFaultAreLogged) {
  const auto log = std::make_shared<dannan::test::RecordingSink>();
  auto settings = credentials({kSiteA});
  settings.logger.emplace(log, "lugh");
  https.queue(token_url(kSiteA), 200, token_answer("tok-1", 300));
  https.queue(token_url(kSiteA), 200, token_answer("tok-2", 300));
  source = TokenSource::make(https, io.get_executor(), settings, time, wall);
  source->start();
  ASSERT_TRUE(pump([&] { return source->current() == "tok-1"; }));
  EXPECT_EQ(log->count(dannan::status::LogLevel::info, kSiteA), 1U) << log->text();
  advance(seconds(200));
  ASSERT_TRUE(pump([&] { return source->current() == "tok-2"; }));
  EXPECT_EQ(log->count(dannan::status::LogLevel::info, kSiteA), 1U) << log->text();

  advance(seconds(200));
  ASSERT_TRUE(pump([&] { return source->status().failures == 1; }));
  EXPECT_EQ(log->count(dannan::status::LogLevel::warn, kSiteA), 1U) << log->text();
  https.queue(token_url(kSiteA), 200, token_answer("tok-3", 300));
  advance(seconds(5));
  ASSERT_TRUE(pump([&] { return source->current() == "tok-3"; }));
  EXPECT_EQ(log->count(dannan::status::LogLevel::info, kSiteA), 2U) << log->text();
  EXPECT_EQ(log->text().find("tok-"), std::string::npos) << "a token is never logged";
}
