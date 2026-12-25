//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "dannan/contract/thread_safety.h"
#include "dannan/contract/time_source.h"
#include "dannan/sched/retry.h"
#include "dannan/status/log.h"
#include "lugh/client/https.h"
#include "lugh/client/key_source.h"
#include "lugh/client/oauth_client.h"
#include "lugh/client/tokens.h"
#include "lugh/client/verifier.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"

// What a service that trusts Lugh needs, whole, so each keeps none of its own (the stack's
// placement plan, items 50, 53 and S10; the maintainer, 2026-11-20: the lower of two projects that
// depend on each other keeps what both need). Louhi's and Lir's first copies were the model.
namespace lugh::client {

// An issuer's endpoints from its discovery document (OpenID Connect Discovery 1.0, section 4),
// which must name the issuer asked for (4.3). Refused for a document that is not that
// issuer's or not usable, failed when it could not be read.
void discover(Https& https, const std::string& issuer, Deadline deadline, Executor executor, Done<Outcome<Endpoints>> done);

// The longest Authorization header value a token is taken from, Louhi's bound. Lugh's issuer is
// to refuse an access token that would not fit (TODO/2026-11-20-dependants.md, item 8).
inline constexpr std::size_t kMostAuthorizationBytes = 16 * 1024;

// The token in an Authorization header's value, `Bearer <token>` (RFC 6750 section 2.1): the
// scheme in any case, one or more spaces, then a b64token. Nothing for another scheme, a
// malformed token or a value over kMostAuthorizationBytes.
std::optional<std::string_view> bearer_token(std::string_view authorization);

// An API's side: access tokens checked offline against keys fetched from each trusted issuer
// and kept fresh (Verifier and HttpsKeySource), for one audience. Thread-safe; verify() never
// waits.
class RelyingParty {
 public:
  struct Settings {
    // Each trusted Lugh, as its tokens name it (iss).
    std::vector<std::string> issuers;
    // What a token must be for (aud).
    std::string audience;
    // The roots the issuers' HTTPS certificates chain to; empty: the system's.
    std::string ca_path;
    // The TLS lists the calls to the issuers are made with, HttpsClient's `tuning`: the host root's
    // Suite's, and what an issuer's classical certificate needs under the root's Relaxations. Used
    // by the first constructor only.
    dannan::listen::TlsTuning tls;
    HttpsKeySource::Settings keys;
  };

  // The io context and clocks outlive this; `environment` is read here, for the system's roots.
  // Throws std::invalid_argument for no issuers or no audience, and std::runtime_error for roots
  // that cannot be read.
  RelyingParty(boost::asio::io_context& io, Settings settings, const dannan::contract::TimeSource& time, const dannan::contract::WallClock& wall,
               const dannan::config::Environment& environment);
  // As above, over an Https a test or a host supplies, which outlives this.
  RelyingParty(Https& https, Executor executor, Settings settings, const dannan::contract::TimeSource& time, const dannan::contract::WallClock& wall);
  ~RelyingParty();
  RelyingParty(const RelyingParty&) = delete;
  RelyingParty& operator=(const RelyingParty&) = delete;

  // Fetches every issuer's keys now and keeps them fresh until stop(). Until an issuer's keys
  // come, its tokens are refused. Waits on nothing.
  void start();
  void stop();

  // An access token for this audience, or why not.
  std::variant<AccessToken, std::string> verify(std::string_view token) const;
  // The same, from an Authorization header's value.
  std::variant<AccessToken, std::string> verify_header(std::string_view authorization) const;

  const Verifier& verifier() const noexcept { return _verifier; }
  std::vector<HttpsKeySource::IssuerStatus> status() const { return _keys->status(); }

 private:
  const Settings _settings;
  std::unique_ptr<HttpsClient> _owned;
  Verifier _verifier;
  std::shared_ptr<HttpsKeySource> _keys;
};

// A service's own access token, by the client-credentials grant (RFC 6749 section 4.4),
// proving itself by private_key_jwt or client_secret_basic. Fetched at start and again when
// two thirds of its life has passed (never sooner than kLeastRefresh), so current() answers at
// once with the newest one. A failure keeps the token held and tries the next issuer, in the
// order given, after a back-off that never parks (5 seconds doubling to 5 minutes): any one
// Lugh down is not the service's problem. Each issuer's discovery is read once it is first
// tried. Timers run on a strand of the caller's executor and decide by the injected
// TimeSource, so tests step time. Thread-safe.
class TokenSource : public std::enable_shared_from_this<TokenSource> {
 public:
  static constexpr std::chrono::seconds kLeastRefresh{10};

  struct Settings {
    // The issuers to ask, in order, each as its tokens name it. Each knows the client.
    std::vector<std::string> issuers;
    ClientIdentity identity;
    // Empty: every scope the client is granted.
    std::vector<std::string> scopes;
    // How long one request (discovery or the token) may take.
    Deadline step_deadline{std::chrono::seconds(30)};
    // The host's log, scoped by the host. An issuer that gives no token is a warning when that
    // begins and when its reason changes; the first token, and the first after a fault, an info.
    // Never a token, nor a line for each try. Without one, only status() shows a fault.
    std::optional<dannan::status::ScopedLogger> logger;
  };

  struct Status {
    // The issuer the token held came from; empty before the first.
    std::string issuer;
    bool has_token = false;
    std::uint32_t failures = 0;
    std::string last_error;
  };

  // `https` and the clocks are used until stop() returns. Throws std::invalid_argument for no
  // issuers, or an identity that cannot sign in by private_key_jwt or client_secret_basic.
  static std::shared_ptr<TokenSource> make(Https& https, Executor executor, Settings settings, const dannan::contract::TimeSource& time,
                                           const dannan::contract::WallClock& wall);

  // Each waits on nothing but a request being made or an answer being taken in, never on an issuer.
  // Once stop() returns, an answer still to come is dropped, and the client and the clocks are not
  // touched again: they may go, with the io context's threads still running. The host stops it
  // before letting go of it: a request under way keeps it alive. The token held stays, and start()
  // begins again.
  void start();
  void stop();
  // The newest token, or nothing before the first came. Never waits.
  std::optional<std::string> current() const;
  Status status() const;

 private:
  TokenSource(Https& https, Executor executor, Settings settings, const dannan::contract::TimeSource& time, const dannan::contract::WallClock& wall);

  // On the strand. The client and the clocks are used with `_use` held and only while running, so
  // that stop() ends their use.
  void _begin();
  void _wake();
  void _discovered(std::size_t index, Outcome<Endpoints> found);
  void _answered(std::size_t index, Outcome<TokenSet> got);
  void _fetch() DANNAN_REQUIRES(_use);
  void _failed(std::string why) DANNAN_REQUIRES(_use);
  void _later(std::chrono::milliseconds delay) DANNAN_REQUIRES(_use);
  void _wait() DANNAN_REQUIRES(_use);
  void _say(dannan::status::LogLevel level, std::string line);

  Https& _https;
  const Settings _settings;
  const dannan::contract::TimeSource& _time;
  const dannan::contract::WallClock& _wall;
  Verifier _verifier;
  boost::asio::strand<Executor> _strand;
  boost::asio::steady_timer _timer;

  // Lock order: _use, then _mutex. Two, so that current() never waits for a request's signature.
  dannan::contract::Mutex _use;
  std::vector<std::unique_ptr<OAuthClient>> _clients DANNAN_GUARDED_BY(_use);
  std::size_t _next DANNAN_GUARDED_BY(_use) = 0;
  dannan::contract::TimePoint _due DANNAN_GUARDED_BY(_use){};
  dannan::sched::RetryState _retries DANNAN_GUARDED_BY(_use);
  // Each issuer's last reason since a token was last had, empty for none.
  std::vector<std::string> _faults DANNAN_GUARDED_BY(_use);
  bool _running DANNAN_GUARDED_BY(_use) = false;
  // One request at a time, across a stop and a start.
  bool _in_flight DANNAN_GUARDED_BY(_use) = false;

  mutable dannan::contract::Mutex _mutex;
  std::optional<std::string> _token DANNAN_GUARDED_BY(_mutex);
  Status _status DANNAN_GUARDED_BY(_mutex);
};

}  // namespace lugh::client
