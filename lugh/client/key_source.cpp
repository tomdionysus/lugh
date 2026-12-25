//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/client/key_source.h"

#include <algorithm>
#include <boost/asio/post.hpp>
#include <boost/json.hpp>
#include <variant>

#include "lugh/client/discovery.h"

namespace lugh::client {

std::shared_ptr<HttpsKeySource> HttpsKeySource::make(Verifier& verifier, Https& https, Executor executor, const dannan::contract::TimeSource& time,
                                                     Settings settings) {
  return std::shared_ptr<HttpsKeySource>(new HttpsKeySource(verifier, https, std::move(executor), time, settings));
}

HttpsKeySource::HttpsKeySource(Verifier& verifier, Https& https, Executor executor, const dannan::contract::TimeSource& time, Settings settings)
    : _verifier(verifier), _https(https), _strand(boost::asio::make_strand(std::move(executor))), _time(time), _settings(settings), _timer(_strand) {
  dannan::contract::Lock lock(_mutex);
  for (const auto& issuer : _verifier.issuers()) {
    Issuer entry;
    entry.status.issuer = issuer;
    _issuers.push_back(std::move(entry));
  }
}

void HttpsKeySource::start() {
  {
    dannan::contract::Lock lock(_mutex);
    _running = true;
    for (auto& issuer : _issuers) issuer.due = _time.now();
  }
  _verifier.on_missing_keys([weak = weak_from_this()](const std::string& issuer) {
    if (const auto self = weak.lock()) boost::asio::post(self->_strand, [self, issuer] { self->_missing(issuer); });
  });
  boost::asio::post(_strand, [self = shared_from_this()] { self->_tick(); });
}

void HttpsKeySource::stop() {
  {
    dannan::contract::Lock lock(_mutex);
    _running = false;
  }
  // Whoever holds the lock may be using the verifier or the client; from here nobody will.
  _verifier.on_missing_keys(nullptr);
  boost::asio::post(_strand, [self = shared_from_this()] { self->_timer.cancel(); });
}

void HttpsKeySource::refresh_now() {
  {
    dannan::contract::Lock lock(_mutex);
    for (auto& issuer : _issuers) issuer.due = _time.now();
  }
  boost::asio::post(_strand, [self = shared_from_this()] { self->_tick(); });
}

std::vector<HttpsKeySource::IssuerStatus> HttpsKeySource::status() const {
  dannan::contract::Lock lock(_mutex);
  std::vector<IssuerStatus> out;
  for (const auto& issuer : _issuers) out.push_back(issuer.status);
  return out;
}

void HttpsKeySource::_tick() {
  dannan::contract::Lock lock(_mutex);
  if (!_running) return;
  const auto now = _time.now();
  for (std::size_t i = 0; i < _issuers.size(); ++i) {
    auto& issuer = _issuers[i];
    if (issuer.in_flight || now < issuer.due) continue;
    issuer.in_flight = true;
    issuer.attempted = true;
    issuer.last_attempt = now;
    _fetch(i);
  }
  _arm();
}

void HttpsKeySource::_arm() {
  const auto now = _time.now();
  bool any = false;
  dannan::contract::TimePoint next{};
  for (const auto& issuer : _issuers) {
    if (issuer.in_flight) continue;
    if (!any || issuer.due < next) next = issuer.due;
    any = true;
  }
  if (!any) return;
  const auto remaining = std::max(std::chrono::ceil<std::chrono::milliseconds>(next - now), std::chrono::milliseconds(1));
  _timer.expires_after(_time.wake_within(remaining));
  _timer.async_wait([weak = weak_from_this()](const boost::system::error_code& ec) {
    if (ec) return;
    if (const auto self = weak.lock()) self->_tick();
  });
}

void HttpsKeySource::_fetch(std::size_t index) {
  const auto issuer = _issuers[index].status.issuer;
  _https.send(discovery_request(issuer), _settings.fetch_deadline, _strand, [self = shared_from_this(), index, issuer](Outcome<HttpsResponse> answered) {
    auto document = json_answer(answered, "the discovery document");
    if (const auto* why = std::get_if<std::string>(&document)) return self->_fetched(index, *why);
    const auto& metadata = std::get<boost::json::object>(document);
    const auto said = metadata.if_contains("issuer");
    if (!said || !said->is_string() || said->as_string() != issuer) return self->_fetched(index, "the discovery document names another issuer");
    const auto jwks_uri = metadata.if_contains("jwks_uri");
    if (!jwks_uri || !jwks_uri->is_string() || !https_target(jwks_uri->as_string())) {
      return self->_fetched(index, "the discovery document has no https jwks_uri");
    }
    self->_fetch_keys(index, std::string(jwks_uri->as_string()));
  });
}

void HttpsKeySource::_fetch_keys(std::size_t index, std::string url) {
  HttpsRequest request;
  request.url = std::move(url);
  request.headers = {{"Accept", "application/json"}};
  dannan::contract::Lock lock(_mutex);
  if (!_running) {
    _issuers[index].in_flight = false;
    return;
  }
  _https.send(std::move(request), _settings.fetch_deadline, _strand,
              [self = shared_from_this(), index](Outcome<HttpsResponse> fetched) { self->_fetched(index, json_answer(fetched, "the JWKS")); });
}

// Says to the host's log only what changed: a fault that begins or whose reason is another one, and
// the keys of an issuer that had none or was failing.
void HttpsKeySource::_fetched(std::size_t index, std::variant<boost::json::object, std::string> answer) {
  auto level = dannan::status::LogLevel::info;
  std::string line;
  {
    dannan::contract::Lock lock(_mutex);
    auto& issuer = _issuers[index];
    issuer.in_flight = false;
    // Stopped: the verifier, the client and the clock may be gone.
    if (!_running) return;
    std::string error;
    std::size_t keys = 0;
    if (const auto* why = std::get_if<std::string>(&answer)) {
      error = *why;
    } else {
      try {
        keys = _verifier.set_keys(issuer.status.issuer, std::get<boost::json::object>(answer));
      } catch (const std::exception& refused) {
        error = refused.what();
      }
    }
    const auto now = _time.now();
    if (error.empty()) {
      if (issuer.status.state != State::fresh) line = "read the keys of " + issuer.status.issuer + " (" + std::to_string(keys) + ")";
      issuer.status.state = State::fresh;
      issuer.status.keys = keys;
      issuer.status.failures = 0;
      issuer.status.last_error.clear();
      issuer.due = now + _settings.refresh;
    } else {
      if (issuer.status.failures == 0 || error != issuer.status.last_error) {
        level = dannan::status::LogLevel::warn;
        line = issuer.status.state == State::waiting
                   ? "no keys from " + issuer.status.issuer + ": " + error + "; its tokens cannot be checked until they are read, which is tried again"
                   : "the keys of " + issuer.status.issuer + " could not be read again: " + error + "; the " + std::to_string(issuer.status.keys) +
                         " held stay in use, and it is tried again";
      }
      ++issuer.status.failures;
      issuer.status.last_error = std::move(error);
      // The keys held stay, so an issuer that had them is stale, not without.
      if (issuer.status.state == State::fresh) issuer.status.state = State::stale;
      auto backoff = _settings.first_backoff;
      for (std::uint32_t i = 1; i < issuer.status.failures && backoff < _settings.most_backoff; ++i) backoff *= 2;
      issuer.due = now + std::min(backoff, _settings.most_backoff);
    }
    _arm();
  }
  if (_settings.logger && !line.empty()) _settings.logger->log(level, line);
}

void HttpsKeySource::_missing(const std::string& name) {
  {
    dannan::contract::Lock lock(_mutex);
    if (!_running) return;
    const auto found = std::find_if(_issuers.begin(), _issuers.end(), [&](const Issuer& issuer) { return issuer.status.issuer == name; });
    if (found == _issuers.end() || found->in_flight) return;
    // A failing issuer keeps its backoff: a stream of refused tokens does not hurry it.
    if (found->status.failures > 0) return;
    const auto now = _time.now();
    if (found->attempted && now - found->last_attempt < _settings.missing_gap) return;
    found->due = now;
  }
  _tick();
}

}  // namespace lugh::client
