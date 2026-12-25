//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/readiness.h"

#include <boost/asio/post.hpp>
#include <stdexcept>
#include <utility>

namespace lugh::directory {

using dannan::status::Health;

Standing standing_of(const std::optional<dagda::CaughtUp>& report, const Outcome<Follower::View>& view) {
  if (!report) return {Health::not_ready, "the other nodes have not been heard from yet"};
  if (!report->finished) return {Health::not_ready, "whether the directory is up to date is not known: " + report->why};
  if (!report->caught_up) {
    return {Health::not_ready, "the directory is behind the cluster's: " + std::to_string(report->behind.size()) + " heads elsewhere are not here, and " +
                                   std::to_string(report->unheard.size()) + " nodes have not answered"};
  }
  if (!view.ok()) return {Health::not_ready, view.message};
  if (!view.value->has_begun()) return {Health::not_ready, "no directory has been made yet: lugh-node init makes one"};
  return {Health::ready, {}};
}

Watchkeeper::Watchkeeper(dagda::Context& dagda, dagda::heads::SpaceId space, std::shared_ptr<Follower> follower, Executor executor,
                         std::function<void(Standing)> say)
    : _dagda(dagda), _space(std::move(space)), _follower(std::move(follower)), _executor(std::move(executor)), _say(std::move(say)) {}

void Watchkeeper::start() {
  _follower->on_change([weak = weak_from_this()] {
    if (const auto self = weak.lock()) boost::asio::post(self->_executor, [self] { self->_look(); });
  });
  const auto watch = _dagda.heads().watch_caught_up(_space, _executor, [weak = weak_from_this()](dagda::CaughtUp report) {
    const auto self = weak.lock();
    if (!self) return;
    self->_report = std::move(report);
    self->_look();
  });
  if (!watch.watching) throw std::runtime_error("The directory's space cannot be watched: " + watch.why);
  _watch = watch.token;
  boost::asio::post(_executor, [self = shared_from_this()] { self->_look(); });
}

void Watchkeeper::stop() {
  if (const auto watch = std::exchange(_watch, std::nullopt)) _dagda.heads().unwatch_caught_up(_space, *watch);
}

void Watchkeeper::_look() {
  auto standing = standing_of(_report, _follower->current());
  if (_said == standing) return;
  _said = standing;
  _say(std::move(standing));
}

}  // namespace lugh::directory
