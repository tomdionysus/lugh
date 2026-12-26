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

std::optional<Reach> reach_of(const dagda::CaughtUp& report) {
  if (!report.finished) return std::nullopt;
  // Caught up is told of only when it changes, so one node ahead for a moment must not count against it.
  return Reach{.not_behind = report.caught_up || report.behind.empty(), .holders_reached = report.peers_compared, .caught_up = report.caught_up};
}

Standing standing_of(const std::optional<Reach>& reach, const Outcome<Follower::View>& view) {
  if (!reach) return {Health::not_ready, "whether the directory is up to date is not known yet"};
  if (!reach->not_behind) return {Health::not_ready, "another node has changes to the directory that are not here yet"};
  if (!view.ok()) return {Health::not_ready, view.message};
  if (!view.value->has_begun()) return {Health::not_ready, "no directory has been made yet: lugh-node init makes one"};
  if (!reach->caught_up) {
    // RED: the old rule, that a node cut off does not serve.
    return {Health::not_ready, "cut off from most of the cluster, with " + std::to_string(reach->holders_reached) +
                                  " of the other nodes in reach: the directory is served as it is here, and what most must agree on waits"};
  }
  return {Health::ready, {}};
}

Watchkeeper::Watchkeeper(dagda::Context& dagda, dagda::heads::SpaceId space, std::shared_ptr<Follower> follower, Executor executor,
                         std::function<void(Standing)> say)
    : _dagda(dagda), _space(std::move(space)), _follower(std::move(follower)), _executor(std::move(executor)), _say(std::move(say)) {}

void Watchkeeper::start() {
  _follower->on_change([weak = weak_from_this()] {
    if (const auto self = weak.lock()) boost::asio::post(self->_executor, [self] { self->_look(); });
  });
  const auto watch = _dagda.heads().watch_caught_up(_space, _executor, [weak = weak_from_this()](const dagda::CaughtUp& report) {
    const auto self = weak.lock();
    if (!self) return;
    self->_reach = reach_of(report);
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
  auto standing = standing_of(_reach, _follower->current());
  if (_said == standing) return;
  _said = standing;
  _say(std::move(standing));
}

}  // namespace lugh::directory
