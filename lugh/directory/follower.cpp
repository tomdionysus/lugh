//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/follower.h"

#include <chrono>
#include <utility>

namespace lugh::directory {

namespace {

constexpr Deadline kStepDeadline = std::chrono::seconds(5);
constexpr std::chrono::milliseconds kTryLater = std::chrono::seconds(1);
constexpr const char* kNotLoaded = "the directory is not loaded yet";
constexpr const char* kStopped = "the directory is stopping";
constexpr const char* kLate = "the directory was not brought up to date within the deadline";

}  // namespace

struct Follower::Advance {
  Head from;
  Head to;
  // Read from nothing at `to`, not from the changes since `from`.
  bool whole = false;
  // The view at `from`, copied into `image` once there is a change to make to it: a consent alone makes none.
  View before;
  bool changes = false;
  Image image;
};

Follower::Follower(std::shared_ptr<dannan::status::LogSink> log, Space& space, Executor executor, dannan::contract::Schedule schedule)
    : _logger(std::move(log), "directory"), _space(space), _executor(std::move(executor)), _schedule(std::move(schedule)) {}

void Follower::on_change(std::function<void()> changed) { _changed = std::move(changed); }

void Follower::start() {
  const auto watch = _space.watch(_executor, [weak = weak_from_this()] {
    if (const auto self = weak.lock()) self->_advance(nullptr);
  });
  {
    dannan::contract::Lock lock(_mutex);
    _watch = watch;
  }
  _advance(nullptr);
}

void Follower::stop() {
  std::optional<std::uint64_t> watch;
  {
    dannan::contract::Lock lock(_mutex);
    _stopped = true;
    watch = std::exchange(_watch, std::nullopt);
  }
  if (watch) _space.unwatch(*watch);
}

Outcome<Follower::View> Follower::current() const {
  dannan::contract::Lock lock(_mutex);
  if (!_unreadable.empty()) return Outcome<View>::failure(Fault::failed, _unreadable);
  if (!_view) return Outcome<View>::failure(Fault::unavailable, kNotLoaded);
  return Outcome<View>::success(_view);
}

void Follower::covered(Deadline deadline, Executor executor, Done<Outcome<View>> done) {
  _advance(Completion<Outcome<View>>::start(
      deadline, std::move(executor), std::move(done), [] { return Outcome<View>::failure(Fault::timed_out, kLate); }, _schedule));
}

void Follower::_advance(Waiter waiter) {
  bool begin = false;
  bool stopped = false;
  {
    dannan::contract::Lock lock(_mutex);
    stopped = _stopped;
    if (!stopped) {
      begin = !_running;
      _running = true;
      if (!begin) _again = true;
      if (waiter) (begin ? _waiting : _next).push_back(waiter);
    }
  }
  if (stopped && waiter) waiter->finish(Outcome<View>::failure(Fault::cancelled, kStopped));
  if (begin) _find_newest();
}

void Follower::_find_newest() {
  _space.newest(kStepDeadline, _executor, [self = shared_from_this()](Outcome<Head> newest) {
    if (!newest.ok()) return self->_end(Outcome<View>::from(newest), true);
    self->_move_to(std::move(newest.value));
  });
}

void Follower::_move_to(Head head) {
  View view;
  Head at;
  {
    dannan::contract::Lock lock(_mutex);
    view = _view;
    at = _at;
  }
  if (!view) return _load(std::move(head));
  if (at == head) return _end(Outcome<View>::success(std::move(view)), false);
  auto advance = std::make_shared<Advance>();
  advance->from = std::move(at);
  advance->to = std::move(head);
  advance->before = std::move(view);
  _next_page(std::move(advance), std::nullopt);
}

void Follower::_load(Head head) {
  auto advance = std::make_shared<Advance>();
  advance->to = std::move(head);
  advance->whole = true;
  advance->changes = true;
  _next_page(std::move(advance), std::nullopt);
}

void Follower::_next_page(std::shared_ptr<Advance> advance, std::optional<std::string> after) {
  auto take = [self = shared_from_this(), advance](Outcome<Page> page) { self->_take(advance, std::move(page)); };
  if (advance->whole) return _space.list(advance->to, std::move(after), kStepDeadline, _executor, std::move(take));
  _space.changed(advance->from, advance->to, std::move(after), kStepDeadline, _executor, std::move(take));
}

void Follower::_take(std::shared_ptr<Advance> advance, Outcome<Page> page) {
  if (!page.ok() && !advance->whole) {
    _logger.info("what changed in the directory could not be read, so it is read whole: " + page.message);
    return _load(advance->to);
  }
  if (!page.ok()) return _end(Outcome<View>::from(page), true);
  for (const auto& entry : page.value.entries) {
    if (entry.key.starts_with(kConsentKeys)) continue;
    if (!advance->changes) {
      advance->image = *advance->before;
      advance->changes = true;
    }
    if (advance->image.put(entry.key, entry.values)) continue;
    const auto why = "the directory holds a record this node cannot read, at " + entry.key;
    bool said = false;
    {
      dannan::contract::Lock lock(_mutex);
      said = _unreadable == why;
      _unreadable = why;
    }
    if (!said) {
      _logger.error(why + "; nothing is served from it until that is mended");
      _changed();
    }
    // Not tried again by itself: only another head can mend it, and that brings a notice.
    return _end(Outcome<View>::failure(Fault::failed, why), false);
  }
  if (page.value.next) return _next_page(std::move(advance), std::move(page.value.next));
  _publish(std::move(advance));
}

void Follower::_publish(std::shared_ptr<Advance> advance) {
  const View view = advance->changes ? std::make_shared<const Image>(std::move(advance->image)) : std::move(advance->before);
  bool first = false;
  bool answers_anew = false;
  {
    dannan::contract::Lock lock(_mutex);
    first = !_view;
    // The same view again is news to whoever was refused it.
    answers_anew = _view != view || !_unreadable.empty();
    _view = view;
    _at = advance->to;
    _unreadable.clear();
  }
  if (first) _logger.info(std::to_string(view->users().size()) + " users, " + std::to_string(view->groups().size()) + " groups");
  if (answers_anew) _changed();
  _end(Outcome<View>::success(view), false);
}

void Follower::_end(Outcome<View> outcome, bool try_again) {
  std::vector<Waiter> answered;
  std::vector<Waiter> dropped;
  bool begin = false;
  bool later = false;
  {
    dannan::contract::Lock lock(_mutex);
    answered = std::exchange(_waiting, {});
    if (_stopped) {
      dropped = std::exchange(_next, {});
      _running = false;
    } else if (_again) {
      _again = false;
      _waiting = std::exchange(_next, {});
      begin = true;
    } else {
      _running = false;
      later = try_again && !std::exchange(_trying_later, true);
    }
  }
  if (try_again) _logger.debug("the directory was not brought up to date: " + outcome.message);
  for (const auto& waiter : answered) waiter->finish(outcome);
  for (const auto& waiter : dropped) waiter->finish(Outcome<View>::failure(Fault::cancelled, kStopped));
  if (begin) _find_newest();
  if (later) _try_later();
}

void Follower::_try_later() {
  _schedule(kTryLater, [weak = weak_from_this()] {
    const auto self = weak.lock();
    if (!self) return;
    {
      dannan::contract::Lock lock(self->_mutex);
      self->_trying_later = false;
    }
    self->_advance(nullptr);
  });
}

}  // namespace lugh::directory
