//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/lease_turn.h"

#include <chrono>
#include <optional>
#include <stdexcept>
#include <utility>

namespace lugh::directory {

namespace {

using dagda::lease::Acquisition;

constexpr std::chrono::milliseconds kStepDeadline = std::chrono::seconds(5);
constexpr std::chrono::milliseconds kAskAgain{50};
constexpr std::chrono::milliseconds kTryLater = std::chrono::seconds(1);
constexpr std::chrono::milliseconds kSweep = std::chrono::seconds(5);
// How long a holder is gone before its turn is another's. Dagda's own ten minutes would hold up every sign-up that long, and a
// turn takes well under a second.
constexpr std::chrono::milliseconds kAbsence = std::chrono::minutes(1);

}  // namespace

LeaseTurn::LeaseTurn(std::shared_ptr<dannan::status::LogSink> log, dagda::Context& dagda, dannan::identity::NodeId self, std::string scope, std::string name,
                     Executor executor, dannan::contract::Schedule schedule)
    : _logger(std::move(log), "turn"),
      _dagda(dagda),
      _self(self),
      _scope(std::move(scope)),
      _name(std::move(name)),
      _executor(std::move(executor)),
      _schedule(std::move(schedule)) {}

void LeaseTurn::start() { _sweep(); }

void LeaseTurn::stop() {
  std::shared_ptr<Completion<Outcome<>>> waiter;
  {
    dannan::contract::Lock lock(_mutex);
    _stopped = true;
    waiter = std::exchange(_waiter, nullptr);
  }
  if (waiter) waiter->finish(Outcome<>::failure(Fault::cancelled, "this node is stopping"));
  _entrance.close();
}

bool LeaseTurn::_wanted() const { return _waiter && !_waiter->answered(); }

void LeaseTurn::take(Deadline deadline, Executor executor, Done<Outcome<>> done) {
  const auto waiter = Completion<Outcome<>>::start(
      deadline, std::move(executor),
      [self = shared_from_this(), done = std::move(done)](Outcome<> outcome) {
        if (!outcome.ok()) self->_missed();
        done(std::move(outcome));
      },
      [] { return Outcome<>::failure(Fault::timed_out, "another node had the turn, or too few nodes answered, until the deadline"); }, _schedule);
  bool begin = false;
  bool stopped = false;
  {
    dannan::contract::Lock lock(_mutex);
    if (_state == State::mine || _wanted()) throw std::logic_error("a turn is taken once at a time");
    stopped = _stopped;
    if (!stopped) {
      _waiter = waiter;
      begin = _state == State::idle;
      if (begin) _state = State::asking;
    }
  }
  if (stopped) waiter->finish(Outcome<>::failure(Fault::cancelled, "this node is stopping"));
  if (begin) _ask();
}

void LeaseTurn::give_back() {
  dagda::lease::Lease lease;
  {
    dannan::contract::Lock lock(_mutex);
    if (_state != State::mine) return;
    _state = State::giving_back;
    lease = _lease;
  }
  _release(lease);
}

void LeaseTurn::_missed() {
  {
    dannan::contract::Lock lock(_mutex);
    _waiter.reset();
  }
  // Taken as the deadline passed: the caller was told that it has no turn, and will not give one back.
  give_back();
}

void LeaseTurn::_ask() {
  _entrance.enter([&] {
    _dagda.leases().acquire(
        _scope, _name, kStepDeadline, _executor, [self = shared_from_this()](Acquisition got) { self->_asked(std::move(got)); }, 0, kAbsence);
  });
}

void LeaseTurn::_asked(Acquisition got) {
  const bool taken = got.outcome == Acquisition::Outcome::taken && got.lease;
  const bool held = got.outcome == Acquisition::Outcome::held && got.lease;
  const bool failed = got.outcome == Acquisition::Outcome::failed;
  std::shared_ptr<Completion<Outcome<>>> answered;
  bool wanted = false;
  {
    dannan::contract::Lock lock(_mutex);
    wanted = _wanted();
    if (taken && wanted) {
      _state = State::mine;
      _lease = *got.lease;
      answered = std::exchange(_waiter, nullptr);
    } else if (taken || held) {
      _state = State::giving_back;
    } else if (!wanted) {
      _state = State::idle;
    }
  }
  if (answered) return answered->finish(Outcome<>::success());
  if (taken || held) return _release(*got.lease);
  if (failed) _logger.debug("the turn " + _name + " was not taken: " + got.why);
  if (wanted) _later(failed ? kTryLater : kAskAgain, [](LeaseTurn& self) { self._ask_again(); });
}

void LeaseTurn::_ask_again() {
  {
    dannan::contract::Lock lock(_mutex);
    if (!_wanted()) {
      _state = State::idle;
      return;
    }
  }
  // Dagda asks its peers for the record on a read, and not on an acquire that another node's record refuses.
  _entrance.enter([&] { (void)_dagda.leases().read(_scope, _name); });
  _ask();
}

void LeaseTurn::_release(dagda::lease::Lease lease) {
  _entrance.enter([&] {
    _dagda.leases().release(_scope, _name, lease, kStepDeadline, _executor, [self = shared_from_this(), lease](dagda::lease::Release gone) {
      // Not this node's any more by the record it holds: an earlier release that landed after its answer, or a takeover.
      if (gone.released || gone.from_held_record) return self->_given_back();
      self->_logger.warn("the turn " + self->_name + " was not given back, and is tried again: " + gone.why);
      self->_later(kTryLater, [lease](LeaseTurn& turn) { turn._release(lease); });
    });
  });
}

void LeaseTurn::_given_back() {
  bool ask = false;
  {
    dannan::contract::Lock lock(_mutex);
    ask = _wanted() && !_stopped;
    _state = ask ? State::asking : State::idle;
  }
  if (ask) _ask();
}

void LeaseTurn::_sweep() {
  bool idle = false;
  {
    dannan::contract::Lock lock(_mutex);
    idle = _state == State::idle;
  }
  if (idle) {
    std::optional<dagda::lease::Lease> held;
    _entrance.enter([&] { held = _dagda.leases().read(_scope, _name); });
    bool left = held && held->holder == _self;
    if (left) {
      dannan::contract::Lock lock(_mutex);
      left = _state == State::idle;
      if (left) _state = State::giving_back;
    }
    if (left) {
      _logger.info("this node still had the turn " + _name + " from before, and gives it back");
      _release(*held);
    }
  }
  _later(kSweep, [](LeaseTurn& self) { self._sweep(); });
}

void LeaseTurn::_later(std::chrono::milliseconds after, std::function<void(LeaseTurn&)> step) {
  _schedule(after, [weak = weak_from_this(), step = std::move(step)] {
    const auto self = weak.lock();
    if (!self) return;
    {
      dannan::contract::Lock lock(self->_mutex);
      if (self->_stopped) return;
    }
    step(*self);
  });
}

}  // namespace lugh::directory
