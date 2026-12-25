//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/posix_numbers.h"

#include <algorithm>
#include <chrono>
#include <string>
#include <utility>

#include "lugh/core/secure_bytes.h"
#include "lugh/directory/image.h"
#include "lugh/directory/shared_records.h"

namespace lugh::directory {

namespace {

constexpr Deadline kTurnDeadline = std::chrono::seconds(20);
constexpr Deadline kStepDeadline = std::chrono::seconds(5);
// This node has the turn, so a counter moves under it only when what another node wrote before arrives, or when two nodes each
// think they have it.
constexpr int kTries = 8;

using Answer = Outcome<std::uint32_t>;

struct Counter {
  std::string key;
  PosixNumbers::Range range;
  Stored stored;
  std::uint32_t next = 0;
  bool readable = true;
  bool moved = false;
  // What this batch last committed.
  SecureBuffer written = {};

  void read(Stored now) {
    stored = std::move(now);
    moved = false;
    readable = true;
    next = range.first;
    if (stored.values.empty()) return;
    const auto held = read_counter(stored.values);
    readable = held.has_value();
    // A range moved up since is honoured; moved down, nothing given out is given again.
    if (held) next = std::max(*held, range.first);
  }

  // Past the last, kept as one past it, so a wider range later goes on from there.
  Answer take() {
    if (!readable) return Answer::failure(Fault::failed, "the counter " + key + " does not decode");
    if (next > range.last) return Answer::failure(Fault::refused, "the POSIX numbers in the configured range are used up");
    moved = true;
    return Answer::success(next++);
  }

  // Whether the key holds what was committed here and nothing else: with its mark, no other write is the same.
  bool holds_own(const Stored& now) const { return now.values.size() == 1 && now.values.front() == written; }
};

}  // namespace

struct PosixNumbers::Batch {
  std::vector<Asked> asked;
  std::vector<Answer> answers;
  Counter users;
  Counter groups;

  void fail(Fault fault, const std::string& message) { answers.assign(asked.size(), Answer::failure(fault, message)); }
};

PosixNumbers::PosixNumbers(Space& space, std::shared_ptr<Turn> turn, dannan::crypto::Entropy& entropy, Executor executor, Range users, Range groups)
    : _space(space), _turn(std::move(turn)), _entropy(entropy), _executor(std::move(executor)), _users(users), _groups(groups) {}

void PosixNumbers::next_user(Executor executor, Done<Outcome<std::uint32_t>> done) { _ask({true, std::move(executor), std::move(done)}); }

void PosixNumbers::next_group(Executor executor, Done<Outcome<std::uint32_t>> done) { _ask({false, std::move(executor), std::move(done)}); }

void PosixNumbers::_ask(Asked asked) {
  {
    dannan::contract::Lock lock(_mutex);
    _waiting.push_back(std::move(asked));
    if (std::exchange(_running, true)) return;
  }
  _take_turn();
}

std::vector<PosixNumbers::Asked> PosixNumbers::_all_waiting() {
  dannan::contract::Lock lock(_mutex);
  return std::exchange(_waiting, {});
}

void PosixNumbers::_take_turn() {
  _turn->take(kTurnDeadline, _executor, [self = shared_from_this()](Outcome<> mine) {
    auto batch = std::make_shared<Batch>();
    batch->asked = self->_all_waiting();
    batch->users = {std::string(kUserNumberKey), self->_users, {}};
    batch->groups = {std::string(kGroupNumberKey), self->_groups, {}};
    if (mine.ok()) return self->_count(std::move(batch), kTries);
    batch->fail(mine.fault, "no POSIX number could be given: " + mine.message);
    self->_end(std::move(batch));
  });
}

void PosixNumbers::_count(std::shared_ptr<Batch> batch, int tries) {
  const auto failed = [self = shared_from_this(), batch](const auto& why) {
    self->_give_nobody(batch, undecided(why.fault) ? why.fault : Fault::failed, "the POSIX counters could not be read: " + why.message);
  };
  _space.caught_up(kStepDeadline, _executor, [=, self = shared_from_this()](Outcome<Head> at) {
    if (!at.ok()) return failed(at);
    self->_space.read(at.value, batch->users.key, kStepDeadline, self->_executor, [=, head = at.value](Outcome<Stored> users) {
      if (!users.ok()) return failed(users);
      batch->users.read(std::move(users.value));
      self->_space.read(head, batch->groups.key, kStepDeadline, self->_executor, [=](Outcome<Stored> groups) {
        if (!groups.ok()) return failed(groups);
        batch->groups.read(std::move(groups.value));
        self->_give(batch, tries);
      });
    });
  });
}

void PosixNumbers::_give(std::shared_ptr<Batch> batch, int tries) {
  batch->answers.clear();
  for (const auto& asked : batch->asked) batch->answers.push_back((asked.for_user ? batch->users : batch->groups).take());

  std::vector<Write> writes;
  for (auto* counter : {&batch->users, &batch->groups}) {
    if (!counter->moved) continue;
    std::uint64_t mark = 0;
    for (const auto byte : random_bytes(_entropy, 8)) mark = (mark << 8) | static_cast<unsigned char>(byte);
    counter->written = encode_counter(counter->next, mark);
    writes.push_back({counter->key, counter->written, counter->stored.seen});
  }
  if (writes.empty()) {
    _turn->give_back();
    return _end(std::move(batch));
  }
  auto self = shared_from_this();
  _space.commit(std::move(writes), kStepDeadline, _executor, [=](Outcome<Committed> committed) {
    if (committed.fault == Fault::conflict && tries > 1) return self->_count(batch, tries - 1);
    // Not known to be counted where the next holder of the turn will look, so given to nobody: at worst a number is passed over.
    if (!committed.ok()) {
      return self->_give_nobody(batch, undecided(committed.fault) ? committed.fault : Fault::failed,
                                "the POSIX counters could not be moved on: " + committed.message);
    }
    if (!committed.value.safe) return self->_give_nobody(batch, Fault::unavailable, "too few nodes answered to give a POSIX number");
    self->_confirm(batch, tries);
  });
}

void PosixNumbers::_confirm(std::shared_ptr<Batch> batch, int tries) {
  auto self = shared_from_this();
  const auto failed = [=](const auto& why) {
    self->_give_nobody(batch, undecided(why.fault) ? why.fault : Fault::failed, "the POSIX counters could not be read again: " + why.message);
  };
  _space.caught_up(kStepDeadline, _executor, [=](Outcome<Head> at) {
    if (!at.ok()) return failed(at);
    self->_space.read(at.value, batch->users.key, kStepDeadline, self->_executor, [=, head = at.value](Outcome<Stored> users) {
      if (!users.ok()) return failed(users);
      const bool users_own = !batch->users.moved || batch->users.holds_own(users.value);
      self->_space.read(head, batch->groups.key, kStepDeadline, self->_executor, [=](Outcome<Stored> groups) {
        if (!groups.ok()) return failed(groups);
        if (users_own && (!batch->groups.moved || batch->groups.holds_own(groups.value))) {
          self->_turn->give_back();
          return self->_end(batch);
        }
        if (tries > 1) return self->_count(batch, tries - 1);
        self->_give_nobody(batch, Fault::unavailable, "other nodes are giving POSIX numbers at the same moment");
      });
    });
  });
}

void PosixNumbers::_give_nobody(std::shared_ptr<Batch> batch, Fault fault, const std::string& message) {
  batch->fail(fault, message);
  _turn->give_back();
  _end(std::move(batch));
}

void PosixNumbers::_end(std::shared_ptr<Batch> batch) {
  bool more = false;
  {
    dannan::contract::Lock lock(_mutex);
    more = !_waiting.empty();
    _running = more;
  }
  for (std::size_t i = 0; i < batch->asked.size(); ++i) answer_now(batch->asked[i].executor, std::move(batch->asked[i].done), std::move(batch->answers[i]));
  if (more) _take_turn();
}

}  // namespace lugh::directory
