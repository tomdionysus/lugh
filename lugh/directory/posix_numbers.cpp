//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/posix_numbers.h"

#include <algorithm>
#include <charconv>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

#include "lugh/core/steps.h"
#include "lugh/core/waits.h"

namespace lugh::directory {

namespace {

// How often a counter that others are moving is asked for before it is left for the next pass.
constexpr int kMostTries = 8;
constexpr const char* kUsedUp = "the POSIX numbers in the configured range are used up";
constexpr const char* kContended = "other nodes are giving POSIX numbers at the same moment";

struct Counter {
  std::uint32_t next = 0;
  // The record the number before `next` was given to.
  std::string given_to;
};

std::optional<std::uint32_t> read_number(std::string_view text) {
  std::uint32_t out = 0;
  const auto* end = text.data() + text.size();
  const auto [at, error] = std::from_chars(text.data(), end, out);
  if (error != std::errc() || at != end || out == 0) return std::nullopt;
  return out;
}

std::optional<Counter> read_counter_text(const std::string& text) {
  const auto slash = text.find('/');
  if (slash == std::string::npos || slash + 1 == text.size()) return std::nullopt;
  const auto next = read_number(std::string_view(text).substr(0, slash));
  if (!next) return std::nullopt;
  return Counter{*next, text.substr(slash + 1)};
}

Outcome<> unread(const std::string& key) { return Outcome<>::failure(Fault::failed, "this node cannot read what was decided at " + key); }
Outcome<> undecided_yet(const std::string& key, const Decided::Answer& answer) {
  if (answer.result == Decided::Result::unknown) return Outcome<>::failure(Fault::timed_out, "whether " + key + " was decided is not known");
  if (const auto waits = waits_of(Fault::unavailable, answer.why)) return waiting_for(*waits);
  return Outcome<>::failure(Fault::unavailable, key + " is not decided: " + answer.why);
}

// One past the highest number within the range that any of them has; the start of the range when none has one.
template <typename Record>
std::uint64_t past(const std::vector<Record>& records, PosixNumbers::Range range) {
  std::uint64_t next = range.first;
  for (const auto& record : records) {
    if (record.posix_number && *record.posix_number >= range.first && *record.posix_number <= range.last)
      next = std::max(next, std::uint64_t{*record.posix_number} + 1);
  }
  return next;
}

}  // namespace

struct PosixNumbers::Kind {
  std::string name;
  bool people = false;
  Range range;
  // The least number to give, whatever the counter says.
  std::uint64_t least = 0;
  std::vector<Unnumbered> waiting;

  std::string counter_key() const { return "number/" + name; }
  std::string number_key(const std::string& id) const { return "number_of/" + name + "/" + id; }
  std::string record_key(const std::string& id) const { return people ? user_key(id) : group_key(id); }
};

struct PosixNumbers::Run {
  audit::Actor actor;
  Deadline deadline;
  Executor executor;
  Kind users;
  Kind groups;
  Pass pass;
};

PosixNumbers::PosixNumbers(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<Changes> changes, std::shared_ptr<Follower> follower, Decided& decided,
                           const dannan::contract::WallClock& wall, Range users, Range groups)
    : _logger(std::move(log), "posix"),
      _changes(std::move(changes)),
      _follower(std::move(follower)),
      _decided(decided),
      _wall(wall),
      _users(users),
      _groups(groups) {}

// Oldest first.
template <typename Record>
std::vector<PosixNumbers::Unnumbered> PosixNumbers::_unnumbered(std::vector<Record> records) {
  std::erase_if(records, [](const Record& record) { return record.posix_number.has_value(); });
  std::stable_sort(records.begin(), records.end(), [](const Record& a, const Record& b) { return a.created < b.created; });
  std::vector<Unnumbered> out;
  for (auto& record : records) out.push_back({std::move(record.id), record.number_lost});
  return out;
}

bool PosixNumbers::_is_open(const Unnumbered& one, const std::optional<std::string>& decided) {
  return !decided || (one.lost && *decided == std::to_string(*one.lost));
}

void PosixNumbers::give(audit::Actor actor, Deadline deadline, Executor executor, Done<Pass> done) {
  _follower->covered(
      deadline, executor, [self = shared_from_this(), actor = std::move(actor), deadline, executor, done = std::move(done)](Outcome<Follower::View> seen) {
        const auto view = begun(std::move(seen));
        if (!view.ok()) return done(Pass{{}, Outcome<>::from(view)});
        auto users = view.value->users();
        std::erase_if(users, [](const User& user) { return user.kind != directory::Kind::person; });
        auto groups = view.value->groups();
        auto run = std::make_shared<Run>(Run{actor, deadline, executor, {}, {}, {}});
        run->users = {"user", true, self->_users, past(users, self->_users), _unnumbered(std::move(users))};
        run->groups = {"group", false, self->_groups, past(groups, self->_groups), _unnumbered(std::move(groups))};
        self->_give_kind(run, run->users, [self, run, done](Outcome<> given) {
          // Used up, that is the people's range alone.
          if (!given.ok() && given.fault != Fault::refused) return done(Pass{run->pass.numbered, std::move(given)});
          self->_give_kind(run, run->groups, [run, done, given](Outcome<> after) { done(Pass{run->pass.numbered, after.ok() ? given : std::move(after)}); });
        });
      });
}

void PosixNumbers::_give_kind(RunPtr run, const Kind& kind, Then then) {
  auto waiting = std::make_shared<std::vector<Unnumbered>>(kind.waiting);
  in_turn<Unnumbered>(
      waiting, 0,
      [self = shared_from_this(), run, &kind, then](const Unnumbered& one, std::function<void()> next) {
        self->_number(run, kind, one, [self, run, &kind, then, next = std::move(next)](Outcome<> given) {
          if (given.ok()) return next();
          if (given.fault == Fault::refused && !(kind.people ? self->_users_said : self->_groups_said).exchange(true))
            self->_logger.warn("no more " + kind.name + "s are numbered: " + given.message);
          then(std::move(given));
        });
      },
      [then] { then(Outcome<>::success()); });
}

void PosixNumbers::_number(RunPtr run, const Kind& kind, Unnumbered one, Then then) {
  const auto key = kind.number_key(one.id);
  _decided.read(key, run->deadline, run->executor, [self = shared_from_this(), run, &kind, one, key, then = std::move(then)](Decided::Answer answer) {
    if (answer.result != Decided::Result::done) return then(undecided_yet(key, answer));
    if (!_is_open(one, answer.stands)) {
      const auto number = read_number(*answer.stands);
      return number ? self->_write(run, kind, one, *number, then) : then(unread(key));
    }
    const auto counter = kind.counter_key();
    self->_decided.read(counter, run->deadline, run->executor, [self, run, &kind, one, decided = answer.stands, counter, then](Decided::Answer count) {
      if (count.result != Decided::Result::done) return then(undecided_yet(counter, count));
      self->_count(run, kind, one, decided, count.stands, kMostTries, then);
    });
  });
}

void PosixNumbers::_count(RunPtr run, const Kind& kind, Unnumbered one, std::optional<std::string> decided, std::optional<std::string> counted, int tries,
                          Then then) {
  const auto key = kind.counter_key();
  std::uint64_t number = kind.least;
  if (counted) {
    const auto counter = read_counter_text(*counted);
    if (!counter) return then(unread(key));
    // Counted for them by another node, or by this one, which did not hear so. Not from a counter behind the directory: that number
    // may be somebody's.
    if (counter->given_to == one.id && counter->next > kind.least && counter->next - 1 <= kind.range.last)
      return _decide(std::move(run), kind, std::move(one), std::move(decided), counter->next - 1, std::move(then));
    number = std::max(number, std::uint64_t{counter->next});
  }
  if (number > kind.range.last) return then(Outcome<>::failure(Fault::refused, kUsedUp));
  if (tries == 0) return then(Outcome<>::failure(Fault::unavailable, kContended));
  const auto to = std::to_string(number + 1) + "/" + one.id;
  _decided.change(key, counted, to, run->deadline, run->executor,
                  [self = shared_from_this(), run, &kind, one, decided, key, number, tries, then = std::move(then)](Decided::Answer answer) {
                    if (answer.result == Decided::Result::done) return self->_decide(run, kind, one, decided, static_cast<std::uint32_t>(number), then);
                    if (answer.result == Decided::Result::declined) return self->_count(run, kind, one, decided, answer.stands, tries - 1, then);
                    then(undecided_yet(key, answer));
                  });
}

void PosixNumbers::_decide(RunPtr run, const Kind& kind, Unnumbered one, std::optional<std::string> decided, std::uint32_t number, Then then) {
  const auto key = kind.number_key(one.id);
  _decided.change(key, decided, std::to_string(number), run->deadline, run->executor,
                  [self = shared_from_this(), run, &kind, one, key, number, then = std::move(then)](Decided::Answer answer) {
                    if (answer.result == Decided::Result::done) return self->_write(run, kind, one, number, then);
                    if (answer.result != Decided::Result::declined) return then(undecided_yet(key, answer));
                    // It moved under this node, and not to a number of theirs: the next pass counts the same one for them again.
                    if (_is_open(one, answer.stands)) return then(Outcome<>::failure(Fault::unavailable, kContended));
                    // Another node decided first, and the number counted here is passed over.
                    const auto theirs = read_number(*answer.stands);
                    if (!theirs) return then(unread(key));
                    self->_write(run, kind, one, *theirs, then);
                  });
}

void PosixNumbers::_write(RunPtr run, const Kind& kind, Unnumbered one, std::uint32_t number, Then then) {
  auto change = std::make_shared<Changes::Change<bool>>();
  change->actor = run->actor;
  const auto key = kind.record_key(one.id);
  const auto instead = one.lost ? " " + std::to_string(number) + " instead of " + std::to_string(*one.lost) + ", which is an older one's" : std::string();
  change->keys = [key](const Image&) { return std::vector<std::string>{key}; };
  change->judge = [self = shared_from_this(), people = kind.people, one, key, number, instead](const Image&, const Read& read) {
    Changes::Judged<bool> judged;
    const auto judge = [&](auto held) {
      if (!held.ok()) {
        judged.outcome = Outcome<bool>::from(held);
        return;
      }
      // Removed since, or numbered by another node: there is nothing to write.
      judged.outcome = Outcome<bool>::success(false);
      if (!held.value || held.value->is_removed() || held.value->posix_number.value != one.lost) return;
      const auto stamp = held.value->next_stamp(self->_wall.unix_us());
      held.value->posix_number.set(number, stamp);
      held.value->touch(stamp);
      judged.outcome.value = true;
      judged.writes.push_back({key, encode(*held.value), read.at(key).seen});
      judged.action = people ? "user.update" : "group.update";
      judged.subject = one.id;
      judged.detail = "POSIX number" + instead;
    };
    if (people) {
      judge(held_at<SharedUser>(read, key, read_user));
    } else {
      judge(held_at<SharedGroup>(read, key, read_group));
    }
    return judged;
  };
  // The pass has no answer of its own that could come first: each step has the deadline.
  change->over = [] { return false; };
  change->deadline = run->deadline;
  change->executor = run->executor;
  change->done = [self = shared_from_this(), run, &kind, id = one.id, instead, then = std::move(then)](Outcome<bool> written) {
    if (written.ok() && written.value) {
      ++(kind.people ? run->pass.numbered.users : run->pass.numbered.groups);
      if (!instead.empty()) self->_logger.warn(kind.name + " " + id + " has the POSIX number" + instead + ": files it made still have the old one");
    }
    then(Outcome<>::from(written));
  };
  _changes->make(std::move(change));
}

}  // namespace lugh::directory
