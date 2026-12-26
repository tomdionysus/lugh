//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/claimant.h"

#include <algorithm>
#include <optional>
#include <utility>
#include <vector>

#include "dannan/identity/random_id.h"
#include "lugh/apps/shared_app.h"
#include "lugh/core/steps.h"

namespace lugh::directory {

namespace {

struct ClaimMarkTag {};

constexpr const char* kUserKind = "user";
constexpr const char* kEmailKind = "email";
constexpr const char* kGroupKind = "group";
constexpr const char* kPrefixKind = "prefix";
constexpr Deadline kPassDeadline = std::chrono::seconds(30);
constexpr std::chrono::milliseconds kFirstWait = std::chrono::seconds(1);
constexpr std::chrono::milliseconds kLongestWait = std::chrono::seconds(30);
constexpr const char* kSettleLate = "the names were not all settled within the deadline";

Claimed& claimed_of(SharedUser& user, const std::string& kind) { return kind == kEmailKind ? user.email : user.name; }
Claimed& claimed_of(SharedGroup& group, const std::string&) { return group.name; }
Claimed& claimed_of(apps::SharedApp& app, const std::string&) { return app.prefix; }

std::string key_of(const std::string& kind, const std::string& id) {
  if (kind == kGroupKind) return group_key(id);
  return kind == kPrefixKind ? app_key(id) : user_key(id);
}

std::string loss_of(const std::string& kind) {
  if (kind == kEmailKind) return "user.email_lost";
  if (kind == kPrefixKind) return "app.prefix_lost";
  return kind == kGroupKind ? "group.name_lost" : "user.name_lost";
}

std::string decided_key(const std::string& kind, const std::string& value) { return kind + "/" + value; }
std::string claim_text(const std::string& id, const std::string& mark) { return id + "/" + mark; }

// Whether a live record has or wants the value.
bool is_asked_for(const Image& image, const std::string& kind, const std::string& value) {
  const auto anyones = [](const auto& found) { return found.record != nullptr || found.ambiguous; };
  if (kind == kEmailKind) return anyones(image.user_by_email(value));
  if (kind == kGroupKind) return anyones(image.group_by_name(value));
  // A prefix never changes, so there is none to go back to.
  return kind == kPrefixKind || anyones(image.user_by_name(value));
}

}  // namespace

Claimant::Claimant(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<Changes> changes, std::shared_ptr<Follower> follower, Decided& decided,
                   const dannan::contract::WallClock& wall, dannan::crypto::Entropy& entropy, Executor executor, dannan::contract::Schedule schedule,
                   std::shared_ptr<PosixNumbers> numbers)
    : _logger(std::move(log), "claimant"),
      _changes(std::move(changes)),
      _follower(std::move(follower)),
      _decided(decided),
      _wall(wall),
      _entropy(entropy),
      _executor(std::move(executor)),
      _schedule(std::move(schedule)),
      _numbers(std::move(numbers)) {}

void Claimant::wake() {
  {
    dannan::contract::Lock lock(_mutex);
    if (_stopped) return;
    _wait = kFirstWait;
    if (_running) {
      _again = true;
      return;
    }
    _running = true;
    ++_alarm;
  }
  _pass();
}

void Claimant::stop() {
  dannan::contract::Lock lock(_mutex);
  _stopped = true;
}

void Claimant::_pass() {
  settle(kPassDeadline, _executor, [self = shared_from_this()](Outcome<std::size_t> left) { self->_passed(left); });
}

void Claimant::_passed(const Outcome<std::size_t>& left) {
  std::chrono::milliseconds wait{};
  std::uint64_t alarm = 0;
  bool again = false;
  {
    dannan::contract::Lock lock(_mutex);
    again = std::exchange(_again, false) && !_stopped;
    if (!again) {
      _running = false;
      if (_stopped || (left.ok() && left.value == 0)) return;
      wait = _wait;
      _wait = std::min(_wait * 2, kLongestWait);
      alarm = ++_alarm;
    }
  }
  if (again) return _pass();
  _schedule(wait, [weak = weak_from_this(), alarm] {
    if (const auto self = weak.lock()) self->_ring(alarm);
  });
}

void Claimant::_ring(std::uint64_t alarm) {
  {
    dannan::contract::Lock lock(_mutex);
    if (_stopped || _running || alarm != _alarm) return;
    _running = true;
  }
  _pass();
}

void Claimant::settle(Deadline deadline, Executor executor, Done<Outcome<std::size_t>> done) {
  using Answer = Outcome<std::size_t>;
  auto answer = answering<std::size_t>(deadline, executor, std::move(done), kSettleLate);
  _follower->covered(deadline, executor, [self = shared_from_this(), deadline, executor, answer](Outcome<Follower::View> seen) {
    const auto view = begun(std::move(seen));
    if (!view.ok()) return answer->finish(Answer::from(view));
    auto matters = std::make_shared<std::vector<MatterPtr>>();
    const auto add = [&](const std::string& key, const std::string& id, const char* kind) {
      matters->push_back(std::make_shared<const Matter>(Matter{key, id, kind, answered(answer), deadline, executor}));
    };
    for (const auto& key : view.value->claiming()) {
      if (key.starts_with(kGroupKeys)) {
        add(key, key.substr(std::string(kGroupKeys).size()), kGroupKind);
      } else if (key.starts_with(kAppKeys)) {
        add(key, key.substr(std::string(kAppKeys).size()), kPrefixKind);
      } else {
        const auto id = key.substr(std::string(kUserKeys).size());
        add(key, id, kUserKind);
        add(key, id, kEmailKind);
      }
    }
    in_turn<MatterPtr>(
        matters, 0,
        [self, answer](const MatterPtr& matter, std::function<void()> next) {
          if (answer->answered()) return;
          self->_settle(matter, std::move(next));
        },
        [self, deadline, executor, answer] {
          if (answer->answered()) return;
          self->_give_numbers(deadline, executor, [self, deadline, executor, answer](bool wait) {
            self->_follower->covered(deadline, executor, [answer, wait](Outcome<Follower::View> after) {
              answer->finish(after.ok() ? Answer::success(after.value->claiming().size() + (wait ? 1 : 0)) : Answer::from(after));
            });
          });
        });
  });
}

void Claimant::_give_numbers(Deadline deadline, Executor executor, std::function<void(bool wait)> then) {
  if (!_numbers) return then(false);
  _numbers->give(audit::Actor{"system", ""}, deadline, executor, [self = shared_from_this(), then = std::move(then)](PosixNumbers::Pass pass) {
    const bool wait = !pass.outcome.ok() && pass.outcome.fault != Fault::refused;
    if (wait) self->_logger.debug("POSIX numbers are still to be given: " + pass.outcome.message);
    then(wait);
  });
}

// What is being given up goes first: a value wanted again must not be asked for while its old claim is half gone.
void Claimant::_settle(MatterPtr matter, Then then) {
  _look(matter, [self = shared_from_this(), matter, then = std::move(then)](Outcome<Seen> seen) {
    if (!seen.ok() || seen.value.presence != Presence::live) return then();
    const auto claimed = seen.value.claimed;
    self->_finish_leaving(matter, claimed, [self, matter, claimed, then] {
      if (claimed.claim() == Claim::unconfirmed) return self->_claim(matter, claimed.value, [self, matter, then] { self->_begin_leaving(matter, then); });
      if (!claimed.outgrown().empty()) return self->_begin_leaving(matter, then);
      then();
    });
  });
}

void Claimant::_finish_leaving(MatterPtr matter, const Claimed& claimed, Then then) {
  in_turn<Holding>(
      std::make_shared<std::vector<Holding>>(claimed.leaving()), 0,
      [self = shared_from_this(), matter](const Holding& holding, std::function<void()> next) {
        self->_decided.change(
            decided_key(matter->kind, holding.value), claim_text(matter->id, holding.mark), std::nullopt, matter->deadline, matter->executor,
            [self, matter, holding, next = std::move(next)](Decided::Answer answer) {
              // Declined, it is not there: another pass has removed it, and somebody else may have the value.
              if (answer.result != Decided::Result::done && answer.result != Decided::Result::declined) return next();
              self->_edit(matter, [holding](Claimed& now, Stamp stamp, const Image&) { now.left(holding, stamp); }, [next](Outcome<Seen>) { next(); });
            });
      },
      std::move(then));
}

void Claimant::_claim(MatterPtr matter, std::string value, Then then) {
  const Holding wanted{value, _new_mark()};
  _decided.change(decided_key(matter->kind, value), std::nullopt, claim_text(matter->id, wanted.mark), matter->deadline, matter->executor,
                  [self = shared_from_this(), matter, wanted, then = std::move(then)](Decided::Answer answer) {
                    // Written even if the record was renamed meanwhile: a claim to give up, not one that nobody remembers.
                    if (answer.result == Decided::Result::done) return self->_hold(matter, wanted, [then](Outcome<Kept>) { then(); });
                    if (answer.result != Decided::Result::declined || !answer.stands) return then();
                    const auto end = answer.stands->rfind('/');
                    if (end == std::string::npos) {
                      self->_logger.warn("the claim to a " + matter->kind + " is not one this node can read; " + matter->id + " waits");
                      return then();
                    }
                    self->_answer_standing(matter, {answer.stands->substr(0, end), {wanted.value, answer.stands->substr(end + 1)}, *answer.stands}, then);
                  });
}

void Claimant::_answer_standing(MatterPtr matter, Standing standing, Then then) {
  if (standing.id == matter->id) {
    return _hold(matter, standing.holding, [self = shared_from_this(), matter, standing, then = std::move(then)](Outcome<Kept> kept) {
      if (!kept.ok() || kept.value == Kept::yes || kept.value == Kept::no_record) return then();
      self->_replace(matter, standing, then);
    });
  }
  const auto other = _matter_of(*matter, standing.id);
  _look(other, [self = shared_from_this(), matter, other, standing, then = std::move(then)](Outcome<Seen> seen) {
    // Not here, it has still to arrive.
    if (!seen.ok() || seen.value.presence == Presence::absent) return then();
    if (seen.value.presence == Presence::removed) return self->_replace(matter, standing, then);
    if (seen.value.claimed.value == standing.holding.value) return self->_lose(matter, standing.holding.value, then);
    // It is told of this claim first, which it may never have heard it was given.
    self->_hold(other, standing.holding, [self, matter, other, standing, then](Outcome<Kept> kept) {
      if (!kept.ok() || kept.value == Kept::no_record) return then();
      if (kept.value == Kept::given_up) return self->_replace(matter, standing, then);
      self->_replace(matter, standing, then);  // RED: the other is not told that it is leaving
    });
  });
}

// Its record says that the claim is leaving before the claim goes, so that it never counts on one it has not got.
void Claimant::_let_go(MatterPtr other, MatterPtr matter, Standing standing, Then then) {
  _edit(
      other,
      [holding = standing.holding](Claimed& now, Stamp stamp, const Image&) {
        const auto kept = now.kept();
        if (std::find(kept.begin(), kept.end(), holding) != kept.end()) now.leave(holding, stamp);
      },
      [self = shared_from_this(), matter, standing, then = std::move(then)](Outcome<Seen> seen) {
        if (!seen.ok()) return then();
        const auto leaving = seen.value.claimed.leaving();
        // Not there when it has gone back to the value meanwhile: the next pass finds this one lost.
        if (std::find(leaving.begin(), leaving.end(), standing.holding) == leaving.end()) return then();
        self->_replace(matter, standing, then);
      });
}

void Claimant::_replace(MatterPtr matter, Standing standing, Then then) {
  const Holding wanted{standing.holding.value, _new_mark()};
  _decided.change(decided_key(matter->kind, wanted.value), standing.text, claim_text(matter->id, wanted.mark), matter->deadline, matter->executor,
                  [self = shared_from_this(), matter, wanted, then = std::move(then)](Decided::Answer answer) {
                    if (answer.result != Decided::Result::done) return then();
                    self->_hold(matter, wanted, [then](Outcome<Kept>) { then(); });
                  });
}

void Claimant::_begin_leaving(MatterPtr matter, Then then) {
  _edit(
      matter,
      [](Claimed& now, Stamp stamp, const Image&) {
        for (const auto& holding : now.outgrown()) now.leave(holding, stamp);
      },
      [then = std::move(then)](Outcome<Seen>) { then(); });
}

void Claimant::_hold(MatterPtr matter, Holding holding, std::function<void(Outcome<Kept>)> then) {
  _edit(
      matter, [holding](Claimed& now, Stamp stamp, const Image&) { now.hold(holding, stamp); },
      [holding, then = std::move(then)](Outcome<Seen> seen) {
        if (!seen.ok()) return then(Outcome<Kept>::from(seen));
        if (seen.value.presence != Presence::live) return then(Outcome<Kept>::success(Kept::no_record));
        if (seen.value.claimed.is_given_up(holding)) return then(Outcome<Kept>::success(Kept::given_up));
        for (const auto& leaving : seen.value.claimed.leaving())
          if (leaving == holding) return then(Outcome<Kept>::success(Kept::leaving));
        then(Outcome<Kept>::success(Kept::yes));
      });
}

void Claimant::_lose(MatterPtr matter, std::string value, Then then) {
  _edit(
      matter,
      [value = std::move(value), kind = matter->kind](Claimed& now, Stamp stamp, const Image& image) {
        if (now.value != value || now.claim() != Claim::unconfirmed) return;
        for (const auto& holding : now.kept()) {
          // RED: only to one that another asks for.
          if (is_asked_for(image, kind, holding.value)) return now.set(holding.value, stamp);
        }
        now.lose(stamp);
      },
      [then = std::move(then)](Outcome<Seen>) { then(); });
}

void Claimant::_look(MatterPtr matter, std::function<void(Outcome<Seen>)> then) { _edit(std::move(matter), nullptr, std::move(then)); }

void Claimant::_edit(MatterPtr matter, Apply apply, std::function<void(Outcome<Seen>)> then) {
  auto change = std::make_shared<Changes::Change<Seen>>();
  change->actor = audit::Actor{"system", ""};
  change->keys = [key = matter->key](const Image&) { return std::vector<std::string>{key}; };
  change->judge = [self = shared_from_this(), matter, apply = std::move(apply)](const Image& image, const Read& read) {
    Changes::Judged<Seen> judged;
    const auto judge = [&](auto held) {
      if (!held.ok()) {
        judged.outcome = Outcome<Seen>::from(held);
        return;
      }
      judged.outcome = Outcome<Seen>::success();
      auto& seen = judged.outcome.value;
      if (!held.value) return;
      auto& record = *held.value;
      auto& claimed = claimed_of(record, matter->kind);
      seen.presence = record.is_removed() && matter->kind != kPrefixKind ? Presence::removed : Presence::live;
      if (seen.presence == Presence::live && apply) {
        const auto before = claimed;
        const auto stamp = record.next_stamp(self->_wall.unix_us());
        apply(claimed, stamp, image);
        const bool lost = claimed.claim() == Claim::lost;
        const bool was_lost = before.claim() == Claim::lost;
        const bool went_back = claimed.value != before.value;
        // Its name, and whether that is lost, are part of the record as its readers see it. The rest of this is not.
        if (lost != was_lost || went_back) record.touch(stamp);
        if (claimed != before) judged.writes.push_back({matter->key, encode(record), read.at(matter->key).seen});
        if ((lost && !was_lost) || went_back) {
          judged.action = loss_of(matter->kind);
          judged.subject = matter->id;
          judged.detail = went_back ? before.value + ", and is " + claimed.value + " again" : claimed.value;
        }
      }
      seen.claimed = claimed;
    };
    if (matter->kind == kGroupKind) {
      judge(held_at<SharedGroup>(read, matter->key, read_group));
    } else if (matter->kind == kPrefixKind) {
      judge(held_at<apps::SharedApp>(read, matter->key, apps::read_app));
    } else {
      judge(held_at<SharedUser>(read, matter->key, read_user));
    }
    return judged;
  };
  change->over = matter->over;
  change->deadline = matter->deadline;
  change->executor = matter->executor;
  change->done = [self = shared_from_this(), matter, then = std::move(then)](Outcome<Seen> outcome) {
    if (!outcome.ok()) self->_logger.warn("the claims of " + matter->key + " wait for the next pass: " + outcome.message);
    then(std::move(outcome));
  };
  _changes->make(std::move(change));
}

Claimant::MatterPtr Claimant::_matter_of(const Matter& like, const std::string& id) {
  auto other = like;
  other.id = id;
  other.key = key_of(like.kind, id);
  return std::make_shared<const Matter>(std::move(other));
}

std::string Claimant::_new_mark() const { return dannan::identity::to_string(dannan::identity::RandomId<ClaimMarkTag>::random(_entropy)); }

}  // namespace lugh::directory
