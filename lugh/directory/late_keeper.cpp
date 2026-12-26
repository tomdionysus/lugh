//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/late_keeper.h"

#include <utility>

#include "lugh/core/steps.h"
#include "lugh/directory/image.h"

namespace lugh::directory {

namespace {

constexpr std::size_t kPageKeys = 256;

const char* why_text(LateData::Why why) {
  switch (why) {
    case LateData::Why::below_frontier:
      return "written before what the cluster has forgotten";
    case LateData::Why::after_end:
      return "not seen before its space ended";
    case LateData::Why::brought:
      return "brought by a returning member";
    case LateData::Why::no_entry:
      return "of a domain that nothing is known of";
    case LateData::Why::options_differ:
      return "written under settings that did not stand";
  }
  return "of an unknown kind";
}

// One that gives rights, and that nobody could tell from one taken away.
bool is_membership(const std::string& key) { return key.starts_with(kMembershipKeys); }

audit::Event left_out_event(const std::string& key) {
  // <group>/<user>/<instance>
  const auto rest = key.substr(kMembershipKeys.size());
  const auto group_end = rest.find('/');
  const auto group = rest.substr(0, group_end);
  const auto after = group_end == std::string::npos ? std::string() : rest.substr(group_end + 1);
  const auto user = after.substr(0, after.find('/'));
  return {"group.member.left_out", "system", group, {}, "user " + user + ": known only to a node long away, and may have been removed since"};
}

}  // namespace

LateKeeper::LateKeeper(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<audit::AuditLog> audit, LateData& late, std::string space)
    : _logger(std::move(log), "late-data"), _audit(std::move(audit)), _late(late), _space(std::move(space)) {}

void LateKeeper::settle(Deadline deadline, Executor executor, Done<Outcome<std::size_t>> done) {
  auto ours = std::make_shared<std::vector<LateData::Batch>>();
  for (auto& batch : _late.pending()) {
    if (_is_ours(batch)) ours->push_back(std::move(batch));
  }
  auto left = std::make_shared<std::size_t>(0);
  in_turn<LateData::Batch>(
      ours, 0,
      [self = shared_from_this(), deadline, executor, left](const LateData::Batch& batch, std::function<void()> next) {
        const auto then = [left, next = std::move(next)](bool taken) {
          if (!taken) ++*left;
          next();
        };
        self->_keep_from(std::make_shared<Work>(Work{batch.token, deadline, executor, then, {}}), "");
      },
      [executor, left, done = std::move(done)] { answer_now(executor, done, Outcome<std::size_t>::success(*left)); });
}

bool LateKeeper::_is_ours(const LateData::Batch& batch) {
  const bool can_be_kept = batch.why != LateData::Why::after_end && batch.why != LateData::Why::no_entry;
  if (can_be_kept && batch.space == _space) return true;
  {
    dannan::contract::Lock lock(_mutex);
    if (!_named.insert(batch.token).second) return false;
  }
  _logger.warn("late data waits for an operator: batch " + std::to_string(batch.token) + ", " + why_text(batch.why) +
               (batch.space.empty() ? "" : ", space " + batch.space));
  return false;
}

void LateKeeper::_keep_from(WorkPtr work, std::string after) {
  _late.keys(work->token, std::move(after), kPageKeys, work->deadline, work->executor, [self = shared_from_this(), work](Outcome<LateData::Page> page) {
    if (!page.ok()) return self->_leave(work, page.message);
    in_turn<LateData::Key>(
        std::make_shared<std::vector<LateData::Key>>(std::move(page.value.keys)), 0,
        [self, work](const LateData::Key& key, std::function<void()> next) {
          // The removal of a membership takes rights away, which is the safe side.
          const bool below_frontier_too = key.removal || !is_membership(key.key);
          self->_late.keep(work->token, key.key, below_frontier_too, work->deadline, work->executor,
                           [self, work, key = key.key, next = std::move(next)](Outcome<LateData::Kept> kept) {
                             // The keys after it wait for the next pass, which keeps these again to no effect.
                             if (!kept.ok()) return self->_leave(work, kept.message);
                             if (!kept.value.merged && kept.value.standing == LateData::Standing::below_frontier) work->left_out.push_back(key);
                             next();
                           });
        },
        [self, work, after = page.value.next] { after.empty() ? self->_audit_left_out(work) : self->_keep_from(work, after); });
  });
}

// Before the batch goes, so that nothing is left out without a word. A batch that is not taken after all is audited again.
void LateKeeper::_audit_left_out(WorkPtr work) {
  in_turn<std::string>(
      std::make_shared<std::vector<std::string>>(work->left_out), 0,
      [self = shared_from_this(), work](const std::string& key, std::function<void()> next) {
        self->_audit->record(left_out_event(key), work->deadline, work->executor, [self, work, next = std::move(next)](Status recorded) {
          if (!recorded.ok) return self->_leave(work, recorded.error);
          next();
        });
      },
      [self = shared_from_this(), work] { self->_take(work); });
}

void LateKeeper::_take(WorkPtr work) {
  _late.taken(work->token, work->deadline, work->executor, [self = shared_from_this(), work](Outcome<> taken) {
    if (!taken.ok()) return self->_leave(work, taken.message);
    self->_logger.info("late data taken: batch " + std::to_string(work->token) + ", " + std::to_string(work->left_out.size()) + " memberships left out");
    work->then(true);
  });
}

void LateKeeper::_leave(const WorkPtr& work, const std::string& why) {
  _logger.warn("late data is left for the next pass: batch " + std::to_string(work->token) + ": " + why);
  work->then(false);
}

}  // namespace lugh::directory
