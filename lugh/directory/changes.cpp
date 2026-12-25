//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/changes.h"

namespace lugh::directory {

namespace {

constexpr const char* kNotBegun = "there is no directory here yet: genesis makes it, or it comes from the other nodes";

}  // namespace

Outcome<Follower::View> begun(Outcome<Follower::View> view) {
  if (view.ok() && !view.value->has_begun()) return Outcome<Follower::View>::failure(Fault::unavailable, kNotBegun);
  return view;
}

Outcome<SharedGroup> live_group(const Read& read, const std::string& id, const std::optional<std::uint64_t>& expected) {
  return live<SharedGroup>(
      read, group_key(id), expected, read_group, [](const SharedGroup& group) { return version_of(encode(group)); }, kNoGroup,
      "the group has changed since it was read");
}

void remove_at(const Read& read, const std::string& key, std::vector<Write>& writes) {
  const auto found = read.find(key);
  if (found != read.end() && !found->second.values.empty()) writes.push_back({key, std::nullopt, found->second.seen});
}

bool Changes::Claims::take(const std::string& value) {
  if (_mine.contains(value)) return true;
  dannan::contract::Lock lock(_changes->_claimed_mutex);
  if (!_changes->_claimed.insert(value).second) return false;
  _mine.insert(value);
  return true;
}

void Changes::Claims::release() {
  if (_mine.empty()) return;
  dannan::contract::Lock lock(_changes->_claimed_mutex);
  for (const auto& value : _mine) _changes->_claimed.erase(value);
  _mine.clear();
}

Changes::Changes(std::shared_ptr<dannan::status::LogSink> log, Space& space, std::shared_ptr<Follower> follower, std::shared_ptr<audit::AuditLog> audit)
    : _logger(std::move(log), "directory"), _space(space), _follower(std::move(follower)), _audit_log(std::move(audit)) {}

void Changes::covered(bool unique, Deadline deadline, Executor executor, Done<Outcome<Follower::View>> done) const {
  if (!unique) return _follower->covered(deadline, std::move(executor), std::move(done));
  // The space has what the others hold first, and the view what the space has after.
  _space.caught_up(deadline, executor, [self = shared_from_this(), deadline, executor, done = std::move(done)](Outcome<Head> at) {
    if (!at.ok()) return done(Outcome<Follower::View>::from(at));
    self->_follower->covered(deadline, executor, done);
  });
}

void Changes::record(const audit::Actor& actor, std::string action, std::string subject, std::string detail, Executor executor, Then then) {
  // A failure is logged by the audit log itself; the change has been made.
  _audit_log->record(audit::Event{std::move(action), actor.id, std::move(subject), actor.source, std::move(detail)}, kAuditDeadline, std::move(executor),
                     [then = std::move(then)](Status) { then(); });
}

}  // namespace lugh::directory
