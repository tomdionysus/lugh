//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "dannan/contract/thread_safety.h"
#include "dannan/status/log.h"
#include "lugh/audit/audit_log.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/core/steps.h"
#include "lugh/directory/follower.h"
#include "lugh/directory/shared_records.h"
#include "lugh/directory/space.h"

namespace lugh::directory {

// Whether a change that was made stands on this node and is still owed to the others: no majority of the nodes was seen to hold
// it. Its outcome is a success that says so in its message; every other success has none.
template <typename T>
bool owed(const Outcome<T>& made) {
  return made.ok() && !made.message.empty();
}
inline constexpr const char* kOwed = "made on this node, and not yet seen to be held by most of the others";

inline constexpr const char* kChangeLate = "the directory did not answer within the deadline; the change may yet be made";
inline constexpr const char* kNoGroup = "no such group";
// What the audit log, and whatever else is told of it, is given once a change has been made.
inline constexpr Deadline kAuditDeadline = std::chrono::seconds(30);

// What a change read, by key.
using Read = std::map<std::string, Stored>;

// `view`, unless it is of a space with no directory in it.
Outcome<Follower::View> begun(Outcome<Follower::View> view);

// Answered from the view as it stands.
template <typename T, typename Ask>
void answer_from(const Follower& follower, Executor executor, Done<Outcome<T>> done, Ask ask) {
  const auto view = begun(follower.current());
  answer_now(executor, std::move(done), view.ok() ? ask(*view.value) : Outcome<T>::from(view));
}

template <typename T>
std::function<bool()> answered(std::shared_ptr<Completion<Outcome<T>>> answer) {
  return [answer] { return answer->answered(); };
}

template <typename T>
Done<Outcome<T>> finishing(std::shared_ptr<Completion<Outcome<T>>> answer) {
  return [answer](Outcome<T> outcome) { answer->finish(std::move(outcome)); };
}

// The record at `key`, or nothing where there is none.
template <typename Record, typename Values>
Outcome<std::optional<Record>> held_at(const Read& read, const std::string& key, Values read_values) {
  using Answer = Outcome<std::optional<Record>>;
  const auto found = read.find(key);
  if (found == read.end() || found->second.values.empty()) return Answer::success(std::nullopt);
  std::optional<Record> record = read_values(found->second.values);
  if (!record) return Answer::failure(Fault::failed, "the directory holds a record this node cannot read, at " + key);
  return Answer::success(std::move(record));
}

// The live record at `key`, checked against the version its caller saw.
template <typename Record, typename Values, typename Version>
Outcome<Record> live(const Read& read, const std::string& key, const std::optional<std::uint64_t>& expected, Values read_values, Version version,
                     const char* absent, const char* changed) {
  auto held = held_at<Record>(read, key, std::move(read_values));
  if (!held.ok()) return Outcome<Record>::from(held);
  if (!held.value || held.value->is_removed()) return Outcome<Record>::failure(Fault::not_found, absent);
  if (expected && *expected != version(*held.value)) return Outcome<Record>::failure(Fault::conflict, changed);
  return Outcome<Record>::success(std::move(*held.value));
}

// A creation its caller may send again, to this node or to another: what makes the retry the same creation, and tells it from another
// one sent under the same Change-Id. Both are kAskedBytes raw bytes, the same on every node.
struct Creation {
  // What the record's id is spelled from.
  std::string id;
  std::string asked;
};
// Of a `kind` of thing, so that one Change-Id used for two makes two; for `caller`, so that nobody reaches another's.
Creation creation_of(std::string_view kind, std::string_view caller, std::string_view change_id, std::string_view body);

// The record this creation made already, if it did: `refused` when it was removed since, or was asked for otherwise.
template <typename Record, typename Values>
Outcome<std::optional<Record>> made_before(const Read& read, const std::string& key, const Creation& creation, Values read_values) {
  auto held = held_at<Record>(read, key, std::move(read_values));
  if (!held.ok() || !held.value) return held;
  using Answer = Outcome<std::optional<Record>>;
  if (held.value->is_removed()) return Answer::failure(Fault::refused, "what this Change-Id made has been removed; send a new one to make another");
  if (held.value->asked != creation.asked) return Answer::failure(Fault::refused, "this Change-Id was sent before with another body");
  return held;
}

// The live group `id`, whose key the change read: what a group's grant and policy are judged with, too.
Outcome<SharedGroup> live_group(const Read& read, const std::string& id, const std::optional<std::uint64_t>& expected = std::nullopt);

// `key`, if there is anything at it, removed.
void remove_at(const Read& read, const std::string& key, std::vector<Write>& writes);

// How a change to the shared directory is made, whichever component makes it: the view and the newest head, each key at that
// head, what to make of them, the commit, the audit entry, and the view again. A conflict begins it anew.
//
// One is made by the root and given to every component, so that the values being claimed are one set. Safe from any number of
// threads; made with std::make_shared. The space outlives it; whoever made the follower starts and stops it.
class Changes : public std::enable_shared_from_this<Changes> {
 public:
  using Keys = std::function<std::vector<std::string>(const Image&)>;
  using Then = std::function<void()>;

  // The unique values one change is taking, until its view has them, so that two changes on this node never both take one; between
  // nodes it is decided afterwards (claimed.h). Used by one change, a step at a time, so only the set they are kept in is locked.
  class Claims {
   public:
    explicit Claims(std::shared_ptr<Changes> changes) : _changes(std::move(changes)) {}
    ~Claims() { release(); }
    Claims(const Claims&) = delete;
    Claims& operator=(const Claims&) = delete;

    // Whether `value` is this change's: false while another change has it.
    bool take(const std::string& value);
    void release();

   private:
    std::shared_ptr<Changes> _changes;
    std::set<std::string> _mine;
  };

  // What an edit does to a record: how it is audited, or no action when it changes nothing.
  struct Edit {
    std::string action;
    std::string detail;
  };

  // What a change makes of the keys it read.
  template <typename T>
  struct Judged {
    // The answer once `writes` are made, or at once when there are none.
    Outcome<T> outcome;
    std::vector<Write> writes;
    std::string action;
    std::string subject;
    std::string detail;
  };

  template <typename T>
  struct Change {
    audit::Actor actor;
    // Both are called again after a conflict, with the newer view and what the keys hold then.
    Keys keys;
    std::function<Judged<T>(const Image&, const Read&)> judge;
    // Null for a change that names nothing that must be unique.
    std::shared_ptr<Claims> claims;
    // Whether the caller has had an answer, so that nothing more is begun for them.
    std::function<bool()> over;
    Deadline deadline;
    Executor executor;
    Done<Outcome<T>> done;
    // Set only by the directory's begin(): every other change is of a directory there already, and made whether or not the other
    // nodes are heard.
    bool begins = false;

    // Kept by the steps.
    Follower::View view;
    Head at;
    std::vector<std::string> wanted;
    Read read;

    // The claims go first: whoever is told may ask for the same name at once.
    void end(Outcome<T> outcome) {
      if (claims) claims->release();
      done(std::move(outcome));
    }
  };

  Changes(std::shared_ptr<dannan::status::LogSink> log, Space& space, std::shared_ptr<Follower> follower, std::shared_ptr<audit::AuditLog> audit);

  template <typename T>
  void make(std::shared_ptr<Change<T>> change);

  std::shared_ptr<Claims> claims() { return std::make_shared<Claims>(shared_from_this()); }

  // `value` claimed for a change, unless another change or a live record has it: then `duplicate`, saying `taken`. An empty value
  // is free. `find` gives what a view holds under it.
  template <typename Find>
  Outcome<> claim(Claims& claims, const std::string& kind, const std::string& value, const std::string& taken, Find find) const;

  // The view with the newest head here in it; and to be `caught_up`, first with whatever the other nodes hold, which needs most of
  // them.
  void covered(bool caught_up, Deadline deadline, Executor executor, Done<Outcome<Follower::View>> done) const;

  // An audit entry; `then` is called whether or not it could be kept.
  void record(const audit::Actor& actor, std::string action, std::string subject, std::string detail, Executor executor, Then then);

 private:
  template <typename T>
  void _read(std::shared_ptr<Change<T>> change);
  template <typename T>
  void _commit(std::shared_ptr<Change<T>> change);
  template <typename T>
  void _made(std::shared_ptr<Change<T>> change, std::shared_ptr<Judged<T>> judged, bool safe);

  dannan::status::ScopedLogger _logger;
  Space& _space;
  std::shared_ptr<Follower> _follower;
  std::shared_ptr<audit::AuditLog> _audit_log;

  // Held for a moment and never while anything is called.
  dannan::contract::Mutex _claimed_mutex;
  std::set<std::string> _claimed DANNAN_GUARDED_BY(_claimed_mutex);
};

template <typename T>
void Changes::make(std::shared_ptr<Change<T>> change) {
  // Only after a conflict, when nothing of this change was made.
  if (change->over()) return change->end(Outcome<T>::failure(Fault::timed_out, kChangeLate));
  covered(change->begins, change->deadline, change->executor, [self = shared_from_this(), change](Outcome<Follower::View> seen) {
    auto view = change->begins ? std::move(seen) : begun(std::move(seen));
    if (!view.ok()) return change->end(Outcome<T>::from(view));
    change->view = std::move(view.value);
    self->_space.newest(change->deadline, change->executor, [self, change](Outcome<Head> newest) {
      if (!newest.ok()) return change->end(Outcome<T>::from(newest));
      change->at = std::move(newest.value);
      change->wanted = change->keys(*change->view);
      change->read.clear();
      self->_read(change);
    });
  });
}

template <typename T>
void Changes::_read(std::shared_ptr<Change<T>> change) {
  if (change->read.size() == change->wanted.size()) return _commit(std::move(change));
  const auto key = change->wanted[change->read.size()];
  _space.read(change->at, key, change->deadline, change->executor, [self = shared_from_this(), change, key](Outcome<Stored> stored) {
    // A head no longer held is not a record that is not there.
    if (!stored.ok()) return change->end(Outcome<T>::failure(undecided(stored.fault) ? stored.fault : Fault::failed, stored.message));
    change->read.emplace(key, std::move(stored.value));
    self->_read(change);
  });
}

template <typename T>
void Changes::_commit(std::shared_ptr<Change<T>> change) {
  // Nothing is written yet, and whoever asked was told that they may ask again.
  if (change->over()) return change->end(Outcome<T>::failure(Fault::timed_out, kChangeLate));
  auto judged = std::make_shared<Judged<T>>(change->judge(*change->view, change->read));
  if (!judged->outcome.ok() || judged->writes.empty()) return change->end(std::move(judged->outcome));
  _space.commit(std::move(judged->writes), change->deadline, change->executor, [self = shared_from_this(), change, judged](Outcome<Committed> committed) {
    if (committed.fault == Fault::conflict) return self->make(change);
    if (!committed.ok()) return change->end(Outcome<T>::from(committed));
    self->_made(change, judged, committed.value.safe);
  });
}

template <typename T>
void Changes::_made(std::shared_ptr<Change<T>> change, std::shared_ptr<Judged<T>> judged, bool safe) {
  // A change that names no action is bookkeeping, and is not audited.
  const bool audited = !judged->action.empty();
  const auto what = audited ? judged->action + " of " + judged->subject : "a change to " + change->wanted.front();
  if (!safe) {
    _logger.warn(what + " stands on this node, and no majority was seen to hold it yet");
    judged->outcome.message = kOwed;
  }
  auto then = [self = shared_from_this(), change, judged, what] {
    self->_follower->covered(change->deadline, change->executor, [self, change, judged, what](Outcome<Follower::View> view) {
      // Made all the same, and said so: this node only reads it later.
      if (!view.ok()) self->_logger.warn(what + " was made, and this node does not read it yet: " + view.message);
      change->end(std::move(judged->outcome));
    });
  };
  if (!audited) return then();
  record(change->actor, judged->action, judged->subject, judged->detail, change->executor, std::move(then));
}

template <typename Find>
Outcome<> Changes::claim(Claims& claims, const std::string& kind, const std::string& value, const std::string& taken, Find find) const {
  if (value.empty()) return Outcome<>::success();
  // Claimed first and looked up after: another change gives its claim up only once the view has what it wrote.
  if (!claims.take(kind + "/" + value)) return Outcome<>::failure(Fault::duplicate, taken);
  const auto view = _follower->current();
  if (!view.ok()) return Outcome<>::from(view);
  const auto held = find(*view.value);
  return held.record || held.ambiguous ? Outcome<>::failure(Fault::duplicate, taken) : Outcome<>::success();
}

}  // namespace lugh::directory
