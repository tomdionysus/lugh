//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "dannan/contract/thread_safety.h"
#include "dannan/contract/time_source.h"
#include "dannan/crypto/ports.h"
#include "dannan/status/log.h"
#include "lugh/audit/audit_log.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/core/status.h"
#include "lugh/core/task.h"
#include "lugh/directory/follower.h"
#include "lugh/directory/posix_numbers.h"
#include "lugh/directory/records.h"
#include "lugh/directory/shared_records.h"
#include "lugh/directory/space.h"
#include "lugh/store/store.h"

namespace lugh::directory {

// Something else that keeps records about a user (the password, the factors), told when
// the user is removed so nothing of theirs is left behind.
class Dependent {
 public:
  virtual ~Dependent() = default;
  // Everything kept for the user, removed; in Dannan's shape.
  virtual void forget(audit::Actor actor, std::string user_id, Deadline deadline, Executor executor, Done<Status> done) = 0;
};

struct NewUser {
  Kind kind = Kind::person;
  std::string name;
  std::string email;
  std::string display_name;
  std::string given_name;
  std::string family_name;
};

// What to change; what is absent stays as it is.
struct UserChange {
  std::optional<std::string> name;
  std::optional<std::string> email;
  std::optional<std::string> display_name;
  std::optional<std::string> given_name;
  std::optional<std::string> family_name;
};

struct GroupChange {
  std::optional<std::string> name;
  std::optional<std::string> description;
};

// The first user, in the first group. Their ids are given, not made, so that two nodes each begun alone hold one of each when
// they meet.
struct Founders {
  std::string user_id;
  std::string user_name;
  std::string display_name;
  std::string group_id;
  std::string group_name;
  std::string group_description;
};

// What a backfill numbered.
struct Numbered {
  std::size_t users = 0;
  std::size_t groups = 0;
};

// Whether a change that was made stands on this node and is still owed to the others: no majority of the nodes was seen to hold
// it. Its outcome is a success that says so in its message; every other success has none.
template <typename T>
bool owed(const Outcome<T>& made) {
  return made.ok() && !made.message.empty();
}
inline constexpr const char* kOwed = "made on this node, and not yet seen to be held by most of the others";

// Users, groups and who is in which, over the space every node holds, with every change audited. Names and
// addresses are checked and folded here, so the space holds them one way only.
//
// A read is answered from this node's view of the space and waits on nothing: `unavailable` until the view is loaded, `failed`
// while the space holds a record this node cannot read, and never nothing in place of either. A name or an address that two
// users came to hold on two nodes finds neither: `refused`, until one is changed.
//
// A space nobody has begun holds no directory, which is not an empty one: every read and every change but begin() is
// `unavailable` until this node sees that somebody has.
//
// A change is one commit, made against what its keys hold and made again from there when another writer came first, so no edit
// is silently overwritten. It takes the version the caller last saw, for the API's ETags. It is answered once this node's view
// has it, so whoever made it reads it. A change past its deadline is answered `timed_out`, saying it may yet be made. Two
// changes on this node never both take one name; two nodes apart may.
//
// A change that gives a user or a group a name or an address, and begin(), first ask whether this node is caught up with the
// others, and are `unavailable` when it is not, as on a node cut off from most of them. Every other change is made there all
// the same: someone disabled is disabled at once on every node that can be told.
//
// Every operation takes Dannan's shape: its arguments, a deadline, the caller's executor
// and `done`, posted there once. Safe from any number of threads; made with std::make_shared.
// The space outlives it; whoever made the follower starts and stops it.
class Directory : public std::enable_shared_from_this<Directory> {
 public:
  Directory(std::shared_ptr<dannan::status::LogSink> log, Space& space, std::shared_ptr<Follower> follower, const dannan::contract::WallClock& wall,
            dannan::crypto::Entropy& entropy, std::shared_ptr<audit::AuditLog> audit);

  // Whether there is a directory in the space, as this node sees it.
  void has_begun(Deadline deadline, Executor executor, Done<Outcome<bool>> done) const;
  // The directory begun with its founders, in one commit: all of it or nothing. `refused` once it has been.
  void begin(audit::Actor actor, Founders founders, Deadline deadline, Executor executor, Done<Outcome<>> done);

  // Told, in the order added, when a user is removed. Set up before anything is served. Held
  // weakly: whoever made it keeps it, and a dependent such as AppPasswords holds this directory,
  // so a strong hold here would keep both alive for ever (LeakSanitizer, 2026-11-14).
  void dependent_add(const std::shared_ptr<Dependent>& dependent);

  // Where POSIX numbers come from, if they are configured: a person or a group gets one when made.
  // Set up before anything is served.
  void numbers_set(std::shared_ptr<PosixNumbers> numbers);

  // Every person and group without a number given one, in creation order, in one audited pass.
  // refused when none are configured. Past its deadline, those done stay done, and running it again
  // finishes the rest.
  void allocate_numbers(audit::Actor actor, Deadline deadline, Executor executor, Done<Outcome<Numbered>> done);

  // A person starts not enrolled: they set a password and a second factor through an
  // enrolment link before anything else. A service is enrolled at once, having neither.
  void create_user(audit::Actor actor, NewUser user, Deadline deadline, Executor executor, Done<Outcome<User>> done);

  void user(std::string id, Deadline deadline, Executor executor, Done<Outcome<std::optional<User>>> done) const;
  void user_by_name(std::string name, Deadline deadline, Executor executor, Done<Outcome<std::optional<User>>> done) const;
  void user_by_email(std::string email, Deadline deadline, Executor executor, Done<Outcome<std::optional<User>>> done) const;
  // A name, or an address if it has an '@'.
  void user_by_login(std::string login, Deadline deadline, Executor executor, Done<Outcome<std::optional<User>>> done) const;
  void users(Deadline deadline, Executor executor, Done<Outcome<std::vector<User>>> done) const;

  void update_user(audit::Actor actor, std::string id, UserChange change, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor,
                   Done<Outcome<User>> done);
  void disable_user(audit::Actor actor, std::string id, bool disabled, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor,
                    Done<Outcome<User>> done);
  // For authn: set once enrolment finishes, cleared when an administrator resets factors.
  void enrolled_set(audit::Actor actor, std::string id, bool enrolled, Deadline deadline, Executor executor, Done<Outcome<User>> done);

  // The user, their memberships, and what each dependent keeps. Final: the ID is never
  // used again, though the name and address are free for someone new.
  void remove_user(audit::Actor actor, std::string id, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor, Done<Outcome<>> done);

  void create_group(audit::Actor actor, std::string name, std::string description, Deadline deadline, Executor executor, Done<Outcome<Group>> done);
  void group(std::string id, Deadline deadline, Executor executor, Done<Outcome<std::optional<Group>>> done) const;
  void group_by_name(std::string name, Deadline deadline, Executor executor, Done<Outcome<std::optional<Group>>> done) const;
  void groups(Deadline deadline, Executor executor, Done<Outcome<std::vector<Group>>> done) const;
  void update_group(audit::Actor actor, std::string id, GroupChange change, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor,
                    Done<Outcome<Group>> done);
  void remove_group(audit::Actor actor, std::string id, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor, Done<Outcome<>> done);

  // Adding someone already in the group is a success that changes nothing.
  void add_member(audit::Actor actor, std::string group_id, std::string user_id, Deadline deadline, Executor executor, Done<Outcome<>> done);
  void remove_member(audit::Actor actor, std::string group_id, std::string user_id, Deadline deadline, Executor executor, Done<Outcome<>> done);
  // User IDs, and group IDs, in order, each once.
  void members(std::string group_id, Deadline deadline, Executor executor, Done<Outcome<std::vector<std::string>>> done) const;
  void groups_of(std::string user_id, Deadline deadline, Executor executor, Done<Outcome<std::vector<std::string>>> done) const;
  // Every membership there is, for what reads the whole directory at once.
  void memberships(Deadline deadline, Executor executor, Done<Outcome<std::vector<Membership>>> done) const;

 private:
  using Then = std::function<void()>;
  using Keys = std::function<std::vector<std::string>(const Image&)>;

  // A user's or a group's id: Dannan's RandomId, sixteen random bytes, spelled in hex.
  struct RecordIdTag {};
  std::string _new_id() const;

  // The unique values one change is taking, until its view has them.
  class Claims;
  // What an edit does to a record: how it is audited, or no action when it changes nothing.
  struct Edit;
  // What a change makes of the keys it read, and a change under way.
  template <typename T>
  struct Judged;
  template <typename T>
  struct Change;

  // The steps of a change, in order: the view and the newest head, each key at that head, what to make of them, the commit,
  // the audit entry, and the view again. A conflict begins it anew.
  template <typename T>
  void _begin(std::shared_ptr<Change<T>> change);
  // The view with the newest head here in it; and for what must be `unique`, first with whatever the other nodes hold.
  void _covered(bool unique, Deadline deadline, Executor executor, Done<Outcome<Follower::View>> done) const;
  template <typename T>
  void _read(std::shared_ptr<Change<T>> change);
  template <typename T>
  void _commit(std::shared_ptr<Change<T>> change);
  template <typename T>
  void _made(std::shared_ptr<Change<T>> change, std::shared_ptr<Judged<T>> judged, bool safe);

  // One live record edited by `apply`, which may be called again with a newer one.
  void _edit_user(audit::Actor actor, std::string id, std::optional<std::uint64_t> expected, std::function<Outcome<Edit>(SharedUser&, Stamp)> apply,
                  std::shared_ptr<Claims> claims, std::function<bool()> over, Deadline deadline, Executor executor, Done<Outcome<User>> done);
  void _edit_group(audit::Actor actor, std::string id, std::optional<std::uint64_t> expected, std::function<Outcome<Edit>(SharedGroup&, Stamp)> apply,
                   std::shared_ptr<Claims> claims, std::function<bool()> over, Deadline deadline, Executor executor, Done<Outcome<Group>> done);

  // `value` claimed for this change, unless another change or a live record has it: then `duplicate`. An empty value is free.
  Outcome<> _claim_user_name(Claims& claims, const std::string& name) const;
  Outcome<> _claim_user_email(Claims& claims, const std::string& email) const;
  Outcome<> _claim_group_name(Claims& claims, const std::string& name) const;

  void _audit(const audit::Actor& actor, std::string action, std::string subject, std::string detail, Executor executor, Then then);

  dannan::status::ScopedLogger _logger;
  Space& _space;
  std::shared_ptr<Follower> _follower;
  const dannan::contract::WallClock& _wall;
  dannan::crypto::Entropy& _entropy;
  std::shared_ptr<audit::AuditLog> _audit_log;
  std::vector<std::weak_ptr<Dependent>> _dependents;
  std::shared_ptr<PosixNumbers> _numbers;

  // Held for a moment and never while anything is called.
  mutable dannan::contract::Mutex _claimed_mutex;
  std::set<std::string> _claimed DANNAN_GUARDED_BY(_claimed_mutex);
};

// The store's refusal, as the directory says it.
Fault fault_of(store::StoreError error);

}  // namespace lugh::directory
