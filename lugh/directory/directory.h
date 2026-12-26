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
#include <string>
#include <vector>

#include "dannan/contract/time_source.h"
#include "dannan/crypto/ports.h"
#include "dannan/status/log.h"
#include "lugh/audit/audit_log.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/core/status.h"
#include "lugh/core/task.h"
#include "lugh/directory/changes.h"
#include "lugh/directory/follower.h"
#include "lugh/directory/posix_numbers.h"
#include "lugh/directory/records.h"
#include "lugh/directory/shared_records.h"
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

// The first user, in the first group. Their ids are random, as everybody's, and made by the caller, who keeps something under the
// user's before there is a directory.
struct Founders {
  std::string user_id;
  std::string user_name;
  std::string display_name;
  std::string group_id;
  std::string group_name;
  std::string group_description;
  // What the group grants.
  std::vector<std::string> scopes;
};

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
// has it, so whoever made it reads it. A change past its deadline is answered `timed_out`, saying it may yet be made.
//
// Every change but begin() is made on this node whether or not the others are heard, so someone disabled is disabled at once on
// every node that can be told. Two changes on this node never both take one name; two nodes apart may, and which of the records
// has it is decided afterwards (claimed.h). begin() is `unavailable` on a node not caught up with the others.
//
// Every operation takes Dannan's shape: its arguments, a deadline, the caller's executor
// and `done`, posted there once. Safe from any number of threads; made with std::make_shared.
// `changes` is over the same follower; whoever made that starts and stops it.
class Directory : public std::enable_shared_from_this<Directory> {
 public:
  Directory(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<Changes> changes, std::shared_ptr<Follower> follower,
            const dannan::contract::WallClock& wall, dannan::crypto::Entropy& entropy);

  // A user's or a group's id: Dannan's RandomId, sixteen random bytes, spelled in hex.
  static std::string new_id(dannan::crypto::Entropy& entropy);

  // Whether there is a directory in the space, as this node sees it.
  void has_begun(Deadline deadline, Executor executor, Done<Outcome<bool>> done) const;
  // The directory begun with its founders, in one commit: all of it or nothing. `refused` once it has been.
  void begin(audit::Actor actor, Founders founders, Deadline deadline, Executor executor, Done<Outcome<>> done);

  // Told, in the order added, when a user is removed. Set up before anything is served. Held
  // weakly: whoever made it keeps it, and a dependent such as AppPasswords holds this directory,
  // so a strong hold here would keep both alive for ever (LeakSanitizer, 2026-11-14).
  void dependent_add(const std::shared_ptr<Dependent>& dependent);

  // Where POSIX numbers come from, if they are configured. A person or a group is made without one, and has it once the cluster has
  // decided which. Set up before anything is served.
  void numbers_set(std::shared_ptr<PosixNumbers> numbers);
  // Whether they are, so that a person or a group without one is waiting for it.
  bool numbers_given() const { return _numbers != nullptr; }

  // Every person and group without a number given one now, in creation order, in one audited pass. `refused` when none are
  // configured, or a range is used up. Past its deadline, those done stay done, and running it again finishes the rest.
  void allocate_numbers(audit::Actor actor, Deadline deadline, Executor executor, Done<Outcome<Numbered>> done);

  // A person starts not enrolled: they set a password and a second factor through an
  // enrolment link before anything else. A service is enrolled at once, having neither.
  //
  // With a `creation`, here and for a group, asking again makes nothing more: the user as they now are, `refused` once they are
  // removed or for another body, and `unavailable` while the first is still being made. Without one the id is random.
  void create_user(audit::Actor actor, NewUser user, Deadline deadline, Executor executor, Done<Outcome<User>> done,
                   std::optional<Creation> creation = std::nullopt);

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

  void create_group(audit::Actor actor, std::string name, std::string description, Deadline deadline, Executor executor, Done<Outcome<Group>> done,
                    std::optional<Creation> creation = std::nullopt);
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
  using Claims = Changes::Claims;
  using Edit = Changes::Edit;
  template <typename T>
  using Judged = Changes::Judged<T>;
  template <typename T>
  using Change = Changes::Change<T>;

  struct RecordIdTag {};
  std::string _new_id(const std::optional<Creation>& creation) const;
  // That no other change here is making what `creation` makes, nor has since this change read its key: its name would else be
  // refused to the caller as another's.
  Outcome<> _claim_creation(Claims& claims, const std::optional<Creation>& creation, const std::string& id) const;

  // One live record edited by `apply`, which may be called again with a newer one.
  void _edit_user(audit::Actor actor, std::string id, std::optional<std::uint64_t> expected, std::function<Outcome<Edit>(SharedUser&, Stamp)> apply,
                  std::shared_ptr<Claims> claims, std::function<bool()> over, Deadline deadline, Executor executor, Done<Outcome<User>> done);
  void _edit_group(audit::Actor actor, std::string id, std::optional<std::uint64_t> expected, std::function<Outcome<Edit>(SharedGroup&, Stamp)> apply,
                   std::shared_ptr<Claims> claims, std::function<bool()> over, Deadline deadline, Executor executor, Done<Outcome<Group>> done);

  // `value` claimed for this change, unless another change or a live record has it: then `duplicate`. An empty value is free.
  Outcome<> _claim_user_name(Claims& claims, const std::string& name) const;
  Outcome<> _claim_user_email(Claims& claims, const std::string& email) const;
  Outcome<> _claim_group_name(Claims& claims, const std::string& name) const;

  dannan::status::ScopedLogger _logger;
  std::shared_ptr<Changes> _changes;
  std::shared_ptr<Follower> _follower;
  const dannan::contract::WallClock& _wall;
  dannan::crypto::Entropy& _entropy;
  std::vector<std::weak_ptr<Dependent>> _dependents;
  std::shared_ptr<PosixNumbers> _numbers;
};

// The store's refusal, as the directory says it.
Fault fault_of(store::StoreError error);

}  // namespace lugh::directory
