//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/directory.h"

#include <algorithm>

#include "dannan/identity/crypto.h"
#include "dannan/identity/random_id.h"
#include "lugh/core/encoding.h"
#include "lugh/core/secure_bytes.h"
#include "lugh/core/steps.h"
#include "lugh/directory/shared_access.h"

namespace lugh::directory {

namespace {

constexpr const char* kNameRule = "a name is 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit";
constexpr const char* kEmailRule = "not an email address";
constexpr const char* kDisplayNameRule = "a display name is printable UTF-8, at most 128 bytes";
constexpr const char* kNamePartRule = "a given or family name is printable UTF-8, at most 128 bytes";
constexpr const char* kDescriptionRule = "a description is printable UTF-8, at most 1024 bytes";
constexpr const char* kNoUser = "no such user";
// The founders' membership, given for the same reason as their ids.
constexpr const char* kFoundersInstance = "0000000000000001";

constexpr Deadline kBackfillDeadline = std::chrono::seconds(30);

std::string join_change(const std::vector<std::string>& fields) {
  std::string out;
  for (const auto& field : fields) out += (out.empty() ? "" : ", ") + field;
  return out;
}

Outcome<SharedUser> live_user(const Read& read, const std::string& id, const std::optional<std::uint64_t>& expected = std::nullopt) {
  return live<SharedUser>(
      read, user_key(id), expected, read_user, [](const SharedUser& user) { return version_of(user); }, kNoUser, "the user has changed since it was read");
}

// `key` and the memberships that match, each to be removed with it.
std::vector<std::string> with_memberships(const Image& image, std::string key, const std::function<bool(const Membership&)>& matches) {
  std::vector<std::string> keys{std::move(key)};
  for (const auto& membership : image.memberships()) {
    if (matches(membership)) keys.push_back(std::string(kMembershipKeys) + membership.key);
  }
  return keys;
}

// Every membership read that is still there, removed.
void remove_memberships(const Read& read, std::vector<Write>& writes) {
  for (const auto& [key, stored] : read) {
    if (key.starts_with(kMembershipKeys) && !stored.values.empty()) writes.push_back({key, std::nullopt, stored.seen});
  }
}

template <typename Record>
Outcome<std::optional<Record>> only(const Held<Record>& held, const std::string& what) {
  using Answer = Outcome<std::optional<Record>>;
  if (held.ambiguous) return Answer::failure(Fault::refused, "more than one record has " + what + "; an administrator must change one");
  return Answer::success(held.record ? std::optional<Record>(*held.record) : std::nullopt);
}

template <typename Record>
std::optional<Record> copied(const Record* record) {
  return record ? std::optional<Record>(*record) : std::nullopt;
}

}  // namespace

Fault fault_of(store::StoreError error) {
  switch (error) {
    case store::StoreError::none:
      return Fault::none;
    case store::StoreError::not_found:
    case store::StoreError::removed:
      return Fault::not_found;
    case store::StoreError::conflict:
      return Fault::conflict;
    case store::StoreError::duplicate:
      return Fault::duplicate;
    case store::StoreError::invalid:
      return Fault::invalid;
    case store::StoreError::failed:
      return Fault::failed;
  }
  return Fault::failed;
}

Directory::Directory(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<Changes> changes, std::shared_ptr<Follower> follower,
                     const dannan::contract::WallClock& wall, dannan::crypto::Entropy& entropy)
    : _logger(std::move(log), "directory"), _changes(std::move(changes)), _follower(std::move(follower)), _wall(wall), _entropy(entropy) {}

void Directory::dependent_add(const std::shared_ptr<Dependent>& dependent) { _dependents.push_back(dependent); }

void Directory::numbers_set(std::shared_ptr<PosixNumbers> numbers) { _numbers = std::move(numbers); }

// ---------------------------------------------------------------- the beginning

void Directory::has_begun(Deadline deadline, Executor executor, Done<Outcome<bool>> done) const {
  _follower->covered(deadline, std::move(executor), [done = std::move(done)](Outcome<Follower::View> view) {
    done(view.ok() ? Outcome<bool>::success(view.value->has_begun()) : Outcome<bool>::from(view));
  });
}

void Directory::begin(audit::Actor actor, Founders founders, Deadline deadline, Executor executor, Done<Outcome<>> done) {
  auto answer = answering<Nothing>(deadline, executor, std::move(done), kChangeLate);
  const auto user = user_key(founders.user_id);
  const auto group = group_key(founders.group_id);
  const auto membership = membership_key(founders.group_id, founders.user_id, kFoundersInstance);
  const auto grant = grant_key(founders.group_id);
  const std::string genesis(kGenesisKey);

  auto change = std::make_shared<Change<Nothing>>();
  change->begins = true;
  change->actor = std::move(actor);
  change->keys = [=](const Image&) { return std::vector<std::string>{user, group, membership, grant, genesis}; };
  change->judge = [=, self = shared_from_this()](const Image&, const Read& read) {
    Judged<Nothing> judged;
    if (!read.at(genesis).values.empty()) {
      judged.outcome = Outcome<>::failure(Fault::refused, "the directory has been begun already");
      return judged;
    }
    const auto now = self->_wall.unix_us();
    Membership member;
    member.group_id = founders.group_id;
    member.user_id = founders.user_id;
    member.added = now / 1'000'000;
    judged.writes.push_back({user, encode(SharedUser::make({Kind::person, founders.user_name, "", founders.display_name, "", "", std::nullopt}, now)), {}});
    judged.writes.push_back({group, encode(SharedGroup::make(founders.group_name, founders.group_description, std::nullopt, now)), {}});
    judged.writes.push_back({membership, encode(member), {}});
    SharedScopes scopes;
    scopes.set(founders.scopes, now);
    judged.writes.push_back({grant, encode(scopes), {}});
    judged.writes.push_back({genesis, encode_genesis(now), {}});
    judged.action = "directory.begin";
    judged.subject = "directory";
    judged.detail = founders.user_name + " in " + founders.group_name + ", which grants " + join_change(founders.scopes);
    return judged;
  };
  change->over = answered(answer);
  change->deadline = deadline;
  change->executor = std::move(executor);
  change->done = finishing(answer);
  _changes->make(std::move(change));
}

// ---------------------------------------------------------------- users

void Directory::create_user(audit::Actor actor, NewUser fresh, Deadline deadline, Executor executor, Done<Outcome<User>> done) {
  using Answer = Outcome<User>;
  auto answer = answering<User>(deadline, executor, std::move(done), kChangeLate);
  const auto name = normal_name(fresh.name);
  if (!name) return answer->finish(Answer::failure(Fault::invalid, kNameRule));

  std::string email;
  if (!fresh.email.empty()) {
    const auto normal = normal_email(fresh.email);
    if (!normal) return answer->finish(Answer::failure(Fault::invalid, kEmailRule));
    email = *normal;
  }
  if (!printable(fresh.display_name, kMostDisplayBytes)) return answer->finish(Answer::failure(Fault::invalid, kDisplayNameRule));
  if (!printable(fresh.given_name, kMostDisplayBytes) || !printable(fresh.family_name, kMostDisplayBytes))
    return answer->finish(Answer::failure(Fault::invalid, kNamePartRule));

  auto self = shared_from_this();
  auto claims = _changes->claims();
  const auto free = [self, claims, name = *name, email] {
    const auto free_name = self->_claim_user_name(*claims, name);
    return free_name.ok() ? self->_claim_user_email(*claims, email) : free_name;
  };
  const auto refuse = [claims, answer](const auto& why) {
    claims->release();
    answer->finish(Answer::from(why));
  };

  const auto put = [=](std::optional<std::uint32_t> number) {
    const auto id = self->_new_id();
    auto change = std::make_shared<Change<User>>();
    change->actor = actor;
    change->keys = [id](const Image&) { return std::vector<std::string>{user_key(id)}; };
    change->judge = [=](const Image&, const Read& read) {
      Judged<User> judged;
      if (const auto still = free(); !still.ok()) {
        judged.outcome = Answer::from(still);
        return judged;
      }
      const auto made = SharedUser::make({fresh.kind, *name, email, fresh.display_name, fresh.given_name, fresh.family_name, number}, self->_wall.unix_us());
      judged.outcome = Answer::success(user_of(id, made));
      judged.writes.push_back({user_key(id), encode(made), read.at(user_key(id)).seen});
      judged.action = "user.create";
      judged.subject = id;
      judged.detail = fresh.kind == Kind::service ? "service" : "person";
      return judged;
    };
    change->claims = claims;
    change->over = answered(answer);
    change->deadline = deadline;
    change->executor = executor;
    change->done = finishing(answer);
    self->_changes->make(std::move(change));
  };

  // A service cannot have a posixAccount, so it spends no number.
  const bool numbered = self->_numbers && fresh.kind == Kind::person;
  // Looked at before a number is asked for, so that a creation refused for its name, or for want of a majority to count with,
  // spends none.
  _changes->covered(numbered, deadline, executor, [=](Outcome<Follower::View> covered) {
    const auto view = begun(std::move(covered));
    if (!view.ok()) return refuse(view);
    if (const auto unclaimed = free(); !unclaimed.ok()) return refuse(unclaimed);
    if (!numbered) return put(std::nullopt);
    self->_numbers->next_user(executor, [=](Outcome<std::uint32_t> number) {
      if (!number.ok()) return refuse(number);
      put(number.value);
    });
  });
}

void Directory::user(std::string id, Deadline, Executor executor, Done<Outcome<std::optional<User>>> done) const {
  answer_from<std::optional<User>>(*_follower, std::move(executor), std::move(done),
                                   [&](const Image& image) { return Outcome<std::optional<User>>::success(copied(image.user(id))); });
}

void Directory::user_by_name(std::string name, Deadline, Executor executor, Done<Outcome<std::optional<User>>> done) const {
  answer_from<std::optional<User>>(*_follower, std::move(executor), std::move(done), [&](const Image& image) {
    const auto normal = normal_name(name);
    return normal ? only(image.user_by_name(*normal), "the name " + *normal) : Outcome<std::optional<User>>::success(std::nullopt);
  });
}

void Directory::user_by_email(std::string email, Deadline, Executor executor, Done<Outcome<std::optional<User>>> done) const {
  answer_from<std::optional<User>>(*_follower, std::move(executor), std::move(done), [&](const Image& image) {
    const auto normal = normal_email(email);
    return normal ? only(image.user_by_email(*normal), "the address " + *normal) : Outcome<std::optional<User>>::success(std::nullopt);
  });
}

void Directory::user_by_login(std::string login, Deadline deadline, Executor executor, Done<Outcome<std::optional<User>>> done) const {
  if (login.find('@') == std::string::npos) return user_by_name(std::move(login), deadline, std::move(executor), std::move(done));
  user_by_email(std::move(login), deadline, std::move(executor), std::move(done));
}

void Directory::users(Deadline, Executor executor, Done<Outcome<std::vector<User>>> done) const {
  answer_from<std::vector<User>>(*_follower, std::move(executor), std::move(done),
                                 [](const Image& image) { return Outcome<std::vector<User>>::success(image.users()); });
}

void Directory::update_user(audit::Actor actor, std::string id, UserChange change, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor,
                            Done<Outcome<User>> done) {
  auto answer = answering<User>(deadline, executor, std::move(done), kChangeLate);
  auto self = shared_from_this();
  auto claims = change.name || change.email ? _changes->claims() : nullptr;
  const auto apply = [self, claims, change](SharedUser& user, Stamp stamp) {
    using Answer = Outcome<Edit>;
    // Checked first, all of them, before anything is looked up.
    std::optional<std::string> name;
    if (change.name) {
      name = normal_name(*change.name);
      if (!name) return Answer::failure(Fault::invalid, kNameRule);
    }
    std::optional<std::string> email;
    if (change.email) {
      email = std::string();
      if (!change.email->empty()) {
        email = normal_email(*change.email);
        if (!email) return Answer::failure(Fault::invalid, kEmailRule);
      }
    }
    if (change.display_name && !printable(*change.display_name, kMostDisplayBytes)) return Answer::failure(Fault::invalid, kDisplayNameRule);
    if ((change.given_name && !printable(*change.given_name, kMostDisplayBytes)) || (change.family_name && !printable(*change.family_name, kMostDisplayBytes)))
      return Answer::failure(Fault::invalid, kNamePartRule);

    if (name && user.name.is_changed_by(*name)) {
      if (const auto free = self->_claim_user_name(*claims, *name); !free.ok()) return Answer::from(free);
    }
    if (email && user.email.is_changed_by(*email)) {
      if (const auto free = self->_claim_user_email(*claims, *email); !free.ok()) return Answer::from(free);
    }

    std::vector<std::string> changed;
    const auto set = [&](Stamped<std::string>& field, const std::optional<std::string>& to, const std::string& what) {
      if (!to || *to == field.value) return;
      field.set(*to, stamp);
      changed.push_back(what);
    };
    const auto claim = [&](Claimed& field, const std::optional<std::string>& to, const std::string& what) {
      if (!to || !field.is_changed_by(*to)) return;
      field.set(*to, stamp);
      changed.push_back(what);
    };
    claim(user.name, name, "name " + user.name.value + " to " + name.value_or(""));
    claim(user.email, email, "email");
    set(user.display_name, change.display_name, "display name");
    set(user.given_name, change.given_name, "given name");
    set(user.family_name, change.family_name, "family name");
    if (changed.empty()) return Answer::success();
    user.touch(stamp);
    return Answer::success({"user.update", join_change(changed)});
  };
  _edit_user(std::move(actor), std::move(id), expected, apply, claims, answered(answer), deadline, std::move(executor), finishing(answer));
}

void Directory::disable_user(audit::Actor actor, std::string id, bool disabled, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor,
                             Done<Outcome<User>> done) {
  auto answer = answering<User>(deadline, executor, std::move(done), kChangeLate);
  const auto apply = [disabled](SharedUser& user, Stamp stamp) {
    // Enabled, they could still not sign in.
    if (false && !disabled && user.name.claim() == Claim::lost)
      return Outcome<Edit>::failure(Fault::refused, "another user has the name " + user.name.value + ": give this one another name first");
    if (user.is_disabled() == disabled) return Outcome<Edit>::success();
    disabled ? user.disable(stamp) : user.enable(stamp);
    return Outcome<Edit>::success({disabled ? "user.disable" : "user.enable", {}});
  };
  _edit_user(std::move(actor), std::move(id), expected, apply, nullptr, answered(answer), deadline, std::move(executor), finishing(answer));
}

void Directory::enrolled_set(audit::Actor actor, std::string id, bool enrolled, Deadline deadline, Executor executor, Done<Outcome<User>> done) {
  auto answer = answering<User>(deadline, executor, std::move(done), kChangeLate);
  const auto apply = [enrolled](SharedUser& user, Stamp stamp) {
    if (user.is_enrolled() == enrolled) return Outcome<Edit>::success();
    enrolled ? user.enrol(stamp) : user.reset(stamp);
    return Outcome<Edit>::success({enrolled ? "user.enrolled" : "user.unenrolled", {}});
  };
  _edit_user(std::move(actor), std::move(id), std::nullopt, apply, nullptr, answered(answer), deadline, std::move(executor), finishing(answer));
}

void Directory::remove_user(audit::Actor actor, std::string id, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor,
                            Done<Outcome<>> done) {
  using Answer = Outcome<>;
  auto answer = answering<Nothing>(deadline, executor, std::move(done), kChangeLate);
  auto self = shared_from_this();
  auto change = std::make_shared<Change<Nothing>>();
  change->actor = actor;
  change->keys = [id](const Image& image) {
    if (!image.user(id)) return std::vector<std::string>{};
    return with_memberships(image, user_key(id), [&](const Membership& membership) { return membership.user_id == id; });
  };
  change->judge = [self, id, expected](const Image&, const Read& read) {
    Judged<Nothing> judged;
    auto user = live_user(read, id, expected);
    judged.outcome = Answer::from(user);
    if (!user.ok()) return judged;
    judged.action = "user.remove";
    judged.subject = id;
    judged.detail = user.value.name.value;
    user.value.remove(user.value.next_stamp(self->_wall.unix_us()));
    judged.writes.push_back({user_key(id), encode(user.value), read.at(user_key(id)).seen});
    remove_memberships(read, judged.writes);
    return judged;
  };
  change->over = answered(answer);
  change->deadline = deadline;
  change->executor = executor;
  change->done = [=](Answer removed) {
    if (!removed.ok()) return answer->finish(std::move(removed));
    // Those still kept by their owner; one gone has nothing left to forget.
    auto dependents = std::make_shared<std::vector<std::shared_ptr<Dependent>>>();
    for (const auto& weak : self->_dependents) {
      if (auto dependent = weak.lock()) dependents->push_back(std::move(dependent));
    }
    in_turn<std::shared_ptr<Dependent>>(
        dependents, 0,
        [=](const std::shared_ptr<Dependent>& dependent, std::function<void()> next) {
          dependent->forget(actor, id, kAuditDeadline, executor, [=](Status forgotten) {
            if (!forgotten.ok) self->_logger.error("removing user " + id + ": " + forgotten.error);
            next();
          });
        },
        [answer, removed] { answer->finish(removed); });
  };
  _changes->make(std::move(change));
}

// ---------------------------------------------------------------- groups

void Directory::create_group(audit::Actor actor, std::string name, std::string description, Deadline deadline, Executor executor, Done<Outcome<Group>> done) {
  using Answer = Outcome<Group>;
  auto answer = answering<Group>(deadline, executor, std::move(done), kChangeLate);
  const auto normal = normal_name(name);
  if (!normal) return answer->finish(Answer::failure(Fault::invalid, kNameRule));
  if (!printable(description, kMostDescriptionBytes)) return answer->finish(Answer::failure(Fault::invalid, kDescriptionRule));

  auto self = shared_from_this();
  auto claims = _changes->claims();
  const auto refuse = [claims, answer](const auto& why) {
    claims->release();
    answer->finish(Answer::from(why));
  };

  const auto put = [=](std::optional<std::uint32_t> number) {
    const auto id = self->_new_id();
    auto change = std::make_shared<Change<Group>>();
    change->actor = actor;
    change->keys = [id](const Image&) { return std::vector<std::string>{group_key(id)}; };
    change->judge = [=](const Image&, const Read& read) {
      Judged<Group> judged;
      if (const auto free = self->_claim_group_name(*claims, *normal); !free.ok()) {
        judged.outcome = Answer::from(free);
        return judged;
      }
      const auto made = SharedGroup::make(*normal, description, number, self->_wall.unix_us());
      judged.outcome = Answer::success(group_of(id, made));
      judged.writes.push_back({group_key(id), encode(made), read.at(group_key(id)).seen});
      judged.action = "group.create";
      judged.subject = id;
      judged.detail = *normal;
      return judged;
    };
    change->claims = claims;
    change->over = answered(answer);
    change->deadline = deadline;
    change->executor = executor;
    change->done = finishing(answer);
    self->_changes->make(std::move(change));
  };

  // As for a user.
  const bool numbered = self->_numbers != nullptr;
  _changes->covered(numbered, deadline, executor, [=](Outcome<Follower::View> covered) {
    const auto view = begun(std::move(covered));
    if (!view.ok()) return refuse(view);
    if (const auto free = self->_claim_group_name(*claims, *normal); !free.ok()) return refuse(free);
    if (!numbered) return put(std::nullopt);
    self->_numbers->next_group(executor, [=](Outcome<std::uint32_t> number) {
      if (!number.ok()) return refuse(number);
      put(number.value);
    });
  });
}

void Directory::group(std::string id, Deadline, Executor executor, Done<Outcome<std::optional<Group>>> done) const {
  answer_from<std::optional<Group>>(*_follower, std::move(executor), std::move(done),
                                    [&](const Image& image) { return Outcome<std::optional<Group>>::success(copied(image.group(id))); });
}

void Directory::group_by_name(std::string name, Deadline, Executor executor, Done<Outcome<std::optional<Group>>> done) const {
  answer_from<std::optional<Group>>(*_follower, std::move(executor), std::move(done), [&](const Image& image) {
    const auto normal = normal_name(name);
    return normal ? only(image.group_by_name(*normal), "the name " + *normal) : Outcome<std::optional<Group>>::success(std::nullopt);
  });
}

void Directory::groups(Deadline, Executor executor, Done<Outcome<std::vector<Group>>> done) const {
  answer_from<std::vector<Group>>(*_follower, std::move(executor), std::move(done),
                                  [](const Image& image) { return Outcome<std::vector<Group>>::success(image.groups()); });
}

void Directory::update_group(audit::Actor actor, std::string id, GroupChange change, std::optional<std::uint64_t> expected, Deadline deadline,
                             Executor executor, Done<Outcome<Group>> done) {
  auto answer = answering<Group>(deadline, executor, std::move(done), kChangeLate);
  auto self = shared_from_this();
  auto claims = change.name ? _changes->claims() : nullptr;
  const auto apply = [self, claims, change](SharedGroup& group, Stamp stamp) {
    using Answer = Outcome<Edit>;
    std::optional<std::string> name;
    if (change.name) {
      name = normal_name(*change.name);
      if (!name) return Answer::failure(Fault::invalid, kNameRule);
    }
    if (change.description && !printable(*change.description, kMostDescriptionBytes)) return Answer::failure(Fault::invalid, kDescriptionRule);

    const bool renamed = name && group.name.is_changed_by(*name);
    const bool described = change.description && *change.description != group.description.value;
    if (renamed) {
      if (const auto free = self->_claim_group_name(*claims, *name); !free.ok()) return Answer::from(free);
      group.name.set(*name, stamp);
    }
    if (described) group.description.set(*change.description, stamp);
    if (!renamed && !described) return Answer::success();
    group.touch(stamp);
    return Answer::success({"group.update", group.name.value});
  };
  _edit_group(std::move(actor), std::move(id), expected, apply, claims, answered(answer), deadline, std::move(executor), finishing(answer));
}

void Directory::remove_group(audit::Actor actor, std::string id, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor,
                             Done<Outcome<>> done) {
  auto answer = answering<Nothing>(deadline, executor, std::move(done), kChangeLate);
  auto self = shared_from_this();
  auto change = std::make_shared<Change<Nothing>>();
  change->actor = std::move(actor);
  change->keys = [id](const Image& image) {
    if (!image.group(id)) return std::vector<std::string>{};
    auto keys = with_memberships(image, group_key(id), [&](const Membership& membership) { return membership.group_id == id; });
    keys.push_back(grant_key(id));
    keys.push_back(group_policy_key(id));
    return keys;
  };
  change->judge = [self, id, expected](const Image&, const Read& read) {
    Judged<Nothing> judged;
    auto group = live_group(read, id, expected);
    judged.outcome = Outcome<>::from(group);
    if (!group.ok()) return judged;
    judged.action = "group.remove";
    judged.subject = id;
    judged.detail = group.value.name.value;
    group.value.remove(group.value.next_stamp(self->_wall.unix_us()));
    judged.writes.push_back({group_key(id), encode(group.value), read.at(group_key(id)).seen});
    remove_memberships(read, judged.writes);
    remove_at(read, grant_key(id), judged.writes);
    remove_at(read, group_policy_key(id), judged.writes);
    return judged;
  };
  change->over = answered(answer);
  change->deadline = deadline;
  change->executor = std::move(executor);
  change->done = finishing(answer);
  _changes->make(std::move(change));
}

// ---------------------------------------------------------------- memberships

void Directory::add_member(audit::Actor actor, std::string group_id, std::string user_id, Deadline deadline, Executor executor, Done<Outcome<>> done) {
  auto answer = answering<Nothing>(deadline, executor, std::move(done), kChangeLate);
  auto self = shared_from_this();
  const auto key = membership_key(group_id, user_id, dannan::identity::hex(random_bytes(_entropy, 8)));
  auto change = std::make_shared<Change<Nothing>>();
  change->actor = std::move(actor);
  change->keys = [=](const Image& image) {
    std::vector<std::string> keys;
    if (image.group(group_id)) keys.push_back(group_key(group_id));
    if (image.user(user_id)) keys.push_back(user_key(user_id));
    if (keys.size() == 2) keys.push_back(key);
    return keys;
  };
  change->judge = [=](const Image& image, const Read& read) {
    Judged<Nothing> judged;
    judged.outcome = Outcome<>::from(live_group(read, group_id));
    if (judged.outcome.ok()) judged.outcome = Outcome<>::from(live_user(read, user_id));
    if (!judged.outcome.ok()) return judged;
    const auto groups = image.groups_of(user_id);
    if (std::find(groups.begin(), groups.end(), group_id) != groups.end()) return judged;

    Membership membership;
    membership.group_id = group_id;
    membership.user_id = user_id;
    membership.added = self->_wall.unix_ms() / 1000;
    judged.writes.push_back({key, encode(membership), read.at(key).seen});
    judged.action = "group.member.add";
    judged.subject = group_id;
    judged.detail = "user " + user_id;
    return judged;
  };
  change->over = answered(answer);
  change->deadline = deadline;
  change->executor = std::move(executor);
  change->done = finishing(answer);
  _changes->make(std::move(change));
}

void Directory::remove_member(audit::Actor actor, std::string group_id, std::string user_id, Deadline deadline, Executor executor, Done<Outcome<>> done) {
  auto answer = answering<Nothing>(deadline, executor, std::move(done), kChangeLate);
  auto change = std::make_shared<Change<Nothing>>();
  change->actor = std::move(actor);
  // Two nodes may each have added them, so there may be more than one to remove.
  change->keys = [=](const Image& image) {
    std::vector<std::string> keys;
    for (const auto& membership : image.memberships()) {
      if (membership.group_id == group_id && membership.user_id == user_id) keys.push_back(std::string(kMembershipKeys) + membership.key);
    }
    return keys;
  };
  change->judge = [=](const Image&, const Read& read) {
    Judged<Nothing> judged;
    remove_memberships(read, judged.writes);
    if (judged.writes.empty()) judged.outcome = Outcome<>::failure(Fault::not_found, "the user is not in the group");
    judged.action = "group.member.remove";
    judged.subject = group_id;
    judged.detail = "user " + user_id;
    return judged;
  };
  change->over = answered(answer);
  change->deadline = deadline;
  change->executor = std::move(executor);
  change->done = finishing(answer);
  _changes->make(std::move(change));
}

void Directory::members(std::string group_id, Deadline, Executor executor, Done<Outcome<std::vector<std::string>>> done) const {
  answer_from<std::vector<std::string>>(*_follower, std::move(executor), std::move(done),
                                        [&](const Image& image) { return Outcome<std::vector<std::string>>::success(image.members(group_id)); });
}

void Directory::groups_of(std::string user_id, Deadline, Executor executor, Done<Outcome<std::vector<std::string>>> done) const {
  answer_from<std::vector<std::string>>(*_follower, std::move(executor), std::move(done),
                                        [&](const Image& image) { return Outcome<std::vector<std::string>>::success(image.groups_of(user_id)); });
}

void Directory::memberships(Deadline, Executor executor, Done<Outcome<std::vector<Membership>>> done) const {
  answer_from<std::vector<Membership>>(*_follower, std::move(executor), std::move(done),
                                       [](const Image& image) { return Outcome<std::vector<Membership>>::success(image.memberships()); });
}

// ---------------------------------------------------------------- numbers

void Directory::allocate_numbers(audit::Actor actor, Deadline deadline, Executor executor, Done<Outcome<Numbered>> done) {
  using Answer = Outcome<Numbered>;
  auto answer = answering<Numbered>(deadline, executor, std::move(done), kChangeLate);
  if (!_numbers) return answer->finish(Answer::failure(Fault::refused, "no POSIX number range is configured"));
  auto self = shared_from_this();
  _follower->covered(kBackfillDeadline, executor, [=](Outcome<Follower::View> covered) {
    const auto view = begun(std::move(covered));
    if (!view.ok()) return answer->finish(Answer::from(view));
    auto people = std::make_shared<std::vector<User>>(view.value->users());
    std::erase_if(*people, [](const User& one) { return one.kind != Kind::person || one.posix_number; });
    auto teams = std::make_shared<std::vector<Group>>(view.value->groups());
    std::erase_if(*teams, [](const Group& one) { return one.posix_number.has_value(); });
    std::stable_sort(people->begin(), people->end(), [](const User& a, const User& b) { return a.created < b.created; });
    std::stable_sort(teams->begin(), teams->end(), [](const Group& a, const Group& b) { return a.created < b.created; });

    auto counted = std::make_shared<Numbered>();
    auto failure = std::make_shared<std::optional<Answer>>();
    const auto finish = [=] {
      // One entry for the pass, whatever came of it, as well as each record's own.
      self->_changes->record(actor, "ldap.posix.allocate", "directory",
                             std::to_string(counted->users) + " users, " + std::to_string(counted->groups) + " groups", executor,
                             [=] { answer->finish(failure->value_or(Answer::success(*counted))); });
    };
    // One removed or numbered meanwhile is passed over.
    const auto count = [=](const auto& put, std::uint32_t number, std::size_t& into) {
      if (put.ok() && put.value.posix_number == number) ++into;
      if (!put.ok() && put.fault != Fault::not_found) *failure = Answer::from(put);
    };
    const auto never = [] { return false; };

    in_turn<User>(
        people, 0,
        [=](const User& user, std::function<void()> next) {
          if (*failure) return next();
          self->_numbers->next_user(executor, [=, id = user.id](Outcome<std::uint32_t> number) {
            if (!number.ok()) {
              *failure = Answer::from(number);
              return next();
            }
            const auto apply = [to = number.value](SharedUser& record, Stamp stamp) {
              if (record.posix_number.value) return Outcome<Edit>::success();
              record.posix_number.set(to, stamp);
              record.touch(stamp);
              return Outcome<Edit>::success({"user.update", "POSIX number"});
            };
            self->_edit_user(actor, id, std::nullopt, apply, nullptr, never, kBackfillDeadline, executor, [=, to = number.value](Outcome<User> put) {
              count(put, to, counted->users);
              next();
            });
          });
        },
        [=] {
          in_turn<Group>(
              teams, 0,
              [=](const Group& group, std::function<void()> next) {
                if (*failure) return next();
                self->_numbers->next_group(executor, [=, id = group.id](Outcome<std::uint32_t> number) {
                  if (!number.ok()) {
                    *failure = Answer::from(number);
                    return next();
                  }
                  const auto apply = [to = number.value](SharedGroup& record, Stamp stamp) {
                    if (record.posix_number.value) return Outcome<Edit>::success();
                    record.posix_number.set(to, stamp);
                    record.touch(stamp);
                    return Outcome<Edit>::success({"group.update", record.name.value});
                  };
                  self->_edit_group(actor, id, std::nullopt, apply, nullptr, never, kBackfillDeadline, executor, [=, to = number.value](Outcome<Group> put) {
                    count(put, to, counted->groups);
                    next();
                  });
                });
              },
              finish);
        });
  });
}

// ---------------------------------------------------------------- steps

std::string Directory::_new_id() const { return dannan::identity::to_string(dannan::identity::RandomId<RecordIdTag>::random(_entropy)); }

void Directory::_edit_user(audit::Actor actor, std::string id, std::optional<std::uint64_t> expected, std::function<Outcome<Edit>(SharedUser&, Stamp)> apply,
                           std::shared_ptr<Claims> claims, std::function<bool()> over, Deadline deadline, Executor executor, Done<Outcome<User>> done) {
  auto change = std::make_shared<Change<User>>();
  change->actor = std::move(actor);
  change->keys = [id](const Image& image) { return image.user(id) ? std::vector<std::string>{user_key(id)} : std::vector<std::string>{}; };
  change->judge = [self = shared_from_this(), id, expected, apply = std::move(apply)](const Image&, const Read& read) {
    Judged<User> judged;
    auto user = live_user(read, id, expected);
    judged.outcome = Outcome<User>::from(user);
    if (!user.ok()) return judged;
    auto edit = apply(user.value, user.value.next_stamp(self->_wall.unix_us()));
    judged.outcome = edit.ok() ? Outcome<User>::success(user_of(id, user.value)) : Outcome<User>::from(edit);
    if (!edit.ok() || edit.value.action.empty()) return judged;
    judged.writes.push_back({user_key(id), encode(user.value), read.at(user_key(id)).seen});
    judged.action = std::move(edit.value.action);
    judged.subject = id;
    judged.detail = std::move(edit.value.detail);
    return judged;
  };
  change->claims = std::move(claims);
  change->over = std::move(over);
  change->deadline = deadline;
  change->executor = std::move(executor);
  change->done = std::move(done);
  _changes->make(std::move(change));
}

void Directory::_edit_group(audit::Actor actor, std::string id, std::optional<std::uint64_t> expected, std::function<Outcome<Edit>(SharedGroup&, Stamp)> apply,
                            std::shared_ptr<Claims> claims, std::function<bool()> over, Deadline deadline, Executor executor, Done<Outcome<Group>> done) {
  auto change = std::make_shared<Change<Group>>();
  change->actor = std::move(actor);
  change->keys = [id](const Image& image) { return image.group(id) ? std::vector<std::string>{group_key(id)} : std::vector<std::string>{}; };
  change->judge = [self = shared_from_this(), id, expected, apply = std::move(apply)](const Image&, const Read& read) {
    Judged<Group> judged;
    auto group = live_group(read, id, expected);
    judged.outcome = Outcome<Group>::from(group);
    if (!group.ok()) return judged;
    auto edit = apply(group.value, group.value.next_stamp(self->_wall.unix_us()));
    judged.outcome = edit.ok() ? Outcome<Group>::success(group_of(id, group.value)) : Outcome<Group>::from(edit);
    if (!edit.ok() || edit.value.action.empty()) return judged;
    judged.writes.push_back({group_key(id), encode(group.value), read.at(group_key(id)).seen});
    judged.action = std::move(edit.value.action);
    judged.subject = id;
    judged.detail = std::move(edit.value.detail);
    return judged;
  };
  change->claims = std::move(claims);
  change->over = std::move(over);
  change->deadline = deadline;
  change->executor = std::move(executor);
  change->done = std::move(done);
  _changes->make(std::move(change));
}

Outcome<> Directory::_claim_user_name(Claims& claims, const std::string& name) const {
  return _changes->claim(claims, "user name", name, "the name " + name + " is taken", [&](const Image& image) { return image.user_by_name(name); });
}

Outcome<> Directory::_claim_user_email(Claims& claims, const std::string& email) const {
  return _changes->claim(claims, "user email", email, "the address " + email + " is taken", [&](const Image& image) { return image.user_by_email(email); });
}

Outcome<> Directory::_claim_group_name(Claims& claims, const std::string& name) const {
  return _changes->claim(claims, "group name", name, "the name " + name + " is taken", [&](const Image& image) { return image.group_by_name(name); });
}

}  // namespace lugh::directory
