//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/authn/policy.h"

#include <algorithm>
#include <utility>
#include <vector>

#include "lugh/directory/image.h"
#include "lugh/directory/shared_access.h"

namespace lugh::authn {

std::string_view acr(Assurance assurance) {
  switch (assurance) {
    case Assurance::pwd:
      return "urn:lugh:acr:pwd";
    case Assurance::mfa:
      return "urn:lugh:acr:mfa";
    case Assurance::phr:
      return "urn:lugh:acr:phr";
  }
  return "urn:lugh:acr:pwd";
}

std::optional<Assurance> assurance_from_acr(std::string_view text) {
  for (const auto level : {Assurance::pwd, Assurance::mfa, Assurance::phr}) {
    if (acr(level) == text) return level;
  }
  return std::nullopt;
}

Policies::Policies(std::shared_ptr<directory::Changes> changes, std::shared_ptr<directory::Follower> follower, const dannan::contract::WallClock& wall)
    : _changes(std::move(changes)), _follower(std::move(follower)), _wall(wall) {}

void Policies::global(Deadline, Executor executor, Done<Outcome<Assurance>> done) const {
  directory::answer_from<Assurance>(*_follower, std::move(executor), std::move(done),
                                    [](const directory::Image& image) { return Outcome<Assurance>::success(image.policy().value_or(kDefault)); });
}

void Policies::global_set(audit::Actor actor, Assurance level, Deadline deadline, Executor executor, Done<Outcome<>> done) {
  _set(std::move(actor), std::string(directory::kGlobalPolicyKey), std::nullopt, level, deadline, std::move(executor), std::move(done));
}

void Policies::group(std::string group_id, Deadline, Executor executor, Done<Outcome<std::optional<Assurance>>> done) const {
  using Answer = Outcome<std::optional<Assurance>>;
  directory::answer_from<std::optional<Assurance>>(*_follower, std::move(executor), std::move(done),
                                                   [&](const directory::Image& image) { return Answer::success(image.group_policy(group_id)); });
}

void Policies::group_set(audit::Actor actor, std::string group_id, std::optional<Assurance> level, Deadline deadline, Executor executor, Done<Outcome<>> done) {
  auto key = directory::group_policy_key(group_id);
  _set(std::move(actor), std::move(key), std::move(group_id), level, deadline, std::move(executor), std::move(done));
}

void Policies::required(std::string user_id, Deadline, Executor executor, Done<Outcome<Assurance>> done) const {
  directory::answer_from<Assurance>(*_follower, std::move(executor), std::move(done), [&](const directory::Image& image) {
    auto level = image.policy().value_or(kDefault);
    for (const auto& group_id : image.groups_of(user_id)) level = std::max(level, image.group_policy(group_id).value_or(level));
    return Outcome<Assurance>::success(level);
  });
}

void Policies::_set(audit::Actor actor, std::string key, std::optional<std::string> group_id, std::optional<Assurance> level, Deadline deadline,
                    Executor executor, Done<Outcome<>> done) {
  auto answer = answering<Nothing>(deadline, executor, std::move(done), directory::kChangeLate);
  auto change = std::make_shared<directory::Changes::Change<Nothing>>();
  change->actor = std::move(actor);
  change->keys = [key, group_id](const directory::Image&) {
    std::vector<std::string> keys{key};
    if (group_id) keys.push_back(directory::group_key(*group_id));
    return keys;
  };
  change->judge = [self = shared_from_this(), key, group_id, level](const directory::Image&, const directory::Read& read) {
    directory::Changes::Judged<Nothing> judged;
    if (group_id) judged.outcome = Outcome<>::from(directory::live_group(read, *group_id));
    if (!judged.outcome.ok()) return judged;
    const auto held = directory::held_at<directory::SharedPolicy>(read, key, directory::read_policy);
    judged.outcome = Outcome<>::from(held);
    if (!held.ok()) return judged;
    auto policy = held.value.value_or(directory::SharedPolicy{});
    if (!policy.set(level, policy.next_stamp(self->_wall.unix_us()))) return judged;
    judged.writes.push_back({key, directory::encode(policy), read.at(key).seen});
    judged.action = "policy.set";
    judged.subject = group_id.value_or("global");
    judged.detail = level ? std::string(acr(*level)) : "none";
    return judged;
  };
  change->over = directory::answered(answer);
  change->deadline = deadline;
  change->executor = std::move(executor);
  change->done = directory::finishing(answer);
  _changes->make(std::move(change));
}

}  // namespace lugh::authn
