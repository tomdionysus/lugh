//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/oauth/consents.h"

#include <utility>

#include "lugh/core/steps.h"
#include "lugh/directory/image.h"
#include "lugh/directory/shared_access.h"
#include "lugh/directory/shared_records.h"
#include "lugh/scopes/scope.h"

namespace lugh::oauth {

namespace {

constexpr const char* kReadLate = "the consents were not read within the deadline";
constexpr const char* kForgetLate = "the consents were not removed within the deadline";

}  // namespace

Consents::Consents(std::shared_ptr<directory::Changes> changes, directory::Space& space, const dannan::contract::WallClock& wall)
    : _changes(std::move(changes)), _space(space), _wall(wall) {}

void Consents::scopes(std::string user_id, std::string client_id, Deadline deadline, Executor executor, Done<Outcome<std::vector<std::string>>> done) const {
  using Answer = Outcome<std::vector<std::string>>;
  auto answer = answering<std::vector<std::string>>(deadline, executor, std::move(done), kReadLate);
  const auto key = directory::consent_key(user_id, client_id);
  _space.newest(deadline, executor, [self = shared_from_this(), answer, key, deadline, executor](Outcome<directory::Head> newest) {
    if (!newest.ok()) return answer->finish(Answer::from(newest));
    self->_space.read(newest.value, key, deadline, executor, [answer, key](Outcome<directory::Stored> stored) {
      // A head no longer held is not a consent that was never given.
      if (!stored.ok()) return answer->finish(Answer::failure(undecided(stored.fault) ? stored.fault : Fault::failed, stored.message));
      directory::Read read;
      read.emplace(key, std::move(stored.value));
      const auto held = directory::held_at<directory::SharedScopes>(read, key, directory::read_scopes);
      if (!held.ok()) return answer->finish(Answer::from(held));
      answer->finish(Answer::success(held.value ? held.value->scopes.values() : std::vector<std::string>{}));
    });
  });
}

void Consents::grant(audit::Actor actor, std::string user_id, std::string client_id, std::vector<std::string> scopes, Deadline deadline, Executor executor,
                     Done<Outcome<>> done) {
  using Answer = Outcome<>;
  auto answer = answering<Nothing>(deadline, executor, std::move(done), directory::kChangeLate);
  const auto user = directory::user_key(user_id);
  const auto key = directory::consent_key(user_id, client_id);
  auto change = std::make_shared<directory::Changes::Change<Nothing>>();
  change->actor = std::move(actor);
  change->keys = [user, key](const directory::Image&) { return std::vector<std::string>{user, key}; };
  change->judge = [self = shared_from_this(), user, key, client_id, scopes = std::move(scopes)](const directory::Image&, const directory::Read& read) {
    directory::Changes::Judged<Nothing> judged;
    // None for one who is gone. One removed at this very moment may leave it behind, unread for ever: an id is never used again.
    const auto person = directory::held_at<directory::SharedUser>(read, user, directory::read_user);
    const auto held = directory::held_at<directory::SharedScopes>(read, key, directory::read_scopes);
    if (!person.ok() || !held.ok()) {
      judged.outcome = person.ok() ? Answer::from(held) : Answer::from(person);
      return judged;
    }
    if (!person.value || person.value->is_removed()) {
      judged.outcome = Answer::failure(Fault::not_found, "no such user");
      return judged;
    }
    judged.outcome = Answer::success();
    auto consent = held.value.value_or(directory::SharedScopes{});
    auto all = consent.scopes.values();
    all.insert(all.end(), scopes.begin(), scopes.end());
    if (!consent.set(scopes::united(std::move(all)), consent.next_stamp(self->_wall.unix_us()))) return judged;
    judged.writes.push_back({key, directory::encode(consent), read.at(key).seen});
    judged.action = "consent.grant";
    judged.subject = client_id;
    judged.detail = scopes::join(scopes);
    return judged;
  };
  change->over = directory::answered(answer);
  change->deadline = deadline;
  change->executor = std::move(executor);
  change->done = directory::finishing(answer);
  _changes->make(std::move(change));
}

void Consents::forget(audit::Actor actor, std::string user_id, Deadline deadline, Executor executor, Done<Status> done) {
  auto answer = Completion<Status>::start(deadline, executor, std::move(done), [] { return Status::failure(kForgetLate); });
  auto self = shared_from_this();
  _space.newest(deadline, executor, [=](Outcome<directory::Head> newest) {
    if (!newest.ok()) return answer->finish(Status::failure(newest.message));
    auto keys = std::make_shared<std::vector<std::string>>();
    self->_list(newest.value, user_id, directory::consent_key(user_id, ""), keys, deadline, executor, [=](Outcome<> listed) {
      if (!listed.ok()) return answer->finish(Status::failure(listed.message));
      if (keys->empty()) return answer->finish(Status::success());
      auto change = std::make_shared<directory::Changes::Change<Nothing>>();
      change->actor = actor;
      change->keys = [keys](const directory::Image&) { return *keys; };
      // Removed unread, so one that cannot be read goes too.
      change->judge = [keys, user_id](const directory::Image&, const directory::Read& read) {
        directory::Changes::Judged<Nothing> judged;
        judged.outcome = Outcome<>::success();
        for (const auto& key : *keys) directory::remove_at(read, key, judged.writes);
        judged.action = "consent.forget";
        judged.subject = user_id;
        judged.detail = std::to_string(judged.writes.size()) + " removed";
        return judged;
      };
      change->over = [answer] { return answer->answered(); };
      change->deadline = deadline;
      change->executor = executor;
      change->done = [answer](Outcome<> removed) { answer->finish(removed.ok() ? Status::success() : Status::failure(removed.message)); };
      self->_changes->make(std::move(change));
    });
  });
}

void Consents::_list(directory::Head at, std::string user_id, std::string after, Keys keys, Deadline deadline, Executor executor, Done<Outcome<>> done) const {
  _space.list(at, std::move(after), deadline, executor, [=, self = shared_from_this()](Outcome<directory::Page> page) {
    if (!page.ok()) return done(Outcome<>::from(page));
    const auto theirs = directory::consent_key(user_id, "");
    for (const auto& entry : page.value.entries) {
      if (!entry.key.starts_with(theirs)) return done(Outcome<>::success());
      keys->push_back(entry.key);
    }
    if (!page.value.next) return done(Outcome<>::success());
    self->_list(at, user_id, *page.value.next, keys, deadline, executor, done);
  });
}

}  // namespace lugh::oauth
