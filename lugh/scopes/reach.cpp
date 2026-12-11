//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/scopes/reach.h"

#include <algorithm>
#include <optional>
#include <set>

#include "lugh/core/awaited.h"
#include "lugh/core/steps.h"
#include "lugh/scopes/scope.h"

namespace lugh::scopes {

namespace {

constexpr Deadline kStepDeadline = std::chrono::seconds(30);

using Answer = Reach::Answer;

Answer undecided_by(Fault fault, std::string why) { return Answer{Answer::Kind::undecided, Outcome<>::failure(fault, std::move(why)), nullptr}; }

bool holds(const std::vector<std::string>& scopes, const std::string& scope) { return std::find(scopes.begin(), scopes.end(), scope) != scopes.end(); }

}  // namespace

// One question, while it is being answered.
struct Reach::Asked {
  Asking asking;
  Change change;
  Executor executor;
  std::shared_ptr<Completion<Answer>> answer;
  Turn turn;
  // What all that is changed holds, and the first thing that could not be read.
  std::vector<std::string> held;
  std::optional<Outcome<>> unread;
  // Who administers now, and who would after the change.
  std::set<std::string> before, after;
};

Reach::Reach(std::shared_ptr<Grants> grants, std::shared_ptr<directory::Directory> directory, std::shared_ptr<apps::Apps> apps,
             std::shared_ptr<authn::Factors> factors, std::shared_ptr<audit::AuditLog> audit)
    : _grants(std::move(grants)), _directory(std::move(directory)), _apps(std::move(apps)), _factors(std::move(factors)), _audit(std::move(audit)) {}

void Reach::ask(Asking asking, Change change, Deadline deadline, Executor executor, Done<Answer> done) {
  auto asked = std::make_shared<Asked>();
  asked->asking = std::move(asking);
  asked->change = std::move(change);
  asked->executor = executor;
  asked->answer = Completion<Answer>::start(deadline, executor, std::move(done),
                                            [] { return undecided_by(Fault::timed_out, "what the change touches was not read within the deadline"); });
  auto self = shared_from_this();
  const auto wait = [](std::shared_ptr<Reach> reach) -> Task<Turn> {
    auto guard = co_await reach->_one_at_a_time.lock();
    co_return std::make_shared<Held>(reach, std::move(guard));
  };
  spawned<Turn>(
      executor, wait(self),
      [self, asked](Turn turn) {
        if (!turn) return asked->answer->finish(undecided_by(Fault::failed, "the change could not be given its turn"));
        asked->turn = std::move(turn);
        self->_compare(asked);
      },
      [](const std::string&) { return Turn(); });
}

void Reach::_compare(std::shared_ptr<Asked> asked) {
  if (holds(asked->asking.scopes, kPoliciesWrite)) return _last_administrator(std::move(asked));
  asked->held = asked->change.scopes;

  auto self = shared_from_this();
  using Next = std::function<void()>;
  const auto add = [asked](const std::vector<std::string>& scopes) { asked->held.insert(asked->held.end(), scopes.begin(), scopes.end()); };
  const auto list = [](const std::vector<std::string>& ids) { return std::make_shared<std::vector<std::string>>(ids); };

  const Next decide = [self, asked] {
    if (asked->unread) return asked->answer->finish(Answer{Answer::Kind::undecided, *asked->unread, nullptr});
    const auto names = oidc_scopes();
    std::vector<std::string> missing;
    for (const auto& scope : united(asked->held)) {
      if (!holds(names, scope) && !holds(asked->asking.scopes, scope)) missing.push_back(scope);
    }
    if (missing.empty()) return self->_last_administrator(asked);
    const auto& change = asked->change;
    std::string target;
    for (const auto* ids : {&change.groups, &change.people, &change.clients}) {
      if (target.empty() && !ids->empty()) target = ids->front();
    }
    self->_audit->record(audit::Event{"privilege.refused", asked->asking.actor.id, target, asked->asking.actor.source, "lacks " + join(missing)}, kStepDeadline,
                         asked->executor, [asked](Status) {
                           asked->answer->finish(Answer{Answer::Kind::lacking,
                                                        Outcome<>::failure(Fault::refused, "that holds more than you do, so you may not change it"), nullptr});
                         });
  };
  const Next clients = [self, asked, add, list, decide] {
    in_turn<std::string>(
        list(asked->change.clients), 0,
        [=](const std::string& id, Next next) {
          self->_apps->app(id, kStepDeadline, asked->executor, [=](Outcome<std::optional<apps::App>> found) {
            if (!found.ok()) {
              asked->unread = Outcome<>::from(found);
            } else if (found.value) {
              add(found.value->scopes);
              add(found.value->client_scopes);
            }
            next();
          });
        },
        decide);
  };
  const Next people = [self, asked, add, list, clients] {
    in_turn<std::string>(
        list(asked->change.people), 0,
        [=](const std::string& id, Next next) {
          self->_grants->effective(id, kStepDeadline, asked->executor, [=](Outcome<std::vector<std::string>> found) {
            if (!found.ok()) {
              asked->unread = Outcome<>::from(found);
            } else {
              add(found.value);
            }
            next();
          });
        },
        clients);
  };
  in_turn<std::string>(
      list(asked->change.groups), 0,
      [=](const std::string& id, Next next) {
        self->_grants->group(id, kStepDeadline, asked->executor, [=](Outcome<Granted> found) {
          if (found.ok()) {
            add(found.value.scopes);
          } else if (found.fault != Fault::not_found) {
            asked->unread = Outcome<>::from(found);
          }
          next();
        });
      },
      people);
}

// Nobody left who may set grants is a directory that cannot be mended from inside. Counted are the
// people who could sign in and do it: enabled, enrolled, with a second factor, in a group that grants
// it. Recovery codes are no such factor: they run out.
void Reach::_last_administrator(std::shared_ptr<Asked> asked) {
  const auto allow = [asked] { asked->answer->finish(Answer{Answer::Kind::allowed, Outcome<>::success(), std::move(asked->turn)}); };
  if (!asked->change.takes && asked->change.factor.empty()) return allow();

  auto self = shared_from_this();
  using Next = std::function<void()>;
  const auto unread = [asked](const auto& outcome) { asked->unread = Outcome<>::from(outcome); };
  const auto executor = asked->executor;

  const auto person = [=](const std::string& group_id, const std::string& user_id, Next next) {
    if (asked->unread) return next();
    self->_directory->user(user_id, kStepDeadline, executor, [=](Outcome<std::optional<directory::User>> found) {
      if (!found.ok()) {
        unread(found);
        return next();
      }
      if (!found.value || found.value->kind != directory::Kind::person || !found.value->enrolled || found.value->disabled) return next();
      self->_factors->list(user_id, kStepDeadline, executor, [=](Outcome<std::vector<authn::FactorInfo>> factors) {
        if (!factors.ok()) {
          unread(factors);
          return next();
        }
        const auto& change = asked->change;
        for (const auto& factor : factors.value) {
          if (!factor.confirmed || factor.kind == authn::FactorKind::recovery) continue;
          asked->before.insert(user_id);
          if (factor.id != change.factor && !(change.takes && change.takes(group_id, user_id))) asked->after.insert(user_id);
        }
        next();
      });
    });
  };
  const auto group = [=](const directory::Group& one, Next next) {
    if (asked->unread) return next();
    self->_grants->group(one.id, kStepDeadline, executor, [=, id = one.id](Outcome<Granted> granted) {
      if (!granted.ok()) {
        if (granted.fault != Fault::not_found) unread(granted);
        return next();
      }
      if (!holds(granted.value.scopes, kPoliciesWrite)) return next();
      self->_directory->members(id, kStepDeadline, executor, [=](Outcome<std::vector<std::string>> members) {
        if (!members.ok()) {
          unread(members);
          return next();
        }
        in_turn<std::string>(
            std::make_shared<std::vector<std::string>>(std::move(members.value)), 0, [=](const std::string& user_id, Next then) { person(id, user_id, then); },
            next);
      });
    });
  };
  _directory->groups(kStepDeadline, executor, [=](Outcome<std::vector<directory::Group>> groups) {
    if (!groups.ok()) return asked->answer->finish(Answer{Answer::Kind::undecided, Outcome<>::from(groups), nullptr});
    in_turn<directory::Group>(std::make_shared<std::vector<directory::Group>>(std::move(groups.value)), 0, group, [=] {
      if (asked->unread) return asked->answer->finish(Answer{Answer::Kind::undecided, *asked->unread, nullptr});
      if (!asked->before.empty() && asked->after.empty())
        return asked->answer->finish(undecided_by(Fault::refused, "that would leave nobody who can administer the directory"));
      allow();
    });
  });
}

}  // namespace lugh::scopes
