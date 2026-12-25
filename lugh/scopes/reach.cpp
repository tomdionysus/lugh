//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/scopes/reach.h"

#include <algorithm>
#include <map>
#include <optional>

#include "lugh/core/awaited.h"
#include "lugh/core/steps.h"
#include "lugh/directory/changes.h"
#include "lugh/directory/image.h"
#include "lugh/scopes/scope.h"

namespace lugh::scopes {

namespace {

constexpr Deadline kStepDeadline = std::chrono::seconds(30);

using Answer = Reach::Answer;

Answer undecided(Outcome<> why) { return Answer{Answer::Kind::undecided, std::move(why), nullptr}; }

Answer undecided_by(Fault fault, std::string why) { return undecided(Outcome<>::failure(fault, std::move(why))); }

bool holds(const std::vector<std::string>& scopes, const std::string& scope) { return std::find(scopes.begin(), scopes.end(), scope) != scopes.end(); }

}  // namespace

// One question, while it is being answered.
struct Reach::Asked {
  Asking asking;
  Change change;
  Executor executor;
  std::shared_ptr<Completion<Answer>> answer;
  Turn turn;
  // The directory as it stood when the turn came: all of the question is judged by this one view.
  Outcome<directory::Follower::View> view;
  // What all that is changed holds, and the first thing that could not be read.
  std::vector<std::string> held;
  std::optional<Outcome<>> unread;
  // Whether anyone administers now, and whether anyone would after the change.
  bool before = false, after = false;
};

Reach::Reach(std::shared_ptr<directory::Follower> follower, std::shared_ptr<apps::Apps> apps, std::shared_ptr<authn::Factors> factors,
             std::shared_ptr<audit::AuditLog> audit)
    : _follower(std::move(follower)), _apps(std::move(apps)), _factors(std::move(factors)), _audit(std::move(audit)) {}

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
        asked->view = directory::begun(self->_follower->current());
        self->_compare(asked);
      },
      [](const std::string&) { return Turn(); });
}

void Reach::_compare(std::shared_ptr<Asked> asked) {
  if (holds(asked->asking.scopes, kPoliciesWrite)) return _last_administrator(std::move(asked));
  if (!asked->view.ok()) return asked->answer->finish(undecided(Outcome<>::from(asked->view)));

  const auto add = [asked](const std::vector<std::string>& scopes) { asked->held.insert(asked->held.end(), scopes.begin(), scopes.end()); };
  add(asked->change.scopes);
  for (const auto& id : asked->change.groups) add(asked->view.value->granted(id).scopes);
  for (const auto& id : asked->change.people) add(asked->view.value->scopes_of(id));

  auto self = shared_from_this();
  using Next = std::function<void()>;
  const Next decide = [self, asked] {
    if (asked->unread) return asked->answer->finish(undecided(*asked->unread));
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
  in_turn<std::string>(
      std::make_shared<std::vector<std::string>>(asked->change.clients), 0,
      [self, asked, add](const std::string& id, Next next) {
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
}

// Nobody left who may set grants is a directory that cannot be mended from inside. Counted are the
// people who could sign in and do it: enabled, enrolled, with a second factor, in a group that grants
// it. Recovery codes are no such factor: they run out.
void Reach::_last_administrator(std::shared_ptr<Asked> asked) {
  const auto allow = [asked] { asked->answer->finish(Answer{Answer::Kind::allowed, Outcome<>::success(), std::move(asked->turn)}); };
  const auto& change = asked->change;
  if (!change.takes && change.factor.empty()) return allow();
  if (!asked->view.ok()) return asked->answer->finish(undecided(Outcome<>::from(asked->view)));

  // Who may administer by the view, and whether a group would still grant it to them after the change.
  const auto& image = *asked->view.value;
  auto keeps = std::make_shared<std::map<std::string, bool>>();
  auto people = std::make_shared<std::vector<std::string>>();
  for (const auto& group : image.groups()) {
    if (!holds(image.granted(group.id).scopes, kPoliciesWrite)) continue;
    for (const auto& user_id : image.members(group.id)) {
      const auto* const user = image.user(user_id);
      if (!user || user->kind != directory::Kind::person || !user->enrolled || user->disabled) continue;
      const auto [place, added] = keeps->try_emplace(user_id, false);
      if (added) people->push_back(user_id);
      if (!change.takes || !change.takes(group.id, user_id)) place->second = true;
    }
  }

  in_turn<std::string>(
      people, 0,
      [self = shared_from_this(), asked, keeps](const std::string& user_id, std::function<void()> next) {
        if (asked->unread || asked->after) return next();
        self->_factors->list(user_id, kStepDeadline, asked->executor, [=](Outcome<std::vector<authn::FactorInfo>> factors) {
          if (!factors.ok()) asked->unread = Outcome<>::from(factors);
          for (const auto& factor : factors.value) {
            if (!factor.confirmed || factor.kind == authn::FactorKind::recovery) continue;
            asked->before = true;
            if (factor.id != asked->change.factor && keeps->at(user_id)) asked->after = true;
          }
          next();
        });
      },
      [asked, allow] {
        if (asked->unread) return asked->answer->finish(undecided(*asked->unread));
        if (asked->before && !asked->after) {
          return asked->answer->finish(undecided_by(Fault::refused, "that would leave nobody who can administer the directory"));
        }
        allow();
      });
}

}  // namespace lugh::scopes
