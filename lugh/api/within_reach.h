//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <functional>
#include <memory>
#include <utility>

#include "lugh/api/api_support.h"
#include "lugh/scopes/reach.h"

namespace lugh::api {

// `then`, once the caller may make `change` (scopes/reach.h); otherwise the refusal, sent: 403 for
// what holds more than they do, 409 for the last administrator. `then` keeps the turn it is given
// until its write has answered.
inline void within_reach(const std::shared_ptr<scopes::Reach>& reach, const http::RouteContext& context, scopes::Reach::Change change,
                         std::function<void(scopes::Reach::Turn)> then) {
  reach->ask(scopes::Reach::Asking{actor_of(context), context.caller.scopes}, std::move(change), kRouteDeadline, context.executor,
             [context, then = std::move(then)](scopes::Reach::Answer answer) {
               switch (answer.kind) {
                 case scopes::Reach::Answer::Kind::allowed:
                   return then(std::move(answer.turn));
                 case scopes::Reach::Answer::Kind::lacking:
                   http::write_error(context.response, http::status::forbidden, "forbidden", answer.why.message);
                   return context.done();
                 case scopes::Reach::Answer::Kind::undecided:
                   return answer_fault(context, answer.why);
               }
             });
}

}  // namespace lugh::api
