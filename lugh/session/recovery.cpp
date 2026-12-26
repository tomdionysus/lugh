//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/session/recovery.h"

#include <algorithm>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

#include "lugh/core/encoding.h"
#include "lugh/core/secure_bytes.h"
#include "lugh/core/steps.h"
#include "lugh/core/waits.h"
#include "lugh/scopes/scope.h"

namespace lugh::session {

namespace {

constexpr std::size_t kPasswordBytes = 32;

}  // namespace

Footing footing_of(const Outcome<directory::Head>& asked) {
  if (asked.ok()) return Footing::settled;
  const auto waits = waits_of(asked);
  return waits == Waits::no_majority || waits == Waits::not_caught_up ? Footing::held_here : Footing::none;
}

Recovery::Recovery(dannan::crypto::Entropy& entropy, std::shared_ptr<directory::Directory> directory, std::shared_ptr<authn::Passwords> passwords,
                   std::shared_ptr<authn::Factors> factors, std::shared_ptr<authn::AppPasswords> app_passwords, std::shared_ptr<Sessions> sessions,
                   std::shared_ptr<authn::EnrolmentLinks> links, std::shared_ptr<scopes::Grants> grants, std::shared_ptr<audit::AuditLog> audit)
    : _entropy(entropy),
      _directory(std::move(directory)),
      _passwords(std::move(passwords)),
      _factors(std::move(factors)),
      _app_passwords(std::move(app_passwords)),
      _sessions(std::move(sessions)),
      _links(std::move(links)),
      _grants(std::move(grants)),
      _audit(std::move(audit)) {}

void Recovery::run(std::string name, Deadline deadline, Executor executor, Done<Outcome<Recovered>> done) const {
  using Answer = Outcome<Recovered>;
  auto answer = answering<Recovered>(deadline, executor, std::move(done), "the recovery did not finish within the deadline; run it again");
  auto* const entropy = &_entropy;
  const auto directory = _directory;
  const auto passwords = _passwords;
  const auto factors = _factors;
  const auto app_passwords = _app_passwords;
  const auto sessions = _sessions;
  const auto links = _links;
  const auto grants = _grants;
  const auto audit = _audit;
  const audit::Actor actor{"host", ""};
  constexpr Deadline kStep = std::chrono::seconds(30);
  const auto failed = [answer](const std::string& why) { answer->finish(Answer::failure(Fault::failed, why)); };

  // Open again, last of all: enabled, and a link to enrol by.
  const auto open = [=](const directory::User& user) {
    links->issue(actor, user.id, kStep, executor, [=, id = user.id](Outcome<Secret> issued) {
      if (!issued.ok()) return answer->finish(Answer::from(issued));
      auto token = std::make_shared<Secret>(std::move(issued.value));
      grants->effective(id, kStep, executor, [=](Outcome<std::vector<std::string>> held) {
        if (!held.ok()) return answer->finish(Answer::from(held));
        const bool administers = std::find(held.value.begin(), held.value.end(), scopes::kPoliciesWrite) != held.value.end();
        audit->record(audit::Event{"user.recover", actor.id, id, {}, "from the host: every credential and session gone, a new enrolment link"}, kStep, executor,
                      [answer, token, administers](Status) { answer->finish(Answer::success(Recovered{std::move(*token), administers})); });
      });
    });
  };
  const auto enable = [=](const directory::User& user) {
    if (!user.disabled) return open(user);
    directory->disable_user(actor, user.id, false, std::nullopt, kStep, executor, [=](Outcome<directory::User> enabled) {
      if (!enabled.ok()) return answer->finish(Answer::from(enabled));
      open(enabled.value);
    });
  };
  // Shut: not enrolled first, as a reset of the factors does, then all that signs them in. The
  // password is replaced by one nobody has seen, not removed: the store uses no key twice, so the
  // person could never set another.
  const auto shut = [=](const directory::User& user) {
    directory->enrolled_set(actor, user.id, false, kStep, executor, [=](Outcome<directory::User> unenrolled) {
      if (!unenrolled.ok()) return answer->finish(Answer::from(unenrolled));
      const auto person = unenrolled.value;
      passwords->set(actor, person, text_secret(encoding::base64url(random_secret(*entropy, kPasswordBytes))), kStep, executor, [=](Outcome<> password) {
        if (!password.ok()) return answer->finish(Answer::from(password));
        factors->forget(actor, person.id, kStep, executor, [=](Status second) {
          if (!second.ok) return failed(second.error);
          app_passwords->forget(actor, person.id, kStep, executor, [=](Status app) {
            if (!app.ok) return failed(app.error);
            sessions->end_user(actor, person.id, "", "recovered from the host", kStep, executor, [=](Outcome<std::size_t> ended) {
              if (!ended.ok()) return answer->finish(Answer::from(ended));
              enable(person);
            });
          });
        });
      });
    });
  };

  directory->user_by_name(std::move(name), kStep, executor, [=](Outcome<std::optional<directory::User>> found) {
    if (!found.ok()) return answer->finish(Answer::from(found));
    if (!found.value) return answer->finish(Answer::failure(Fault::not_found, "there is nobody by that name"));
    if (found.value->kind != directory::Kind::person) return answer->finish(Answer::failure(Fault::refused, "that is a service's account, not a person's"));
    shut(*found.value);
  });
}

}  // namespace lugh::session
