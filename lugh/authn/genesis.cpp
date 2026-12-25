//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/authn/genesis.h"

#include "lugh/core/encoding.h"
#include "lugh/core/secure_bytes.h"
#include "lugh/core/steps.h"
#include "lugh/scopes/scope.h"

namespace lugh::authn {

Genesis::Genesis(dannan::crypto::Entropy& entropy, std::shared_ptr<directory::Directory> directory, std::shared_ptr<Passwords> passwords,
                 std::shared_ptr<EnrolmentLinks> links, std::shared_ptr<scopes::Grants> grants, std::shared_ptr<audit::AuditLog> audit)
    : _entropy(entropy),
      _directory(std::move(directory)),
      _passwords(std::move(passwords)),
      _links(std::move(links)),
      _grants(std::move(grants)),
      _audit(std::move(audit)) {}

void Genesis::run(Deadline deadline, Executor executor, Done<Outcome<Secret>> done) const {
  using Answer = Outcome<Secret>;
  auto answer = answering<Secret>(deadline, executor, std::move(done), "genesis did not finish within the deadline; it may have been partly done");
  auto* const entropy = &_entropy;
  const auto directory = _directory;
  const auto passwords = _passwords;
  const auto links = _links;
  const auto grants = _grants;
  const auto audit = _audit;
  const audit::Actor actor{"genesis", ""};
  constexpr Deadline kStep = std::chrono::seconds(30);
  // Only its id, its kind and its name are asked for before there is a directory to read it from.
  directory::User root;
  root.id = kRootId;
  root.kind = directory::Kind::person;
  root.name = kRoot;

  directory->has_begun(kStep, executor, [=](Outcome<bool> begun) {
    if (!begun.ok()) return answer->finish(Answer::from(begun));
    if (begun.value) return answer->finish(Answer::failure(Fault::refused, "this cluster has had its genesis"));
    grants->founders_set(actor, kAdministratorsId, kStep, executor, [=](Outcome<scopes::Granted> granted) {
      if (!granted.ok()) return answer->finish(Answer::from(granted));
      const auto raw = random_secret(*entropy, kPasswordBytes);
      // Held where every step can reach it: a Secret is not copied.
      auto password = std::make_shared<Secret>(text_secret(encoding::base64url(raw)));
      passwords->set(actor, root, Secret(password->reveal()), kStep, executor, [=](Outcome<> set) {
        if (!set.ok()) return answer->finish(Answer::from(set));
        links->first_sign_in_allow(actor, kRootId, kStep, executor, [=](Outcome<> allowed) {
          if (!allowed.ok()) return answer->finish(Answer::from(allowed));
          // The last step that can fail, so that a genesis which stopped before it is simply run again.
          directory::Founders founders{kRootId, kRoot, "Root", kAdministratorsId, kAdministrators, "Administer Lugh itself"};
          directory->begin(actor, std::move(founders), kStep, executor, [=](Outcome<> made) {
            if (!made.ok()) return answer->finish(Answer::from(made));
            audit->record(audit::Event{"genesis", actor.id, kRootId, {}, "root, in administrators, which holds every Lugh scope"}, kStep, executor,
                          [answer, password](Status) { answer->finish(Answer::success(std::move(*password))); });
          });
        });
      });
    });
  });
}

}  // namespace lugh::authn
