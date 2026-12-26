//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <memory>
#include <string>

#include "dannan/crypto/ports.h"
#include "lugh/audit/audit_log.h"
#include "lugh/authn/app_passwords.h"
#include "lugh/authn/enrolment_links.h"
#include "lugh/authn/factors.h"
#include "lugh/authn/passwords.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/core/secret.h"
#include "lugh/directory/directory.h"
#include "lugh/directory/space.h"
#include "lugh/scopes/grants.h"
#include "lugh/session/sessions.h"

namespace lugh::session {

// What this node may be recovered on, from how catching up with the others ended. The host's operator is not told to wait for nodes
// that may never come back (cluster model, rule 1): every change is one that merges, so what this node holds is enough to begin.
enum class Footing : std::uint8_t {
  // It has what most of the cluster has.
  settled,
  // It goes on, but a password or a factor that another node took and this one has not heard of still stands: the operator is told.
  held_here,
  // No answer to rest on.
  none,
};
Footing footing_of(const Outcome<directory::Head>& asked);

// One person's account taken back from the host, as `lugh-node recover` does it with the service
// stopped: whoever had it is out, and the person enrols anew from a link. It is the way back when no
// administrator can do it from inside: the only one is locked out, or their account is in someone
// else's hands.
//
// Everything that signs the person in goes: the password too, not the factors alone, since whoever
// took the account may know it. Their groups, and so what they may do, stay as they were.
class Recovery {
 public:
  struct Recovered {
    // For /signin/enrol/{token}, to be shown once.
    Secret token;
    // Whether the person's groups still let them administer the directory.
    bool administers = false;
  };

  Recovery(dannan::crypto::Entropy& entropy, std::shared_ptr<directory::Directory> directory, std::shared_ptr<authn::Passwords> passwords,
           std::shared_ptr<authn::Factors> factors, std::shared_ptr<authn::AppPasswords> app_passwords, std::shared_ptr<Sessions> sessions,
           std::shared_ptr<authn::EnrolmentLinks> links, std::shared_ptr<scopes::Grants> grants, std::shared_ptr<audit::AuditLog> audit);

  // `name`: the person's, as they sign in. not_found for nobody's; refused for a service's, which
  // has nothing to enrol. The account is closed before it is opened again, so one that fails part
  // way leaves it shut, and running it again finishes it. In Dannan's shape; the steps hold what they
  // need, so the Recovery may go at once.
  void run(std::string name, Deadline deadline, Executor executor, Done<Outcome<Recovered>> done) const;

 private:
  dannan::crypto::Entropy& _entropy;
  std::shared_ptr<directory::Directory> _directory;
  std::shared_ptr<authn::Passwords> _passwords;
  std::shared_ptr<authn::Factors> _factors;
  std::shared_ptr<authn::AppPasswords> _app_passwords;
  std::shared_ptr<Sessions> _sessions;
  std::shared_ptr<authn::EnrolmentLinks> _links;
  std::shared_ptr<scopes::Grants> _grants;
  std::shared_ptr<audit::AuditLog> _audit;
};

}  // namespace lugh::session
