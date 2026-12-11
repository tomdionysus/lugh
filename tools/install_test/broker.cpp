//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// A broker on the installed lugh-topics-dev: what a token's topic scopes allow and refuse.

#include <iostream>
#include <string>
#include <vector>

#include "lugh/client/scopes.h"
#include "lugh/client/topics.h"

int main() {
  const std::vector<std::string> scopes{"lir:sub:sensors/%23", "lir:pub:devices/{sub}/state"};
  const auto grants = lugh::client::TopicGrants::parse(scopes, "u1");
  const bool allowed = lugh::client::may_subscribe(grants, "sensors/hall/+") && lugh::client::may_publish(grants, "devices/u1/state", false);
  const bool refused = !lugh::client::may_subscribe(grants, "#") && !lugh::client::may_publish(grants, "devices/u2/state", false) &&
                       !lugh::client::may_publish(grants, "devices/u1/state", true);
  if (!grants.refused().empty() || !allowed || !refused) {
    std::cerr << "broker: the topic grants are wrong\n";
    return 1;
  }
  std::cout << "broker: ok\n";
  return 0;
}
