//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <array>
#include <string_view>

namespace lugh::store {

// Every table, as docs/architecture.md names them. Users, groups, memberships and the POSIX
// counters are not here: every node holds those, in the directory's space.
inline constexpr std::array<std::string_view, 12> kTables{
    "credentials", "factors", "app_passwords", "apps", "app_access", "consents", "sessions", "grants", "signing_keys", "policies", "scope_grants", "audit",
};

}  // namespace lugh::store
