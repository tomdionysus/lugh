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

// Every table, as docs/architecture.md names them. What is in the directory's space, which every
// node holds, is not here: people, groups, applications, policies, scopes and consents.
inline constexpr std::array<std::string_view, 7> kTables{
    "credentials", "factors", "app_passwords", "sessions", "grants", "signing_keys", "audit",
};

}  // namespace lugh::store
