//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>

namespace lugh {

// How far two nodes' wall clocks may differ before a time one stored is not believed by the other.
inline constexpr std::uint64_t kMostClockSkewSeconds = 60;

// Whether a stored time is further ahead of `now` than honest clocks differ. Whatever was stored by
// a clock that was fast would otherwise outlive its lifetime by as much as the clock was fast. Both
// in seconds since the epoch.
constexpr bool ahead_of_clock(std::uint64_t stored, std::uint64_t now) { return stored > now && stored - now > kMostClockSkewSeconds; }

}  // namespace lugh
