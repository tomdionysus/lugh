//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace lugh::authn {

// How sure Lugh is of who signed in, in increasing order (architecture.md, "Policy").
enum class Assurance : std::uint8_t {
  // A password alone.
  pwd = 1,
  // A password and a TOTP or recovery code.
  mfa = 2,
  // Phishing-resistant: WebAuthn (P11).
  phr = 3,
};

// The `acr` value, "urn:lugh:acr:mfa".
std::string_view acr(Assurance assurance);
std::optional<Assurance> assurance_from_acr(std::string_view acr);

}  // namespace lugh::authn
