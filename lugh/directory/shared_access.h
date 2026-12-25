//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#pragma once

#include <array>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "lugh/authn/assurance.h"
#include "lugh/directory/stamps.h"

// What a group may do and what a sign-in needs, as every node holds them (TODO/2026-12-25-p84-access.md, "The records").
namespace lugh::directory {

// Scopes granted: by a group to its members, or by a person to an application they agreed to.
struct SharedScopes : Edited {
  MarkedSet scopes;

  // False when they were these already.
  bool set(const std::vector<std::string>& wanted, Stamp stamp);
  bool operator==(const SharedScopes&) const = default;
};

// The assurance asked for, everywhere or of one group's members.
struct SharedPolicy : Edited {
  // Whether each level is required, from pwd up. The highest that is, is what is asked for.
  std::array<Mark, 3> required;

  // Nothing when none is asked for.
  std::optional<authn::Assurance> level() const;
  // False when it was this already. The level is raised anew though it be raised: of two nodes that lower a policy apart, one to
  // mfa and one to pwd, the stricter must stand.
  bool set(std::optional<authn::Assurance> level, Stamp stamp);
  bool operator==(const SharedPolicy&) const = default;
};

SharedScopes merge(const SharedScopes& a, const SharedScopes& b);
SharedPolicy merge(const SharedPolicy& a, const SharedPolicy& b);

SecureBuffer encode(const SharedScopes& scopes);
SecureBuffer encode(const SharedPolicy& policy);
std::optional<SharedScopes> decode_shared_scopes(std::span<const unsigned char> value);
std::optional<SharedPolicy> decode_shared_policy(std::span<const unsigned char> value);

std::optional<SharedScopes> read_scopes(const std::vector<SecureBuffer>& values);
std::optional<SharedPolicy> read_policy(const std::vector<SecureBuffer>& values);

}  // namespace lugh::directory
