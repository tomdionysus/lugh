//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "lugh/directory/shared_access.h"

#include <cstddef>

namespace lugh::directory {

namespace {

constexpr std::uint8_t kFormat = 1;
// 1 to 4 are shared_records.cpp's, 7 is an application.
constexpr std::uint8_t kScopesRecord = 5;
constexpr std::uint8_t kPolicyRecord = 6;

std::size_t place(authn::Assurance level) { return static_cast<std::size_t>(level) - 1; }

SecureWriter begun(std::uint8_t type, const Edited& record) {
  SecureWriter writer;
  writer.u8(kFormat);
  writer.u8(type);
  writer.u64(record.updated);
  return writer;
}

bool begins(dannan::net::Reader& reader, std::uint8_t type, Edited& record) {
  if (reader.u8() != kFormat || reader.u8() != type) return false;
  record.updated = reader.u64();
  return true;
}

}  // namespace

bool SharedScopes::set(const std::vector<std::string>& wanted, Stamp stamp) {
  if (!scopes.set(wanted, stamp)) return false;
  touch(stamp);
  return true;
}

std::optional<authn::Assurance> SharedPolicy::level() const {
  for (const auto level : {authn::Assurance::phr, authn::Assurance::mfa, authn::Assurance::pwd}) {
    if (required[place(level)].is_raised()) return level;
  }
  return std::nullopt;
}

bool SharedPolicy::set(std::optional<authn::Assurance> to, Stamp stamp) {
  if (to == level()) return false;
  for (std::size_t above = to ? place(*to) + 1 : 0; above < required.size(); ++above) required[above].lower();
  if (to) required[place(*to)].raise(stamp);
  touch(stamp);
  return true;
}

SharedScopes merge(const SharedScopes& a, const SharedScopes& b) {
  SharedScopes out;
  out.updated = std::max(a.updated, b.updated);
  out.scopes = merge(a.scopes, b.scopes);
  return out;
}

SharedPolicy merge(const SharedPolicy& a, const SharedPolicy& b) {
  SharedPolicy out;
  out.updated = std::max(a.updated, b.updated);
  for (std::size_t i = 0; i < out.required.size(); ++i) out.required[i] = merge(a.required[i], b.required[i]);
  return out;
}

SecureBuffer encode(const SharedScopes& scopes) {
  auto writer = begun(kScopesRecord, scopes);
  scopes.scopes.write(writer);
  return writer.take();
}

SecureBuffer encode(const SharedPolicy& policy) {
  auto writer = begun(kPolicyRecord, policy);
  for (const auto& mark : policy.required) {
    writer.u64(mark.at);
    writer.u64(mark.over);
  }
  return writer.take();
}

std::optional<SharedScopes> decode_shared_scopes(std::span<const unsigned char> value) {
  return decode_whole<SharedScopes>(value, [](dannan::net::Reader& reader) -> std::optional<SharedScopes> {
    SharedScopes out;
    if (!begins(reader, kScopesRecord, out)) return std::nullopt;
    auto scopes = MarkedSet::read(reader);
    if (!scopes) return std::nullopt;
    out.scopes = std::move(*scopes);
    return out;
  });
}

std::optional<SharedPolicy> decode_shared_policy(std::span<const unsigned char> value) {
  return decode_whole<SharedPolicy>(value, [](dannan::net::Reader& reader) -> std::optional<SharedPolicy> {
    SharedPolicy out;
    if (!begins(reader, kPolicyRecord, out)) return std::nullopt;
    for (auto& mark : out.required) {
      mark.at = reader.u64();
      mark.over = reader.u64();
    }
    return out;
  });
}

std::optional<SharedScopes> read_scopes(const std::vector<SecureBuffer>& values) {
  return merged<SharedScopes>(values, [](const SecureBuffer& value) { return decode_shared_scopes(value); });
}

std::optional<SharedPolicy> read_policy(const std::vector<SecureBuffer>& values) {
  return merged<SharedPolicy>(values, [](const SecureBuffer& value) { return decode_shared_policy(value); });
}

}  // namespace lugh::directory
