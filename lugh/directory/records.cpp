//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/records.h"

#include "lugh/core/codec.h"
#include "lugh/core/encoding.h"

namespace lugh::directory {

namespace {

constexpr std::uint8_t kMembershipFormat = 2;

char lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

bool letter_or_digit(char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }

}  // namespace

std::optional<std::string> normal_name(std::string_view text) {
  if (text.empty() || text.size() > kMostNameBytes) return std::nullopt;
  std::string out;
  out.reserve(text.size());
  for (const char c : text) {
    const char folded = lower(c);
    if (!letter_or_digit(folded) && folded != '.' && folded != '_' && folded != '-') return std::nullopt;
    out.push_back(folded);
  }
  if (!letter_or_digit(out.front())) return std::nullopt;
  return out;
}

std::optional<std::string> normal_email(std::string_view text) {
  if (text.size() < 3 || text.size() > kMostEmailBytes) return std::nullopt;
  const auto at = text.find('@');
  if (at == std::string_view::npos || at == 0 || at + 1 == text.size() || text.find('@', at + 1) != std::string_view::npos) return std::nullopt;

  const auto domain = text.substr(at + 1);
  const auto dot = domain.find('.');
  if (dot == std::string_view::npos || dot == 0 || domain.back() == '.') return std::nullopt;

  std::string out;
  out.reserve(text.size());
  for (const char c : text) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte <= 0x20 || byte == 0x7f || byte >= 0x80) return std::nullopt;
    out.push_back(lower(c));
  }
  return out;
}

SecureBuffer encode(const Membership& membership) {
  SecureWriter writer;
  writer.u8(kMembershipFormat);
  writer.string(membership.group_id);
  writer.string(membership.user_id);
  writer.u64(membership.added);
  return writer.take();
}

std::optional<Membership> decode_membership(std::span<const unsigned char> value) {
  return decode_whole<Membership>(value, [](dannan::net::Reader& reader) -> std::optional<Membership> {
    if (reader.u8() != kMembershipFormat) return std::nullopt;
    Membership membership;
    membership.group_id = reader.string(kMostFieldBytes);
    membership.user_id = reader.string(kMostFieldBytes);
    membership.added = reader.u64();
    return membership;
  });
}

}  // namespace lugh::directory
