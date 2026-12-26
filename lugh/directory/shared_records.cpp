//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/shared_records.h"

#include <algorithm>
#include <limits>

#include "dannan/identity/crypto.h"
#include "lugh/core/codec.h"

namespace lugh::directory {

namespace {

constexpr std::uint8_t kFormat = 1;
constexpr std::uint8_t kUserRecord = 1;
constexpr std::uint8_t kGroupRecord = 2;
constexpr std::uint8_t kCounterRecord = 3;
constexpr std::uint8_t kGenesisRecord = 4;
constexpr std::uint8_t kLive = 0;
constexpr std::uint8_t kRemoved = 1;
constexpr std::uint64_t kSecond = 1'000'000;

using Text = Stamped<std::string>;
using Number = Stamped<std::optional<std::uint32_t>>;

// The record with nothing left but that it was removed.
template <typename Record>
Record emptied(const SharedRecord& record) {
  Record out;
  static_cast<SharedRecord&>(out) = record;
  return out;
}

void write(SecureWriter& writer, const Text& field) {
  writer.string(field.value);
  writer.u64(field.at);
}

void write(SecureWriter& writer, const Number& field) {
  writer.u8(field.value ? 1 : 0);
  writer.u32(field.value.value_or(0));
  writer.u64(field.at);
}

// What the record goes by.
std::string called(const Claimed& name, const std::string& id) { return name.claim() == Claim::lost ? marked_name(name.value, id) : name.value; }

bool read_claimed(dannan::net::Reader& reader, Claimed& field) {
  auto read = Claimed::read(reader);
  if (read) field = std::move(*read);
  return read.has_value();
}

Text read_text(dannan::net::Reader& reader) {
  Text field;
  field.value = reader.string(kMostFieldBytes);
  field.at = reader.u64();
  return field;
}

std::optional<Number> read_number(dannan::net::Reader& reader) {
  const auto present = reader.u8();
  const auto number = reader.u32();
  if (present > 1 || (present == 0 && number != 0)) return std::nullopt;
  Number field;
  if (present) field.value = number;
  field.at = reader.u64();
  return field;
}

template <typename Write>
SecureBuffer encoded(std::uint8_t type, const SharedRecord& record, Write write_fields) {
  SecureWriter writer;
  writer.u8(kFormat);
  writer.u8(type);
  writer.u8(record.is_removed() ? kRemoved : kLive);
  writer.u64(record.created);
  writer.u64(record.updated);
  if (record.is_removed()) {
    writer.u64(record.removed_at);
  } else {
    write_fields(writer);
  }
  return writer.take();
}

template <typename Record, typename Read>
std::optional<Record> decoded(std::uint8_t type, std::span<const unsigned char> value, Read read_fields) {
  return decode_whole<Record>(value, [&](dannan::net::Reader& reader) -> std::optional<Record> {
    if (reader.u8() != kFormat || reader.u8() != type) return std::nullopt;
    const auto state = reader.u8();
    if (state != kLive && state != kRemoved) return std::nullopt;
    Record record;
    record.created = reader.u64();
    record.updated = reader.u64();
    if (state == kRemoved) {
      record.removed_at = reader.u64();
      if (record.removed_at == 0) return std::nullopt;
      return record;
    }
    if (!read_fields(reader, record)) return std::nullopt;
    return record;
  });
}

SecureBuffer encoded_number(std::uint8_t type, std::uint64_t number, std::optional<std::uint64_t> mark = std::nullopt) {
  SecureWriter writer;
  writer.u8(kFormat);
  writer.u8(type);
  writer.u64(number);
  if (mark) writer.u64(*mark);
  return writer.take();
}

template <typename Choose>
std::optional<std::uint64_t> read_numbers(std::uint8_t type, const std::vector<SecureBuffer>& values, Choose choose) {
  std::optional<std::uint64_t> out;
  for (const auto& value : values) {
    const auto one = decode_whole<std::uint64_t>(value, [&](dannan::net::Reader& reader) -> std::optional<std::uint64_t> {
      if (reader.u8() != kFormat || reader.u8() != type) return std::nullopt;
      const auto number = reader.u64();
      if (type == kCounterRecord) reader.u64();
      return number;
    });
    if (!one) return std::nullopt;
    out = out ? choose(*out, *one) : *one;
  }
  return out;
}

}  // namespace

SharedUser SharedUser::make(NewSharedUser user, Stamp stamp) {
  SharedUser out;
  out.created = out.updated = stamp;
  out.kind = user.kind;
  out.name = Claimed(std::move(user.name), stamp);
  out.email = Claimed(std::move(user.email), stamp);
  out.display_name = {std::move(user.display_name), stamp};
  out.given_name = {std::move(user.given_name), stamp};
  out.family_name = {std::move(user.family_name), stamp};
  out.posix_number = {user.posix_number, stamp};
  if (user.kind == Kind::person) out.reset_at = stamp;
  return out;
}

void SharedUser::disable(Stamp stamp) {
  if (is_disabled()) return;
  disabled_at = stamp;
  touch(stamp);
}

void SharedUser::enable(Stamp stamp) {
  if (!is_disabled()) return;
  enabled_over = disabled_at;
  touch(stamp);
}

void SharedUser::reset(Stamp stamp) {
  if (!is_enrolled()) return;
  reset_at = stamp;
  touch(stamp);
}

void SharedUser::enrol(Stamp stamp) {
  if (is_enrolled()) return;
  enrolled_over = reset_at;
  touch(stamp);
}

void SharedUser::remove(Stamp stamp) {
  if (is_removed()) return;
  removed_at = stamp;
  touch(stamp);
  *this = emptied<SharedUser>(*this);
}

SharedGroup SharedGroup::make(std::string name, std::string description, std::optional<std::uint32_t> posix_number, Stamp stamp) {
  SharedGroup out;
  out.created = out.updated = stamp;
  out.name = Claimed(std::move(name), stamp);
  out.description = {std::move(description), stamp};
  out.posix_number = {posix_number, stamp};
  return out;
}

void SharedGroup::remove(Stamp stamp) {
  if (is_removed()) return;
  removed_at = stamp;
  touch(stamp);
  *this = emptied<SharedGroup>(*this);
}

SharedUser merge(const SharedUser& a, const SharedUser& b) {
  SharedUser out;
  merge_shared(a, b, out);
  if (out.is_removed()) return out;
  // Set when the user is made and never edited, so the two agree; the greater only so that the answer is one.
  out.kind = std::max(a.kind, b.kind);
  out.name = merge(a.name, b.name);
  out.email = merge(a.email, b.email);
  out.display_name = later(a.display_name, b.display_name);
  out.given_name = later(a.given_name, b.given_name);
  out.family_name = later(a.family_name, b.family_name);
  out.posix_number = later(a.posix_number, b.posix_number);
  out.disabled_at = std::max(a.disabled_at, b.disabled_at);
  out.enabled_over = std::max(a.enabled_over, b.enabled_over);
  out.reset_at = std::max(a.reset_at, b.reset_at);
  out.enrolled_over = std::max(a.enrolled_over, b.enrolled_over);
  return out;
}

SharedGroup merge(const SharedGroup& a, const SharedGroup& b) {
  SharedGroup out;
  merge_shared(a, b, out);
  if (out.is_removed()) return out;
  out.name = merge(a.name, b.name);
  out.description = later(a.description, b.description);
  out.posix_number = later(a.posix_number, b.posix_number);
  return out;
}

SecureBuffer encode(const SharedUser& user) {
  return encoded(kUserRecord, user, [&](SecureWriter& writer) {
    writer.u8(static_cast<std::uint8_t>(user.kind));
    user.name.write(writer);
    user.email.write(writer);
    for (const auto* field : {&user.display_name, &user.given_name, &user.family_name}) write(writer, *field);
    write(writer, user.posix_number);
    for (const auto stamp : {user.disabled_at, user.enabled_over, user.reset_at, user.enrolled_over}) writer.u64(stamp);
  });
}

SecureBuffer encode(const SharedGroup& group) {
  return encoded(kGroupRecord, group, [&](SecureWriter& writer) {
    group.name.write(writer);
    write(writer, group.description);
    write(writer, group.posix_number);
  });
}

std::optional<SharedUser> decode_shared_user(std::span<const unsigned char> value) {
  return decoded<SharedUser>(kUserRecord, value, [](dannan::net::Reader& reader, SharedUser& user) {
    const auto kind = reader.u8();
    if (kind != static_cast<std::uint8_t>(Kind::person) && kind != static_cast<std::uint8_t>(Kind::service)) return false;
    user.kind = static_cast<Kind>(kind);
    if (!read_claimed(reader, user.name) || !read_claimed(reader, user.email)) return false;
    for (auto* field : {&user.display_name, &user.given_name, &user.family_name}) *field = read_text(reader);
    const auto number = read_number(reader);
    if (!number) return false;
    user.posix_number = *number;
    for (auto* stamp : {&user.disabled_at, &user.enabled_over, &user.reset_at, &user.enrolled_over}) *stamp = reader.u64();
    return true;
  });
}

std::optional<SharedGroup> decode_shared_group(std::span<const unsigned char> value) {
  return decoded<SharedGroup>(kGroupRecord, value, [](dannan::net::Reader& reader, SharedGroup& group) {
    if (!read_claimed(reader, group.name)) return false;
    group.description = read_text(reader);
    const auto number = read_number(reader);
    if (!number) return false;
    group.posix_number = *number;
    return true;
  });
}

std::optional<SharedUser> read_user(const std::vector<SecureBuffer>& values) {
  return merged<SharedUser>(values, [](const SecureBuffer& value) { return decode_shared_user(value); });
}

std::optional<SharedGroup> read_group(const std::vector<SecureBuffer>& values) {
  return merged<SharedGroup>(values, [](const SecureBuffer& value) { return decode_shared_group(value); });
}

SecureBuffer encode_counter(std::uint32_t next, std::uint64_t mark) { return encoded_number(kCounterRecord, next, mark); }

std::optional<std::uint32_t> read_counter(const std::vector<SecureBuffer>& values) {
  const auto next = read_numbers(kCounterRecord, values, [](std::uint64_t a, std::uint64_t b) { return std::max(a, b); });
  if (!next || *next > std::numeric_limits<std::uint32_t>::max()) return std::nullopt;
  return static_cast<std::uint32_t>(*next);
}

SecureBuffer encode_genesis(Stamp at) { return encoded_number(kGenesisRecord, at); }

std::optional<Stamp> read_genesis(const std::vector<SecureBuffer>& values) {
  return read_numbers(kGenesisRecord, values, [](std::uint64_t a, std::uint64_t b) { return std::min(a, b); });
}

std::uint64_t version_of(std::span<const unsigned char> encoded) {
  const auto digest = dannan::identity::sha256(encoded).bytes;
  std::uint64_t out = 0;
  for (std::size_t i = 0; i < 8; ++i) out = (out << 8) | digest[i];
  out >>= 11;
  return out == 0 ? 1 : out;
}

std::uint64_t version_of(const SharedUser& user) {
  auto edited = user;
  edited.updated = 0;
  edited.name = user.name.as_edited();
  edited.email = user.email.as_edited();
  edited.posix_number = {};
  return version_of(encode(edited));
}

std::uint64_t version_of(const SharedGroup& group) {
  auto edited = group;
  edited.updated = 0;
  edited.name = group.name.as_edited();
  edited.posix_number = {};
  return version_of(encode(edited));
}

User user_of(std::string id, const SharedUser& user) {
  User out;
  out.id = std::move(id);
  out.version = version_of(user);
  out.kind = user.kind;
  out.enrolled = user.is_enrolled();
  out.name_claim = user.name.claim();
  out.disabled = user.is_disabled() || out.name_claim == Claim::lost;
  out.name = called(user.name, out.id);
  out.email = user.email.value;
  out.email_claim = user.email.claim();
  out.display_name = user.display_name.value;
  out.given_name = user.given_name.value;
  out.family_name = user.family_name.value;
  out.posix_number = user.posix_number.value;
  out.created = user.created / kSecond;
  out.updated = user.updated / kSecond;
  return out;
}

Group group_of(std::string id, const SharedGroup& group) {
  Group out;
  out.id = std::move(id);
  out.version = version_of(group);
  out.name = called(group.name, out.id);
  out.name_claim = group.name.claim();
  out.description = group.description.value;
  out.posix_number = group.posix_number.value;
  out.created = group.created / kSecond;
  out.updated = group.updated / kSecond;
  return out;
}

}  // namespace lugh::directory
