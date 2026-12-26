//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/claimed.h"

#include <algorithm>
#include <utility>

namespace lugh::directory {

namespace {

constexpr std::size_t kMarkDigits = 12;

void add(MarkedSet& set, const std::string& element, Stamp stamp) {
  auto elements = set.values();
  elements.push_back(element);
  set.set(elements, stamp);
}

void withdraw(MarkedSet& set, const std::string& element, Stamp stamp) {
  auto elements = set.values();
  std::erase(elements, element);
  set.set(elements, stamp);
}

}  // namespace

Claim Claimed::claim() const {
  if (value.empty()) return Claim::none;
  if (_leaving.contains(value)) return Claim::unconfirmed;
  if (_held.contains(value)) return Claim::confirmed;
  return _lost.value == value ? Claim::lost : Claim::unconfirmed;
}

bool Claimed::is_settled() const { return claim() != Claim::unconfirmed && outgrown().empty() && _leaving.values().empty(); }

void Claimed::set(std::string to, Stamp stamp) {
  if (!is_changed_by(to)) return;
  value = std::move(to);
  at = stamp;
  _lost.set({}, stamp);
}

void Claimed::confirm(Stamp stamp) {
  if (value.empty()) return;
  add(_held, value, stamp);
  _lost.set({}, stamp);
}

void Claimed::lose(Stamp stamp) {
  if (!value.empty()) _lost.set(value, stamp);
}

std::vector<std::string> Claimed::outgrown() const {
  const auto now = claim();
  if (now != Claim::none && now != Claim::confirmed) return {};
  auto claims = _held.values();
  std::erase(claims, value);
  return claims;
}

void Claimed::leave(const std::string& claim, Stamp stamp) {
  withdraw(_held, claim, stamp);
  add(_leaving, claim, stamp);
}

void Claimed::left(const std::string& claim, Stamp stamp) {
  withdraw(_held, claim, stamp);
  withdraw(_leaving, claim, stamp);
}

Claimed Claimed::as_edited() const {
  Claimed out(value, at);
  if (claim() == Claim::lost) out._lost = _lost;
  return out;
}

void Claimed::write(SecureWriter& writer) const {
  writer.string(value);
  writer.u64(at);
  _held.write(writer);
  _leaving.write(writer);
  writer.string(_lost.value);
  writer.u64(_lost.at);
}

std::optional<Claimed> Claimed::read(dannan::net::Reader& reader) {
  Claimed out;
  out.value = reader.string(kMostFieldBytes);
  out.at = reader.u64();
  auto held = MarkedSet::read(reader);
  if (!held) return std::nullopt;
  auto leaving = MarkedSet::read(reader);
  if (!leaving) return std::nullopt;
  out._held = std::move(*held);
  out._leaving = std::move(*leaving);
  out._lost.value = reader.string(kMostFieldBytes);
  out._lost.at = reader.u64();
  return out;
}

Claimed merge(const Claimed& a, const Claimed& b) {
  const auto stands = later(Stamped<std::string>{a.value, a.at}, Stamped<std::string>{b.value, b.at});
  Claimed out(stands.value, stands.at);
  out._held = merge(a._held, b._held);
  out._leaving = merge(a._leaving, b._leaving);
  out._lost = later(a._lost, b._lost);
  return out;
}

std::string marked_name(std::string_view name, std::string_view id) { return std::string(name).append("~").append(id.substr(0, kMarkDigits)); }

}  // namespace lugh::directory
