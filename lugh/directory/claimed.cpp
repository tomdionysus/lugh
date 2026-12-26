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

// A mark is hexadecimal, so the first '/' ends it whatever the value holds.
std::string element_of(const Holding& holding) { return holding.mark + "/" + holding.value; }

std::vector<Holding> holdings(const MarkedSet& set) {
  std::vector<Holding> out;
  for (const auto& element : set.values()) {
    const auto end = element.find('/');
    if (end != std::string::npos) out.push_back({element.substr(end + 1), element.substr(0, end)});
  }
  std::sort(out.begin(), out.end());
  return out;
}

void add(MarkedSet& set, const Holding& holding, Stamp stamp) {
  auto elements = set.values();
  elements.push_back(element_of(holding));
  set.set(elements, stamp);
}

void withdraw(MarkedSet& set, const Holding& holding, Stamp stamp) {
  auto elements = set.values();
  std::erase(elements, element_of(holding));
  set.set(elements, stamp);
}

}  // namespace

Claim Claimed::claim() const {
  if (value.empty()) return Claim::none;
  for (const auto& holding : holdings(_held)) {
    if (holding.value == value && !_leaving.contains(element_of(holding))) return Claim::confirmed;
  }
  return _lost.value == value ? Claim::lost : Claim::unconfirmed;
}

bool Claimed::is_settled() const { return claim() != Claim::unconfirmed && outgrown().empty() && leaving().empty(); }

void Claimed::set(std::string to, Stamp stamp) {
  if (!is_changed_by(to)) return;
  value = std::move(to);
  at = stamp;
  _lost.set({}, stamp);
}

bool Claimed::hold(const Holding& holding, Stamp stamp) {
  const auto element = element_of(holding);
  if (_held.contains(element) || _held.is_withdrawn(element)) return false;
  add(_held, holding, stamp);
  if (holding.value == value) _lost.set({}, stamp);
  return true;
}

void Claimed::lose(Stamp stamp) {
  if (!value.empty()) _lost.set(value, stamp);
}

std::vector<Holding> Claimed::kept() const {
  auto claims = holdings(_held);
  std::erase_if(claims, [this](const Holding& holding) { return holding.value == value || _leaving.contains(element_of(holding)); });
  return claims;
}

std::vector<Holding> Claimed::outgrown() const {
  const auto now = claim();
  return now == Claim::none || now == Claim::confirmed ? kept() : std::vector<Holding>{};
}

std::vector<Holding> Claimed::leaving() const { return holdings(_leaving); }

void Claimed::leave(const Holding& holding, Stamp stamp) { add(_leaving, holding, stamp); }

void Claimed::left(const Holding& holding, Stamp stamp) {
  withdraw(_held, holding, stamp);
  withdraw(_leaving, holding, stamp);
}

bool Claimed::is_given_up(const Holding& holding) const { return _held.is_withdrawn(element_of(holding)); }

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
