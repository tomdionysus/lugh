//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/claimed.h"

#include <algorithm>
#include <charconv>
#include <system_error>
#include <tuple>
#include <utility>

namespace lugh::directory {

namespace {

constexpr std::size_t kMarkDigits = 12;

// The first '/' ends the stamp, whatever the value holds.
std::string element_of(const Holding& holding) { return std::to_string(holding.asked) + "/" + holding.value; }

// The latest first.
std::vector<Holding> holdings(const MarkedSet& set) {
  std::vector<Holding> out;
  for (const auto& element : set.values()) {
    const auto end = element.find('/');
    if (end == std::string::npos) continue;
    if (const auto asked = stamp_in(std::string_view(element).substr(0, end))) out.push_back({element.substr(end + 1), *asked});
  }
  std::sort(out.begin(), out.end(), [](const Holding& a, const Holding& b) { return std::tie(b.asked, b.value) < std::tie(a.asked, a.value); });
  return out;
}

}  // namespace

Claim Claimed::claim() const {
  if (value.empty()) return Claim::none;
  for (const auto& holding : holdings(_held)) {
    if (holding.value == value && holding.asked >= at) return Claim::confirmed;
  }
  return _lost.value == value ? Claim::lost : Claim::unconfirmed;
}

bool Claimed::is_settled() const { return claim() != Claim::unconfirmed && outgrown().empty(); }

void Claimed::set(std::string to, Stamp stamp) {
  if (!is_changed_by(to)) return;
  value = std::move(to);
  at = stamp;
  _lost.set({}, stamp);
}

// The order that merge() takes the later of two by.
bool Claimed::is_past(const Holding& holding) const { return std::tie(at, value) > std::tie(holding.asked, holding.value); }

bool Claimed::hold(const Holding& holding, Stamp stamp) {
  const auto element = element_of(holding);
  if (_held.contains(element) || _held.is_withdrawn(element)) return false;
  auto elements = _held.values();
  elements.push_back(element);
  _held.set(elements, stamp);
  if (claim() == Claim::confirmed) _lost.set({}, stamp);
  return true;
}

void Claimed::lose(Stamp stamp) {
  if (!value.empty()) _lost.set(value, stamp);
}

std::vector<Holding> Claimed::kept() const {
  auto claims = holdings(_held);
  std::erase_if(claims, [this](const Holding& holding) { return holding.value == value || !is_past(holding); });
  return claims;
}

std::vector<Holding> Claimed::outgrown() const {
  const auto now = claim();
  if (now != Claim::none && now != Claim::confirmed) return {};
  auto claims = holdings(_held);
  std::erase_if(claims, [this](const Holding& holding) { return !is_past(holding); });
  return claims;
}

void Claimed::give_up(const Holding& holding, Stamp stamp) {
  auto elements = _held.values();
  std::erase(elements, element_of(holding));
  _held.set(elements, stamp);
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
  writer.string(_lost.value);
  writer.u64(_lost.at);
}

std::optional<Claimed> Claimed::read(dannan::net::Reader& reader) {
  Claimed out;
  out.value = reader.string(kMostFieldBytes);
  out.at = reader.u64();
  auto held = MarkedSet::read(reader);
  if (!held) return std::nullopt;
  out._held = std::move(*held);
  out._lost.value = reader.string(kMostFieldBytes);
  out._lost.at = reader.u64();
  return out;
}

Claimed merge(const Claimed& a, const Claimed& b) {
  const auto stands = later(Stamped<std::string>{a.value, a.at}, Stamped<std::string>{b.value, b.at});
  Claimed out(stands.value, stands.at);
  out._held = merge(a._held, b._held);
  out._lost = later(a._lost, b._lost);
  return out;
}

std::optional<Stamp> stamp_in(std::string_view text) {
  Stamp out = 0;
  const auto* end = text.data() + text.size();
  const auto [at, error] = std::from_chars(text.data(), end, out);
  if (error != std::errc() || at != end) return std::nullopt;
  return out;
}

std::string marked_name(std::string_view name, std::string_view id) { return std::string(name).append("~").append(id.substr(0, kMarkDigits)); }

std::optional<std::string> sought_name(std::string_view text) {
  const auto mark = text.find('~');
  if (mark == std::string_view::npos) return normal_name(text);
  const auto name = normal_name(text.substr(0, mark));
  const auto digits = normal_name(text.substr(mark + 1));
  if (!name || !digits || digits->size() != kMarkDigits) return std::nullopt;
  return marked_name(*name, *digits);
}

}  // namespace lugh::directory
