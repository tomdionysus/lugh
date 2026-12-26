//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "lugh/directory/stamps.h"

#include <set>
#include <string_view>

namespace lugh::directory {

void merge_shared(const SharedRecord& a, const SharedRecord& b, SharedRecord& out) {
  out.created = std::min(a.created, b.created);
  out.updated = std::max(a.updated, b.updated);
  out.removed_at = std::max(a.removed_at, b.removed_at);
  // Two nodes given one Change-Id with two bodies made one record of both: the greater, so that the answer is one.
  out.asked = out.is_removed() ? std::string() : std::max(a.asked, b.asked);
}

bool read_asked(dannan::net::Reader& reader, SharedRecord& record) {
  record.asked = reader.string(kAskedBytes);
  return record.asked.empty() || record.asked.size() == kAskedBytes;
}

Mark merge(const Mark& a, const Mark& b) { return Mark{std::max(a.at, b.at), std::max(a.over, b.over)}; }

std::vector<std::string> MarkedSet::values() const {
  std::vector<std::string> out;
  for (const auto& [element, withdrawn] : _withdrawn) {
    if (!withdrawn.is_raised()) out.push_back(element);
  }
  return out;
}

bool MarkedSet::contains(const std::string& element) const {
  const auto found = _withdrawn.find(element);
  return found != _withdrawn.end() && !found->second.is_raised();
}

bool MarkedSet::is_withdrawn(const std::string& element) const {
  const auto found = _withdrawn.find(element);
  return found != _withdrawn.end() && found->second.is_raised();
}

bool MarkedSet::set(const std::vector<std::string>& wanted, Stamp stamp) {
  bool changed = false;
  const std::set<std::string_view> kept(wanted.begin(), wanted.end());
  for (auto& [element, withdrawn] : _withdrawn) {
    if (kept.contains(element) != withdrawn.is_raised()) continue;
    if (withdrawn.is_raised()) {
      withdrawn.lower();
    } else {
      withdrawn.raise(stamp);
    }
    changed = true;
  }
  for (const auto& element : wanted) {
    if (_withdrawn.try_emplace(element).second) changed = true;
  }
  if (changed) std::erase_if(_withdrawn, [&](const auto& one) { return one.second.is_raised() && one.second.at + kRemembered <= stamp; });
  return changed;
}

void MarkedSet::write(SecureWriter& writer) const {
  writer.u32(static_cast<std::uint32_t>(_withdrawn.size()));
  for (const auto& [element, withdrawn] : _withdrawn) {
    writer.string(element);
    writer.u64(withdrawn.at);
    writer.u64(withdrawn.over);
  }
}

std::optional<MarkedSet> MarkedSet::read(dannan::net::Reader& reader) {
  MarkedSet out;
  const auto count = reader.u32();
  for (std::uint32_t i = 0; i < count; ++i) {
    auto element = reader.string(kMostFieldBytes);
    Mark withdrawn;
    withdrawn.at = reader.u64();
    withdrawn.over = reader.u64();
    if (!out._withdrawn.empty() && out._withdrawn.rbegin()->first >= element) return std::nullopt;
    out._withdrawn.emplace_hint(out._withdrawn.end(), std::move(element), withdrawn);
  }
  return out;
}

MarkedSet merge(const MarkedSet& a, const MarkedSet& b) {
  MarkedSet out = a;
  for (const auto& [element, withdrawn] : b._withdrawn) {
    auto& mark = out._withdrawn[element];
    mark = merge(mark, withdrawn);
  }
  return out;
}

}  // namespace lugh::directory
