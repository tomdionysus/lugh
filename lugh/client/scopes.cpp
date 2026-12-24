//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/client/scopes.h"

#include <algorithm>
#include <stdexcept>

#include "dannan/encoding/percent.h"
#include "lugh/core/encoding.h"

namespace lugh::client {

namespace {

constexpr std::string_view kSubject = "{sub}";
constexpr std::string_view kShared = "$share/";
// MQTT's limit on a topic name or filter, in bytes.
constexpr std::size_t kMostFilterBytes = 65535;

std::string_view action_text(TopicAction action) {
  switch (action) {
    case TopicAction::pub:
      return "pub";
    case TopicAction::sub:
      return "sub";
    case TopicAction::retain:
      return "retain";
  }
  return "sub";
}

std::optional<TopicAction> action_of(std::string_view text) {
  for (const auto action : {TopicAction::pub, TopicAction::sub, TopicAction::retain}) {
    if (action_text(action) == text) return action;
  }
  return std::nullopt;
}

const dannan::encoding::PercentSet& literal_set() {
  // Printable ASCII stays literal, '/', '+', '#' and '$' among it; space, controls and
  // non-ASCII are encoded by the set, '%' always, braces so that an unencoded brace is only
  // ever the subject's place, and '"' and '\', which no scope token may hold (RFC 6749
  // section 3.3): left literal, a level holding one encoded to a scope that is not a scope
  // (fuzz_scope, 2026-11-16).
  static const auto set = dannan::encoding::PercentSet::printable_ascii().encode("{}\"\\");
  return set;
}

std::vector<std::string_view> levels_of(std::string_view text) {
  std::vector<std::string_view> out;
  std::size_t at = 0;
  while (true) {
    const auto slash = text.find('/', at);
    out.push_back(text.substr(at, slash == std::string_view::npos ? std::string_view::npos : slash - at));
    if (slash == std::string_view::npos) return out;
    at = slash + 1;
  }
}

}  // namespace

bool well_formed(std::string_view scope) {
  if (scope.empty() || scope.size() > kMostScopeBytes) return false;
  // RFC 6749 section 3.3: %x21 / %x23-5B / %x5D-7E.
  return std::all_of(scope.begin(), scope.end(), [](char c) {
    const auto byte = static_cast<unsigned char>(c);
    return byte >= 0x21 && byte <= 0x7e && byte != '"' && byte != '\\';
  });
}

bool admin_scope(std::string_view scope) {
  constexpr std::string_view kWrite = ".write";
  const auto colon = scope.find(':');
  if (colon == std::string_view::npos) return false;
  auto name = scope.substr(colon + 1);
  if (name == "read" || name == "admin") return true;
  if (!name.ends_with(kWrite)) return false;
  name.remove_suffix(kWrite.size());
  if (name.empty() || name.front() < 'a' || name.front() > 'z') return false;
  return std::all_of(name.begin(), name.end(), [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; });
}

bool valid_filter(const std::vector<TopicLevel>& levels) {
  if (levels.empty()) return false;
  std::size_t bytes = levels.size() - 1;
  for (std::size_t i = 0; i < levels.size(); ++i) {
    const auto& level = levels[i];
    if (level.subject) {
      if (!level.text.empty()) return false;
      bytes += kSubject.size();
      continue;
    }
    bytes += level.text.size();
    if (level.text.find('/') != std::string::npos) return false;
    if (!encoding::printable(level.text, kMostFilterBytes)) return false;
    const bool wildcard = level.text.find_first_of("+#") != std::string::npos;
    if (wildcard && level.text != "+" && level.text != "#") return false;
    if (level.text == "#" && i + 1 != levels.size()) return false;
  }
  // A filter of one empty level is the empty string, which MQTT refuses.
  if (levels.size() == 1 && !levels[0].subject && levels[0].text.empty()) return false;
  return bytes <= kMostFilterBytes;
}

std::optional<std::string> encode_topic(const TopicScope& scope) {
  if (!valid_filter(scope.levels)) return std::nullopt;
  std::string out = std::string(kTopicPrefix) + ":" + std::string(action_text(scope.action)) + ":";
  for (std::size_t i = 0; i < scope.levels.size(); ++i) {
    if (i > 0) out.push_back('/');
    const auto& level = scope.levels[i];
    out += level.subject ? std::string(kSubject) : dannan::encoding::percent_encode(level.text, literal_set());
  }
  if (out.size() > kMostScopeBytes) return std::nullopt;
  return out;
}

std::optional<TopicScope> decode_topic(std::string_view scope) {
  if (!well_formed(scope)) return std::nullopt;
  const auto first = scope.find(':');
  if (first == std::string_view::npos || scope.substr(0, first) != kTopicPrefix) return std::nullopt;
  const auto second = scope.find(':', first + 1);
  if (second == std::string_view::npos) return std::nullopt;
  const auto action = action_of(scope.substr(first + 1, second - first - 1));
  if (!action) return std::nullopt;

  TopicScope out;
  out.action = *action;
  for (const auto raw : levels_of(scope.substr(second + 1))) {
    TopicLevel level;
    if (raw == kSubject) {
      level.subject = true;
    } else {
      if (raw.find_first_of("{}") != std::string_view::npos) return std::nullopt;
      try {
        level.text = dannan::encoding::percent_decode(raw, dannan::encoding::Decoding::strict, dannan::encoding::MalformedEscape::refuse);
      } catch (const std::invalid_argument&) {
        return std::nullopt;
      }
    }
    out.levels.push_back(std::move(level));
  }
  if (!valid_filter(out.levels)) return std::nullopt;
  return out;
}

TopicGrants TopicGrants::parse(std::span<const std::string> scopes, std::string_view subject) {
  TopicGrants out;
  const auto prefix = std::string(kTopicPrefix) + ":";
  for (const auto& scope : scopes) {
    if (!std::string_view(scope).starts_with(prefix) || admin_scope(scope)) continue;
    const auto refuse = [&](std::string why) { out._refused.push_back({scope, std::move(why)}); };
    const auto decoded = decode_topic(scope);
    if (!decoded) {
      refuse("not a topic scope: the action, an escape, a brace or the filter is malformed");
      continue;
    }
    std::string filter;
    bool refused = false;
    for (std::size_t i = 0; i < decoded->levels.size(); ++i) {
      if (i > 0) filter.push_back('/');
      const auto& level = decoded->levels[i];
      if (!level.subject) {
        filter += level.text;
        continue;
      }
      if (subject.empty()) {
        refuse("names {sub}, and there is no subject");
      } else if (subject.find_first_of("/+#") != std::string_view::npos || !encoding::printable(subject, kMostFilterBytes)) {
        refuse("names {sub}, and the subject is not one literal topic level");
      } else {
        filter += subject;
        continue;
      }
      refused = true;
      break;
    }
    if (refused) continue;
    if (filter.starts_with(kShared)) {
      refuse("grants a shared-subscription filter");
      continue;
    }
    if (filter.size() > kMostFilterBytes) {
      refuse("the filter is longer than MQTT allows");
      continue;
    }
    switch (decoded->action) {
      case TopicAction::pub:
        out._publish.push_back(std::move(filter));
        break;
      case TopicAction::sub:
        out._subscribe.push_back(std::move(filter));
        break;
      case TopicAction::retain:
        out._retain.push_back(std::move(filter));
        break;
    }
  }
  return out;
}

namespace {

std::string_view path_action_text(PathAction action) {
  switch (action) {
    case PathAction::read:
      return "read";
    case PathAction::put:
      return "put";
    case PathAction::del:
      return "delete";
    case PathAction::purge:
      return "purge";
  }
  return "read";
}

std::optional<PathAction> path_action_of(std::string_view text) {
  for (const auto action : {PathAction::read, PathAction::put, PathAction::del, PathAction::purge}) {
    if (path_action_text(action) == text) return action;
  }
  return std::nullopt;
}

bool hex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

// "." or "..", each dot written or escaped.
bool dot_segment(std::string_view segment) {
  std::size_t dots = 0;
  for (std::size_t i = 0; i < segment.size(); ++dots) {
    if (segment[i] == '.') {
      i += 1;
    } else if (segment.substr(i, 3) == "%2E" || segment.substr(i, 3) == "%2e") {
      i += 3;
    } else {
      return false;
    }
  }
  return dots == 1 || dots == 2;
}

// The path at or below the prefix, at a segment boundary.
bool covers(std::string_view prefix, std::string_view path) {
  if (!path.starts_with(prefix)) return false;
  return path.size() == prefix.size() || prefix.back() == '/' || path[prefix.size()] == '/';
}

}  // namespace

bool valid_tenant(std::string_view tenant) {
  if (tenant.empty() || tenant.size() > 63 || tenant.front() == '-' || tenant.back() == '-') return false;
  return std::all_of(tenant.begin(), tenant.end(), [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; });
}

bool valid_path_prefix(std::string_view prefix) {
  if (prefix.empty() || prefix.front() != '/' || !well_formed(prefix)) return false;
  for (std::size_t i = 0; i < prefix.size(); ++i) {
    if (prefix[i] == '%' && (i + 2 >= prefix.size() || !hex(prefix[i + 1]) || !hex(prefix[i + 2]))) return false;
  }
  const auto segments = levels_of(prefix.substr(1));
  for (std::size_t i = 0; i < segments.size(); ++i) {
    if (segments[i].empty() && i + 1 != segments.size()) return false;
    if (dot_segment(segments[i])) return false;
  }
  return true;
}

std::optional<std::string> encode_path(const PathScope& scope) {
  if (!valid_tenant(scope.tenant) || !valid_path_prefix(scope.prefix)) return std::nullopt;
  auto out = std::string(kPathPrefix) + ":" + std::string(path_action_text(scope.action)) + ":" + scope.tenant + scope.prefix;
  if (out.size() > kMostScopeBytes) return std::nullopt;
  return out;
}

std::optional<PathScope> decode_path(std::string_view scope) {
  if (!well_formed(scope)) return std::nullopt;
  const auto first = scope.find(':');
  if (first == std::string_view::npos || scope.substr(0, first) != kPathPrefix) return std::nullopt;
  const auto second = scope.find(':', first + 1);
  if (second == std::string_view::npos) return std::nullopt;
  const auto action = path_action_of(scope.substr(first + 1, second - first - 1));
  if (!action) return std::nullopt;
  const auto rest = scope.substr(second + 1);
  const auto slash = rest.find('/');
  if (slash == std::string_view::npos) return std::nullopt;
  PathScope out{*action, std::string(rest.substr(0, slash)), std::string(rest.substr(slash))};
  if (!valid_tenant(out.tenant) || !valid_path_prefix(out.prefix)) return std::nullopt;
  return out;
}

PathGrants PathGrants::parse(std::span<const std::string> scopes) {
  PathGrants out;
  const auto prefix = std::string(kPathPrefix) + ":";
  for (const auto& scope : scopes) {
    if (!std::string_view(scope).starts_with(prefix) || admin_scope(scope)) continue;
    auto decoded = decode_path(scope);
    if (!decoded) {
      out._refused.push_back({scope, "not a path scope: the action, the tenant or the prefix is malformed"});
      continue;
    }
    out._granted.push_back(std::move(*decoded));
  }
  return out;
}

bool PathGrants::may(PathAction action, std::string_view tenant, std::string_view path) const {
  return std::any_of(_granted.begin(), _granted.end(),
                     [&](const PathScope& grant) { return grant.action == action && grant.tenant == tenant && covers(grant.prefix, path); });
}

}  // namespace lugh::client
