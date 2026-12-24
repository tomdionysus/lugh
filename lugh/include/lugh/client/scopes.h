//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Scopes as a relying party reads them, and Lir's topic scopes (the maintainer, 2026-11-04;
// TODO/2026-11-04-oauth.md, "Topic scopes, for Lir"). One grammar for the stack: lugh-node
// grants by it and Lir checks by it (the stack's placement plan, L3).
//
//   topic-scope = "lir:" action ":" filter
//   action      = "pub" | "sub" | "retain"
//   filter      = an MQTT topic filter (MQTT 5.0 section 4.7), percent-encoded
//
// The filter's levels are split on '/', each then percent-decoded strictly with Dannan's
// decoder, so an encoded '/' never makes a level boundary. A level written exactly `{sub}`
// is the token's subject; any other unencoded brace is refused, so a literal brace is %7B or
// %7D. `pub` is a PUBLISH without the retain flag to a topic the filter matches; `retain` is
// one with it, and does not imply `pub`; `sub` is a SUBSCRIBE whose filter the granted one
// covers, the filter inside `$share/<group>/` for a shared one.
//
// Everything here is pure and answers from memory: no network, issuer or key source, so a
// broker parses its own configuration's scopes for anonymous clients the same way.
namespace lugh::client {

// The longest scope Lugh grants. A topic filter is the long one; a token over its own cap is
// refused when issued, which is what keeps tokens small.
inline constexpr std::size_t kMostScopeBytes = 1024;

// One word of RFC 6749 section 3.3: printable ASCII, no space, '"' or '\\', not empty, at most
// kMostScopeBytes.
bool well_formed(std::string_view scope);

// Whether what follows the scope's prefix is a name every service's admin API has: `read`,
// `admin` or `<area>.write`, the area a lower-case letter, then lower-case letters, digits and
// '-'. Lir's and Aonbharr's prefixes hold these beside their own grammars, whose scopes always
// have a second ':'.
bool admin_scope(std::string_view scope);

inline constexpr std::string_view kTopicPrefix = "lir";

enum class TopicAction { pub, sub, retain };

// One level of a filter: its text, decoded, or the subject's place.
struct TopicLevel {
  std::string text;
  bool subject = false;

  bool operator==(const TopicLevel&) const = default;
};

struct TopicScope {
  TopicAction action = TopicAction::sub;
  std::vector<TopicLevel> levels;

  bool operator==(const TopicScope&) const = default;
};

// Whether the levels make an MQTT topic filter: at least one level; each level's text
// printable UTF-8 (no U+0000, no other control character) with no '/'; '+' and '#' only as
// a whole level, '#' only as the last; a subject level has no text.
bool valid_filter(const std::vector<TopicLevel>& levels);

// The scope string, encoding every space, '%', brace, control character and non-ASCII byte;
// nothing for a filter that is not valid.
std::optional<std::string> encode_topic(const TopicScope& scope);

// The scope, decoded; nothing for anything that is not a valid topic scope.
std::optional<TopicScope> decode_topic(std::string_view scope);

// A "lir:" scope left out of a grant, and why.
struct RefusedScope {
  std::string scope;
  std::string why;

  bool operator==(const RefusedScope&) const = default;
};

// What a set of scopes lets a client publish, retain and subscribe to, the subject put in
// place of each `{sub}`. Immutable once parsed, so any thread may ask it.
class TopicGrants {
 public:
  // From a token's scope claim, or a broker's configured scopes for anonymous clients;
  // `subject` empty for none. Other applications' scopes, and Lir's own admin scopes, are
  // skipped silently. Any other "lir:" scope is refused, with why, when it does not decode, names `{sub}` with no subject or a
  // subject that is not one literal topic level, or grants a shared-subscription filter.
  static TopicGrants parse(std::span<const std::string> scopes, std::string_view subject = {});

  // The checks against a PUBLISH or a SUBSCRIBE come with lir::mqtt, which owns MQTT's topic
  // rules (validity, matching, coverage, shared filters; the stack's placement plan).

  // The granted filters, decoded and with the subject in place, in the order given.
  const std::vector<std::string>& publish() const { return _publish; }
  const std::vector<std::string>& retain() const { return _retain; }
  const std::vector<std::string>& subscribe() const { return _subscribe; }
  const std::vector<RefusedScope>& refused() const { return _refused; }
  bool empty() const { return _publish.empty() && _retain.empty() && _subscribe.empty(); }

 private:
  std::vector<std::string> _publish;
  std::vector<std::string> _retain;
  std::vector<std::string> _subscribe;
  std::vector<RefusedScope> _refused;
};

// Aonbharr's path scopes (its request L1, 2026-12-06; the matching rule agreed 2026-12-07).
//
//   path-scope = "aonbharr:" action ":" tenant prefix
//   action     = "read" | "put" | "delete" | "purge"
//   tenant     = 1*63( a-z / 0-9 / "-" ), no "-" at either end
//   prefix     = "/" *( segment "/" ) [ segment ], a path in Aonbharr's normal form
//
// The prefix is Aonbharr's normal-form path as written, escapes and all, and is never decoded:
// a path is granted when it is the prefix, or the prefix ends in '/' and the path starts with
// it, or the path starts with the prefix followed by '/'. So "/a/b" grants "/a/b" and "/a/b/c",
// never "/a/bc", and "/" grants the whole tenant. Each action stands alone: `put` does not
// imply `read`, nor `purge` `delete`.
inline constexpr std::string_view kPathPrefix = "aonbharr";

enum class PathAction { read, put, del, purge };

struct PathScope {
  PathAction action = PathAction::read;
  std::string tenant;
  std::string prefix;

  bool operator==(const PathScope&) const = default;
};

// An Aonbharr tenant id: 1 to 63 of a-z, 0-9 and '-', not starting or ending with '-'.
bool valid_tenant(std::string_view tenant);

// Whether a prefix is one: it starts with '/'; no empty segment but a final one (a trailing
// '/'); no "." or ".." segment, an escaped dot counting as a dot; each '%' begins two hex
// digits; every byte one a scope may hold.
bool valid_path_prefix(std::string_view prefix);

// The scope string; nothing for a tenant or prefix that is not valid, or a scope over
// kMostScopeBytes.
std::optional<std::string> encode_path(const PathScope& scope);

// The scope; nothing for anything that is not a valid path scope.
std::optional<PathScope> decode_path(std::string_view scope);

// What a set of scopes lets a client do to Aonbharr's paths. Immutable once parsed, so any
// thread may ask it.
class PathGrants {
 public:
  // From a token's scope claim. Other applications' scopes, and Aonbharr's own admin scopes,
  // are skipped silently; any other "aonbharr:" scope that does not decode is refused, with why.
  static PathGrants parse(std::span<const std::string> scopes);

  // Whether some granted prefix for this action and tenant covers `path`, which is Aonbharr's
  // normal-form path, compared byte for byte.
  bool may(PathAction action, std::string_view tenant, std::string_view path) const;

  const std::vector<PathScope>& granted() const { return _granted; }
  const std::vector<RefusedScope>& refused() const { return _refused; }
  bool empty() const { return _granted.empty(); }

 private:
  std::vector<PathScope> _granted;
  std::vector<RefusedScope> _refused;
};

}  // namespace lugh::client
