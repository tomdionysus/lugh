//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "lugh/apps/app.h"
#include "lugh/authn/assurance.h"
#include "lugh/core/secure_bytes.h"
#include "lugh/directory/records.h"
#include "lugh/directory/shared_records.h"
#include "lugh/merge/record_merge.h"

namespace lugh::directory {

// The directory's keys in its space. The kind comes first, so that a kind can be moved elsewhere whole.
inline constexpr std::string_view kUserKeys = "user/";
inline constexpr std::string_view kGroupKeys = "group/";
inline constexpr std::string_view kMembershipKeys = "member/";
// The scopes a group grants, and the assurance a sign-in needs: everyone's, or a group's members'.
inline constexpr std::string_view kGrantKeys = "grant/";
inline constexpr std::string_view kGlobalPolicyKey = "policy/global";
inline constexpr std::string_view kGroupPolicyKeys = "policy/group/";
// The applications, by client_id.
inline constexpr std::string_view kAppKeys = "app/";
// What each person let each application have, by user and then client_id. As many as people times applications, and written by
// sign-ins, so no image holds them: they are read in the space (oauth/consents.h).
inline constexpr std::string_view kConsentKeys = "consent/";
// Written by genesis with root. A space without it holds no directory yet, which is not an empty one.
inline constexpr std::string_view kGenesisKey = "genesis";

std::string user_key(std::string_view id);
std::string group_key(std::string_view id);
std::string membership_key(std::string_view group_id, std::string_view user_id, std::string_view instance);
std::string grant_key(std::string_view group_id);
std::string group_policy_key(std::string_view group_id);
std::string app_key(std::string_view client_id);
// With no client_id, what every consent of the user's begins with.
std::string consent_key(std::string_view user_id, std::string_view client_id);

// What a unique value leads to: the record, or nothing, and whether that is because more than one holds it. Whatever looks
// a person up by such a value (a sign-in, a bind) refuses until an administrator changes one.
template <typename Record>
struct Held {
  const Record* record = nullptr;
  bool ambiguous = false;
};

// The scopes one group grants its members, in order, and the version of that record: zero when it was never granted any.
struct Granted {
  std::vector<std::string> scopes;
  std::uint64_t version = 0;
};

// Who has each value of one kind. A record known to hold a value has it, whoever else wants it; of those that only want it, none
// does while there are two.
class ClaimIndex {
 public:
  void add(const std::string& value, Claim claim, const std::string& id);
  void remove(const std::string& value, Claim claim, const std::string& id);
  merge::UniqueIndex::Found find(const std::string& value) const;

 private:
  merge::UniqueIndex _held;
  merge::UniqueIndex _wanted;
};

// The live users, groups and memberships of one head of the space, with their indexes: pure, fed one key at a time, and
// copied to make the next one, so that readers keep the one they hold. A copy shares its records. Pointers it gives live as
// long as it does, unchanged. Not locked: a published image is const.
class Image {
 public:
  // `key` holds these values now: none when it was removed, more than one when nodes wrote it apart, read as their merge.
  // False, and nothing changed, for a key or a value that is not the directory's: whoever is reading a head must not then
  // serve it, since what cannot be read is not absent.
  [[nodiscard]] bool put(const std::string& key, const std::vector<SecureBuffer>& values);

  const User* user(const std::string& id) const;
  Held<User> user_by_name(const std::string& name) const;
  Held<User> user_by_email(const std::string& email) const;
  const Group* group(const std::string& id) const;
  Held<Group> group_by_name(const std::string& name) const;
  // In order of id.
  std::vector<User> users() const;
  std::vector<Group> groups() const;

  // Of live users in live groups only; a membership outliving either counts for nothing. IDs in order, each once.
  std::vector<std::string> members(const std::string& group_id) const;
  std::vector<std::string> groups_of(const std::string& user_id) const;
  std::vector<Membership> memberships() const;

  // What a live group grants; nothing for any other.
  Granted granted(const std::string& group_id) const;
  // Every scope the user's groups grant, in order, each once.
  std::vector<std::string> scopes_of(const std::string& user_id) const;
  // The assurance asked of everyone, and of a live group's members; nothing where none was set.
  std::optional<authn::Assurance> policy() const { return _global_policy; }
  std::optional<authn::Assurance> group_policy(const std::string& group_id) const;

  // The applications not removed, by client_id, each with what is wrong with it, if anything is (App::fault).
  std::optional<apps::App> app(const std::string& client_id) const;
  std::vector<apps::App> apps() const;
  // The api registered with the prefix. Two nodes apart can each have registered one: it is then neither's until it is decided.
  // Nothing where a removed api has it.
  Held<apps::App> api_by_prefix(const std::string& prefix) const;
  // Whether any application has the prefix or had it: a removed one keeps its own for ever.
  bool prefix_given(const std::string& prefix) const;
  // The prefixes of the registered apis, in order, without those that are nobody's yet. A disabled api is registered: it is
  // only not served.
  std::vector<std::string> prefixes() const;
  // `app` with the fault the other records give it, where it has none of its own: another api has its prefix, or wants it too.
  apps::App judged(apps::App app) const;

  // The record, without its number where that is an older live one's of its kind (number_lost). users() and groups() are so already.
  User judged(User user) const;
  Group judged(Group group) const;

  // Whether the directory has had its genesis.
  bool has_begun() const { return _begun; }

  // The keys holding more than one value, for a node to write their merge.
  const std::set<std::string>& unsettled() const { return _unsettled; }
  // The keys of the live users and groups, and of the apis removed or not, with a claim to ask for or to give up.
  const std::set<std::string>& claiming() const { return _claiming; }

 private:
  // Who has each number, by when they were made and then id: it is the first one's.
  using Numbers = std::map<std::uint32_t, std::set<std::pair<std::uint64_t, std::string>>>;

  template <typename Record>
  static void _index_number(Numbers& in, const Record& record);
  template <typename Record>
  static void _unindex_number(Numbers& in, const Record& record);
  template <typename Record>
  static Record _judged_number(const Numbers& numbers, Record record);
  bool _put_user(const std::string& id, const std::vector<SecureBuffer>& values);
  bool _put_group(const std::string& id, const std::vector<SecureBuffer>& values);
  bool _put_membership(const std::string& place, const std::vector<SecureBuffer>& values);
  bool _put_grant(const std::string& group_id, const std::vector<SecureBuffer>& values);
  bool _put_group_policy(const std::string& group_id, const std::vector<SecureBuffer>& values);
  bool _put_app(const std::string& client_id, const std::vector<SecureBuffer>& values);
  bool _counts(const Membership& membership) const;
  bool _has_prefix(const apps::App& app) const;

  std::map<std::string, std::shared_ptr<const User>> _users;
  std::map<std::string, std::shared_ptr<const Group>> _groups;
  // By "<group>/<user>/<instance>", and the same places by user.
  std::map<std::string, std::shared_ptr<const Membership>> _memberships;
  std::map<std::string, std::set<std::string>> _places_of;
  // By group, live or not: a grant may be read before its group is.
  std::map<std::string, std::shared_ptr<const Granted>> _grants;
  std::map<std::string, authn::Assurance> _group_policies;
  std::optional<authn::Assurance> _global_policy;
  // Removed ones too, for their prefixes.
  std::map<std::string, std::shared_ptr<const apps::App>> _apps;
  ClaimIndex _user_names;
  ClaimIndex _user_emails;
  Numbers _user_numbers;
  ClaimIndex _group_names;
  Numbers _group_numbers;
  // The registered apis', and those that removed ones have.
  ClaimIndex _api_prefixes;
  merge::UniqueIndex _given_prefixes;
  std::set<std::string> _unsettled;
  std::set<std::string> _claiming;
  bool _begun = false;
};

}  // namespace lugh::directory
