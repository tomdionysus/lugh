//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/image.h"

#include <algorithm>
#include <optional>
#include <utility>

#include "lugh/apps/shared_app.h"
#include "lugh/directory/shared_access.h"

namespace lugh::directory {

namespace {

void index(merge::UniqueIndex& in, const std::string& value, const std::string& id) {
  if (!value.empty()) in.add(value, id);
}

void unindex(merge::UniqueIndex& in, const std::string& value, const std::string& id) {
  if (!value.empty()) in.remove(value, id);
}

// A lost name is given as its marked name, which is this record's alone.
Claim claim_of_name(Claim claim) { return claim == Claim::lost ? Claim::confirmed : claim; }

template <typename Record>
const Record* at(const std::map<std::string, std::shared_ptr<const Record>>& records, const std::string& id) {
  const auto found = records.find(id);
  return found == records.end() ? nullptr : found->second.get();
}

template <typename Record, typename Index>
Held<Record> held(const Index& by, const std::string& value, const std::map<std::string, std::shared_ptr<const Record>>& records) {
  const auto found = by.find(value);
  return {found.key ? at(records, *found.key) : nullptr, found.ambiguous};
}

bool plain_id(std::string_view id) { return !id.empty() && id.find('/') == std::string_view::npos; }

bool registered(const apps::App& app) { return app.kind == apps::Kind::api && app.state != apps::State::removed; }

// A removed api that never had its prefix keeps nobody else from it here, until it is decided which of them was given it.
bool counts_for_prefix(const apps::App& app) { return registered(app) || (app.kind == apps::Kind::api && app.prefix_claim == Claim::confirmed); }

}  // namespace

std::string user_key(std::string_view id) { return std::string(kUserKeys).append(id); }

std::string group_key(std::string_view id) { return std::string(kGroupKeys).append(id); }

std::string membership_key(std::string_view group_id, std::string_view user_id, std::string_view instance) {
  return std::string(kMembershipKeys).append(group_id).append("/").append(user_id).append("/").append(instance);
}

std::string grant_key(std::string_view group_id) { return std::string(kGrantKeys).append(group_id); }

std::string group_policy_key(std::string_view group_id) { return std::string(kGroupPolicyKeys).append(group_id); }

std::string app_key(std::string_view client_id) { return std::string(kAppKeys).append(client_id); }

std::string consent_key(std::string_view user_id, std::string_view client_id) {
  return std::string(kConsentKeys).append(user_id).append("/").append(client_id);
}

void ClaimIndex::add(const std::string& value, Claim claim, const std::string& id) {
  if (claim == Claim::confirmed) _held.add(value, id);
  if (claim == Claim::unconfirmed) _wanted.add(value, id);
}

void ClaimIndex::remove(const std::string& value, Claim claim, const std::string& id) {
  if (claim == Claim::confirmed) _held.remove(value, id);
  if (claim == Claim::unconfirmed) _wanted.remove(value, id);
}

merge::UniqueIndex::Found ClaimIndex::find(const std::string& value) const {
  const auto holder = _held.find(value);
  return holder.key || holder.ambiguous ? holder : _wanted.find(value);
}

bool Image::put(const std::string& key, const std::vector<SecureBuffer>& values) {
  const auto after = [&](std::string_view kind) { return key.substr(kind.size()); };
  bool read = false;
  if (key.starts_with(kUserKeys)) {
    read = _put_user(after(kUserKeys), values);
  } else if (key.starts_with(kGroupKeys)) {
    read = _put_group(after(kGroupKeys), values);
  } else if (key.starts_with(kMembershipKeys)) {
    read = _put_membership(after(kMembershipKeys), values);
  } else if (key.starts_with(kGrantKeys)) {
    read = _put_grant(after(kGrantKeys), values);
  } else if (key.starts_with(kGroupPolicyKeys)) {
    read = _put_group_policy(after(kGroupPolicyKeys), values);
  } else if (key.starts_with(kAppKeys)) {
    read = _put_app(after(kAppKeys), values);
  } else if (key == kGlobalPolicyKey) {
    const auto policy = read_policy(values);
    read = values.empty() || policy;
    if (read) _global_policy = policy ? policy->level() : std::nullopt;
  } else if (key == kGenesisKey) {
    read = values.empty() || read_genesis(values);
    if (read) _begun = !values.empty();
  }
  if (!read) return false;
  if (values.size() > 1) {
    _unsettled.insert(key);
  } else {
    _unsettled.erase(key);
  }
  return true;
}

template <typename Record>
void Image::_index_number(Numbers& in, const Record& record) {
  if (record.posix_number) in[*record.posix_number].emplace(record.created, record.id);
}

template <typename Record>
void Image::_unindex_number(Numbers& in, const Record& record) {
  if (!record.posix_number) return;
  const auto found = in.find(*record.posix_number);
  if (found == in.end()) return;
  found->second.erase({record.created, record.id});
  if (found->second.empty()) in.erase(found);
}

template <typename Record>
Record Image::_judged_number(const Numbers& numbers, Record record) {
  if (!record.posix_number) return record;
  const auto found = numbers.find(*record.posix_number);
  // RED: the younger keeps it.
  if (found != numbers.end() && *found->second.rbegin() > std::pair(record.created, record.id))
    record.number_lost = std::exchange(record.posix_number, std::nullopt);
  return record;
}

bool Image::_put_user(const std::string& id, const std::vector<SecureBuffer>& values) {
  if (!plain_id(id)) return false;
  std::optional<SharedUser> now;
  if (!values.empty()) {
    now = read_user(values);
    if (!now) return false;
  }

  if (const auto* before = user(id)) {
    _user_names.remove(before->name, claim_of_name(before->name_claim), id);
    _user_emails.remove(before->email, before->email_claim, id);
    _unindex_number(_user_numbers, *before);
    _users.erase(id);
  }
  _claiming.erase(user_key(id));
  if (!now || now->is_removed()) return true;

  if (!now->name.is_settled() || !now->email.is_settled()) _claiming.insert(user_key(id));
  auto record = std::make_shared<const User>(user_of(id, *now));
  _user_names.add(record->name, claim_of_name(record->name_claim), id);
  _user_emails.add(record->email, record->email_claim, id);
  _index_number(_user_numbers, *record);
  _users.emplace(id, std::move(record));
  return true;
}

bool Image::_put_group(const std::string& id, const std::vector<SecureBuffer>& values) {
  if (!plain_id(id)) return false;
  std::optional<SharedGroup> now;
  if (!values.empty()) {
    now = read_group(values);
    if (!now) return false;
  }

  if (const auto* before = group(id)) {
    _group_names.remove(before->name, claim_of_name(before->name_claim), id);
    _unindex_number(_group_numbers, *before);
    _groups.erase(id);
  }
  _claiming.erase(group_key(id));
  if (!now || now->is_removed()) return true;

  if (!now->name.is_settled()) _claiming.insert(group_key(id));
  auto record = std::make_shared<const Group>(group_of(id, *now));
  _group_names.add(record->name, claim_of_name(record->name_claim), id);
  _index_number(_group_numbers, *record);
  _groups.emplace(id, std::move(record));
  return true;
}

bool Image::_put_membership(const std::string& place, const std::vector<SecureBuffer>& values) {
  const auto first = place.find('/');
  const auto second = first == std::string::npos ? first : place.find('/', first + 1);
  if (second == std::string::npos) return false;
  const auto group_id = place.substr(0, first);
  const auto user_id = place.substr(first + 1, second - first - 1);
  if (!plain_id(group_id) || !plain_id(user_id) || !plain_id(std::string_view(place).substr(second + 1))) return false;

  // Never edited, and only genesis writes one place twice, on two nodes apart: then the earlier.
  std::optional<Membership> now;
  for (const auto& value : values) {
    auto one = decode_membership(value);
    if (!one || one->group_id != group_id || one->user_id != user_id) return false;
    if (now && now->added <= one->added) continue;
    now = std::move(one);
    now->key = place;
  }

  if (now) {
    _memberships[place] = std::make_shared<const Membership>(std::move(*now));
    _places_of[user_id].insert(place);
    return true;
  }
  _memberships.erase(place);
  if (const auto places = _places_of.find(user_id); places != _places_of.end()) {
    places->second.erase(place);
    if (places->second.empty()) _places_of.erase(places);
  }
  return true;
}

bool Image::_put_grant(const std::string& group_id, const std::vector<SecureBuffer>& values) {
  if (!plain_id(group_id)) return false;
  if (values.empty()) {
    _grants.erase(group_id);
    return true;
  }
  const auto now = read_scopes(values);
  if (!now) return false;
  _grants[group_id] = std::make_shared<const Granted>(Granted{now->scopes.values(), version_of(encode(*now))});
  return true;
}

bool Image::_put_group_policy(const std::string& group_id, const std::vector<SecureBuffer>& values) {
  if (!plain_id(group_id)) return false;
  const auto now = read_policy(values);
  if (!values.empty() && !now) return false;
  const auto level = now ? now->level() : std::nullopt;
  if (level) {
    _group_policies[group_id] = *level;
  } else {
    _group_policies.erase(group_id);
  }
  return true;
}

bool Image::_put_app(const std::string& client_id, const std::vector<SecureBuffer>& values) {
  if (!plain_id(client_id)) return false;
  std::optional<apps::SharedApp> now;
  if (!values.empty()) {
    now = apps::read_app(values);
    if (!now) return false;
  }

  if (const auto* before = at(_apps, client_id)) {
    unindex(_given_prefixes, before->prefix, client_id);
    if (counts_for_prefix(*before)) _api_prefixes.remove(before->prefix, before->prefix_claim, client_id);
    _apps.erase(client_id);
  }
  _claiming.erase(app_key(client_id));
  if (!now) return true;

  if (!now->prefix.is_settled()) _claiming.insert(app_key(client_id));
  auto app = apps::app_of(client_id, *now);
  index(_given_prefixes, app.prefix, client_id);
  if (counts_for_prefix(app)) _api_prefixes.add(app.prefix, app.prefix_claim, client_id);
  _apps.emplace(client_id, std::make_shared<const apps::App>(std::move(app)));
  return true;
}

const User* Image::user(const std::string& id) const { return at(_users, id); }

Held<User> Image::user_by_name(const std::string& name) const { return held(_user_names, name, _users); }

Held<User> Image::user_by_email(const std::string& email) const { return held(_user_emails, email, _users); }

const Group* Image::group(const std::string& id) const { return at(_groups, id); }

Held<Group> Image::group_by_name(const std::string& name) const { return held(_group_names, name, _groups); }

std::vector<User> Image::users() const {
  std::vector<User> out;
  for (const auto& [id, user] : _users) out.push_back(judged(*user));
  return out;
}

std::vector<Group> Image::groups() const {
  std::vector<Group> out;
  for (const auto& [id, group] : _groups) out.push_back(judged(*group));
  return out;
}

bool Image::_counts(const Membership& membership) const { return user(membership.user_id) && group(membership.group_id); }

std::vector<std::string> Image::members(const std::string& group_id) const {
  std::vector<std::string> out;
  const auto within = group_id + "/";
  for (auto place = _memberships.lower_bound(within); place != _memberships.end() && place->first.starts_with(within); ++place) {
    const auto& user_id = place->second->user_id;
    if (_counts(*place->second) && (out.empty() || out.back() != user_id)) out.push_back(user_id);
  }
  return out;
}

std::vector<std::string> Image::groups_of(const std::string& user_id) const {
  std::vector<std::string> out;
  const auto places = _places_of.find(user_id);
  if (places == _places_of.end()) return out;
  for (const auto& place : places->second) {
    const auto& membership = *_memberships.at(place);
    if (_counts(membership) && (out.empty() || out.back() != membership.group_id)) out.push_back(membership.group_id);
  }
  return out;
}

std::vector<Membership> Image::memberships() const {
  std::vector<Membership> out;
  for (const auto& [place, membership] : _memberships) {
    if (_counts(*membership)) out.push_back(*membership);
  }
  return out;
}

Granted Image::granted(const std::string& group_id) const {
  const auto* grant = group(group_id) ? at(_grants, group_id) : nullptr;
  return grant ? *grant : Granted{};
}

std::vector<std::string> Image::scopes_of(const std::string& user_id) const {
  std::set<std::string> all;
  for (const auto& group_id : groups_of(user_id)) {
    if (const auto* grant = at(_grants, group_id)) all.insert(grant->scopes.begin(), grant->scopes.end());
  }
  return {all.begin(), all.end()};
}

std::optional<authn::Assurance> Image::group_policy(const std::string& group_id) const {
  const auto found = _group_policies.find(group_id);
  if (found == _group_policies.end() || !group(group_id)) return std::nullopt;
  return found->second;
}

bool Image::_has_prefix(const apps::App& app) const {
  const auto found = _api_prefixes.find(app.prefix);
  return found.key && *found.key == app.client_id;
}

apps::App Image::judged(apps::App app) const {
  if (const auto found = _api_prefixes.find(app.prefix);
      app.fault.empty() && registered(app) && (found.ambiguous || (found.key && *found.key != app.client_id)))
    app.fault = "another api is registered with the scope prefix " + app.prefix;
  return app;
}

std::optional<apps::App> Image::app(const std::string& client_id) const {
  const auto* found = at(_apps, client_id);
  if (!found || found->state == apps::State::removed) return std::nullopt;
  return judged(*found);
}

std::vector<apps::App> Image::apps() const {
  std::vector<apps::App> out;
  for (const auto& [client_id, app] : _apps) {
    if (app->state != apps::State::removed) out.push_back(judged(*app));
  }
  return out;
}

Held<apps::App> Image::api_by_prefix(const std::string& prefix) const {
  auto found = held(_api_prefixes, prefix, _apps);
  if (found.record && !registered(*found.record)) found.record = nullptr;
  return found;
}

bool Image::prefix_given(const std::string& prefix) const {
  const auto found = _given_prefixes.find(prefix);
  return found.key || found.ambiguous;
}

std::vector<std::string> Image::prefixes() const {
  std::vector<std::string> out;
  for (const auto& [client_id, app] : _apps) {
    if (registered(*app) && _has_prefix(*app)) out.push_back(app->prefix);
  }
  std::sort(out.begin(), out.end());
  return out;
}

User Image::judged(User user) const { return _judged_number(_user_numbers, std::move(user)); }

Group Image::judged(Group group) const { return _judged_number(_group_numbers, std::move(group)); }

}  // namespace lugh::directory
