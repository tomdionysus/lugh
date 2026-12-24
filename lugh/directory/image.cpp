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

namespace lugh::directory {

namespace {

// The values merged; nothing when any cannot be read. `values` is not empty.
template <typename Record, typename Decode>
std::optional<Record> merged(const std::vector<SecureBuffer>& values, Decode decode) {
  std::optional<Record> out;
  for (const auto& value : values) {
    const auto one = decode(value);
    if (!one) return std::nullopt;
    out = out ? merge(*out, *one) : *one;
  }
  return out;
}

void index(merge::UniqueIndex& in, const std::string& value, const std::string& id) {
  if (!value.empty()) in.add(value, id);
}

void unindex(merge::UniqueIndex& in, const std::string& value, const std::string& id) {
  if (!value.empty()) in.remove(value, id);
}

std::string text(const std::optional<std::uint32_t>& number) { return number ? std::to_string(*number) : std::string(); }

template <typename Record>
const Record* at(const std::map<std::string, std::shared_ptr<const Record>>& records, const std::string& id) {
  const auto found = records.find(id);
  return found == records.end() ? nullptr : found->second.get();
}

template <typename Record>
Held<Record> held(const merge::UniqueIndex& by, const std::string& value, const std::map<std::string, std::shared_ptr<const Record>>& records) {
  const auto found = by.find(value);
  return {found.key ? at(records, *found.key) : nullptr, found.ambiguous};
}

template <typename Record>
std::vector<Record> all(const std::map<std::string, std::shared_ptr<const Record>>& records) {
  std::vector<Record> out;
  out.reserve(records.size());
  for (const auto& [id, record] : records) out.push_back(*record);
  return out;
}

bool plain_id(std::string_view id) { return !id.empty() && id.find('/') == std::string_view::npos; }

}  // namespace

std::string user_key(std::string_view id) { return std::string(kUserKeys).append(id); }

std::string group_key(std::string_view id) { return std::string(kGroupKeys).append(id); }

std::string membership_key(std::string_view group_id, std::string_view user_id, std::string_view instance) {
  return std::string(kMembershipKeys).append(group_id).append("/").append(user_id).append("/").append(instance);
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
  }
  if (!read) return false;
  if (values.size() > 1) {
    _unsettled.insert(key);
  } else {
    _unsettled.erase(key);
  }
  return true;
}

bool Image::_put_user(const std::string& id, const std::vector<SecureBuffer>& values) {
  if (!plain_id(id)) return false;
  std::optional<SharedUser> now;
  if (!values.empty()) {
    now = merged<SharedUser>(values, [](const SecureBuffer& value) { return decode_shared_user(value); });
    if (!now) return false;
  }

  if (const auto* before = user(id)) {
    unindex(_user_names, before->name, id);
    unindex(_user_emails, before->email, id);
    unindex(_user_numbers, text(before->posix_number), id);
    _users.erase(id);
  }
  if (!now || now->is_removed()) return true;

  auto record = std::make_shared<const User>(user_of(id, *now));
  index(_user_names, record->name, id);
  index(_user_emails, record->email, id);
  index(_user_numbers, text(record->posix_number), id);
  _users.emplace(id, std::move(record));
  return true;
}

bool Image::_put_group(const std::string& id, const std::vector<SecureBuffer>& values) {
  if (!plain_id(id)) return false;
  std::optional<SharedGroup> now;
  if (!values.empty()) {
    now = merged<SharedGroup>(values, [](const SecureBuffer& value) { return decode_shared_group(value); });
    if (!now) return false;
  }

  if (const auto* before = group(id)) {
    unindex(_group_names, before->name, id);
    unindex(_group_numbers, text(before->posix_number), id);
    _groups.erase(id);
  }
  if (!now || now->is_removed()) return true;

  auto record = std::make_shared<const Group>(group_of(id, *now));
  index(_group_names, record->name, id);
  index(_group_numbers, text(record->posix_number), id);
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

  // Written once and never edited, so any of its values says what the others do.
  std::optional<Membership> now;
  for (const auto& value : values) {
    now = decode_membership(value);
    if (!now || now->group_id != group_id || now->user_id != user_id) return false;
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

const User* Image::user(const std::string& id) const { return at(_users, id); }

Held<User> Image::user_by_name(const std::string& name) const { return held(_user_names, name, _users); }

Held<User> Image::user_by_email(const std::string& email) const { return held(_user_emails, email, _users); }

const Group* Image::group(const std::string& id) const { return at(_groups, id); }

Held<Group> Image::group_by_name(const std::string& name) const { return held(_group_names, name, _groups); }

std::vector<User> Image::users() const { return all(_users); }

std::vector<Group> Image::groups() const { return all(_groups); }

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

bool Image::user_number_repeated(std::uint32_t number) const { return _user_numbers.find(std::to_string(number)).ambiguous; }

bool Image::group_number_repeated(std::uint32_t number) const { return _group_numbers.find(std::to_string(number)).ambiguous; }

}  // namespace lugh::directory
