//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/scopes/grants.h"

#include <utility>

#include "lugh/core/codec.h"
#include "lugh/core/steps.h"
#include "lugh/directory/shared_access.h"
#include "lugh/scopes/scope.h"

namespace lugh::scopes {

namespace {

constexpr std::uint8_t kFormat = 1;
constexpr Deadline kStepDeadline = std::chrono::seconds(30);

}  // namespace

Grants::Grants(std::shared_ptr<directory::Changes> changes, std::shared_ptr<directory::Follower> follower, const dannan::contract::WallClock& wall,
               std::shared_ptr<apps::Apps> apps)
    : _changes(std::move(changes)), _follower(std::move(follower)), _wall(wall), _apps(std::move(apps)) {}

SecureBuffer Grants::encode(const std::vector<std::string>& scopes) {
  SecureWriter writer;
  writer.u8(kFormat);
  writer.u32(static_cast<std::uint32_t>(scopes.size()));
  for (const auto& scope : scopes) writer.string(scope);
  return writer.take();
}

std::optional<std::vector<std::string>> Grants::decode(std::span<const unsigned char> value) {
  return decode_whole<std::vector<std::string>>(value, [](dannan::net::Reader& reader) -> std::optional<std::vector<std::string>> {
    if (reader.u8() != kFormat) return std::nullopt;
    const auto count = reader.u32();
    if (count > kMostScopes) return std::nullopt;
    std::vector<std::string> out;
    out.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) out.push_back(reader.string(kMostScopeBytes));
    return out;
  });
}

void Grants::group(std::string group_id, Deadline, Executor executor, Done<Outcome<Granted>> done) const {
  directory::answer_from<Granted>(*_follower, std::move(executor), std::move(done), [&](const directory::Image& image) {
    if (!image.group(group_id)) return Outcome<Granted>::failure(Fault::not_found, directory::kNoGroup);
    return Outcome<Granted>::success(image.granted(group_id));
  });
}

void Grants::group_set(audit::Actor actor, std::string group_id, std::vector<std::string> scopes, std::optional<std::uint64_t> expected, Deadline deadline,
                       Executor executor, Done<Outcome<Granted>> done) {
  using Answer = Outcome<Granted>;
  auto answer = answering<Granted>(deadline, executor, std::move(done), directory::kChangeLate);
  if (scopes.size() > kMostScopes) return answer->finish(Answer::failure(Fault::invalid, "a group grants at most 256 scopes"));
  for (const auto& scope : scopes) {
    const auto kind = grantable(scope);
    if (!kind.ok()) return answer->finish(Answer::from(kind));
  }

  const auto wanted = united(std::move(scopes));
  auto change = std::make_shared<directory::Changes::Change<Granted>>();
  change->actor = std::move(actor);
  change->keys = [group_id](const directory::Image&) { return std::vector<std::string>{directory::group_key(group_id), directory::grant_key(group_id)}; };
  change->judge = [self = shared_from_this(), group_id, expected, sorted = wanted](const directory::Image&, const directory::Read& read) {
    directory::Changes::Judged<Granted> judged;
    const auto key = directory::grant_key(group_id);
    const auto group = directory::live_group(read, group_id);
    const auto held = directory::held_at<directory::SharedScopes>(read, key, directory::read_scopes);
    if (!group.ok() || !held.ok()) {
      judged.outcome = group.ok() ? Answer::from(held) : Answer::from(group);
      return judged;
    }
    const auto version = held.value ? directory::version_of(directory::encode(*held.value)) : 0;
    if (expected && *expected != version) {
      judged.outcome = Answer::failure(Fault::conflict, "the group's scopes have changed since they were read");
      return judged;
    }
    auto grant = held.value.value_or(directory::SharedScopes{});
    if (!grant.set(sorted, grant.next_stamp(self->_wall.unix_us()))) {
      judged.outcome = Answer::success(Granted{sorted, version});
      return judged;
    }
    auto value = directory::encode(grant);
    judged.outcome = Answer::success(Granted{sorted, directory::version_of(value)});
    judged.writes.push_back({key, std::move(value), read.at(key).seen});
    judged.action = "scopes.set";
    judged.subject = group_id;
    judged.detail = join(sorted);
    return judged;
  };
  change->over = directory::answered(answer);
  change->deadline = deadline;
  change->executor = executor;
  change->done = directory::finishing(answer);

  _apps->prefixes(kStepDeadline, std::move(executor), [self = shared_from_this(), answer, change, wanted](auto registered) {
    if (!registered.ok()) return answer->finish(Answer::from(registered));
    if (const auto ok = apps::Apps::references_ok(registered.value, "", wanted, {}); !ok.ok()) return answer->finish(Answer::from(ok));
    self->_changes->make(change);
  });
}

void Grants::effective(std::string user_id, Deadline, Executor executor, Done<Outcome<std::vector<std::string>>> done) const {
  directory::answer_from<std::vector<std::string>>(*_follower, std::move(executor), std::move(done), [&](const directory::Image& image) {
    return Outcome<std::vector<std::string>>::success(image.scopes_of(user_id));
  });
}

}  // namespace lugh::scopes
