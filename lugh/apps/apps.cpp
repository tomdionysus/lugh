//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/apps/apps.h"

#include <algorithm>
#include <iterator>
#include <utility>

#include "dannan/identity/crypto.h"
#include "lugh/core/encoding.h"
#include "lugh/core/steps.h"
#include "lugh/scopes/scope.h"

namespace lugh::apps {

namespace {

using directory::Changes;
using directory::Image;
using directory::kChangeLate;

constexpr std::size_t kIdBytes = 16;
constexpr directory::Stamp kMicroseconds = 1'000'000;

std::string join_words(const std::vector<std::string>& words) {
  std::string out;
  for (const auto& word : words) out += (out.empty() ? "" : " ") + word;
  return out;
}

std::vector<std::string> both(const std::vector<std::string>& a, const std::vector<std::string>& b) {
  auto out = a;
  out.insert(out.end(), b.begin(), b.end());
  return out;
}

// What `now` has and `before` had not.
std::vector<std::string> added(std::vector<std::string> before, std::vector<std::string> now) {
  std::sort(before.begin(), before.end());
  std::sort(now.begin(), now.end());
  std::vector<std::string> out;
  std::set_difference(now.begin(), now.end(), before.begin(), before.end(), std::back_inserter(out));
  return out;
}

std::uint64_t version_of(const SharedApp& app) { return directory::version_of(encode(app)); }

}  // namespace

Apps::Apps(std::shared_ptr<directory::Changes> changes, std::shared_ptr<directory::Follower> follower, const dannan::contract::WallClock& wall,
           Executor hashing, crypto::PasswordPorts crypto, Settings settings)
    : _changes(std::move(changes)), _follower(std::move(follower)), _wall(wall), _hashing(std::move(hashing)), _crypto(crypto), _settings(settings) {}

Outcome<> Apps::references_ok(const std::vector<std::string>& registered, const std::string& own, const std::vector<std::string>& scopes,
                              const std::vector<std::string>& audiences) {
  const auto known = [&](std::string_view prefix) { return prefix == own || std::find(registered.begin(), registered.end(), prefix) != registered.end(); };
  for (const auto& scope : scopes) {
    const auto kind = scopes::grantable(scope);
    if (kind.ok() && kind.value == scopes::Kind::application && !known(*scopes::prefix_of(scope)))
      return Outcome<>::failure(Fault::invalid, "no registered api has the prefix of " + scope);
  }
  for (const auto& audience : audiences) {
    if (audience != scopes::kLughPrefix && !known(audience)) return Outcome<>::failure(Fault::invalid, "no registered api has the audience " + audience);
  }
  return Outcome<>::success();
}

void Apps::_new_secret(Executor executor, Done<Outcome<std::pair<Secret, ClientSecret>>> done) const {
  using Answer = Outcome<std::pair<Secret, ClientSecret>>;
  const auto raw = random_secret(_crypto.entropy, kSecretBytes);
  auto secret = std::make_shared<Secret>(text_secret(encoding::base64url(raw)));
  on_pool(
      _hashing, [crypto = _crypto, secret, costs = _settings.secret_costs] { return authn::hash_password(crypto, *secret, costs); }, executor,
      [secret, done = std::move(done)](Result<authn::PasswordHash> hashed) {
        if (!hashed.ok) return done(Answer::failure(Fault::failed, hashed.error));
        done(Answer::success({Secret(secret->reveal()), ClientSecret{std::move(hashed.value), 0}}));
      });
}

void Apps::create(audit::Actor actor, App draft, Deadline deadline, Executor executor, Done<Outcome<Made>> done) {
  using Answer = Outcome<Made>;
  auto answer = answering<Made>(deadline, executor, std::move(done), kChangeLate);
  if (!draft.client_id.empty() || !draft.secrets.empty() || !draft.access.empty() || !draft.roles.empty() || draft.state != State::enabled)
    return answer->finish(Answer::failure(Fault::invalid, "a new application has no client_id, secret, access or roles yet, and is enabled"));
  if (const auto ok = validate(draft, _settings.allow_client_secrets); !ok.ok()) return answer->finish(Answer::from(ok));

  auto self = shared_from_this();
  auto app = std::make_shared<const App>(std::move(draft));
  const auto put = [=](std::shared_ptr<const std::pair<Secret, ClientSecret>> secret) {
    // Not a secret: public, random so it cannot be guessed or reused.
    const auto id = "app_" + encoding::base64url(random_bytes(self->_crypto.entropy, kIdBytes));
    // Only a prefix must be unique: without one there is nothing to ask the other nodes first.
    const auto claims = app->prefix.empty() ? nullptr : self->_changes->claims();
    auto change = std::make_shared<Changes::Change<Made>>();
    change->actor = actor;
    change->keys = [id](const Image&) { return std::vector<std::string>{directory::app_key(id)}; };
    change->judge = [=](const Image& image, const directory::Read& read) {
      Changes::Judged<Made> judged;
      if (claims) {
        if (const auto free = self->_claim_prefix(*claims, app->prefix); !free.ok()) {
          judged.outcome = Answer::from(free);
          return judged;
        }
      }
      if (const auto ok = references_ok(image.prefixes(), app->prefix, both(app->scopes, app->client_scopes), app->audiences); !ok.ok()) {
        judged.outcome = Answer::from(ok);
        return judged;
      }
      const auto now = self->_wall.unix_us();
      auto made = SharedApp::make(*app, now);
      std::optional<Secret> shown;
      if (secret) {
        made.rotate(secret->second.hash, now, now);
        shown.emplace(secret->first.reveal());
      }
      const auto key = directory::app_key(id);
      judged.outcome = Answer::success(Made{app_of(id, made), std::move(shown)});
      judged.writes.push_back({key, encode(made), read.at(key).seen});
      judged.action = "app.create";
      judged.subject = id;
      judged.detail = app->name;
      return judged;
    };
    change->claims = claims;
    change->over = directory::answered(answer);
    change->deadline = deadline;
    change->executor = executor;
    change->done = directory::finishing(answer);
    self->_changes->make(std::move(change));
  };

  if (app->auth != ClientAuth::client_secret_basic) return put(nullptr);
  _new_secret(executor, [=](Outcome<std::pair<Secret, ClientSecret>> made) {
    if (!made.ok()) return answer->finish(Answer::from(made));
    put(std::make_shared<const std::pair<Secret, ClientSecret>>(std::move(made.value)));
  });
}

void Apps::app(std::string client_id, Deadline, Executor executor, Done<Outcome<std::optional<App>>> done) const {
  directory::answer_from<std::optional<App>>(*_follower, std::move(executor), std::move(done),
                                             [&](const Image& image) { return Outcome<std::optional<App>>::success(image.app(client_id)); });
}

void Apps::apps(Deadline, Executor executor, Done<Outcome<std::vector<App>>> done) const {
  directory::answer_from<std::vector<App>>(*_follower, std::move(executor), std::move(done),
                                           [](const Image& image) { return Outcome<std::vector<App>>::success(image.apps()); });
}

void Apps::prefixes(Deadline, Executor executor, Done<Outcome<std::vector<std::string>>> done) const {
  directory::answer_from<std::vector<std::string>>(*_follower, std::move(executor), std::move(done),
                                                   [](const Image& image) { return Outcome<std::vector<std::string>>::success(image.prefixes()); });
}

void Apps::access_signing(const App& app, Deadline, Executor executor, Done<Outcome<client::SigningAlgorithm>> done) const {
  using client::SigningAlgorithm;
  using Answer = Outcome<SigningAlgorithm>;
  directory::answer_from<SigningAlgorithm>(*_follower, std::move(executor), std::move(done), [&](const Image& image) {
    const bool own = app.audiences.empty() || std::find(app.audiences.begin(), app.audiences.end(), scopes::kLughPrefix) != app.audiences.end();
    bool all_read_ml_dsa = !own || app.signing == SigningAlgorithm::ml_dsa_65;
    for (const auto& audience : app.audiences) {
      if (audience == scopes::kLughPrefix) continue;
      const auto api = image.api_by_prefix(audience);
      if (api.ambiguous) return Answer::failure(Fault::refused, "more than one api is registered with the scope prefix " + audience);
      all_read_ml_dsa = all_read_ml_dsa && api.record && api.record->signing == SigningAlgorithm::ml_dsa_65;
    }
    return Answer::success(all_read_ml_dsa ? SigningAlgorithm::ml_dsa_65 : SigningAlgorithm::es256);
  });
}

void Apps::_change(Asked asked, std::function<bool()> over, Deadline deadline, Executor executor, Done<Outcome<App>> done) {
  auto change = std::make_shared<Changes::Change<App>>();
  change->actor = std::move(asked.actor);
  change->keys = [id = asked.client_id, group_id = asked.group_id](const Image& image) {
    std::vector<std::string> keys;
    if (!image.app(id)) return keys;
    keys.push_back(directory::app_key(id));
    if (!group_id.empty()) keys.push_back(directory::group_key(group_id));
    return keys;
  };
  change->judge = [self = shared_from_this(), id = asked.client_id, group_id = asked.group_id, expected = asked.expected, apply = std::move(asked.apply)](
                      const Image& image, const directory::Read& read) {
    Changes::Judged<App> judged;
    const auto key = directory::app_key(id);
    auto app = directory::live<SharedApp>(read, key, expected, read_app, version_of, "no such application", "the application has changed since it was read");
    judged.outcome = Outcome<App>::from(app);
    if (!app.ok()) return judged;
    if (!group_id.empty()) {
      if (const auto group = directory::live_group(read, group_id); !group.ok()) {
        judged.outcome = Outcome<App>::from(group);
        return judged;
      }
    }
    auto edit = apply(app.value, app_of(id, app.value), image, app.value.next_stamp(self->_wall.unix_us()));
    judged.outcome = edit.ok() ? Outcome<App>::success(image.judged(app_of(id, app.value))) : Outcome<App>::from(edit);
    if (!edit.ok() || edit.value.action.empty()) return judged;
    judged.writes.push_back({key, encode(app.value), read.at(key).seen});
    judged.action = std::move(edit.value.action);
    judged.subject = id;
    judged.detail = std::move(edit.value.detail);
    return judged;
  };
  change->over = std::move(over);
  change->deadline = deadline;
  change->executor = std::move(executor);
  change->done = std::move(done);
  _changes->make(std::move(change));
}

void Apps::replace(audit::Actor actor, App changed, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor, Done<Outcome<App>> done) {
  auto answer = answering<App>(deadline, executor, std::move(done), kChangeLate);
  Asked asked{std::move(actor), changed.client_id, "", expected, {}};
  asked.apply = [settings = _settings, wanted = std::move(changed)](SharedApp& shared, const App& now, const Image& image, directory::Stamp stamp) {
    using Answer = Outcome<Edit>;
    if (wanted.state == State::removed) return Answer::failure(Fault::invalid, "an application is removed with DELETE");
    App next = wanted;
    next.kind = now.kind;
    next.prefix = now.prefix;
    next.access = now.access;
    next.roles = now.roles;
    // A secret is not made by changing the method: rotating it is its own route.
    if (next.auth == ClientAuth::client_secret_basic && now.auth != ClientAuth::client_secret_basic)
      return Answer::failure(Fault::invalid, "to move to client_secret_basic, make a new application or ask for a secret");
    if (const auto ok = validate(next, settings.allow_client_secrets); !ok.ok()) return Answer::from(ok);
    // What it named already stands: an api removed since must not keep the rest from being changed.
    const auto scopes = added(both(now.scopes, now.client_scopes), both(next.scopes, next.client_scopes));
    if (const auto ok = references_ok(image.prefixes(), next.prefix, scopes, added(now.audiences, next.audiences)); !ok.ok()) return Answer::from(ok);
    if (!shared.edit(next, stamp)) return Answer::success({});
    return Answer::success({"app.update", next.state == now.state ? "changed" : (next.state == State::disabled ? "disabled" : "enabled")});
  };
  _change(std::move(asked), directory::answered(answer), deadline, executor, directory::finishing(answer));
}

void Apps::access_set(audit::Actor actor, std::string client_id, std::string group_id, bool allowed, Deadline deadline, Executor executor,
                      Done<Outcome<App>> done) {
  auto answer = answering<App>(deadline, executor, std::move(done), kChangeLate);
  // The group matters only to one being let in: whoever is taken out may be long gone.
  Asked asked{std::move(actor), std::move(client_id), allowed ? group_id : "", std::nullopt, {}};
  asked.apply = [group_id, allowed](SharedApp& shared, const App& now, const Image&, directory::Stamp stamp) {
    using Answer = Outcome<Edit>;
    auto next = now;
    const auto at = std::find(next.access.begin(), next.access.end(), group_id);
    if ((at != next.access.end()) == allowed) return Answer::success({});
    if (allowed) {
      if (next.access.size() >= kMostListed) return Answer::failure(Fault::invalid, "access: at most 256 groups");
      next.access.push_back(group_id);
    } else {
      next.access.erase(at);
    }
    shared.edit(next, stamp);
    return Answer::success({allowed ? "app.access.add" : "app.access.remove", group_id});
  };
  _change(std::move(asked), directory::answered(answer), deadline, executor, directory::finishing(answer));
}

void Apps::roles_set(audit::Actor actor, std::string client_id, std::string group_id, std::vector<std::string> roles, Deadline deadline, Executor executor,
                     Done<Outcome<App>> done) {
  auto answer = answering<App>(deadline, executor, std::move(done), kChangeLate);
  std::sort(roles.begin(), roles.end());
  roles.erase(std::unique(roles.begin(), roles.end()), roles.end());
  Asked asked{std::move(actor), std::move(client_id), roles.empty() ? "" : group_id, std::nullopt, {}};
  asked.apply = [group_id, roles = std::move(roles)](SharedApp& shared, const App& now, const Image&, directory::Stamp stamp) {
    using Answer = Outcome<Edit>;
    auto next = now;
    std::erase_if(next.roles, [&](const RoleMapping& one) { return one.group_id == group_id; });
    if (!roles.empty()) {
      next.roles.push_back(RoleMapping{group_id, roles});
      // Taking roles away is never refused, so that one over a limit can be mended.
      if (const auto ok = validate(next, true); !ok.ok()) return Answer::from(ok);
    }
    if (!shared.edit(next, stamp)) return Answer::success({});
    return Answer::success({"app.roles.set", group_id + ": " + join_words(roles)});
  };
  _change(std::move(asked), directory::answered(answer), deadline, executor, directory::finishing(answer));
}

void Apps::secret_rotate(audit::Actor actor, std::string client_id, Deadline deadline, Executor executor, Done<Outcome<Made>> done) {
  using Answer = Outcome<Made>;
  auto answer = answering<Made>(deadline, executor, std::move(done), kChangeLate);
  // Hashed before the change begins: a conflict makes the edit again, and never the hash.
  _new_secret(executor, [=, self = shared_from_this()](Outcome<std::pair<Secret, ClientSecret>> made) {
    if (!made.ok()) return answer->finish(Answer::from(made));
    auto fresh = std::make_shared<const std::pair<Secret, ClientSecret>>(std::move(made.value));
    Asked asked{actor, client_id, "", std::nullopt, {}};
    asked.apply = [fresh, overlap = self->_settings.secret_overlap](SharedApp& shared, const App& now, const Image&, directory::Stamp stamp) {
      if (now.auth != ClientAuth::client_secret_basic) return Outcome<Edit>::failure(Fault::refused, "this application does not use a client secret");
      shared.rotate(fresh->second.hash, stamp, stamp + static_cast<directory::Stamp>(overlap.count()) * kMicroseconds);
      return Outcome<Edit>::success({"app.secret.rotate", "the previous secret works for " + std::to_string(overlap.count()) + " seconds more"});
    };
    self->_change(std::move(asked), directory::answered(answer), deadline, executor, [answer, fresh](Outcome<App> changed) {
      if (!changed.ok()) return answer->finish(Answer::from(changed));
      auto out = Answer::success(Made{std::move(changed.value), Secret(fresh->first.reveal())});
      out.message = std::move(changed.message);
      answer->finish(std::move(out));
    });
  });
}

void Apps::remove(audit::Actor actor, std::string client_id, std::optional<std::uint64_t> expected, Deadline deadline, Executor executor,
                  Done<Outcome<>> done) {
  auto answer = answering<Nothing>(deadline, executor, std::move(done), kChangeLate);
  Asked asked{std::move(actor), std::move(client_id), "", expected, {}};
  asked.apply = [](SharedApp& shared, const App& now, const Image&, directory::Stamp stamp) {
    shared.remove(stamp);
    return Outcome<Edit>::success({"app.remove", now.name});
  };
  _change(std::move(asked), directory::answered(answer), deadline, executor, [answer](Outcome<App> removed) {
    auto out = removed.ok() ? Outcome<>::success() : Outcome<>::from(removed);
    out.message = std::move(removed.message);
    answer->finish(std::move(out));
  });
}

Outcome<> Apps::_claim_prefix(Changes::Claims& claims, const std::string& prefix) const {
  struct Given {
    bool record = false;
    bool ambiguous = false;
  };
  return _changes->claim(claims, "scope prefix", prefix, "the scope prefix " + prefix + " is taken, or was, and is never used again",
                         [&](const Image& image) { return Given{image.prefix_given(prefix)}; });
}

}  // namespace lugh::apps
