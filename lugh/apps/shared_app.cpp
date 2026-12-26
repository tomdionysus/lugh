//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/apps/shared_app.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <utility>

#include "lugh/core/codec.h"
#include "lugh/directory/shared_records.h"

namespace lugh::apps {

using directory::MarkedSet;
using directory::Stamp;
using directory::Stamped;

namespace {

constexpr std::uint8_t kFormat = 1;
// 1 to 4 are directory/shared_records.cpp's, 5 and 6 directory/shared_access.cpp's.
constexpr std::uint8_t kAppRecord = 7;
constexpr std::uint8_t kLive = 0;
constexpr std::uint8_t kRemoved = 1;
constexpr std::uint8_t kEveryGrant = kAuthorizationCode | kRefreshToken | kDeviceCode | kClientCredentials;
constexpr std::uint64_t kSecond = 1'000'000;
constexpr std::size_t kMostHashBytes = 1024;

// A field here and the App's own of the same meaning. The order is the record's.
template <typename Shared, typename Plain>
struct Field {
  Shared SharedApp::* shared;
  Plain App::* plain;
};

constexpr std::array<Field<Stamped<std::string>, std::string>, 5> kTexts{{
    {&SharedApp::name, &App::name},
    {&SharedApp::icon_uri, &App::icon_uri},
    {&SharedApp::home_uri, &App::home_uri},
    {&SharedApp::backchannel_logout_uri, &App::backchannel_logout_uri},
    {&SharedApp::acr, &App::acr},
}};
constexpr std::array<Field<Stamped<bool>, bool>, 2> kFlags{{
    {&SharedApp::first_party, &App::first_party},
    {&SharedApp::opaque_access_tokens, &App::opaque_access_tokens},
}};
constexpr std::array<Field<Stamped<std::uint32_t>, std::uint32_t>, 5> kNumbers{{
    {&SharedApp::max_age, &App::max_age},
    {&SharedApp::access_seconds, &App::access_seconds},
    {&SharedApp::id_seconds, &App::id_seconds},
    {&SharedApp::refresh_idle_seconds, &App::refresh_idle_seconds},
    {&SharedApp::refresh_absolute_seconds, &App::refresh_absolute_seconds},
}};
// The roles are apart: an App holds them by group.
constexpr std::array<Field<MarkedSet, std::vector<std::string>>, 6> kSets{{
    {&SharedApp::redirect_uris, &App::redirect_uris},
    {&SharedApp::post_logout_uris, &App::post_logout_uris},
    {&SharedApp::scopes, &App::scopes},
    {&SharedApp::audiences, &App::audiences},
    {&SharedApp::client_scopes, &App::client_scopes},
    {&SharedApp::access, &App::access},
}};

template <typename T>
bool put(Stamped<T>& field, const T& to, Stamp stamp) {
  if (field.value == to) return false;
  field.set(to, stamp);
  return true;
}

std::vector<std::string> pairs_of(const std::vector<RoleMapping>& roles) {
  std::vector<std::string> out;
  for (const auto& mapping : roles) {
    for (const auto& role : mapping.roles) out.push_back(mapping.group_id + ' ' + role);
  }
  return out;
}

// `pairs` sorted, so one group's stand together.
std::vector<RoleMapping> roles_of(const std::vector<std::string>& pairs) {
  std::vector<RoleMapping> out;
  for (const auto& pair : pairs) {
    const auto space = pair.find(' ');
    auto group = pair.substr(0, space);
    if (out.empty() || out.back().group_id != group) out.push_back(RoleMapping{std::move(group), {}});
    out.back().roles.push_back(pair.substr(space + 1));
  }
  return out;
}

SecureBuffer hash_bytes(const authn::PasswordHash& hash) {
  SecureWriter writer;
  authn::write_password_hash(writer, hash);
  return writer.take();
}

std::optional<authn::PasswordHash> hash_of(std::span<const unsigned char> bytes) {
  return decode_whole<authn::PasswordHash>(bytes, [](dannan::net::Reader& reader) { return authn::read_password_hash(reader); });
}

// The earlier of two moments, where zero is never.
Stamp sooner(Stamp a, Stamp b) {
  if (a == 0 || b == 0) return std::max(a, b);
  return std::min(a, b);
}

template <typename E>
std::optional<Stamped<E>> read_enum(dannan::net::Reader& reader, std::uint8_t least, std::uint8_t most) {
  const auto value = reader.u8();
  if (value < least || value > most) return std::nullopt;
  return Stamped<E>{static_cast<E>(value), reader.u64()};
}

}  // namespace

SharedApp SharedApp::make(const App& app, Stamp stamp) {
  SharedApp out;
  out.created = out.updated = stamp;
  out.kind = app.kind;
  out.prefix = directory::Claimed(app.prefix, stamp);
  out.edit(app, stamp);
  return out;
}

bool SharedApp::edit(const App& app, Stamp stamp) {
  if (is_removed()) return false;
  bool changed = false;
  for (const auto& field : kTexts) changed |= put(this->*field.shared, app.*field.plain, stamp);
  for (const auto& field : kFlags) changed |= put(this->*field.shared, app.*field.plain, stamp);
  for (const auto& field : kNumbers) changed |= put(this->*field.shared, app.*field.plain, stamp);
  for (const auto& field : kSets) changed |= (this->*field.shared).set(app.*field.plain, stamp);
  changed |= roles.set(pairs_of(app.roles), stamp);
  changed |= put(grants, app.grants, stamp);
  changed |= put(signing, app.signing, stamp);
  changed |= put(sender, app.sender, stamp);

  const auto other_way = method.value.auth != app.auth;
  changed |= put(method, Method{app.auth, app.jwks, app.tls_subject, app.tls_thumbprint}, stamp);
  if (other_way) {
    for (auto& [hash, secret] : secrets) secret.expires = sooner(secret.expires, stamp);
  }

  if (const auto wanted = app.state == State::disabled; wanted != disabled.is_raised()) {
    wanted ? disabled.raise(stamp) : disabled.lower();
    changed = true;
  }
  if (changed) touch(stamp);
  return changed;
}

void SharedApp::rotate(const authn::PasswordHash& hash, Stamp stamp, Stamp overlap_end) {
  if (is_removed()) return;
  std::erase_if(secrets, [&](const auto& one) {
    const auto& secret = one.second;
    if (secret.expires == 0 || secret.expires + directory::kRemembered >= stamp) return false;
    forgotten = std::max(forgotten, secret.made);
    return true;
  });
  for (auto& [old, secret] : secrets) secret.expires = secret.expires == 0 ? overlap_end : std::min(secret.expires, stamp);
  secrets.emplace(hash_bytes(hash), Secret{stamp, 0});
  touch(stamp);
}

void SharedApp::remove(Stamp stamp) {
  if (is_removed()) return;
  SharedApp out;
  static_cast<directory::SharedRecord&>(out) = *this;
  out.asked.clear();
  out.removed_at = stamp;
  out.touch(stamp);
  out.kind = kind;
  out.prefix = prefix;
  *this = std::move(out);
}

SharedApp merge(const SharedApp& a, const SharedApp& b) {
  SharedApp out;
  merge_shared(a, b, out);
  // The two agree but for the prefix's claims, being set when it is made; the greater only so that the answer is one.
  out.kind = std::max(a.kind, b.kind);
  out.prefix = merge(a.prefix, b.prefix);
  if (out.is_removed()) return out;

  const auto choose = [&](auto field) { out.*field = later(a.*field, b.*field); };
  for (const auto& field : kTexts) choose(field.shared);
  for (const auto& field : kFlags) choose(field.shared);
  for (const auto& field : kNumbers) choose(field.shared);
  choose(&SharedApp::method);
  choose(&SharedApp::grants);
  choose(&SharedApp::signing);
  choose(&SharedApp::sender);
  for (const auto& field : kSets) out.*field.shared = merge(a.*field.shared, b.*field.shared);
  out.roles = merge(a.roles, b.roles);
  out.disabled = merge(a.disabled, b.disabled);
  out.forgotten = std::max(a.forgotten, b.forgotten);
  for (const auto& [hash, secret] : a.secrets) {
    const auto other = b.secrets.find(hash);
    if (other != b.secrets.end()) {
      out.secrets.emplace(hash, SharedApp::Secret{std::max(secret.made, other->second.made), sooner(secret.expires, other->second.expires)});
    } else if (secret.made > b.forgotten) {
      out.secrets.emplace(hash, secret);
    }
  }
  for (const auto& [hash, secret] : b.secrets) {
    if (!a.secrets.contains(hash) && secret.made > a.forgotten) out.secrets.emplace(hash, secret);
  }
  return out;
}

SecureBuffer encode(const SharedApp& app) {
  SecureWriter writer;
  writer.u8(kFormat);
  writer.u8(kAppRecord);
  writer.u8(app.is_removed() ? kRemoved : kLive);
  writer.u64(app.created);
  writer.u64(app.updated);
  writer.u8(static_cast<std::uint8_t>(app.kind));
  app.prefix.write(writer);
  if (app.is_removed()) {
    writer.u64(app.removed_at);
    return writer.take();
  }
  writer.string(app.asked);

  for (const auto& field : kTexts) {
    writer.string((app.*field.shared).value);
    writer.u64((app.*field.shared).at);
  }
  for (const auto& field : kFlags) {
    writer.u8((app.*field.shared).value ? 1 : 0);
    writer.u64((app.*field.shared).at);
  }
  for (const auto& field : kNumbers) {
    writer.u32((app.*field.shared).value);
    writer.u64((app.*field.shared).at);
  }
  writer.u8(static_cast<std::uint8_t>(app.method.value.auth));
  writer.string(app.method.value.jwks);
  writer.string(app.method.value.tls_subject);
  writer.string(app.method.value.tls_thumbprint);
  writer.u64(app.method.at);
  writer.u8(app.grants.value);
  writer.u64(app.grants.at);
  writer.u8(static_cast<std::uint8_t>(app.signing.value));
  writer.u64(app.signing.at);
  writer.u8(static_cast<std::uint8_t>(app.sender.value));
  writer.u64(app.sender.at);
  for (const auto& field : kSets) (app.*field.shared).write(writer);
  app.roles.write(writer);
  writer.u64(app.disabled.at);
  writer.u64(app.disabled.over);
  writer.u32(static_cast<std::uint32_t>(app.secrets.size()));
  for (const auto& [hash, secret] : app.secrets) {
    writer.bytes(hash);
    writer.u64(secret.made);
    writer.u64(secret.expires);
  }
  writer.u64(app.forgotten);
  return writer.take();
}

std::optional<SharedApp> decode_shared_app(std::span<const unsigned char> value) {
  return decode_whole<SharedApp>(value, [](dannan::net::Reader& reader) -> std::optional<SharedApp> {
    if (reader.u8() != kFormat || reader.u8() != kAppRecord) return std::nullopt;
    const auto state = reader.u8();
    if (state != kLive && state != kRemoved) return std::nullopt;
    SharedApp app;
    app.created = reader.u64();
    app.updated = reader.u64();
    const auto kind = reader.u8();
    if (kind < static_cast<std::uint8_t>(Kind::web) || kind > static_cast<std::uint8_t>(Kind::api)) return std::nullopt;
    app.kind = static_cast<Kind>(kind);
    auto prefix = directory::Claimed::read(reader);
    if (!prefix) return std::nullopt;
    app.prefix = std::move(*prefix);
    if (state == kRemoved) {
      app.removed_at = reader.u64();
      if (app.removed_at == 0) return std::nullopt;
      return app;
    }
    if (!directory::read_asked(reader, app)) return std::nullopt;

    for (const auto& field : kTexts) {
      (app.*field.shared).value = reader.string(kMostFieldBytes);
      (app.*field.shared).at = reader.u64();
    }
    for (const auto& field : kFlags) {
      const auto flag = reader.u8();
      if (flag > 1) return std::nullopt;
      (app.*field.shared).value = flag != 0;
      (app.*field.shared).at = reader.u64();
    }
    for (const auto& field : kNumbers) {
      (app.*field.shared).value = reader.u32();
      (app.*field.shared).at = reader.u64();
    }
    const auto auth = reader.u8();
    if (auth < static_cast<std::uint8_t>(ClientAuth::none) || auth > static_cast<std::uint8_t>(ClientAuth::client_secret_basic)) return std::nullopt;
    app.method.value.auth = static_cast<ClientAuth>(auth);
    app.method.value.jwks = reader.string(kMostJwksBytes);
    app.method.value.tls_subject = reader.string(kMostFieldBytes);
    app.method.value.tls_thumbprint = reader.string(kMostFieldBytes);
    app.method.at = reader.u64();
    app.grants.value = reader.u8();
    if ((app.grants.value & ~kEveryGrant) != 0) return std::nullopt;
    app.grants.at = reader.u64();
    const auto signing = read_enum<client::SigningAlgorithm>(reader, 0, 2);
    if (!signing) return std::nullopt;
    app.signing = *signing;
    const auto sender = read_enum<SenderConstraint>(reader, 1, 3);
    if (!sender) return std::nullopt;
    app.sender = *sender;
    for (const auto& field : kSets) {
      auto set = MarkedSet::read(reader);
      if (!set) return std::nullopt;
      app.*field.shared = std::move(*set);
    }
    auto roles = MarkedSet::read(reader);
    if (!roles) return std::nullopt;
    for (const auto& pair : roles->values()) {
      if (pair.find(' ') == std::string::npos) return std::nullopt;
    }
    app.roles = std::move(*roles);
    app.disabled.at = reader.u64();
    app.disabled.over = reader.u64();
    // No bound on the count but the bytes, as MarkedSet's.
    const auto secrets = reader.u32();
    for (std::uint32_t i = 0; i < secrets; ++i) {
      const auto bytes = reader.view_bytes(kMostHashBytes);
      SecureBuffer hash(bytes.begin(), bytes.end());
      if (!hash_of(hash)) return std::nullopt;
      // In order and each once, so that one record has one form.
      if (!app.secrets.empty() && !(app.secrets.rbegin()->first < hash)) return std::nullopt;
      SharedApp::Secret secret;
      secret.made = reader.u64();
      secret.expires = reader.u64();
      app.secrets.emplace_hint(app.secrets.end(), std::move(hash), secret);
    }
    app.forgotten = reader.u64();
    return app;
  });
}

std::optional<SharedApp> read_app(const std::vector<SecureBuffer>& values) {
  return directory::merged<SharedApp>(values, [](const SecureBuffer& value) { return decode_shared_app(value); });
}

std::uint64_t version_of(const SharedApp& app) {
  auto edited = app;
  edited.updated = 0;
  edited.prefix = app.prefix.as_edited();
  return directory::version_of(encode(edited));
}

App app_of(std::string client_id, const SharedApp& app) {
  App out;
  out.client_id = std::move(client_id);
  out.version = version_of(app);
  out.kind = app.kind;
  out.prefix = app.prefix.value;
  out.prefix_claim = app.prefix.claim();
  out.created = app.created / kSecond;
  out.updated = app.updated / kSecond;
  if (app.is_removed()) {
    out.state = State::removed;
    return out;
  }
  for (const auto& field : kTexts) out.*field.plain = (app.*field.shared).value;
  for (const auto& field : kFlags) out.*field.plain = (app.*field.shared).value;
  for (const auto& field : kNumbers) out.*field.plain = (app.*field.shared).value;
  for (const auto& field : kSets) out.*field.plain = (app.*field.shared).values();
  out.roles = roles_of(app.roles.values());
  out.auth = app.method.value.auth;
  out.jwks = app.method.value.jwks;
  out.tls_subject = app.method.value.tls_subject;
  out.tls_thumbprint = app.method.value.tls_thumbprint;
  out.grants = app.grants.value;
  out.signing = app.signing.value;
  out.sender = app.sender.value;
  out.state = app.disabled.is_raised() ? State::disabled : State::enabled;
  for (const auto& [bytes, secret] : app.secrets) {
    if (auto hash = hash_of(bytes)) out.secrets.push_back(ClientSecret{std::move(*hash), secret.expires / kSecond});
  }
  std::ranges::stable_partition(out.secrets, [](const ClientSecret& one) { return one.expires == 0; });
  // The policy on client secrets is for a change, and not for what stands.
  if (const auto sound = validate(out, true); !sound.ok()) {
    out.fault = sound.message;
  } else if (out.prefix_claim == directory::Claim::lost) {
    out.fault = "another api was given the scope prefix " + out.prefix + "; remove this one and register it with a prefix of its own";
  }
  return out;
}

}  // namespace lugh::apps
