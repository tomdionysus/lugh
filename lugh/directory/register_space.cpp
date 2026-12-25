//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/register_space.h"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace lugh::directory {

namespace {

// The most a question of being caught up may take. A node that hears the others is answered in one round trip.
constexpr Deadline kMostToCatchUp = std::chrono::seconds(5);

std::string text_of(const dagda::heads::Hash256& hash) { return {hash.bytes.begin(), hash.bytes.end()}; }

dagda::heads::Hash256 hash_of(const std::string& text) {
  dagda::heads::Hash256 out;
  if (text.size() != out.bytes.size()) throw std::invalid_argument("a hash of another length than the directory's space gives");
  std::copy(text.begin(), text.end(), out.bytes.begin());
  return out;
}

dagda::heads::HeadIdentity identity_of(const Head& head) {
  dagda::heads::HeadIdentity out;
  out.generation = head.generation;
  out.hash = hash_of(head.hash);
  return out;
}

// The registers of one key, a sibling as the first is; none when all are tombstones.
std::vector<SecureBuffer> values_of(const dagda::heads::Register& held) {
  std::vector<SecureBuffer> out;
  if (!held.tombstone) out.emplace_back(held.value.begin(), held.value.end());
  for (const auto& sibling : held.siblings)
    if (!sibling.tombstone) out.emplace_back(sibling.value.begin(), sibling.value.end());
  return out;
}

// Where the next page starts. A walk stopped before its first key would name the place it began, or none at all, which
// would read as the end: a failure instead.
template <typename DagdaPage>
Outcome<Page> paged(const DagdaPage& read, const std::optional<std::string>& after, Page page) {
  if (read.complete()) return Outcome<Page>::success(std::move(page));
  if (read.next.after == after) return Outcome<Page>::failure(Fault::timed_out, "the directory's space was not read within the deadline");
  page.next = read.next.after;
  return Outcome<Page>::success(std::move(page));
}

// Nothing was asked of Dagda, so a commit refused here was certainly not made.
template <typename T>
void refuse(const Executor& executor, Done<Outcome<T>> done) {
  answer_now(executor, std::move(done), Outcome<T>::failure(Fault::unavailable, "this node is stopping"));
}

}  // namespace

dagda::heads::RegisterOptions RegisterSpace::options() {
  auto out = dagda::Context::Registers::defaults();
  out.majority = true;
  return out;
}

void RegisterSpace::close() { _entrance.close(); }

void RegisterSpace::newest(Deadline deadline, Executor executor, Done<Outcome<Head>> done) {
  const bool asked = _entrance.enter([&] {
    _dagda.heads().read(_space, dagda::HeadRead::local, deadline, executor, [done](dagda::HeadReadEvidence read) {
      if (!read.finished) return done(Outcome<Head>::failure(Fault::unavailable, read.why));
      // Every replica begins at generation one, before it has found the space or founded it: not a head, and never an empty space.
      if (!read.view || read.view->generation <= 1) return done(Outcome<Head>::failure(Fault::unavailable, "this node holds no directory yet"));
      done(Outcome<Head>::success(Head{read.view->generation, text_of(read.view->hash)}));
    });
  });
  if (!asked) refuse(executor, std::move(done));
}

void RegisterSpace::caught_up(Deadline deadline, Executor executor, Done<Outcome<Head>> done) {
  // Dagda says no only when its deadline passes. Given all of the caller's, the answer would come as the caller stops waiting for
  // it, and they would be told that a change never begun may yet be made.
  const auto within = std::min(Deadline(deadline / 2), kMostToCatchUp);
  const auto rest = deadline - within;
  const bool asked = _entrance.enter([&] {
    _dagda.heads().caught_up(_space, dagda::heads::Freshness::fresh, within, executor, [this, rest, executor, done](dagda::CaughtUp answer) {
      if (!answer.finished) return done(Outcome<Head>::failure(Fault::unavailable, answer.why));
      if (!answer.caught_up) {
        const auto nodes = std::to_string(answer.unheard.size()) + " nodes not heard and " + std::to_string(answer.behind.size()) + " heads not held here";
        return done(Outcome<Head>::failure(Fault::unavailable, "this node is not caught up with the others: " + nodes));
      }
      // The nodes agree that nobody has founded the space. That answer founds nothing; a read does.
      if (answer.at.generation <= 1) return newest(rest, executor, done);
      done(Outcome<Head>::success(Head{answer.at.generation, text_of(answer.at.hash)}));
    });
  });
  if (!asked) refuse(executor, std::move(done));
}

void RegisterSpace::list(Head at, std::optional<std::string> after, Deadline deadline, Executor executor, Done<Outcome<Page>> done) {
  const bool asked = _entrance.enter([&] {
    _dagda.registers().list_at(_space, identity_of(at), "", {after}, _page, deadline, executor, [after, done](dagda::RegisterList read) {
      if (!read.finished) return done(Outcome<Page>::failure(Fault::failed, read.why));
      Page page;
      for (const auto& [key, held] : read.page.items)
        if (auto values = values_of(held); !values.empty()) page.entries.push_back({key, std::move(values)});
      done(paged(read.page, after, std::move(page)));
    });
  });
  if (!asked) refuse(executor, std::move(done));
}

void RegisterSpace::changed(Head from, Head to, std::optional<std::string> after, Deadline deadline, Executor executor, Done<Outcome<Page>> done) {
  const bool asked = _entrance.enter([&] {
    _dagda.registers().changed(_space, identity_of(from), identity_of(to), "", {after}, _page, deadline, executor, [after, done](dagda::RegisterChanges read) {
      if (!read.finished) return done(Outcome<Page>::failure(Fault::failed, read.why));
      Page page;
      for (const auto& change : read.page.items) page.entries.push_back({change.key, change.after ? values_of(*change.after) : std::vector<SecureBuffer>{}});
      done(paged(read.page, after, std::move(page)));
    });
  });
  if (!asked) refuse(executor, std::move(done));
}

void RegisterSpace::read(Head at, std::string key, Deadline deadline, Executor executor, Done<Outcome<Stored>> done) {
  // get_register, not get: a tombstone is part of what a write must name.
  const bool asked = _entrance.enter([&] {
    _dagda.registers().get_register_at(_space, identity_of(at), std::move(key), deadline, executor, [done](dagda::RegisterRead read) {
      if (!read.finished) return done(Outcome<Stored>::failure(Fault::failed, read.why));
      Stored out;
      const auto take = [&out](const dagda::heads::Register& held) {
        if (!held.tombstone) out.values.emplace_back(held.value.begin(), held.value.end());
        out.seen.push_back(text_of(dagda::heads::RegisterMap::token(held)));
      };
      if (read.value) take(*read.value);
      for (const auto& sibling : read.siblings) take(sibling);
      done(Outcome<Stored>::success(std::move(out)));
    });
  });
  if (!asked) refuse(executor, std::move(done));
}

void RegisterSpace::commit(std::vector<Write> writes, Deadline deadline, Executor executor, Done<Outcome<Committed>> done) {
  using dagda::heads::RegisterExpect;
  using dagda::heads::RegisterOp;
  std::vector<RegisterOp> ops;
  ops.reserve(writes.size());
  for (auto& write : writes) {
    std::vector<dagda::heads::RegisterToken> seen;
    seen.reserve(write.seen.size());
    for (const auto& token : write.seen) seen.push_back(hash_of(token));
    auto expect = RegisterExpect::settling(std::move(seen));
    if (write.value)
      ops.push_back(RegisterOp::put(std::move(write.key), Bytes(write.value->begin(), write.value->end()), {}, {}, std::move(expect)));
    else
      ops.push_back(RegisterOp::remove(std::move(write.key), std::move(expect)));
  }
  const bool asked = _entrance.enter([&] {
    _dagda.registers().commit(_space, std::move(ops), deadline, executor, [done](dagda::RegisterEvidence made) {
      using dagda::MutationSettled;
      if (made.conflict) return done(Outcome<Committed>::failure(Fault::conflict, "the directory has changed since it was read"));
      switch (made.mutation.settled) {
        case MutationSettled::finished:
          return done(Outcome<Committed>::success({true}));
        case MutationSettled::short_of_majority:
          return done(Outcome<Committed>::success({false}));
        case MutationSettled::refused:
          return done(Outcome<Committed>::failure(Fault::refused, made.mutation.why));
        case MutationSettled::may_land:
        case MutationSettled::stopped:
          break;
      }
      done(Outcome<Committed>::failure(Fault::failed, "the change may yet be made: " + made.mutation.why));
    });
  });
  if (!asked) refuse(executor, std::move(done));
}

std::uint64_t RegisterSpace::watch(Executor executor, std::function<void()> notice) {
  dagda::HeadWatch watch;
  watch.why = "this node is stopping";
  _entrance.enter(
      [&] { watch = _dagda.heads().watch(_space, std::move(executor), [notice = std::move(notice)](const dagda::heads::HeadMoved&) { notice(); }); });
  if (!watch.watching) throw std::runtime_error("the directory's space cannot be watched: " + watch.why);
  return watch.token;
}

void RegisterSpace::unwatch(std::uint64_t watch) {
  _entrance.enter([&] { _dagda.heads().unwatch(_space, watch); });
}

}  // namespace lugh::directory
