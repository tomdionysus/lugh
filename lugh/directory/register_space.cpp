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

dagda::heads::HeadIdentity identity_of(const Head& head) {
  dagda::heads::HeadIdentity out;
  out.generation = head.generation;
  if (head.hash.size() != out.hash.size()) throw std::invalid_argument("a head of the directory's space with a hash of another length");
  std::copy(head.hash.begin(), head.hash.end(), out.hash.begin());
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

}  // namespace

void RegisterSpace::newest(Deadline deadline, Executor executor, Done<Outcome<Head>> done) {
  _dagda.heads().read(_space, dagda::HeadRead::local, deadline, std::move(executor), [done = std::move(done)](dagda::HeadReadEvidence read) {
    if (!read.finished) return done(Outcome<Head>::failure(Fault::unavailable, read.why));
    // Generation zero is a space nobody has written: no directory yet, never an empty one.
    if (!read.view || read.view->generation == 0) return done(Outcome<Head>::failure(Fault::unavailable, "this node holds no directory yet"));
    done(Outcome<Head>::success(Head{read.view->generation, std::string(read.view->hash.begin(), read.view->hash.end())}));
  });
}

void RegisterSpace::list(Head at, std::optional<std::string> after, Deadline deadline, Executor executor, Done<Outcome<Page>> done) {
  _dagda.registers().list_at(_space, identity_of(at), "", {after}, _page, deadline, std::move(executor),
                             [after, done = std::move(done)](dagda::RegisterList read) {
                               if (!read.finished) return done(Outcome<Page>::failure(Fault::failed, read.why));
                               Page page;
                               for (const auto& [key, held] : read.page.items)
                                 if (auto values = values_of(held); !values.empty()) page.entries.push_back({key, std::move(values)});
                               done(paged(read.page, after, std::move(page)));
                             });
}

void RegisterSpace::changed(Head from, Head to, std::optional<std::string> after, Deadline deadline, Executor executor, Done<Outcome<Page>> done) {
  _dagda.registers().changed(_space, identity_of(from), identity_of(to), "", {after}, _page, deadline, std::move(executor),
                             [after, done = std::move(done)](dagda::RegisterChanges read) {
                               if (!read.finished) return done(Outcome<Page>::failure(Fault::failed, read.why));
                               Page page;
                               for (const auto& change : read.page.items)
                                 page.entries.push_back({change.key, change.after ? values_of(*change.after) : std::vector<SecureBuffer>{}});
                               done(paged(read.page, after, std::move(page)));
                             });
}

std::uint64_t RegisterSpace::watch(Executor executor, std::function<void()> notice) {
  const auto watch = _dagda.heads().watch(_space, std::move(executor), [notice = std::move(notice)](const dagda::heads::HeadMoved&) { notice(); });
  if (!watch.watching) throw std::runtime_error("the directory's space cannot be watched: " + watch.why);
  return watch.token;
}

void RegisterSpace::unwatch(std::uint64_t watch) { _dagda.heads().unwatch(_space, watch); }

}  // namespace lugh::directory
