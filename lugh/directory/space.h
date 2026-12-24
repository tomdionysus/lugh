//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/core/secure_bytes.h"

namespace lugh::directory {

// One state of the space, named by its commit.
struct Head {
  std::uint64_t generation = 0;
  std::string hash;
  bool operator==(const Head&) const = default;
};

// A key and what it holds at a head: none when it was removed, more than one when nodes wrote it apart.
struct Entry {
  std::string key;
  std::vector<SecureBuffer> values;
};

struct Page {
  std::vector<Entry> entries;
  // The key to go on after; none on the last page.
  std::optional<std::string> next;
};

// The space the directory is kept in, as this node holds it: Dagda's register map, or a test's. Every call but the watch
// takes the caller's executor and posts its answer there once, never inline.
class Space {
 public:
  virtual ~Space() = default;

  // The newest head this node holds; `unavailable` before it has one.
  virtual void newest(Deadline deadline, Executor executor, Done<Outcome<Head>> done) = 0;
  // Every live key at `at`, in order, a page at a time. Fails when `at` is no longer held.
  virtual void list(Head at, std::optional<std::string> after, Deadline deadline, Executor executor, Done<Outcome<Page>> done) = 0;
  // The keys that differ between two heads, each as it is at `to`. Fails when either is no longer held, or for any other
  // reason: the space at `to` can always be read whole instead.
  virtual void changed(Head from, Head to, std::optional<std::string> after, Deadline deadline, Executor executor, Done<Outcome<Page>> done) = 0;

  // `notice` posted to `executor` whenever the newest head moves, until unwatch() is given what this answered. Nothing is
  // delivered once unwatch() returns; it is never called holding a lock that the notice takes.
  virtual std::uint64_t watch(Executor executor, std::function<void()> notice) = 0;
  virtual void unwatch(std::uint64_t watch) = 0;
};

}  // namespace lugh::directory
