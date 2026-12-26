//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <algorithm>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "dannan/contract/thread_safety.h"
#include "lugh/directory/late_data.h"

// Late data in memory, answered as the store's contract has it: a removal the cluster saw stands, and what lies below the frontier
// is merged only when that is asked for. What was kept is in `kept`.
class MemoryLate final : public lugh::directory::LateData {
 public:
  struct Brought {
    Standing standing = Standing::unseen;
    bool removal = false;
  };

  std::uint64_t bring(Why why, std::string space, std::map<std::string, Brought> keys) {
    dannan::contract::Lock lock(_mutex);
    const auto token = ++_last;
    _batches[token] = {Batch{token, why, std::move(space)}, std::move(keys)};
    return token;
  }

  std::vector<Batch> pending() const override {
    dannan::contract::Lock lock(_mutex);
    std::vector<Batch> out;
    for (const auto& [token, held] : _batches) out.push_back(held.batch);
    return out;
  }

  void keys(std::uint64_t token, std::string after, std::size_t most, lugh::Deadline, lugh::Executor executor, lugh::Done<lugh::Outcome<Page>> done) override {
    dannan::contract::Lock lock(_mutex);
    if (_fails("keys")) return lugh::answer_now(executor, std::move(done), lugh::Outcome<Page>::failure(lugh::Fault::unavailable, "no disk"));
    const auto& all = _batches.at(token).keys;
    Page page;
    for (auto at = all.upper_bound(after); at != all.end(); ++at) {
      if (page.keys.size() == most) {
        page.next = page.keys.back().key;
        break;
      }
      page.keys.push_back({at->first, at->second.removal});
    }
    lugh::answer_now(executor, std::move(done), lugh::Outcome<Page>::success(std::move(page)));
  }

  void keep(std::uint64_t token, std::string key, bool below_frontier_too, lugh::Deadline, lugh::Executor executor,
            lugh::Done<lugh::Outcome<Kept>> done) override {
    dannan::contract::Lock lock(_mutex);
    if (_fails(key)) return lugh::answer_now(executor, std::move(done), lugh::Outcome<Kept>::failure(lugh::Fault::unavailable, "no disk"));
    const auto& brought = _batches.at(token).keys.at(key);
    const bool merged = brought.standing == Standing::unseen || (brought.standing == Standing::below_frontier && below_frontier_too);
    if (merged) _kept.insert_or_assign(key, brought.removal);
    lugh::answer_now(executor, std::move(done), lugh::Outcome<Kept>::success({merged, brought.standing}));
  }

  void taken(std::uint64_t token, lugh::Deadline, lugh::Executor executor, lugh::Done<lugh::Outcome<>> done) override {
    dannan::contract::Lock lock(_mutex);
    if (_fails("taken")) return lugh::answer_now(executor, std::move(done), lugh::Outcome<>::failure(lugh::Fault::unavailable, "no disk"));
    _batches.erase(token);
    lugh::answer_now(executor, std::move(done), lugh::Outcome<>::success({}));
  }

  // The next step on `what` fails: a key as it is kept, or `keys` or `taken`.
  void fail_next(std::string what) {
    dannan::contract::Lock lock(_mutex);
    _fail = std::move(what);
  }

  // The keys merged, each with whether it was a removal.
  std::map<std::string, bool> kept() const {
    dannan::contract::Lock lock(_mutex);
    return _kept;
  }

 private:
  struct Held {
    Batch batch;
    std::map<std::string, Brought> keys;
  };

  bool _fails(const std::string& what) DANNAN_REQUIRES(_mutex) {
    if (_fail != what) return false;
    _fail.reset();
    return true;
  }

  mutable dannan::contract::Mutex _mutex;
  std::map<std::uint64_t, Held> _batches DANNAN_GUARDED_BY(_mutex);
  std::map<std::string, bool> _kept DANNAN_GUARDED_BY(_mutex);
  std::optional<std::string> _fail DANNAN_GUARDED_BY(_mutex);
  std::uint64_t _last DANNAN_GUARDED_BY(_mutex) = 0;
};
