//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <algorithm>
#include <atomic>
#include <boost/asio/post.hpp>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "dannan/contract/thread_safety.h"
#include "lugh/directory/space.h"

// The directory's space in memory: every head it was ever at, with what was asked of it. Answers can be held back, so that a
// test decides what happens while one is under way. Safe from any number of threads, apart from what it was asked (`listed`,
// `compared`), which a test reads once nothing is under way.
class MemorySpace final : public lugh::directory::Space {
 public:
  using Values = std::vector<lugh::SecureBuffer>;
  using Head = lugh::directory::Head;
  using Page = lugh::directory::Page;
  template <typename T>
  using Outcome = lugh::Outcome<T>;

  // One commit; an empty list removes the key. Every watch is told.
  void commit(const std::map<std::string, Values>& changes) {
    dannan::contract::Lock lock(_mutex);
    _commit(changes);
  }
  // Every head but the newest is held no longer.
  void forget_old_heads() {
    dannan::contract::Lock lock(_mutex);
    _heads.erase(_heads.begin(), std::prev(_heads.end()));
  }
  // What the newest head holds.
  std::map<std::string, Values> everything() const {
    dannan::contract::Lock lock(_mutex);
    return _newest();
  }

  void newest(lugh::Deadline, lugh::Executor executor, lugh::Done<Outcome<Head>> done) override {
    dannan::contract::Lock lock(_mutex);
    ++asked_newest;
    auto answer = _heads.empty() ? Outcome<Head>::failure(lugh::Fault::unavailable, "no head yet") : Outcome<Head>::success(head_of(_generation));
    _answer(executor, std::move(done), std::move(answer));
  }
  void caught_up(lugh::Deadline, lugh::Executor executor, lugh::Done<Outcome<Head>> done) override {
    // Not under the lock: it writes to this space.
    if (const auto first = std::exchange(before_caught_up, nullptr)) first();
    dannan::contract::Lock lock(_mutex);
    ++asked_caught_up;
    if (!majority) return _answer(executor, std::move(done), Outcome<Head>::failure(lugh::Fault::unavailable, "too few nodes heard"));
    _answer(executor, std::move(done),
            _heads.empty() ? Outcome<Head>::failure(lugh::Fault::unavailable, "no head yet") : Outcome<Head>::success(head_of(_generation)));
  }
  void list(Head at, std::optional<std::string> after, lugh::Deadline, lugh::Executor executor, lugh::Done<Outcome<Page>> done) override {
    dannan::contract::Lock lock(_mutex);
    listed.push_back(at.generation);
    const auto held = _heads.find(at.generation);
    if (held == _heads.end()) return _answer(executor, std::move(done), Outcome<Page>::failure(lugh::Fault::failed, "head not held"));
    _answer(executor, std::move(done), Outcome<Page>::success(_page(held->second, after)));
  }
  void changed(Head from, Head to, std::optional<std::string> after, lugh::Deadline, lugh::Executor executor, lugh::Done<Outcome<Page>> done) override {
    dannan::contract::Lock lock(_mutex);
    compared.emplace_back(from.generation, to.generation);
    const auto before = _heads.find(from.generation);
    const auto now = _heads.find(to.generation);
    if (const auto fault = fail_next_changed.exchange(std::nullopt))
      return _answer(executor, std::move(done), Outcome<Page>::failure(*fault, "the comparison failed as the test asked"));
    if (before == _heads.end() || now == _heads.end()) return _answer(executor, std::move(done), Outcome<Page>::failure(lugh::Fault::failed, "head not held"));
    std::map<std::string, Values> differing;
    for (const auto& [key, _] : before->second)
      if (!now->second.contains(key)) differing[key] = {};
    for (const auto& [key, values] : now->second) {
      const auto old = before->second.find(key);
      if (old == before->second.end() || old->second != values) differing[key] = values;
    }
    _answer(executor, std::move(done), Outcome<Page>::success(_page(differing, after)));
  }
  void read(Head at, std::string key, lugh::Deadline, lugh::Executor executor, lugh::Done<Outcome<lugh::directory::Stored>> done) override {
    using lugh::directory::Stored;
    dannan::contract::Lock lock(_mutex);
    const auto held = _heads.find(at.generation);
    if (held == _heads.end()) return _answer(executor, std::move(done), Outcome<Stored>::failure(lugh::Fault::failed, "head not held"));
    const auto found = held->second.find(key);
    _answer(executor, std::move(done), Outcome<Stored>::success({found == held->second.end() ? Values{} : found->second, _seen(at.generation, key)}));
  }
  void commit(std::vector<lugh::directory::Write> writes, lugh::Deadline, lugh::Executor executor,
              lugh::Done<Outcome<lugh::directory::Committed>> done) override {
    using lugh::directory::Committed;
    // Not under the lock: it writes to this space.
    if (const auto first = std::exchange(before_commit, nullptr)) first();
    dannan::contract::Lock lock(_mutex);
    if (const auto fault = fail_next_commit.exchange(std::nullopt))
      return _answer(executor, std::move(done), Outcome<Committed>::failure(*fault, "the commit failed as the test asked"));
    const auto now = _newest();
    std::map<std::string, Values> changes;
    for (auto& write : writes) {
      const bool as_seen = write.seen.empty() ? !now.contains(write.key) : write.seen == _seen(_generation, write.key);
      if (!as_seen) return _answer(executor, std::move(done), Outcome<Committed>::failure(lugh::Fault::conflict, "a key has moved"));
      changes[write.key] = write.value ? Values{std::move(*write.value)} : Values{};
    }
    _commit(changes);
    _answer(executor, std::move(done), Outcome<Committed>::success({safe && majority}));
  }
  std::uint64_t watch(lugh::Executor executor, std::function<void()> notice) override {
    dannan::contract::Lock lock(_mutex);
    _watchers[++_next_watch] = {std::move(executor), std::move(notice)};
    return _next_watch;
  }
  void unwatch(std::uint64_t watch) override {
    dannan::contract::Lock lock(_mutex);
    _watchers.erase(watch);
  }

  // Answers held back until release(), in the order they were asked for. Each is what stood when it was asked.
  void release() {
    std::deque<std::function<void()>> held;
    {
      dannan::contract::Lock lock(_mutex);
      held = std::exchange(_held, {});
    }
    for (auto& answer : held) answer();
  }
  std::size_t held() const {
    dannan::contract::Lock lock(_mutex);
    return _held.size();
  }
  std::size_t watchers() const {
    dannan::contract::Lock lock(_mutex);
    return _watchers.size();
  }

  std::atomic<bool> holding = false;
  std::atomic<bool> telling = true;
  // The next question of any kind is answered with this instead.
  std::atomic<std::optional<lugh::Fault>> fail_next;
  // The next comparison of two heads is.
  std::atomic<std::optional<lugh::Fault>> fail_next_changed;
  // The next commit asked for through the port is, with nothing written.
  std::atomic<std::optional<lugh::Fault>> fail_next_commit;
  // Run once, just before the next commit asked for through the port is judged: another node's write between a read and it.
  // Set while no change is under way.
  std::function<void()> before_commit;
  // The same for the next question whether this node is caught up: what another node wrote, arriving with the answer.
  std::function<void()> before_caught_up;
  // Whether enough other nodes are heard for this one to be caught up, and for a commit to be held by most of them.
  std::atomic<bool> majority = true;
  std::atomic<std::size_t> asked_caught_up = 0;
  // Whether a commit made while they are heard is seen to be held by most of them.
  std::atomic<bool> safe = true;
  std::atomic<std::size_t> page = 100;
  std::atomic<std::size_t> asked_newest = 0;
  std::vector<std::uint64_t> listed;
  std::vector<std::pair<std::uint64_t, std::uint64_t>> compared;

 private:
  static Head head_of(std::uint64_t generation) { return Head{generation, "head-" + std::to_string(generation)}; }

  void _commit(const std::map<std::string, Values>& changes) DANNAN_REQUIRES(_mutex) {
    auto next = _newest();
    ++_generation;
    for (const auto& [key, values] : changes) {
      if (values.empty())
        next.erase(key);
      else
        next[key] = values;
      _written[key][_generation] = values.size();
    }
    _heads[_generation] = std::move(next);
    if (!telling) return;
    for (const auto& [_, watcher] : _watchers) boost::asio::post(watcher.first, watcher.second);
  }
  std::map<std::string, Values> _newest() const DANNAN_REQUIRES(_mutex) { return _heads.empty() ? std::map<std::string, Values>{} : _heads.rbegin()->second; }
  // A name for each value the key held at `generation`, and one for a removal.
  std::vector<std::string> _seen(std::uint64_t generation, const std::string& key) const DANNAN_REQUIRES(_mutex) {
    const auto written = _written.find(key);
    if (written == _written.end()) return {};
    const auto after = written->second.upper_bound(generation);
    if (after == written->second.begin()) return {};
    const auto& [at, values] = *std::prev(after);
    std::vector<std::string> out;
    for (std::size_t i = 0; i < std::max<std::size_t>(values, 1); ++i) out.push_back(std::to_string(at) + "." + std::to_string(i));
    return out;
  }

  Page _page(const std::map<std::string, Values>& from, const std::optional<std::string>& after) const {
    Page page_now;
    for (auto at = after ? from.upper_bound(*after) : from.begin(); at != from.end(); ++at) {
      if (page_now.entries.size() == page) {
        page_now.next = page_now.entries.back().key;
        break;
      }
      page_now.entries.push_back({at->first, at->second});
    }
    return page_now;
  }

  template <typename T>
  void _answer(lugh::Executor executor, lugh::Done<Outcome<T>> done, Outcome<T> answer) DANNAN_REQUIRES(_mutex) {
    if (const auto fault = fail_next.exchange(std::nullopt)) answer = Outcome<T>::failure(*fault, "the space failed as the test asked");
    auto post = [executor = std::move(executor), done = std::move(done), answer = std::move(answer)] {
      boost::asio::post(executor, [done, answer] { done(answer); });
    };
    if (holding)
      _held.push_back(std::move(post));
    else
      post();
  }

  mutable dannan::contract::Mutex _mutex;
  std::map<std::uint64_t, std::map<std::string, Values>> _heads DANNAN_GUARDED_BY(_mutex);
  // For each key, the generations that wrote it and how many values each left.
  std::map<std::string, std::map<std::uint64_t, std::size_t>> _written DANNAN_GUARDED_BY(_mutex);
  std::uint64_t _generation DANNAN_GUARDED_BY(_mutex) = 0;
  std::map<std::uint64_t, std::pair<lugh::Executor, std::function<void()>>> _watchers DANNAN_GUARDED_BY(_mutex);
  std::uint64_t _next_watch DANNAN_GUARDED_BY(_mutex) = 0;
  std::deque<std::function<void()>> _held DANNAN_GUARDED_BY(_mutex);
};
