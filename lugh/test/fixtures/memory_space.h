//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <algorithm>
#include <boost/asio/post.hpp>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "lugh/directory/space.h"

// The directory's space in memory, for tests on one thread: every head it was ever at, with what was asked of it. Answers
// can be held back, so that a test decides what happens while one is under way.
class MemorySpace final : public lugh::directory::Space {
 public:
  using Values = std::vector<lugh::SecureBuffer>;
  using Head = lugh::directory::Head;
  using Page = lugh::directory::Page;
  template <typename T>
  using Outcome = lugh::Outcome<T>;

  // One commit; an empty list removes the key. Every watch is told.
  void commit(const std::map<std::string, Values>& changes) {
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
  // Every head but the newest is held no longer.
  void forget_old_heads() { _heads.erase(_heads.begin(), std::prev(_heads.end())); }

  void newest(lugh::Deadline, lugh::Executor executor, lugh::Done<Outcome<Head>> done) override {
    ++asked_newest;
    auto answer = _heads.empty() ? Outcome<Head>::failure(lugh::Fault::unavailable, "no head yet") : Outcome<Head>::success(head_of(_generation));
    _answer(executor, std::move(done), std::move(answer));
  }
  void list(Head at, std::optional<std::string> after, lugh::Deadline, lugh::Executor executor, lugh::Done<Outcome<Page>> done) override {
    listed.push_back(at.generation);
    const auto held = _heads.find(at.generation);
    if (held == _heads.end()) return _answer(executor, std::move(done), Outcome<Page>::failure(lugh::Fault::failed, "head not held"));
    _answer(executor, std::move(done), Outcome<Page>::success(_page(held->second, after)));
  }
  void changed(Head from, Head to, std::optional<std::string> after, lugh::Deadline, lugh::Executor executor, lugh::Done<Outcome<Page>> done) override {
    compared.emplace_back(from.generation, to.generation);
    const auto before = _heads.find(from.generation);
    const auto now = _heads.find(to.generation);
    if (const auto fault = std::exchange(fail_next_changed, std::nullopt))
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
    const auto held = _heads.find(at.generation);
    if (held == _heads.end()) return _answer(executor, std::move(done), Outcome<Stored>::failure(lugh::Fault::failed, "head not held"));
    const auto found = held->second.find(key);
    _answer(executor, std::move(done), Outcome<Stored>::success({found == held->second.end() ? Values{} : found->second, _seen(at.generation, key)}));
  }
  void commit(std::vector<lugh::directory::Write> writes, lugh::Deadline, lugh::Executor executor,
              lugh::Done<Outcome<lugh::directory::Committed>> done) override {
    using lugh::directory::Committed;
    if (const auto first = std::exchange(before_commit, nullptr)) first();
    if (const auto fault = std::exchange(fail_next_commit, std::nullopt))
      return _answer(executor, std::move(done), Outcome<Committed>::failure(*fault, "the commit failed as the test asked"));
    const auto now = _newest();
    std::map<std::string, Values> changes;
    for (auto& write : writes) {
      const bool as_seen = write.seen.empty() ? !now.contains(write.key) : write.seen == _seen(_generation, write.key);
      if (!as_seen) return _answer(executor, std::move(done), Outcome<Committed>::failure(lugh::Fault::conflict, "a key has moved"));
      changes[write.key] = write.value ? Values{std::move(*write.value)} : Values{};
    }
    commit(changes);
    _answer(executor, std::move(done), Outcome<Committed>::success({safe}));
  }
  std::uint64_t watch(lugh::Executor executor, std::function<void()> notice) override {
    _watchers[++_next_watch] = {std::move(executor), std::move(notice)};
    return _next_watch;
  }
  void unwatch(std::uint64_t watch) override { _watchers.erase(watch); }

  // Answers held back until release(), in the order they were asked for. Each is what stood when it was asked.
  void release() {
    for (auto& answer : std::exchange(_held, {})) answer();
  }
  std::size_t held() const { return _held.size(); }
  std::size_t watchers() const { return _watchers.size(); }

  bool holding = false;
  bool telling = true;
  // The next question of any kind is answered with this instead.
  std::optional<lugh::Fault> fail_next;
  // The next comparison of two heads is.
  std::optional<lugh::Fault> fail_next_changed;
  // The next commit asked for through the port is, with nothing written.
  std::optional<lugh::Fault> fail_next_commit;
  // Run once, just before the next commit asked for through the port is judged: another node's write between a read and it.
  std::function<void()> before_commit;
  // What a commit that is made says of itself.
  bool safe = true;
  std::size_t page = 100;
  std::size_t asked_newest = 0;
  std::vector<std::uint64_t> listed;
  std::vector<std::pair<std::uint64_t, std::uint64_t>> compared;

 private:
  static Head head_of(std::uint64_t generation) { return Head{generation, "head-" + std::to_string(generation)}; }

  std::map<std::string, Values> _newest() const { return _heads.empty() ? std::map<std::string, Values>{} : _heads.rbegin()->second; }
  // A name for each value the key held at `generation`, and one for a removal.
  std::vector<std::string> _seen(std::uint64_t generation, const std::string& key) const {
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
  void _answer(lugh::Executor executor, lugh::Done<Outcome<T>> done, Outcome<T> answer) {
    if (const auto fault = std::exchange(fail_next, std::nullopt)) answer = Outcome<T>::failure(*fault, "the space failed as the test asked");
    auto post = [executor = std::move(executor), done = std::move(done), answer = std::move(answer)] {
      boost::asio::post(executor, [done, answer] { done(answer); });
    };
    if (holding)
      _held.push_back(std::move(post));
    else
      post();
  }

  std::map<std::uint64_t, std::map<std::string, Values>> _heads;
  // For each key, the generations that wrote it and how many values each left.
  std::map<std::string, std::map<std::uint64_t, std::size_t>> _written;
  std::uint64_t _generation = 0;
  std::map<std::uint64_t, std::pair<lugh::Executor, std::function<void()>>> _watchers;
  std::uint64_t _next_watch = 0;
  std::deque<std::function<void()>> _held;
};
