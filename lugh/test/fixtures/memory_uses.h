//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <utility>

#include "dannan/contract/thread_safety.h"
#include "lugh/authn/uses.h"
#include "lugh/core/waits.h"

// What the cluster agrees was used, in memory. fail_next() and lose_next() stand for a quorum out of reach before an
// operation, and after it was carried out; race_next() for another node that takes the same use first.
class MemoryUses final : public lugh::authn::Uses {
 public:
  void step_take(std::string factor_id, std::uint64_t step, lugh::Deadline, lugh::Executor executor, lugh::Done<lugh::Outcome<>> done) override {
    using Answer = lugh::Outcome<>;
    dannan::contract::Lock lock(_mutex);
    ++_asked;
    if (std::exchange(_fail, false)) return lugh::answer_now(executor, std::move(done), _unavailable<lugh::Nothing>());
    if (std::exchange(_race, false)) _steps[factor_id] = step;
    const auto last = _steps.find(factor_id);
    if (last != _steps.end() && step <= last->second)
      return lugh::answer_now(executor, std::move(done), Answer::failure(lugh::Fault::refused, "that step was taken"));
    _steps[std::move(factor_id)] = step;
    if (std::exchange(_drop, false)) return;
    if (std::exchange(_lose, false)) return lugh::answer_now(executor, std::move(done), _unanswered<lugh::Nothing>());
    lugh::answer_now(executor, std::move(done), Answer::success());
  }

  void slot_take(std::string factor_id, std::size_t slot, lugh::Deadline, lugh::Executor executor, lugh::Done<lugh::Outcome<Slots>> done) override {
    using Answer = lugh::Outcome<Slots>;
    dannan::contract::Lock lock(_mutex);
    ++_asked;
    if (slot >= kMostSlots) return lugh::answer_now(executor, std::move(done), Answer::failure(lugh::Fault::invalid, "no such slot"));
    if (std::exchange(_fail, false)) return lugh::answer_now(executor, std::move(done), _unavailable<Slots>());
    auto& used = _slots[std::move(factor_id)];
    const auto bit = static_cast<Slots>(1u << slot);
    if (std::exchange(_race, false)) used = static_cast<Slots>(used | bit);
    if ((used & bit) != 0) return lugh::answer_now(executor, std::move(done), Answer::failure(lugh::Fault::refused, "that slot was taken"));
    used = static_cast<Slots>(used | bit);
    if (std::exchange(_lose, false)) return lugh::answer_now(executor, std::move(done), _unanswered<Slots>());
    lugh::answer_now(executor, std::move(done), Answer::success(used));
  }

  void slots_used(std::string factor_id, lugh::Deadline, lugh::Executor executor, lugh::Done<lugh::Outcome<Slots>> done) override {
    dannan::contract::Lock lock(_mutex);
    ++_asked;
    if (std::exchange(_fail, false)) return lugh::answer_now(executor, std::move(done), _unavailable<Slots>());
    const auto used = _slots.find(factor_id);
    lugh::answer_now(executor, std::move(done), lugh::Outcome<Slots>::success(used == _slots.end() ? Slots{0} : used->second));
  }

  void forget(std::string factor_id, lugh::Deadline, lugh::Executor executor, lugh::Done<lugh::Outcome<>> done) override {
    dannan::contract::Lock lock(_mutex);
    ++_asked;
    if (std::exchange(_fail, false)) return lugh::answer_now(executor, std::move(done), _unavailable<lugh::Nothing>());
    _steps.erase(factor_id);
    _slots.erase(factor_id);
    lugh::answer_now(executor, std::move(done), lugh::Outcome<>::success());
  }

  // The next operation answers that it waits for a majority, and does nothing.
  void fail_next() {
    dannan::contract::Lock lock(_mutex);
    _fail = true;
  }
  // The next take is made, and answers `timed_out`.
  void lose_next() {
    dannan::contract::Lock lock(_mutex);
    _lose = true;
  }
  // The next step taken is taken, and nothing ever answers.
  void drop_next() {
    dannan::contract::Lock lock(_mutex);
    _drop = true;
  }
  // The next take finds the same one made elsewhere a moment before.
  void race_next() {
    dannan::contract::Lock lock(_mutex);
    _race = true;
  }

  bool keeps(const std::string& factor_id) const {
    dannan::contract::Lock lock(_mutex);
    return _steps.count(factor_id) + _slots.count(factor_id) != 0;
  }
  std::size_t asked() const {
    dannan::contract::Lock lock(_mutex);
    return _asked;
  }

 private:
  template <typename T>
  static lugh::Outcome<T> _unavailable() {
    return lugh::waiting_for<T>(lugh::Waits::no_majority);
  }
  template <typename T>
  static lugh::Outcome<T> _unanswered() {
    return lugh::Outcome<T>::failure(lugh::Fault::timed_out, "no answer came");
  }

  mutable dannan::contract::Mutex _mutex;
  std::map<std::string, std::uint64_t> _steps DANNAN_GUARDED_BY(_mutex);
  std::map<std::string, Slots> _slots DANNAN_GUARDED_BY(_mutex);
  std::size_t _asked DANNAN_GUARDED_BY(_mutex) = 0;
  bool _fail DANNAN_GUARDED_BY(_mutex) = false;
  bool _lose DANNAN_GUARDED_BY(_mutex) = false;
  bool _drop DANNAN_GUARDED_BY(_mutex) = false;
  bool _race DANNAN_GUARDED_BY(_mutex) = false;
};
