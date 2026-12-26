//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <boost/asio/thread_pool.hpp>
#include <future>
#include <memory>
#include <string>
#include <utility>

#include "lugh/directory/follower.h"
#include "lugh/directory/shared_records.h"
#include "lugh/test/fixtures/memory_space.h"
#include "lugh/test/fixtures/run.h"

// The directory's space in memory and a follower of it, loaded: what a Directory is made with. The follower has a thread of its
// own, stopped before the space goes, so nothing asked of the space outlives it. Its own deadlines never pass: a caller's do.
// Begun, with nobody in it, unless told otherwise.
class FollowedSpace {
 public:
  enum class Begun { yes, no };

  explicit FollowedSpace(std::shared_ptr<dannan::status::LogSink> log, Begun begun = Begun::yes) {
    if (begun == Begun::yes)
      space.commit({{std::string(lugh::directory::kGenesisKey), {lugh::directory::encode_genesis(1)}}});
    else
      space.commit({});
    follower = std::make_shared<lugh::directory::Follower>(std::move(log), space, _pool.get_executor(), [](auto, auto) {});
    follower->start();
    followed();
  }
  ~FollowedSpace() {
    follower->stop();
    _pool.stop();
    _pool.join();
  }
  FollowedSpace(const FollowedSpace&) = delete;
  FollowedSpace& operator=(const FollowedSpace&) = delete;

  // Returns once the follower has met every commit made so far, with what it says then.
  lugh::Outcome<lugh::directory::Follower::View> followed() {
    auto met = std::make_shared<std::promise<lugh::Outcome<lugh::directory::Follower::View>>>();
    auto answer = met->get_future();
    follower->covered(kTestDeadline, _pool.get_executor(), [met](auto view) { met->set_value(std::move(view)); });
    return answer.get();
  }

  // Another node's change to a record already here, met by the follower: `edit` is given the record and a stamp later than all in it.
  template <typename Edit>
  void edit_user(const std::string& id, Edit edit) {
    const auto key = lugh::directory::user_key(id);
    _edit(key, lugh::directory::read_user(space.everything().at(key)).value(), edit);
  }
  template <typename Edit>
  void edit_group(const std::string& id, Edit edit) {
    const auto key = lugh::directory::group_key(id);
    _edit(key, lugh::directory::read_group(space.everything().at(key)).value(), edit);
  }

  // A record no node can read, at `key`, so that every read of the directory fails until mend() takes it away.
  void spoil(const std::string& key = kSpoiled) {
    space.commit({{key, {lugh::SecureBuffer{'?'}}}});
    followed();
  }
  void mend(const std::string& key = kSpoiled) {
    space.commit({{key, {}}});
    followed();
  }
  static inline const std::string kSpoiled = lugh::directory::user_key("spoiled");
  // The next commit but `others` fails, with nothing written.
  void fail_commit_after(std::size_t others) {
    if (others == 0) {
      space.before_commit = [this] { space.fail_next_commit = lugh::Fault::failed; };
    } else {
      space.before_commit = [this, others] { fail_commit_after(others - 1); };
    }
  }

  MemorySpace space;

 private:
  template <typename Record, typename Edit>
  void _edit(const std::string& key, Record record, Edit edit) {
    edit(record, record.next_stamp(0));
    space.commit({{key, {encode(record)}}});
    followed();
  }

  boost::asio::thread_pool _pool{1};

 public:
  std::shared_ptr<lugh::directory::Follower> follower;
};
