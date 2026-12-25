//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>

#include "dagda/context.h"
#include "lugh/directory/entrance.h"
#include "lugh/directory/space.h"

namespace lugh::directory {

// The directory's space on Dagda: a register space, already open on this node. A key's values are its registers that are no
// tombstone, so a removal that did not see a write leaves the write standing. The directory writes no register that
// expires. Dagda says only in words why a read did not finish, so every such read is one fault, with those words. The
// caller's executor outlives the node, as Dagda asks.
//
// Whoever made it closes it before the node stops, for a request still in flight may call it after that, and keeps it until
// nothing runs that could.
class RegisterSpace final : public Space {
 public:
  // The space's name, the same on every node.
  static constexpr const char* kName = "lugh/scope";
  // What every node opens the space with: a change is safe once most of the cluster's agreed members hold it. The space does
  // not record that, so it is no setting.
  static dagda::heads::RegisterOptions options();
  // `page`: the most keys looked at for one page, above zero.
  explicit RegisterSpace(dagda::Context& dagda, dagda::heads::SpaceId space, std::size_t page = 256) : _dagda(dagda), _space(space), _page(page) {}

  // From here on nothing reaches Dagda: a call is answered `unavailable`, and unwatch() does nothing. Never called by a notice.
  void close();

  void newest(Deadline deadline, Executor executor, Done<Outcome<Head>> done) override;
  void caught_up(Deadline deadline, Executor executor, Done<Outcome<Head>> done) override;
  void list(Head at, std::optional<std::string> after, Deadline deadline, Executor executor, Done<Outcome<Page>> done) override;
  void changed(Head from, Head to, std::optional<std::string> after, Deadline deadline, Executor executor, Done<Outcome<Page>> done) override;
  void read(Head at, std::string key, Deadline deadline, Executor executor, Done<Outcome<Stored>> done) override;
  // Throws std::invalid_argument for a write past Dagda's bounds, and for a `seen` that no read here gave.
  void commit(std::vector<Write> writes, Deadline deadline, Executor executor, Done<Outcome<Committed>> done) override;
  // Throws std::runtime_error for a space that is not open on this node, or closed.
  std::uint64_t watch(Executor executor, std::function<void()> notice) override;
  void unwatch(std::uint64_t watch) override;

 private:
  dagda::Context& _dagda;
  const dagda::heads::SpaceId _space;
  const std::size_t _page;
  Entrance _entrance;
};

}  // namespace lugh::directory
