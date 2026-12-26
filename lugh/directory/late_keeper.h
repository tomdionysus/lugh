//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "dannan/contract/thread_safety.h"
#include "dannan/status/log.h"
#include "lugh/audit/audit_log.h"
#include "lugh/directory/late_data.h"

namespace lugh::directory {

// Answers the late data of the directory's space: keeps every key as it was written, so that the records' own merge decides, but
// for a membership that may have been taken away, which is left out and audited (TODO/2026-12-26-cluster-model.md, "Late data").
// A batch it has no rule for is logged once and left for the operator.
//
// Run by Passes (core/passes.h), one pass at a time. Made with std::make_shared; `late` outlives it.
class LateKeeper : public std::enable_shared_from_this<LateKeeper> {
 public:
  // `space` is the name of the directory's space.
  LateKeeper(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<audit::AuditLog> audit, LateData& late, std::string space);

  // One pass over the batches. Answers how many of the directory's own are left for the next: a batch is taken only once all of it
  // is dealt with. The deadline is each step's, since a batch can be of any size.
  void settle(Deadline deadline, Executor executor, Done<Outcome<std::size_t>> done);

 private:
  struct Work {
    std::uint64_t token = 0;
    Deadline deadline;
    Executor executor;
    std::function<void(bool taken)> then;
    // The keys of the memberships left out.
    std::vector<std::string> left_out;
  };
  using WorkPtr = std::shared_ptr<Work>;

  bool _is_ours(const LateData::Batch& batch);
  void _keep_from(WorkPtr work, std::string after);
  void _audit_left_out(WorkPtr work);
  void _take(WorkPtr work);
  void _leave(const WorkPtr& work, const std::string& why);

  dannan::status::ScopedLogger _logger;
  std::shared_ptr<audit::AuditLog> _audit;
  LateData& _late;
  const std::string _space;

  dannan::contract::Mutex _mutex;
  // The batches left for the operator that the log has named.
  std::set<std::uint64_t> _named DANNAN_GUARDED_BY(_mutex);
};

}  // namespace lugh::directory
