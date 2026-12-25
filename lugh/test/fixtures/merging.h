//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <optional>
#include <vector>

namespace lugh::test {

// Every order of `siblings`, folded one at a time, gives one record: what the nodes that merge them each write.
template <typename Record>
Record merged_in_every_order(const std::vector<Record>& siblings) {
  std::vector<std::size_t> order(siblings.size());
  for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
  std::optional<Record> first;
  do {
    Record folded = siblings[order[0]];
    for (std::size_t i = 1; i < order.size(); ++i) folded = merge(folded, siblings[order[i]]);
    if (!first) first = folded;
    EXPECT_EQ(encode(folded), encode(*first));
  } while (std::next_permutation(order.begin(), order.end()));
  EXPECT_EQ(encode(merge(*first, *first)), encode(*first)) << "merging again changes nothing";
  for (const auto& sibling : siblings) EXPECT_EQ(encode(merge(*first, sibling)), encode(*first)) << "what is already in it changes nothing";
  return *first;
}

}  // namespace lugh::test
