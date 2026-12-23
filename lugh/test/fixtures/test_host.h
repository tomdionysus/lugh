//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include "dannan/contract/time_source.h"
#include "dannan/listen/certificates.h"
#include "dannan/storage/file_system.h"
#include "dannan/test/fixtures/tls_tuning.h"
#include "lugh/test/fixtures/map_environment.h"

// What the node's root hands a listener, a client or an adapter, for a test that stands one up for
// real: the steady clock, the system's wall clock, the POSIX disk and an environment with nothing
// set. It outlives everything built from it.
struct TestHost {
  const dannan::contract::SteadyTimeSource time;
  const dannan::contract::SystemWallClock wall;
  dannan::storage::PosixFileSystem disk;
  const MapEnvironment environment;

  // The Suite's TLS lists, and after them what the tests' ECDSA certificates need, each under a test
  // Relaxation that allows it (Dannan's fixture). What the root gives when nothing is refused.
  static dannan::listen::TlsTuning tls() { return dannan::test::classical_tuning(); }
};
