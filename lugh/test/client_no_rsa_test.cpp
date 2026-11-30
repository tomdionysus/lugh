//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// RSA found in PEM certificates (the maintainer, 2026-11-30: RSA-2048 may have been broken, so Lugh
// serves and trusts no RSA). The peer-chain half is proven over real handshakes, in
// client_https_test.cpp and http_server_test.cpp.

#include <gtest/gtest.h>

#include "lugh/client/no_rsa.h"
#include "lugh/test/fixtures/test_certificate.h"

using lugh::client::rsa_in_peer_chain;
using lugh::client::rsa_in_pem;

TEST(NoRsa, AnEcCertificateHasNone) {
  const TestCertificate ec;
  EXPECT_FALSE(rsa_in_pem(ec.certificate_pem));
  EXPECT_FALSE(rsa_in_pem(ec.certificate_pem + TestCertificate().certificate_pem)) << "a chain of two";
}

TEST(NoRsa, AnRsaCertificateIsFoundAndNamed) {
  const auto rsa = TestCertificate::rsa();
  const auto found = rsa_in_pem(rsa.certificate_pem);
  ASSERT_TRUE(found);
  EXPECT_EQ(*found, "certificate 1 (CN=localhost)");
}

TEST(NoRsa, AnRsaCertificateAnywhereInABundleIsFound) {
  const TestCertificate ec;
  const auto rsa = TestCertificate::rsa();
  const auto found = rsa_in_pem(ec.certificate_pem + rsa.certificate_pem + ec.certificate_pem);
  ASSERT_TRUE(found);
  EXPECT_EQ(found->rfind("certificate 2 ", 0), 0u) << *found;
}

TEST(NoRsa, WhatIsNotACertificateFindsNothing) {
  EXPECT_FALSE(rsa_in_pem(""));
  EXPECT_FALSE(rsa_in_pem("not PEM at all"));
  // A key alone is not a certificate: the certificate it goes with is what is judged.
  EXPECT_FALSE(rsa_in_pem(TestCertificate::rsa().key_pem));
  EXPECT_FALSE(rsa_in_peer_chain(nullptr)) << "no TLS session";
}
