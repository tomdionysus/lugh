//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"
#include "lugh/authn/factors.h"
#include "lugh/client/signing.h"
#include "lugh/crypto/ports.h"

// What the root gives whatever hashes a password, makes a MAC, or signs or checks a token, on the
// real adapters: they keep no state, so every test shares the one set.
inline const lugh::crypto::PasswordPorts& password_ports() {
  static dannan::crypto::openssl::SystemEntropy entropy;
  static const dannan::crypto::openssl::Argon2id argon2id(entropy);
  static const lugh::crypto::PasswordPorts ports{entropy, argon2id};
  return ports;
}

inline const dannan::crypto::Mac& hmac_sha256() {
  static const dannan::crypto::openssl::EvpHmac mac(dannan::crypto::algorithm::sha256);
  return mac;
}

inline const dannan::crypto::Mac& hmac_sha1() {
  static const dannan::crypto::openssl::EvpHmac mac(dannan::crypto::algorithm::sha1);
  return mac;
}

// TOTP as an operator has it: admitted, unless they refuse it.
inline lugh::authn::TotpCrypto totp_crypto(bool refuse = false) {
  return {hmac_sha1(), dannan::crypto::Relaxation{"totp.sha1", "a TOTP code, which authenticator apps make with HMAC-SHA1", refuse}};
}

inline const lugh::client::Signers& signers() {
  static const dannan::crypto::openssl::EvpSigner es256(dannan::crypto::algorithm::es256, password_ports().entropy);
  static const dannan::crypto::openssl::EvpSigner ed25519(dannan::crypto::algorithm::ed25519, password_ports().entropy);
  static const dannan::crypto::openssl::EvpSigner ml_dsa_65(dannan::crypto::algorithm::ml_dsa_65, password_ports().entropy);
  static const lugh::client::Signers all{es256, ed25519, ml_dsa_65};
  return all;
}

inline const lugh::client::Verifiers& verifiers() {
  static const dannan::crypto::openssl::EvpVerifier es256(dannan::crypto::algorithm::es256);
  static const dannan::crypto::openssl::EvpVerifier ed25519(dannan::crypto::algorithm::ed25519);
  static const dannan::crypto::openssl::EvpVerifier ml_dsa_65(dannan::crypto::algorithm::ml_dsa_65);
  static const lugh::client::Verifiers all{es256, ed25519, ml_dsa_65};
  return all;
}
