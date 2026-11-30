//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "lugh/core/secure_bytes.h"
#include "lugh/webauthn/cbor.h"

// A credential's public key as a COSE key (RFC 9052 section 7, RFC 9053), the two kinds Lugh
// accepts:
// - ES256: kty EC2 (2), alg -7, crv P-256 (1), x and y of 32 bytes each;
// - EdDSA: kty OKP (1), alg -8, crv Ed25519 (6), x of 32 bytes.
// Anything else is refused:
// - an RSA key (kty 3, RS256), whatever its size: RSA-2048 may be broken, and Lugh no longer
//   takes RSA passkeys (the maintainer, 2026-11-30; it took RS256 from 2048 bits before);
// - another algorithm, or no alg at all;
// - a curve that does not match its algorithm;
// - a private part (d);
// - a key_ops that does not allow verifying;
// - a coordinate of the wrong length;
// - a point that is not on its curve.
namespace lugh::webauthn {

struct PublicKey {
  // rs256 is a credential stored before RSA was refused: it is still read, listed and removable,
  // and never signs anyone in.
  enum class Kind : std::uint8_t { es256, eddsa, rs256 };
  Kind kind = Kind::es256;
  // ES256 and EdDSA: the SubjectPublicKeyInfo (DER), as Dannan's verify() takes it.
  Bytes der;
  // RS256, as stored: the modulus and public exponent, big-endian.
  std::string modulus;
  std::string exponent;

  // The COSE algorithm: -7, -8 or -257.
  std::int64_t algorithm() const;
};

inline constexpr std::int64_t kEs256 = -7;
inline constexpr std::int64_t kEdDsa = -8;
inline constexpr std::int64_t kRs256 = -257;

std::optional<PublicKey> public_key(const cbor::Value& cose);

}  // namespace lugh::webauthn
