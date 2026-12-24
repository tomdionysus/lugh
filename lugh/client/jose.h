//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <boost/json.hpp>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "lugh/client/signing.h"
#include "lugh/core/secure_bytes.h"

// JOSE, as much as Lugh's tokens need and no more: a public key as a JWK (RFC 7517, 7518
// section 6.2, RFC 8037, RFC 9964), and a JWS in compact form (RFC 7515) signed with ML-DSA-65,
// ES256 or EdDSA.
// The signatures are Dannan's ports (lugh/client/signing.h); the framing is Lugh's, since
// token verification stays Lugh's (the maintainer, 2026-11-04). Nothing here accepts "none", an HMAC,
// RSA, a key carried in a header (jwk, jku, x5u), or a header Lugh does not understand.
namespace lugh::client {

// A key that verifies: its kid, algorithm and SubjectPublicKeyInfo (DER).
struct VerifyKey {
  std::string kid;
  SigningAlgorithm algorithm = SigningAlgorithm::es256;
  Bytes public_key;
};

// The public JWK of `key`: kty, crv, x (and y for P-256), or kty AKP and pub for ML-DSA-65, with
// kid, alg and use "sig". Nothing for a SubjectPublicKeyInfo that is not of the key's algorithm.
std::optional<boost::json::object> public_jwk(const VerifyKey& key);

// The key a public JWK names; nothing for anything but a P-256, Ed25519 or ML-DSA-65 public key,
// and for a JWK that holds a private part.
std::optional<VerifyKey> from_jwk(const boost::json::object& jwk);

// The SubjectPublicKeyInfo (DER) for a raw key: P-256's x and y (32 bytes each), Ed25519's x (32
// bytes, `y` empty), or ML-DSA-65's public key (1952 bytes, `y` empty). Nothing for a wrong length
// or a point not on its curve. From a JWK here, and from a COSE key in WebAuthn.
std::optional<Bytes> public_key_der(SigningAlgorithm algorithm, std::span<const unsigned char> x, std::span<const unsigned char> y);

// The longest JWS Lugh reads. An ML-DSA-65 signature is 4412 of its characters.
inline constexpr std::size_t kMostJwsBytes = 16 * 1024;

// `claims` signed by `key` under `kid`, with `typ` in the header ("at+jwt" for an access
// token, "JWT" for an ID token, "logout+jwt" for a logout token).
std::string jws_sign(const SigningKey& key, const std::string& kid, std::string_view typ, const boost::json::object& claims);

// `claims` signed by `key` under `header` as given, alg set to the key's when the header has none:
// for a header other than the kid and typ jws_sign() writes (a DPoP proof carries its public key).
std::string jws_sign_with(const SigningKey& key, boost::json::object header, const boost::json::object& claims);

// A compact JWS, taken apart and not yet verified.
struct Jws {
  boost::json::object header;
  boost::json::object claims;
  std::string kid;
  std::string typ;
  SigningAlgorithm algorithm = SigningAlgorithm::es256;
  // The first two parts as written, which the signature covers.
  std::string signing_input;
  Bytes signature;
};

// Nothing for anything that is not three base64url parts, a header and claims that are JSON
// objects, alg one of SigningAlgorithm's, a kid, and no header member but alg, kid and typ.
std::optional<Jws> jws_parse(std::string_view compact);

// Whether the JWS is signed by the key its kid names, of the algorithm its header names.
bool jws_verify(const Verifiers& verifiers, const Jws& jws, const std::vector<VerifyKey>& keys);

}  // namespace lugh::client
