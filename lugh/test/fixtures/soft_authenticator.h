//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <array>
#include <boost/json.hpp>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "dannan/identity/crypto.h"
#include "lugh/client/signing.h"
#include "lugh/core/encoding.h"
#include "lugh/test/fixtures/password_ports.h"

// A software authenticator, written from WebAuthn Level 3 (sections 6.1, 6.5, 8.7) and RFC 8949
// and 9052 independently of lugh/webauthn, for the ceremony tests and the process tests: a key
// of its own (ES256 or EdDSA), a credential id, a sign count, and the bytes a browser would
// hand Lugh. Each part can be bent, so every check Lugh makes can be shown refusing.
namespace soft_authenticator {

using Bytes = std::vector<std::uint8_t>;

// Enough CBOR writing for an attestation object and a COSE key.
inline void head(Bytes& out, std::uint8_t major, std::uint64_t n) {
  const auto initial = static_cast<std::uint8_t>(major << 5);
  if (n < 24) {
    out.push_back(static_cast<std::uint8_t>(initial | n));
  } else if (n <= 0xff) {
    out.push_back(initial | 24);
    out.push_back(static_cast<std::uint8_t>(n));
  } else {
    out.push_back(initial | 25);
    out.push_back(static_cast<std::uint8_t>(n >> 8));
    out.push_back(static_cast<std::uint8_t>(n & 0xff));
  }
}
inline void integer(Bytes& out, std::int64_t n) { n >= 0 ? head(out, 0, static_cast<std::uint64_t>(n)) : head(out, 1, static_cast<std::uint64_t>(-1 - n)); }
inline void bytes(Bytes& out, const Bytes& value) {
  head(out, 2, value.size());
  out.insert(out.end(), value.begin(), value.end());
}
inline void text(Bytes& out, std::string_view value) {
  head(out, 3, value.size());
  out.insert(out.end(), value.begin(), value.end());
}

// What a browser returns from create() and get().
struct Created {
  Bytes client_data_json;
  Bytes attestation_object;
};
struct Signed {
  Bytes client_data_json;
  Bytes authenticator_data;
  Bytes signature;
};

class Authenticator {
 public:
  explicit Authenticator(lugh::client::SigningAlgorithm algorithm = lugh::client::SigningAlgorithm::es256)
      : _key(lugh::client::SigningKey::generate(signers().of(algorithm))), _credential_id(dannan::identity::random_bytes(16)) {}

  // An RS256 authenticator (Windows Hello's kind): a 2048-bit RSA key of OpenSSL's, since
  // Dannan signs nothing with RSA.
  static Authenticator rs256() {
    Authenticator out;
    out._key.reset();
    out._rsa.reset(EVP_RSA_gen(2048), EVP_PKEY_free);
    return out;
  }

  // What the ceremony carries; each defaults to what a well-behaved authenticator sends.
  std::string rp_id = "localhost";
  std::string origin = "https://localhost";
  std::string type_override;
  bool user_present = true;
  bool user_verified = true;
  bool backup_eligible = false;
  bool backed_up = false;
  bool cross_origin = false;
  std::uint32_t sign_count = 0;
  // Added to sign_count before each assertion; 0 for an authenticator that keeps none.
  std::uint32_t count_step = 1;
  std::array<std::uint8_t, 16> aaguid{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10};

  const Bytes& credential_id() const { return _credential_id; }
  const lugh::client::SigningKey& key() const { return *_key; }
  // An RS256 authenticator's modulus and public exponent, big-endian: a credential stored before
  // Lugh refused RSA.
  std::string rsa_modulus() const { return string_of(rsa_part(OSSL_PKEY_PARAM_RSA_N)); }
  std::string rsa_exponent() const { return string_of(rsa_part(OSSL_PKEY_PARAM_RSA_E)); }

  Created create(const std::string& challenge) const {
    Created out;
    out.client_data_json = client_data(type_override.empty() ? "webauthn.create" : type_override, challenge);
    auto data = authenticator_data(sign_count, true);
    // attestationObject: {"fmt": "none", "attStmt": {}, "authData": ...}, keys in CTAP2 order.
    head(out.attestation_object, 5, 3);
    text(out.attestation_object, "fmt");
    text(out.attestation_object, "none");
    text(out.attestation_object, "attStmt");
    head(out.attestation_object, 5, 0);
    text(out.attestation_object, "authData");
    bytes(out.attestation_object, data);
    return out;
  }

  Signed get(const std::string& challenge) {
    Signed out;
    sign_count += count_step;
    out.client_data_json = client_data(type_override.empty() ? "webauthn.get" : type_override, challenge);
    out.authenticator_data = authenticator_data(sign_count, false);
    const auto hash = dannan::identity::sha256(out.client_data_json);
    Bytes message = out.authenticator_data;
    message.insert(message.end(), hash.bytes.begin(), hash.bytes.end());
    if (_rsa) {
      out.signature = rsa_sign(message);
      return out;
    }
    const auto raw = _key->sign(message);
    out.signature = _key->algorithm() == lugh::client::SigningAlgorithm::es256 ? der_signature(raw) : Bytes(raw.begin(), raw.end());
    return out;
  }

  // The COSE key (RFC 9052 section 7, RFC 8230) of this authenticator's public key.
  Bytes cose_key() const {
    Bytes out;
    if (_rsa) {
      head(out, 5, 4);
      integer(out, 1);
      integer(out, 3);
      integer(out, 3);
      integer(out, -257);
      integer(out, -1);
      bytes(out, rsa_part(OSSL_PKEY_PARAM_RSA_N));
      integer(out, -2);
      bytes(out, rsa_part(OSSL_PKEY_PARAM_RSA_E));
      return out;
    }
    const auto der = _key->public_key();
    if (_key->algorithm() == lugh::client::SigningAlgorithm::es256) {
      head(out, 5, 5);
      integer(out, 1);
      integer(out, 2);
      integer(out, 3);
      integer(out, -7);
      integer(out, -1);
      integer(out, 1);
      integer(out, -2);
      bytes(out, Bytes(der.end() - 64, der.end() - 32));
      integer(out, -3);
      bytes(out, Bytes(der.end() - 32, der.end()));
    } else {
      head(out, 5, 4);
      integer(out, 1);
      integer(out, 1);
      integer(out, 3);
      integer(out, -8);
      integer(out, -1);
      integer(out, 6);
      integer(out, -2);
      bytes(out, Bytes(der.end() - 32, der.end()));
    }
    return out;
  }

 private:
  Bytes client_data(std::string_view type, const std::string& challenge) const {
    boost::json::object object;
    object["type"] = type;
    object["challenge"] = lugh::encoding::base64url({reinterpret_cast<const unsigned char*>(challenge.data()), challenge.size()});
    object["origin"] = origin;
    object["crossOrigin"] = cross_origin;
    const auto json = boost::json::serialize(object);
    return Bytes(json.begin(), json.end());
  }

  Bytes authenticator_data(std::uint32_t count, bool attested) const {
    const auto rp = dannan::identity::sha256({reinterpret_cast<const std::uint8_t*>(rp_id.data()), rp_id.size()});
    Bytes out(rp.bytes.begin(), rp.bytes.end());
    std::uint8_t flags = 0;
    if (user_present) flags |= 0x01;
    if (user_verified) flags |= 0x04;
    if (backup_eligible) flags |= 0x08;
    if (backed_up) flags |= 0x10;
    if (attested) flags |= 0x40;
    out.push_back(flags);
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(count >> shift));
    if (attested) {
      out.insert(out.end(), aaguid.begin(), aaguid.end());
      out.push_back(static_cast<std::uint8_t>(_credential_id.size() >> 8));
      out.push_back(static_cast<std::uint8_t>(_credential_id.size() & 0xff));
      out.insert(out.end(), _credential_id.begin(), _credential_id.end());
      const auto cose = cose_key();
      out.insert(out.end(), cose.begin(), cose.end());
    }
    return out;
  }

  // ECDSA-Sig-Value (RFC 3279): SEQUENCE of two minimal positive INTEGERs.
  static Bytes der_signature(const Bytes& raw) {
    const auto integer_of = [](const std::uint8_t* at) {
      Bytes value(at, at + 32);
      while (value.size() > 1 && value[0] == 0 && !(value[1] & 0x80)) value.erase(value.begin());
      if (value[0] & 0x80) value.insert(value.begin(), 0x00);
      Bytes out{0x02, static_cast<std::uint8_t>(value.size())};
      out.insert(out.end(), value.begin(), value.end());
      return out;
    };
    const auto r = integer_of(raw.data());
    const auto s = integer_of(raw.data() + 32);
    Bytes out{0x30, static_cast<std::uint8_t>(r.size() + s.size())};
    out.insert(out.end(), r.begin(), r.end());
    out.insert(out.end(), s.begin(), s.end());
    return out;
  }

  // RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 8.2).
  Bytes rsa_sign(const Bytes& message) const {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    std::size_t length = 0;
    EVP_DigestSignInit(context.get(), nullptr, EVP_sha256(), nullptr, _rsa.get());
    EVP_DigestSign(context.get(), nullptr, &length, message.data(), message.size());
    Bytes out(length);
    EVP_DigestSign(context.get(), out.data(), &length, message.data(), message.size());
    out.resize(length);
    return out;
  }

  static std::string string_of(const Bytes& bytes) { return std::string(bytes.begin(), bytes.end()); }

  // The modulus or the exponent, big-endian.
  Bytes rsa_part(const char* name) const {
    BIGNUM* number = nullptr;
    EVP_PKEY_get_bn_param(_rsa.get(), name, &number);
    Bytes out(static_cast<std::size_t>(BN_num_bytes(number)));
    BN_bn2bin(number, out.data());
    BN_free(number);
    return out;
  }

  std::optional<lugh::client::SigningKey> _key;
  std::shared_ptr<EVP_PKEY> _rsa;
  Bytes _credential_id;
};

}  // namespace soft_authenticator
