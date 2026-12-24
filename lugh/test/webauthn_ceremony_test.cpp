//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/test/fixtures/soft_authenticator.h"
#include "lugh/webauthn/cbor.h"
#include "lugh/webauthn/ceremony.h"

using namespace lugh::webauthn;
using lugh::client::SigningAlgorithm;
using soft_authenticator::Authenticator;

namespace {

const std::string kChallenge = "a challenge of 32 bytes, random!";

Expected expected(bool user_verification = true) {
  Expected out;
  out.rp_id = "localhost";
  out.origins = {"https://localhost"};
  out.challenge = kChallenge;
  out.user_verification = user_verification;
  return out;
}

lugh::Outcome<Registered> registered(const Authenticator& authenticator, const Expected& wanted = expected()) {
  const auto made = authenticator.create(kChallenge);
  return check_registration(wanted, made.client_data_json, made.attestation_object);
}

Credential credential_of(const Registered& made) { return {made.credential.credential_id, made.credential.key, made.sign_count, made.backup_eligible}; }

lugh::Outcome<Asserted> asserted(Authenticator& authenticator, const Credential& credential, const Expected& wanted = expected()) {
  const auto proof = authenticator.get(kChallenge);
  return check_assertion(verifiers(), wanted, credential, proof.client_data_json, proof.authenticator_data, proof.signature);
}

}  // namespace

TEST(WebAuthn, RegistersThenAssertsWithEs256) {
  Authenticator authenticator;
  const auto made = registered(authenticator);
  ASSERT_TRUE(made.ok()) << made.message;
  EXPECT_EQ(made.value.credential.key.kind, PublicKey::Kind::es256);
  EXPECT_EQ(made.value.credential.credential_id, std::string(authenticator.credential_id().begin(), authenticator.credential_id().end()));
  EXPECT_EQ(made.value.credential.aaguid, authenticator.aaguid);
  EXPECT_TRUE(made.value.user_verified);

  const auto proof = asserted(authenticator, credential_of(made.value));
  ASSERT_TRUE(proof.ok()) << proof.message;
  EXPECT_EQ(proof.value.sign_count, 1u);
  EXPECT_TRUE(proof.value.user_verified);
}

TEST(WebAuthn, RegistersThenAssertsWithEdDsa) {
  Authenticator authenticator(SigningAlgorithm::ed25519);
  const auto made = registered(authenticator);
  ASSERT_TRUE(made.ok()) << made.message;
  EXPECT_EQ(made.value.credential.key.kind, PublicKey::Kind::eddsa);
  EXPECT_TRUE(asserted(authenticator, credential_of(made.value)).ok());
}

// Section 7.1, steps 7 to 14 and 7.2, steps 11 to 17: each refuses alone.
TEST(WebAuthn, TheClientDataIsChecked) {
  Authenticator wrong_type;
  wrong_type.type_override = "webauthn.get";
  EXPECT_FALSE(registered(wrong_type).ok()) << "a get presented as a create";

  Authenticator elsewhere;
  elsewhere.origin = "https://localhost.evil.example";
  EXPECT_FALSE(registered(elsewhere).ok()) << "another origin";

  Authenticator framed;
  framed.cross_origin = true;
  EXPECT_FALSE(registered(framed).ok()) << "inside another site's frame";

  Authenticator honest;
  auto other = expected();
  other.challenge = "another challenge, not the one!!";
  EXPECT_FALSE(registered(honest, other).ok()) << "another challenge";
  other.challenge.clear();
  EXPECT_FALSE(registered(honest, other).ok()) << "no challenge issued at all";
}

TEST(WebAuthn, TheAuthenticatorDataIsChecked) {
  Authenticator other_rp;
  other_rp.rp_id = "evil.example";
  EXPECT_FALSE(registered(other_rp).ok()) << "signed for another RP ID";

  Authenticator absent;
  absent.user_present = false;
  EXPECT_FALSE(registered(absent).ok()) << "no user present";

  Authenticator unverified;
  unverified.user_verified = false;
  EXPECT_FALSE(registered(unverified).ok()) << "not verified where verification is required";
  const auto second_factor = registered(unverified, expected(false));
  ASSERT_TRUE(second_factor.ok()) << "a security key without a PIN, as a second factor";
  EXPECT_FALSE(second_factor.value.user_verified);

  Authenticator inconsistent;
  inconsistent.backed_up = true;
  EXPECT_FALSE(registered(inconsistent).ok()) << "backed up but not backup-eligible";
}

TEST(WebAuthn, AnAssertionIsSignedByTheRegisteredKey) {
  Authenticator authenticator;
  const auto made = registered(authenticator);
  ASSERT_TRUE(made.ok());

  Authenticator impostor;
  impostor.sign_count = 10;
  auto credential = credential_of(made.value);
  EXPECT_FALSE(asserted(impostor, credential).ok()) << "another key's signature";

  auto proof = authenticator.get(kChallenge);
  proof.signature.back() ^= 0x01;
  EXPECT_FALSE(check_assertion(verifiers(), expected(), credential, proof.client_data_json, proof.authenticator_data, proof.signature).ok())
      << "a bent signature";

  auto changed = authenticator.get(kChallenge);
  changed.client_data_json.back() = ' ';
  EXPECT_FALSE(check_assertion(verifiers(), expected(), credential, changed.client_data_json, changed.authenticator_data, changed.signature).ok())
      << "client data changed after signing";
}

TEST(WebAuthn, TheSignCountMustMoveForward) {
  Authenticator authenticator;
  const auto made = registered(authenticator);
  ASSERT_TRUE(made.ok());
  auto credential = credential_of(made.value);
  const auto first = asserted(authenticator, credential);
  ASSERT_TRUE(first.ok());
  credential.sign_count = first.value.sign_count;

  // A clone that was copied before the last use repeats a count.
  authenticator.sign_count = credential.sign_count - 1;
  EXPECT_FALSE(asserted(authenticator, credential).ok()) << "a count that repeats";
  authenticator.sign_count = 0;
  authenticator.count_step = 0;
  EXPECT_FALSE(asserted(authenticator, credential).ok()) << "a count back to 0";
}

TEST(WebAuthn, AnAuthenticatorThatKeepsNoCountIsAccepted) {
  Authenticator synced;
  synced.backup_eligible = true;
  synced.backed_up = true;
  synced.count_step = 0;
  const auto made = registered(synced);
  ASSERT_TRUE(made.ok());
  EXPECT_TRUE(made.value.backup_eligible);
  EXPECT_TRUE(made.value.backed_up);
  const auto credential = credential_of(made.value);
  EXPECT_TRUE(asserted(synced, credential).ok());
  EXPECT_TRUE(asserted(synced, credential).ok()) << "0 again, and again";

  synced.backup_eligible = false;
  synced.backed_up = false;
  EXPECT_FALSE(asserted(synced, credential).ok()) << "backup eligibility never changes";
}

TEST(WebAuthn, AnAssertionCarriesNoNewCredential) {
  Authenticator authenticator;
  const auto made = registered(authenticator);
  ASSERT_TRUE(made.ok());
  // The create()'s bytes presented as an assertion: attested data where none belongs.
  const auto created = authenticator.create(kChallenge);
  const auto object = cbor::decode(created.attestation_object);
  ASSERT_TRUE(object);
  const auto& data = object->find("authData")->string;
  const std::vector<std::uint8_t> bytes(data.begin(), data.end());
  auto proof = authenticator.get(kChallenge);
  EXPECT_FALSE(check_assertion(verifiers(), expected(), credential_of(made.value), proof.client_data_json, bytes, proof.signature).ok());
}

TEST(WebAuthn, AuthenticatorDataIsParsedStrictly) {
  Authenticator authenticator;
  const auto created = authenticator.create(kChallenge);
  const auto object = cbor::decode(created.attestation_object);
  ASSERT_TRUE(object);
  const auto& text = object->find("authData")->string;
  const std::vector<std::uint8_t> data(text.begin(), text.end());
  ASSERT_TRUE(parse_authenticator_data(data));

  auto trailing = data;
  trailing.push_back(0x00);
  EXPECT_FALSE(parse_authenticator_data(trailing)) << "bytes after the COSE key";

  auto no_attested_flag = data;
  no_attested_flag[32] &= static_cast<std::uint8_t>(~kAttestedData);
  EXPECT_FALSE(parse_authenticator_data(no_attested_flag)) << "attested data without its flag";

  auto extensions_flag = data;
  extensions_flag[32] |= kExtensionData;
  EXPECT_FALSE(parse_authenticator_data(extensions_flag)) << "an extension flag with no extensions";

  auto with_extensions = data;
  with_extensions[32] |= kExtensionData;
  with_extensions.push_back(0xa0);
  EXPECT_TRUE(parse_authenticator_data(with_extensions)) << "an empty extension map";

  EXPECT_FALSE(parse_authenticator_data(std::span<const std::uint8_t>(data).first(36))) << "short of the count";
  auto long_id = data;
  long_id[53] = 0xff;
  long_id[54] = 0xff;
  EXPECT_FALSE(parse_authenticator_data(long_id)) << "a credential id longer than what follows";
}

// RFC 3279's ECDSA-Sig-Value, strictly.
TEST(WebAuthn, Es256SignaturesAreStrictDer) {
  std::vector<std::uint8_t> der{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};
  const auto raw = es256_raw_signature(der);
  ASSERT_TRUE(raw);
  EXPECT_EQ((*raw)[31], 0x01);
  EXPECT_EQ((*raw)[63], 0x02);
  EXPECT_EQ((*raw)[0], 0x00);

  EXPECT_FALSE(es256_raw_signature(std::vector<std::uint8_t>{0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x02})) << "a negative r";
  EXPECT_FALSE(es256_raw_signature(std::vector<std::uint8_t>{0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x02})) << "a needless leading zero";
  EXPECT_FALSE(es256_raw_signature(std::vector<std::uint8_t>{0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00})) << "a byte after s";
  EXPECT_FALSE(es256_raw_signature(std::vector<std::uint8_t>{0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02})) << "a length that lies";
  EXPECT_FALSE(es256_raw_signature(std::vector<std::uint8_t>{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02})) << "a SET, not a SEQUENCE";
  std::vector<std::uint8_t> long_r{0x30, 0x27, 0x02, 0x22, 0x00};
  long_r.insert(long_r.end(), 33, 0x80);
  long_r.insert(long_r.end(), {0x02, 0x01, 0x01});
  EXPECT_FALSE(es256_raw_signature(long_r)) << "an r longer than 32 bytes";
}

// RSA passkeys are refused (the maintainer, 2026-11-30: RSA-2048 may be broken). An RS256
// authenticator, as Windows Hello makes one, cannot enrol, and one enrolled before signs no one
// in, though its signature is good.
TEST(WebAuthn, AnRsaPasskeyIsRefused) {
  auto authenticator = Authenticator::rs256();
  const auto made = registered(authenticator);
  EXPECT_FALSE(made.ok()) << "an RS256 credential enrolled";
  EXPECT_EQ(made.fault, lugh::Fault::refused);

  PublicKey key;
  key.kind = PublicKey::Kind::rs256;
  key.modulus = authenticator.rsa_modulus();
  key.exponent = authenticator.rsa_exponent();
  ASSERT_EQ(key.modulus.size(), 256u);
  const Credential stored{std::string(authenticator.credential_id().begin(), authenticator.credential_id().end()), key, 0, false};
  const auto proof = asserted(authenticator, stored);
  EXPECT_FALSE(proof.ok()) << "an RSA passkey stored before signed in";
  EXPECT_EQ(proof.fault, lugh::Fault::refused);
  EXPECT_NE(proof.message.find("RSA passkeys are no longer accepted"), std::string::npos) << proof.message;
}

namespace {

using Bytes = std::vector<std::uint8_t>;

Bytes bytes_of(std::string_view text) { return {text.begin(), text.end()}; }

// CBOR (RFC 8949) by hand, for what the authenticator never sends: short strings and maps.
Bytes cbor_text(std::string_view text) {
  Bytes out{static_cast<std::uint8_t>(0x60 + text.size())};
  out.insert(out.end(), text.begin(), text.end());
  return out;
}
// Each length in its shortest form, as a strict decoder requires.
Bytes cbor_bytes(const Bytes& bytes) {
  Bytes out;
  if (bytes.size() < 24) {
    out.push_back(static_cast<std::uint8_t>(0x40 + bytes.size()));
  } else if (bytes.size() < 256) {
    out = {0x58, static_cast<std::uint8_t>(bytes.size())};
  } else {
    out = {0x59, static_cast<std::uint8_t>(bytes.size() >> 8), static_cast<std::uint8_t>(bytes.size() & 0xFF)};
  }
  out.insert(out.end(), bytes.begin(), bytes.end());
  return out;
}
Bytes cbor_map(const std::vector<std::pair<std::string, Bytes>>& entries) {
  Bytes out{static_cast<std::uint8_t>(0xA0 + entries.size())};
  for (const auto& [key, value] : entries) {
    const auto name = cbor_text(key);
    out.insert(out.end(), name.begin(), name.end());
    out.insert(out.end(), value.begin(), value.end());
  }
  return out;
}

std::string client_data(const std::string& members) { return "{" + members + "}"; }

}  // namespace

// Section 5.8.1: the client data is a JSON object of strings, its challenge base64url, its
// crossOrigin false when present, and no topOrigin.
TEST(WebAuthn, ClientDataThatIsNotOne) {
  Authenticator authenticator;
  const auto made = authenticator.create(kChallenge);
  const auto with = [&](const std::string& json) { return check_registration(expected(), bytes_of(json), made.attestation_object); };
  const std::string type = R"("type":"webauthn.create")";
  const std::string challenge = R"("challenge":"YSBjaGFsbGVuZ2Ugb2YgMzIgYnl0ZXMsIHJhbmRvbSE")";
  const std::string origin = R"("origin":"https://localhost")";
  ASSERT_TRUE(with(client_data(type + "," + challenge + "," + origin)).ok()) << "the baseline is good";
  for (const auto& json : std::vector<std::string>{"", "not json", "[1]", client_data(challenge + "," + origin), client_data(type + "," + origin),
                                                   client_data(type + "," + challenge), client_data(R"("type":1,)" + challenge + "," + origin),
                                                   client_data(type + R"(,"challenge":"!!",)" + origin),
                                                   client_data(type + "," + challenge + "," + origin + R"(,"crossOrigin":"no")"),
                                                   client_data(type + "," + challenge + "," + origin + R"(,"topOrigin":"https://x")")}) {
    EXPECT_FALSE(with(json).ok()) << json;
  }
  EXPECT_TRUE(with(client_data(type + "," + challenge + "," + origin + R"(,"crossOrigin":false)")).ok()) << "false is as good as absent";
}

// Section 7.1, steps 11 to 13: the attestation object is a map of fmt (text), attStmt (a map) and
// authData (bytes) holding a new credential.
TEST(WebAuthn, AnAttestationObjectThatIsNotOne) {
  Authenticator authenticator;
  const auto made = authenticator.create(kChallenge);
  const auto real = cbor::decode(made.attestation_object);
  ASSERT_TRUE(real);
  const Bytes auth_data(real->find("authData")->string.begin(), real->find("authData")->string.end());
  const auto with = [&](const Bytes& object) { return check_registration(expected(), made.client_data_json, object); };
  const auto none = cbor_text("none");
  const auto empty_map = cbor_map({});
  ASSERT_TRUE(with(cbor_map({{"fmt", none}, {"attStmt", empty_map}, {"authData", cbor_bytes(auth_data)}})).ok()) << "the baseline is good";

  EXPECT_FALSE(with(Bytes{0x01}).ok()) << "not a map";
  EXPECT_FALSE(with(Bytes{0xFF}).ok()) << "not CBOR";
  EXPECT_FALSE(with(cbor_map({{"attStmt", empty_map}, {"authData", cbor_bytes(auth_data)}})).ok()) << "no fmt";
  EXPECT_FALSE(with(cbor_map({{"fmt", Bytes{0x01}}, {"attStmt", empty_map}, {"authData", cbor_bytes(auth_data)}})).ok()) << "fmt not text";
  EXPECT_FALSE(with(cbor_map({{"fmt", none}, {"authData", cbor_bytes(auth_data)}})).ok()) << "no attStmt";
  EXPECT_FALSE(with(cbor_map({{"fmt", none}, {"attStmt", Bytes{0x01}}, {"authData", cbor_bytes(auth_data)}})).ok()) << "attStmt not a map";
  EXPECT_FALSE(with(cbor_map({{"fmt", none}, {"attStmt", empty_map}})).ok()) << "no authData";
  EXPECT_FALSE(with(cbor_map({{"fmt", none}, {"attStmt", empty_map}, {"authData", cbor_text("x")}})).ok()) << "authData not bytes";
  EXPECT_FALSE(with(cbor_map({{"fmt", none}, {"attStmt", empty_map}, {"authData", cbor_bytes(bytes_of("short"))}})).ok()) << "authData malformed";

  // Authenticator data with no attested credential: what an assertion carries, not a registration.
  const auto proof = authenticator.get(kChallenge);
  const auto registration = check_registration(expected(), made.client_data_json,
                                               cbor_map({{"fmt", none}, {"attStmt", empty_map}, {"authData", cbor_bytes(proof.authenticator_data)}}));
  EXPECT_FALSE(registration.ok());
  EXPECT_NE(registration.message.find("made no credential"), std::string::npos) << registration.message;
}

// An assertion whose parts do not parse, or whose ES256 signature is not strict DER, signs no one in.
TEST(WebAuthn, AnAssertionWhosePartsDoNotParse) {
  Authenticator authenticator;
  const auto made = registered(authenticator);
  ASSERT_TRUE(made.ok());
  const auto credential = credential_of(made.value);
  const auto proof = authenticator.get(kChallenge);
  EXPECT_FALSE(check_assertion(verifiers(), expected(), credential, bytes_of("not json"), proof.authenticator_data, proof.signature).ok());
  EXPECT_FALSE(check_assertion(verifiers(), expected(), credential, proof.client_data_json, bytes_of("short"), proof.signature).ok());
  EXPECT_FALSE(check_assertion(verifiers(), expected(), credential, proof.client_data_json, proof.authenticator_data, bytes_of("not der at all")).ok());

  // DER INTEGERs: another tag, or a leading zero the next byte does not need.
  EXPECT_FALSE(es256_raw_signature(Bytes{0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x01}));
  EXPECT_FALSE(es256_raw_signature(Bytes{0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01}));
  EXPECT_TRUE(es256_raw_signature(Bytes{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}));
}

// Section 6.1: extension data, when flagged, is a CBOR map, and nothing follows it.
TEST(WebAuthn, ExtensionDataIsAMap) {
  Bytes data(32, 0x11);
  data.push_back(0x81);  // user present, extension data
  data.insert(data.end(), {0, 0, 0, 1});
  auto not_map = data;
  not_map.push_back(0x01);
  EXPECT_FALSE(parse_authenticator_data(not_map));
  auto a_map = data;
  a_map.push_back(0xA0);
  EXPECT_TRUE(parse_authenticator_data(a_map));
}
