//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <functional>
#include <string>

// A fresh self-signed certificate and its key, as PEM, for a server under test. Made here
// rather than kept as a fixture: a certificate committed to the repository would expire. Its
// names are in subjectAltName (by default localhost and 127.0.0.1), as a real server's are: a client
// that checks the name, such as OpenLDAP's libldap, matches there and not the deprecated CN (RFC 6125).
struct TestCertificate {
  std::string certificate_pem;
  std::string key_pem;

  // Another key, matching no certificate here, for the tests about a pair that does not fit.
  std::string other_key_pem;

  // `names` in OpenSSL's subjectAltName syntax.
  explicit TestCertificate(const char* names = "DNS:localhost,IP:127.0.0.1") : TestCertificate(names, false) {}

  // The same with a 2048-bit RSA key, for the tests that Lugh refuses RSA.
  static TestCertificate rsa(const char* names = "DNS:localhost,IP:127.0.0.1") { return TestCertificate(names, true); }

 private:
  TestCertificate(const char* names, bool rsa_key) {
    EVP_PKEY* key = rsa_key ? EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048)) : EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    EVP_PKEY* other = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");

    X509* certificate = X509_new();
    X509_set_version(certificate, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1);
    X509_gmtime_adj(X509_getm_notBefore(certificate), -60);
    X509_gmtime_adj(X509_getm_notAfter(certificate), 3600);

    X509_NAME* name = X509_get_subject_name(certificate);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
    X509_set_issuer_name(certificate, name);
    X509_set_pubkey(certificate, key);
    X509V3_CTX context;
    X509V3_set_ctx_nodb(&context);
    X509V3_set_ctx(&context, certificate, certificate, nullptr, nullptr, 0);
    X509_EXTENSION* alternative = X509V3_EXT_conf_nid(nullptr, &context, NID_subject_alt_name, names);
    X509_add_ext(certificate, alternative, -1);
    X509_EXTENSION_free(alternative);
    X509_sign(certificate, key, EVP_sha256());

    certificate_pem = _pem([&](BIO* bio) { PEM_write_bio_X509(bio, certificate); });
    key_pem = _pem([&](BIO* bio) { PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr); });
    other_key_pem = _pem([&](BIO* bio) { PEM_write_bio_PrivateKey(bio, other, nullptr, nullptr, 0, nullptr, nullptr); });

    X509_free(certificate);
    EVP_PKEY_free(key);
    EVP_PKEY_free(other);
  }

  static std::string _pem(const std::function<void(BIO*)>& write) {
    BIO* bio = BIO_new(BIO_s_mem());
    write(bio);
    char* data = nullptr;
    const long length = BIO_get_mem_data(bio, &data);
    std::string out(data, static_cast<std::size_t>(length));
    BIO_free(bio);
    return out;
  }
};
