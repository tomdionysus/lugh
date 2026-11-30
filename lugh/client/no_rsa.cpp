//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/client/no_rsa.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <climits>
#include <memory>

namespace lugh::client {

namespace {

bool rsa_key(X509* certificate) {
  const EVP_PKEY* key = X509_get0_pubkey(certificate);
  if (!key) return false;
  const int type = EVP_PKEY_get_base_id(key);
  return type == EVP_PKEY_RSA || type == EVP_PKEY_RSA_PSS;
}

std::string subject_of(X509* certificate) {
  std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new(BIO_s_mem()), BIO_free);
  if (!out || X509_NAME_print_ex(out.get(), X509_get_subject_name(certificate), 0, XN_FLAG_RFC2253) < 0) return "a certificate";
  char* data = nullptr;
  const long length = BIO_get_mem_data(out.get(), &data);
  return length > 0 ? std::string(data, static_cast<std::size_t>(length)) : "a certificate with no subject";
}

}  // namespace

std::optional<std::string> rsa_in_pem(std::string_view pem) {
  if (pem.size() > INT_MAX) return std::nullopt;
  std::unique_ptr<BIO, decltype(&BIO_free)> in(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
  if (!in) return std::nullopt;
  std::optional<std::string> found;
  for (int number = 1; !found; ++number) {
    std::unique_ptr<X509, decltype(&X509_free)> certificate(PEM_read_bio_X509(in.get(), nullptr, nullptr, nullptr), X509_free);
    if (!certificate) break;
    if (rsa_key(certificate.get())) found = "certificate " + std::to_string(number) + " (" + subject_of(certificate.get()) + ")";
  }
  // The end of the text is an error on OpenSSL's queue: nothing for anyone after.
  ERR_clear_error();
  return found;
}

std::optional<std::string> rsa_in_peer_chain(SSL* tls) {
  if (!tls) return std::nullopt;
  if (STACK_OF(X509)* verified = SSL_get0_verified_chain(tls)) {
    for (int i = 0; i < sk_X509_num(verified); ++i) {
      X509* certificate = sk_X509_value(verified, i);
      if (rsa_key(certificate)) return subject_of(certificate);
    }
    // What was presented beside the chain that verified (an unused cross-signature) proves nothing.
    if (sk_X509_num(verified) > 0) return std::nullopt;
  }
  // As presented: the leaf, then what came with it (a server's list leaves its own leaf out).
  if (X509* leaf = SSL_get0_peer_certificate(tls); leaf && rsa_key(leaf)) return subject_of(leaf);
  if (STACK_OF(X509)* presented = SSL_get_peer_cert_chain(tls)) {
    for (int i = 0; i < sk_X509_num(presented); ++i) {
      X509* certificate = sk_X509_value(presented, i);
      if (rsa_key(certificate)) return subject_of(certificate);
    }
  }
  return std::nullopt;
}

}  // namespace lugh::client
