//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <openssl/ssl.h>

#include <optional>
#include <string>
#include <string_view>

// RSA in TLS, found (the maintainer, 2026-11-30: RSA-2048 may have been broken, so Lugh serves,
// trusts and accepts no RSA). A certificate whose key is RSA (RSA or RSA-PSS) is what is looked
// for: every signature in a chain is made by the key of the certificate above it, and the
// handshake's own by the leaf's, so a chain with no RSA key has no RSA signature that matters.
namespace lugh::client {

// The first certificate in `pem` (one or more PEM certificates, as a chain or a CA bundle) whose
// key is RSA, said as "certificate N (subject)", counting from 1; nothing when none is. Text
// that is not PEM certificates finds nothing: reading it is someone else's check.
std::optional<std::string> rsa_in_pem(std::string_view pem);

// The first certificate of the peer's chain on `tls`, once its handshake is done, whose key is
// RSA, said by its subject; nothing when none is, or with no TLS session. The chain is the one
// verified when it was, otherwise the one presented, leaf first.
std::optional<std::string> rsa_in_peer_chain(SSL* tls);

}  // namespace lugh::client
