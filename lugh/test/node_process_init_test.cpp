//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>
#include <sys/stat.h>

#include <algorithm>
#include <random>

#include "dannan/crypto/openssl/standard.h"
#include "lugh/keys/custody.h"
#include "lugh/keys/keyring.h"
#include "lugh/test/fixtures/at_rest.h"
#include "lugh/test/fixtures/node_process.h"
#include "lugh/test/fixtures/test_host.h"

// `lugh-node init`, and the start that needs what it made.
//
// With a credential: init writes 32 raw bytes to standard output and the keyring to the
// state directory, then performs genesis, showing root's password once on standard error
// and keeping it nowhere; it refuses a terminal for that output, and never replaces a
// keyring. A start without the credential, or with the wrong one, or with no keyring, fails
// saying why; with it, the service comes up. With a passphrase: init asks twice on standard
// input, and every start asks again.

namespace {

using namespace node_process;

bool base64url(const std::string& text) {
  return std::all_of(text.begin(), text.end(), [](char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '-' || c == '_'; });
}

unsigned mode_of(const std::filesystem::path& path) {
  struct stat status{};
  ::stat(path.c_str(), &status);
  return status.st_mode & 0777;
}

std::string hex(const std::string& bytes) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  for (const unsigned char c : bytes) {
    out.push_back(kDigits[c >> 4]);
    out.push_back(kDigits[c & 0x0f]);
  }
  return out;
}

}  // namespace

TEST(NodeProcessInit, WithNoKeyringTheServiceSaysToRunInit) {
  Workspace workspace;
  const auto credentials = workspace.path("credentials");
  std::filesystem::create_directories(credentials);
  Serving serving(workspace, workspace.path("state"), credentials);
  EXPECT_FALSE(serving.up());
  const auto text = serving.stop();
  EXPECT_NE(text.find("lugh-node init"), std::string::npos) << text;
}

TEST(NodeProcessInit, WithACredential) {
  Workspace workspace;
  const auto state = workspace.path("state");
  const auto credentials = workspace.path("credentials");
  std::filesystem::create_directories(credentials);

  const auto made = init(workspace, state);
  ASSERT_EQ(made.status, 0) << made.err;
  EXPECT_EQ(made.out.size(), 32u) << "init writes the 32-byte master key to standard output";
  ASSERT_TRUE(std::filesystem::is_regular_file(state / "keyring"));
  EXPECT_EQ(mode_of(state / "keyring"), 0600u) << "the keyring is private";
  EXPECT_EQ(mode_of(state), 0700u) << "the state directory is private";
  EXPECT_EQ(made.err.find(hex(made.out)), std::string::npos) << "init does not echo the key";

  const auto password = root_password(made.err);
  EXPECT_EQ(password.size(), 24u) << made.err;
  EXPECT_TRUE(base64url(password)) << "genesis shows root's password: " << made.err;
  EXPECT_EQ(made.out.find(password), std::string::npos) << "not on standard output";
  EXPECT_FALSE(password.empty() || on_disk(state, password)) << "nor anywhere on disk";
  EXPECT_TRUE(std::filesystem::is_regular_file(state / "store" / "credentials.log")) << "genesis makes the store";
  EXPECT_TRUE(std::filesystem::is_directory(state / "dagda")) << "and the directory's space, where root is";
  EXPECT_FALSE(std::filesystem::exists(state / "store" / "users.log")) << "and only there";

  write_file(credentials / kCredential, made.out);
  const auto keyring = read_file(state / "keyring");
  EXPECT_EQ(keyring.find(made.out), std::string::npos) << "the master key is not in the keyring";

  const auto again = init(workspace, state);
  EXPECT_NE(again.status, 0) << "a second init fails";
  EXPECT_TRUE(again.out.empty()) << "a second init writes no key";
  EXPECT_EQ(root_password(again.err), "") << "a second init makes no second root";
  EXPECT_EQ(read_file(state / "keyring"), keyring) << "a second init leaves the keyring";

  {
    Serving serving(workspace, state, std::nullopt);
    EXPECT_FALSE(serving.up()) << "no credential: the service does not start";
    const auto text = serving.stop();
    EXPECT_NE(text.find(kCredential), std::string::npos) << "no credential: it names the credential\n" << text;
  }
  {
    Serving serving(workspace, state, credentials);
    EXPECT_TRUE(serving.up()) << "with the credential: the service comes up\n" << serving.log();
    const auto text = serving.stop();
    EXPECT_NE(text.find("Opened keyring"), std::string::npos) << text;
  }

  std::string wrong(32, '\0');
  std::random_device random;
  for (auto& byte : wrong) byte = static_cast<char>(random());
  write_file(credentials / kCredential, wrong);
  {
    Serving serving(workspace, state, credentials);
    EXPECT_FALSE(serving.up()) << "the wrong credential: the service does not start";
    const auto text = serving.stop();
    EXPECT_NE(text.find("does not open"), std::string::npos) << text;
  }
}

// A directory is begun once: a node that is to join a cluster takes that cluster's, so init is refused there and makes nothing.
TEST(NodeProcessInit, IsRefusedWhereAClusterToJoinIsNamed) {
  Workspace workspace;
  const auto state = workspace.path("state");
  const auto config = workspace.path("config.yaml");
  write_file(config, "cluster: { state: \"" + state.string() + "\", bootstrap: [\"127.0.0.1:7400\"] }\n");
  const auto ran = run(workspace, {"init", "--config", config.string()});
  EXPECT_NE(ran.status, 0);
  EXPECT_TRUE(ran.out.empty()) << "no key";
  EXPECT_NE(ran.err.find("cluster.bootstrap"), std::string::npos) << ran.err;
  EXPECT_FALSE(std::filesystem::exists(state / "keyring"));
}

// A node alone is all of its cluster, so it is ready by itself, and what it wrote is there at every start.
TEST(NodeProcessInit, ANodeAloneIsReadyAndKeepsItsDirectory) {
  Workspace workspace;
  const Initialised node(workspace);
  ASSERT_EQ(node.made.status, 0) << node.made.err;
  for (int start = 0; start < 2; ++start) {
    Serving serving(workspace, node.state, node.credentials);
    ASSERT_TRUE(serving.up()) << serving.log();
    const auto ready = request(serving.port(), boost::beast::http::verb::get, "/ready");
    ASSERT_TRUE(ready);
    EXPECT_EQ(ready->status, 200u) << ready->body;
    EXPECT_EQ(ready->json(), (boost::json::value{{"ready", true}}));
    const auto text = serving.stop();
    EXPECT_NE(text.find("1 users, 1 groups"), std::string::npos) << "root, in administrators\n" << text;
  }
}

// P8.1: an install from before custody, its keyring under the credential's own bytes as its master
// key and no custody, as Lugh 0.6 left it (made here from a new install, turned back). Its first
// start moves the keyring under custody, which adopts the same credential, so the install keeps its
// one credential and nothing new is sealed; the next start opens it under custody. Its users are not
// carried into the space, so it answers and is not ready: a new genesis is what gives it a directory.
TEST(NodeProcessInit, AnInstallFromBeforeCustodyMovesUnderItAtItsFirstStart) {
  Workspace workspace;
  const auto state = workspace.path("state");
  const auto credentials = workspace.path("credentials");
  std::filesystem::create_directories(credentials);
  const auto made = init(workspace, state);
  ASSERT_EQ(made.status, 0) << made.err;
  write_file(credentials / kCredential, made.out);

  // Back to before custody: the keyring under the credential itself, and beside it the store alone, with nothing of a node's.
  {
    using lugh::keys::Custody;
    TestHost host;
    const dannan::crypto::openssl::StandardSuite crypto;
    const auto key = lugh::keys::dannan_custody(host.disk, state.string(), crypto.suite())->open(Custody::Source::credential(credentials.string()));
    const auto file = read_file(state / "keyring");
    auto keyring = lugh::keys::Keyring::open(at_rest(), lugh::byte_span(file), key);
    ASSERT_TRUE(keyring.ok) << keyring.error;
    auto header = keyring.value.header();
    header.source = lugh::keys::MasterKeySource::credential;
    ASSERT_TRUE(keyring.value.rekey(at_rest(), header, lugh::byte_span(made.out)).ok);
    const auto sealed = keyring.value.seal(at_rest());
    ASSERT_TRUE(sealed.ok) << sealed.error;
    write_file(state / "keyring", std::string(sealed.value.begin(), sealed.value.end()));
    std::vector<std::filesystem::path> later;
    for (const auto& entry : std::filesystem::directory_iterator(state)) {
      const auto name = entry.path().filename();
      if (name != "keyring" && name != "store") later.push_back(entry.path());
    }
    for (const auto& path : later) std::filesystem::remove_all(path);
  }
  const auto before = read_file(state / "keyring");
  ASSERT_EQ(static_cast<unsigned char>(before.at(9)), 1u) << "the keyring's source: the credential";

  {
    Serving serving(workspace, state, credentials);
    ASSERT_TRUE(serving.answering()) << "the first start moves it and comes up\n" << serving.log();
    const auto text = serving.stop();
    EXPECT_NE(text.find("moved under the node's key custody (adopted)"), std::string::npos) << text;
  }
  EXPECT_TRUE(std::filesystem::is_regular_file(state / "identity" / "custody")) << "custody adopted the credential";
  EXPECT_EQ(read_file(state / "keyring.pre-custody"), before) << "the keyring as it was, kept";
  const auto after = read_file(state / "keyring");
  EXPECT_EQ(static_cast<unsigned char>(after.at(9)), 3u) << "now custody's, by credential";
  EXPECT_EQ(after.find(made.out), std::string::npos) << "the credential is not in the keyring";

  {
    Serving serving(workspace, state, credentials);
    EXPECT_TRUE(serving.answering()) << "the next start opens it under custody, with the same credential\n" << serving.log();
    const auto ready = request(serving.port(), boost::beast::http::verb::get, "/ready");
    ASSERT_TRUE(ready);
    EXPECT_EQ(ready->status, 503u) << "no directory has begun here";
    const auto text = serving.stop();
    EXPECT_NE(text.find("Opened keyring"), std::string::npos) << text;
    EXPECT_EQ(text.find("moved under"), std::string::npos) << "nothing is moved twice\n" << text;
  }
}

// A terminal on standard output would show the key: refused, and nothing made.
TEST(NodeProcessInit, RefusesATerminal) {
  Workspace workspace;
  const auto state = workspace.path("tty-state");
  const auto ran = run(workspace, {"init", "--cluster-state", state.string()}, {.environment = environment(), .input = std::nullopt, .terminal = true});
  EXPECT_NE(ran.status, 0);
  EXPECT_NE(ran.out.find("terminal"), std::string::npos) << ran.out;
  EXPECT_FALSE(std::filesystem::exists(state / "keyring"));
}

TEST(NodeProcessInit, WithAPassphrase) {
  Workspace workspace;
  const auto state = workspace.path("state");
  const std::string passphrase = "correct horse battery staple";

  const auto short_one = init(workspace, state, {"--passphrase"}, "too short\ntoo short\n");
  EXPECT_NE(short_one.status, 0);
  EXPECT_NE(short_one.err.find("16 characters"), std::string::npos) << short_one.err;

  const auto differ = init(workspace, state, {"--passphrase"}, passphrase + "\n" + passphrase + "!\n");
  EXPECT_NE(differ.status, 0);
  EXPECT_NE(differ.err.find("differ"), std::string::npos) << differ.err;
  EXPECT_FALSE(std::filesystem::exists(state / "keyring")) << "and nothing is made";

  const auto made = init(workspace, state, {"--passphrase"}, passphrase + "\n" + passphrase + "\n");
  ASSERT_EQ(made.status, 0) << made.err;
  EXPECT_TRUE(made.out.empty()) << "nothing on standard output";
  EXPECT_TRUE(std::filesystem::is_regular_file(state / "keyring"));
  EXPECT_EQ(root_password(made.err).size(), 24u) << made.err;

  {
    Serving serving(workspace, state, std::nullopt, passphrase + "\n");
    EXPECT_TRUE(serving.up()) << "with the passphrase: the service comes up\n" << serving.log();
    serving.stop();
  }
  {
    Serving serving(workspace, state, std::nullopt, std::string("not the passphrase at all\n"));
    EXPECT_FALSE(serving.up());
    const auto text = serving.stop();
    EXPECT_NE(text.find("does not open"), std::string::npos) << text;
  }
  {
    Serving serving(workspace, state, std::nullopt, std::string());
    EXPECT_FALSE(serving.up());
    const auto text = serving.stop();
    EXPECT_NE(text.find("none was given"), std::string::npos) << text;
  }
}

// A table damaged where records follow (not a torn tail) stops the start, naming it: a node does
// not serve from part of a table.
TEST(NodeProcessInit, ADamagedTableStopsTheStart) {
  Workspace workspace;
  const auto state = workspace.path("state");
  const auto credentials = workspace.path("credentials");
  std::filesystem::create_directories(credentials);
  const auto made = init(workspace, state);
  ASSERT_EQ(made.status, 0) << made.err;
  write_file(credentials / kCredential, made.out);

  // Genesis writes many audit records; one byte early in the log is damage with records after it.
  const auto log = state / "store" / "audit.log";
  auto bytes = read_file(log);
  ASSERT_GT(bytes.size(), 400u);
  bytes[60] = static_cast<char>(bytes[60] ^ 0xFF);
  write_file(log, bytes);

  Serving serving(workspace, state, credentials);
  EXPECT_FALSE(serving.up());
  const auto text = serving.stop();
  EXPECT_NE(text.find("audit.log"), std::string::npos) << text;
}
