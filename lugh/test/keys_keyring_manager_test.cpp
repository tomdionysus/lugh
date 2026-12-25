//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/keys/keyring_manager.h"
#include "lugh/test/fixtures/at_rest.h"
#include "lugh/test/fixtures/hex.h"
#include "lugh/test/fixtures/map_environment.h"
#include "lugh/test/fixtures/memory_custody.h"
#include "lugh/test/fixtures/memory_files.h"
#include "lugh/test/fixtures/password_ports.h"
#include "lugh/test/fixtures/pools.h"
#include "lugh/test/fixtures/recording_sink.h"
#include "lugh/test/fixtures/run.h"
#include "lugh/test/fixtures/scripted_console.h"

using namespace lugh::keys;

namespace {

const lugh::crypto::Argon2Costs kCheap{64, 1, 1};
const std::string kPassphrase = "correct horse battery staple";
const std::string kCredentials = "/run/credentials/lugh.service";

class KeyringManagerTest : public ::testing::Test {
 protected:
  KeyringManager manager() {
    return KeyringManager(logger, files, console, environment, "/var/lib/lugh", test_pool(), custody, at_rest(), password_ports().argon2id);
  }

  // A keyring as Lugh made it before custody (P8.1): under the credential's bytes as its master key,
  // holding one data key, and the credential where systemd puts it.
  lugh::Bytes before_custody_by_credential() {
    const auto master = repeated(7, kMasterKeyBytes);
    auto keyring = Keyring::create(at_rest(), KeyringHeader{MasterKeySource::credential, repeated(1, kKeyringIdBytes), {}, {}}, master);
    EXPECT_TRUE(keyring.ok) << keyring.error;
    EXPECT_TRUE(keyring.value.rotate(at_rest().entropy, "users").ok);
    auto sealed = keyring.value.seal(at_rest());
    files->put("/var/lib/lugh/keyring", sealed.value);
    files->put(kCredentials + "/lugh-master-key", lugh::Bytes(master.begin(), master.end()));
    environment->set("CREDENTIALS_DIRECTORY", kCredentials);
    return sealed.value;
  }

  // A keyring made for a credential, saved, and the credential where systemd puts it.
  lugh::SecureBuffer initialise() {
    auto keys = manager();
    auto created = run(keys.create_for_credential());
    EXPECT_TRUE(created.ok) << created.error;
    EXPECT_TRUE(run(keys.save_new(created.value.keyring)).ok);
    files->put("/run/credentials/lugh.service/lugh-master-key", lugh::Bytes(created.value.master_key.begin(), created.value.master_key.end()));
    environment->set("CREDENTIALS_DIRECTORY", "/run/credentials/lugh.service");
    return created.value.master_key;
  }

  // The keyring there, turned back to how a release before 0.9 sealed it: under the key custody's
  // earlier derivation gave, holding one data key.
  lugh::Bytes under_the_earlier_derivation(const Custody::Source& source) {
    auto keyring = Keyring::open(at_rest(), *files->get("/var/lib/lugh/keyring"), custody->open(source));
    EXPECT_TRUE(keyring.ok) << keyring.error;
    EXPECT_TRUE(keyring.value.rotate(at_rest().entropy, "users").ok);
    EXPECT_TRUE(keyring.value.rekey(at_rest(), keyring.value.header(), custody->open_earlier(source)).ok);
    custody->opened_earlier = 0;
    auto sealed = keyring.value.seal(at_rest());
    files->put("/var/lib/lugh/keyring", sealed.value);
    return sealed.value;
  }

  std::shared_ptr<RecordingSink> logger = std::make_shared<RecordingSink>();
  std::shared_ptr<MemoryFiles> files = std::make_shared<MemoryFiles>();
  std::shared_ptr<ScriptedConsole> console = std::make_shared<ScriptedConsole>();
  std::shared_ptr<MapEnvironment> environment = std::make_shared<MapEnvironment>();
  std::shared_ptr<MemoryCustody> custody = std::make_shared<MemoryCustody>(files);
};

}  // namespace

TEST_F(KeyringManagerTest, TheKeyringLivesInTheStateDirectory) { EXPECT_EQ(manager().path(), "/var/lib/lugh/keyring"); }

TEST_F(KeyringManagerTest, InitMakesAKeyButSavesNothingUntilAsked) {
  auto keys = manager();
  const auto created = run(keys.create_for_credential());
  ASSERT_TRUE(created.ok) << created.error;
  EXPECT_EQ(created.value.master_key.size(), kMasterKeyBytes) << "custody's new root, for systemd-creds";
  EXPECT_EQ(created.value.keyring.header().source, MasterKeySource::custody_credential);
  EXPECT_TRUE(custody->exists());
  EXPECT_FALSE(run(files->exists("/var/lib/lugh/keyring")));

  ASSERT_TRUE(run(keys.save_new(created.value.keyring)).ok);
  EXPECT_TRUE(run(files->exists("/var/lib/lugh/keyring")));
  EXPECT_NE(logger->text().find(created.value.keyring.id_hex()), std::string::npos);
}

TEST_F(KeyringManagerTest, OpensWithTheCredential) {
  initialise();
  const auto opened = run(manager().open());
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(opened.value.keyring.size(), 0u);
  EXPECT_NE(logger->text().find("Opened keyring"), std::string::npos);
}

// The source custody was opened under, for the Dannan node to open custody with in turn: the
// credential's directory, or the passphrase typed once and held, never asked again.
TEST_F(KeyringManagerTest, OpenGivesTheSourceCustodyWasOpenedUnder) {
  initialise();
  const auto by_credential = run(manager().open());
  ASSERT_TRUE(by_credential.ok) << by_credential.error;
  EXPECT_EQ(by_credential.value.source.kind, Custody::Source::Kind::credential);
  EXPECT_EQ(by_credential.value.source.credentials_directory, kCredentials);

  files = std::make_shared<MemoryFiles>();
  custody = std::make_shared<MemoryCustody>(files);
  console->type(kPassphrase);
  console->type(kPassphrase);
  ASSERT_TRUE(run(manager().create_with_passphrase()).ok);
  console->type(kPassphrase);
  const auto by_passphrase = run(manager().open());
  ASSERT_TRUE(by_passphrase.ok) << by_passphrase.error;
  EXPECT_EQ(by_passphrase.value.source.kind, Custody::Source::Kind::passphrase);
  ASSERT_NE(by_passphrase.value.source.passphrase, nullptr);
  const auto held = by_passphrase.value.source.passphrase->reveal();
  EXPECT_EQ(std::string(held.begin(), held.end()), kPassphrase);
  EXPECT_EQ(console->prompts.back(), "Lugh master passphrase: ") << "asked once, at the open";
}

TEST_F(KeyringManagerTest, TheMasterKeyIsNeverLogged) {
  const auto key = initialise();
  ASSERT_TRUE(run(manager().open()).ok);
  const auto text = logger->text();
  EXPECT_EQ(text.find(to_hex(key)), std::string::npos);
  EXPECT_EQ(text.find(std::string(key.begin(), key.end())), std::string::npos);
}

TEST_F(KeyringManagerTest, InitNeverReplacesAKeyring) {
  initialise();
  const auto before = files->get("/var/lib/lugh/keyring");

  auto keys = manager();
  const auto again = run(keys.create_for_credential());
  EXPECT_FALSE(again.ok);
  EXPECT_NE(again.error.find("never replaced"), std::string::npos);

  console->type(kPassphrase);
  console->type(kPassphrase);
  EXPECT_FALSE(run(keys.create_with_passphrase()).ok);
  EXPECT_TRUE(console->prompts.empty());
  EXPECT_EQ(custody->created, 1) << "nor its custody";

  EXPECT_EQ(files->get("/var/lib/lugh/keyring"), before);
}

TEST_F(KeyringManagerTest, SaveNewRefusesToReplace) {
  initialise();
  auto keys = manager();
  auto other = Keyring::create(at_rest(), KeyringHeader{MasterKeySource::credential, repeated(1, kKeyringIdBytes), {}, {}}, repeated(2, kMasterKeyBytes));
  EXPECT_FALSE(run(keys.save_new(other.value)).ok);
}

TEST_F(KeyringManagerTest, NoKeyringSaysToRunInit) {
  const auto opened = run(manager().open());
  EXPECT_FALSE(opened.ok);
  EXPECT_NE(opened.error.find("lugh-node init"), std::string::npos);
}

TEST_F(KeyringManagerTest, NotAKeyring) {
  files->put("/var/lib/lugh/keyring", lugh::Bytes{'n', 'o', 'p', 'e'});
  const auto opened = run(manager().open());
  EXPECT_FALSE(opened.ok);
  EXPECT_NE(opened.error.find("is not a Lugh keyring"), std::string::npos);
}

TEST_F(KeyringManagerTest, NoCredentialsDirectory) {
  initialise();
  environment = std::make_shared<MapEnvironment>();
  const auto opened = run(manager().open());
  EXPECT_FALSE(opened.ok);
  EXPECT_NE(opened.error.find("CREDENTIALS_DIRECTORY"), std::string::npos);
  EXPECT_NE(opened.error.find("lugh-master-key"), std::string::npos);
}

TEST_F(KeyringManagerTest, NoCredential) {
  initialise();
  environment->set("CREDENTIALS_DIRECTORY", "/run/credentials/other");
  const auto opened = run(manager().open());
  EXPECT_FALSE(opened.ok);
  EXPECT_NE(opened.error.find("no credential lugh-master-key"), std::string::npos);
}

TEST_F(KeyringManagerTest, ACredentialOfTheWrongLength) {
  initialise();
  files->put("/run/credentials/lugh.service/lugh-master-key", repeated(1, 33));
  const auto opened = run(manager().open());
  EXPECT_FALSE(opened.ok);
  EXPECT_NE(opened.error.find("33 bytes"), std::string::npos);
}

TEST_F(KeyringManagerTest, TheWrongCredential) {
  initialise();
  files->put("/run/credentials/lugh.service/lugh-master-key", repeated(1, kMasterKeyBytes));
  const auto opened = run(manager().open());
  EXPECT_FALSE(opened.ok);
  EXPECT_NE(opened.error.find("does not open"), std::string::npos);
}

TEST_F(KeyringManagerTest, APassphraseKeyring) {
  console->type(kPassphrase);
  console->type(kPassphrase);
  const auto created = run(manager().create_with_passphrase());
  ASSERT_TRUE(created.ok) << created.error;
  EXPECT_EQ(created.value.keyring.header().source, MasterKeySource::custody_passphrase);
  EXPECT_EQ(console->prompts, (std::vector<std::string>{"New master passphrase: ", "Again: "}));
  EXPECT_TRUE(run(files->exists("/var/lib/lugh/keyring")));
  // For the node genesis runs on, which opens the same custody: typed twice here, and not a third time.
  EXPECT_EQ(created.value.source.kind, Custody::Source::Kind::passphrase);
  ASSERT_NE(created.value.source.passphrase, nullptr);
  EXPECT_EQ(custody->open(created.value.source), custody->open(Custody::Source::typed(std::make_shared<const lugh::Secret>(lugh::byte_span(kPassphrase)))));

  console->type(kPassphrase);
  const auto opened = run(manager().open());
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(opened.value.keyring.id_hex(), created.value.keyring.id_hex());

  console->type(kPassphrase + "!");
  const auto wrong = run(manager().open());
  EXPECT_FALSE(wrong.ok);
  EXPECT_NE(wrong.error.find("does not open"), std::string::npos);

  const auto none = run(manager().open());
  EXPECT_FALSE(none.ok);
  EXPECT_NE(none.error.find("none was given"), std::string::npos);
}

TEST_F(KeyringManagerTest, APassphraseThatIsTooShort) {
  console->type("fifteen chars!!");
  const auto created = run(manager().create_with_passphrase());
  EXPECT_FALSE(created.ok);
  EXPECT_NE(created.error.find("16 characters"), std::string::npos);
  EXPECT_FALSE(run(files->exists("/var/lib/lugh/keyring")));
}

TEST_F(KeyringManagerTest, PassphrasesThatDiffer) {
  console->type(kPassphrase);
  console->type(kPassphrase + " ");
  const auto created = run(manager().create_with_passphrase());
  EXPECT_FALSE(created.ok);
  EXPECT_NE(created.error.find("differ"), std::string::npos);
  EXPECT_FALSE(run(files->exists("/var/lib/lugh/keyring")));
  EXPECT_FALSE(custody->exists());
}

TEST_F(KeyringManagerTest, ARotationIsSavedAndReopened) {
  initialise();
  auto keys = manager();
  auto keyring = run(keys.open()).value.keyring;
  ASSERT_TRUE(keyring.rotate(at_rest().entropy, "users").ok);
  ASSERT_TRUE(run(keys.save(keyring)).ok);

  const auto reopened = run(manager().open());
  ASSERT_TRUE(reopened.ok) << reopened.error;
  ASSERT_NE(reopened.value.keyring.current("users"), nullptr);
  EXPECT_EQ(reopened.value.keyring.current("users")->epoch, 1u);
}

// P8.1: a keyring from before custody, at its first start. Custody adopts the credential the keyring
// was opened with, so the install keeps its one credential; the keyring is sealed again under
// custody's key, holding the same data keys, and the file it was is kept beside it.
TEST_F(KeyringManagerTest, AKeyringFromBeforeCustodyMovesUnderItAtItsFirstStart) {
  const auto before = before_custody_by_credential();

  const auto opened = run(manager().open());
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(opened.value.keyring.header().source, MasterKeySource::custody_credential);
  ASSERT_NE(opened.value.keyring.current("users"), nullptr) << "the same data keys";
  EXPECT_EQ(custody->adopted, 1);
  EXPECT_EQ(custody->created, 0) << "adopted, not made: nothing new to seal";
  EXPECT_EQ(files->get("/var/lib/lugh/keyring.pre-custody"), before);
  EXPECT_NE(files->get("/var/lib/lugh/keyring"), before);
  EXPECT_NE(logger->text().find("moved under the node's key custody"), std::string::npos) << logger->text();

  // The next start opens it under custody, with the same credential, and moves nothing again.
  const auto again = run(manager().open());
  ASSERT_TRUE(again.ok) << again.error;
  EXPECT_EQ(again.value.keyring.id_hex(), opened.value.keyring.id_hex());
  EXPECT_EQ(again.value.keyring.current("users")->key, opened.value.keyring.current("users")->key);
  EXPECT_EQ(custody->adopted, 1);
}

// A start that stopped after custody was adopted, before the keyring was sealed again, goes on from
// there: custody is opened, not adopted twice (it is never replaced).
TEST_F(KeyringManagerTest, AMoveThatStoppedPartWayGoesOn) {
  before_custody_by_credential();
  custody->adopt(Custody::Source::credential(kCredentials));

  const auto opened = run(manager().open());
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(opened.value.keyring.header().source, MasterKeySource::custody_credential);
  EXPECT_EQ(custody->adopted, 1);
  EXPECT_NE(logger->text().find("already there"), std::string::npos) << logger->text();
}

// A passphrase keyring from before custody moves the same way, under the passphrase typed at start.
TEST_F(KeyringManagerTest, APassphraseKeyringFromBeforeCustodyMoves) {
  const auto salt = repeated(3, kPassphraseSaltBytes);
  const auto master = lugh::crypto::stretch(password_ports().argon2id, lugh::Secret(lugh::byte_span(kPassphrase)), salt, kCheap, kMasterKeyBytes);
  ASSERT_TRUE(master.ok) << master.error;
  auto keyring = Keyring::create(at_rest(), KeyringHeader{MasterKeySource::passphrase, repeated(1, kKeyringIdBytes), kCheap, salt}, master.value);
  ASSERT_TRUE(keyring.ok) << keyring.error;
  files->put("/var/lib/lugh/keyring", keyring.value.seal(at_rest()).value);

  console->type(kPassphrase);
  const auto opened = run(manager().open());
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(opened.value.keyring.header().source, MasterKeySource::custody_passphrase);
  EXPECT_EQ(opened.value.source.kind, Custody::Source::Kind::passphrase) << "the passphrase it moved under";
  EXPECT_EQ(custody->adopted, 1);

  console->type(kPassphrase);
  const auto again = run(manager().open());
  ASSERT_TRUE(again.ok) << again.error;
  EXPECT_EQ(again.value.keyring.id_hex(), opened.value.keyring.id_hex());
}

// The post-quantum move (Dannan 0.15.0): custody derives the keyring's key through the suite's
// derivation, and a keyring sealed by a release before 0.9 is under the key the earlier one gave. Its
// first start opens it under that key, once, and seals it again under custody's key, holding the same
// data keys; the next start asks for nothing earlier.
TEST_F(KeyringManagerTest, AKeyringUnderTheEarlierDerivationIsSealedAgainAtItsFirstStart) {
  initialise();
  const auto source = Custody::Source::credential(kCredentials);
  const auto before = under_the_earlier_derivation(source);

  const auto opened = run(manager().open());
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(opened.value.keyring.header().source, MasterKeySource::custody_credential);
  ASSERT_NE(opened.value.keyring.current("users"), nullptr) << "the same data keys";
  EXPECT_NE(files->get("/var/lib/lugh/keyring"), before);
  EXPECT_TRUE(Keyring::open(at_rest(), *files->get("/var/lib/lugh/keyring"), custody->open(source)).ok) << "the file is under custody's key now";
  EXPECT_NE(logger->text().find("sealed again"), std::string::npos) << logger->text();

  const auto again = run(manager().open());
  ASSERT_TRUE(again.ok) << again.error;
  EXPECT_EQ(again.value.keyring.id_hex(), opened.value.keyring.id_hex());
  EXPECT_EQ(again.value.keyring.current("users")->key, opened.value.keyring.current("users")->key);
  EXPECT_EQ(custody->opened_earlier, 1) << "asked for once, at the first start";
}

// A keyring under custody's key is opened as it is: nothing earlier is asked for, nothing written.
TEST_F(KeyringManagerTest, AKeyringUnderCustodysKeyIsLeftAsItIs) {
  initialise();
  const auto before = files->get("/var/lib/lugh/keyring");
  const auto writes = files->writes.load();

  ASSERT_TRUE(run(manager().open()).ok);
  EXPECT_EQ(custody->opened_earlier, 0);
  EXPECT_EQ(files->get("/var/lib/lugh/keyring"), before);
  EXPECT_EQ(files->writes.load(), writes);
  EXPECT_EQ(logger->text().find("sealed again"), std::string::npos);
}

// A passphrase keyring goes the same way, under the passphrase typed once at start.
TEST_F(KeyringManagerTest, APassphraseKeyringUnderTheEarlierDerivationIsSealedAgain) {
  console->type(kPassphrase);
  console->type(kPassphrase);
  ASSERT_TRUE(run(manager().create_with_passphrase()).ok);
  const auto source = Custody::Source::typed(std::make_shared<const lugh::Secret>(lugh::byte_span(kPassphrase)));
  under_the_earlier_derivation(source);
  const auto asked = console->prompts.size();

  console->type(kPassphrase);
  const auto opened = run(manager().open());
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(opened.value.keyring.header().source, MasterKeySource::custody_passphrase);
  ASSERT_NE(opened.value.keyring.current("users"), nullptr);
  EXPECT_EQ(console->prompts.size(), asked + 1) << "the passphrase is asked for once, not again for the earlier key";
  EXPECT_TRUE(Keyring::open(at_rest(), *files->get("/var/lib/lugh/keyring"), custody->open(source)).ok);
}

// A keyring neither derivation opens is refused as a wrong key always was, and left as it is.
TEST_F(KeyringManagerTest, AKeyringNeitherDerivationOpensIsRefused) {
  initialise();
  const auto source = Custody::Source::credential(kCredentials);
  auto keyring = Keyring::open(at_rest(), *files->get("/var/lib/lugh/keyring"), custody->open(source));
  ASSERT_TRUE(keyring.ok) << keyring.error;
  ASSERT_TRUE(keyring.value.rekey(at_rest(), keyring.value.header(), repeated(9, kMasterKeyBytes)).ok);
  const auto before = keyring.value.seal(at_rest()).value;
  files->put("/var/lib/lugh/keyring", before);

  const auto opened = run(manager().open());
  EXPECT_FALSE(opened.ok);
  EXPECT_NE(opened.error.find("does not open"), std::string::npos) << opened.error;
  EXPECT_EQ(files->get("/var/lib/lugh/keyring"), before);
  EXPECT_EQ(logger->text().find("sealed again"), std::string::npos);
}

// A sealing again that cannot be written fails the start, saying so, and leaves the keyring as it was:
// a start that went on would leave it for a release that no longer has the earlier derivation. The
// next start, with room to write, does it.
TEST_F(KeyringManagerTest, ASealingAgainThatCannotBeSavedFailsTheStart) {
  initialise();
  const auto before = under_the_earlier_derivation(Custody::Source::credential(kCredentials));

  files->fail_writes = true;
  const auto refused = run(manager().open());
  EXPECT_FALSE(refused.ok);
  EXPECT_NE(refused.error.find("cannot seal the keyring again"), std::string::npos) << refused.error;
  EXPECT_EQ(files->get("/var/lib/lugh/keyring"), before);

  files->fail_writes = false;
  const auto opened = run(manager().open());
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_NE(files->get("/var/lib/lugh/keyring"), before);
}

// An init whose root never reached its credential leaves no custody behind, so it can run again.
TEST_F(KeyringManagerTest, AnInitThatCouldNotSealItsRootLeavesNoCustody) {
  auto keys = manager();
  ASSERT_TRUE(run(keys.create_for_credential()).ok);
  ASSERT_TRUE(custody->exists());
  ASSERT_TRUE(run(keys.discard_new()).ok);
  EXPECT_FALSE(custody->exists());
  EXPECT_TRUE(run(keys.create_for_credential()).ok) << "init runs again";
}

TEST_F(KeyringManagerTest, AFailedWriteSavesNothing) {
  auto keys = manager();
  const auto created = run(keys.create_for_credential());
  files->fail_writes = true;
  EXPECT_FALSE(run(keys.save_new(created.value.keyring)).ok);
  EXPECT_FALSE(run(files->exists("/var/lib/lugh/keyring")));
}

// A passphrase keyring: none typed, or the second time not typed at all, makes nothing; a keyring
// that cannot be written is not made either.
TEST_F(KeyringManagerTest, APassphraseThatIsNotGivenOrCannotBeSaved) {
  EXPECT_FALSE(run(manager().create_with_passphrase()).ok) << "nothing typed";
  console->type(kPassphrase);
  EXPECT_FALSE(run(manager().create_with_passphrase()).ok) << "typed once, not again";
  console->type(kPassphrase);
  console->type(kPassphrase);
  files->fail_writes = true;
  EXPECT_FALSE(run(manager().create_with_passphrase()).ok);
  files->fail_writes = false;
  EXPECT_FALSE(run(files->exists("/var/lib/lugh/keyring")));
}

// What open() refuses: a keyring that cannot be read or is not one, an empty
// $CREDENTIALS_DIRECTORY, and a credential that cannot be read.
TEST_F(KeyringManagerTest, WhatOpenRefuses) {
  initialise();
  const auto keyring = *files->get("/var/lib/lugh/keyring");

  files->put("/var/lib/lugh/keyring", lugh::Bytes{'n', 'o', 't'});
  const auto not_one = run(manager().open());
  EXPECT_FALSE(not_one.ok);
  EXPECT_NE(not_one.error.find("is not a Lugh keyring"), std::string::npos) << not_one.error;
  files->put("/var/lib/lugh/keyring", lugh::Bytes(2 * 1024 * 1024, 0));
  EXPECT_FALSE(run(manager().open()).ok) << "larger than a keyring is";
  files->put("/var/lib/lugh/keyring", keyring);

  environment->set("CREDENTIALS_DIRECTORY", "");
  EXPECT_NE(run(manager().open()).error.find("no $CREDENTIALS_DIRECTORY"), std::string::npos);
  environment->set("CREDENTIALS_DIRECTORY", "/run/credentials/other");
  run(files->make_directory("/run/credentials/other/lugh-master-key"));
  EXPECT_FALSE(run(manager().open()).ok) << "the credential is not a file";
}
