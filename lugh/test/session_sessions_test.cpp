//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/directory/records.h"
#include "lugh/session/sessions.h"
#include "lugh/test/fixtures/authn_rig.h"

using lugh::Outcome;
using lugh::Status;
using lugh::authn::Assurance;
using lugh::session::Session;
using lugh::session::Sessions;
using std::chrono::hours;

namespace {

class SessionsTest : public ::testing::Test {
 protected:
  std::shared_ptr<Sessions> opened() {
    auto made =
        std::make_shared<Sessions>(rig.store, rig.wall, password_ports().entropy, hmac_sha256(), rig.directory, rig.grants, rig.audit, Sessions::Settings{});
    EXPECT_TRUE(wait_for<Status>([&](lugh::Executor executor, auto done) { made->open(kTestDeadline, executor, done); }).ok);
    return made;
  }

  Sessions::Created create(const std::shared_ptr<Sessions>& in, const std::string& user_id) {
    auto made = wait_for<Outcome<Sessions::Created>>(
        [&](lugh::Executor executor, auto done) { in->create(rig.admin, user_id, Assurance::mfa, {"pwd", "otp"}, kTestDeadline, executor, done); });
    EXPECT_TRUE(made.ok()) << made.message;
    return std::move(made.value);
  }

  void refresh(const std::shared_ptr<Sessions>& in) {
    EXPECT_TRUE(wait_for<Status>([&](lugh::Executor executor, auto done) { in->refresh(kTestDeadline, executor, done); }).ok);
  }

  std::string handle(const Sessions::Created& made) { return std::string(lugh::secret_text(made.handle)); }

  AuthnRig rig;
};

}  // namespace

TEST_F(SessionsTest, AHandleOpensItsSessionAndOnlyThatIsStored) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  const auto made = create(sessions, alice.id);
  EXPECT_EQ(handle(made).size(), 43u);
  EXPECT_EQ(made.session.key, Sessions::key_of(handle(made)));
  EXPECT_EQ(made.session.acr, Assurance::mfa);
  EXPECT_EQ(made.session.amr, (std::vector<std::string>{"pwd", "otp"}));
  EXPECT_NE(made.session.sid, made.session.key);

  const auto found = sessions->find(handle(made));
  ASSERT_TRUE(found);
  EXPECT_EQ(found->user_id, alice.id);
  EXPECT_FALSE(sessions->find(handle(made) + "x"));
  EXPECT_FALSE(sessions->find(""));
  // The store holds the hash, never the handle.
  EXPECT_FALSE(rig.store->get_now(Sessions::kTable, handle(made)));
  EXPECT_TRUE(rig.store->get_now(Sessions::kTable, made.session.key));
}

TEST_F(SessionsTest, TheCsrfTokenIsTheSessionsOwn) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  const auto one = create(sessions, alice.id);
  const auto two = create(sessions, alice.id);
  const auto token = sessions->csrf_token(one.session);
  EXPECT_TRUE(sessions->csrf_ok(one.session, token));
  EXPECT_FALSE(sessions->csrf_ok(two.session, token));
  EXPECT_FALSE(sessions->csrf_ok(one.session, ""));
}

// the maintainer, 2026-11-04: 24 hours idle, 30 days at most.
TEST_F(SessionsTest, IdleAndAbsoluteLifetimes) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  const auto idle = create(sessions, alice.id);
  rig.advance(hours(23));
  EXPECT_TRUE(sessions->find(handle(idle)));
  rig.advance(hours(23));
  EXPECT_TRUE(sessions->find(handle(idle)));
  rig.advance(hours(25));
  EXPECT_FALSE(sessions->find(handle(idle)));

  // Used every 23 hours, so never idle: it still ends at 30 days.
  const auto busy = create(sessions, alice.id);
  int elapsed = 0;
  while (elapsed + 23 < 720) {
    rig.advance(hours(23));
    elapsed += 23;
    ASSERT_TRUE(sessions->find(handle(busy))) << elapsed;
  }
  rig.advance(hours(720 - elapsed) + std::chrono::minutes(1));
  EXPECT_FALSE(sessions->find(handle(busy)));
}

// A session stored by a clock that was fast, the clock then put right: past the allowance it opens
// nothing, and the next refresh ends it, so it does not come back once the time it holds is reached.
TEST_F(SessionsTest, ASessionFromAheadOfTheClockEnds) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  rig.wall.advance(hours(5));
  const auto made = create(sessions, alice.id);
  rig.wall.advance(-hours(5));
  EXPECT_FALSE(sessions->find(handle(made)));
  EXPECT_FALSE(sessions->live_sid(made.session.sid));
  EXPECT_TRUE(sessions->of_user(alice.id).empty());
  EXPECT_FALSE(opened()->find(handle(made))) << "nor after a restart";

  refresh(sessions);
  EXPECT_FALSE(rig.store->get_now(Sessions::kTable, made.session.key));
  rig.advance(hours(5));
  EXPECT_FALSE(sessions->find(handle(made)));
  EXPECT_FALSE(opened()->find(handle(made)));
}

// Either stored time alone: a session made in good time and last used under a fast clock.
TEST_F(SessionsTest, ASessionLastSeenAheadOfTheClockIsRefused) {
  const auto sessions = opened();
  const auto made = create(sessions, rig.person("alice").id);
  rig.wall.advance(hours(5));
  ASSERT_TRUE(sessions->find(handle(made)));
  rig.wall.advance(-hours(5));
  EXPECT_FALSE(sessions->find(handle(made)));
}

// The allowance is 60 seconds: a clock put back by that much signs nobody out, and one second more
// is refused.
TEST_F(SessionsTest, ASmallDifferenceOfClocksSignsNobodyOut) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  const auto within = create(sessions, alice.id);
  rig.wall.advance(-std::chrono::seconds(60));
  EXPECT_TRUE(sessions->live_sid(within.session.sid));
  refresh(sessions);
  EXPECT_TRUE(sessions->find(handle(within)));

  const auto beyond = create(sessions, alice.id);
  rig.wall.advance(-std::chrono::seconds(61));
  EXPECT_FALSE(sessions->live_sid(beyond.session.sid));
  EXPECT_FALSE(sessions->find(handle(beyond)));
}

TEST_F(SessionsTest, SessionsSurviveARestart) {
  const auto alice = rig.person("alice");
  const auto before = opened();
  const auto made = create(before, alice.id);
  const auto again = opened();
  const auto found = again->find(handle(made));
  ASSERT_TRUE(found);
  EXPECT_EQ(found->sid, made.session.sid);
  EXPECT_TRUE(again->csrf_ok(*found, before->csrf_token(made.session)));
}

TEST_F(SessionsTest, SigningOutEndsItAtOnce) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  const auto made = create(sessions, alice.id);
  EXPECT_TRUE(wait_for<Outcome<>>([&](lugh::Executor executor, auto done) { sessions->end(rig.admin, handle(made), kTestDeadline, executor, done); }).ok());
  EXPECT_FALSE(sessions->find(handle(made)));
  EXPECT_FALSE(opened()->find(handle(made)));
  EXPECT_TRUE(rig.audited("session.end"));
  // Ending one that is not there is no error.
  EXPECT_TRUE(wait_for<Outcome<>>([&](lugh::Executor executor, auto done) { sessions->end(rig.admin, handle(made), kTestDeadline, executor, done); }).ok());
}

// A session signed out while the store refuses to remove its record ends at once all the same,
// and its record is removed again at the next refresh, so a restart does not read it back in.
TEST_F(SessionsTest, AnEndedSessionTheStoreKeptIsRemovedAgain) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  const auto made = create(sessions, alice.id);
  const auto end = [&](const Sessions::Created& which) {
    return wait_for<Outcome<>>([&](lugh::Executor executor, auto done) { sessions->end(rig.admin, handle(which), kTestDeadline, executor, done); });
  };
  rig.store->fail_writes(Sessions::kTable, lugh::store::StoreError::failed);
  EXPECT_TRUE(end(made).ok());
  EXPECT_FALSE(sessions->find(handle(made)));
  ASSERT_TRUE(rig.store->get_now(Sessions::kTable, made.session.key)) << "the store kept it";
  EXPECT_TRUE(opened()->find(handle(made))) << "what a restart now would read back";

  // Refused again: kept for the next refresh, which removes it.
  rig.store->fail_writes(Sessions::kTable, lugh::store::StoreError::failed);
  refresh(sessions);
  EXPECT_TRUE(rig.store->get_now(Sessions::kTable, made.session.key));
  refresh(sessions);
  EXPECT_FALSE(rig.store->get_now(Sessions::kTable, made.session.key));
  EXPECT_FALSE(opened()->find(handle(made)));

  // One the store will not remove is forgotten once it could no longer be live: its record,
  // read back in, signs no one in.
  const auto stuck = create(sessions, alice.id);
  rig.store->fail_writes(Sessions::kTable, lugh::store::StoreError::failed, 1000);
  EXPECT_TRUE(end(stuck).ok());
  rig.advance(hours(24 * 30) + hours(1));
  refresh(sessions);
  rig.store->fail_writes(Sessions::kTable, lugh::store::StoreError::failed, 0);
  refresh(sessions);
  EXPECT_TRUE(rig.store->get_now(Sessions::kTable, stuck.session.key)) << "no longer tried";
  EXPECT_FALSE(opened()->find(handle(stuck)));
}

// The scopes a session carries follow its user's groups at the next refresh, and a disabled or
// removed user's sessions end then.
TEST_F(SessionsTest, RefreshFollowsTheDirectory) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  const auto bob = rig.person("bob");
  const auto staff = wait_for<Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
                       rig.directory->create_group(rig.admin, "staff", "", kTestDeadline, executor, done);
                     }).value;
  ASSERT_TRUE(wait_for<Outcome<lugh::scopes::Granted>>([&](lugh::Executor executor, auto done) {
                rig.grants->group_set(rig.admin, staff.id, {"lugh:audit.read"}, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  ASSERT_TRUE(wait_for<Outcome<>>([&](lugh::Executor executor, auto done) {
                rig.directory->add_member(rig.admin, staff.id, alice.id, kTestDeadline, executor, done);
              }).ok());

  const auto made = create(sessions, alice.id);
  EXPECT_EQ(made.session.scopes, std::vector<std::string>{"lugh:audit.read"});
  const auto other = create(sessions, bob.id);

  ASSERT_TRUE(wait_for<Outcome<>>([&](lugh::Executor executor, auto done) {
                rig.directory->remove_member(rig.admin, staff.id, alice.id, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(sessions->find(handle(made))->scopes, std::vector<std::string>{"lugh:audit.read"});
  refresh(sessions);
  EXPECT_TRUE(sessions->find(handle(made))->scopes.empty());
  // And the store agrees, after a restart.
  EXPECT_TRUE(opened()->find(handle(made))->scopes.empty());

  ASSERT_TRUE(wait_for<Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
                rig.directory->disable_user(rig.admin, bob.id, true, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  EXPECT_TRUE(sessions->find(handle(other)));
  refresh(sessions);
  EXPECT_FALSE(sessions->find(handle(other)));
  EXPECT_TRUE(sessions->find(handle(made)));
}

// Two people were given one name on nodes that could not reach each other: whoever lost it is signed out, and the log does not say an
// administrator did it.
TEST_F(SessionsTest, WhoeverLostTheirNameIsSignedOut) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  const auto bob = rig.person("bob");
  const auto hers = create(sessions, alice.id);
  const auto his = create(sessions, bob.id);
  rig.shared.edit_user(alice.id, [](auto& user, auto stamp) { user.name.lose(stamp); });
  refresh(sessions);
  EXPECT_FALSE(sessions->find(handle(hers)));
  EXPECT_FALSE(opened()->find(handle(hers))) << "nor after a restart";
  EXPECT_TRUE(sessions->find(handle(his)));

  std::string why;
  for (const auto& entry : audit_entries(rig.audit, 1, 1000)) {
    if (entry.event.action == "session.end" && entry.event.subject == alice.id) why = entry.event.detail;
  }
  EXPECT_EQ(why, "another record has the user's name, sid " + hers.session.sid);
}

TEST(SessionRecord, RoundTripsAndRefusesWhatEncodingWouldNotMake) {
  Session session;
  session.user_id = "u";
  session.sid = "s";
  session.acr = Assurance::mfa;
  session.amr = {"pwd", "otp"};
  session.auth_time = 1;
  session.created = 2;
  session.last_seen = 3;
  session.csrf = lugh::SecureBuffer(32, 7);
  session.scopes = {"openid"};
  session.apps = {"client-a", "client-b"};
  const auto bytes = Sessions::encode(session);
  const auto back = Sessions::decode(bytes);
  ASSERT_TRUE(back);
  EXPECT_EQ(back->amr, session.amr);
  EXPECT_EQ(back->csrf, session.csrf);
  EXPECT_EQ(back->scopes, session.scopes);
  EXPECT_EQ(back->apps, session.apps);

  auto longer = bytes;
  longer.push_back(0);
  EXPECT_FALSE(Sessions::decode(longer));
  auto format = bytes;
  format[0] = 3;
  EXPECT_FALSE(Sessions::decode(format));
}

// Each closed field of the stored record refuses what encoding never writes. The offsets are a
// record's with a one-byte user and sid and no amr: the format, two strings (a u32 length and
// its bytes), the acr, the amr count, three u64s, the CSRF blob, then the scope and app counts.
TEST(SessionRecord, AFieldOutOfRangeIsRefused) {
  Session session;
  session.user_id = "u";
  session.sid = "s";
  session.acr = Assurance::mfa;
  session.csrf = lugh::SecureBuffer(32, 7);
  const auto bytes = Sessions::encode(session);
  ASSERT_EQ(bytes.size(), 84u);
  ASSERT_TRUE(Sessions::decode(bytes));
  ASSERT_EQ(bytes[11], static_cast<unsigned char>(Assurance::mfa));

  const auto changed = [&](std::size_t offset, unsigned char value) {
    auto out = bytes;
    out[offset] = value;
    return Sessions::decode(out);
  };
  EXPECT_FALSE(changed(11, 0)) << "acr below pwd";
  EXPECT_FALSE(changed(11, 4)) << "acr beyond phr";
  EXPECT_FALSE(changed(15, 9)) << "more than eight methods";
  EXPECT_FALSE(changed(43, 31)) << "a CSRF secret that is not 32 bytes";
  EXPECT_FALSE(changed(77, 0x01)) << "more than 4096 scopes";
  EXPECT_FALSE(changed(81, 0x01)) << "more than 4096 applications";

  // Format 1 had no applications: read, with none.
  auto first = bytes;
  first[0] = 1;
  first.resize(first.size() - 4);
  const auto old = Sessions::decode(first);
  ASSERT_TRUE(old);
  EXPECT_TRUE(old->apps.empty());
}

// The store failing at each step: a session is never made, read or noted on a guess.
TEST_F(SessionsTest, WhenTheStoreCannotAnswer) {
  using lugh::store::StoreError;
  const auto alice = rig.person("alice");
  const auto sessions = opened();
  const auto creating = [&] {
    return wait_for<Outcome<Sessions::Created>>(
        [&](lugh::Executor executor, auto done) { sessions->create(rig.admin, alice.id, Assurance::mfa, {"pwd"}, kTestDeadline, executor, done); });
  };
  rig.shared.spoil();
  EXPECT_FALSE(creating().ok()) << "the scopes could not be read";
  rig.shared.mend();
  rig.store->fail_writes(Sessions::kTable, StoreError::failed);
  EXPECT_EQ(creating().fault, lugh::Fault::failed);
  EXPECT_TRUE(sessions->of_user(alice.id).empty());

  // Opening: the table unreadable, or a record in it that does not decode.
  auto unopened =
      std::make_shared<Sessions>(rig.store, rig.wall, password_ports().entropy, hmac_sha256(), rig.directory, rig.grants, rig.audit, Sessions::Settings{});
  rig.store->fail_reads(Sessions::kTable);
  EXPECT_FALSE(wait_for<Status>([&](lugh::Executor executor, auto done) { unopened->open(kTestDeadline, executor, done); }).ok);
  ASSERT_TRUE(rig.store->put_now(Sessions::kTable, "garbled", std::vector<unsigned char>{9, 9, 9}).ok());
  const auto garbled = wait_for<Status>([&](lugh::Executor executor, auto done) { unopened->open(kTestDeadline, executor, done); });
  EXPECT_FALSE(garbled.ok);
  EXPECT_NE(garbled.error.find("garbled"), std::string::npos);
  ASSERT_TRUE(rig.store->remove_now(Sessions::kTable, "garbled").ok());
}

// The session's own record of the applications signed in through it, for their logout: noted once,
// retried past a refresh writing at the same moment, and refused for a session that has ended.
TEST_F(SessionsTest, NotingAnApplication) {
  using lugh::store::StoreError;
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  const auto made = create(sessions, alice.id);
  const auto note = [&](const std::string& key) {
    return wait_for<Outcome<>>([&](lugh::Executor executor, auto done) { sessions->note_app(key, "client-a", kTestDeadline, executor, done); });
  };
  EXPECT_EQ(note("no-such-session").fault, lugh::Fault::not_found);

  rig.store->fail_reads(Sessions::kTable);
  EXPECT_EQ(note(made.session.key).fault, lugh::Fault::failed);
  rig.store->fail_writes(Sessions::kTable, StoreError::failed);
  EXPECT_EQ(note(made.session.key).fault, lugh::Fault::failed);
  rig.store->fail_writes(Sessions::kTable, StoreError::conflict, 4);
  EXPECT_EQ(note(made.session.key).fault, lugh::Fault::failed) << "four tries, each beaten";
  rig.store->fail_writes(Sessions::kTable, StoreError::conflict, 2);
  EXPECT_TRUE(note(made.session.key).ok()) << "beaten twice, then written";
  EXPECT_EQ(sessions->find(handle(made))->apps, std::vector<std::string>{"client-a"});
  EXPECT_TRUE(note(made.session.key).ok()) << "noted already";
  EXPECT_EQ(Sessions::decode(rig.store->get_now(Sessions::kTable, made.session.key)->value)->apps, std::vector<std::string>{"client-a"});

  // Held in memory, and gone from the store: ended.
  const auto other = create(sessions, alice.id);
  ASSERT_TRUE(rig.store->remove_now(Sessions::kTable, other.session.key).ok());
  EXPECT_EQ(note(other.session.key).fault, lugh::Fault::not_found);
}

// A refresh that cannot read the directory leaves the session as it was, to be tried again; one
// whose user is gone ends it.
TEST_F(SessionsTest, ARefreshThatCannotReadLeavesTheSession) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  const auto made = create(sessions, alice.id);
  rig.shared.spoil();
  refresh(sessions);
  EXPECT_TRUE(sessions->find(handle(made)));
  rig.shared.mend();

  ASSERT_TRUE(wait_for<Outcome<>>([&](lugh::Executor executor, auto done) {
                rig.directory->remove_user(rig.admin, alice.id, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  refresh(sessions);
  EXPECT_FALSE(sessions->find(handle(made)));
}

// A handle longer than any made is no handle; a session whose record is already gone ends with
// nothing to remove again; and a refresh whose write fails keeps the session, writing next time.
TEST_F(SessionsTest, AnEndWithNothingStoredAndARefreshThatCannotWrite) {
  const auto sessions = opened();
  const auto alice = rig.person("alice");
  EXPECT_FALSE(sessions->find(std::string(129, 'h')));

  const auto gone = create(sessions, alice.id);
  ASSERT_TRUE(rig.store->remove_now(Sessions::kTable, gone.session.key).ok());
  EXPECT_TRUE(wait_for<Outcome<>>([&](lugh::Executor executor, auto done) { sessions->end(rig.admin, handle(gone), kTestDeadline, executor, done); }).ok());
  EXPECT_FALSE(sessions->find(handle(gone)));
  refresh(sessions);
  EXPECT_FALSE(rig.store->get_now(Sessions::kTable, gone.session.key)) << "nothing was kept to remove again";

  const auto made = create(sessions, alice.id);
  rig.advance(std::chrono::minutes(1));
  ASSERT_TRUE(sessions->find(handle(made)));
  const auto version = rig.store->get_now(Sessions::kTable, made.session.key)->version;
  rig.store->fail_writes(Sessions::kTable, lugh::store::StoreError::failed);
  refresh(sessions);
  EXPECT_TRUE(sessions->find(handle(made))) << "kept";
  EXPECT_EQ(rig.store->get_now(Sessions::kTable, made.session.key)->version, version);
  refresh(sessions);
  EXPECT_GT(rig.store->get_now(Sessions::kTable, made.session.key)->version, version) << "written next time";
}
