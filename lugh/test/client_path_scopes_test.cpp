//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "lugh/client/scopes.h"

using namespace lugh::client;

// Aonbharr's request L1 (2026-12-06) and the matching rule agreed on 2026-12-07: the prefix is
// Aonbharr's normal-form path, compared byte for byte at segment boundaries, never decoded.

TEST(PathScopes, TheGrammar) {
  EXPECT_EQ(decode_path("aonbharr:read:site-1/docs/a"), (PathScope{PathAction::read, "site-1", "/docs/a"}));
  EXPECT_EQ(decode_path("aonbharr:put:a/"), (PathScope{PathAction::put, "a", "/"}));
  EXPECT_EQ(decode_path("aonbharr:delete:a/x/"), (PathScope{PathAction::del, "a", "/x/"}));
  EXPECT_EQ(decode_path("aonbharr:purge:a/x"), (PathScope{PathAction::purge, "a", "/x"}));
  // Escapes are kept as written.
  EXPECT_EQ(decode_path("aonbharr:read:a/x%2Fy")->prefix, "/x%2Fy");
  EXPECT_EQ(decode_path("aonbharr:read:a/%20")->prefix, "/%20");

  EXPECT_FALSE(decode_path("aonbharr:read:a"));  // no prefix
  EXPECT_FALSE(decode_path("aonbharr:del:a/"));  // the action is spelled "delete"
  EXPECT_FALSE(decode_path("aonbharr:write:a/"));
  EXPECT_FALSE(decode_path("aonbharr:read/a/"));
  EXPECT_FALSE(decode_path("lir:read:a/"));
  EXPECT_FALSE(decode_path("Aonbharr:read:a/"));
  EXPECT_FALSE(decode_path("aonbharr:read:a/b c"));  // not a scope word
  EXPECT_FALSE(decode_path("aonbharr:read:a/b\"c"));
}

TEST(PathScopes, TheTenant) {
  EXPECT_TRUE(valid_tenant("a"));
  EXPECT_TRUE(valid_tenant("a-b-0"));
  EXPECT_TRUE(valid_tenant(std::string(63, 'z')));
  EXPECT_FALSE(valid_tenant(""));
  EXPECT_FALSE(valid_tenant(std::string(64, 'z')));
  EXPECT_FALSE(valid_tenant("-a"));
  EXPECT_FALSE(valid_tenant("a-"));
  EXPECT_FALSE(valid_tenant("A"));
  EXPECT_FALSE(valid_tenant("a_b"));
  EXPECT_FALSE(valid_tenant("a.b"));
  EXPECT_FALSE(decode_path("aonbharr:read:/x"));
  EXPECT_FALSE(decode_path("aonbharr:read:-a/x"));
  EXPECT_FALSE(decode_path("aonbharr:read:Site/x"));
}

TEST(PathScopes, ThePrefix) {
  EXPECT_TRUE(valid_path_prefix("/"));
  EXPECT_TRUE(valid_path_prefix("/a/b"));
  EXPECT_TRUE(valid_path_prefix("/a/b/"));
  EXPECT_TRUE(valid_path_prefix("/a:b@c!"));
  EXPECT_TRUE(valid_path_prefix("/.well-known/x"));
  EXPECT_TRUE(valid_path_prefix("/..."));
  EXPECT_TRUE(valid_path_prefix("/a%2Fb"));
  EXPECT_TRUE(valid_path_prefix("/a%2fb"));

  // Empty segments, but for a final '/'.
  EXPECT_FALSE(valid_path_prefix("//"));
  EXPECT_FALSE(valid_path_prefix("/a//b"));
  EXPECT_FALSE(valid_path_prefix("//a"));
  // Dot-segments, escaped or not.
  EXPECT_FALSE(valid_path_prefix("/.."));
  EXPECT_FALSE(valid_path_prefix("/a/../b"));
  EXPECT_FALSE(valid_path_prefix("/a/."));
  EXPECT_FALSE(valid_path_prefix("/./a"));
  EXPECT_FALSE(valid_path_prefix("/%2E%2E/a"));
  EXPECT_FALSE(valid_path_prefix("/.%2e"));
  EXPECT_FALSE(valid_path_prefix("/a/%2E/"));
  // Escapes are two hex digits.
  EXPECT_FALSE(valid_path_prefix("/a%"));
  EXPECT_FALSE(valid_path_prefix("/a%2"));
  EXPECT_FALSE(valid_path_prefix("/a%zz"));
  // It starts with '/'.
  EXPECT_FALSE(valid_path_prefix(""));
  EXPECT_FALSE(valid_path_prefix("a/b"));
}

TEST(PathScopes, EncodeIsDecodeReversed) {
  for (const auto& scope : {PathScope{PathAction::read, "a", "/"}, PathScope{PathAction::put, "site-1", "/docs/x%20y/"}, PathScope{PathAction::del, "b0", "/a"},
                            PathScope{PathAction::purge, "c", "/a%2Fb/c"}}) {
    const auto text = encode_path(scope);
    ASSERT_TRUE(text);
    EXPECT_EQ(decode_path(*text), scope) << *text;
  }
  EXPECT_EQ(encode_path({PathAction::del, "a", "/x"}), "aonbharr:delete:a/x");
  EXPECT_FALSE(encode_path({PathAction::read, "A", "/"}));
  EXPECT_FALSE(encode_path({PathAction::read, "a", "/../x"}));
  EXPECT_FALSE(encode_path({PathAction::read, "a", "x"}));
}

TEST(PathScopes, TheScopeBound) {
  const std::string head = "aonbharr:read:a/";
  const auto at_bound = head + std::string(kMostScopeBytes - head.size(), 'x');
  EXPECT_TRUE(decode_path(at_bound));
  EXPECT_FALSE(decode_path(at_bound + "x"));
  EXPECT_TRUE(encode_path({PathAction::read, "a", "/" + std::string(kMostScopeBytes - head.size(), 'x')}));
  EXPECT_FALSE(encode_path({PathAction::read, "a", "/" + std::string(kMostScopeBytes - head.size() + 1, 'x')}));
}

TEST(PathScopes, APrefixGrantsAtSegmentBoundaries) {
  const std::vector<std::string> scopes = {"aonbharr:read:a/x/y"};
  const auto grants = PathGrants::parse(scopes);
  EXPECT_TRUE(grants.may(PathAction::read, "a", "/x/y"));
  EXPECT_TRUE(grants.may(PathAction::read, "a", "/x/y/"));
  EXPECT_TRUE(grants.may(PathAction::read, "a", "/x/y/z"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/x/yz"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/x/y%20"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/x"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/X/y"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", "x/y"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", ""));
}

TEST(PathScopes, ATrailingSlashGrantsOnlyBelowIt) {
  const std::vector<std::string> scopes = {"aonbharr:read:a/docs/"};
  const auto grants = PathGrants::parse(scopes);
  EXPECT_TRUE(grants.may(PathAction::read, "a", "/docs/"));
  EXPECT_TRUE(grants.may(PathAction::read, "a", "/docs/x"));
  // "/docs" and "/docs/" are two keys in Aonbharr.
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/docs"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/docsx"));
}

TEST(PathScopes, TheRootGrantsTheTenant) {
  const std::vector<std::string> scopes = {"aonbharr:put:a/"};
  const auto grants = PathGrants::parse(scopes);
  EXPECT_TRUE(grants.may(PathAction::put, "a", "/"));
  EXPECT_TRUE(grants.may(PathAction::put, "a", "/any/thing"));
  EXPECT_FALSE(grants.may(PathAction::put, "b", "/any/thing"));
  EXPECT_FALSE(grants.may(PathAction::put, "ab", "/"));
}

TEST(PathScopes, AnEscapeIsComparedAsWritten) {
  // An encoded '/' never makes a segment boundary, and the prefix is never decoded.
  const std::vector<std::string> scopes = {"aonbharr:read:a/x%2Fy"};
  const auto grants = PathGrants::parse(scopes);
  EXPECT_TRUE(grants.may(PathAction::read, "a", "/x%2Fy"));
  EXPECT_TRUE(grants.may(PathAction::read, "a", "/x%2Fy/z"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/x/y"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/x"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/x%2fy"));
}

TEST(PathScopes, EachActionStandsAlone) {
  const std::vector<std::string> scopes = {"aonbharr:put:a/", "aonbharr:purge:a/old"};
  const auto grants = PathGrants::parse(scopes);
  EXPECT_TRUE(grants.may(PathAction::put, "a", "/x"));
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/x"));
  EXPECT_FALSE(grants.may(PathAction::del, "a", "/x"));
  EXPECT_TRUE(grants.may(PathAction::purge, "a", "/old/x"));
  EXPECT_FALSE(grants.may(PathAction::del, "a", "/old/x"));
}

// Aonbharr's admin API has scopes of its own under the same prefix: `aonbharr:read` reads no
// tenant's paths, and is not a malformed path scope.
TEST(PathScopes, TheAdminScopesAreNeitherGrantedNorRefused) {
  const auto grants = PathGrants::parse(std::vector<std::string>{"aonbharr:read", "aonbharr:admin", "aonbharr:tenants.write"});
  EXPECT_TRUE(grants.empty());
  EXPECT_TRUE(grants.refused().empty());
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/"));
  EXPECT_EQ(PathGrants::parse(std::vector<std::string>{"aonbharr:put"}).refused().size(), 1u);
}

TEST(PathScopes, ParseSkipsOthersAndRefusesTheMalformed) {
  const std::vector<std::string> scopes = {"openid", "lir:sub:a/#", "aonbharrx:read:a/", "aonbharr:read:a/../b", "aonbharr:read:a/x", "aonbharr:copy:a/"};
  const auto grants = PathGrants::parse(scopes);
  EXPECT_EQ(grants.granted(), (std::vector<PathScope>{{PathAction::read, "a", "/x"}}));
  ASSERT_EQ(grants.refused().size(), 2u);
  EXPECT_EQ(grants.refused()[0].scope, "aonbharr:read:a/../b");
  EXPECT_EQ(grants.refused()[1].scope, "aonbharr:copy:a/");
  EXPECT_FALSE(grants.may(PathAction::read, "a", "/b"));
  EXPECT_TRUE(PathGrants::parse(std::vector<std::string>{"openid"}).empty());
}
