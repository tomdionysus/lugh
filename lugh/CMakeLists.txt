#
# Lugh - The Directory
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#

# lugh_client (P10): what a relying party links to verify Lugh's tokens and speak to a Lugh
# cluster, exported as lugh::client. It depends on Dannan, Boost and OpenSSL and nothing of
# the node's. Boost.JSON's compiled part is Dannan's, carried once in libdannan
# (dannan/json/json.h); lugh_client uses Boost.JSON's headers and links dannan::dannan only, so a
# process with Lugh and another project of the stack carries it once.
add_library(lugh_client STATIC
    client/access_token.cpp
    client/api_client.cpp
    client/dpop.cpp
    client/https.cpp
    client/id_token.cpp
    client/jose.cpp
    client/key_source.cpp
    client/oauth_client.cpp
    client/relying_party.cpp
    client/scopes.cpp
    client/signing.cpp
    client/testing.cpp
    client/verifier.cpp
)
add_library(lugh::client ALIAS lugh_client)
set_target_properties(lugh_client PROPERTIES EXPORT_NAME client)

target_include_directories(lugh_client
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/generated>
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(lugh_client
    PUBLIC
        dannan::dannan
        Boost::headers
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
)

lugh_flags(lugh_client)

# lugh::client_topics: a broker's checks against TopicGrants, on Lir's MQTT codec, apart so
# that a relying party which is no broker links no MQTT. Built wherever Lir is: the node does
# not link it, so a package build without its tests needs no Lir.
if (TARGET lir::mqtt)
    add_library(lugh_client_topics STATIC
        client/topics.cpp
    )
    add_library(lugh::client_topics ALIAS lugh_client_topics)
    set_target_properties(lugh_client_topics PROPERTIES EXPORT_NAME client_topics)
    target_link_libraries(lugh_client_topics
        PUBLIC
            lugh_client
            lir::mqtt
    )
    lugh_flags(lugh_client_topics)
endif()

# lugh-dev and lugh-topics-dev (0.8.0): what a relying party links in place of building Lugh,
# found by find_package(lugh), the topics as a component. Static, position-independent, so a
# plugin's shared object can take it. The public headers are lugh/include's and the two core
# headers they name.
if (LUGH_INSTALL_CLIENT)
    include(CMakePackageConfigHelpers)
    set(LUGH_CMAKEDIR "${CMAKE_INSTALL_LIBDIR}/cmake/lugh")

    install(TARGETS lugh_client EXPORT lughClientTargets ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
    install(DIRECTORY include/lugh/client DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/lugh" FILES_MATCHING PATTERN "*.h" PATTERN "topics.h" EXCLUDE)
    install(FILES core/completion.h core/outcome.h DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/lugh/core")
    install(EXPORT lughClientTargets NAMESPACE lugh:: DESTINATION "${LUGH_CMAKEDIR}")

    configure_package_config_file("${PROJECT_SOURCE_DIR}/cmake/lughConfig.cmake.in" "${PROJECT_BINARY_DIR}/lughConfig.cmake"
                                  INSTALL_DESTINATION "${LUGH_CMAKEDIR}")
    # Before 1.0.0 a minor release may change the interface, so a consumer is held to the minor.
    write_basic_package_version_file("${PROJECT_BINARY_DIR}/lughConfigVersion.cmake" COMPATIBILITY SameMinorVersion)
    install(FILES "${PROJECT_BINARY_DIR}/lughConfig.cmake" "${PROJECT_BINARY_DIR}/lughConfigVersion.cmake" DESTINATION "${LUGH_CMAKEDIR}")

    if (TARGET lugh_client_topics)
        install(TARGETS lugh_client_topics EXPORT lughTopicsTargets ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
        install(FILES include/lugh/client/topics.h DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/lugh/client")
        install(EXPORT lughTopicsTargets NAMESPACE lugh:: DESTINATION "${LUGH_CMAKEDIR}")
    endif()
endif()

if (NOT LUGH_BUILD_NODE)
    return()
endif()

# The library: the service minus its main(), linked by lugh-node, the tests and the fuzz
# targets. Listed, not globbed: a file added without a line here should fail to link, not
# be found by accident. Included from the repository root as "lugh/<subsystem>/x.h".
add_library(lugh STATIC
    api/app_password_routes.cpp
    api/app_routes.cpp
    api/audit_routes.cpp
    api/key_routes.cpp
    api/ldap_routes.cpp
    api/me_routes.cpp
    api/factor_routes.cpp
    api/group_routes.cpp
    api/policy_routes.cpp
    api/scope_routes.cpp
    api/session_routes.cpp
    api/user_routes.cpp
    apps/app.cpp
    apps/apps.cpp
    apps/shared_app.cpp
    audit/audit_log.cpp
    authn/app_passwords.cpp
    authn/authenticator.cpp
    authn/challenges.cpp
    authn/enrolment_links.cpp
    authn/factors.cpp
    authn/genesis.cpp
    authn/password_hash.cpp
    authn/passwords.cpp
    authn/policy.cpp
    authn/register_uses.cpp
    authn/totp.cpp
    crypto/aead.cpp
    directory/changes.cpp
    directory/claimant.cpp
    directory/claimed.cpp
    directory/directory.cpp
    directory/follower.cpp
    directory/image.cpp
    directory/late_keeper.cpp
    directory/records.cpp
    directory/posix_numbers.cpp
    directory/readiness.cpp
    directory/register_space.cpp
    directory/shared_access.cpp
    directory/shared_records.cpp
    directory/stamps.cpp
    http/client_address.cpp
    http/forms.cpp
    http/health_routes.cpp
    http/http_server.cpp
    http/outbound.cpp
    http/router.cpp
    http/static_site.cpp
    ldap/authz.cpp
    ldap/ber.cpp
    ldap/connection.cpp
    ldap/dn.cpp
    ldap/filter.cpp
    ldap/ldap_server.cpp
    ldap/messages.cpp
    ldap/operations.cpp
    ldap/tree.cpp
    ldap/writes.cpp
    merge/record_merge.cpp
    keys/custody.cpp
    keys/held_credential.cpp
    keys/keyring.cpp
    keys/keyring_format.cpp
    keys/keyring_manager.cpp
    scopes/grants.cpp
    scopes/reach.cpp
    scopes/scope.cpp
    node/config.cpp
    node/store_domain.cpp
    oauth/client_auth.cpp
    oauth/consents.cpp
    oauth/device_grants.cpp
    oauth/dpop.cpp
    oauth/backchannel.cpp
    oauth/flow_routes.cpp
    oauth/logout_routes.cpp
    oauth/issuer.cpp
    oauth/metadata_routes.cpp
    oauth/refresh_tokens.cpp
    oauth/request.cpp
    store/log_format.cpp
    session/pre_sessions.cpp
    session/reauthentications.cpp
    session/recovery.cpp
    session/session_callers.cpp
    session/sessions.cpp
    signin/html.cpp
    signin/pages.cpp
    signin/qr.cpp
    store/sealed_store.cpp
    system/system_console.cpp
    system/system_files.cpp
    tokens/signing_keys.cpp
    webauthn/cbor.cpp
    webauthn/ceremony.cpp
    webauthn/cose.cpp
)

target_include_directories(lugh
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/generated>
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>
)

target_link_libraries(lugh
    PUBLIC
        lugh_client
        dannan::dannan
        dagda::dagda
        Boost::headers
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
)

# Every source parses the same Boost headers before a line of ours; precompiling them is
# what keeps a build of many small files from being slower than a few large ones.
target_precompile_headers(lugh
    PRIVATE
        <boost/asio.hpp>
        <boost/beast.hpp>
        <boost/json.hpp>
)

lugh_flags(lugh)

# GCC 14 at -O2 reports Boost.Asio's own awaitable frame as freed by a mismatched delete, in the
# one file whose coroutines it inlines so: a false report (Asio allocates and frees the frame
# with its own pair). The frozen store goes at P8.8, and the exception with it.
set_source_files_properties(store/sealed_store.cpp PROPERTIES COMPILE_OPTIONS "$<$<CXX_COMPILER_ID:GNU>:-Wno-mismatched-new-delete>")
