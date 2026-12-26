#
# Lugh - The Directory
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#

# One binary, lugh_tests, flat: <subsystem>_<thing>_test.cpp, with header-only fixtures
# in lugh/test/fixtures/, included as "lugh/test/fixtures/x.h".
add_executable(lugh_tests
    api_app_password_routes_test.cpp
    api_app_routes_test.cpp
    api_audit_routes_test.cpp
    api_concurrency_test.cpp
    api_factor_routes_test.cpp
    api_faults_test.cpp
    api_group_routes_test.cpp
    api_key_routes_test.cpp
    api_policy_routes_test.cpp
    api_privilege_test.cpp
    api_scope_routes_test.cpp
    api_session_routes_test.cpp
    api_user_routes_test.cpp
    apps_app_test.cpp
    apps_shared_app_test.cpp
    apps_test.cpp
    audit_log_test.cpp
    authn_app_passwords_test.cpp
    authn_authenticator_test.cpp
    authn_challenges_test.cpp
    authn_enrolment_links_test.cpp
    authn_factors_test.cpp
    authn_genesis_test.cpp
    authn_password_hash_test.cpp
    authn_passwords_test.cpp
    authn_policy_test.cpp
    authn_register_uses_test.cpp
    authn_totp_test.cpp
    client_access_token_test.cpp
    client_api_test.cpp
    client_dpop_test.cpp
    client_https_test.cpp
    client_jose_test.cpp
    client_key_source_test.cpp
    client_oauth_test.cpp
    client_path_scopes_test.cpp
    client_relying_party_test.cpp
    client_scopes_test.cpp
    client_signing_test.cpp
    client_topics_test.cpp
    client_testing_test.cpp
    client_verifier_test.cpp
    cluster_rig_test.cpp
    core_async_test.cpp
    core_encoding_test.cpp
    core_completion_test.cpp
    core_secret_test.cpp
    core_waits_test.cpp
    crypto_aead_test.cpp
    crypto_argon2_test.cpp
    directory_claimant_test.cpp
    directory_claimed_test.cpp
    directory_entrance_test.cpp
    directory_follower_test.cpp
    directory_image_test.cpp
    directory_late_keeper_test.cpp
    directory_marks_test.cpp
    directory_readiness_test.cpp
    directory_records_test.cpp
    directory_register_space_test.cpp
    directory_shared_records_test.cpp
    directory_three_nodes_test.cpp
    directory_test.cpp
    directory_posix_test.cpp
    http_client_address_test.cpp
    http_forms_test.cpp
    http_health_routes_test.cpp
    http_rate_limiter_test.cpp
    http_router_test.cpp
    http_static_site_test.cpp
    http_outbound_test.cpp
    http_server_test.cpp
    ldap_codec_test.cpp
    ldap_connection_test.cpp
    ldap_operations_test.cpp
    ldap_writes_test.cpp
    merge_record_merge_test.cpp
    keys_held_credential_test.cpp
    keys_keyring_format_test.cpp
    keys_keyring_manager_test.cpp
    keys_keyring_test.cpp
    network_prefix_test.cpp
    oauth_device_grants_test.cpp
    oauth_dpop_test.cpp
    oauth_flow_test.cpp
    oauth_logout_test.cpp
    oauth_metadata_routes_test.cpp
    oauth_issuer_test.cpp
    oauth_refresh_tokens_test.cpp
    oauth_request_test.cpp
    scopes_grants_test.cpp
    scopes_scope_test.cpp
    node_config_test.cpp
    node_store_domain_test.cpp
    oauth_consents_test.cpp
    node_ioc_check_test.cpp
    node_process_api_test.cpp
    node_process_cli_test.cpp
    node_process_client_test.cpp
    node_process_init_test.cpp
    node_process_ldap_test.cpp
    node_process_oauth_test.cpp
    node_process_dashboard_test.cpp
    node_process_factors_test.cpp
    node_process_recover_test.cpp
    node_process_signin_test.cpp
    node_process_tls_test.cpp
    node_process_webauthn_test.cpp
    node_process_shutdown_test.cpp
    session_pre_sessions_test.cpp
    session_reauthentications_test.cpp
    session_recovery_test.cpp
    session_sessions_test.cpp
    signin_pages_test.cpp
    signin_qr_test.cpp
    signin_webauthn_test.cpp
    store_async_test.cpp
    store_contract_test.cpp
    store_faults_test.cpp
    store_log_format_test.cpp
    store_sealed_store_test.cpp
    system_files_test.cpp
    tokens_signing_keys_test.cpp
    webauthn_cbor_test.cpp
    webauthn_ceremony_test.cpp
    webauthn_cose_test.cpp
)

# Dagda's in-process cluster and neutral owner (P8): the rigs Lugh's components move onto.
target_link_libraries(lugh_tests PRIVATE lugh lugh::client_topics dagda::test_fixtures GTest::gtest_main)
# A real LDAP client for the process tests: OpenLDAP's libldap, as SSSD, PAM and most LDAP software
# use (the maintainer, 2026-11-20). Debian's libldap-dev.
find_path(LUGH_LDAP_INCLUDE_DIR ldap.h REQUIRED)
find_library(LUGH_LDAP_LIBRARY ldap REQUIRED)
find_library(LUGH_LBER_LIBRARY lber REQUIRED)
target_include_directories(lugh_tests SYSTEM PRIVATE ${LUGH_LDAP_INCLUDE_DIR})
target_link_libraries(lugh_tests PRIVATE ${LUGH_LDAP_LIBRARY} ${LUGH_LBER_LIBRARY})
if (LUGH_SANITIZE STREQUAL "address")
    target_sources(lugh_tests PRIVATE sanitizer_options.cpp)
elseif (LUGH_SANITIZE STREQUAL "thread")
    # Dannan's list, the stack's one (Dannan 0.11.0 on), compiled in: no copy of it here.
    if (NOT DANNAN_TSAN_SUPPRESSIONS OR NOT EXISTS "${DANNAN_TSAN_SUPPRESSIONS}")
        message(FATAL_ERROR "A TSan build takes Dannan's suppressions (DANNAN_TSAN_SUPPRESSIONS), which Dannan 0.11.0 and later name")
    endif()
    file(READ "${DANNAN_TSAN_SUPPRESSIONS}" LUGH_TSAN_SUPPRESSIONS)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${DANNAN_TSAN_SUPPRESSIONS}")
    configure_file(tsan_suppressions.cpp.in "${CMAKE_CURRENT_BINARY_DIR}/tsan_suppressions.cpp" @ONLY)
    target_sources(lugh_tests PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/tsan_suppressions.cpp")
endif()
# Tests write only inside the build tree (Dannan's TempDir).
target_compile_definitions(lugh_tests PRIVATE DANNAN_TEST_TEMP_ROOT="${PROJECT_BINARY_DIR}/test-tmp")
# The IoC check reads the source tree.
target_compile_definitions(lugh_tests PRIVATE LUGH_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
# The process tests (node_process_*) run the real lugh-node, built first. Dannan's
# ChildProcess puts a child on a pseudo-terminal, which is libutil's on Linux.
add_dependencies(lugh_tests lugh-node)
target_compile_definitions(lugh_tests PRIVATE LUGH_NODE_BINARY="$<TARGET_FILE:lugh-node>")
if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_libraries(lugh_tests PRIVATE util)
endif()
# Every fuzz target, registered with Dannan's harness and run by fuzz_smoke_test.cpp over its seeds
# and thousands of mutations of them, on every gate and in CI: a crash or a finding fails a test
# here before any campaign. Compiled as the fuzz binaries compile them, without the tests' header.
set(LUGH_FUZZ_SOURCES
    ../fuzz/api_request_fuzz.cpp ../fuzz/ber_fuzz.cpp ../fuzz/client_fuzz.cpp ../fuzz/dn_fuzz.cpp ../fuzz/envelope_fuzz.cpp
    ../fuzz/filter_fuzz.cpp ../fuzz/form_fuzz.cpp ../fuzz/jws_fuzz.cpp ../fuzz/keyring_fuzz.cpp ../fuzz/records_fuzz.cpp
    ../fuzz/scope_fuzz.cpp ../fuzz/store_log_fuzz.cpp ../fuzz/webauthn_fuzz.cpp ../fuzz/target.cpp)
target_sources(lugh_tests PRIVATE ${LUGH_FUZZ_SOURCES} fuzz_smoke_test.cpp)
set_source_files_properties(${LUGH_FUZZ_SOURCES} PROPERTIES SKIP_PRECOMPILE_HEADERS ON)
target_link_libraries(lugh_tests PRIVATE dannan::testing)
target_compile_definitions(lugh_tests PRIVATE LUGH_FUZZ_CORPUS="${CMAKE_CURRENT_SOURCE_DIR}/../fuzz/corpus")

target_precompile_headers(lugh_tests
    PRIVATE
        <boost/asio.hpp>
        <boost/beast.hpp>
        <boost/json.hpp>
        <gtest/gtest.h>
)
lugh_flags(lugh_tests)
