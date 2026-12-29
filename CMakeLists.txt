cmake_minimum_required(VERSION 3.25)

project(SmartHTTPAuth
    VERSION 0.1.3
    DESCRIPTION "Forward-auth sidecar for nginx/Traefik"
    HOMEPAGE_URL "https://github.com/Jianyin-Li/SmartHTTPAuth"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(GNUInstallDirs)

# Runtime PO catalogs: the build tree points at the checked-out po/ directory,
# installed binaries fall back to the shared data directory below.
set(SHA_PO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/po")
set(SHA_INSTALL_PO_DIR "${CMAKE_INSTALL_FULL_DATADIR}/smart-http-auth/po")

option(SHA_BUILD_TESTS "Build tests" ON)

find_package(tomlplusplus CONFIG QUIET)

find_path(ARGON2_INCLUDE_DIR argon2.h)
find_library(ARGON2_LIBRARY argon2)
if(NOT ARGON2_LIBRARY)
    message(FATAL_ERROR "libargon2 not found; install libargon2-dev")
endif()

find_path(SQLITE3_INCLUDE_DIR sqlite3.h)
find_library(SQLITE3_LIBRARY sqlite3)
if(NOT SQLITE3_LIBRARY)
    message(FATAL_ERROR "libsqlite3 not found; install libsqlite3-dev")
endif()

find_path(MARIADB_INCLUDE_DIR mysql.h PATH_SUFFIXES mariadb)
find_library(MARIADB_LIBRARY mariadb)
if(NOT MARIADB_LIBRARY)
    message(FATAL_ERROR "libmariadb not found; install libmariadb-dev")
endif()

find_package(PostgreSQL REQUIRED)

find_package(Boost 1.74 REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS Crypto SSL)
find_package(Threads REQUIRED)

# Optional: verify legacy bcrypt hashes. Linux libc6-dev pulls libcrypt-dev
# in, so this is normally available; without it bcrypt stays unsupported.
find_library(CRYPT_LIBRARY crypt)

add_library(sha_core STATIC
    src/admin.cpp
    src/auth.cpp
    src/cbor.cpp
    src/cli.cpp
    src/config.cpp
    src/crypto.cpp
    src/db_mysql.cpp
    src/db_postgres.cpp
    src/db_sqlite.cpp
    src/expression.cpp
    src/http_client.cpp
    src/i18n.cpp
    src/json.cpp
    src/log.cpp
    src/metrics.cpp
    src/mfa.cpp
    src/oauth.cpp
    src/otp.cpp
    src/policy.cpp
    src/rate_limit.cpp
    src/runtime.cpp
    src/secret_box.cpp
    src/server.cpp
    src/session.cpp
    src/smtp.cpp
    src/store_system.cpp
    src/store_users.cpp
    src/system_cli.cpp
    src/ticket.cpp
    src/user_cli.cpp
    src/users.cpp
    src/webauthn.cpp
)

target_include_directories(sha_core PUBLIC src)
target_compile_definitions(sha_core PUBLIC SHA_VERSION="${PROJECT_VERSION}")
target_compile_definitions(sha_core PRIVATE
    SHA_PO_DIR="${SHA_PO_DIR}"
    SHA_INSTALL_PO_DIR="${SHA_INSTALL_PO_DIR}")
target_compile_options(sha_core PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(sha_core PUBLIC ${ARGON2_LIBRARY} ${SQLITE3_LIBRARY} ${MARIADB_LIBRARY}
    PostgreSQL::PostgreSQL OpenSSL::Crypto OpenSSL::SSL Boost::headers Threads::Threads)
if(CRYPT_LIBRARY)
    target_link_libraries(sha_core PUBLIC ${CRYPT_LIBRARY})
    target_compile_definitions(sha_core PRIVATE SHA_HAVE_CRYPT=1)
else()
    message(WARNING "libcrypt not found; bcrypt hashes will be reported as unsupported")
endif()
if(MARIADB_INCLUDE_DIR)
    target_include_directories(sha_core PRIVATE ${MARIADB_INCLUDE_DIR})
endif()

if(TARGET tomlplusplus::tomlplusplus)
    target_link_libraries(sha_core PUBLIC tomlplusplus::tomlplusplus)
endif()

add_executable(smart-http-auth src/main.cpp)
target_link_libraries(smart-http-auth PRIVATE sha_core)

install(TARGETS smart-http-auth RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY po/ DESTINATION ${CMAKE_INSTALL_DATADIR}/smart-http-auth/po
        FILES_MATCHING PATTERN "*.po")

if(SHA_BUILD_TESTS)
    enable_testing()

    add_executable(sha_i18n_test tests/i18n_test.cpp)
    target_link_libraries(sha_i18n_test PRIVATE sha_core)
    target_compile_options(sha_i18n_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME i18n COMMAND sha_i18n_test)

    add_executable(sha_cli_test tests/cli_test.cpp)
    target_link_libraries(sha_cli_test PRIVATE sha_core)
    target_compile_options(sha_cli_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME cli COMMAND sha_cli_test)

    add_executable(sha_user_cli_test tests/user_cli_test.cpp)
    target_link_libraries(sha_user_cli_test PRIVATE sha_core)
    target_compile_options(sha_user_cli_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME user_cli COMMAND sha_user_cli_test)

    add_executable(sha_system_cli_test tests/system_cli_test.cpp)
    target_link_libraries(sha_system_cli_test PRIVATE sha_core)
    target_compile_options(sha_system_cli_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME system_cli COMMAND sha_system_cli_test)

    add_executable(sha_policy_test tests/policy_test.cpp)
    target_link_libraries(sha_policy_test PRIVATE sha_core)
    target_compile_options(sha_policy_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME policy COMMAND sha_policy_test)

    add_executable(sha_expression_test tests/expression_test.cpp)
    target_link_libraries(sha_expression_test PRIVATE sha_core)
    target_compile_options(sha_expression_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME expression COMMAND sha_expression_test)

    add_executable(sha_log_test tests/log_test.cpp)
    target_link_libraries(sha_log_test PRIVATE sha_core)
    target_compile_options(sha_log_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME log COMMAND sha_log_test)

    add_executable(sha_config_test tests/config_test.cpp)
    target_link_libraries(sha_config_test PRIVATE sha_core)
    target_compile_options(sha_config_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME config COMMAND sha_config_test)

    add_executable(sha_crypto_test tests/crypto_test.cpp)
    target_link_libraries(sha_crypto_test PRIVATE sha_core)
    target_compile_options(sha_crypto_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME crypto COMMAND sha_crypto_test)

    add_executable(sha_users_test tests/users_test.cpp)
    target_link_libraries(sha_users_test PRIVATE sha_core)
    target_compile_options(sha_users_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME users COMMAND sha_users_test)

    add_executable(sha_store_test tests/store_test.cpp)
    target_link_libraries(sha_store_test PRIVATE sha_core)
    target_compile_options(sha_store_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME store COMMAND sha_store_test)

    add_executable(sha_session_test tests/session_test.cpp)
    target_link_libraries(sha_session_test PRIVATE sha_core)
    target_compile_options(sha_session_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME session COMMAND sha_session_test)

    add_executable(sha_auth_test tests/auth_test.cpp)
    target_link_libraries(sha_auth_test PRIVATE sha_core)
    target_compile_options(sha_auth_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME auth COMMAND sha_auth_test)

    add_executable(sha_server_test tests/server_test.cpp)
    target_link_libraries(sha_server_test PRIVATE sha_core)
    target_compile_options(sha_server_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME server COMMAND sha_server_test)

    add_executable(sha_otp_test tests/otp_test.cpp)
    target_link_libraries(sha_otp_test PRIVATE sha_core)
    target_compile_options(sha_otp_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME otp COMMAND sha_otp_test)

    add_executable(sha_secret_box_test tests/secret_box_test.cpp)
    target_link_libraries(sha_secret_box_test PRIVATE sha_core)
    target_compile_options(sha_secret_box_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME secret_box COMMAND sha_secret_box_test)

    add_executable(sha_mfa_test tests/mfa_test.cpp)
    target_link_libraries(sha_mfa_test PRIVATE sha_core)
    target_compile_options(sha_mfa_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME mfa COMMAND sha_mfa_test)

    add_executable(sha_ticket_test tests/ticket_test.cpp)
    target_link_libraries(sha_ticket_test PRIVATE sha_core)
    target_compile_options(sha_ticket_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME ticket COMMAND sha_ticket_test)

    add_executable(sha_smtp_test tests/smtp_test.cpp)
    target_link_libraries(sha_smtp_test PRIVATE sha_core)
    target_compile_options(sha_smtp_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME smtp COMMAND sha_smtp_test)
    set_tests_properties(smtp PROPERTIES TIMEOUT 60)

    add_executable(sha_runtime_test tests/runtime_test.cpp)
    target_link_libraries(sha_runtime_test PRIVATE sha_core)
    target_compile_options(sha_runtime_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME runtime COMMAND sha_runtime_test)

    add_executable(sha_admin_test tests/admin_test.cpp)
    target_link_libraries(sha_admin_test PRIVATE sha_core)
    target_compile_options(sha_admin_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME admin COMMAND sha_admin_test)

    add_executable(sha_oauth_test tests/oauth_test.cpp)
    target_link_libraries(sha_oauth_test PRIVATE sha_core)
    target_compile_options(sha_oauth_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME oauth COMMAND sha_oauth_test)
    set_tests_properties(oauth PROPERTIES TIMEOUT 60)

    add_executable(sha_webauthn_test tests/webauthn_test.cpp)
    target_link_libraries(sha_webauthn_test PRIVATE sha_core)
    target_compile_options(sha_webauthn_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME webauthn COMMAND sha_webauthn_test)

    # The helper is plain ECMAScript. CI installs Node but not njs, so the same
    # harness runs under Node there; njs can run it too (see contrib/njs).
    find_program(NODE_EXECUTABLE node)
    if(NODE_EXECUTABLE)
        add_test(NAME njs_helper
                 COMMAND ${NODE_EXECUTABLE}
                         ${CMAKE_CURRENT_SOURCE_DIR}/contrib/njs/test/smart-http-auth.test.js)
        set_tests_properties(njs_helper PROPERTIES TIMEOUT 60
            ENVIRONMENT "SHA_TICKET_DIR=${CMAKE_CURRENT_BINARY_DIR}/njs-test")
    endif()
endif()
