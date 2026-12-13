cmake_minimum_required(VERSION 3.25)

project(SmartHTTPAuth
    VERSION 0.1.0
    DESCRIPTION "Forward-auth sidecar for nginx/Traefik"
    HOMEPAGE_URL "https://github.com/Jianyin-Li/SmartHTTPAuth"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SHA_BUILD_TESTS "Build tests" ON)

find_package(tomlplusplus CONFIG QUIET)

add_library(sha_core STATIC
    src/cli.cpp
    src/config.cpp
    src/policy.cpp
)

target_include_directories(sha_core PUBLIC src)
target_compile_definitions(sha_core PUBLIC SHA_VERSION="${PROJECT_VERSION}")
target_compile_options(sha_core PRIVATE -Wall -Wextra -Wpedantic)

if(TARGET tomlplusplus::tomlplusplus)
    target_link_libraries(sha_core PUBLIC tomlplusplus::tomlplusplus)
endif()

add_executable(smart-http-auth src/main.cpp)
target_link_libraries(smart-http-auth PRIVATE sha_core)

include(GNUInstallDirs)
install(TARGETS smart-http-auth RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

if(SHA_BUILD_TESTS)
    enable_testing()

    add_executable(sha_cli_test tests/cli_test.cpp)
    target_link_libraries(sha_cli_test PRIVATE sha_core)
    target_compile_options(sha_cli_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME cli COMMAND sha_cli_test)

    add_executable(sha_policy_test tests/policy_test.cpp)
    target_link_libraries(sha_policy_test PRIVATE sha_core)
    target_compile_options(sha_policy_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME policy COMMAND sha_policy_test)

    add_executable(sha_config_test tests/config_test.cpp)
    target_link_libraries(sha_config_test PRIVATE sha_core)
    target_compile_options(sha_config_test PRIVATE -Wall -Wextra -Wpedantic)

    add_test(NAME config COMMAND sha_config_test)
endif()
