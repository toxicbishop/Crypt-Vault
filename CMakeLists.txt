cmake_minimum_required(VERSION 3.22)
project(CryptVault VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Choose the type of build." FORCE)
endif()

option(CRYPTVAULT_STATIC "Statically link runtime and libraries (MinGW/GCC)" OFF)
if(CRYPTVAULT_STATIC)
    set(OPENSSL_USE_STATIC_LIBS TRUE)
    set(ZLIB_USE_STATIC_LIBS ON)
endif()

# External dependencies
find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

# Vendored libsecp256k1 (static, with ECDSA recovery module for Ethereum signing)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "Build static libraries" FORCE)
set(SECP256K1_ENABLE_MODULE_RECOVERY ON CACHE BOOL "Enable ECDSA pubkey recovery module" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(SECP256K1_INSTALL OFF CACHE BOOL "" FORCE)
add_subdirectory(src/vendor/secp256k1)

# Main CryptVault executable
add_executable(crypt-vault
    src/Crypt-Vault.cpp
    src/blockchain_audit.cpp
    src/eth_logger.cpp
    src/keccak.cpp
    src/p2p_node.cpp
)

target_include_directories(crypt-vault PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/vendor
)

target_compile_definitions(crypt-vault PRIVATE
    JSON_HAS_CPP_14
    $<$<BOOL:${WIN32}>:_WIN32_WINNT=0x0A00>
)

if(MSVC)
    target_compile_options(crypt-vault PRIVATE /W3)
else()
    target_compile_options(crypt-vault PRIVATE -Wall -Wextra)
endif()

target_link_libraries(crypt-vault PRIVATE
    secp256k1
    OpenSSL::SSL
    OpenSSL::Crypto
    ZLIB::ZLIB
    Threads::Threads
    $<$<BOOL:${WIN32}>:ws2_32 advapi32 crypt32 gdi32 bcrypt>
)

if(CRYPTVAULT_STATIC AND NOT MSVC)
    target_link_options(crypt-vault PRIVATE -static)
endif()

# CTest smoke test
enable_testing()
add_test(NAME cli_help COMMAND crypt-vault --help)
