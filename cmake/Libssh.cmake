# Provides the target ssh::ssh. Versions before 0.11 cannot replace a file on an SFTP server in one step, and versions
# before 0.12.2 have known security holes.
find_package(libssh 0.12.2 CONFIG QUIET)
if(libssh_FOUND AND TARGET ssh::ssh)
    message(STATUS "Using system libssh: ${libssh_VERSION}")
    return()
endif()

set(LIBSSH_VERSION 0.12.2)
message(STATUS "Using internal built libssh ${LIBSSH_VERSION}")
find_package(OpenSSL 1.1.1 REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)

if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()
include(ExternalProject)
set(LIBSSH_PREFIX "${CMAKE_BINARY_DIR}/libssh")
set(LIBSSH_LIBRARY "${LIBSSH_PREFIX}/lib/${CMAKE_STATIC_LIBRARY_PREFIX}ssh${CMAKE_STATIC_LIBRARY_SUFFIX}")
ExternalProject_Add(
    libssh_build
    # The official mirror of https://git.libssh.org
    URL https://codeload.github.com/libssh/libssh-mirror/tar.gz/refs/tags/libssh-${LIBSSH_VERSION}
    URL_HASH SHA256=92fef8a348070a6786667ed724d5e808d2530464bac37559a8d59c70ab1f1a83
    DOWNLOAD_NAME libssh-${LIBSSH_VERSION}.tar.gz
    PREFIX "${LIBSSH_PREFIX}"
    CMAKE_ARGS
        -DCMAKE_INSTALL_PREFIX=${LIBSSH_PREFIX}
        -DCMAKE_INSTALL_LIBDIR=lib
        -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}
        -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
        -DCMAKE_C_COMPILER_LAUNCHER=${CMAKE_C_COMPILER_LAUNCHER}
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        -DBUILD_SHARED_LIBS=OFF
        -DWITH_SERVER=OFF
        -DWITH_EXAMPLES=OFF
        -DWITH_GSSAPI=OFF
        -DWITH_NACL=OFF
        -DWITH_PCAP=OFF
        -DWITH_EXEC=OFF
        -DWITH_DEBUG_CALLTRACE=OFF
        -DWITH_SYMBOL_VERSIONING=OFF
    BUILD_BYPRODUCTS "${LIBSSH_LIBRARY}"
    LOG_DOWNLOAD ON
    LOG_CONFIGURE ON
    LOG_BUILD ON
    LOG_INSTALL ON
    LOG_OUTPUT_ON_FAILURE ON)

file(MAKE_DIRECTORY "${LIBSSH_PREFIX}/include")
add_library(ssh::ssh STATIC IMPORTED GLOBAL)
add_dependencies(ssh::ssh libssh_build)
set_target_properties(
    ssh::ssh
    PROPERTIES IMPORTED_LOCATION "${LIBSSH_LIBRARY}"
               INTERFACE_INCLUDE_DIRECTORIES "${LIBSSH_PREFIX}/include"
               INTERFACE_COMPILE_DEFINITIONS LIBSSH_STATIC
               INTERFACE_LINK_LIBRARIES "OpenSSL::Crypto;ZLIB::ZLIB;Threads::Threads")
if(UNIX AND NOT APPLE)
    # Other libraries can load the older libssh of the system. They must not find these functions instead.
    set_property(TARGET ssh::ssh APPEND PROPERTY INTERFACE_LINK_OPTIONS "LINKER:--exclude-libs,libssh.a")
endif()
if(WIN32)
    set_property(TARGET ssh::ssh APPEND PROPERTY INTERFACE_LINK_LIBRARIES Ws2_32 Iphlpapi)
endif()
