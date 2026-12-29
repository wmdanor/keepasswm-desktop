# Builds and links the pinned wmdanor/keepasswm-core Rust FFI crate as a static library,
# exposing the imported target keepasswm::core and KEEPASSWM_CORE_CASES_DIR for shared tests.

find_package(Threads REQUIRED)

set(KEEPASSWM_CORE_ROOT
    "${CMAKE_SOURCE_DIR}/build/keepasswm-core"
    CACHE PATH "Directory where pinned wmdanor/keepasswm-core source and static library are built")

set(KEEPASSWM_CORE_LIB_NAME "${CMAKE_STATIC_LIBRARY_PREFIX}keepasswm_core${CMAKE_STATIC_LIBRARY_SUFFIX}")
set(KEEPASSWM_CORE_LIBRARY "${KEEPASSWM_CORE_ROOT}/lib/${KEEPASSWM_CORE_LIB_NAME}")
set(KEEPASSWM_CORE_CASES_DIR "${KEEPASSWM_CORE_ROOT}/src/cases/merge")
set(KEEPASSWM_CORE_SYNC_CASES_DIR "${KEEPASSWM_CORE_ROOT}/src/cases/sync-protocol")

add_custom_command(
    OUTPUT "${KEEPASSWM_CORE_LIBRARY}"
    COMMAND "${CMAKE_SOURCE_DIR}/scripts/dev/build-core.sh" static
            --root "${KEEPASSWM_CORE_ROOT}"
            --lib-name "${KEEPASSWM_CORE_LIB_NAME}"
    DEPENDS "${CMAKE_SOURCE_DIR}/scripts/dev/keepasswm-core.env"
            "${CMAKE_SOURCE_DIR}/scripts/dev/build-core.sh"
    COMMENT "Building pinned keepasswm-core static library"
    VERBATIM)

add_custom_target(keepasswm_core_build DEPENDS "${KEEPASSWM_CORE_LIBRARY}")

add_library(keepasswm::core STATIC IMPORTED GLOBAL)
add_dependencies(keepasswm::core keepasswm_core_build)
set_target_properties(
    keepasswm::core
    PROPERTIES IMPORTED_LOCATION "${KEEPASSWM_CORE_LIBRARY}"
               INTERFACE_LINK_LIBRARIES "Threads::Threads")

if(UNIX AND NOT APPLE)
    set_property(TARGET keepasswm::core APPEND PROPERTY INTERFACE_LINK_LIBRARIES ${CMAKE_DL_LIBS} m rt util)
    # Prevent Rust internal symbols from being re-exported when keepassxc sets ENABLE_EXPORTS ON.
    set_property(TARGET keepasswm::core APPEND PROPERTY INTERFACE_LINK_OPTIONS "LINKER:--exclude-libs,${KEEPASSWM_CORE_LIB_NAME}")
elseif(APPLE)
    set_property(TARGET keepasswm::core APPEND PROPERTY INTERFACE_LINK_LIBRARIES "-framework Security")
elseif(WIN32)
    set_property(TARGET keepasswm::core APPEND PROPERTY INTERFACE_LINK_LIBRARIES ws2_32 bcrypt userenv ntdll)
endif()
