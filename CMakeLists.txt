cmake_minimum_required(VERSION 3.22)
project(oxssh-nix-copy-plugin LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(GNUInstallDirs)
find_package(PkgConfig REQUIRED)

pkg_check_modules(NIX_STORE REQUIRED IMPORTED_TARGET nix-store)
pkg_check_modules(NIX_UTIL REQUIRED IMPORTED_TARGET nix-util)
find_package(Threads REQUIRED)

set(OXSSH_FFI_LIB "" CACHE FILEPATH "Path to liboxssh_nix_ffi.a")
set(OXSSH_FFI_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include" CACHE PATH "Path to oxssh_nix_ffi.h")
set(OXSSH_BUILT_NIX_VERSION "${NIX_STORE_VERSION}" CACHE STRING "Exact Nix version this plugin was built against")

if(NOT OXSSH_FFI_LIB)
  message(FATAL_ERROR "OXSSH_FFI_LIB must point to the built liboxssh_nix_ffi.a")
endif()

# 1. Nix Store plugin shared library (loaded via `plugin-files`).
# Per Nix's plugin contract (src/libmain/plugin.cc), plugins must NOT link
# libnixstore/libnixutil directly so symbols resolve against the running Nix process.
add_library(oxssh-nix-store SHARED
  cpp/oxssh_master.cc
  cpp/oxssh_store.cc
)

set_target_properties(oxssh-nix-store PROPERTIES
  OUTPUT_NAME "oxssh-nix-store"
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)

target_include_directories(oxssh-nix-store PRIVATE
  "${OXSSH_FFI_INCLUDE_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}/cpp"
  ${NIX_STORE_INCLUDE_DIRS}
  ${NIX_UTIL_INCLUDE_DIRS}
)

target_compile_definitions(oxssh-nix-store PRIVATE
  OXSSH_BUILT_NIX_VERSION="${OXSSH_BUILT_NIX_VERSION}"
)

target_compile_options(oxssh-nix-store PRIVATE
  -Wall
  -Wextra
  -Wno-unused-parameter
  ${NIX_STORE_CFLAGS_OTHER}
  ${NIX_UTIL_CFLAGS_OTHER}
)

target_link_libraries(oxssh-nix-store PRIVATE
  "${OXSSH_FFI_LIB}"
  Threads::Threads
)

if(APPLE)
  target_link_options(oxssh-nix-store PRIVATE "-Wl,-undefined,dynamic_lookup")
else()
  target_link_options(oxssh-nix-store PRIVATE
    "-Wl,--allow-shlib-undefined"
    "-Wl,--exclude-libs,ALL"
  )
endif()

# 2. Optional remote helper executable (`oxssh-nix-helper --stdio`) enabling
# bidirectional Mode 2 bulk NAR transfers (`bulk-sideband-v1`) on stock Nix.
add_executable(oxssh-nix-helper
  cpp/oxssh_nix_helper.cc
)

target_include_directories(oxssh-nix-helper PRIVATE
  "${OXSSH_FFI_INCLUDE_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}/cpp"
)

target_compile_options(oxssh-nix-helper PRIVATE
  -Wall
  -Wextra
  -Wno-unused-parameter
)

target_link_libraries(oxssh-nix-helper PRIVATE
  PkgConfig::NIX_STORE
  PkgConfig::NIX_UTIL
  "${OXSSH_FFI_LIB}"
  Threads::Threads
)

install(TARGETS oxssh-nix-store
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}/nix/plugins"
)

install(TARGETS oxssh-nix-helper
  RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)

include(CTest)
if(BUILD_TESTING)
  add_executable(oxssh-nix-unit-tests
    cpp/oxssh_known_hosts_test.cc
  )

  target_include_directories(oxssh-nix-unit-tests PRIVATE
    "${OXSSH_FFI_INCLUDE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/cpp"
  )

  target_compile_options(oxssh-nix-unit-tests PRIVATE
    -Wall
    -Wextra
    -Wno-unused-parameter
  )

  target_link_libraries(oxssh-nix-unit-tests PRIVATE
    PkgConfig::NIX_UTIL
  )

  add_test(NAME oxssh-nix-unit-tests COMMAND oxssh-nix-unit-tests)
endif()
