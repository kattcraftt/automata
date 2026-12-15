# automata engine build configuration
cmake_minimum_required(VERSION 3.16)

# Source files
set(ENGINE_SOURCES
    src/util.c
    src/entropy.c
    src/elf.c
    src/strings.c
    src/identify.c
    src/hash.c
    src/extract.c
    src/secrets.c
    src/report.c
    src/squashfs.c
    src/sbom.c
    src/cve.c
    src/tree.c
    src/fwhdr.c
    src/report_json.c
    src/fsextract.c
)

find_package(SQLite3 REQUIRED)
message(STATUS "automata vulnerability mirror: SQLite ${SQLite3_VERSION}")

# FindSQLite3's imported target is SQLite::SQLite3 on supported CMake
# versions. Keep compatibility with distributions/modules that expose the
# older SQLite3::SQLite3 spelling, then fall back to module variables.
if(TARGET SQLite3::SQLite3)
    set(AUTOMATA_SQLITE_TARGET SQLite3::SQLite3)
elseif(TARGET SQLite::SQLite3)
    set(AUTOMATA_SQLITE_TARGET SQLite::SQLite3)
else()
    message(FATAL_ERROR
        "SQLite3 found, but no supported CMake target exists"
    )
endif()

set(AUTOMATA_SQLITE_INCLUDE_DIRS ${SQLite3_INCLUDE_DIRS})
if(NOT AUTOMATA_SQLITE_INCLUDE_DIRS AND SQLite3_INCLUDE_DIR)
    set(AUTOMATA_SQLITE_INCLUDE_DIRS ${SQLite3_INCLUDE_DIR})
endif()

# Optional codecs: bzip2, zstd and lz4 extraction is compiled in when the development files are found
set(OPTIONAL_LIBS "")
set(OPTIONAL_INCLUDES "")
find_package(BZip2)
if(BZIP2_FOUND)
    add_compile_definitions(HAVE_BZIP2)
    list(APPEND OPTIONAL_LIBS ${BZIP2_LIBRARIES})
    list(APPEND OPTIONAL_INCLUDES ${BZIP2_INCLUDE_DIR})
endif()
find_library(ZSTD_LIBRARY zstd)
find_path(ZSTD_INCLUDE_DIR zstd.h)
if(ZSTD_LIBRARY AND ZSTD_INCLUDE_DIR)
    add_compile_definitions(HAVE_ZSTD)
    list(APPEND OPTIONAL_LIBS ${ZSTD_LIBRARY})
    list(APPEND OPTIONAL_INCLUDES ${ZSTD_INCLUDE_DIR})
endif()
find_library(LZ4_LIBRARY lz4)
find_path(LZ4_INCLUDE_DIR lz4frame.h)
if(LZ4_LIBRARY AND LZ4_INCLUDE_DIR)
    add_compile_definitions(HAVE_LZ4)
    list(APPEND OPTIONAL_LIBS ${LZ4_LIBRARY})
    list(APPEND OPTIONAL_INCLUDES ${LZ4_INCLUDE_DIR})
endif()
message(STATUS "automata optional codecs: bzip2=${BZIP2_FOUND} zstd=${ZSTD_LIBRARY} lz4=${LZ4_LIBRARY}")

# Shared library (for Python bridge later)
add_library(automata_lib SHARED ${ENGINE_SOURCES})
target_include_directories(automata_lib PUBLIC include ${CMAKE_CURRENT_SOURCE_DIR}/data ${OPTIONAL_INCLUDES} ${AUTOMATA_SQLITE_INCLUDE_DIRS})
target_link_libraries(automata_lib m z lzma ${AUTOMATA_SQLITE_TARGET} ${OPTIONAL_LIBS})
target_compile_options(automata_lib PRIVATE -Wall -Wextra -O2 -fPIC -fstack-protector-strong)
set_target_properties(automata_lib PROPERTIES OUTPUT_NAME "automata")

# Main executable
add_executable(automata ${ENGINE_SOURCES} src/main.c src/test.c)
target_include_directories(automata PRIVATE include ${CMAKE_CURRENT_SOURCE_DIR}/data ${OPTIONAL_INCLUDES} ${AUTOMATA_SQLITE_INCLUDE_DIRS})
target_link_libraries(automata m z lzma ${AUTOMATA_SQLITE_TARGET} ${OPTIONAL_LIBS})
target_compile_options(automata PRIVATE -Wall -Wextra -O2 -fstack-protector-strong)

include(GNUInstallDirs)
install(TARGETS automata RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# CTest integration
enable_testing()
add_test(NAME engine_tests COMMAND automata test)

# The mirror importer is Python-only and uses a local ZIP fixture; no network is needed.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  add_test(NAME osv_mirror_tests COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_osv_mirror.py)
  add_test(NAME nvd_mirror_tests COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_nvd_mirror.py)
endif()

# Auto-install after build
option(AUTOMATA_AUTO_INSTALL "Install automata after building" OFF)
if(AUTOMATA_AUTO_INSTALL)
  add_custom_command(TARGET automata POST_BUILD
    COMMAND ${CMAKE_COMMAND} --install ${CMAKE_BINARY_DIR}
    COMMENT "Installing automata to ${CMAKE_INSTALL_PREFIX}/bin")
endif()
