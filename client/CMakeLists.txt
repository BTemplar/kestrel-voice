cmake_minimum_required(VERSION 3.25)

set(KVP_PROTOCOL_VERSION "1.1.0")
set(KVP_CORE_VERSION "${KVP_PROTOCOL_VERSION}")
set(KVP_CLIENT_VERSION "1.3.1")

project(kvp_client_suite VERSION ${KVP_CLIENT_VERSION} LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# -----------------------------------------------------------------------------
# Build Options
# -----------------------------------------------------------------------------
option(KVP_USE_MOCK_CORE "Link kvp_client against MockVoiceCoreEngine instead of kvp_core" OFF)
option(KVP_BUILD_UI "Build kvp_client Qt6 Widgets executable" ON)
option(KVP_BUILD_TESTS "Build C++ core unit tests" ON)
option(KVP_BUILD_LOAD_TOOLS "Build headless kvp_bot and kvp_facade_probe executables" OFF)
option(KVP_ENABLE_ASAN "Enable AddressSanitizer/UBSan where supported" OFF)

# -----------------------------------------------------------------------------
# Common Compiler Warnings & Sanitizers
# -----------------------------------------------------------------------------
add_library(kvp_build_options INTERFACE)
target_compile_features(kvp_build_options INTERFACE cxx_std_20)
target_include_directories(kvp_build_options INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
)

if(MSVC)
    target_compile_options(kvp_build_options INTERFACE /W4 /permissive- /utf-8)
    target_compile_definitions(kvp_build_options INTERFACE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        _CRT_SECURE_NO_WARNINGS
    )
    if(KVP_ENABLE_ASAN)
        target_compile_options(kvp_build_options INTERFACE /fsanitize=address)
    endif()
else()
    target_compile_options(kvp_build_options INTERFACE -Wall -Wextra -Wpedantic)
    if(KVP_ENABLE_ASAN)
        target_compile_options(kvp_build_options INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(kvp_build_options INTERFACE -fsanitize=address,undefined)
    endif()
endif()

# -----------------------------------------------------------------------------
# Target 1: kvp_core (STATIC, C++20, STRICTLY NO Qt6 dependencies)
# -----------------------------------------------------------------------------
file(GLOB_RECURSE KVP_CORE_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/*.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/net/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/net/*.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/audio/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/audio/*.c"
)

if(KVP_CORE_SOURCES)
    # Dependencies required only when building real kvp_core
    find_package(unofficial-sodium CONFIG QUIET)
    if(TARGET unofficial-sodium::sodium)
        set(KVP_SODIUM_TARGET unofficial-sodium::sodium)
    else()
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(LIBSODIUM REQUIRED IMPORTED_TARGET libsodium)
            set(KVP_SODIUM_TARGET PkgConfig::LIBSODIUM)
        else()
            find_library(LIBSODIUM_LIBRARY NAMES sodium libsodium REQUIRED)
            find_path(LIBSODIUM_INCLUDE_DIR NAMES sodium.h REQUIRED)
            add_library(kvp_sodium_manual UNKNOWN IMPORTED)
            set_target_properties(kvp_sodium_manual PROPERTIES
                IMPORTED_LOCATION "${LIBSODIUM_LIBRARY}"
                INTERFACE_INCLUDE_DIRECTORIES "${LIBSODIUM_INCLUDE_DIR}"
            )
            set(KVP_SODIUM_TARGET kvp_sodium_manual)
        endif()
    endif()

    find_package(Opus CONFIG QUIET)
    if(TARGET Opus::opus)
        set(KVP_OPUS_TARGET Opus::opus)
    else()
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(OPUS REQUIRED IMPORTED_TARGET opus)
            set(KVP_OPUS_TARGET PkgConfig::OPUS)
        else()
            find_library(OPUS_LIBRARY NAMES opus REQUIRED)
            find_path(OPUS_INCLUDE_DIR NAMES opus/opus.h opus.h REQUIRED)
            add_library(kvp_opus_manual UNKNOWN IMPORTED)
            set_target_properties(kvp_opus_manual PROPERTIES
                IMPORTED_LOCATION "${OPUS_LIBRARY}"
                INTERFACE_INCLUDE_DIRECTORIES "${OPUS_INCLUDE_DIR}"
            )
            set(KVP_OPUS_TARGET kvp_opus_manual)
        endif()
    endif()

    find_package(rnnoise CONFIG QUIET)
    if(TARGET rnnoise::rnnoise)
        set(KVP_RNNOISE_TARGET rnnoise::rnnoise)
    elseif(TARGET unofficial::rnnoise::rnnoise)
        set(KVP_RNNOISE_TARGET unofficial::rnnoise::rnnoise)
    else()
        find_package(unofficial-rnnoise CONFIG QUIET)
        if(TARGET unofficial::rnnoise::rnnoise)
            set(KVP_RNNOISE_TARGET unofficial::rnnoise::rnnoise)
        else()
            find_package(PkgConfig QUIET)
            if(PkgConfig_FOUND)
                pkg_check_modules(RNNOISE QUIET IMPORTED_TARGET rnnoise)
            endif()
            if(TARGET PkgConfig::RNNOISE)
                set(KVP_RNNOISE_TARGET PkgConfig::RNNOISE)
            else()
                find_library(RNNOISE_LIBRARY NAMES rnnoise REQUIRED)
                find_path(RNNOISE_INCLUDE_DIR NAMES rnnoise.h REQUIRED)
                add_library(kvp_rnnoise_manual UNKNOWN IMPORTED)
                set_target_properties(kvp_rnnoise_manual PROPERTIES
                    IMPORTED_LOCATION "${RNNOISE_LIBRARY}"
                    INTERFACE_INCLUDE_DIRECTORIES "${RNNOISE_INCLUDE_DIR}"
                )
                set(KVP_RNNOISE_TARGET kvp_rnnoise_manual)
            endif()
        endif()
    endif()

    add_library(kvp_core STATIC ${KVP_CORE_SOURCES})
    set_target_properties(kvp_core PROPERTIES
        OUTPUT_NAME "kvp_core"
        VERSION "${KVP_PROTOCOL_VERSION}"
    )
    target_compile_definitions(kvp_core
        PUBLIC
            KVP_PROTOCOL_VERSION="${KVP_PROTOCOL_VERSION}"
            KVP_CORE_VERSION="${KVP_PROTOCOL_VERSION}"
    )
    target_link_libraries(kvp_core
        PUBLIC
            kvp_build_options
        PRIVATE
            ${KVP_SODIUM_TARGET}
            ${KVP_OPUS_TARGET}
            ${KVP_RNNOISE_TARGET}
    )

    if(WIN32)
        target_link_libraries(kvp_core PUBLIC ws2_32 iphlpapi crypt32 winmm ole32)
    else()
        find_package(Threads REQUIRED)
        target_link_libraries(kvp_core PUBLIC Threads::Threads dl m)
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(LIBSECRET QUIET IMPORTED_TARGET libsecret-1)
            if(TARGET PkgConfig::LIBSECRET)
                target_link_libraries(kvp_core PRIVATE PkgConfig::LIBSECRET)
                target_compile_definitions(kvp_core PRIVATE KVP_HAVE_LIBSECRET=1)
            endif()
        endif()
    endif()
endif()

# -----------------------------------------------------------------------------
# Target 2: kvp_mock (STATIC, C++20, MockVoiceCoreEngine for UI development)
# -----------------------------------------------------------------------------
file(GLOB_RECURSE KVP_MOCK_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/mock/*.cpp"
)

if(KVP_MOCK_SOURCES)
    add_library(kvp_mock STATIC ${KVP_MOCK_SOURCES})
    set_target_properties(kvp_mock PROPERTIES
        OUTPUT_NAME "kvp_mock"
        VERSION "${KVP_PROTOCOL_VERSION}"
    )
    target_compile_definitions(kvp_mock
        PUBLIC
            KVP_PROTOCOL_VERSION="${KVP_PROTOCOL_VERSION}"
            KVP_CORE_VERSION="${KVP_PROTOCOL_VERSION}"
    )
    target_link_libraries(kvp_mock PUBLIC kvp_build_options)
endif()

# -----------------------------------------------------------------------------
# Target 3: kvp_client (GUI EXECUTABLE, Qt6::Widgets + kvp_core OR kvp_mock)
# -----------------------------------------------------------------------------
if(KVP_BUILD_UI AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp")
    find_package(Qt6 REQUIRED COMPONENTS Widgets)
    set(CMAKE_AUTOMOC ON)
    set(CMAKE_AUTORCC ON)
    set(CMAKE_AUTOUIC ON)

    file(GLOB_RECURSE KVP_UI_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/ui/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/ui/*.h"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/input/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/input/*.h"
        "${CMAKE_CURRENT_SOURCE_DIR}/resources/*.qrc"
    )

    set(KVP_WIN32_RESOURCE_FILES "")
    if(WIN32 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/resources/kvp.rc")
        list(APPEND KVP_WIN32_RESOURCE_FILES "${CMAKE_CURRENT_SOURCE_DIR}/resources/kvp.rc")
    endif()

    add_executable(kvp_client WIN32
        "${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp"
        ${KVP_UI_SOURCES}
        ${KVP_WIN32_RESOURCE_FILES}
    )
    set_target_properties(kvp_client PROPERTIES
        OUTPUT_NAME "kvp_client"
        VERSION "${KVP_CLIENT_VERSION}"
        WIN32_EXECUTABLE TRUE
    )

    target_link_libraries(kvp_client PRIVATE
        kvp_build_options
        Qt6::Widgets
    )
    target_compile_definitions(kvp_client PRIVATE
        KVP_CLIENT_VERSION="${KVP_CLIENT_VERSION}"
    )

    if(KVP_USE_MOCK_CORE)
        if(NOT TARGET kvp_mock)
            message(FATAL_ERROR "KVP_USE_MOCK_CORE=ON, but no sources found in client/src/mock/")
        endif()
        target_link_libraries(kvp_client PRIVATE kvp_mock)
        target_compile_definitions(kvp_client PRIVATE KVP_USE_MOCK_CORE=1)
    else()
        if(NOT TARGET kvp_core)
            message(FATAL_ERROR "KVP_USE_MOCK_CORE=OFF, but no sources found in client/src/core/, net/, or audio/")
        endif()
        target_link_libraries(kvp_client PRIVATE kvp_core)
        target_compile_definitions(kvp_client PRIVATE KVP_USE_MOCK_CORE=0)
    endif()

    if(WIN32)
        target_link_libraries(kvp_client PRIVATE user32)
        if(MSVC)
            target_link_options(kvp_client PRIVATE /SUBSYSTEM:WINDOWS)
        endif()
    else()
        find_package(X11 QUIET)
        if(X11_FOUND)
            target_link_libraries(kvp_client PRIVATE ${X11_LIBRARIES})
            target_include_directories(kvp_client PRIVATE ${X11_INCLUDE_DIR})
            target_compile_definitions(kvp_client PRIVATE KVP_HAVE_X11=1)
        endif()
    endif()
endif()

# -----------------------------------------------------------------------------
# Core Unit Tests (Agent 3 — zero Qt dependencies, console executable)
# -----------------------------------------------------------------------------
if(KVP_BUILD_TESTS AND TARGET kvp_core)
    file(GLOB_RECURSE KVP_CORE_TEST_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/core/*.cpp"
    )
    if(KVP_CORE_TEST_SOURCES)
        enable_testing()
        find_package(Catch2 3 CONFIG QUIET)
        add_executable(kvp_core_tests ${KVP_CORE_TEST_SOURCES})
        set_target_properties(kvp_core_tests PROPERTIES
            OUTPUT_NAME "kvp_core_tests"
            WIN32_EXECUTABLE FALSE
        )
        target_link_libraries(kvp_core_tests PRIVATE kvp_core)
        target_compile_definitions(kvp_core_tests PRIVATE
            KVP_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/../tests/vectors.json"
        )
        if(TARGET Catch2::Catch2WithMain)
            target_link_libraries(kvp_core_tests PRIVATE Catch2::Catch2WithMain)
        endif()
        add_test(NAME kvp_core_tests COMMAND kvp_core_tests)
    endif()
endif()

# -----------------------------------------------------------------------------
# Headless Load & Facade Probe Tools (console executables, zero Qt dependencies)
# -----------------------------------------------------------------------------
if(KVP_BUILD_LOAD_TOOLS AND TARGET kvp_core)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../tests/load/kvp_bot.cpp")
        add_executable(kvp_bot "${CMAKE_CURRENT_SOURCE_DIR}/../tests/load/kvp_bot.cpp")
        set_target_properties(kvp_bot PROPERTIES
            OUTPUT_NAME "kvp_bot"
            WIN32_EXECUTABLE FALSE
        )
        target_link_libraries(kvp_bot PRIVATE kvp_core)
        if(TARGET unofficial-sodium::sodium)
            target_link_libraries(kvp_bot PRIVATE unofficial-sodium::sodium)
        endif()
    endif()

    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../tests/load/kvp_facade_probe.cpp")
        add_executable(kvp_facade_probe "${CMAKE_CURRENT_SOURCE_DIR}/../tests/load/kvp_facade_probe.cpp")
        set_target_properties(kvp_facade_probe PROPERTIES
            OUTPUT_NAME "kvp_facade_probe"
            WIN32_EXECUTABLE FALSE
        )
        target_link_libraries(kvp_facade_probe PRIVATE kvp_core)
    endif()
endif()
