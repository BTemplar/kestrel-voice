cmake_minimum_required(VERSION 3.20)

project(rnnoise VERSION 0.2.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(BUILD_SHARED_LIBS "Build shared library" OFF)

set(RNNOISE_SOURCES
    src/denoise.c
    src/rnn.c
    src/pitch.c
    src/kiss_fft.c
    src/celt_lpc.c
    src/nnet.c
    src/nnet_default.c
    src/parse_lpcnet_weights.c
    src/rnnoise_data.c
    src/rnnoise_tables.c
)

add_library(rnnoise ${RNNOISE_SOURCES})
add_library(rnnoise::rnnoise ALIAS rnnoise)

target_include_directories(rnnoise
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_compile_definitions(rnnoise PRIVATE
    RNNOISE_BUILD
    DISABLE_DEBUG_FLOAT=1
)

if(BUILD_SHARED_LIBS AND WIN32)
    target_compile_definitions(rnnoise PRIVATE DLL_EXPORT)
endif()

if(MSVC)
    # MSVC on x64 does not predefine __SSE2__; rnnoise's src/vec.h falls back to
    # missing os_support.h unless __SSE2__ is defined.
    target_compile_definitions(rnnoise PRIVATE
        __SSE2__
        restrict=__restrict
        _USE_MATH_DEFINES
        _CRT_SECURE_NO_WARNINGS
    )
else()
    target_link_libraries(rnnoise PRIVATE m)
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS rnnoise
    EXPORT rnnoiseTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(FILES include/rnnoise.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(EXPORT rnnoiseTargets
    FILE rnnoiseTargets.cmake
    NAMESPACE rnnoise::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/rnnoise
)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/rnnoiseConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/rnnoiseConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/rnnoise
)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/rnnoiseConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/rnnoiseConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/rnnoiseConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/rnnoise
)
