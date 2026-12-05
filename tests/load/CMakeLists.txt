cmake_minimum_required(VERSION 3.25)

# Point vcpkg manifest mode to client/vcpkg.json without modifying client/CMakeLists.txt
if(NOT DEFINED VCPKG_MANIFEST_DIR)
    set(VCPKG_MANIFEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../client" CACHE PATH "vcpkg manifest directory")
endif()

project(kvp_load_tools VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Build strictly kvp_core (NO Qt6 UI, NO Catch2 unit tests)
set(KVP_BUILD_UI OFF CACHE BOOL "" FORCE)
set(KVP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(KVP_USE_MOCK_CORE OFF CACHE BOOL "" FORCE)
set(KVP_BUILD_LOAD_TOOLS OFF CACHE BOOL "" FORCE)

add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../client" kvp_core_build EXCLUDE_FROM_ALL)

find_package(unofficial-sodium CONFIG QUIET)

add_executable(kvp_bot
    "${CMAKE_CURRENT_SOURCE_DIR}/kvp_bot.cpp"
)

target_link_libraries(kvp_bot PRIVATE kvp_core)
if(TARGET unofficial-sodium::sodium)
    target_link_libraries(kvp_bot PRIVATE unofficial-sodium::sodium)
endif()

add_executable(kvp_facade_probe
    "${CMAKE_CURRENT_SOURCE_DIR}/kvp_facade_probe.cpp"
)
target_link_libraries(kvp_facade_probe PRIVATE kvp_core)
