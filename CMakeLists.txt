cmake_minimum_required(VERSION 3.20)

project(TorPlusPlus VERSION 0.1.0 LANGUAGES CXX)

include(CTest)
include(GNUInstallDirs)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)

add_library(torpp
    src/control_client.cpp
    src/detail.cpp
    src/socks5.cpp
    src/tor.cpp
)

add_library(TorPlusPlus::torpp ALIAS torpp)

target_compile_features(torpp PUBLIC cxx_std_20)
target_include_directories(torpp
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(torpp
    PUBLIC
        OpenSSL::Crypto
    PRIVATE
        Threads::Threads
)
target_compile_options(torpp PRIVATE -Wall -Wextra -Wpedantic)

add_executable(basic_onion_example examples/basic_onion.cpp)
target_link_libraries(basic_onion_example PRIVATE torpp)

add_executable(torpp_smoke tests/smoke.cpp)
target_link_libraries(torpp_smoke PRIVATE torpp)

if(BUILD_TESTING)
    add_test(NAME torpp-smoke COMMAND torpp_smoke)
endif()

install(TARGETS torpp
    EXPORT TorPlusPlusTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(EXPORT TorPlusPlusTargets
    NAMESPACE TorPlusPlus::
    FILE TorPlusPlusTargets.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/TorPlusPlus
)
