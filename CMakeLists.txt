cmake_minimum_required(VERSION 3.16)
project(trustport_identity VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)

add_library(trustport_identity src/identity.cpp)
target_include_directories(trustport_identity PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>
)
target_link_libraries(trustport_identity PUBLIC OpenSSL::Crypto)

enable_testing()
add_executable(test_identity tests/test_identity.cpp)
target_link_libraries(test_identity PRIVATE trustport_identity)
add_test(NAME identity_tests COMMAND test_identity)
