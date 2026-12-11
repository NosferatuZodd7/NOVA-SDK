# Out-of-tree consumer used to check packaging:
#   find_package:     cmake -S tests/consumer -B b -DCMAKE_PREFIX_PATH=<install prefix>
#   add_subdirectory: cmake -S tests/consumer -B b -DNOVA_SDK_SOURCE_DIR=<nova-sdk checkout>
cmake_minimum_required(VERSION 3.16)
project(nova_consumer LANGUAGES C CXX)

if(NOVA_SDK_SOURCE_DIR)
  add_subdirectory(${NOVA_SDK_SOURCE_DIR} nova-sdk)
  foreach(t test_crypto contract_dump nova_mock_bridge cpp_list_capabilities)
    if(TARGET ${t})
      message(FATAL_ERROR "add_subdirectory must not build SDK tests/examples/mock (found ${t})")
    endif()
  endforeach()
else()
  find_package(nova-sdk 0.1 REQUIRED)
endif()

add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE nova::protocol nova::client nova::c)
