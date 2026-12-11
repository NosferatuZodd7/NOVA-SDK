add_library(nova_mock_bridge STATIC
  src/mock_bridge.cpp
  src/ws_server.cpp)
add_library(nova::mock_bridge ALIAS nova_mock_bridge)
target_include_directories(nova_mock_bridge
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE src ${PROJECT_SOURCE_DIR}/client/src)
target_link_libraries(nova_mock_bridge PUBLIC nova::client)
set_target_properties(nova_mock_bridge PROPERTIES EXPORT_NAME mock_bridge CXX_EXTENSIONS OFF)
nova_set_warnings(nova_mock_bridge)

add_executable(nova-mock-bridge src/main.cpp)
target_link_libraries(nova-mock-bridge PRIVATE nova::mock_bridge)
# Build tree default; installed binaries should pass --fixtures <prefix>/share/nova-sdk/fixtures.
target_compile_definitions(nova-mock-bridge PRIVATE NOVA_DEFAULT_FIXTURES_DIR="${PROJECT_SOURCE_DIR}/fixtures")
nova_set_warnings(nova-mock-bridge)

if(NOVA_INSTALL)
  install(TARGETS nova_mock_bridge nova-mock-bridge EXPORT nova-sdk-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endif()
