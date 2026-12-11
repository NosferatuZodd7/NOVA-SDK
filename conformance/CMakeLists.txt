add_executable(nova-conformance src/conformance.cpp src/main.cpp)
target_include_directories(nova-conformance PRIVATE src ${PROJECT_SOURCE_DIR}/client/src)
# nova::client provides the socket helpers; the checks use their own raw WebSocket connection.
target_link_libraries(nova-conformance PRIVATE nova::client)
set_target_properties(nova-conformance PROPERTIES CXX_EXTENSIONS OFF)
nova_set_warnings(nova-conformance)

if(NOVA_INSTALL)
  install(TARGETS nova-conformance RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
