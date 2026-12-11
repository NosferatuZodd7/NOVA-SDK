# The published crypto test vectors are compiled in; every run checks the tool's own crypto against them.
set(_vectors ${PROJECT_SOURCE_DIR}/protocol/testvectors/crypto-v1.json)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${_vectors})
file(READ ${_vectors} NOVA_CRYPTO_VECTORS)
configure_file(src/crypto_vectors.cpp.in ${CMAKE_CURRENT_BINARY_DIR}/crypto_vectors.cpp @ONLY)

add_executable(nova-conformance src/conformance.cpp src/main.cpp ${CMAKE_CURRENT_BINARY_DIR}/crypto_vectors.cpp)
target_include_directories(nova-conformance PRIVATE src ${PROJECT_SOURCE_DIR}/client/src)
# nova::client provides the socket helpers; the checks use their own raw WebSocket connection.
target_link_libraries(nova-conformance PRIVATE nova::client)
set_target_properties(nova-conformance PROPERTIES CXX_EXTENSIONS OFF)
nova_set_warnings(nova-conformance)

if(NOVA_INSTALL)
  install(TARGETS nova-conformance RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
