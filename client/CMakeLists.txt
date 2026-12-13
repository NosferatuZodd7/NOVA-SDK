add_library(nova_client STATIC
  src/api.cpp
  src/client.cpp
  src/nova_provider.cpp
  src/provider.cpp
  src/socket_util.cpp
  src/transports.cpp)
add_library(nova::client ALIAS nova_client)

target_include_directories(nova_client
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE src)
target_link_libraries(nova_client PUBLIC nova::protocol Threads::Threads)
if(WIN32)
  target_link_libraries(nova_client PUBLIC ws2_32)
endif()
set_target_properties(nova_client PROPERTIES
  EXPORT_NAME client
  POSITION_INDEPENDENT_CODE ON
  CXX_EXTENSIONS OFF)
nova_set_warnings(nova_client)

if(NOVA_INSTALL)
  install(TARGETS nova_client EXPORT nova-sdk-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endif()
