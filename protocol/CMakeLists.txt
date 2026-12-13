add_library(nova_protocol STATIC
  src/auth.cpp
  src/core.cpp
  src/crypto.cpp
  src/envelope.cpp
  src/websocket.cpp)
add_library(nova::protocol ALIAS nova_protocol)

target_include_directories(nova_protocol PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
# nlohmann/json is part of the public API (params/result payloads).
target_include_directories(nova_protocol SYSTEM PUBLIC
  $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/third_party>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/nova/third_party>)
target_compile_features(nova_protocol PUBLIC cxx_std_17)
if(WIN32)
  target_link_libraries(nova_protocol PUBLIC bcrypt)  # BCryptGenRandom, the default random source
endif()
set_target_properties(nova_protocol PROPERTIES
  EXPORT_NAME protocol
  POSITION_INDEPENDENT_CODE ON
  CXX_EXTENSIONS OFF)
nova_set_warnings(nova_protocol)

if(NOVA_INSTALL)
  install(TARGETS nova_protocol EXPORT nova-sdk-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
  install(FILES ${PROJECT_SOURCE_DIR}/third_party/nlohmann/json.hpp
          DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/nova/third_party/nlohmann)
endif()
