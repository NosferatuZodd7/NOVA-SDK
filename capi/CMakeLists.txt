set(NOVA_C_SOURCES src/nova_c.cpp)

# Shared library: the stable ABI for other languages and dynamic loading.
add_library(nova_c SHARED ${NOVA_C_SOURCES})
add_library(nova::c ALIAS nova_c)
target_compile_definitions(nova_c PUBLIC NOVA_C_SHARED PRIVATE NOVA_C_BUILDING)
set_target_properties(nova_c PROPERTIES
  EXPORT_NAME c
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
  VERSION ${PROJECT_VERSION}
  SOVERSION 1)
# Export only the nova_* C symbols, not the statically linked C++ internals.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_link_options(nova_c PRIVATE LINKER:--exclude-libs,ALL)
endif()

# Static library: same API for static linking.
add_library(nova_c_static STATIC ${NOVA_C_SOURCES})
add_library(nova::c_static ALIAS nova_c_static)
set_target_properties(nova_c_static PROPERTIES EXPORT_NAME c_static OUTPUT_NAME nova_c_static)

foreach(t nova_c nova_c_static)
  target_include_directories(${t} PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
  target_link_libraries(${t} PRIVATE nova::client)
  set_target_properties(${t} PROPERTIES CXX_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)
  nova_set_warnings(${t})
endforeach()

if(NOVA_INSTALL)
  install(TARGETS nova_c nova_c_static EXPORT nova-sdk-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endif()
