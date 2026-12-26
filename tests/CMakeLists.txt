function(nova_add_test name)
  add_executable(${name} ${name}.cpp)
  target_link_libraries(${name} PRIVATE ${ARGN})
  target_include_directories(${name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  nova_set_warnings(${name})
endfunction()

nova_add_test(test_crypto nova::protocol)
nova_add_test(test_protocol nova::protocol)
nova_add_test(test_websocket nova::protocol)
target_compile_definitions(test_protocol PRIVATE NOVA_TESTVECTORS_DIR="${PROJECT_SOURCE_DIR}/protocol/testvectors")
add_test(NAME protocol.crypto COMMAND test_crypto)
add_test(NAME protocol.envelope COMMAND test_protocol)
add_test(NAME protocol.websocket COMMAND test_websocket)

find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
  # The published crypto test vectors, recomputed with Python's standard library; Appendix A must agree.
  add_test(NAME protocol.testvectors
           COMMAND ${Python3_EXECUTABLE} -I ${PROJECT_SOURCE_DIR}/protocol/testvectors/verify.py
                   ${PROJECT_SOURCE_DIR}/protocol/testvectors/crypto-v1.json ${PROJECT_SOURCE_DIR}/docs/PROTOCOL.md)
  # Draft 1.2 console.notify text rule, recomputed the same way.
  add_test(NAME protocol.testvectors_notice
           COMMAND ${Python3_EXECUTABLE} -I ${PROJECT_SOURCE_DIR}/protocol/testvectors/verify_notice.py
                   ${PROJECT_SOURCE_DIR}/protocol/testvectors/notice-v1.json)
  # Draft 1.2 discovery redaction rule, recomputed the same way.
  add_test(NAME protocol.testvectors_redact
           COMMAND ${Python3_EXECUTABLE} -I ${PROJECT_SOURCE_DIR}/protocol/testvectors/verify_redact.py
                   ${PROJECT_SOURCE_DIR}/protocol/testvectors/redact-v1.json)
  # Protocol v2 draft (for review, no runtime): RFC vectors, bit-exact v2-draft.json, cross-check if available.
  add_test(NAME protocol.testvectors_v2
           COMMAND ${Python3_EXECUTABLE} -I ${PROJECT_SOURCE_DIR}/protocol/testvectors/gen_v2_draft.py --check)
endif()

# The fixtures with a bridge_release (PROTOCOL.md 4.3), which they leave out: a release, a local build, a wrong form.
file(READ ${PROJECT_SOURCE_DIR}/fixtures/system.json _system)
foreach(_release 0.1.0-dev.12 0.1.0-local v0.1.0-dev.12)
  file(COPY ${PROJECT_SOURCE_DIR}/fixtures/ DESTINATION ${CMAKE_CURRENT_BINARY_DIR}/fixtures-${_release})
  string(REPLACE "\"bridge_version\"" "\"bridge_release\": \"${_release}\", \"bridge_version\"" _with "${_system}")
  file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/fixtures-${_release}/system.json "${_with}")
endforeach()

if(TARGET nova_client)
  nova_add_test(test_limits nova::client)
  target_include_directories(test_limits PRIVATE ${PROJECT_SOURCE_DIR}/client/src)  # socket_util.hpp
  add_test(NAME client.limits COMMAND test_limits)
  set_tests_properties(client.limits PROPERTIES TIMEOUT 120)
endif()

if(TARGET nova_mock_bridge)
  nova_add_test(test_integration nova::mock_bridge)
  target_compile_definitions(test_integration PRIVATE NOVA_FIXTURES_DIR="${PROJECT_SOURCE_DIR}/fixtures"
                             NOVA_RELEASE_FIXTURES_DIR="${CMAKE_CURRENT_BINARY_DIR}/fixtures-0.1.0-dev.12")
  target_include_directories(test_integration PRIVATE ${PROJECT_SOURCE_DIR}/client/src)  # parse.hpp
  add_test(NAME integration.inprocess COMMAND test_integration)
  add_test(NAME integration.tcp COMMAND test_integration)
  set_tests_properties(integration.inprocess PROPERTIES ENVIRONMENT NOVA_TEST_TRANSPORT=inprocess TIMEOUT 120)
  set_tests_properties(integration.tcp PROPERTIES ENVIRONMENT NOVA_TEST_TRANSPORT=tcp TIMEOUT 120)
endif()

if(TARGET nova_c AND TARGET nova_mock_bridge)
  add_library(nova_test_bridge_host STATIC capi/bridge_host.cpp)
  target_link_libraries(nova_test_bridge_host PUBLIC nova::mock_bridge)
  target_compile_definitions(nova_test_bridge_host PRIVATE NOVA_FIXTURES_DIR="${PROJECT_SOURCE_DIR}/fixtures")
  foreach(variant c c_static)
    add_executable(test_capi_${variant} capi/test_capi.c)
    set_target_properties(test_capi_${variant} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
                                                    LINKER_LANGUAGE CXX)
    target_link_libraries(test_capi_${variant} PRIVATE nova::${variant} nova_test_bridge_host)
    nova_set_warnings(test_capi_${variant})
    add_test(NAME capi.${variant} COMMAND test_capi_${variant})
    set_tests_properties(capi.${variant} PROPERTIES TIMEOUT 60)
  endforeach()
endif()

if(TARGET nova_mock_bridge)
  add_executable(contract_dump contract/contract_dump.cpp)
  target_link_libraries(contract_dump PRIVATE nova::mock_bridge)
  nova_set_warnings(contract_dump)
  if(Python3_Interpreter_FOUND)
    set(_msgs ${CMAKE_CURRENT_BINARY_DIR}/contract_messages.jsonl)
    add_test(NAME contract.dump COMMAND contract_dump ${PROJECT_SOURCE_DIR}/fixtures ${_msgs})
    add_test(NAME contract.schemas
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/contract/validate.py
                     ${PROJECT_SOURCE_DIR}/protocol/schemas ${_msgs})
    set_tests_properties(contract.dump PROPERTIES FIXTURES_SETUP contract_messages TIMEOUT 60)
    set_tests_properties(contract.schemas PROPERTIES FIXTURES_REQUIRED contract_messages SKIP_RETURN_CODE 77)
  endif()
endif()

if(TARGET nova-conformance AND TARGET nova-mock-bridge AND Python3_Interpreter_FOUND)
  set(_runner ${PROJECT_SOURCE_DIR}/conformance/run_with_bridge.py)
  add_test(NAME conformance.mock
           COMMAND ${Python3_EXECUTABLE} ${_runner} --conformance $<TARGET_FILE:nova-conformance>
                   -- --limits --revoke-self
                   -- $<TARGET_FILE:nova-mock-bridge> --port 0 --quiet --job-step-ms 100
                      --approve-privileged --with-unavailable-sample)
  # A short session lifetime: the expiry check (PROTOCOL.md 4.3) must run, and later checks log in again.
  add_test(NAME conformance.mock_expiry
           COMMAND ${Python3_EXECUTABLE} ${_runner} --conformance $<TARGET_FILE:nova-conformance> -- --revoke-self
                   -- $<TARGET_FILE:nova-mock-bridge> --port 0 --quiet --job-step-ms 100 --session-ttl-ms 8000)
  set_tests_properties(conformance.mock_expiry PROPERTIES TIMEOUT 120
                       FAIL_REGULAR_EXPRESSION "SKIP (session\\.expiry|auth\\.revoke_self)")
  # The tool must report failures: a wrong pairing code fails pairing.complete and exits non-zero.
  add_test(NAME conformance.detects_failure
           COMMAND ${Python3_EXECUTABLE} ${_runner} --conformance $<TARGET_FILE:nova-conformance> -- --code 000000
                   -- $<TARGET_FILE:nova-mock-bridge> --port 0 --quiet --pairing-code 123456)
  # A job that is cancelled only after the tool's wait (PROTOCOL.md 7) is a failure, not a pass.
  add_test(NAME conformance.detects_late_cancel
           COMMAND ${Python3_EXECUTABLE} ${_runner} --conformance $<TARGET_FILE:nova-conformance> -- --job-timeout-ms 300
                   -- $<TARGET_FILE:nova-mock-bridge> --port 0 --quiet --job-step-ms 4000)
  set_tests_properties(conformance.detects_late_cancel PROPERTIES TIMEOUT 120
                       PASS_REGULAR_EXPRESSION "FAIL jobs\\.cancel: ")
  # With these mock flags the capability-rejection, provider, revoke and draft 1.2 files/klog checks must run, not skip.
  set_tests_properties(conformance.mock PROPERTIES TIMEOUT 180
                       FAIL_REGULAR_EXPRESSION "SKIP (capabilities\\.|provider\\.|auth\\.revoke_self|files\\.|klog\\.|notify\\.|discovery\\.|space\\.|remoteplay\\.)")
  # The optional bridge_release (PROTOCOL.md 4.3): absent above, accepted in each right form, refused in another.
  foreach(_release 0.1.0-dev.12 0.1.0-local v0.1.0-dev.12)
    add_test(NAME conformance.mock_release_${_release}
             COMMAND ${Python3_EXECUTABLE} ${_runner} --conformance $<TARGET_FILE:nova-conformance> --
                     -- $<TARGET_FILE:nova-mock-bridge> --port 0 --quiet --job-step-ms 100
                        --fixtures ${CMAKE_CURRENT_BINARY_DIR}/fixtures-${_release})
    set_tests_properties(conformance.mock_release_${_release} PROPERTIES TIMEOUT 120)
  endforeach()
  set_tests_properties(conformance.mock_release_v0.1.0-dev.12 PROPERTIES PASS_REGULAR_EXPRESSION
    "FAIL hello.payload.*bridge_release.*FAIL system.info_prelogin_reduced.*bridge_release.*FAIL system.info_full.*bridge_release")
  # Draft 1.2 approval by on-screen code (PROTOCOL.md 10.4): READ_KERNEL_LOG and PAIR_REMOTE_PLAY come only from it.
  add_test(NAME conformance.mock_screen_approval
           COMMAND ${Python3_EXECUTABLE} ${_runner} --conformance $<TARGET_FILE:nova-conformance> -- --revoke-self
                   -- $<TARGET_FILE:nova-mock-bridge> --port 0 --quiet --job-step-ms 100 --screen-approval)
  set_tests_properties(conformance.mock_screen_approval PROPERTIES TIMEOUT 120
                       FAIL_REGULAR_EXPRESSION "SKIP (approval\\.|klog\\.|notify\\.|discovery\\.|remoteplay\\.)")
  # Draft 1.2, every code on the screen (PROTOCOL.md 10.7): the tool waits out the limit on them, hence the time.
  add_test(NAME conformance.mock_output_closed
           COMMAND ${Python3_EXECUTABLE} ${_runner} --conformance $<TARGET_FILE:nova-conformance> -- --limits --revoke-self
                   -- $<TARGET_FILE:nova-mock-bridge> --port 0 --quiet --job-step-ms 100 --output-closed)
  set_tests_properties(conformance.mock_output_closed PROPERTIES TIMEOUT 300
                       FAIL_REGULAR_EXPRESSION "SKIP (pairing\\.|auth\\.revoke_self|notify\\.|discovery\\.)")
  set_tests_properties(conformance.detects_failure PROPERTIES TIMEOUT 60
                       PASS_REGULAR_EXPRESSION "FAIL pairing.complete")
endif()
