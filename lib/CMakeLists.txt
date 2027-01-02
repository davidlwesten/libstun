# The library's sources and settings, shared by the library itself and the copy
# the tests use
function(stun_add_library target)
  add_library(${target} ${ARGN})

  target_compile_features(${target} PRIVATE c_std_23)

  target_sources(${target}
    PRIVATE
      agent.c
      attribute.c
      attributes/address.c
      attributes/alternate_domain.c
      attributes/alternate_server.c
      attributes/error_code.c
      attributes/fingerprint.c
      attributes/mapped_address.c
      attributes/message_integrity.c
      attributes/message_integrity_sha256.c
      attributes/nonce.c
      attributes/password_algorithm.c
      attributes/password_algorithms.c
      attributes/realm.c
      attributes/software.c
      attributes/username.c
      attributes/unknown_attributes.c
      attributes/xor_mapped_address.c
      # the auth module may see lib/'s internal headers, not only the
      # public API
      auth/client.c
      auth/collect.c
      auth/long_term_key.c
      auth/md5.c
      auth/nonce.c
      auth/server.c
      crc32.c
      hmac.c
      integrity.c
      message.c
      retransmit.c
      sha.c
      sha1.c
      sha256.c
      transport.c
      wire/stun_wire_gen.c)

  target_include_directories(${target} PUBLIC ${PROJECT_SOURCE_DIR}/include)
  # for the attributes, which live in a directory of their own
  target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

  target_link_libraries(${target} PRIVATE stun_warnings stun_wire)
endfunction()

# The generated wire layer, for a parent's BPF program or pktc schema that
# extends stun.pkt. Its core header is not a stable API, so pin the commit.
add_library(stun_wire INTERFACE)
target_include_directories(stun_wire INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/wire)
add_library(stun::wire ALIAS stun_wire)

stun_add_library(stun)

# The namespaced name a parent project links; the plain one stays for the
# examples and tests here
add_library(stun::stun ALIAS stun)

# The tests check the library's own code with ASan and UBSan too, and the
# library that gets used is never sanitized
if(STUN_BUILD_TESTS)
  stun_add_library(stun_sanitized STATIC)
  target_link_libraries(stun_sanitized PUBLIC stun_sanitizers)
endif()

# The wire format is generated from wire/stun.pkt by pktc
# (https://github.com/davidlwesten/pktc). The output is checked in, so pktc is
# only needed to change the schema. When it's installed, editing the schema
# regenerates the code as part of a top-level build, along with pktc's
# libFuzzer harness for it (test/stun_wire_fuzz.c).
if(PROJECT_IS_TOP_LEVEL)
  find_program(PKTC_EXECUTABLE pktc)
  if(PKTC_EXECUTABLE)
    # pktc writes everything into one directory, so generate into the build
    # tree and copy the harness to the tests
    set(PKTC_OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/pktc)
    add_custom_command(
      OUTPUT
        ${CMAKE_CURRENT_SOURCE_DIR}/wire/stun_wire_gen.c
        ${CMAKE_CURRENT_SOURCE_DIR}/wire/stun_wire_gen.h
        ${CMAKE_CURRENT_SOURCE_DIR}/wire/stun_wire_core.h
        ${PROJECT_SOURCE_DIR}/test/stun_wire_fuzz.c
      COMMAND ${CMAKE_COMMAND} -E make_directory ${PKTC_OUTPUT}
      COMMAND ${PKTC_EXECUTABLE} --fuzz -o ${PKTC_OUTPUT}
              ${CMAKE_CURRENT_SOURCE_DIR}/wire/stun.pkt
      COMMAND ${CMAKE_COMMAND} -E copy ${PKTC_OUTPUT}/stun_wire_gen.c
              ${PKTC_OUTPUT}/stun_wire_gen.h ${PKTC_OUTPUT}/stun_wire_core.h
              ${CMAKE_CURRENT_SOURCE_DIR}/wire
      COMMAND ${CMAKE_COMMAND} -E copy ${PKTC_OUTPUT}/stun_wire_fuzz.c
              ${PROJECT_SOURCE_DIR}/test
      DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wire/stun.pkt
      COMMENT "Generating the wire format from stun.pkt"
      VERBATIM)
  endif()
endif()
