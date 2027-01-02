stun_add_test_executable(unit_tests
  agent.c
  auth_filters.c
  attribute.c
  crc32.c
  hmac_sha1.c
  integrity.c
  long_term_client.c
  long_term_key.c
  long_term_server.c
  main.c
  md5.c
  message.c
  nonce.c
  retransmit.c
  sha256.c
  transport.c)

target_include_directories(unit_tests PRIVATE ${PROJECT_SOURCE_DIR}/lib)
target_include_directories(unit_tests PRIVATE ${PROJECT_SOURCE_DIR}/lib/auth)
target_link_libraries(unit_tests PRIVATE stun_wire)
