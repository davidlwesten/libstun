#include "runner.h"

void setUp() {}
void tearDown() {}

extern void attribute_tests();
extern void crc32_tests();
extern void hmac_sha1_tests();
extern void sha256_tests();
extern void message_tests();
extern void retransmit_tests();
extern void transport_tests();
extern void agent_tests();
extern void auth_filter_tests();
extern void integrity_tests();
extern void long_term_client_tests();
extern void long_term_key_tests();
extern void long_term_server_tests();
extern void md5_tests();
extern void nonce_tests();

int main(int argc, char *argv[]) {
  if (!test_runner_init(argc, argv)) {
    return 2;
  }

  UNITY_BEGIN();

  attribute_tests();
  crc32_tests();
  hmac_sha1_tests();
  sha256_tests();
  message_tests();
  retransmit_tests();
  transport_tests();
  agent_tests();
  auth_filter_tests();
  integrity_tests();
  long_term_client_tests();
  long_term_key_tests();
  long_term_server_tests();
  md5_tests();
  nonce_tests();

  int const result = UNITY_END();
  return test_runner_selected_test_found() ? result : 2;
}
