#include <unity.h>

#include <byo/stun/auth.h>

#include "runner.h"
#include "samples.h"

// the long-term sample's username and realm, without their headers or padding
static stun_const_view_t const LONG_TERM_USERNAME = {
    .size = 18,
    .data = (uint8_t const *)"\xe3\x83\x9e\xe3\x83\x88\xe3\x83\xaa"
                             "\xe3\x83\x83\xe3\x82\xaf\xe3\x82\xb9",
};

static stun_const_view_t const LONG_TERM_REALM = {
    .size = 11,
    .data = (uint8_t const *)"example.org",
};

static stun_const_view_t const LONG_TERM_PASSWORD = {
    .size = sizeof(RFC5769_LONG_TERM_PASSWORD) - 1,
    .data = (uint8_t const *)RFC5769_LONG_TERM_PASSWORD,
};

static void test_long_term_key_bytes() {
  uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE];
  size_t size = 0;
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_long_term_key(STUN_PASSWORD_ALGORITHM_MD5,
                                       LONG_TERM_USERNAME, LONG_TERM_REALM,
                                       LONG_TERM_PASSWORD, key, &size));

  // from Python: hashlib.md5(username + b":" + realm + b":" +
  // password).digest()
  uint8_t const expected[] = {0xe8, 0xca, 0x7a, 0xd5, 0x9d, 0x5e, 0xb0, 0x51,
                              0x8e, 0x31, 0x29, 0x11, 0xd2, 0xda, 0xb2, 0xa9};
  TEST_ASSERT_EQUAL_size_t(sizeof(expected), size);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, key, sizeof(expected));
}

static void test_long_term_key_sha256_bytes() {
  uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE];
  size_t size = 0;
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_long_term_key(STUN_PASSWORD_ALGORITHM_SHA256,
                                       LONG_TERM_USERNAME, LONG_TERM_REALM,
                                       LONG_TERM_PASSWORD, key, &size));

  // from Python: hashlib.sha256(username + b":" + realm + b":" +
  // password).digest()
  uint8_t const expected[] = {
      0xdd, 0x29, 0x5a, 0x61, 0x3b, 0x90, 0x58, 0xc3, 0xc2, 0x3d, 0x6d,
      0xc7, 0x16, 0x5b, 0xda, 0x07, 0x23, 0x04, 0xd9, 0x89, 0xc9, 0xd0,
      0xaf, 0x3a, 0x8c, 0x7e, 0x18, 0x4b, 0x4f, 0x9b, 0xb4, 0xa1,
  };
  TEST_ASSERT_EQUAL_size_t(sizeof(expected), size);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, key, sizeof(expected));
}

static void test_long_term_key_empty_password() {
  uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE];
  size_t size;
  stun_const_view_t const empty = {};

  // the key an empty password derives carries no secret: refusing it
  // is refusing a key anyone could compute
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_long_term_key(STUN_PASSWORD_ALGORITHM_SHA256,
                                       LONG_TERM_USERNAME, LONG_TERM_REALM,
                                       empty, key, &size));
}

static void test_long_term_key_unknown_algorithm() {
  uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE];
  size_t size;
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_long_term_key(3, LONG_TERM_USERNAME, LONG_TERM_REALM,
                                       LONG_TERM_PASSWORD, key, &size));
}

void long_term_key_tests() {
  RUN_TEST(test_long_term_key_bytes);
  RUN_TEST(test_long_term_key_sha256_bytes);
  RUN_TEST(test_long_term_key_empty_password);
  RUN_TEST(test_long_term_key_unknown_algorithm);
}
