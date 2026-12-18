#include <unity.h>

#include <string.h>

#include "hmac_sha1.h"
#include "runner.h"

// RFC 2202's test cases for HMAC-SHA1, and the padding's edges

static void expect_hmac(size_t key_size,
                        uint8_t const key[],
                        size_t size,
                        uint8_t const data[],
                        uint8_t const expected[STUN_HMAC_SHA1_SIZE]) {
  stun_const_view_t const piece = {.size = size, .data = data};
  uint8_t out[STUN_HMAC_SHA1_SIZE];
  stun_hmac_sha1((stun_const_view_t){.size = key_size, .data = key}, 1, &piece,
                 out);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, out, STUN_HMAC_SHA1_SIZE);
}

static void test_hmac_sha1_short_key() {
  uint8_t key[20];
  memset(key, 0x0B, sizeof(key));
  uint8_t const data[] = "Hi There";
  uint8_t const expected[] = {0xB6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72,
                              0x64, 0xE2, 0x8B, 0xC0, 0xB6, 0xFB, 0x37,
                              0x8C, 0x8E, 0xF1, 0x46, 0xBE, 0x00};
  expect_hmac(sizeof(key), key, sizeof(data) - 1, data, expected);
}

static void test_hmac_sha1_text_key() {
  uint8_t const key[] = "Jefe";
  uint8_t const data[] = "what do ya want for nothing?";
  uint8_t const expected[] = {0xEF, 0xFC, 0xDF, 0x6A, 0xE5, 0xEB, 0x2F,
                              0xA2, 0xD2, 0x74, 0x16, 0xD5, 0xF1, 0x84,
                              0xDF, 0x9C, 0x25, 0x9A, 0x7C, 0x79};
  expect_hmac(sizeof(key) - 1, key, sizeof(data) - 1, data, expected);
}

static void test_hmac_sha1_binary_data() {
  uint8_t key[25];
  for (size_t i = 0; i < sizeof(key); i++) {
    key[i] = (uint8_t)(i + 1);
  }

  uint8_t data[50];
  memset(data, 0xCD, sizeof(data));
  uint8_t const expected[] = {0x4C, 0x90, 0x07, 0xF4, 0x02, 0x62, 0x50,
                              0xC6, 0xBC, 0x84, 0x14, 0xF9, 0xBF, 0x50,
                              0xC8, 0x6C, 0x2D, 0x72, 0x35, 0xDA};
  expect_hmac(sizeof(key), key, sizeof(data), data, expected);
}

static void test_hmac_sha1_key_longer_than_a_block() {
  uint8_t key[80];
  memset(key, 0xAA, sizeof(key));
  uint8_t const data[] =
      "Test Using Larger Than Block-Size Key - Hash Key First";
  uint8_t const expected[] = {0xAA, 0x4A, 0xE5, 0xE1, 0x52, 0x72, 0xD0,
                              0x0E, 0x95, 0x70, 0x56, 0x37, 0xCE, 0x8A,
                              0x3B, 0x55, 0xED, 0x40, 0x21, 0x12};
  expect_hmac(sizeof(key), key, sizeof(data) - 1, data, expected);
}

static void test_hmac_sha1_in_pieces() {
  uint8_t key[80];
  memset(key, 0xAA, sizeof(key));
  // more than a block of data, split unevenly and with an empty piece
  uint8_t const data[] = "Test Using Larger Than Block-Size Key and Larger "
                         "Than One Block-Size Data";
  uint8_t const expected[] = {0xE8, 0xE9, 0x9D, 0x0F, 0x45, 0x23, 0x7D,
                              0x78, 0x6D, 0x6B, 0xBA, 0xA7, 0x96, 0x5C,
                              0x78, 0x08, 0xBB, 0xFF, 0x1A, 0x91};
  expect_hmac(sizeof(key), key, sizeof(data) - 1, data, expected);

  stun_const_view_t const pieces[] = {
      {.size = 5, .data = data},
      {.size = 0, .data = nullptr},
      {.size = 60, .data = data + 5},
      {.size = sizeof(data) - 1 - 65, .data = data + 65},
  };
  uint8_t out[STUN_HMAC_SHA1_SIZE];
  stun_hmac_sha1((stun_const_view_t){.size = sizeof(key), .data = key},
                 sizeof(pieces) / sizeof(pieces[0]), pieces, out);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, out, STUN_HMAC_SHA1_SIZE);
}

static void test_hmac_sha1_padding_boundaries() {
  // with the 64-byte pad before it, a message of 56 to 63 bytes leaves no
  // room for SHA-1's length in its last block, and 64 bytes fills it exactly.
  // Expected values from another HMAC-SHA1 implementation.
  uint8_t const key[] = "key";
  uint8_t data[64];
  memset(data, 'a', sizeof(data));

  uint8_t const expected_55[] = {0x2C, 0x95, 0x79, 0x0D, 0x82, 0x30, 0xD0,
                                 0x77, 0x3A, 0x0C, 0xE6, 0xBB, 0x69, 0xAC,
                                 0x3E, 0x6D, 0xA3, 0xB8, 0x38, 0x1A};
  expect_hmac(sizeof(key) - 1, key, 55, data, expected_55);

  uint8_t const expected_56[] = {0x3A, 0x7C, 0x93, 0x7E, 0x69, 0x72, 0x3C,
                                 0x0D, 0x60, 0x0E, 0x99, 0x8D, 0x20, 0x43,
                                 0xEB, 0x32, 0x39, 0x64, 0x28, 0x0D};
  expect_hmac(sizeof(key) - 1, key, 56, data, expected_56);

  uint8_t const expected_63[] = {0x9B, 0x41, 0xB6, 0x7E, 0x7F, 0x6B, 0x24,
                                 0xC7, 0xBB, 0x41, 0xA0, 0x38, 0x92, 0xE2,
                                 0xA8, 0x65, 0xB8, 0xA7, 0x6D, 0xFF};
  expect_hmac(sizeof(key) - 1, key, 63, data, expected_63);

  uint8_t const expected_64[] = {0x80, 0x4F, 0x18, 0xB0, 0x14, 0x3C, 0xC2,
                                 0x67, 0x7E, 0xED, 0xA7, 0xB5, 0xF6, 0x0F,
                                 0x69, 0x84, 0xFC, 0x32, 0xD0, 0x94};
  expect_hmac(sizeof(key) - 1, key, 64, data, expected_64);
}

void hmac_sha1_tests() {
  RUN_TEST(test_hmac_sha1_short_key);
  RUN_TEST(test_hmac_sha1_text_key);
  RUN_TEST(test_hmac_sha1_binary_data);
  RUN_TEST(test_hmac_sha1_key_longer_than_a_block);
  RUN_TEST(test_hmac_sha1_in_pieces);
  RUN_TEST(test_hmac_sha1_padding_boundaries);
}
