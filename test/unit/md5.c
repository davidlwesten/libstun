#include <unity.h>

#include <string.h>

#include "md5.h"
#include "runner.h"

// RFC 1321's test suite, and the padding's edges

static void expect_md5(size_t size,
                       uint8_t const data[],
                       uint8_t const expected[STUN_MD5_SIZE]) {
  stun_const_view_t const piece = {.size = size, .data = data};
  uint8_t out[STUN_MD5_SIZE];
  stun_md5(1, &piece, out);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, out, STUN_MD5_SIZE);
}

static void test_md5_empty() {
  uint8_t const expected[] = {0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04,
                              0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8, 0x42, 0x7e};
  expect_md5(0, (uint8_t const *)"", expected);
}

static void test_md5_a() {
  uint8_t const data[] = "a";
  uint8_t const expected[] = {0x0c, 0xc1, 0x75, 0xb9, 0xc0, 0xf1, 0xb6, 0xa8,
                              0x31, 0xc3, 0x99, 0xe2, 0x69, 0x77, 0x26, 0x61};
  expect_md5(sizeof(data) - 1, data, expected);
}

static void test_md5_abc() {
  uint8_t const data[] = "abc";
  uint8_t const expected[] = {0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
                              0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72};
  expect_md5(sizeof(data) - 1, data, expected);
}

static void test_md5_message_digest() {
  uint8_t const data[] = "message digest";
  uint8_t const expected[] = {0xf9, 0x6b, 0x69, 0x7d, 0x7c, 0xb7, 0x93, 0x8d,
                              0x52, 0x5a, 0x2f, 0x31, 0xaa, 0xf1, 0x61, 0xd0};
  expect_md5(sizeof(data) - 1, data, expected);
}

static void test_md5_alphabet() {
  uint8_t const data[] = "abcdefghijklmnopqrstuvwxyz";
  uint8_t const expected[] = {0xc3, 0xfc, 0xd3, 0xd7, 0x61, 0x92, 0xe4, 0x00,
                              0x7d, 0xfb, 0x49, 0x6c, 0xca, 0x67, 0xe1, 0x3b};
  expect_md5(sizeof(data) - 1, data, expected);
}

static void test_md5_alphanumeric() {
  uint8_t const data[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  uint8_t const expected[] = {0xd1, 0x74, 0xab, 0x98, 0xd2, 0x77, 0xd9, 0xf5,
                              0xa5, 0x61, 0x1c, 0x2c, 0x9f, 0x41, 0x9d, 0x9f};
  expect_md5(sizeof(data) - 1, data, expected);
}

static void test_md5_digits() {
  uint8_t const data[] =
      "1234567890123456789012345678901234567890123456789012345678901234567890"
      "1234567890";
  uint8_t const expected[] = {0x57, 0xed, 0xf4, 0xa2, 0x2b, 0xe3, 0xc9, 0x55,
                              0xac, 0x49, 0xda, 0x2e, 0x21, 0x07, 0xb6, 0x7a};
  expect_md5(sizeof(data) - 1, data, expected);
}

static void test_md5_in_pieces() {
  // the same message as above, split unevenly and with an empty piece
  uint8_t const data[] =
      "1234567890123456789012345678901234567890123456789012345678901234567890"
      "1234567890";
  uint8_t const expected[] = {0x57, 0xed, 0xf4, 0xa2, 0x2b, 0xe3, 0xc9, 0x55,
                              0xac, 0x49, 0xda, 0x2e, 0x21, 0x07, 0xb6, 0x7a};

  stun_const_view_t const pieces[] = {
      {.size = 10, .data = data},
      {.size = 0, .data = nullptr},
      {.size = 30, .data = data + 10},
      {.size = sizeof(data) - 1 - 40, .data = data + 40},
  };
  uint8_t out[STUN_MD5_SIZE];
  stun_md5(sizeof(pieces) / sizeof(pieces[0]), pieces, out);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, out, STUN_MD5_SIZE);
}

static void test_md5_padding_boundaries() {
  // a message of 56 to 63 bytes leaves no room for MD5's length in its last
  // block, and 64 bytes fills it exactly. Expected values from Python's
  // hashlib.
  uint8_t data[64];
  memset(data, 'a', sizeof(data));

  uint8_t const expected_55[] = {0xef, 0x17, 0x72, 0xb6, 0xdf, 0xf9,
                                 0xa1, 0x22, 0x35, 0x85, 0x52, 0x95,
                                 0x4a, 0xd0, 0xdf, 0x65};
  expect_md5(55, data, expected_55);

  uint8_t const expected_56[] = {0x3b, 0x0c, 0x8a, 0xc7, 0x03, 0xf8,
                                 0x28, 0xb0, 0x4c, 0x6c, 0x19, 0x70,
                                 0x06, 0xd1, 0x72, 0x18};
  expect_md5(56, data, expected_56);

  uint8_t const expected_63[] = {0xb0, 0x65, 0x21, 0xf3, 0x91, 0x53,
                                 0xd6, 0x18, 0x55, 0x06, 0x06, 0xbe,
                                 0x29, 0x74, 0x66, 0xd5};
  expect_md5(63, data, expected_63);

  uint8_t const expected_64[] = {0x01, 0x48, 0x42, 0xd4, 0x80, 0xb5,
                                 0x71, 0x49, 0x5a, 0x4a, 0x03, 0x63,
                                 0x79, 0x3f, 0x73, 0x67};
  expect_md5(64, data, expected_64);
}

void md5_tests() {
  RUN_TEST(test_md5_empty);
  RUN_TEST(test_md5_a);
  RUN_TEST(test_md5_abc);
  RUN_TEST(test_md5_message_digest);
  RUN_TEST(test_md5_alphabet);
  RUN_TEST(test_md5_alphanumeric);
  RUN_TEST(test_md5_digits);
  RUN_TEST(test_md5_in_pieces);
  RUN_TEST(test_md5_padding_boundaries);
}
