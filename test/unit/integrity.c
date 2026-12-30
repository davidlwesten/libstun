#include <unity.h>

#include <byo/stun/auth.h>
#include <byo/stun/stun.h>

#include <string.h>

#include "message.h"
#include "runner.h"
#include "samples.h"
#include "sha.h"

static stun_const_view_t const PASSWORD = {
    .size = sizeof(RFC5769_PASSWORD) - 1,
    .data = (uint8_t const *)RFC5769_PASSWORD,
};

static stun_const_view_t const OTHER_PASSWORD = {
    .size = 5,
    .data = (uint8_t const *)"other",
};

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

static stun_attribute_iterator_t attributes;

// the MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 of a message, which has
// to parse and carry one
static stun_message_integrity_t
integrity_of(stun_attribute_type_t type, size_t size, uint8_t const data[]) {
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = size, .data = data}, &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  for (auto next = stun_attribute_next(&attributes); next.has_value;
       next = stun_attribute_next(&attributes)) {
    if (next.value.type == type) {
      return type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY
                 ? next.value.message_integrity
                 : next.value.message_integrity_sha256;
    }
  }

  TEST_FAIL_MESSAGE("no MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256");
  return (stun_message_integrity_t){};
}

static void expect_signed(size_t size, uint8_t const data[]) {
  auto const integrity =
      integrity_of(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, size, data);
  TEST_ASSERT_TRUE(stun_integrity_check(&integrity, PASSWORD));
  TEST_ASSERT_FALSE(stun_integrity_check(&integrity, OTHER_PASSWORD));
}

static void test_integrity_request() {
  uint8_t const data[] = {RFC5769_REQUEST};
  expect_signed(sizeof(data), data);
}

static void test_integrity_ipv4_response() {
  uint8_t const data[] = {RFC5769_IPV4_RESPONSE};
  expect_signed(sizeof(data), data);
}

static void test_integrity_ipv6_response() {
  uint8_t const data[] = {RFC5769_IPV6_RESPONSE};
  expect_signed(sizeof(data), data);
}

static void test_integrity_wrong_hmac() {
  uint8_t const data[] = {RFC5769_REQUEST};
  auto integrity =
      integrity_of(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, sizeof(data), data);
  uint8_t hmac[STUN_HMAC_SHA1_SIZE];
  memcpy(hmac, integrity.hmac.data, sizeof(hmac));
  hmac[sizeof(hmac) - 1] ^= 1;
  integrity.hmac.data = hmac;
  TEST_ASSERT_FALSE(stun_integrity_check(&integrity, PASSWORD));
}

static void test_long_term_key_checks_sample() {
  uint8_t const data[] = {RFC5769_LONG_TERM_REQUEST};
  auto const integrity =
      integrity_of(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, sizeof(data), data);

  uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE];
  size_t size;
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_long_term_key(STUN_PASSWORD_ALGORITHM_MD5,
                                       LONG_TERM_USERNAME, LONG_TERM_REALM,
                                       LONG_TERM_PASSWORD, key, &size));
  TEST_ASSERT_TRUE(stun_integrity_check(
      &integrity, (stun_const_view_t){.size = size, .data = key}));
}

static void test_long_term_key_other_password_fails() {
  uint8_t const data[] = {RFC5769_LONG_TERM_REQUEST};
  auto const integrity =
      integrity_of(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, sizeof(data), data);

  uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE];
  size_t size;
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_long_term_key(STUN_PASSWORD_ALGORITHM_MD5,
                                       LONG_TERM_USERNAME, LONG_TERM_REALM,
                                       OTHER_PASSWORD, key, &size));
  TEST_ASSERT_FALSE(stun_integrity_check(
      &integrity, (stun_const_view_t){.size = size, .data = key}));
}

// SHA-256(username ":" realm ":" password), the long-term key RFC 8489's
// sample is signed with
static void sha256_key(stun_const_view_t password,
                       uint8_t key[STUN_HMAC_SHA256_SIZE]) {
  stun_const_view_t const colon = {.size = 1, .data = (uint8_t const *)":"};
  auto sha = stun_sha_begin(&STUN_SHA256);
  stun_sha_input(&sha, LONG_TERM_USERNAME);
  stun_sha_input(&sha, colon);
  stun_sha_input(&sha, LONG_TERM_REALM);
  stun_sha_input(&sha, colon);
  stun_sha_input(&sha, password);
  stun_sha_end(&sha, key);
}

static void expect_sha256_signed(size_t size, uint8_t const data[]) {
  auto const integrity =
      integrity_of(STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256, size, data);

  uint8_t key[STUN_HMAC_SHA256_SIZE];
  sha256_key(LONG_TERM_PASSWORD, key);
  TEST_ASSERT_TRUE(stun_integrity_sha256_check(
      &integrity, (stun_const_view_t){.size = sizeof(key), .data = key}));

  sha256_key(OTHER_PASSWORD, key);
  TEST_ASSERT_FALSE(stun_integrity_sha256_check(
      &integrity, (stun_const_view_t){.size = sizeof(key), .data = key}));
}

static void test_integrity_sha256_sample() {
  uint8_t const data[] = {RFC8489_SHA256_REQUEST};
  expect_sha256_signed(sizeof(data), data);
}

static void test_integrity_sha256_truncated() {
  uint8_t const data[] = {RFC8489_SHA256_REQUEST_TRUNCATED};
  expect_sha256_signed(sizeof(data), data);
}

static void test_integrity_sha256_before_fingerprint() {
  // the header's length is set back to end at MESSAGE-INTEGRITY-SHA256
  uint8_t const data[] = {RFC8489_SHA256_REQUEST_FINGERPRINT};
  expect_sha256_signed(sizeof(data), data);
}

static void test_integrity_sha256_wrong_hmac() {
  uint8_t const data[] = {RFC8489_SHA256_REQUEST};
  auto integrity =
      integrity_of(STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256, sizeof(data), data);
  uint8_t hmac[STUN_HMAC_SHA256_SIZE];
  memcpy(hmac, integrity.hmac.data, sizeof(hmac));
  hmac[sizeof(hmac) - 1] ^= 1;
  integrity.hmac.data = hmac;

  uint8_t key[STUN_HMAC_SHA256_SIZE];
  sha256_key(LONG_TERM_PASSWORD, key);
  TEST_ASSERT_FALSE(stun_integrity_sha256_check(
      &integrity, (stun_const_view_t){.size = sizeof(key), .data = key}));
}

void integrity_tests() {
  RUN_TEST(test_integrity_request);
  RUN_TEST(test_integrity_ipv4_response);
  RUN_TEST(test_integrity_ipv6_response);
  RUN_TEST(test_integrity_wrong_hmac);
  RUN_TEST(test_long_term_key_checks_sample);
  RUN_TEST(test_long_term_key_other_password_fails);
  RUN_TEST(test_integrity_sha256_sample);
  RUN_TEST(test_integrity_sha256_truncated);
  RUN_TEST(test_integrity_sha256_before_fingerprint);
  RUN_TEST(test_integrity_sha256_wrong_hmac);
}
