#include <unity.h>

#include <byo/stun/auth.h>
#include <byo/stun/stun.h>

#include <string.h>

#include "message.h"
#include "runner.h"
#include "samples.h"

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

// the MESSAGE-INTEGRITY of a message, which has to parse and carry one
static stun_message_integrity_t integrity_of(size_t size,
                                             uint8_t const data[]) {
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = size, .data = data}, &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  for (auto next = stun_attribute_next(&attributes); next.has_value;
       next = stun_attribute_next(&attributes)) {
    if (next.value.type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY) {
      return next.value.message_integrity;
    }
  }

  TEST_FAIL_MESSAGE("no MESSAGE-INTEGRITY");
  return (stun_message_integrity_t){};
}

static void expect_signed(size_t size, uint8_t const data[]) {
  auto const integrity = integrity_of(size, data);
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
  auto integrity = integrity_of(sizeof(data), data);
  uint8_t hmac[STUN_HMAC_SHA1_SIZE];
  memcpy(hmac, integrity.hmac.data, sizeof(hmac));
  hmac[sizeof(hmac) - 1] ^= 1;
  integrity.hmac.data = hmac;
  TEST_ASSERT_FALSE(stun_integrity_check(&integrity, PASSWORD));
}

static void test_long_term_key_checks_sample() {
  uint8_t const data[] = {RFC5769_LONG_TERM_REQUEST};
  auto const integrity = integrity_of(sizeof(data), data);

  uint8_t key[STUN_LONG_TERM_KEY_SIZE];
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_long_term_key(LONG_TERM_USERNAME, LONG_TERM_REALM,
                                       LONG_TERM_PASSWORD, key));
  TEST_ASSERT_TRUE(stun_integrity_check(
      &integrity, (stun_const_view_t){.size = sizeof(key), .data = key}));
}

static void test_long_term_key_other_password_fails() {
  uint8_t const data[] = {RFC5769_LONG_TERM_REQUEST};
  auto const integrity = integrity_of(sizeof(data), data);

  uint8_t key[STUN_LONG_TERM_KEY_SIZE];
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_long_term_key(LONG_TERM_USERNAME, LONG_TERM_REALM,
                                       OTHER_PASSWORD, key));
  TEST_ASSERT_FALSE(stun_integrity_check(
      &integrity, (stun_const_view_t){.size = sizeof(key), .data = key}));
}

void integrity_tests() {
  RUN_TEST(test_integrity_request);
  RUN_TEST(test_integrity_ipv4_response);
  RUN_TEST(test_integrity_ipv6_response);
  RUN_TEST(test_integrity_wrong_hmac);
  RUN_TEST(test_long_term_key_checks_sample);
  RUN_TEST(test_long_term_key_other_password_fails);
}
