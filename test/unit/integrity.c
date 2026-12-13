#include <unity.h>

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

static stun_attribute_iterator_t attributes;

// the MESSAGE-INTEGRITY of a message, which has to parse and carry one
static stun_message_integrity_t integrity_of(size_t size,
                                             uint8_t const data[]) {
  auto const parsed = stun_message_parse(
      (const_view_t){.size = size, .data = data}, &attributes);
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

void integrity_tests() {
  RUN_TEST(test_integrity_request);
  RUN_TEST(test_integrity_ipv4_response);
  RUN_TEST(test_integrity_ipv6_response);
  RUN_TEST(test_integrity_wrong_hmac);
}
