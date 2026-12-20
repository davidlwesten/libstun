// Stateless nonces: made with a secret and a salt, checked against the
// secret with nothing kept in between

#include <unity.h>

#include "nonce.h"
#include "runner.h"

#include <stdio.h>
#include <string.h>

static stun_const_view_t const SECRET = {
    .size = 12,
    .data = (uint8_t const *)"nonce secret",
};

static stun_const_view_t const ANOTHER = {
    .size = 14,
    .data = (uint8_t const *)"another secret",
};

static stun_time_ms_t const NOW = 1000;
static stun_time_ms_t const LIFETIME = 60000;
static stun_time_ms_t const EXPIRY = NOW + LIFETIME;

// a counter, so every salt is different
static uint8_t next_random;

static bool fill(void * /*ctx*/, size_t size, uint8_t data[]) {
  for (size_t i = 0; i < size; ++i) {
    data[i] = next_random++;
  }

  return true;
}

static bool no_fill(void * /*ctx*/, size_t /*size*/, uint8_t /*data*/[]) {
  return false;
}

static stun_rng_t const RNG = {.fill = fill};

static stun_view_t out_to(uint8_t bytes[], size_t size) {
  return (stun_view_t){.size = size, .data = bytes};
}

static stun_const_view_t as_const(uint8_t const bytes[], size_t size) {
  return (stun_const_view_t){.size = size, .data = bytes};
}

// the bytes of a make that worked; the tests borrow them as they are
static void
make_into(uint8_t bytes[], stun_const_view_t secret, stun_time_ms_t expiry) {
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_nonce_make(secret, expiry, RNG,
                                         out_to(bytes, STUN_AUTH_NONCE_SIZE)));
}

static void test_nonce_made_then_checked() {
  uint8_t bytes[STUN_AUTH_NONCE_SIZE];
  make_into(bytes, SECRET, EXPIRY);

  stun_const_view_t const nonce = as_const(bytes, sizeof(bytes));
  TEST_ASSERT_TRUE(stun_auth_nonce_check(SECRET, nonce, LIFETIME, NOW));
  TEST_ASSERT_TRUE(stun_auth_nonce_check(SECRET, nonce, LIFETIME, EXPIRY - 1));

  // the whole thing is lowercase hex, the expiry and salt's 32 characters
  // and the HMAC's 40
  for (size_t i = 0; i < sizeof(bytes); ++i) {
    uint8_t const c = bytes[i];
    char where[64];
    snprintf(where, sizeof(where), "character %zu isn't lowercase hex", i);
    TEST_ASSERT_TRUE_MESSAGE((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'),
                             where);
  }
}

static void test_nonce_expired() {
  uint8_t bytes[STUN_AUTH_NONCE_SIZE];
  make_into(bytes, SECRET, EXPIRY);

  stun_const_view_t const nonce = as_const(bytes, sizeof(bytes));
  TEST_ASSERT_FALSE(stun_auth_nonce_check(SECRET, nonce, LIFETIME, EXPIRY));
  TEST_ASSERT_FALSE(stun_auth_nonce_check(SECRET, nonce, LIFETIME, EXPIRY + 1));
}

static void test_nonce_one_character_changed() {
  uint8_t bytes[STUN_AUTH_NONCE_SIZE];
  make_into(bytes, SECRET, EXPIRY);

  // every character, wherever it sits, is part of what the check matches
  uint8_t changed[STUN_AUTH_NONCE_SIZE];
  for (size_t i = 0; i < sizeof(changed); ++i) {
    memcpy(changed, bytes, sizeof(changed));
    changed[i] = changed[i] == '0' ? '1' : '0';

    stun_const_view_t const nonce = as_const(changed, sizeof(changed));
    char where[64];
    snprintf(where, sizeof(where), "character %zu changed still checked", i);
    TEST_ASSERT_FALSE_MESSAGE(
        stun_auth_nonce_check(SECRET, nonce, LIFETIME, NOW), where);
  }
}

static void test_nonce_not_lowercase_hex() {
  uint8_t bytes[STUN_AUTH_NONCE_SIZE];
  make_into(bytes, SECRET, EXPIRY);

  // 'z' and 'Z': the nonces made here are lowercase, and the check takes
  // nothing else for them
  uint8_t lower[STUN_AUTH_NONCE_SIZE];
  memcpy(lower, bytes, sizeof(lower));
  lower[0] = 'z';
  TEST_ASSERT_FALSE(stun_auth_nonce_check(
      SECRET, as_const(lower, sizeof(lower)), LIFETIME, NOW));

  uint8_t upper[STUN_AUTH_NONCE_SIZE];
  memcpy(upper, bytes, sizeof(upper));
  upper[0] = 'A';
  TEST_ASSERT_FALSE(stun_auth_nonce_check(
      SECRET, as_const(upper, sizeof(upper)), LIFETIME, NOW));
}

static void test_nonce_wrong_length() {
  uint8_t bytes[STUN_AUTH_NONCE_SIZE + 1];
  make_into(bytes, SECRET, EXPIRY);

  TEST_ASSERT_FALSE(stun_auth_nonce_check(
      SECRET, as_const(bytes, STUN_AUTH_NONCE_SIZE - 1), LIFETIME, NOW));
  TEST_ASSERT_FALSE(stun_auth_nonce_check(
      SECRET, as_const(bytes, sizeof(bytes)), LIFETIME, NOW));
  TEST_ASSERT_FALSE(
      stun_auth_nonce_check(SECRET, as_const(bytes, 0), LIFETIME, NOW));
}

static void test_nonce_another_secret() {
  uint8_t bytes[STUN_AUTH_NONCE_SIZE];
  make_into(bytes, SECRET, EXPIRY);

  stun_const_view_t const nonce = as_const(bytes, sizeof(bytes));
  TEST_ASSERT_FALSE(stun_auth_nonce_check(ANOTHER, nonce, LIFETIME, NOW));

  uint8_t other[STUN_AUTH_NONCE_SIZE];
  make_into(other, ANOTHER, EXPIRY);

  stun_const_view_t const made_with_other = as_const(other, sizeof(other));
  TEST_ASSERT_FALSE(
      stun_auth_nonce_check(SECRET, made_with_other, LIFETIME, NOW));
  TEST_ASSERT_TRUE(
      stun_auth_nonce_check(ANOTHER, made_with_other, LIFETIME, NOW));
}

static void test_nonce_same_time_differs() {
  // the salt keeps two nonces made for the same expiry apart, so neither
  // stands in for the other
  uint8_t first[STUN_AUTH_NONCE_SIZE];
  uint8_t second[STUN_AUTH_NONCE_SIZE];
  make_into(first, SECRET, EXPIRY);
  make_into(second, SECRET, EXPIRY);

  TEST_ASSERT_TRUE(memcmp(first, second, sizeof(first)) != 0);
  TEST_ASSERT_TRUE(stun_auth_nonce_check(SECRET, as_const(first, sizeof(first)),
                                         LIFETIME, NOW));
  TEST_ASSERT_TRUE(stun_auth_nonce_check(
      SECRET, as_const(second, sizeof(second)), LIFETIME, NOW));
}

static void test_nonce_expiry_too_far() {
  // an expiry is absolute on a clock whose origin may reset, so one more
  // than a whole lifetime ahead belongs to a reading this check can't
  // place: after a restart it would let a nonce live past its lifetime
  // by the old uptime
  uint8_t bytes[STUN_AUTH_NONCE_SIZE];
  make_into(bytes, SECRET, NOW + LIFETIME + 1);

  stun_const_view_t const nonce = as_const(bytes, sizeof(bytes));
  TEST_ASSERT_FALSE(stun_auth_nonce_check(SECRET, nonce, LIFETIME, NOW));

  // once the clock catches up to a lifetime's difference it's in date
  TEST_ASSERT_TRUE(stun_auth_nonce_check(SECRET, nonce, LIFETIME, NOW + 1));
}

static void test_nonce_empty_secret() {
  // an HMAC under an empty key is one anyone can compute, so nothing is
  // made under it and nothing made under it is taken for valid
  stun_const_view_t const nothing = {};
  uint8_t bytes[STUN_AUTH_NONCE_SIZE];
  TEST_ASSERT_EQUAL(
      STUN_RESULT_INVALID,
      stun_auth_nonce_make(nothing, EXPIRY, RNG, out_to(bytes, sizeof(bytes))));

  make_into(bytes, SECRET, EXPIRY);
  TEST_ASSERT_FALSE(stun_auth_nonce_check(
      nothing, as_const(bytes, sizeof(bytes)), LIFETIME, NOW));
}

static void test_nonce_make_failures() {
  uint8_t bytes[STUN_AUTH_NONCE_SIZE];

  stun_view_t tight = out_to(bytes, STUN_AUTH_NONCE_SIZE - 1);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_auth_nonce_make(SECRET, EXPIRY, RNG, tight));

  stun_rng_t const broken = {.fill = no_fill};
  TEST_ASSERT_EQUAL(STUN_RESULT_CALLBACK,
                    stun_auth_nonce_make(SECRET, EXPIRY, broken,
                                         out_to(bytes, sizeof(bytes))));
}

void nonce_tests() {
  RUN_TEST(test_nonce_made_then_checked);
  RUN_TEST(test_nonce_expired);
  RUN_TEST(test_nonce_one_character_changed);
  RUN_TEST(test_nonce_not_lowercase_hex);
  RUN_TEST(test_nonce_wrong_length);
  RUN_TEST(test_nonce_another_secret);
  RUN_TEST(test_nonce_same_time_differs);
  RUN_TEST(test_nonce_expiry_too_far);
  RUN_TEST(test_nonce_empty_secret);
  RUN_TEST(test_nonce_make_failures);
}
