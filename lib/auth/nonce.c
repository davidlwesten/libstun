#include "nonce.h"

#include "../hmac.h"

#include <assert.h>
#include <string.h>

// the expiry and the salt, which the HMAC covers with the cookie and the
// algorithms
static constexpr size_t EXPIRY_SIZE = sizeof(stun_time_ms_t);
static constexpr size_t SALT_SIZE = 8;
static constexpr size_t COVERED_SIZE = EXPIRY_SIZE + SALT_SIZE;
static constexpr size_t RAW_SIZE = COVERED_SIZE + STUN_HMAC_SHA1_SIZE;

static_assert(EXPIRY_SIZE == 8, "the nonce's expiry is eight bytes");
static_assert(STUN_AUTH_NONCE_COOKIE_SIZE + RAW_SIZE * 2 ==
                  STUN_AUTH_NONCE_SIZE,
              "the nonce is the cookie, then its bytes in lowercase hex");

// base64 spells each 6 bits as one of these 64 digits, so the 24 feature
// bits take four
static constexpr char BASE64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static constexpr size_t DIGIT_BITS = 6;
static constexpr uint32_t DIGIT_MASK = (1u << DIGIT_BITS) - 1;
static constexpr size_t FEATURE_BITS = 24;
static constexpr size_t FEATURE_DIGITS = FEATURE_BITS / DIGIT_BITS;

static constexpr char COOKIE_PREFIX[] = "obMatJos2";
static constexpr size_t COOKIE_PREFIX_SIZE = sizeof(COOKIE_PREFIX) - 1;

static_assert(COOKIE_PREFIX_SIZE + FEATURE_DIGITS ==
                  STUN_AUTH_NONCE_COOKIE_SIZE,
              "the cookie is the prefix, then the features in base64");

// the feature bits in base64, the most significant digit first
static void features_encode(uint32_t features,
                            uint8_t out[static FEATURE_DIGITS]) {
  for (size_t i = 0; i < FEATURE_DIGITS; ++i) {
    size_t const shift = DIGIT_BITS * (FEATURE_DIGITS - 1 - i);
    out[i] = (uint8_t)BASE64[(features >> shift) & DIGIT_MASK];
  }
}

// the feature bits `in` spells in base64; false if a digit isn't one
static bool features_decode(uint8_t const in[static FEATURE_DIGITS],
                            uint32_t *features) {
  uint32_t decoded = 0;
  for (size_t i = 0; i < FEATURE_DIGITS; ++i) {
    char const *const digit = memchr(BASE64, in[i], sizeof(BASE64) - 1);
    if (!digit) {
      return false;
    }

    decoded = decoded << DIGIT_BITS | (uint32_t)(digit - BASE64);
  }

  *features = decoded;
  return true;
}

// the cookie: the prefix, then the feature bits
static void cookie_write(uint8_t out[static STUN_AUTH_NONCE_COOKIE_SIZE],
                         uint32_t features) {
  memcpy(out, COOKIE_PREFIX, COOKIE_PREFIX_SIZE);
  features_encode(features, out + COOKIE_PREFIX_SIZE);
}

static uint32_t features_of(stun_const_view_t algorithms) {
  return algorithms.size > 0 ? STUN_AUTH_FEATURE_PASSWORD_ALGORITHMS : 0;
}

uint32_t stun_auth_nonce_features(stun_const_view_t nonce) {
  if (nonce.size < STUN_AUTH_NONCE_COOKIE_SIZE ||
      memcmp(nonce.data, COOKIE_PREFIX, COOKIE_PREFIX_SIZE) != 0) {
    return 0;
  }

  uint32_t features;
  if (!features_decode(nonce.data + COOKIE_PREFIX_SIZE, &features)) {
    return 0;
  }

  return features;
}

// HMAC-SHA1 under the secret over the cookie, the expiry and salt, and the
// algorithms
static void nonce_hmac(stun_const_view_t secret,
                       uint8_t const cookie[static STUN_AUTH_NONCE_COOKIE_SIZE],
                       uint8_t const raw[static COVERED_SIZE],
                       stun_const_view_t algorithms,
                       uint8_t out[static STUN_HMAC_SHA1_SIZE]) {
  stun_const_view_t const covered[] = {
      {.size = STUN_AUTH_NONCE_COOKIE_SIZE, .data = cookie},
      {.size = COVERED_SIZE, .data = raw},
      algorithms,
  };
  stun_hmac_sha1(secret, sizeof(covered) / sizeof(covered[0]), covered, out);
}

static uint8_t hex_digit(uint8_t nibble) {
  static char const HEX[] = "0123456789abcdef";
  return (uint8_t)HEX[nibble];
}

// the byte two hex characters stand for, or -1 if one of them isn't one
static int hex_value(uint8_t c) {
  if (c >= '0' && c <= '9') {
    return (int)c - '0';
  }

  if (c >= 'a' && c <= 'f') {
    return (int)c - 'a' + 10;
  }

  return -1;
}

static void hex_write(uint8_t at[static 2], uint8_t byte) {
  at[0] = hex_digit(byte >> 4);
  at[1] = hex_digit(byte & 0x0F);
}

stun_result_t stun_auth_nonce_make(stun_const_view_t secret,
                                   stun_const_view_t algorithms,
                                   stun_time_ms_t expiry,
                                   stun_rng_t rng,
                                   stun_view_t out) {
  assert(rng.fill);

  if (out.size < STUN_AUTH_NONCE_SIZE) {
    return STUN_RESULT_NO_SPACE;
  }

  uint8_t raw[RAW_SIZE];
  for (size_t i = 0; i < EXPIRY_SIZE; ++i) {
    raw[i] = (uint8_t)(expiry >> (8 * (EXPIRY_SIZE - 1 - i)));
  }

  if (!rng.fill(rng.ctx, SALT_SIZE, raw + EXPIRY_SIZE)) {
    return STUN_RESULT_CALLBACK;
  }

  cookie_write(out.data, features_of(algorithms));

  uint8_t hmac[STUN_HMAC_SHA1_SIZE];
  nonce_hmac(secret, out.data, raw, algorithms, hmac);

  uint8_t *const hex = out.data + STUN_AUTH_NONCE_COOKIE_SIZE;
  for (size_t i = 0; i < COVERED_SIZE; ++i) {
    hex_write(hex + i * 2, raw[i]);
  }

  for (size_t i = 0; i < sizeof(hmac); ++i) {
    hex_write(hex + (COVERED_SIZE + i) * 2, hmac[i]);
  }

  return STUN_RESULT_OK;
}

bool stun_auth_nonce_check(stun_const_view_t secret,
                           stun_const_view_t algorithms,
                           stun_const_view_t nonce,
                           stun_duration_ms_t lifetime,
                           stun_time_ms_t now) {
  if (nonce.size != STUN_AUTH_NONCE_SIZE) {
    return false;
  }

  // the cookie these algorithms would have made: one claiming other
  // features is another server's, or a changed one
  uint8_t cookie[STUN_AUTH_NONCE_COOKIE_SIZE];
  cookie_write(cookie, features_of(algorithms));
  if (memcmp(cookie, nonce.data, sizeof(cookie)) != 0) {
    return false;
  }

  uint8_t const *const hex = nonce.data + STUN_AUTH_NONCE_COOKIE_SIZE;
  uint8_t raw[RAW_SIZE];
  for (size_t i = 0; i < RAW_SIZE; ++i) {
    int const high = hex_value(hex[i * 2]);
    int const low = hex_value(hex[i * 2 + 1]);

    if (high < 0 || low < 0) {
      return false;
    }

    raw[i] = (uint8_t)((high << 4) | low);
  }

  uint8_t computed[STUN_HMAC_SHA1_SIZE];
  nonce_hmac(secret, cookie, raw, algorithms, computed);

  // not memcmp, which may return at the first byte that differs: how long
  // the check takes would tell an attacker how much of a forged nonce is
  // right
  uint8_t difference = 0;
  for (size_t i = 0; i < sizeof(computed); ++i) {
    difference |= computed[i] ^ raw[COVERED_SIZE + i];
  }

  if (difference != 0) {
    return false;
  }

  stun_time_ms_t expiry = 0;
  for (size_t i = 0; i < EXPIRY_SIZE; ++i) {
    expiry = expiry << 8 | raw[i];
  }

  // the window's two edges: passed its expiry it's stale, and an expiry
  // more than a lifetime ahead is a clock reading this check can't place
  return now < expiry && expiry - now <= lifetime;
}
