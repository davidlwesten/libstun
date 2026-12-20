#include "nonce.h"

#include "../hmac_sha1.h"

#include <assert.h>
#include <string.h>

// the expiry and the salt, everything the HMAC covers
static constexpr size_t EXPIRY_SIZE = sizeof(stun_time_ms_t);
static constexpr size_t SALT_SIZE = 8;
static constexpr size_t COVERED_SIZE = EXPIRY_SIZE + SALT_SIZE;
static constexpr size_t RAW_SIZE = COVERED_SIZE + STUN_HMAC_SHA1_SIZE;

static_assert(EXPIRY_SIZE == 8, "the nonce's expiry is eight bytes");
static_assert(RAW_SIZE * 2 == STUN_AUTH_NONCE_SIZE,
              "the nonce is its bytes in lowercase hex");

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
                                   stun_time_ms_t expiry,
                                   stun_rng_t rng,
                                   stun_view_t out) {
  assert(rng.fill);

  if (secret.size == 0) {
    return STUN_RESULT_INVALID;
  }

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

  uint8_t hmac[STUN_HMAC_SHA1_SIZE];
  stun_const_view_t const covered = {
      .size = COVERED_SIZE,
      .data = raw,
  };
  stun_hmac_sha1(secret, 1, &covered, hmac);

  for (size_t i = 0; i < COVERED_SIZE; ++i) {
    hex_write(out.data + i * 2, raw[i]);
  }

  for (size_t i = 0; i < sizeof(hmac); ++i) {
    hex_write(out.data + (COVERED_SIZE + i) * 2, hmac[i]);
  }

  return STUN_RESULT_OK;
}

bool stun_auth_nonce_check(stun_const_view_t secret,
                           stun_const_view_t nonce,
                           stun_time_ms_t lifetime,
                           stun_time_ms_t now) {
  if (secret.size == 0) {
    return false;
  }

  if (nonce.size != STUN_AUTH_NONCE_SIZE) {
    return false;
  }

  uint8_t raw[RAW_SIZE];
  for (size_t i = 0; i < RAW_SIZE; ++i) {
    int const high = hex_value(nonce.data[i * 2]);
    int const low = hex_value(nonce.data[i * 2 + 1]);

    if (high < 0 || low < 0) {
      return false;
    }

    raw[i] = (uint8_t)((high << 4) | low);
  }

  uint8_t computed[STUN_HMAC_SHA1_SIZE];
  stun_const_view_t const covered = {
      .size = COVERED_SIZE,
      .data = raw,
  };
  stun_hmac_sha1(secret, 1, &covered, computed);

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
