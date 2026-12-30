#include <byo/stun/auth.h>

#include "../sha.h"
#include "md5.h"

#include <assert.h>

static_assert((size_t)STUN_LONG_TERM_KEY_MD5_SIZE == (size_t)STUN_MD5_SIZE);
static_assert((size_t)STUN_LONG_TERM_KEY_SHA256_SIZE ==
              (size_t)STUN_SHA256_SIZE);

stun_result_t stun_long_term_key(stun_password_algorithm_t algorithm,
                                 stun_const_view_t username,
                                 stun_const_view_t realm,
                                 stun_const_view_t password,
                                 uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE],
                                 size_t *size) {
  assert(size);

  if (password.size == 0) {
    return STUN_RESULT_INVALID;
  }

  // the colons between the three are part of what gets hashed
  static constexpr uint8_t COLON = ':';

  stun_const_view_t const pieces[] = {
      {.size = username.size, .data = username.data},
      {.size = 1, .data = &COLON},
      {.size = realm.size, .data = realm.data},
      {.size = 1, .data = &COLON},
      {.size = password.size, .data = password.data},
  };
  size_t const count = sizeof(pieces) / sizeof(pieces[0]);

  switch (algorithm) {
  case STUN_PASSWORD_ALGORITHM_MD5:
    stun_md5(count, pieces, key);
    *size = STUN_LONG_TERM_KEY_MD5_SIZE;
    return STUN_RESULT_OK;
  case STUN_PASSWORD_ALGORITHM_SHA256: {
    auto sha = stun_sha_begin(&STUN_SHA256);
    for (size_t i = 0; i < count; ++i) {
      stun_sha_input(&sha, pieces[i]);
    }

    stun_sha_end(&sha, key);
    *size = STUN_LONG_TERM_KEY_SHA256_SIZE;
    return STUN_RESULT_OK;
  }
  default:
    return STUN_RESULT_INVALID;
  }
}
