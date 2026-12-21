#include <byo/stun/auth.h>

#include "md5.h"

// the two are separate anonymous enums, so compare them as sizes
static_assert((size_t)STUN_LONG_TERM_KEY_SIZE == (size_t)STUN_MD5_SIZE,
              "the key is the digest, so they have to be the same size");

stun_result_t stun_long_term_key(stun_const_view_t username,
                                 stun_const_view_t realm,
                                 stun_const_view_t password,
                                 uint8_t key[STUN_LONG_TERM_KEY_SIZE]) {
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

  stun_md5(sizeof(pieces) / sizeof(pieces[0]), pieces, key);
  return STUN_RESULT_OK;
}
