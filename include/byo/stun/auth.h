#pragma once

#include <byo/stun/stun.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  /// The size of the key stun_long_term_key derives
  STUN_LONG_TERM_KEY_SIZE = 16,
};

/**
 * @brief The key for long-term credentials, MD5(username ":" realm ":"
 *        password)
 *
 * Pass it as integrity_key to the send calls and to stun_integrity_check.
 * All three are already prepared with OpaqueString, as the short-term
 * password is.
 *
 * @param[in]  username The USERNAME value
 * @param[in]  realm    The REALM value the server sent
 * @param[in]  password The user's password, prepared
 * @param[out] key      Where the STUN_LONG_TERM_KEY_SIZE bytes go
 */
void stun_long_term_key(stun_const_view_t username,
                        stun_const_view_t realm,
                        stun_const_view_t password,
                        uint8_t key[STUN_LONG_TERM_KEY_SIZE]);

#ifdef __cplusplus
}
#endif
