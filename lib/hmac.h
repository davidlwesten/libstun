#pragma once

#include <stddef.h>
#include <stdint.h>

#include <byo/stun/stun.h>

#include "sha.h"

/**
 * @brief The HMAC-SHA1 of a message given in pieces, as if they were one
 */
void stun_hmac_sha1(stun_const_view_t key,
                    size_t count,
                    stun_const_view_t const pieces[count],
                    uint8_t out[static STUN_HMAC_SHA1_SIZE]);

/**
 * @brief The HMAC-SHA256 of a message given in pieces, as if they were one
 */
void stun_hmac_sha256(stun_const_view_t key,
                      size_t count,
                      stun_const_view_t const pieces[count],
                      uint8_t out[static STUN_SHA256_SIZE]);
