#pragma once

#include <stdint.h>

#include <byo/stun/stun.h>

/**
 * @brief The HMAC-SHA1 of a message from its header up to where
 *        MESSAGE-INTEGRITY goes, with the header's length set to end after
 *        MESSAGE-INTEGRITY
 *
 * @param[in]  covered The message up to MESSAGE-INTEGRITY
 * @param[in]  key     The key to sign or check with
 * @param[out] out     The HMAC
 */
void stun_integrity_hmac(stun_const_view_t covered,
                         stun_const_view_t key,
                         uint8_t out[static STUN_HMAC_SHA1_SIZE]);

/**
 * @brief The HMAC-SHA256 of a message up to where MESSAGE-INTEGRITY-SHA256
 *        goes, with the header's length set to end after one of
 *        `value_size` bytes
 *
 * @param[in]  covered    The message up to MESSAGE-INTEGRITY-SHA256
 * @param[in]  key        The key to sign or check with
 * @param[in]  value_size The attribute's value size, which a truncated one
 *                        shortens
 * @param[out] out        The full HMAC
 */
void stun_integrity_hmac_sha256(stun_const_view_t covered,
                                stun_const_view_t key,
                                size_t value_size,
                                uint8_t out[static STUN_HMAC_SHA256_SIZE]);
