#pragma once

#include <stdint.h>

#include <byo/stun/stun.h>

#include "view.h"

/**
 * @brief The HMAC-SHA1 of a message from its header up to where
 *        MESSAGE-INTEGRITY goes, with the header's length set to end after
 *        MESSAGE-INTEGRITY
 *
 * @param[in]  covered The message up to MESSAGE-INTEGRITY
 * @param[in]  key     The key to sign or check with
 * @param[out] out     The HMAC
 */
void stun_integrity_hmac(const_view_t covered,
                         stun_const_view_t key,
                         uint8_t out[static STUN_HMAC_SHA1_SIZE]);
