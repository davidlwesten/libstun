#pragma once

#include <stddef.h>
#include <stdint.h>

#include "view.h"

static constexpr size_t STUN_HMAC_SHA1_SIZE = 20;

/**
 * @brief The HMAC-SHA1 of a message given in pieces, as if they were one
 */
void stun_hmac_sha1(const_view_t key,
                    size_t count,
                    const_view_t const pieces[count],
                    uint8_t out[static STUN_HMAC_SHA1_SIZE]);
