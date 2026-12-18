#pragma once

#include <byo/stun/stun.h>

#include <stdint.h>

/**
 * @brief The CRC-32 of `data`, as ITU V.42 defines it
 */
uint32_t stun_crc32(stun_const_view_t data);

/**
 * @brief What a FINGERPRINT's CRC-32 is XORed with
 *
 * So that it doesn't match a CRC-32 that another protocol's packets carry in
 * the same place.
 */
static constexpr uint32_t STUN_FINGERPRINT_XOR = 0x5354554E;
