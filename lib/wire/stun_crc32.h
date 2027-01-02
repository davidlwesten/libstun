// clang-format off
// //////////////////////////////////////////////////////////
// Crc32.cpp
// Copyright (c) 2011-2019 Stephan Brumme. All rights reserved.
// Slicing-by-16 contributed by Bulat Ziganshin
// Tableless bytewise CRC contributed by Hagai Gold
// see http://create.stephan-brumme.com/disclaimer.html
//
// zlib License
//
// Copyright (c) 2011-2016 Stephan Brumme
//
// This software is provided 'as-is', without any express or implied warranty. In no event will the authors be held liable for any damages arising from the use of this software.
// Permission is granted to anyone to use this software for any purpose, including commercial applications, and to alter it and redistribute it freely, subject to the following restrictions:
// 1. The origin of this software must not be misrepresented; you must not claim that you wrote the original software.
//    If you use this software in a product, an acknowledgment in the product documentation would be appreciated but is not required.
// 2. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original software.
// 3. This notice may not be removed or altered from any source distribution.
// clang-format on
//
// Modified: crc32_halfbyte became stun_crc32, a static inline C function
// in a header, so a BPF program can include it too; it takes no running CRC,
// indexes the bytes instead of moving a pointer, for the verifier to bound
// the loop, and its table and names follow libstun's style.

#ifndef STUN_CRC32_H
#define STUN_CRC32_H

#include <stddef.h>
#include <stdint.h>

/**
 * @brief What a FINGERPRINT's CRC-32 is XORed with
 *
 * So that it doesn't match a CRC-32 that another protocol's packets carry in
 * the same place.
 */
constexpr uint32_t STUN_FINGERPRINT_XOR = 0x5354554E;

/**
 * @brief The CRC-32 of `size` bytes at `bytes`, as ITU V.42 defines it
 */
static inline uint32_t stun_crc32(size_t size, uint8_t const *bytes) {
  // the CRC of each half-byte
  static uint32_t const LOOKUP[16] = {
      0x00000000, 0x1DB71064, 0x3B6E20C8, 0x26D930AC, 0x76DC4190, 0x6B6B51F4,
      0x4DB26158, 0x5005713C, 0xEDB88320, 0xF00F9344, 0xD6D6A3E8, 0xCB61B38C,
      0x9B64C2B0, 0x86D3D2D4, 0xA00AE278, 0xBDBDF21C,
  };

  uint32_t crc = ~UINT32_C(0);
  for (size_t i = 0; i < size; i++) {
    crc = LOOKUP[(crc ^ bytes[i]) & 0x0F] ^ (crc >> 4);
    crc = LOOKUP[(crc ^ (bytes[i] >> 4)) & 0x0F] ^ (crc >> 4);
  }
  return ~crc;
}

#endif
