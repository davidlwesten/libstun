/*
 * SHA-1 and HMAC from the sample code in RFC 6234, "US Secure Hash
 * Algorithms (SHA and SHA-based HMAC and HKDF)", sha1.c and hmac.c. RFC
 * 6234's notice:
 *
 * Copyright (c) 2011 IETF Trust and the persons identified as
 * authors of the code.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or
 * without modification, are permitted provided that the following
 * conditions are met:
 *
 * - Redistributions of source code must retain the above
 *   copyright notice, this list of conditions and
 *   the following disclaimer.
 *
 * - Redistributions in binary form must reproduce the above
 *   copyright notice, this list of conditions and the following
 *   disclaimer in the documentation and/or other materials provided
 *   with the distribution.
 *
 * - Neither the name of Internet Society, IETF or IETF Trust, nor
 *   the names of specific contributors, may be used to endorse or
 *   promote products derived from this software without specific
 *   prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND
 * CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
 * EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Modified: only SHA-1 and HMAC-SHA1 are kept, without the interface that
 * chooses between hashes. Messages are whole bytes, at most 2^61 - 1 of them,
 * so there are no final bits and no length overflow to report, and nothing
 * can fail. The HMAC takes its message in pieces, and it uses fixed-width
 * types.
 */

#include "hmac_sha1.h"

#include <assert.h>

static constexpr size_t BLOCK_SIZE = 64;
// where a block's last 8 bytes, which hold the length in the final one, start
static constexpr size_t LENGTH_OFFSET = BLOCK_SIZE - 8;

typedef struct sha1 {
  uint32_t hash[5];
  uint8_t block[BLOCK_SIZE];
  // how much of `block` is filled
  size_t used;
  // the message's length so far, in bytes
  uint64_t length;
} sha1_t;

static uint32_t rotate_left(uint32_t word, unsigned bits) {
  return word << bits | word >> (32 - bits);
}

static sha1_t sha1_begin() {
  return (sha1_t){
      .hash = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0},
  };
}

static void sha1_process_block(sha1_t *sha1) {
  static constexpr uint32_t K[4] = {0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC,
                                    0xCA62C1D6};

  uint32_t w[80];
  for (size_t t = 0; t < 16; t++) {
    w[t] = (uint32_t)sha1->block[t * 4] << 24 |
           (uint32_t)sha1->block[t * 4 + 1] << 16 |
           (uint32_t)sha1->block[t * 4 + 2] << 8 |
           (uint32_t)sha1->block[t * 4 + 3];
  }

  for (size_t t = 16; t < 80; t++) {
    w[t] = rotate_left(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
  }

  uint32_t a = sha1->hash[0];
  uint32_t b = sha1->hash[1];
  uint32_t c = sha1->hash[2];
  uint32_t d = sha1->hash[3];
  uint32_t e = sha1->hash[4];

  for (size_t t = 0; t < 80; t++) {
    uint32_t f;
    if (t < 20) {
      f = (b & c) ^ (~b & d);
    } else if (t < 40 || t >= 60) {
      f = b ^ c ^ d;
    } else {
      f = (b & c) ^ (b & d) ^ (c & d);
    }

    uint32_t const temp = rotate_left(a, 5) + f + e + w[t] + K[t / 20];
    e = d;
    d = c;
    c = rotate_left(b, 30);
    b = a;
    a = temp;
  }

  sha1->hash[0] += a;
  sha1->hash[1] += b;
  sha1->hash[2] += c;
  sha1->hash[3] += d;
  sha1->hash[4] += e;
  sha1->used = 0;
}

static void sha1_input(sha1_t *sha1, stun_const_view_t bytes) {
  assert(bytes.data || bytes.size == 0);

  for (size_t i = 0; i < bytes.size; i++) {
    sha1->block[sha1->used++] = bytes.data[i];
    if (sha1->used == BLOCK_SIZE) {
      sha1_process_block(sha1);
    }
  }

  sha1->length += bytes.size;
}

static void sha1_end(sha1_t *sha1, uint8_t out[static STUN_HMAC_SHA1_SIZE]) {
  // a 1 bit, zeros up to the length, in a second block if this one has no
  // room left for it
  sha1->block[sha1->used++] = 0x80;
  if (sha1->used > LENGTH_OFFSET) {
    while (sha1->used < BLOCK_SIZE) {
      sha1->block[sha1->used++] = 0;
    }
    sha1_process_block(sha1);
  }

  while (sha1->used < LENGTH_OFFSET) {
    sha1->block[sha1->used++] = 0;
  }

  // the length in bits, big-endian
  uint64_t const bits = sha1->length * 8;
  for (size_t i = 0; i < 8; i++) {
    sha1->block[LENGTH_OFFSET + i] = (uint8_t)(bits >> (56 - 8 * i));
  }
  sha1_process_block(sha1);

  for (size_t i = 0; i < STUN_HMAC_SHA1_SIZE; i++) {
    out[i] = (uint8_t)(sha1->hash[i / 4] >> (24 - 8 * (i % 4)));
  }
}

void stun_hmac_sha1(stun_const_view_t key,
                    size_t count,
                    stun_const_view_t const pieces[count],
                    uint8_t out[static STUN_HMAC_SHA1_SIZE]) {
  assert(pieces || count == 0);

  // a key longer than a block is replaced by its hash
  uint8_t hashed_key[STUN_HMAC_SHA1_SIZE];
  if (key.size > BLOCK_SIZE) {
    auto sha1 = sha1_begin();
    sha1_input(&sha1, key);
    sha1_end(&sha1, hashed_key);
    key = (stun_const_view_t){.size = sizeof(hashed_key), .data = hashed_key};
  }

  // the key, padded with zeros to a block, XORed with the pads
  uint8_t inner_pad[BLOCK_SIZE];
  uint8_t outer_pad[BLOCK_SIZE];
  for (size_t i = 0; i < BLOCK_SIZE; i++) {
    uint8_t const k = i < key.size ? key.data[i] : 0;
    inner_pad[i] = (uint8_t)(k ^ 0x36);
    outer_pad[i] = (uint8_t)(k ^ 0x5C);
  }

  // SHA-1(key ^ outer pad, SHA-1(key ^ inner pad, message))
  auto inner = sha1_begin();
  sha1_input(&inner,
             (stun_const_view_t){.size = BLOCK_SIZE, .data = inner_pad});
  for (size_t i = 0; i < count; i++) {
    sha1_input(&inner, pieces[i]);
  }

  uint8_t inner_hash[STUN_HMAC_SHA1_SIZE];
  sha1_end(&inner, inner_hash);

  auto outer = sha1_begin();
  sha1_input(&outer,
             (stun_const_view_t){.size = BLOCK_SIZE, .data = outer_pad});
  sha1_input(&outer, (stun_const_view_t){.size = sizeof(inner_hash),
                                         .data = inner_hash});
  sha1_end(&outer, out);
}
