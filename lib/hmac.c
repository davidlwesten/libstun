/*
 * HMAC from the sample code in RFC 6234, "US Secure Hash Algorithms (SHA and
 * SHA-based HMAC and HKDF)", hmac.c. RFC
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
 * Modified: without the interface that chooses between hashes, it's written
 * once over sha.h's. Nothing can fail, the message comes in pieces, and it
 * uses fixed-width types.
 */

#include "hmac.h"

#include <assert.h>

static void hmac(stun_sha_algorithm_t const *algorithm,
                 stun_const_view_t key,
                 size_t count,
                 stun_const_view_t const pieces[count],
                 uint8_t out[]) {
  assert(pieces || count == 0);

  // a key longer than a block is replaced by its hash
  uint8_t hashed_key[STUN_SHA_MAX_SIZE];
  if (key.size > STUN_SHA_BLOCK_SIZE) {
    auto sha = stun_sha_begin(algorithm);
    stun_sha_input(&sha, key);
    stun_sha_end(&sha, hashed_key);
    key = (stun_const_view_t){.size = algorithm->size, .data = hashed_key};
  }

  // the key, padded with zeros to a block, XORed with the pads
  uint8_t inner_pad[STUN_SHA_BLOCK_SIZE];
  uint8_t outer_pad[STUN_SHA_BLOCK_SIZE];
  for (size_t i = 0; i < STUN_SHA_BLOCK_SIZE; i++) {
    uint8_t const k = i < key.size ? key.data[i] : 0;
    inner_pad[i] = (uint8_t)(k ^ 0x36);
    outer_pad[i] = (uint8_t)(k ^ 0x5C);
  }

  // H(key ^ outer pad, H(key ^ inner pad, message))
  auto inner = stun_sha_begin(algorithm);
  stun_sha_input(&inner, (stun_const_view_t){.size = STUN_SHA_BLOCK_SIZE,
                                             .data = inner_pad});
  for (size_t i = 0; i < count; i++) {
    stun_sha_input(&inner, pieces[i]);
  }

  uint8_t inner_hash[STUN_SHA_MAX_SIZE];
  stun_sha_end(&inner, inner_hash);

  auto outer = stun_sha_begin(algorithm);
  stun_sha_input(&outer, (stun_const_view_t){.size = STUN_SHA_BLOCK_SIZE,
                                             .data = outer_pad});
  stun_sha_input(
      &outer, (stun_const_view_t){.size = algorithm->size, .data = inner_hash});
  stun_sha_end(&outer, out);
}

void stun_hmac_sha1(stun_const_view_t key,
                    size_t count,
                    stun_const_view_t const pieces[count],
                    uint8_t out[static STUN_HMAC_SHA1_SIZE]) {
  hmac(&STUN_SHA1, key, count, pieces, out);
}

void stun_hmac_sha256(stun_const_view_t key,
                      size_t count,
                      stun_const_view_t const pieces[count],
                      uint8_t out[static STUN_SHA256_SIZE]) {
  hmac(&STUN_SHA256, key, count, pieces, out);
}
