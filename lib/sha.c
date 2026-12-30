/*
 * The padding SHA-1 and SHA-256 share, from the sample code in RFC 6234, "US
 * Secure Hash Algorithms (SHA and SHA-based HMAC and HKDF)", sha1.c and
 * sha224-256.c. RFC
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
 * Modified: written once for both hashes. Messages are whole bytes, at most
 * 2^61 - 1 of them, so there are no final bits and no length overflow to
 * report, and nothing can fail.
 */

#include "sha.h"

#include <assert.h>
#include <string.h>

// where a block's last 8 bytes, which hold the length in the final one, start
static constexpr size_t LENGTH_OFFSET = STUN_SHA_BLOCK_SIZE - 8;

stun_sha_t stun_sha_begin(stun_sha_algorithm_t const *algorithm) {
  stun_sha_t sha = {.algorithm = algorithm};
  for (size_t i = 0; i < STUN_SHA_MAX_WORDS; i++) {
    sha.hash[i] = algorithm->initial[i];
  }
  return sha;
}

static void process_block(stun_sha_t *sha) {
  sha->algorithm->process_block(sha->hash, sha->block);
  sha->used = 0;
}

void stun_sha_input(stun_sha_t *sha, stun_const_view_t bytes) {
  assert(bytes.data || bytes.size == 0);

  sha->length += bytes.size;
  if (bytes.size == 0) {
    return;
  }

  uint8_t const *data = bytes.data;
  size_t size = bytes.size;

  // top up a block already started
  if (sha->used > 0) {
    size_t const room = STUN_SHA_BLOCK_SIZE - sha->used;
    size_t const taken = size < room ? size : room;
    memcpy(sha->block + sha->used, data, taken);
    sha->used += taken;
    data += taken;
    size -= taken;
    if (sha->used < STUN_SHA_BLOCK_SIZE) {
      return;
    }

    process_block(sha);
  }

  // whole blocks are hashed where they are
  for (; size >= STUN_SHA_BLOCK_SIZE;
       data += STUN_SHA_BLOCK_SIZE, size -= STUN_SHA_BLOCK_SIZE) {
    sha->algorithm->process_block(sha->hash, data);
  }

  memcpy(sha->block, data, size);
  sha->used = size;
}

void stun_sha_end(stun_sha_t *sha, uint8_t out[]) {
  // a 1 bit, zeros up to the length, in a second block if this one has no
  // room left for it
  sha->block[sha->used++] = 0x80;
  if (sha->used > LENGTH_OFFSET) {
    memset(sha->block + sha->used, 0, STUN_SHA_BLOCK_SIZE - sha->used);
    process_block(sha);
  }

  memset(sha->block + sha->used, 0, LENGTH_OFFSET - sha->used);

  // the length in bits, big-endian
  uint64_t const bits = sha->length * 8;
  for (size_t i = 0; i < 8; i++) {
    sha->block[LENGTH_OFFSET + i] = (uint8_t)(bits >> (56 - 8 * i));
  }
  process_block(sha);

  for (size_t i = 0; i < sha->algorithm->size; i++) {
    out[i] = (uint8_t)(sha->hash[i / 4] >> (24 - 8 * (i % 4)));
  }
}
