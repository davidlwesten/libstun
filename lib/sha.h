#pragma once

#include <stddef.h>
#include <stdint.h>

#include <byo/stun/stun.h>

static constexpr size_t STUN_SHA_BLOCK_SIZE = 64;
static constexpr size_t STUN_SHA256_SIZE = 32;
static constexpr size_t STUN_SHA_MAX_SIZE = STUN_SHA256_SIZE;
/** @brief The largest hash state, in 32-bit words */
static constexpr size_t STUN_SHA_MAX_WORDS = STUN_SHA_MAX_SIZE / 4;

/** @brief One of the SHA hashes with 64-byte blocks and 32-bit words */
typedef struct stun_sha_algorithm {
  /// The digest's size in bytes, at most STUN_SHA_MAX_SIZE
  size_t size;
  /// The hash's initial value; words past the digest's are unused
  uint32_t initial[STUN_SHA_MAX_WORDS];
  /// Folds a full block into the hash
  void (*process_block)(uint32_t hash[STUN_SHA_MAX_WORDS],
                        uint8_t const block[STUN_SHA_BLOCK_SIZE]);
} stun_sha_algorithm_t;

extern stun_sha_algorithm_t const STUN_SHA1;
extern stun_sha_algorithm_t const STUN_SHA256;

/** @brief A hash in progress */
typedef struct stun_sha {
  stun_sha_algorithm_t const *algorithm;
  uint32_t hash[STUN_SHA_MAX_WORDS];
  uint8_t block[STUN_SHA_BLOCK_SIZE];
  /// How much of `block` is filled
  size_t used;
  /// The message's length so far, in bytes
  uint64_t length;
} stun_sha_t;

/** @brief Start hashing a message with `algorithm` */
stun_sha_t stun_sha_begin(stun_sha_algorithm_t const *algorithm);

/** @brief Hash the next bytes of the message */
void stun_sha_input(stun_sha_t *sha, stun_const_view_t bytes);

/** @brief Finish the message and write its digest, the algorithm's size */
void stun_sha_end(stun_sha_t *sha, uint8_t out[]);
