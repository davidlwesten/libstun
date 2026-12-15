/*
 * This is an OpenSSL-compatible implementation of the RSA Data Security, Inc.
 * MD5 Message-Digest Algorithm (RFC 1321).
 *
 * Homepage:
 * http://openwall.info/wiki/people/solar/software/public-domain-source-code/md5
 *
 * Author:
 * Alexander Peslyak, better known as Solar Designer <solar at openwall.com>
 *
 * This software was written by Alexander Peslyak in 2001.  No copyright is
 * claimed, and the software is hereby placed in the public domain.
 * In case this attempt to disclaim copyright and place the software in the
 * public domain is deemed null and void, then the software is
 * Copyright (c) 2001 Alexander Peslyak and it is hereby released to the
 * general public under the following terms:
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted.
 *
 * There's ABSOLUTELY NO WARRANTY, express or implied.
 *
 * Modified: only the digest is kept, without the OpenSSL-compatible interface
 * that takes a context the caller holds. The message goes in as pieces rather
 * than through repeated updates, and nothing can fail: messages are whole
 * bytes, at most 2^61 - 1 of them, so there are no final bits and no length
 * overflow to report. The word type is uint32_t rather than one that need only
 * be 32 bits or wider, the OpenSSL guard and the x86 fast path that reads words
 * through a cast pointer are gone in favour of the portable byte-by-byte read,
 * and it uses fixed-width types throughout. The pieces are stun_const_view_t
 * from the public header rather than lib/'s internal view type, since the
 * module is built only on the public API.
 */

#include "md5.h"

#include <assert.h>
#include <string.h>

static constexpr size_t BLOCK_SIZE = 64;
// how many words a block holds
static constexpr size_t BLOCK_WORDS = BLOCK_SIZE / sizeof(uint32_t);
// where the length in bits goes at the end of the last block
static constexpr size_t LENGTH_OFFSET = BLOCK_SIZE - 8;

typedef struct md5 {
  // the message's length so far, low and high halves of a 64-bit count
  uint32_t lo;
  uint32_t hi;
  uint32_t a;
  uint32_t b;
  uint32_t c;
  uint32_t d;
  uint8_t buffer[BLOCK_SIZE];
  // the last block read, as words in host byte order
  uint32_t block[BLOCK_WORDS];
} md5_t;

/*
 * The basic MD5 functions.
 *
 * F and G are optimized compared to their RFC 1321 definitions for
 * architectures that lack an AND-NOT instruction, just like in Colin Plumb's
 * implementation.
 */
static uint32_t f(uint32_t x, uint32_t y, uint32_t z) {
  return z ^ (x & (y ^ z));
}

static uint32_t g(uint32_t x, uint32_t y, uint32_t z) {
  return y ^ (z & (x ^ y));
}

static uint32_t h(uint32_t x, uint32_t y, uint32_t z) { return (x ^ y) ^ z; }

static uint32_t h2(uint32_t x, uint32_t y, uint32_t z) { return x ^ (y ^ z); }

static uint32_t i(uint32_t x, uint32_t y, uint32_t z) { return y ^ (x | ~z); }

/*
 * The MD5 transformation for all four rounds.
 */
static void step(uint32_t (*fn)(uint32_t, uint32_t, uint32_t),
                 uint32_t *a,
                 uint32_t b,
                 uint32_t c,
                 uint32_t d,
                 uint32_t x,
                 uint32_t t,
                 unsigned s) {
  *a += fn(b, c, d) + x + t;
  *a = (*a << s) | (*a >> (32 - s));
  *a += b;
}

// reads four input bytes in little-endian byte order into a properly aligned
// word in host byte order, so it works whichever endianness the machine is
static uint32_t read_le(uint8_t const *bytes) {
  return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 |
         (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}

static void write_le(uint8_t out[static 4], uint32_t word) {
  out[0] = (uint8_t)word;
  out[1] = (uint8_t)(word >> 8);
  out[2] = (uint8_t)(word >> 16);
  out[3] = (uint8_t)(word >> 24);
}

/*
 * This processes one or more 64-byte data blocks, but does NOT update the bit
 * counters.  There are no alignment requirements.
 */
static uint8_t const *body(md5_t *md5, uint8_t const *data, size_t size) {
  uint32_t a = md5->a;
  uint32_t b = md5->b;
  uint32_t c = md5->c;
  uint32_t d = md5->d;

  do {
    uint32_t const saved_a = a;
    uint32_t const saved_b = b;
    uint32_t const saved_c = c;
    uint32_t const saved_d = d;

    for (size_t n = 0; n < BLOCK_WORDS; n++) {
      md5->block[n] = read_le(data + n * 4);
    }

    /* Round 1 */
    step(f, &a, b, c, d, md5->block[0], 0xd76aa478, 7);
    step(f, &d, a, b, c, md5->block[1], 0xe8c7b756, 12);
    step(f, &c, d, a, b, md5->block[2], 0x242070db, 17);
    step(f, &b, c, d, a, md5->block[3], 0xc1bdceee, 22);
    step(f, &a, b, c, d, md5->block[4], 0xf57c0faf, 7);
    step(f, &d, a, b, c, md5->block[5], 0x4787c62a, 12);
    step(f, &c, d, a, b, md5->block[6], 0xa8304613, 17);
    step(f, &b, c, d, a, md5->block[7], 0xfd469501, 22);
    step(f, &a, b, c, d, md5->block[8], 0x698098d8, 7);
    step(f, &d, a, b, c, md5->block[9], 0x8b44f7af, 12);
    step(f, &c, d, a, b, md5->block[10], 0xffff5bb1, 17);
    step(f, &b, c, d, a, md5->block[11], 0x895cd7be, 22);
    step(f, &a, b, c, d, md5->block[12], 0x6b901122, 7);
    step(f, &d, a, b, c, md5->block[13], 0xfd987193, 12);
    step(f, &c, d, a, b, md5->block[14], 0xa679438e, 17);
    step(f, &b, c, d, a, md5->block[15], 0x49b40821, 22);

    /* Round 2 */
    step(g, &a, b, c, d, md5->block[1], 0xf61e2562, 5);
    step(g, &d, a, b, c, md5->block[6], 0xc040b340, 9);
    step(g, &c, d, a, b, md5->block[11], 0x265e5a51, 14);
    step(g, &b, c, d, a, md5->block[0], 0xe9b6c7aa, 20);
    step(g, &a, b, c, d, md5->block[5], 0xd62f105d, 5);
    step(g, &d, a, b, c, md5->block[10], 0x02441453, 9);
    step(g, &c, d, a, b, md5->block[15], 0xd8a1e681, 14);
    step(g, &b, c, d, a, md5->block[4], 0xe7d3fbc8, 20);
    step(g, &a, b, c, d, md5->block[9], 0x21e1cde6, 5);
    step(g, &d, a, b, c, md5->block[14], 0xc33707d6, 9);
    step(g, &c, d, a, b, md5->block[3], 0xf4d50d87, 14);
    step(g, &b, c, d, a, md5->block[8], 0x455a14ed, 20);
    step(g, &a, b, c, d, md5->block[13], 0xa9e3e905, 5);
    step(g, &d, a, b, c, md5->block[2], 0xfcefa3f8, 9);
    step(g, &c, d, a, b, md5->block[7], 0x676f02d9, 14);
    step(g, &b, c, d, a, md5->block[12], 0x8d2a4c8a, 20);

    /* Round 3 */
    step(h, &a, b, c, d, md5->block[5], 0xfffa3942, 4);
    step(h2, &d, a, b, c, md5->block[8], 0x8771f681, 11);
    step(h, &c, d, a, b, md5->block[11], 0x6d9d6122, 16);
    step(h2, &b, c, d, a, md5->block[14], 0xfde5380c, 23);
    step(h, &a, b, c, d, md5->block[1], 0xa4beea44, 4);
    step(h2, &d, a, b, c, md5->block[4], 0x4bdecfa9, 11);
    step(h, &c, d, a, b, md5->block[7], 0xf6bb4b60, 16);
    step(h2, &b, c, d, a, md5->block[10], 0xbebfbc70, 23);
    step(h, &a, b, c, d, md5->block[13], 0x289b7ec6, 4);
    step(h2, &d, a, b, c, md5->block[0], 0xeaa127fa, 11);
    step(h, &c, d, a, b, md5->block[3], 0xd4ef3085, 16);
    step(h2, &b, c, d, a, md5->block[6], 0x04881d05, 23);
    step(h, &a, b, c, d, md5->block[9], 0xd9d4d039, 4);
    step(h2, &d, a, b, c, md5->block[12], 0xe6db99e5, 11);
    step(h, &c, d, a, b, md5->block[15], 0x1fa27cf8, 16);
    step(h2, &b, c, d, a, md5->block[2], 0xc4ac5665, 23);

    /* Round 4 */
    step(i, &a, b, c, d, md5->block[0], 0xf4292244, 6);
    step(i, &d, a, b, c, md5->block[7], 0x432aff97, 10);
    step(i, &c, d, a, b, md5->block[14], 0xab9423a7, 15);
    step(i, &b, c, d, a, md5->block[5], 0xfc93a039, 21);
    step(i, &a, b, c, d, md5->block[12], 0x655b59c3, 6);
    step(i, &d, a, b, c, md5->block[3], 0x8f0ccc92, 10);
    step(i, &c, d, a, b, md5->block[10], 0xffeff47d, 15);
    step(i, &b, c, d, a, md5->block[1], 0x85845dd1, 21);
    step(i, &a, b, c, d, md5->block[8], 0x6fa87e4f, 6);
    step(i, &d, a, b, c, md5->block[15], 0xfe2ce6e0, 10);
    step(i, &c, d, a, b, md5->block[6], 0xa3014314, 15);
    step(i, &b, c, d, a, md5->block[13], 0x4e0811a1, 21);
    step(i, &a, b, c, d, md5->block[4], 0xf7537e82, 6);
    step(i, &d, a, b, c, md5->block[11], 0xbd3af235, 10);
    step(i, &c, d, a, b, md5->block[2], 0x2ad7d2bb, 15);
    step(i, &b, c, d, a, md5->block[9], 0xeb86d391, 21);

    a += saved_a;
    b += saved_b;
    c += saved_c;
    d += saved_d;

    data += BLOCK_SIZE;
  } while (size -= BLOCK_SIZE);

  md5->a = a;
  md5->b = b;
  md5->c = c;
  md5->d = d;

  return data;
}

static void md5_begin(md5_t *md5) {
  md5->a = 0x67452301;
  md5->b = 0xefcdab89;
  md5->c = 0x98badcfe;
  md5->d = 0x10325476;

  md5->lo = 0;
  md5->hi = 0;
}

static void md5_input(md5_t *md5, stun_const_view_t bytes) {
  assert(bytes.data || bytes.size == 0);

  uint32_t const saved_lo = md5->lo;
  if ((md5->lo = (saved_lo + (uint32_t)bytes.size) & 0x1fffffff) < saved_lo) {
    md5->hi++;
  }

  md5->hi += (uint32_t)(bytes.size >> 29);

  uint8_t const *data = bytes.data;
  size_t size = bytes.size;

  // finish the block a previous call left part-filled
  size_t used = saved_lo & 0x3f;
  if (used != 0) {
    size_t const available = BLOCK_SIZE - used;
    if (size < available) {
      if (size != 0) {
        memcpy(&md5->buffer[used], data, size);
      }

      return;
    }

    memcpy(&md5->buffer[used], data, available);
    data += available;
    size -= available;
    body(md5, md5->buffer, BLOCK_SIZE);
  }

  // then as many whole blocks as there are
  if (size >= BLOCK_SIZE) {
    size_t const whole = size & ~(BLOCK_SIZE - 1);
    data = body(md5, data, whole);
    size -= whole;
  }

  if (size != 0) {
    memcpy(md5->buffer, data, size);
  }
}

static void md5_end(md5_t *md5, uint8_t out[static STUN_MD5_SIZE]) {
  size_t used = md5->lo & 0x3f;

  md5->buffer[used++] = 0x80;

  size_t available = BLOCK_SIZE - used;
  if (available < 8) {
    memset(&md5->buffer[used], 0, available);
    body(md5, md5->buffer, BLOCK_SIZE);
    used = 0;
    available = BLOCK_SIZE;
  }

  memset(&md5->buffer[used], 0, available - 8);

  // the length in bits, little-endian: low and high halves of a 64-bit count
  write_le(&md5->buffer[LENGTH_OFFSET], md5->lo << 3);
  write_le(&md5->buffer[BLOCK_SIZE - 4], md5->hi);

  body(md5, md5->buffer, BLOCK_SIZE);

  write_le(&out[0], md5->a);
  write_le(&out[4], md5->b);
  write_le(&out[8], md5->c);
  write_le(&out[12], md5->d);
}

void stun_md5(size_t count,
              stun_const_view_t const pieces[count],
              uint8_t out[static STUN_MD5_SIZE]) {
  assert(pieces || count == 0);

  auto md5 = (md5_t){};
  md5_begin(&md5);
  for (size_t i = 0; i < count; i++) {
    md5_input(&md5, pieces[i]);
  }

  md5_end(&md5, out);
}
