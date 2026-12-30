#include "integrity.h"

#include <assert.h>

#include "hmac.h"
#include "stun_wire_gen.h"

// an attribute's type and length
static constexpr size_t ATTRIBUTE_HEADER_SIZE = 4;

// the header as an HMAC covers it: with its length ending after the
// attribute whose value is `value_size` bytes, whatever follows it in the
// message
static void adjusted_header(stun_const_view_t covered,
                            size_t value_size,
                            uint8_t out[static STUN_WIRE_HEADER_MIN_SIZE]) {
  assert(covered.size >= STUN_WIRE_HEADER_MIN_SIZE);

  struct stun_wire_header header;
  [[maybe_unused]] auto const decoded =
      stun_wire_header_decode(&header, covered.data, STUN_WIRE_HEADER_MIN_SIZE);
  assert(decoded == STUN_WIRE_OK);

  header.length = (uint16_t)(covered.size - STUN_WIRE_HEADER_MIN_SIZE +
                             ATTRIBUTE_HEADER_SIZE + value_size);
  size_t written;
  [[maybe_unused]] auto const encoded = stun_wire_header_encode(
      &header, out, STUN_WIRE_HEADER_MIN_SIZE, &written);
  assert(encoded == STUN_WIRE_OK);
}

void stun_integrity_hmac(stun_const_view_t covered,
                         stun_const_view_t key,
                         uint8_t out[static STUN_HMAC_SHA1_SIZE]) {
  uint8_t adjusted[STUN_WIRE_HEADER_MIN_SIZE];
  adjusted_header(covered, STUN_HMAC_SHA1_SIZE, adjusted);

  stun_const_view_t const pieces[] = {
      {.size = sizeof(adjusted), .data = adjusted},
      {.size = covered.size - STUN_WIRE_HEADER_MIN_SIZE,
       .data = covered.data + STUN_WIRE_HEADER_MIN_SIZE},
  };
  stun_hmac_sha1(key, 2, pieces, out);
}

void stun_integrity_hmac_sha256(stun_const_view_t covered,
                                stun_const_view_t key,
                                size_t value_size,
                                uint8_t out[static STUN_HMAC_SHA256_SIZE]) {
  uint8_t adjusted[STUN_WIRE_HEADER_MIN_SIZE];
  adjusted_header(covered, value_size, adjusted);

  stun_const_view_t const pieces[] = {
      {.size = sizeof(adjusted), .data = adjusted},
      {.size = covered.size - STUN_WIRE_HEADER_MIN_SIZE,
       .data = covered.data + STUN_WIRE_HEADER_MIN_SIZE},
  };
  stun_hmac_sha256(key, 2, pieces, out);
}

// not memcmp, which may return at the first byte that differs: how long the
// check takes would tell an attacker how much of a forged HMAC is right
static bool
equal(size_t size, uint8_t const computed[size], uint8_t const received[size]) {
  uint8_t difference = 0;
  for (size_t i = 0; i < size; i++) {
    difference |= computed[i] ^ received[i];
  }
  return difference == 0;
}

bool stun_integrity_check(stun_message_integrity_t const *integrity,
                          stun_const_view_t key) {
  assert(integrity);
  assert(integrity->hmac.size == STUN_HMAC_SHA1_SIZE);

  uint8_t computed[STUN_HMAC_SHA1_SIZE];
  stun_integrity_hmac(integrity->covered, key, computed);
  return equal(STUN_HMAC_SHA1_SIZE, computed, integrity->hmac.data);
}

bool stun_integrity_sha256_check(stun_message_integrity_t const *integrity,
                                 stun_const_view_t key) {
  assert(integrity);

  auto const size = integrity->hmac.size;
  assert(size >= STUN_HMAC_SHA256_MIN_SIZE && size <= STUN_HMAC_SHA256_SIZE &&
         size % 4 == 0);

  // a truncated HMAC is the first bytes of the full one, and the header's
  // length counts the attribute as it was sent
  uint8_t computed[STUN_HMAC_SHA256_SIZE];
  stun_integrity_hmac_sha256(integrity->covered, key, size, computed);
  return equal(size, computed, integrity->hmac.data);
}
