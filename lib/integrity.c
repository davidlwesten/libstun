#include "integrity.h"

#include <assert.h>

#include "hmac_sha1.h"
#include "stun_wire_gen.h"

// the attribute's type, length and value
static constexpr size_t ATTRIBUTE_SIZE = 4 + STUN_HMAC_SHA1_SIZE;

void stun_integrity_hmac(stun_const_view_t covered,
                         stun_const_view_t key,
                         uint8_t out[static STUN_HMAC_SHA1_SIZE]) {
  assert(covered.size >= STUN_WIRE_HEADER_MIN_SIZE);

  // the HMAC covers the header with its length ending at MESSAGE-INTEGRITY,
  // whatever follows it in the message
  struct stun_wire_header header;
  [[maybe_unused]] auto const decoded =
      stun_wire_header_decode(&header, covered.data, STUN_WIRE_HEADER_MIN_SIZE);
  assert(decoded == STUN_WIRE_OK);

  header.length =
      (uint16_t)(covered.size - STUN_WIRE_HEADER_MIN_SIZE + ATTRIBUTE_SIZE);
  uint8_t adjusted[STUN_WIRE_HEADER_MIN_SIZE];
  size_t written;
  [[maybe_unused]] auto const encoded =
      stun_wire_header_encode(&header, adjusted, sizeof(adjusted), &written);
  assert(encoded == STUN_WIRE_OK);

  stun_const_view_t const pieces[] = {
      {.size = sizeof(adjusted), .data = adjusted},
      {.size = covered.size - STUN_WIRE_HEADER_MIN_SIZE,
       .data = covered.data + STUN_WIRE_HEADER_MIN_SIZE},
  };
  stun_hmac_sha1((stun_const_view_t){.size = key.size, .data = key.data}, 2,
                 pieces, out);
}

bool stun_integrity_check(stun_message_integrity_t const *integrity,
                          stun_const_view_t key) {
  assert(integrity);
  assert(integrity->hmac.size == STUN_HMAC_SHA1_SIZE);

  uint8_t computed[STUN_HMAC_SHA1_SIZE];
  stun_integrity_hmac((stun_const_view_t){.size = integrity->covered.size,
                                          .data = integrity->covered.data},
                      key, computed);

  // not memcmp, which may return at the first byte that differs: how long the
  // check takes would tell an attacker how much of a forged HMAC is right
  uint8_t difference = 0;
  for (size_t i = 0; i < STUN_HMAC_SHA1_SIZE; i++) {
    difference |= computed[i] ^ integrity->hmac.data[i];
  }
  return difference == 0;
}
