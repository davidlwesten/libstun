#include "attributes.h"

#include "stun_wire_gen.h"

static_assert(STUN_NONCE_MAX == STUN_WIRE_NONCE_MAX_SIZE);

stun_attribute_read_result_t
stun_attribute_parse_nonce(stun_wire_attribute_t const *attribute,
                           stun_attribute_reader_t const *) {
  // the decoder rejects more than STUN_NONCE_MAX bytes
  struct stun_wire_nonce nonce;
  if (stun_wire_nonce_decode(&nonce, attribute->value.ptr,
                             attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_NONCE,
              .nonce = {.size = nonce.value.len, .data = nonce.value.ptr},
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_nonce(stun_attribute_t const *attribute, stun_view_t out) {
  auto const value = attribute->nonce;
  size_t written = 0;
  struct stun_wire_nonce const nonce = {
      .value = {.ptr = value.data, .len = value.size},
  };
  auto const status =
      stun_wire_nonce_encode(&nonce, out.data, out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
