#include "attributes.h"

#include <assert.h>

#include "integrity.h"

stun_attribute_read_result_t stun_attribute_parse_message_integrity_sha256(
    stun_wire_attribute_t const *attribute,
    stun_attribute_reader_t const *reader) {
  assert(attribute);
  assert(reader);

  auto const size = attribute->value.len;
  if (size < STUN_HMAC_SHA256_MIN_SIZE || size > STUN_HMAC_SHA256_SIZE ||
      size % 4 != 0) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256,
              .message_integrity_sha256 =
                  {
                      .covered = {.size = reader->offset,
                                  .data = reader->message.data},
                      .hmac = {.size = size, .data = attribute->value.ptr},
                  },
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_message_integrity_sha256(stun_const_view_t covered,
                                              stun_const_view_t key,
                                              stun_view_t out) {
  struct stun_wire_message_integrity_sha256 integrity;
  stun_integrity_hmac_sha256(covered, key, STUN_HMAC_SHA256_SIZE,
                             integrity.hmac);

  size_t written = 0;
  auto const status = stun_wire_message_integrity_sha256_encode(
      &integrity, out.data, out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
