#include "attributes.h"

#include "stun_crc32.h"
#include "stun_wire_gen.h"

stun_attribute_read_result_t
stun_attribute_parse_fingerprint(stun_wire_attribute_t const *attribute,
                                 stun_attribute_reader_t const *reader) {
  struct stun_wire_fingerprint fingerprint;
  if (stun_wire_fingerprint_decode(&fingerprint, attribute->value.ptr,
                                   attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  // everything before this attribute, header included
  stun_const_view_t const preceding = {.size = reader->offset,
                                       .data = reader->message.data};
  if ((stun_crc32(preceding.size, preceding.data) ^ STUN_FINGERPRINT_XOR) !=
      fingerprint.crc) {
    return (stun_attribute_read_result_t){
        .status = STUN_ATTRIBUTE_READ_INVALID,
    };
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_FINGERPRINT,
              .fingerprint = fingerprint.crc,
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_fingerprint(stun_const_view_t covered, stun_view_t out) {
  struct stun_wire_fingerprint const fingerprint = {
      .crc = stun_crc32(covered.size, covered.data) ^ STUN_FINGERPRINT_XOR,
  };

  size_t written = 0;
  auto const status =
      stun_wire_fingerprint_encode(&fingerprint, out.data, out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
