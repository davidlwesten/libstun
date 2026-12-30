#include "attributes.h"

#include <assert.h>

#include "integrity.h"

stun_attribute_read_result_t
stun_attribute_parse_message_integrity(stun_wire_attribute_t const *attribute,
                                       stun_attribute_reader_t const *reader) {
  assert(attribute);
  assert(reader);

  if (attribute->value.len != STUN_HMAC_SHA1_SIZE) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_MESSAGE_INTEGRITY,
              .message_integrity =
                  {
                      .covered = {.size = reader->offset,
                                  .data = reader->message.data},
                      .hmac = {.size = STUN_HMAC_SHA1_SIZE,
                               .data = attribute->value.ptr},
                  },
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_message_integrity(stun_const_view_t covered,
                                       stun_const_view_t key,
                                       stun_view_t out) {
  struct stun_wire_message_integrity integrity;
  stun_integrity_hmac(covered, key, integrity.hmac);

  size_t written = 0;
  auto const status = stun_wire_message_integrity_encode(&integrity, out.data,
                                                         out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
