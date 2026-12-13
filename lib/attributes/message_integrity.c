#include "attributes.h"

#include <assert.h>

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
