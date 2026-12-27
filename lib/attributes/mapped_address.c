#include "attributes.h"

stun_attribute_read_result_t
stun_attribute_parse_mapped_address(stun_wire_attribute_t const *attribute,
                                    stun_attribute_reader_t const *) {
  stun_socket_address_t address;
  if (!stun_attribute_decode_address(
          (stun_const_view_t){.size = attribute->value.len,
                              .data = attribute->value.ptr},
          &address)) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_MAPPED_ADDRESS,
              .mapped_address = address,
          },
  };
}
