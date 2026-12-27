#include "attributes.h"

stun_attribute_read_result_t
stun_attribute_parse_alternate_server(stun_wire_attribute_t const *attribute,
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
              .type = STUN_ATTRIBUTE_ALTERNATE_SERVER,
              .alternate_server = address,
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_alternate_server(stun_attribute_t const *attribute,
                                      stun_view_t out) {
  return stun_attribute_encode_address(attribute->alternate_server, out);
}
