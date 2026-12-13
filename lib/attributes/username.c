#include "attributes.h"

#include "stun_wire_gen.h"

stun_attribute_read_result_t
stun_attribute_parse_username(stun_wire_attribute_t const *attribute,
                              stun_attribute_reader_t const *) {
  // the decoder rejects more than 508 bytes
  struct stun_wire_username username;
  if (stun_wire_username_decode(&username, attribute->value.ptr,
                                attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_USERNAME,
              .username = {.size = username.name.len,
                           .data = username.name.ptr},
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_username(stun_const_view_t value,
                              size_t cap,
                              uint8_t buf[]) {
  size_t written = 0;
  struct stun_wire_username const username = {
      .name = {.ptr = value.data, .len = value.size},
  };
  auto const status = stun_wire_username_encode(&username, buf, cap, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
