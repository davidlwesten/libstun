#include "attributes.h"

#include "stun_wire_gen.h"

stun_attribute_read_result_t
stun_attribute_parse_software(stun_wire_attribute_t const *attribute,
                              stun_attribute_reader_t const *) {
  // the decoder rejects more than 763 bytes
  struct stun_wire_software software;
  if (stun_wire_software_decode(&software, attribute->value.ptr,
                                attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_SOFTWARE,
              .software = {.size = software.description.len,
                           .data = software.description.ptr},
          },
  };
}

stun_attribute_write_result_t stun_attribute_build_software(stun_const_view_t value,
                                                            size_t cap,
                                                            uint8_t buf[cap]) {
  size_t written = 0;
  struct stun_wire_software const software = {
      .description = {.ptr = value.data, .len = value.size},
  };
  auto const status = stun_wire_software_encode(&software, buf, cap, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
