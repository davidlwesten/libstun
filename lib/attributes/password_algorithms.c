#include "attributes.h"

#include "stun_wire_gen.h"

// whether the entries, each padded, add up to the value
static bool frames(stun_const_view_t value) {
  struct stun_wire_password_algorithms wire;
  return stun_wire_password_algorithms_decode(&wire, value.data, value.size) ==
         STUN_WIRE_OK;
}

stun_attribute_read_result_t
stun_attribute_parse_password_algorithms(stun_wire_attribute_t const *attribute,
                                         stun_attribute_reader_t const *) {
  stun_const_view_t const value = {.size = attribute->value.len,
                                   .data = attribute->value.ptr};
  if (!frames(value)) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_PASSWORD_ALGORITHMS,
              .password_algorithms = value,
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_password_algorithms(stun_attribute_t const *attribute,
                                         stun_view_t out) {
  auto const value = attribute->password_algorithms;
  if (!frames(value)) {
    return (stun_attribute_write_result_t){.status = STUN_WIRE_INVALID};
  }

  // copied as it stands, so a value received goes back unchanged
  struct stun_wire_password_algorithms const wire = {
      .algorithms = {.raw = value.data, .raw_len = value.size},
  };
  size_t written = 0;
  auto const status =
      stun_wire_password_algorithms_encode(&wire, out.data, out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
