#include "attributes.h"

#include "stun_wire_gen.h"

stun_attribute_read_result_t
stun_attribute_parse_password_algorithm(stun_wire_attribute_t const *attribute,
                                        stun_attribute_reader_t const *) {
  struct stun_wire_password_algorithm wire;
  if (stun_wire_password_algorithm_decode(
          &wire, attribute->value.ptr, attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_PASSWORD_ALGORITHM,
              .password_algorithm = wire.algorithm,
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_password_algorithm(stun_attribute_t const *attribute,
                                        stun_view_t out) {
  struct stun_wire_password_algorithm const wire = {
      .algorithm = attribute->password_algorithm,
  };
  size_t written = 0;
  auto const status =
      stun_wire_password_algorithm_encode(&wire, out.data, out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
