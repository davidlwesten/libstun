#include "attributes.h"

#include "stun_wire_gen.h"

#include <byo/stun/stun.h>

stun_attribute_read_result_t
stun_attribute_parse_unknown_attributes(stun_wire_attribute_t const *attribute,
                                        stun_attribute_reader_t const *) {
  struct stun_wire_unknown_attributes wire;
  if (stun_wire_unknown_attributes_decode(
          &wire, attribute->value.ptr, attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  // an odd length can't be a list of 16-bit types
  if (wire.types.len % 2 != 0) {
    return STUN_INVALID_READ_RESULT;
  }

  stun_unknown_attributes_t types = {.count = 0};
  size_t const count = wire.types.len / 2;
  for (size_t i = 0; i < count && types.count < STUN_UNKNOWN_ATTRIBUTES_MAX;
       ++i) {
    types.types[types.count++] =
        (uint16_t)((wire.types.ptr[i * 2] << 8) | wire.types.ptr[i * 2 + 1]);
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES,
              .unknown_attributes = types,
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_unknown_attributes(stun_attribute_t const *attribute,
                                        stun_view_t out) {
  auto const types = &attribute->unknown_attributes;
  if (types->count > STUN_UNKNOWN_ATTRIBUTES_MAX) {
    return (stun_attribute_write_result_t){.status = STUN_WIRE_INVALID};
  }

  // big-endian on the wire, one type after another
  uint8_t value[STUN_UNKNOWN_ATTRIBUTES_MAX * 2];
  for (size_t i = 0; i < types->count; ++i) {
    value[i * 2] = (uint8_t)(types->types[i] >> 8);
    value[i * 2 + 1] = (uint8_t)(types->types[i] & 0xFF);
  }

  struct stun_wire_unknown_attributes const wire = {
      .types = {.ptr = value, .len = types->count * 2},
  };

  size_t written = 0;
  auto const status =
      stun_wire_unknown_attributes_encode(&wire, out.data, out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
