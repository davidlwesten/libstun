#include "attributes.h"

#include "stun_wire_gen.h"

static_assert(STUN_REALM_MAX == STUN_WIRE_REALM_MAX_SIZE);

stun_attribute_read_result_t
stun_attribute_parse_realm(stun_wire_attribute_t const *attribute,
                           stun_attribute_reader_t const *) {
  // the decoder rejects more than STUN_REALM_MAX bytes
  struct stun_wire_realm realm;
  if (stun_wire_realm_decode(&realm, attribute->value.ptr,
                             attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_REALM,
              .realm = {.size = realm.name.len, .data = realm.name.ptr},
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_realm(stun_attribute_t const *attribute, stun_view_t out) {
  auto const value = attribute->realm;
  size_t written = 0;
  struct stun_wire_realm const realm = {
      .name = {.ptr = value.data, .len = value.size},
  };
  auto const status =
      stun_wire_realm_encode(&realm, out.data, out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
