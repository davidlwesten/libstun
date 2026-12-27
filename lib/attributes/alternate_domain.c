#include "attributes.h"

#include "stun_wire_gen.h"

static_assert(STUN_ALTERNATE_DOMAIN_MAX == STUN_WIRE_ALTERNATE_DOMAIN_MAX_SIZE);

stun_attribute_read_result_t
stun_attribute_parse_alternate_domain(stun_wire_attribute_t const *attribute,
                                      stun_attribute_reader_t const *) {
  // the decoder rejects more than STUN_ALTERNATE_DOMAIN_MAX bytes
  struct stun_wire_alternate_domain domain;
  if (stun_wire_alternate_domain_decode(&domain, attribute->value.ptr,
                                        attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_ALTERNATE_DOMAIN,
              .alternate_domain = {.size = domain.name.len,
                                   .data = domain.name.ptr},
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_alternate_domain(stun_attribute_t const *attribute,
                                      stun_view_t out) {
  auto const value = attribute->alternate_domain;
  size_t written = 0;
  struct stun_wire_alternate_domain const domain = {
      .name = {.ptr = value.data, .len = value.size},
  };
  auto const status =
      stun_wire_alternate_domain_encode(&domain, out.data, out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
