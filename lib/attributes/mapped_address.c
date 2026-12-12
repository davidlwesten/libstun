#include "attributes.h"

#include "stun_wire_gen.h"

#include <string.h>

static constexpr size_t IPV4_SIZE = 4;
static constexpr size_t IPV6_SIZE = 16;

// ::ffff:0:0/96, followed by the IPv4 address
static constexpr uint8_t IPV4_MAPPED_PREFIX[12] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF,
};

stun_attribute_read_result_t
stun_attribute_parse_mapped_address(stun_wire_attribute_t const *attribute,
                                    stun_attribute_reader_t const *) {
  struct stun_wire_address wire;
  if (stun_wire_address_decode(&wire, attribute->value.ptr,
                               attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  // MAPPED-ADDRESS is not XORed; copy the address directly
  stun_socket_address_t address = {.port = wire.port};

  switch (wire.family) {
  case STUN_WIRE_FAMILY_IPV4:
    memcpy(address.ip.addr, IPV4_MAPPED_PREFIX, sizeof(IPV4_MAPPED_PREFIX));
    memcpy(address.ip.addr + sizeof(IPV4_MAPPED_PREFIX), wire.address.ipv4.addr,
           IPV4_SIZE);
    break;
  case STUN_WIRE_FAMILY_IPV6:
    memcpy(address.ip.addr, wire.address.ipv6.addr, IPV6_SIZE);
    break;
  default:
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
