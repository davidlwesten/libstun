#include "attributes.h"

#include "stun_wire_gen.h"

#include <string.h>

static constexpr size_t IPV4_SIZE = 4;
static constexpr size_t IPV6_SIZE = 16;

// ::ffff:0:0/96, followed by the IPv4 address
static constexpr uint8_t IPV4_MAPPED_PREFIX[12] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF,
};

bool stun_attribute_decode_address(stun_const_view_t value,
                                   stun_socket_address_t *address) {
  struct stun_wire_address wire;
  if (stun_wire_address_decode(&wire, value.data, value.size) != STUN_WIRE_OK) {
    return false;
  }

  *address = (stun_socket_address_t){.port = wire.port};

  switch (wire.family) {
  case STUN_WIRE_FAMILY_IPV4:
    memcpy(address->ip.addr, IPV4_MAPPED_PREFIX, sizeof(IPV4_MAPPED_PREFIX));
    memcpy(address->ip.addr + sizeof(IPV4_MAPPED_PREFIX),
           wire.address.ipv4.addr, IPV4_SIZE);
    return true;
  case STUN_WIRE_FAMILY_IPV6:
    memcpy(address->ip.addr, wire.address.ipv6.addr, IPV6_SIZE);
    return true;
  }

  return false;
}

stun_attribute_write_result_t
stun_attribute_encode_address(stun_socket_address_t address, stun_view_t out) {
  struct stun_wire_address wire = {.port = address.port};
  if (memcmp(address.ip.addr, IPV4_MAPPED_PREFIX, sizeof(IPV4_MAPPED_PREFIX)) ==
      0) {
    wire.family = STUN_WIRE_FAMILY_IPV4;
    memcpy(wire.address.ipv4.addr, address.ip.addr + sizeof(IPV4_MAPPED_PREFIX),
           IPV4_SIZE);
  } else {
    wire.family = STUN_WIRE_FAMILY_IPV6;
    memcpy(wire.address.ipv6.addr, address.ip.addr, IPV6_SIZE);
  }

  size_t written = 0;
  auto const status =
      stun_wire_address_encode(&wire, out.data, out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
