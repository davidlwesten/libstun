#include "attributes.h"

#include "stun_wire_gen.h"

#include <string.h>

static constexpr size_t TRANSACTION_ID_SIZE = 12;
static constexpr size_t MAGIC_COOKIE_SIZE = sizeof(uint32_t);
static constexpr size_t IPV4_SIZE = 4;
static constexpr size_t IPV6_SIZE = 16;

// what XOR-MAPPED-ADDRESS's address is XORed with: the magic cookie, then the
// transaction ID, which only an IPv6 address is long enough to reach
static constexpr size_t XOR_KEY_SIZE = MAGIC_COOKIE_SIZE + TRANSACTION_ID_SIZE;
static_assert(XOR_KEY_SIZE == IPV6_SIZE);

// ::ffff:0:0/96, followed by the IPv4 address
static constexpr uint8_t IPV4_MAPPED_PREFIX[12] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF,
};
static_assert(sizeof(IPV4_MAPPED_PREFIX) + IPV4_SIZE == IPV6_SIZE);
static_assert(sizeof((stun_ip_address_t){}.addr) == IPV6_SIZE);

static void store_be32(uint8_t out[static 4], uint32_t value) {
  out[0] = (uint8_t)(value >> 24);
  out[1] = (uint8_t)(value >> 16);
  out[2] = (uint8_t)(value >> 8);
  out[3] = (uint8_t)value;
}

static void fill_xor_key(stun_transaction_id_t const *transaction_id,
                         uint8_t key[static XOR_KEY_SIZE]) {
  store_be32(key, STUN_WIRE_MAGIC_COOKIE);
  memcpy(key + MAGIC_COOKIE_SIZE, transaction_id->bytes, TRANSACTION_ID_SIZE);
}

static void xor_bytes(size_t size,
                      uint8_t out[size],
                      uint8_t const in[size],
                      uint8_t const key[size]) {
  for (size_t i = 0; i < size; ++i) {
    out[i] = in[i] ^ key[i];
  }
}

// turns a decoded family and address into a stun_socket_address_t's ip field
static bool address_from_wire(struct stun_wire_address const *wire,
                              uint8_t const key[XOR_KEY_SIZE],
                              stun_ip_address_t *out) {
  switch (wire->family) {
  case STUN_WIRE_FAMILY_IPV4:
    memcpy(out->addr, IPV4_MAPPED_PREFIX, sizeof(IPV4_MAPPED_PREFIX));
    xor_bytes(IPV4_SIZE, out->addr + sizeof(IPV4_MAPPED_PREFIX),
              wire->address.ipv4.addr, key);
    return true;
  case STUN_WIRE_FAMILY_IPV6:
    xor_bytes(IPV6_SIZE, out->addr, wire->address.ipv6.addr, key);
    return true;
  default:
    return false;
  }
}

stun_attribute_read_result_t
stun_attribute_parse_mapped_address(stun_wire_attribute_t const *attribute,
                                    stun_attribute_reader_t const *) {
  struct stun_wire_address wire;
  if (stun_wire_address_decode(&wire, attribute->value.ptr,
                               attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  // MAPPED-ADDRESS is not XORed
  uint8_t const zero_key[XOR_KEY_SIZE] = {0};
  stun_socket_address_t address = {.port = wire.port};
  if (!address_from_wire(&wire, zero_key, &address.ip)) {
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

stun_attribute_read_result_t
stun_attribute_parse_xor_mapped_address(stun_wire_attribute_t const *attribute,
                                        stun_attribute_reader_t const *reader) {
  struct stun_wire_address wire;
  if (stun_wire_address_decode(&wire, attribute->value.ptr,
                               attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  uint8_t key[XOR_KEY_SIZE];
  fill_xor_key(&reader->header.transaction_id, key);

  // the port is XORed with the cookie's first half
  stun_socket_address_t address = {
      .port = wire.port ^ (uint16_t)(STUN_WIRE_MAGIC_COOKIE >> 16),
  };
  if (!address_from_wire(&wire, key, &address.ip)) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
              .xor_mapped_address = address,
          },
  };
}

stun_attribute_write_result_t stun_attribute_build_xor_mapped_address(
    stun_socket_address_t const *address,
    stun_transaction_id_t const *transaction_id,
    size_t cap,
    uint8_t buf[]) {
  uint8_t key[XOR_KEY_SIZE];
  fill_xor_key(transaction_id, key);

  // the port is XORed with the cookie's first half
  struct stun_wire_address wire = {
      .port = address->port ^ (uint16_t)(STUN_WIRE_MAGIC_COOKIE >> 16),
  };

  if (memcmp(address->ip.addr, IPV4_MAPPED_PREFIX,
             sizeof(IPV4_MAPPED_PREFIX)) == 0) {
    wire.family = STUN_WIRE_FAMILY_IPV4;
    xor_bytes(IPV4_SIZE, wire.address.ipv4.addr,
              address->ip.addr + sizeof(IPV4_MAPPED_PREFIX), key);
  } else {
    wire.family = STUN_WIRE_FAMILY_IPV6;
    xor_bytes(IPV6_SIZE, wire.address.ipv6.addr, address->ip.addr, key);
  }

  size_t written = 0;
  auto const status = stun_wire_address_encode(&wire, buf, cap, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
