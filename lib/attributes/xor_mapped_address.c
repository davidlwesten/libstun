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
static_assert(sizeof(((stun_xor_address_t){}).value) ==
              STUN_WIRE_ADDRESS_MAX_SIZE);

// ::ffff:0:0/96, followed by the IPv4 address
static constexpr uint8_t IPV4_MAPPED_PREFIX[12] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF,
};
static_assert(sizeof(IPV4_MAPPED_PREFIX) + IPV4_SIZE == IPV6_SIZE);
static_assert(sizeof(((stun_ip_address_t){}).addr) == IPV6_SIZE);

static void store_be32(uint8_t out[static 4], uint32_t value) {
  out[0] = (uint8_t)(value >> 24);
  out[1] = (uint8_t)(value >> 16);
  out[2] = (uint8_t)(value >> 8);
  out[3] = (uint8_t)value;
}

static void fill_xor_key(stun_transaction_id_t id,
                         uint8_t key[static XOR_KEY_SIZE]) {
  store_be32(key, STUN_WIRE_MAGIC_COOKIE);
  memcpy(key + MAGIC_COOKIE_SIZE, id.bytes, TRANSACTION_ID_SIZE);
}

static void xor_bytes(size_t size,
                      uint8_t out[size],
                      uint8_t const in[size],
                      uint8_t const key[size]) {
  for (size_t i = 0; i < size; ++i) {
    out[i] = in[i] ^ key[i];
  }
}

// a stored value holds an IPv4 address's 8-byte encoding padded with zeros to
// 20 bytes, or an IPv6 address's 20-byte one
static bool
read_stored(struct stun_wire_address *wire,
            uint8_t const value[static STUN_WIRE_ADDRESS_MAX_SIZE]) {
  if (stun_wire_address_decode(wire, value, STUN_WIRE_ADDRESS_MAX_SIZE) ==
      STUN_WIRE_OK) {
    return true;
  }

  return stun_wire_address_decode(wire, value, STUN_WIRE_ADDRESS_MIN_SIZE) ==
         STUN_WIRE_OK;
}

stun_xor_address_t stun_xor_address_encode(stun_socket_address_t address,
                                           stun_transaction_id_t id) {
  uint8_t key[XOR_KEY_SIZE];
  fill_xor_key(id, key);

  struct stun_wire_address wire = {
      .port = address.port ^ (uint16_t)(STUN_WIRE_MAGIC_COOKIE >> 16),
  };

  if (memcmp(address.ip.addr, IPV4_MAPPED_PREFIX, sizeof(IPV4_MAPPED_PREFIX)) ==
      0) {
    wire.family = STUN_WIRE_FAMILY_IPV4;
    xor_bytes(IPV4_SIZE, wire.address.ipv4.addr,
              address.ip.addr + sizeof(IPV4_MAPPED_PREFIX), key);
  } else {
    wire.family = STUN_WIRE_FAMILY_IPV6;
    xor_bytes(sizeof(wire.address.ipv6.addr), wire.address.ipv6.addr,
              address.ip.addr, key);
  }

  // 20 bytes is the largest a value can be, so this cannot fail
  stun_xor_address_t out = {};
  size_t written = 0;
  stun_wire_address_encode(&wire, out.value, sizeof(out.value), &written);
  return out;
}

stun_socket_address_t stun_xor_address_decode(stun_xor_address_t address,
                                              stun_transaction_id_t id) {
  struct stun_wire_address wire;
  if (!read_stored(&wire, address.value)) {
    return (stun_socket_address_t){0};
  }

  uint8_t key[XOR_KEY_SIZE];
  fill_xor_key(id, key);

  stun_socket_address_t socket = {
      .port = wire.port ^ (uint16_t)(STUN_WIRE_MAGIC_COOKIE >> 16),
  };

  switch (wire.family) {
  case STUN_WIRE_FAMILY_IPV4:
    memcpy(socket.ip.addr, IPV4_MAPPED_PREFIX, sizeof(IPV4_MAPPED_PREFIX));
    xor_bytes(IPV4_SIZE, socket.ip.addr + sizeof(IPV4_MAPPED_PREFIX),
              wire.address.ipv4.addr, key);
    break;
  case STUN_WIRE_FAMILY_IPV6:
    xor_bytes(sizeof(socket.ip.addr), socket.ip.addr, wire.address.ipv6.addr,
              key);
    break;
  }

  return socket;
}

stun_attribute_read_result_t stun_attribute_parse_xor_mapped_address(
    stun_wire_attribute_t const *attribute,
    [[maybe_unused]] stun_attribute_reader_t const *reader) {
  // the generated decoder checks the family and the length that goes with it
  struct stun_wire_address wire;
  if (stun_wire_address_decode(&wire, attribute->value.ptr,
                               attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  stun_xor_address_t value = {};
  memcpy(value.value, attribute->value.ptr, attribute->value.len);

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
              .xor_mapped_address = value,
          },
  };
}

stun_attribute_write_result_t
stun_attribute_build_xor_mapped_address(stun_attribute_t const *attribute,
                                        stun_view_t out) {
  auto const xor_address = &attribute->xor_mapped_address;
  struct stun_wire_address wire;
  if (!read_stored(&wire, xor_address->value)) {
    return (stun_attribute_write_result_t){.status = STUN_WIRE_INVALID};
  }

  size_t const size = stun_wire_address_encoded_size(&wire);
  if (size > out.size) {
    return (stun_attribute_write_result_t){.status = STUN_WIRE_NOSPACE};
  }

  memcpy(out.data, xor_address->value, size);
  return (stun_attribute_write_result_t){.status = STUN_WIRE_OK,
                                         .written = size};
}
