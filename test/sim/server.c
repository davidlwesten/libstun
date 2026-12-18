#include "server.h"

#include "crc32.h"
#include "stun_wire_gen.h"

#include <string.h>

#include <unity.h>

static constexpr size_t MAX_ITEMS = 4;

static void build_response(uint8_t const transaction_id[12],
                           uint8_t wire_class,
                           struct stun_wire_attribute const *items,
                           size_t count,
                           size_t *out_size,
                           uint8_t out[SIM_RESPONSE_MAX_SIZE]) {
  TEST_ASSERT_LESS_THAN_size_t_MESSAGE(MAX_ITEMS, count,
                                       "too many attributes for one response");

  struct stun_wire_attribute all[MAX_ITEMS];
  for (size_t i = 0; i < count; ++i) {
    all[i] = items[i];
  }
  all[count] = (struct stun_wire_attribute){
      .type = STUN_WIRE_ATTRIBUTE_TYPE_FINGERPRINT,
      .value = {.ptr = (uint8_t[]){0, 0, 0, 0}, .len = 4},
  };

  struct stun_wire_message msg = {
      .method_high = STUN_WIRE_METHOD_BINDING >> 7,
      .class_high = wire_class >> 1,
      .method_mid = (STUN_WIRE_METHOD_BINDING >> 4) & 0x7,
      .class_low = wire_class & 1,
      .method_low = STUN_WIRE_METHOD_BINDING & 0xf,
      .attributes =
          {
              .items = all,
              .count = count + 1,
          },
  };
  memcpy(msg.transaction_id, transaction_id, 12);

  size_t written = 0;
  TEST_ASSERT_EQUAL(
      STUN_WIRE_OK,
      stun_wire_message_encode(&msg, out, SIM_RESPONSE_MAX_SIZE, &written));

  auto const crc =
      stun_crc32((stun_const_view_t){.size = written - 8, .data = out}) ^
      STUN_FINGERPRINT_XOR;
  struct stun_wire_fingerprint fp = {.crc = crc};
  size_t fp_written = 0;
  TEST_ASSERT_EQUAL(STUN_WIRE_OK, stun_wire_fingerprint_encode(
                                      &fp, out + written - 4, 4, &fp_written));
  TEST_ASSERT_EQUAL_size_t(4, fp_written);

  *out_size = written;
}

static void check_fingerprint(size_t size, uint8_t const data[size]) {
  TEST_ASSERT_TRUE_MESSAGE(size >= STUN_WIRE_MESSAGE_MIN_SIZE + 8,
                           "a request with no FINGERPRINT");

  auto const attr_type = ((uint16_t)data[size - 8] << 8) | data[size - 7];
  TEST_ASSERT_EQUAL_UINT16_MESSAGE(
      STUN_WIRE_ATTRIBUTE_TYPE_FINGERPRINT, attr_type,
      "a request that doesn't end in a FINGERPRINT");

  auto const expected =
      stun_crc32((stun_const_view_t){.size = size - 8, .data = data}) ^
      STUN_FINGERPRINT_XOR;
  auto const actual =
      ((uint32_t)data[size - 4] << 24) | ((uint32_t)data[size - 3] << 16) |
      ((uint32_t)data[size - 2] << 8) | (uint32_t)data[size - 1];
  TEST_ASSERT_EQUAL_UINT32_MESSAGE(expected, actual,
                                   "a request with a wrong FINGERPRINT");
}

void sim_server_start(sim_server_t *server, stun_socket_address_t source) {
  server->source = source;
  server->config = (sim_server_config_t){.behavior = SIM_SERVER_ANSWER};
}

void sim_server_on_datagram(sim_server_t *server,
                            size_t size,
                            uint8_t const data[size],
                            size_t *out_size,
                            uint8_t out[SIM_RESPONSE_MAX_SIZE]) {
  struct stun_wire_message msg;
  TEST_ASSERT_EQUAL_MESSAGE(STUN_WIRE_OK,
                            stun_wire_message_decode(&msg, data, size),
                            "a datagram that isn't a valid STUN message");

  uint16_t const method =
      (uint16_t)(msg.method_high << 7 | msg.method_mid << 4 | msg.method_low);
  uint8_t const cls = (uint8_t)(msg.class_high << 1 | msg.class_low);

  TEST_ASSERT_TRUE_MESSAGE(cls == 0 || cls == 1,
                           "a datagram with a class that is neither request"
                           " nor indication");
  TEST_ASSERT_EQUAL_UINT16_MESSAGE(STUN_WIRE_METHOD_BINDING, method,
                                   "a datagram for anything but Binding");

  size_t const attributes_len = msg.attributes.raw_len;
  TEST_ASSERT_EQUAL_size_t_MESSAGE(
      STUN_WIRE_MESSAGE_MIN_SIZE + attributes_len, size,
      "a message whose declared length doesn't match its datagram");

  check_fingerprint(size, data);

  // indications get no answer
  if (cls == 1) {
    ++server->stats.indications;
    return;
  }

  ++server->stats.requests;

  switch (server->config.behavior) {
  case SIM_SERVER_SILENT:
    return;

  case SIM_SERVER_ANSWER: {
    ++server->stats.answers;
    uint16_t const xor_port =
        server->source.port ^ (uint16_t)(STUN_WIRE_MAGIC_COOKIE >> 16);
    struct stun_wire_address addr = {
        .family = STUN_WIRE_FAMILY_IPV4,
        .port = xor_port,
        .address.ipv4 = {.addr =
                             {
                                 server->source.ip.addr[12] ^
                                     (uint8_t)(STUN_WIRE_MAGIC_COOKIE >> 24),
                                 server->source.ip.addr[13] ^
                                     (uint8_t)(STUN_WIRE_MAGIC_COOKIE >> 16),
                                 server->source.ip.addr[14] ^
                                     (uint8_t)(STUN_WIRE_MAGIC_COOKIE >> 8),
                                 server->source.ip.addr[15] ^
                                     (uint8_t)(STUN_WIRE_MAGIC_COOKIE >> 0),
                             }},
    };

    uint8_t xor_body[8];
    size_t body_size = 0;
    TEST_ASSERT_EQUAL(STUN_WIRE_OK,
                      stun_wire_address_encode(&addr, xor_body,
                                               sizeof(xor_body), &body_size));
    TEST_ASSERT_EQUAL_size_t(8, body_size);

    struct stun_wire_attribute items[] = {
        {.type = STUN_WIRE_ATTRIBUTE_TYPE_XOR_MAPPED_ADDRESS,
         .value = {.ptr = xor_body, .len = 8}},
    };
    build_response(msg.transaction_id, 2 /* success */, items, 1, out_size,
                   out);
    break;
  }

  case SIM_SERVER_ERROR: {
    ++server->stats.answers;
    // ERROR-CODE value: 21 reserved bits, 3-bit class, 8-bit number
    uint8_t const class = (uint8_t)(server->config.error_code / 100);
    uint8_t const number = (uint8_t)(server->config.error_code % 100);
    uint8_t error_body[4] = {0, 0, class, number};
    struct stun_wire_attribute items[] = {
        {.type = STUN_WIRE_ATTRIBUTE_TYPE_ERROR_CODE,
         .value = {.ptr = error_body, .len = 4}},
    };
    build_response(msg.transaction_id, 3 /* error */, items, 1, out_size, out);
    break;
  }

  case SIM_SERVER_NO_ADDRESS: {
    ++server->stats.answers;
    build_response(msg.transaction_id, 2 /* success */, nullptr, 0, out_size,
                   out);
    break;
  }
  }
}
