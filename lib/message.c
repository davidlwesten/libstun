#include "message.h"

#include "crc32.h"
#include "stun_wire_gen.h"

#include <assert.h>
#include <stddef.h>
#include <string.h>

// where the method's middle and high parts start, see Message in stun.pkt
static constexpr unsigned METHOD_MID_SHIFT = 4;
static constexpr unsigned METHOD_HIGH_SHIFT = 7;
static constexpr unsigned METHOD_LOW_MASK = (1u << METHOD_MID_SHIFT) - 1;
static constexpr unsigned METHOD_MID_MASK =
    (1u << (METHOD_HIGH_SHIFT - METHOD_MID_SHIFT)) - 1;

// the wire value for a known method
static uint16_t method_to_wire(stun_method_type_t method) {
  switch (method) {
  case STUN_METHOD_BINDING:
    return STUN_WIRE_METHOD_BINDING;
  }
  unreachable();
}

// which known method a wire value is, or false if it's not one we know
static bool method_from_wire(uint16_t wire, stun_method_type_t *out) {
  switch (wire) {
  case STUN_WIRE_METHOD_BINDING:
    *out = STUN_METHOD_BINDING;
    return true;
  }
  return false;
}

stun_message_parse_result_t
stun_message_parse(const_view_t datagram,
                   stun_attribute_iterator_t *attributes) {
  assert(datagram.data);
  assert(attributes);

  // the generated decoder checks the zero bits, the cookie and the lengths
  struct stun_wire_message wire;
  if (stun_wire_message_decode(&wire, datagram.data, datagram.size) !=
      STUN_WIRE_OK) {
    return (stun_message_parse_result_t){.status = STUN_MESSAGE_PARSE_NOT_STUN};
  }

  auto const wire_method =
      (uint16_t)(wire.method_high << METHOD_HIGH_SHIFT |
                 wire.method_mid << METHOD_MID_SHIFT | wire.method_low);

  stun_method_type_t method;
  if (!method_from_wire(wire_method, &method)) {
    return (stun_message_parse_result_t){.status = STUN_MESSAGE_PARSE_NOT_STUN};
  }

  stun_header_t header = {
      .message_class = (stun_class_t)(wire.class_high << 1 | wire.class_low),
      .method = method,
  };
  memcpy(header.transaction_id.bytes, wire.transaction_id,
         sizeof(header.transaction_id.bytes));

  // read every attribute only for the reader to check them against its rules,
  // ending in STUN_ATTRIBUTE_READ_END if the message follows all of them. The
  // attributes themselves are read again when iterating over the message.
  auto reader = stun_attribute_reader_init(&header, datagram);
  stun_attribute_read_result_t read;
  do {
    read = stun_attribute_reader_next(&reader);
  } while (read.status == STUN_ATTRIBUTE_READ_ATTRIBUTE);

  if (read.status == STUN_ATTRIBUTE_READ_NOT_STUN) {
    return (stun_message_parse_result_t){.status = STUN_MESSAGE_PARSE_NOT_STUN};
  }

  if (read.status == STUN_ATTRIBUTE_READ_INVALID) {
    return (stun_message_parse_result_t){
        .status = STUN_MESSAGE_PARSE_INVALID,
        .header = header,
    };
  }

  *attributes = (stun_attribute_iterator_t){
      .reader = stun_attribute_reader_init(&header, datagram),
  };
  return (stun_message_parse_result_t){
      .status = STUN_MESSAGE_PARSE_VALID,
      .header = header,
  };
}

stun_message_builder_t
stun_message_builder_begin(view_t buffer,
                           stun_class_t message_class,
                           stun_method_type_t method,
                           stun_transaction_id_t const *transaction_id) {
  assert(buffer.data);
  assert(buffer.size >= STUN_HEADER_SIZE);
  assert(transaction_id);

  // the header alone, whose length `end` sets once it knows how big the
  // message is
  auto const c = (unsigned)message_class;
  auto const m = method_to_wire(method);
  struct stun_wire_message wire = {
      .method_high = (uint8_t)(m >> METHOD_HIGH_SHIFT),
      .class_high = (uint8_t)(c >> 1),
      .method_mid = (uint8_t)(m >> METHOD_MID_SHIFT & METHOD_MID_MASK),
      .class_low = (uint8_t)(c & 1),
      .method_low = (uint8_t)(m & METHOD_LOW_MASK),
  };
  memcpy(wire.transaction_id, transaction_id->bytes,
         sizeof(wire.transaction_id));

  size_t written = 0;
  [[maybe_unused]] auto const status =
      stun_wire_message_encode(&wire, buffer.data, buffer.size, &written);
  assert(status == STUN_WIRE_OK);

  return (stun_message_builder_t){
      .buffer = buffer,
      .size = written,
  };
}

bool stun_message_builder_end(stun_message_builder_t *builder) {
  assert(builder);

  auto const buffer = builder->buffer;
  auto const size = builder->size;
  // the FINGERPRINT attribute's type and length, before its value
  constexpr size_t ATTRIBUTE_HEADER_SIZE = 4;
  if (size + ATTRIBUTE_HEADER_SIZE + STUN_WIRE_FINGERPRINT_MIN_SIZE >
      buffer.size) {
    return false;
  }

  // the length counts the FINGERPRINT, and the CRC covers the message as it
  // will be sent, so it's set before the CRC is computed
  auto const length =
      (uint16_t)(size + ATTRIBUTE_HEADER_SIZE + STUN_WIRE_FINGERPRINT_MIN_SIZE -
                 STUN_HEADER_SIZE);
  buffer.data[2] = (uint8_t)(length >> 8);
  buffer.data[3] = (uint8_t)length;

  auto const type = STUN_WIRE_ATTRIBUTE_TYPE_FINGERPRINT;
  buffer.data[size] = (uint8_t)(type >> 8);
  buffer.data[size + 1] = (uint8_t)type;
  buffer.data[size + 2] = (uint8_t)(STUN_WIRE_FINGERPRINT_MIN_SIZE >> 8);
  buffer.data[size + 3] = (uint8_t)STUN_WIRE_FINGERPRINT_MIN_SIZE;

  auto const crc =
      stun_crc32((const_view_t){.data = buffer.data, .size = size});
  struct stun_wire_fingerprint const fingerprint = {
      .crc = crc ^ STUN_FINGERPRINT_XOR,
  };

  size_t written = 0;
  [[maybe_unused]] auto const status = stun_wire_fingerprint_encode(
      &fingerprint, buffer.data + size + ATTRIBUTE_HEADER_SIZE,
      buffer.size - size - ATTRIBUTE_HEADER_SIZE, &written);
  assert(status == STUN_WIRE_OK);

  builder->size = size + ATTRIBUTE_HEADER_SIZE + STUN_WIRE_FINGERPRINT_MIN_SIZE;
  return true;
}

stun_optional_attribute_t
stun_attribute_next(stun_attribute_iterator_t *iterator) {
  assert(iterator);

  auto const read = stun_attribute_reader_next(&iterator->reader);
  // stun_message_parse already read the whole message
  assert(read.status == STUN_ATTRIBUTE_READ_ATTRIBUTE ||
         read.status == STUN_ATTRIBUTE_READ_END);
  return (stun_optional_attribute_t){
      .has_value = read.status == STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .value = read.attribute,
  };
}
