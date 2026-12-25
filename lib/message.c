#include "message.h"

#include "attributes/attributes.h"
#include "crc32.h"
#include "integrity.h"
#include "stun_wire_gen.h"

#include <assert.h>
#include <stddef.h>
#include <string.h>

// stun_message_has shifts by a type's value
static_assert(STUN_ATTRIBUTE_FINGERPRINT < 32,
              "a stun_attribute_type_t value doesn't fit in 32 bits");

// an attribute's type and length, before its value
static constexpr size_t ATTRIBUTE_HEADER_SIZE = 4;

// attribute values are padded up to a multiple of this with zeros, see
// Attribute in stun.pkt
static constexpr size_t ATTRIBUTE_PAD = 4;

// where the method's middle and high parts start, see Message in stun.pkt
static constexpr unsigned METHOD_MID_SHIFT = 4;
static constexpr unsigned METHOD_HIGH_SHIFT = 7;
static constexpr unsigned METHOD_LOW_MASK = (1u << METHOD_MID_SHIFT) - 1;
static constexpr unsigned METHOD_MID_MASK =
    (1u << (METHOD_HIGH_SHIFT - METHOD_MID_SHIFT)) - 1;

// An attribute's type and length, big-endian. The value is written after this,
// so these bytes are reserved rather than filled: the length isn't known until
// the value has been built.
static void write_attribute_header(uint8_t header[ATTRIBUTE_HEADER_SIZE],
                                   uint16_t type,
                                   uint16_t length) {
  header[0] = (uint8_t)(type >> 8);
  header[1] = (uint8_t)type;
  header[2] = (uint8_t)(length >> 8);
  header[3] = (uint8_t)length;
}

bool stun_message_read_header(
    uint8_t const data[static STUN_WIRE_HEADER_MIN_SIZE],
    stun_message_t *out) {
  struct stun_wire_header wire;
  if (stun_wire_header_decode(&wire, data, STUN_WIRE_HEADER_MIN_SIZE) !=
      STUN_WIRE_OK) {
    return false;
  }

  auto const method =
      (stun_method_type_t)(wire.method_high << METHOD_HIGH_SHIFT |
                           wire.method_mid << METHOD_MID_SHIFT |
                           wire.method_low);

  *out = (stun_message_t){
      .message_class = (stun_class_t)(wire.class_high << 1 | wire.class_low),
      .method = method,
  };
  memcpy(out->transaction_id.bytes, wire.transaction_id,
         sizeof(out->transaction_id.bytes));
  return true;
}

// record a wire type in the list once, up to its limit
static void record_unknown(stun_unknown_attributes_t *unknown,
                           uint16_t wire_type) {
  for (size_t i = 0; i < unknown->count; i++) {
    if (unknown->types[i] == wire_type) {
      return;
    }
  }

  if (unknown->count < STUN_UNKNOWN_ATTRIBUTES_MAX) {
    unknown->types[unknown->count++] = wire_type;
  }
}

stun_message_parse_result_t
stun_message_parse(stun_const_view_t datagram,
                   stun_attribute_iterator_t *attributes) {
  assert(datagram.data);
  assert(attributes);

  // the generated decoder checks zero bits, cookie and attribute framing
  struct stun_wire_message wire;
  if (stun_wire_message_decode(&wire, datagram.data, datagram.size) !=
      STUN_WIRE_OK) {
    return (stun_message_parse_result_t){.status = STUN_MESSAGE_PARSE_BROKEN};
  }

  auto const method =
      (stun_method_type_t)(wire.method_high << METHOD_HIGH_SHIFT |
                           wire.method_mid << METHOD_MID_SHIFT |
                           wire.method_low);

  stun_message_t header = {
      .message_class = (stun_class_t)(wire.class_high << 1 | wire.class_low),
      .method = method,
  };
  memcpy(header.transaction_id.bytes, wire.transaction_id,
         sizeof(header.transaction_id.bytes));

  // read every attribute only for the reader to check them against its rules,
  // ending in STUN_ATTRIBUTE_READ_END if the message follows all of them. The
  // attributes themselves are read again when iterating over the message.
  // What they turn out to be goes into the header's summary on the way.
  auto reader = stun_attribute_reader_init(&header, datagram);
  stun_attribute_read_result_t read;
  uint32_t present = 0;
  stun_unknown_attributes_t unknown = {.count = 0};
  do {
    read = stun_attribute_reader_next(&reader);
    if (read.status == STUN_ATTRIBUTE_READ_ATTRIBUTE) {
      present |= 1u << (unsigned)read.attribute.type;
      if (read.attribute.type == STUN_ATTRIBUTE_UNKNOWN &&
          read.attribute.unknown.required) {
        record_unknown(&unknown, read.attribute.unknown.wire_type);
      }
    }
  } while (read.status == STUN_ATTRIBUTE_READ_ATTRIBUTE);

  if (read.status != STUN_ATTRIBUTE_READ_END) {
    return (stun_message_parse_result_t){.status = STUN_MESSAGE_PARSE_BROKEN};
  }

  header.present = present;
  header.unknown = unknown;

  *attributes = (stun_attribute_iterator_t){
      .reader = stun_attribute_reader_init(&header, datagram),
  };
  return (stun_message_parse_result_t){
      .status = STUN_MESSAGE_PARSE_VALID,
      .header = header,
  };
}

stun_message_builder_t
stun_message_builder_begin(stun_transaction_t *transaction) {
  assert(transaction);
  assert(transaction->message.data);

  auto buffer = transaction->message;

  // the header's length field is 16 bits, so no more of the buffer can be used
  if (buffer.size > STUN_WIRE_MESSAGE_MAX_SIZE) {
    buffer.size = STUN_WIRE_MESSAGE_MAX_SIZE;
  }

  // attribute values are padded with zeros up to a multiple of 4, so the whole
  // buffer starts out zeroed rather than each attribute padding its own excess
  memset(buffer.data, 0, buffer.size);

  // the header the send call writes, whose space the body starts after
  return (stun_message_builder_t){
      .buffer = buffer,
      .size = STUN_WIRE_HEADER_MIN_SIZE,
  };
}

stun_result_t
stun_message_builder_header(stun_message_builder_t *builder,
                            stun_class_t message_class,
                            stun_method_type_t method,
                            stun_transaction_id_t const *transaction_id) {
  assert(builder);
  assert(transaction_id);

  if (method > STUN_MESSAGE_METHOD_MAX) {
    return STUN_RESULT_INVALID;
  }

  auto const buffer = builder->buffer;
  if (buffer.size < STUN_WIRE_HEADER_MIN_SIZE) {
    return STUN_RESULT_NO_SPACE;
  }

  auto const c = (unsigned)message_class;
  auto const m = (uint16_t)method;
  struct stun_wire_header wire = {
      .method_high = (uint8_t)(m >> METHOD_HIGH_SHIFT),
      .class_high = (uint8_t)(c >> 1),
      .method_mid = (uint8_t)(m >> METHOD_MID_SHIFT & METHOD_MID_MASK),
      .class_low = (uint8_t)(c & 1),
      .method_low = (uint8_t)(m & METHOD_LOW_MASK),
  };
  memcpy(wire.transaction_id, transaction_id->bytes,
         sizeof(wire.transaction_id));

  size_t written = 0;
  [[maybe_unused]] auto const status = stun_wire_header_encode(
      &wire, buffer.data, STUN_WIRE_HEADER_MIN_SIZE, &written);
  assert(status == STUN_WIRE_OK);
  return STUN_RESULT_OK;
}

stun_result_t stun_message_builder_write(stun_message_builder_t *builder,
                                         stun_attribute_t const *attribute) {
  assert(builder);
  assert(attribute);

  auto const buffer = builder->buffer;
  auto const size = builder->size;
  if (size + ATTRIBUTE_HEADER_SIZE >= buffer.size) {
    return STUN_RESULT_NO_SPACE;
  }

  stun_view_t out = view_subview(buffer, size + ATTRIBUTE_HEADER_SIZE,
                                 buffer.size - size - ATTRIBUTE_HEADER_SIZE);

  // a type outside the enum leaves these unset, and INVALID makes such an
  // attribute fail below rather than append as an empty value
  stun_wire_status status = STUN_WIRE_INVALID;
  uint16_t type = 0;
  size_t written = 0;

  switch (attribute->type) {
  case STUN_ATTRIBUTE_SOFTWARE:
    type = STUN_WIRE_ATTRIBUTE_TYPE_SOFTWARE;
    auto const built = stun_attribute_build_software(attribute->software, out);
    status = built.status;
    written = built.written;
    break;
  case STUN_ATTRIBUTE_USERNAME: {
    type = STUN_WIRE_ATTRIBUTE_TYPE_USERNAME;
    auto const username_built =
        stun_attribute_build_username(attribute->username, out);
    status = username_built.status;
    written = username_built.written;
    break;
  }
  case STUN_ATTRIBUTE_REALM: {
    type = STUN_WIRE_ATTRIBUTE_TYPE_REALM;
    auto const realm_built = stun_attribute_build_realm(attribute->realm, out);
    status = realm_built.status;
    written = realm_built.written;
    break;
  }
  case STUN_ATTRIBUTE_NONCE: {
    type = STUN_WIRE_ATTRIBUTE_TYPE_NONCE;
    auto const nonce_built = stun_attribute_build_nonce(attribute->nonce, out);
    status = nonce_built.status;
    written = nonce_built.written;
    break;
  }
  case STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS: {
    type = STUN_WIRE_ATTRIBUTE_TYPE_XOR_MAPPED_ADDRESS;
    auto const xor_built = stun_attribute_build_xor_mapped_address(
        &attribute->xor_mapped_address, out);
    status = xor_built.status;
    written = xor_built.written;
    break;
  }
  case STUN_ATTRIBUTE_ERROR_CODE: {
    type = STUN_WIRE_ATTRIBUTE_TYPE_ERROR_CODE;
    auto const error_built =
        stun_attribute_build_error_code(attribute->error_code, out);
    status = error_built.status;
    written = error_built.written;
    break;
  }
  case STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES: {
    type = STUN_WIRE_ATTRIBUTE_TYPE_UNKNOWN_ATTRIBUTES;
    auto const unknown_built = stun_attribute_build_unknown_attributes(
        &attribute->unknown_attributes, out);
    status = unknown_built.status;
    written = unknown_built.written;
    break;
  }
  case STUN_ATTRIBUTE_UNKNOWN:
  case STUN_ATTRIBUTE_MAPPED_ADDRESS:
  case STUN_ATTRIBUTE_MESSAGE_INTEGRITY:
  case STUN_ATTRIBUTE_FINGERPRINT:
    return STUN_RESULT_INVALID;
  }

  if (status == STUN_WIRE_INVALID) {
    return STUN_RESULT_INVALID;
  }

  if (status == STUN_WIRE_NOSPACE) {
    return STUN_RESULT_NO_SPACE;
  }

  // the padding counts toward the attribute but not its length
  auto const padding =
      (ATTRIBUTE_PAD - (written % ATTRIBUTE_PAD)) % ATTRIBUTE_PAD;
  if (written + padding > out.size) {
    return STUN_RESULT_NO_SPACE;
  }

  // the length counts the value only; the padding after it is already zero
  write_attribute_header(buffer.data + size, type, (uint16_t)written);
  builder->size = size + ATTRIBUTE_HEADER_SIZE + written + padding;
  return STUN_RESULT_OK;
}

stun_result_t
stun_message_builder_write_all(stun_message_builder_t *builder,
                               size_t count,
                               stun_attribute_t const attributes[]) {
  assert(count == 0 || attributes);

  for (size_t i = 0; i < count; ++i) {
    auto const result = stun_message_builder_write(builder, &attributes[i]);
    if (result != STUN_RESULT_OK) {
      return result;
    }
  }

  return STUN_RESULT_OK;
}

// append MESSAGE-INTEGRITY, which the caller has made room for
static void sign(stun_message_builder_t *builder, stun_const_view_t key) {
  auto const buffer = builder->buffer;
  auto const size = builder->size;
  uint8_t hmac[STUN_HMAC_SHA1_SIZE];
  stun_integrity_hmac((stun_const_view_t){.size = size, .data = buffer.data},
                      key, hmac);

  // the length counts the value only, and MESSAGE-INTEGRITY needs no padding
  write_attribute_header(buffer.data + size,
                         STUN_WIRE_ATTRIBUTE_TYPE_MESSAGE_INTEGRITY,
                         (uint16_t)STUN_HMAC_SHA1_SIZE);
  memcpy(buffer.data + size + ATTRIBUTE_HEADER_SIZE, hmac, sizeof(hmac));
  builder->size = size + ATTRIBUTE_HEADER_SIZE + STUN_HMAC_SHA1_SIZE;
}

stun_result_t stun_message_builder_end(stun_message_builder_t *builder,
                                       stun_const_view_t integrity_key) {
  assert(builder);

  auto const buffer = builder->buffer;
  size_t const integrity_size =
      integrity_key.size > 0 ? ATTRIBUTE_HEADER_SIZE + STUN_HMAC_SHA1_SIZE : 0;
  if (builder->size + integrity_size + ATTRIBUTE_HEADER_SIZE +
          STUN_WIRE_FINGERPRINT_MIN_SIZE >
      buffer.size) {
    return STUN_RESULT_NO_SPACE;
  }

  if (integrity_key.size > 0) {
    sign(builder, integrity_key);
  }

  auto const size = builder->size;

  // the length counts the FINGERPRINT, and the CRC covers the message as it
  // will be sent, so it's set before the CRC is computed
  struct stun_wire_header wire;
  [[maybe_unused]] auto const decoded =
      stun_wire_header_decode(&wire, buffer.data, STUN_WIRE_HEADER_MIN_SIZE);
  assert(decoded == STUN_WIRE_OK);
  wire.length =
      (uint16_t)(size + ATTRIBUTE_HEADER_SIZE + STUN_WIRE_FINGERPRINT_MIN_SIZE -
                 STUN_WIRE_HEADER_MIN_SIZE);
  size_t header_written = 0;
  [[maybe_unused]] auto const encoded = stun_wire_header_encode(
      &wire, buffer.data, STUN_WIRE_HEADER_MIN_SIZE, &header_written);
  assert(encoded == STUN_WIRE_OK);

  write_attribute_header(buffer.data + size,
                         STUN_WIRE_ATTRIBUTE_TYPE_FINGERPRINT,
                         STUN_WIRE_FINGERPRINT_MIN_SIZE);

  auto const crc =
      stun_crc32((stun_const_view_t){.data = buffer.data, .size = size});
  struct stun_wire_fingerprint const fingerprint = {
      .crc = crc ^ STUN_FINGERPRINT_XOR,
  };

  size_t written = 0;
  [[maybe_unused]] auto const status = stun_wire_fingerprint_encode(
      &fingerprint, buffer.data + size + ATTRIBUTE_HEADER_SIZE,
      buffer.size - size - ATTRIBUTE_HEADER_SIZE, &written);
  assert(status == STUN_WIRE_OK);

  builder->size = size + ATTRIBUTE_HEADER_SIZE + STUN_WIRE_FINGERPRINT_MIN_SIZE;
  return STUN_RESULT_OK;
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
