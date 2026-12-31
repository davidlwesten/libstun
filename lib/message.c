#include "message.h"

#include "attributes/attributes.h"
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
      if (read.attribute.type == STUN_ATTRIBUTE_OTHER &&
          stun_attribute_comprehension_required(
              read.attribute.other.wire_type)) {
        record_unknown(&unknown, read.attribute.other.wire_type);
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

stun_message_builder_t stun_message_builder_reset(stun_view_t buffer) {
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

// where the next attribute's value goes, after room for its header
static stun_view_t value_room(stun_message_builder_t const *builder) {
  auto const buffer = builder->buffer;
  auto const offset = builder->size + ATTRIBUTE_HEADER_SIZE;
  return view_subview(buffer, offset, buffer.size - offset);
}

// frame the value just built into value_room(): its header before it, its
// padding after it, and the message grown by all three
static stun_result_t append(stun_message_builder_t *builder,
                            uint16_t type,
                            stun_attribute_write_result_t built) {
  if (built.status == STUN_WIRE_INVALID) {
    return STUN_RESULT_INVALID;
  }

  if (built.status == STUN_WIRE_NOSPACE) {
    return STUN_RESULT_NO_SPACE;
  }

  // the padding counts toward the attribute but not its length
  auto const padding =
      (ATTRIBUTE_PAD - (built.written % ATTRIBUTE_PAD)) % ATTRIBUTE_PAD;
  if (built.written + padding > value_room(builder).size) {
    return STUN_RESULT_NO_SPACE;
  }

  // the length counts the value only; the padding after it is already zero
  auto const size = builder->size;
  write_attribute_header(builder->buffer.data + size, type,
                         (uint16_t)built.written);
  builder->size = size + ATTRIBUTE_HEADER_SIZE + built.written + padding;
  return STUN_RESULT_OK;
}

// the message as written so far, which the next attribute's value may cover
static stun_const_view_t covered(stun_message_builder_t const *builder) {
  return (stun_const_view_t){.size = builder->size,
                             .data = builder->buffer.data};
}

stun_result_t stun_message_builder_write(stun_message_builder_t *builder,
                                         stun_attribute_t const *attribute) {
  assert(builder);
  assert(attribute);

  if (builder->size + ATTRIBUTE_HEADER_SIZE >= builder->buffer.size) {
    return STUN_RESULT_NO_SPACE;
  }

  uint16_t type = 0;
  auto const built =
      stun_attribute_build(attribute, &type, value_room(builder));
  return append(builder, type, built);
}

// the size of the HMAC `algorithm` signs with, 0 for one we don't know
static constexpr uint8_t INTEGRITY_ALGORITHMS =
    STUN_INTEGRITY_SHA1 | STUN_INTEGRITY_SHA256;

// append the integrity attributes, which the caller has made room for:
// MESSAGE-INTEGRITY first, so the SHA-256 HMAC covers it
static void sign(stun_message_builder_t *builder,
                 stun_integrity_t const *integrity) {
  if (integrity->algorithms & STUN_INTEGRITY_SHA1) {
    [[maybe_unused]] auto const result =
        append(builder, STUN_WIRE_ATTRIBUTE_TYPE_MESSAGE_INTEGRITY,
               stun_attribute_build_message_integrity(
                   covered(builder), integrity->key, value_room(builder)));
    assert(result == STUN_RESULT_OK);
  }

  if (integrity->algorithms & STUN_INTEGRITY_SHA256) {
    [[maybe_unused]] auto const result =
        append(builder, STUN_WIRE_ATTRIBUTE_TYPE_MESSAGE_INTEGRITY_SHA256,
               stun_attribute_build_message_integrity_sha256(
                   covered(builder), integrity->key, value_room(builder)));
    assert(result == STUN_RESULT_OK);
  }
}

stun_result_t stun_message_builder_end(stun_message_builder_t *builder,
                                       stun_integrity_t integrity) {
  assert(builder);

  // an empty one is unsigned; a key without an algorithm, or the reverse,
  // is a mistake
  auto const algorithms = integrity.algorithms;
  bool const signs = integrity.key.size > 0 || algorithms != 0;
  size_t integrity_size = 0;
  if (signs) {
    if (integrity.key.size == 0 || algorithms == 0 ||
        (algorithms & ~INTEGRITY_ALGORITHMS) != 0) {
      return STUN_RESULT_INVALID;
    }

    if (algorithms & STUN_INTEGRITY_SHA1) {
      integrity_size += ATTRIBUTE_HEADER_SIZE + STUN_HMAC_SHA1_SIZE;
    }

    if (algorithms & STUN_INTEGRITY_SHA256) {
      integrity_size += ATTRIBUTE_HEADER_SIZE + STUN_HMAC_SHA256_SIZE;
    }
  }

  auto const buffer = builder->buffer;
  if (builder->size + integrity_size + ATTRIBUTE_HEADER_SIZE +
          STUN_WIRE_FINGERPRINT_MIN_SIZE >
      buffer.size) {
    return STUN_RESULT_NO_SPACE;
  }

  if (signs) {
    sign(builder, &integrity);
  }

  // the length counts the FINGERPRINT, and the CRC covers the message as it
  // will be sent, so it's set before the CRC is computed
  struct stun_wire_header wire;
  [[maybe_unused]] auto const decoded =
      stun_wire_header_decode(&wire, buffer.data, STUN_WIRE_HEADER_MIN_SIZE);
  assert(decoded == STUN_WIRE_OK);
  wire.length =
      (uint16_t)(builder->size + ATTRIBUTE_HEADER_SIZE +
                 STUN_WIRE_FINGERPRINT_MIN_SIZE - STUN_WIRE_HEADER_MIN_SIZE);
  size_t header_written = 0;
  [[maybe_unused]] auto const encoded = stun_wire_header_encode(
      &wire, buffer.data, STUN_WIRE_HEADER_MIN_SIZE, &header_written);
  assert(encoded == STUN_WIRE_OK);

  [[maybe_unused]] auto const fingerprint = append(
      builder, STUN_WIRE_ATTRIBUTE_TYPE_FINGERPRINT,
      stun_attribute_build_fingerprint(covered(builder), value_room(builder)));
  assert(fingerprint == STUN_RESULT_OK);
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

void stun_attribute_rewind(stun_attribute_iterator_t *iterator) {
  assert(iterator);

  auto const header = iterator->reader.header;
  auto const message = iterator->reader.message;
  iterator->reader = stun_attribute_reader_init(&header, message);
}
