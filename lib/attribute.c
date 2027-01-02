#include "attribute.h"

#include "attributes/attributes.h"
#include "stun_wire_gen.h"
#include "view.h"

#include <assert.h>
#include <string.h>

// what `attribute` means, or STUN_ATTRIBUTE_READ_INVALID if it doesn't parse
typedef stun_attribute_read_result_t
parser_t(stun_wire_attribute_t const *attribute,
         stun_attribute_reader_t const *reader);

// the value of `attribute`, without its header or padding
typedef stun_attribute_write_result_t
builder_t(stun_attribute_t const *attribute, stun_view_t out);

typedef struct descriptor {
  uint16_t wire_type;
  parser_t *parse;
  /// nullptr for a type stun_message_builder_write doesn't send:
  /// MESSAGE-INTEGRITY and FINGERPRINT, whose values cover the message and
  /// which stun_message_builder_end writes with their own build functions, and
  /// MAPPED-ADDRESS, which isn't built yet
  builder_t *build;
} descriptor_t;

// how many types we know, FINGERPRINT being the last
static constexpr size_t TYPE_COUNT = STUN_ATTRIBUTE_FINGERPRINT + 1;

// every type we know, at its value in stun_attribute_type_t
static descriptor_t const DESCRIPTORS[TYPE_COUNT] = {
    [STUN_ATTRIBUTE_ERROR_CODE] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_ERROR_CODE,
            stun_attribute_parse_error_code,
            stun_attribute_build_error_code,
        },
    [STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_XOR_MAPPED_ADDRESS,
            stun_attribute_parse_xor_mapped_address,
            stun_attribute_build_xor_mapped_address,
        },
    [STUN_ATTRIBUTE_SOFTWARE] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_SOFTWARE,
            stun_attribute_parse_software,
            stun_attribute_build_software,
        },
    [STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_UNKNOWN_ATTRIBUTES,
            stun_attribute_parse_unknown_attributes,
            stun_attribute_build_unknown_attributes,
        },
    [STUN_ATTRIBUTE_MAPPED_ADDRESS] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_MAPPED_ADDRESS,
            stun_attribute_parse_mapped_address,
            stun_attribute_build_mapped_address,
        },
    [STUN_ATTRIBUTE_MESSAGE_INTEGRITY] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_MESSAGE_INTEGRITY,
            stun_attribute_parse_message_integrity,
            nullptr,
        },
    [STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_MESSAGE_INTEGRITY_SHA256,
            stun_attribute_parse_message_integrity_sha256,
            nullptr,
        },
    [STUN_ATTRIBUTE_USERNAME] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_USERNAME,
            stun_attribute_parse_username,
            stun_attribute_build_username,
        },
    [STUN_ATTRIBUTE_REALM] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_REALM,
            stun_attribute_parse_realm,
            stun_attribute_build_realm,
        },
    [STUN_ATTRIBUTE_NONCE] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_NONCE,
            stun_attribute_parse_nonce,
            stun_attribute_build_nonce,
        },
    [STUN_ATTRIBUTE_PASSWORD_ALGORITHMS] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_PASSWORD_ALGORITHMS,
            stun_attribute_parse_password_algorithms,
            stun_attribute_build_password_algorithms,
        },
    [STUN_ATTRIBUTE_PASSWORD_ALGORITHM] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_PASSWORD_ALGORITHM,
            stun_attribute_parse_password_algorithm,
            stun_attribute_build_password_algorithm,
        },
    [STUN_ATTRIBUTE_ALTERNATE_SERVER] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_ALTERNATE_SERVER,
            stun_attribute_parse_alternate_server,
            stun_attribute_build_alternate_server,
        },
    [STUN_ATTRIBUTE_ALTERNATE_DOMAIN] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_ALTERNATE_DOMAIN,
            stun_attribute_parse_alternate_domain,
            stun_attribute_build_alternate_domain,
        },
    [STUN_ATTRIBUTE_FINGERPRINT] =
        {
            STUN_WIRE_ATTRIBUTE_TYPE_FINGERPRINT,
            stun_attribute_parse_fingerprint,
            nullptr,
        },
};

// which of our types a type on the wire is
static stun_attribute_type_t type_from_wire(uint16_t wire_type) {
  // the first row is STUN_ATTRIBUTE_OTHER's, which has no wire type
  for (size_t type = 1; type < TYPE_COUNT; ++type) {
    if (DESCRIPTORS[type].wire_type == wire_type) {
      return (stun_attribute_type_t)type;
    }
  }

  return STUN_ATTRIBUTE_OTHER;
}

// whether an attribute of `type` is read in `section`, or skipped
static bool is_read_in(stun_attribute_section_t section,
                       stun_attribute_type_t type) {
  switch (section) {
  case STUN_ATTRIBUTE_SECTION_AFTER_INTEGRITY:
    return type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256 ||
           type == STUN_ATTRIBUTE_FINGERPRINT;
  case STUN_ATTRIBUTE_SECTION_AFTER_INTEGRITY_SHA256:
    return type == STUN_ATTRIBUTE_FINGERPRINT;
  case STUN_ATTRIBUTE_SECTION_BEFORE_INTEGRITY:
  case STUN_ATTRIBUTE_SECTION_AFTER_FINGERPRINT:
    break;
  }

  return true;
}

stun_attribute_reader_t stun_attribute_reader_init(stun_message_t const *header,
                                                   stun_const_view_t message) {
  assert(header);
  assert(message.data);
  assert(message.size >= STUN_WIRE_HEADER_MIN_SIZE);
  return (stun_attribute_reader_t){
      .header = *header,
      .message = message,
      .offset = STUN_WIRE_HEADER_MIN_SIZE,
  };
}

stun_attribute_read_result_t
stun_attribute_reader_next(stun_attribute_reader_t *reader) {
  assert(reader);

  auto const message = reader->message;
  assert(reader->offset <= message.size);

  if (reader->offset == message.size) {
    return (stun_attribute_read_result_t){.status = STUN_ATTRIBUTE_READ_END};
  }

  // nothing may follow a FINGERPRINT
  if (reader->section == STUN_ATTRIBUTE_SECTION_AFTER_FINGERPRINT) {
    return STUN_INVALID_READ_RESULT;
  }

  // frame the attribute at `offset`: its type and length come first, and the
  // length says where its value ends and, with the padding, where the next
  // attribute starts. This only fails if it runs past the end. After
  // MESSAGE-INTEGRITY, anything but MESSAGE-INTEGRITY-SHA256 and FINGERPRINT
  // is skipped unparsed, and after MESSAGE-INTEGRITY-SHA256 anything but
  // FINGERPRINT.
  stun_wire_attribute_t wire;
  size_t next;
  stun_attribute_type_t type;
  while (true) {
    struct stun_wire_attribute_iter it = {.pos = message.data + reader->offset,
                                          .end = message.data + message.size};
    if (!stun_wire_attribute_iter_next(&it, &wire)) {
      return STUN_INVALID_READ_RESULT;
    }

    // `offset` moves to the next attribute only once this one has been read,
    // so a parser sees `offset` at its own attribute
    next = (size_t)(it.pos - message.data);
    type = type_from_wire(wire.type);
    if (is_read_in(reader->section, type)) {
      break;
    }

    reader->offset = next;
    if (reader->offset == message.size) {
      return (stun_attribute_read_result_t){.status = STUN_ATTRIBUTE_READ_END};
    }
  }

  // there's nothing to parse a type we don't know with; it comes through with
  // its wire type and value for the application to judge
  if (type == STUN_ATTRIBUTE_OTHER) {
    reader->offset = next;
    return (stun_attribute_read_result_t){
        .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
        .attribute =
            {
                .type = type,
                .other =
                    {
                        .wire_type = wire.type,
                        .value = {.size = wire.value.len,
                                  .data = wire.value.ptr},
                    },
            },
    };
  }

  auto const result = DESCRIPTORS[type].parse(&wire, reader);
  if (result.status != STUN_ATTRIBUTE_READ_ATTRIBUTE) {
    return result;
  }

  reader->offset = next;
  if (type == STUN_ATTRIBUTE_FINGERPRINT) {
    reader->section = STUN_ATTRIBUTE_SECTION_AFTER_FINGERPRINT;
  }

  if (type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY) {
    reader->section = STUN_ATTRIBUTE_SECTION_AFTER_INTEGRITY;
  }

  if (type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256) {
    reader->section = STUN_ATTRIBUTE_SECTION_AFTER_INTEGRITY_SHA256;
  }
  return result;
}

stun_attribute_write_result_t
stun_attribute_build(stun_attribute_t const *attribute,
                     uint16_t *wire_type,
                     stun_view_t out) {
  assert(attribute);
  assert(wire_type);

  // sent as given, unless libstun types it and would skip its checks
  if (attribute->type == STUN_ATTRIBUTE_OTHER) {
    auto const other = attribute->other;
    if (type_from_wire(other.wire_type) != STUN_ATTRIBUTE_OTHER) {
      return (stun_attribute_write_result_t){.status = STUN_WIRE_INVALID};
    }

    if (other.value.size > out.size) {
      return (stun_attribute_write_result_t){.status = STUN_WIRE_NOSPACE};
    }

    if (other.value.size > 0) {
      memcpy(out.data, other.value.data, other.value.size);
    }
    *wire_type = other.wire_type;
    return (stun_attribute_write_result_t){.status = STUN_WIRE_OK,
                                           .written = other.value.size};
  }

  // a type outside the enum can't be sent either
  if ((size_t)attribute->type >= TYPE_COUNT ||
      DESCRIPTORS[attribute->type].build == nullptr) {
    return (stun_attribute_write_result_t){.status = STUN_WIRE_INVALID};
  }

  *wire_type = DESCRIPTORS[attribute->type].wire_type;
  return DESCRIPTORS[attribute->type].build(attribute, out);
}
