/* Generated from stun.pkt -- do not edit.
 *
 * libFuzzer harness for the code in stun_wire_gen.c. Each input is used twice:
 * as a packet to decode (decode_<message>), and as a recipe for building
 * a valid message to encode (encode_<message>).
 *
 *   clang -std=c23 -g -fsanitize=fuzzer,address,undefined \
 *       stun_wire_fuzz.c stun_wire_gen.c -o stun_wire_fuzz
 */
#include <stdlib.h>
#include <string.h>

#include "stun_wire_gen.h"

/* Recipe input: choices are read from [p, end); past the end, they are 0. */
struct src {
    const uint8_t *p;
    const uint8_t *end;
};

static uint8_t take_u8(struct src *in) {
    return in->p < in->end ? *in->p++ : 0;
}

static uint32_t take_u32(struct src *in) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++)
        v = v << 8 | take_u8(in);
    return v;
}

static void take_raw(struct src *in, uint8_t *dst, size_t n) {
    for (size_t i = 0; i < n; i++)
        dst[i] = take_u8(in);
}

/* Storage for list items and strings built from one recipe. */
static alignas(max_align_t) uint8_t arena[1 << 16];
static size_t arena_used;

static void *arena_alloc(size_t n) {
    size_t a = alignof(max_align_t);
    size_t at = (arena_used + a - 1) / a * a;
    if (n == 0 || n > sizeof arena - at)
        return NULL;
    arena_used = at + n;
    return arena + at;
}

static volatile uint8_t sink;

static void walk_bytes(const struct stun_wire_bytes *v) {
    if (v->len != 0)
        sink = v->ptr[v->len - 1];
}

/* A view into the recipe itself: up to max bytes, as many as remain. */
static void take_bytes(struct src *in, struct stun_wire_bytes *v, size_t max) {
    size_t n = (size_t)take_u8(in) << 8 | take_u8(in);
    size_t left = (size_t)(in->end - in->p);
    n = n % (max < SIZE_MAX ? max + 1 : SIZE_MAX);
    v->len = n < left ? n : left;
    v->ptr = in->p;
    in->p += v->len;
}

static void walk_header(const struct stun_wire_header *v) {
    (void)v;
}

static void walk_attribute(const struct stun_wire_attribute *v) {
    walk_bytes(&v->value);
}

static void walk_message(const struct stun_wire_message *v) {
    {
        struct stun_wire_attribute_iter it;
        struct stun_wire_attribute item;
        stun_wire_attribute_iter_init(&it, &v->attributes);
        while (stun_wire_attribute_iter_next(&it, &item))
            walk_attribute(&item);
    }
}

static void walk_ipv4(const struct stun_wire_ipv4 *v) {
    (void)v;
}

static void walk_ipv6(const struct stun_wire_ipv6 *v) {
    (void)v;
}

static void walk_address(const struct stun_wire_address *v) {
    switch (v->family) {
    case STUN_WIRE_FAMILY_IPV4:
        walk_ipv4(&v->address.ipv4);
        break;
    case STUN_WIRE_FAMILY_IPV6:
        walk_ipv6(&v->address.ipv6);
        break;
    default:
        break;
    }
}

static void walk_fingerprint(const struct stun_wire_fingerprint *v) {
    (void)v;
}

static void walk_error_code(const struct stun_wire_error_code *v) {
    walk_bytes(&v->reason);
}

static void walk_software(const struct stun_wire_software *v) {
    walk_bytes(&v->description);
}

static void walk_username(const struct stun_wire_username *v) {
    walk_bytes(&v->name);
}

static void walk_realm(const struct stun_wire_realm *v) {
    walk_bytes(&v->name);
}

static void walk_nonce(const struct stun_wire_nonce *v) {
    walk_bytes(&v->value);
}

static void walk_alternate_domain(const struct stun_wire_alternate_domain *v) {
    walk_bytes(&v->name);
}

static void walk_unknown_attributes(
    const struct stun_wire_unknown_attributes *v) {
    walk_bytes(&v->types);
}

static void walk_password_algorithm_entry(
    const struct stun_wire_password_algorithm_entry *v) {
    walk_bytes(&v->parameters);
}

static void walk_password_algorithms(
    const struct stun_wire_password_algorithms *v) {
    {
        struct stun_wire_password_algorithm_entry_iter it;
        struct stun_wire_password_algorithm_entry item;
        stun_wire_password_algorithm_entry_iter_init(&it, &v->algorithms);
        while (stun_wire_password_algorithm_entry_iter_next(&it, &item))
            walk_password_algorithm_entry(&item);
    }
}

static void walk_password_algorithm(
    const struct stun_wire_password_algorithm *v) {
    walk_bytes(&v->parameters);
}

static void walk_message_integrity(
    const struct stun_wire_message_integrity *v) {
    (void)v;
}

static void walk_message_integrity_sha256(
    const struct stun_wire_message_integrity_sha256 *v) {
    (void)v;
}

static void build_header(struct src *in, struct stun_wire_header *v) {
    v->method_high = (uint8_t)(take_u32(in) & 0x1f);
    v->class_high = (uint8_t)(take_u32(in) & 0x1);
    v->method_mid = (uint8_t)(take_u32(in) & 0x7);
    v->class_low = (uint8_t)(take_u32(in) & 0x1);
    v->method_low = (uint8_t)(take_u32(in) & 0xf);
    v->length = (uint16_t)(take_u32(in) & 0xffff);
    take_raw(in, v->transaction_id, 12);
}

static void build_attribute(struct src *in, struct stun_wire_attribute *v) {
    v->type = (uint16_t)(take_u32(in) & 0xffff);
    take_bytes(in, &v->value, 0xffff);
}

static void build_message(struct src *in, struct stun_wire_message *v) {
    v->method_high = (uint8_t)(take_u32(in) & 0x1f);
    v->class_high = (uint8_t)(take_u32(in) & 0x1);
    v->method_mid = (uint8_t)(take_u32(in) & 0x7);
    v->class_low = (uint8_t)(take_u32(in) & 0x1);
    v->method_low = (uint8_t)(take_u32(in) & 0xf);
    take_raw(in, v->transaction_id, 12);
    {
        size_t n = take_u8(in) % 4;
        struct stun_wire_attribute *items = arena_alloc(n * sizeof *items);
        if (items == NULL)
            n = 0;
        for (size_t i = 0; i < n; i++)
            build_attribute(in, &items[i]);
        struct stun_wire_attribute_list list = { .items = items, .count = n };
        v->attributes = list;
    }
}

static void build_ipv4(struct src *in, struct stun_wire_ipv4 *v) {
    take_raw(in, v->addr, 4);
}

static void build_ipv6(struct src *in, struct stun_wire_ipv6 *v) {
    take_raw(in, v->addr, 16);
}

static void build_address(struct src *in, struct stun_wire_address *v) {
    v->family = (enum stun_wire_family)(take_u32(in) & 0xff);
    v->port = (uint16_t)(take_u32(in) & 0xffff);
    switch (take_u8(in) % 2) {
    case 0:
        v->family = STUN_WIRE_FAMILY_IPV4;
        build_ipv4(in, &v->address.ipv4);
        break;
    default:
        v->family = STUN_WIRE_FAMILY_IPV6;
        build_ipv6(in, &v->address.ipv6);
        break;
    }
}

static void build_fingerprint(struct src *in,
                              struct stun_wire_fingerprint *v) {
    v->crc = (uint32_t)(take_u32(in) & 0xffffffff);
}

static void build_error_code(struct src *in, struct stun_wire_error_code *v) {
    v->class = (uint8_t)(take_u32(in) & 0x7);
    v->number = (uint8_t)(take_u32(in) & 0xff);
    take_bytes(in, &v->reason, SIZE_MAX);
}

static void build_software(struct src *in, struct stun_wire_software *v) {
    take_bytes(in, &v->description, SIZE_MAX);
}

static void build_username(struct src *in, struct stun_wire_username *v) {
    take_bytes(in, &v->name, SIZE_MAX);
}

static void build_realm(struct src *in, struct stun_wire_realm *v) {
    take_bytes(in, &v->name, SIZE_MAX);
}

static void build_nonce(struct src *in, struct stun_wire_nonce *v) {
    take_bytes(in, &v->value, SIZE_MAX);
}

static void build_alternate_domain(struct src *in,
                                   struct stun_wire_alternate_domain *v) {
    take_bytes(in, &v->name, SIZE_MAX);
}

static void build_unknown_attributes(struct src *in,
                                     struct stun_wire_unknown_attributes *v) {
    take_bytes(in, &v->types, SIZE_MAX);
}

static void build_password_algorithm_entry(
    struct src *in, struct stun_wire_password_algorithm_entry *v) {
    v->algorithm = (uint16_t)(take_u32(in) & 0xffff);
    take_bytes(in, &v->parameters, 0xffff);
}

static void build_password_algorithms(
    struct src *in, struct stun_wire_password_algorithms *v) {
    {
        size_t n = take_u8(in) % 4;
        struct stun_wire_password_algorithm_entry *items = arena_alloc(n * sizeof *items);
        if (items == NULL)
            n = 0;
        for (size_t i = 0; i < n; i++)
            build_password_algorithm_entry(in, &items[i]);
        struct stun_wire_password_algorithm_entry_list list = { .items = items, .count = n };
        v->algorithms = list;
    }
}

static void build_password_algorithm(struct src *in,
                                     struct stun_wire_password_algorithm *v) {
    v->algorithm = (uint16_t)(take_u32(in) & 0xffff);
    take_bytes(in, &v->parameters, 0xffff);
}

static void build_message_integrity(struct src *in,
                                    struct stun_wire_message_integrity *v) {
    take_raw(in, v->hmac, 20);
}

static void build_message_integrity_sha256(
    struct src *in, struct stun_wire_message_integrity_sha256 *v) {
    take_raw(in, v->hmac, 32);
}

/* Decode then encode must give back the input exactly. */
static void decode_header(const uint8_t *buf, size_t size) {
    struct stun_wire_header msg;
    if (stun_wire_header_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_header(&msg);
    if (stun_wire_header_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_header_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_header_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid Header from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_header(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_header msg = {};
    arena_used = 0;
    build_header(&in, &msg);
    size_t size = stun_wire_header_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_HEADER_MAX_SIZE) {
        if (stun_wire_header_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_header_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_header back;
    if (stun_wire_header_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_header_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_message(const uint8_t *buf, size_t size) {
    struct stun_wire_message msg;
    if (stun_wire_message_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_message(&msg);
    if (stun_wire_message_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_message_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_message_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid Message from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_message(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_message msg = {};
    arena_used = 0;
    build_message(&in, &msg);
    size_t size = stun_wire_message_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_MESSAGE_MAX_SIZE) {
        if (stun_wire_message_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_message_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_message back;
    if (stun_wire_message_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_message_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Address has reserved fields or padding, which decode ignores and
 * encode writes as zeros, so the first encode may differ from the
 * input there. It must still have the same length, decode again, and
 * encode to identical bytes. */
static void decode_address(const uint8_t *buf, size_t size) {
    struct stun_wire_address msg;
    if (stun_wire_address_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_address(&msg);
    if (stun_wire_address_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_address_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_address_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    struct stun_wire_address again;
    if (stun_wire_address_decode(&again, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_address_encode(&again, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid Address from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_address(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_address msg = {};
    arena_used = 0;
    build_address(&in, &msg);
    size_t size = stun_wire_address_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_ADDRESS_MAX_SIZE) {
        if (stun_wire_address_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_address_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_address back;
    if (stun_wire_address_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_address_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_fingerprint(const uint8_t *buf, size_t size) {
    struct stun_wire_fingerprint msg;
    if (stun_wire_fingerprint_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_fingerprint(&msg);
    if (stun_wire_fingerprint_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_fingerprint_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_fingerprint_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid Fingerprint from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_fingerprint(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_fingerprint msg = {};
    arena_used = 0;
    build_fingerprint(&in, &msg);
    size_t size = stun_wire_fingerprint_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_FINGERPRINT_MAX_SIZE) {
        if (stun_wire_fingerprint_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_fingerprint_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_fingerprint back;
    if (stun_wire_fingerprint_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_fingerprint_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* ErrorCode has reserved fields or padding, which decode ignores and
 * encode writes as zeros, so the first encode may differ from the
 * input there. It must still have the same length, decode again, and
 * encode to identical bytes. */
static void decode_error_code(const uint8_t *buf, size_t size) {
    struct stun_wire_error_code msg;
    if (stun_wire_error_code_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_error_code(&msg);
    if (stun_wire_error_code_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_error_code_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_error_code_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    struct stun_wire_error_code again;
    if (stun_wire_error_code_decode(&again, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_error_code_encode(&again, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid ErrorCode from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_error_code(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_error_code msg = {};
    arena_used = 0;
    build_error_code(&in, &msg);
    size_t size = stun_wire_error_code_encoded_size(&msg);
    size_t n = 0;
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_error_code_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_error_code back;
    if (stun_wire_error_code_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_error_code_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_software(const uint8_t *buf, size_t size) {
    struct stun_wire_software msg;
    if (stun_wire_software_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_software(&msg);
    if (stun_wire_software_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_software_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_software_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid Software from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_software(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_software msg = {};
    arena_used = 0;
    build_software(&in, &msg);
    size_t size = stun_wire_software_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_SOFTWARE_MAX_SIZE) {
        if (stun_wire_software_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_software_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_software back;
    if (stun_wire_software_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_software_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_username(const uint8_t *buf, size_t size) {
    struct stun_wire_username msg;
    if (stun_wire_username_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_username(&msg);
    if (stun_wire_username_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_username_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_username_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid Username from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_username(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_username msg = {};
    arena_used = 0;
    build_username(&in, &msg);
    size_t size = stun_wire_username_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_USERNAME_MAX_SIZE) {
        if (stun_wire_username_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_username_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_username back;
    if (stun_wire_username_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_username_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_realm(const uint8_t *buf, size_t size) {
    struct stun_wire_realm msg;
    if (stun_wire_realm_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_realm(&msg);
    if (stun_wire_realm_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_realm_encode(&msg, a, size, &n) != STUN_WIRE_OK || n != size)
        abort();
    if (size != 0 &&
        stun_wire_realm_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid Realm from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_realm(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_realm msg = {};
    arena_used = 0;
    build_realm(&in, &msg);
    size_t size = stun_wire_realm_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_REALM_MAX_SIZE) {
        if (stun_wire_realm_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_realm_encode(&msg, a, size, &n) != STUN_WIRE_OK || n != size)
        abort();
    struct stun_wire_realm back;
    if (stun_wire_realm_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_realm_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_nonce(const uint8_t *buf, size_t size) {
    struct stun_wire_nonce msg;
    if (stun_wire_nonce_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_nonce(&msg);
    if (stun_wire_nonce_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_nonce_encode(&msg, a, size, &n) != STUN_WIRE_OK || n != size)
        abort();
    if (size != 0 &&
        stun_wire_nonce_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid Nonce from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_nonce(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_nonce msg = {};
    arena_used = 0;
    build_nonce(&in, &msg);
    size_t size = stun_wire_nonce_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_NONCE_MAX_SIZE) {
        if (stun_wire_nonce_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_nonce_encode(&msg, a, size, &n) != STUN_WIRE_OK || n != size)
        abort();
    struct stun_wire_nonce back;
    if (stun_wire_nonce_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_nonce_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_alternate_domain(const uint8_t *buf, size_t size) {
    struct stun_wire_alternate_domain msg;
    if (stun_wire_alternate_domain_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_alternate_domain(&msg);
    if (stun_wire_alternate_domain_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_alternate_domain_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_alternate_domain_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid AlternateDomain from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_alternate_domain(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_alternate_domain msg = {};
    arena_used = 0;
    build_alternate_domain(&in, &msg);
    size_t size = stun_wire_alternate_domain_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_ALTERNATE_DOMAIN_MAX_SIZE) {
        if (stun_wire_alternate_domain_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_alternate_domain_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_alternate_domain back;
    if (stun_wire_alternate_domain_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_alternate_domain_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_unknown_attributes(const uint8_t *buf, size_t size) {
    struct stun_wire_unknown_attributes msg;
    if (stun_wire_unknown_attributes_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_unknown_attributes(&msg);
    if (stun_wire_unknown_attributes_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_unknown_attributes_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_unknown_attributes_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid UnknownAttributes from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_unknown_attributes(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_unknown_attributes msg = {};
    arena_used = 0;
    build_unknown_attributes(&in, &msg);
    size_t size = stun_wire_unknown_attributes_encoded_size(&msg);
    size_t n = 0;
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_unknown_attributes_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_unknown_attributes back;
    if (stun_wire_unknown_attributes_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_unknown_attributes_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_password_algorithms(const uint8_t *buf, size_t size) {
    struct stun_wire_password_algorithms msg;
    if (stun_wire_password_algorithms_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_password_algorithms(&msg);
    if (stun_wire_password_algorithms_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_password_algorithms_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_password_algorithms_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid PasswordAlgorithms from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_password_algorithms(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_password_algorithms msg = {};
    arena_used = 0;
    build_password_algorithms(&in, &msg);
    size_t size = stun_wire_password_algorithms_encoded_size(&msg);
    size_t n = 0;
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_password_algorithms_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_password_algorithms back;
    if (stun_wire_password_algorithms_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_password_algorithms_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* PasswordAlgorithm has reserved fields or padding, which decode ignores and
 * encode writes as zeros, so the first encode may differ from the
 * input there. It must still have the same length, decode again, and
 * encode to identical bytes. */
static void decode_password_algorithm(const uint8_t *buf, size_t size) {
    struct stun_wire_password_algorithm msg;
    if (stun_wire_password_algorithm_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_password_algorithm(&msg);
    if (stun_wire_password_algorithm_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_password_algorithm_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_password_algorithm_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    struct stun_wire_password_algorithm again;
    if (stun_wire_password_algorithm_decode(&again, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_password_algorithm_encode(&again, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid PasswordAlgorithm from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_password_algorithm(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_password_algorithm msg = {};
    arena_used = 0;
    build_password_algorithm(&in, &msg);
    size_t size = stun_wire_password_algorithm_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_PASSWORD_ALGORITHM_MAX_SIZE) {
        if (stun_wire_password_algorithm_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_password_algorithm_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_password_algorithm back;
    if (stun_wire_password_algorithm_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_password_algorithm_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_message_integrity(const uint8_t *buf, size_t size) {
    struct stun_wire_message_integrity msg;
    if (stun_wire_message_integrity_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_message_integrity(&msg);
    if (stun_wire_message_integrity_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_message_integrity_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_message_integrity_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid MessageIntegrity from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_message_integrity(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_message_integrity msg = {};
    arena_used = 0;
    build_message_integrity(&in, &msg);
    size_t size = stun_wire_message_integrity_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_MESSAGE_INTEGRITY_MAX_SIZE) {
        if (stun_wire_message_integrity_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_message_integrity_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_message_integrity back;
    if (stun_wire_message_integrity_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_message_integrity_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Decode then encode must give back the input exactly. */
static void decode_message_integrity_sha256(const uint8_t *buf, size_t size) {
    struct stun_wire_message_integrity_sha256 msg;
    if (stun_wire_message_integrity_sha256_decode(&msg, buf, size) != STUN_WIRE_OK)
        return;
    walk_message_integrity_sha256(&msg);
    if (stun_wire_message_integrity_sha256_encoded_size(&msg) != size)
        abort();
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    size_t n = 0;
    if (stun_wire_message_integrity_sha256_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    if (size != 0 &&
        stun_wire_message_integrity_sha256_encode(&msg, b, size - 1, &n) != STUN_WIRE_NOSPACE)
        abort();
    if (memcmp(a, buf, size) != 0)
        abort();
    free(a);
    free(b);
}

/* Build a valid MessageIntegritySha256 from the input, then encode it: it must take
 * exactly encoded_size bytes, decode, and encode to identical bytes. */
static void encode_message_integrity_sha256(const uint8_t *data, size_t len) {
    struct src in = { data, data + len };
    struct stun_wire_message_integrity_sha256 msg = {};
    arena_used = 0;
    build_message_integrity_sha256(&in, &msg);
    size_t size = stun_wire_message_integrity_sha256_encoded_size(&msg);
    size_t n = 0;
    if (size > STUN_WIRE_MESSAGE_INTEGRITY_SHA256_MAX_SIZE) {
        if (stun_wire_message_integrity_sha256_encode(&msg, NULL, 0, &n) != STUN_WIRE_INVALID)
            abort();
        return;
    }
    uint8_t *a = malloc(size != 0 ? size : 1);
    uint8_t *b = malloc(size != 0 ? size : 1);
    if (stun_wire_message_integrity_sha256_encode(&msg, a, size, &n) != STUN_WIRE_OK ||
        n != size)
        abort();
    struct stun_wire_message_integrity_sha256 back;
    if (stun_wire_message_integrity_sha256_decode(&back, a, size) != STUN_WIRE_OK)
        abort();
    if (stun_wire_message_integrity_sha256_encode(&back, b, size, &n) != STUN_WIRE_OK ||
        n != size || memcmp(a, b, size) != 0)
        abort();
    free(a);
    free(b);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* An exact-size heap copy, so ASan catches any overread. */
    uint8_t *buf = malloc(size != 0 ? size : 1);
    if (size != 0)
        memcpy(buf, data, size);
    decode_header(buf, size);
    encode_header(buf, size);
    decode_message(buf, size);
    encode_message(buf, size);
    decode_address(buf, size);
    encode_address(buf, size);
    decode_fingerprint(buf, size);
    encode_fingerprint(buf, size);
    decode_error_code(buf, size);
    encode_error_code(buf, size);
    decode_software(buf, size);
    encode_software(buf, size);
    decode_username(buf, size);
    encode_username(buf, size);
    decode_realm(buf, size);
    encode_realm(buf, size);
    decode_nonce(buf, size);
    encode_nonce(buf, size);
    decode_alternate_domain(buf, size);
    encode_alternate_domain(buf, size);
    decode_unknown_attributes(buf, size);
    encode_unknown_attributes(buf, size);
    decode_password_algorithms(buf, size);
    encode_password_algorithms(buf, size);
    decode_password_algorithm(buf, size);
    encode_password_algorithm(buf, size);
    decode_message_integrity(buf, size);
    encode_message_integrity(buf, size);
    decode_message_integrity_sha256(buf, size);
    encode_message_integrity_sha256(buf, size);
    free(buf);
    return 0;
}
