/* Generated from stun.pkt -- do not edit. */
#include "stun_wire_gen.h"

#include <string.h>

/* ---- wire primitives ---------------------------------------------------- */

/* Read cursor over [p, end). Every read checks bounds first. */
struct stun_wire_rd {
    const uint8_t *p;
    const uint8_t *end;
};

/* Write cursor over [p, end). */
struct stun_wire_wr {
    uint8_t *p;
    uint8_t *end;
};

static size_t stun_wire_rd_left(const struct stun_wire_rd *r) {
    return (size_t)(r->end - r->p);
}

static bool stun_wire_rd_u8(struct stun_wire_rd *r, uint8_t *v) {
    if (stun_wire_rd_left(r) < 1)
        return false;
    *v = r->p[0];
    r->p += 1;
    return true;
}

static bool stun_wire_rd_u16(struct stun_wire_rd *r, uint16_t *v) {
    if (stun_wire_rd_left(r) < 2)
        return false;
    *v = (uint16_t)((uint16_t)r->p[0] << 8 | r->p[1]);
    r->p += 2;
    return true;
}

static bool stun_wire_rd_u24(struct stun_wire_rd *r, uint32_t *v) {
    if (stun_wire_rd_left(r) < 3)
        return false;
    *v = (uint32_t)r->p[0] << 16 | (uint32_t)r->p[1] << 8 | r->p[2];
    r->p += 3;
    return true;
}

static bool stun_wire_rd_u32(struct stun_wire_rd *r, uint32_t *v) {
    if (stun_wire_rd_left(r) < 4)
        return false;
    *v = (uint32_t)r->p[0] << 24 | (uint32_t)r->p[1] << 16
       | (uint32_t)r->p[2] << 8 | r->p[3];
    r->p += 4;
    return true;
}

static bool stun_wire_rd_skip(struct stun_wire_rd *r, size_t n) {
    if (stun_wire_rd_left(r) < n)
        return false;
    r->p += n;
    return true;
}

static bool stun_wire_rd_raw(struct stun_wire_rd *r, uint8_t *dst, size_t n) {
    if (stun_wire_rd_left(r) < n)
        return false;
    memcpy(dst, r->p, n);
    r->p += n;
    return true;
}

/* Splits the next n bytes off r into sub. */
static bool stun_wire_rd_sub(struct stun_wire_rd *r, struct stun_wire_rd *sub, size_t n) {
    if (stun_wire_rd_left(r) < n)
        return false;
    sub->p = r->p;
    sub->end = r->p + n;
    r->p += n;
    return true;
}

static bool stun_wire_rd_rest(struct stun_wire_rd *r, struct stun_wire_bytes *v) {
    v->ptr = r->p;
    v->len = stun_wire_rd_left(r);
    r->p = r->end;
    return true;
}

static bool stun_wire_rd_bytes(struct stun_wire_rd *r, struct stun_wire_bytes *v, size_t n) {
    if (stun_wire_rd_left(r) < n)
        return false;
    v->ptr = r->p;
    v->len = n;
    r->p += n;
    return true;
}

static size_t stun_wire_wr_left(const struct stun_wire_wr *w) {
    return (size_t)(w->end - w->p);
}

static stun_wire_status stun_wire_wr_u8(struct stun_wire_wr *w, uint8_t v) {
    if (stun_wire_wr_left(w) < 1)
        return STUN_WIRE_NOSPACE;
    w->p[0] = v;
    w->p += 1;
    return STUN_WIRE_OK;
}

static stun_wire_status stun_wire_wr_u16(struct stun_wire_wr *w, uint16_t v) {
    if (stun_wire_wr_left(w) < 2)
        return STUN_WIRE_NOSPACE;
    w->p[0] = (uint8_t)(v >> 8);
    w->p[1] = (uint8_t)v;
    w->p += 2;
    return STUN_WIRE_OK;
}

static stun_wire_status stun_wire_wr_u24(struct stun_wire_wr *w, uint32_t v) {
    if (stun_wire_wr_left(w) < 3)
        return STUN_WIRE_NOSPACE;
    w->p[0] = (uint8_t)(v >> 16);
    w->p[1] = (uint8_t)(v >> 8);
    w->p[2] = (uint8_t)v;
    w->p += 3;
    return STUN_WIRE_OK;
}

static stun_wire_status stun_wire_wr_u32(struct stun_wire_wr *w, uint32_t v) {
    if (stun_wire_wr_left(w) < 4)
        return STUN_WIRE_NOSPACE;
    w->p[0] = (uint8_t)(v >> 24);
    w->p[1] = (uint8_t)(v >> 16);
    w->p[2] = (uint8_t)(v >> 8);
    w->p[3] = (uint8_t)v;
    w->p += 4;
    return STUN_WIRE_OK;
}

static stun_wire_status stun_wire_wr_raw(struct stun_wire_wr *w, const void *src, size_t n) {
    if (stun_wire_wr_left(w) < n)
        return STUN_WIRE_NOSPACE;
    if (n != 0)
        memcpy(w->p, src, n);
    w->p += n;
    return STUN_WIRE_OK;
}

static stun_wire_status stun_wire_wr_zero(struct stun_wire_wr *w, size_t n) {
    if (stun_wire_wr_left(w) < n)
        return STUN_WIRE_NOSPACE;
    if (n != 0)
        memset(w->p, 0, n);
    w->p += n;
    return STUN_WIRE_OK;
}

/* Zero bytes that pad n bytes to a multiple of align. */
static size_t stun_wire_pad_len(size_t n, size_t align) {
    return (align - n % align) % align;
}

#define STUN_WIRE_CHECK(cond) \
    do { \
        if (!(cond)) \
            return false; \
    } while (0)

#define STUN_WIRE_TRY(expr) \
    do { \
        stun_wire_status st_ = (expr); \
        if (st_ != STUN_WIRE_OK) \
            return st_; \
    } while (0)

/* ---- message Header ----------------------------------------------------- */

static bool stun_wire_header_read(struct stun_wire_rd *r,
                                  struct stun_wire_header *out) {
    uint8_t bits0;
    STUN_WIRE_CHECK(stun_wire_rd_u8(r, &bits0));
    STUN_WIRE_CHECK((bits0 >> 6) == 0);
    out->method_high = (uint8_t)((bits0 >> 1) & 0x1f);
    out->class_high = (uint8_t)(bits0 & 0x1);
    uint8_t bits1;
    STUN_WIRE_CHECK(stun_wire_rd_u8(r, &bits1));
    out->method_mid = (uint8_t)(bits1 >> 5);
    out->class_low = (uint8_t)((bits1 >> 4) & 0x1);
    out->method_low = (uint8_t)(bits1 & 0xf);
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &out->length));
    uint32_t bits3;
    STUN_WIRE_CHECK(stun_wire_rd_u32(r, &bits3));
    STUN_WIRE_CHECK(bits3 == 0x2112a442);
    return stun_wire_rd_raw(r, out->transaction_id, 12);
}

static stun_wire_status stun_wire_header_write(
    struct stun_wire_wr *w, const struct stun_wire_header *in) {
    if (in->method_high > 0x1f)
        return STUN_WIRE_INVALID;
    if (in->class_high > 0x1)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_wr_u8(w, (uint8_t)(((uint8_t)in->method_high << 1) |
                                               in->class_high)));
    if (in->method_mid > 0x7)
        return STUN_WIRE_INVALID;
    if (in->class_low > 0x1)
        return STUN_WIRE_INVALID;
    if (in->method_low > 0xf)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_wr_u8(w, (uint8_t)(((uint8_t)in->method_mid << 5) |
                                               ((uint8_t)in->class_low << 4) |
                                               in->method_low)));
    STUN_WIRE_TRY(stun_wire_wr_u16(w, in->length));
    STUN_WIRE_TRY(stun_wire_wr_u32(w, (uint32_t)(0x2112a442)));
    return stun_wire_wr_raw(w, in->transaction_id, 12);
}

static size_t stun_wire_header_size(const struct stun_wire_header *in) {
    (void)in;
    return 20;
}

stun_wire_status stun_wire_header_decode(struct stun_wire_header *out,
                                         const uint8_t *buf, size_t len) {
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_header_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_header_encode(const struct stun_wire_header *in,
                                         uint8_t *buf, size_t cap,
                                         size_t *written) {
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_header_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_header_encoded_size(const struct stun_wire_header *in) {
    return stun_wire_header_size(in);
}

/* ---- struct Attribute --------------------------------------------------- */

static bool stun_wire_attribute_read(struct stun_wire_rd *r,
                                     struct stun_wire_attribute *out) {
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &out->type));
    uint16_t value_len;
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &value_len));
    STUN_WIRE_CHECK(stun_wire_rd_bytes(r, &out->value, value_len));
    return stun_wire_rd_skip(r, stun_wire_pad_len(value_len, 4));
}

static stun_wire_status stun_wire_attribute_write(
    struct stun_wire_wr *w, const struct stun_wire_attribute *in) {
    STUN_WIRE_TRY(stun_wire_wr_u16(w, in->type));
    if (in->value.len > 0xffff)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_wr_u16(w, (uint16_t)(in->value.len)));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->value.ptr, in->value.len));
    return stun_wire_wr_zero(w, stun_wire_pad_len(in->value.len, 4));
}

static size_t stun_wire_attribute_size(const struct stun_wire_attribute *in) {
    return 4 + in->value.len + stun_wire_pad_len(in->value.len, 4);
}

/* ---- Attribute[..] ------------------------------------------------------ */

/* Consumes the rest of r. Fails unless it is a whole number of Attributes. */
static bool stun_wire_attribute_list_read(
    struct stun_wire_rd *r, struct stun_wire_attribute_list *out) {
    const uint8_t *start = r->p;
    struct stun_wire_attribute tmp;
    while (r->p != r->end)
        if (!stun_wire_attribute_read(r, &tmp))
            return false;
    out->raw = start;
    out->raw_len = (size_t)(r->p - start);
    out->items = NULL;
    out->count = 0;
    return true;
}

static stun_wire_status stun_wire_attribute_list_write(
    struct stun_wire_wr *w, const struct stun_wire_attribute_list *in) {
    if (in->items != NULL) {
        for (size_t i = 0; i < in->count; i++)
            STUN_WIRE_TRY(stun_wire_attribute_write(w, &in->items[i]));
        return STUN_WIRE_OK;
    }
    if (in->raw_len == 0)
        return STUN_WIRE_OK;
    /* raw may have been filled in by hand: encode never emits bytes that
     * decode would reject. */
    struct stun_wire_rd r = { in->raw, in->raw + in->raw_len };
    struct stun_wire_attribute_list check;
    if (!stun_wire_attribute_list_read(&r, &check))
        return STUN_WIRE_INVALID;
    return stun_wire_wr_raw(w, in->raw, in->raw_len);
}

static size_t stun_wire_attribute_list_size(
    const struct stun_wire_attribute_list *in) {
    if (in->items == NULL)
        return in->raw_len;
    size_t n = 0;
    for (size_t i = 0; i < in->count; i++)
        n += stun_wire_attribute_size(&in->items[i]);
    return n;
}

void stun_wire_attribute_iter_init(
    struct stun_wire_attribute_iter *it,
    const struct stun_wire_attribute_list *list) {
    it->pos = list->raw;
    it->end = list->raw_len != 0 ? list->raw + list->raw_len : list->raw;
}

bool stun_wire_attribute_iter_next(struct stun_wire_attribute_iter *it,
                                   struct stun_wire_attribute *out) {
    if (it->pos == it->end)
        return false;
    struct stun_wire_rd r = { it->pos, it->end };
    if (!stun_wire_attribute_read(&r, out))
        return false;
    it->pos = r.p;
    return true;
}

/* ---- message Message ---------------------------------------------------- */

static bool stun_wire_message_read(struct stun_wire_rd *r,
                                   struct stun_wire_message *out) {
    uint8_t bits0;
    STUN_WIRE_CHECK(stun_wire_rd_u8(r, &bits0));
    STUN_WIRE_CHECK((bits0 >> 6) == 0);
    out->method_high = (uint8_t)((bits0 >> 1) & 0x1f);
    out->class_high = (uint8_t)(bits0 & 0x1);
    uint8_t bits1;
    STUN_WIRE_CHECK(stun_wire_rd_u8(r, &bits1));
    out->method_mid = (uint8_t)(bits1 >> 5);
    out->class_low = (uint8_t)((bits1 >> 4) & 0x1);
    out->method_low = (uint8_t)(bits1 & 0xf);
    uint16_t attributes_len;
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &attributes_len));
    uint32_t bits3;
    STUN_WIRE_CHECK(stun_wire_rd_u32(r, &bits3));
    STUN_WIRE_CHECK(bits3 == 0x2112a442);
    STUN_WIRE_CHECK(stun_wire_rd_raw(r, out->transaction_id, 12));
    struct stun_wire_rd attributes_r;
    STUN_WIRE_CHECK(stun_wire_rd_sub(r, &attributes_r, attributes_len));
    return stun_wire_attribute_list_read(&attributes_r, &out->attributes);
}

static stun_wire_status stun_wire_message_write(
    struct stun_wire_wr *w, const struct stun_wire_message *in) {
    if (in->method_high > 0x1f)
        return STUN_WIRE_INVALID;
    if (in->class_high > 0x1)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_wr_u8(w, (uint8_t)(((uint8_t)in->method_high << 1) |
                                               in->class_high)));
    if (in->method_mid > 0x7)
        return STUN_WIRE_INVALID;
    if (in->class_low > 0x1)
        return STUN_WIRE_INVALID;
    if (in->method_low > 0xf)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_wr_u8(w, (uint8_t)(((uint8_t)in->method_mid << 5) |
                                               ((uint8_t)in->class_low << 4) |
                                               in->method_low)));
    size_t attributes_len = stun_wire_attribute_list_size(&in->attributes);
    if (attributes_len > 0xffff)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_wr_u16(w, (uint16_t)(attributes_len)));
    STUN_WIRE_TRY(stun_wire_wr_u32(w, (uint32_t)(0x2112a442)));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->transaction_id, 12));
    return stun_wire_attribute_list_write(w, &in->attributes);
}

static size_t stun_wire_message_size(const struct stun_wire_message *in) {
    return 20 + stun_wire_attribute_list_size(&in->attributes);
}

stun_wire_status stun_wire_message_decode(struct stun_wire_message *out,
                                          const uint8_t *buf, size_t len) {
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_message_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_message_encode(const struct stun_wire_message *in,
                                          uint8_t *buf, size_t cap,
                                          size_t *written) {
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_message_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_message_encoded_size(const struct stun_wire_message *in) {
    return stun_wire_message_size(in);
}

/* ---- struct Ipv4 -------------------------------------------------------- */

static bool stun_wire_ipv4_read(struct stun_wire_rd *r,
                                struct stun_wire_ipv4 *out) {
    return stun_wire_rd_raw(r, out->addr, 4);
}

static stun_wire_status stun_wire_ipv4_write(struct stun_wire_wr *w,
                                             const struct stun_wire_ipv4 *in) {
    return stun_wire_wr_raw(w, in->addr, 4);
}

static size_t stun_wire_ipv4_size(const struct stun_wire_ipv4 *in) {
    (void)in;
    return 4;
}

/* ---- struct Ipv6 -------------------------------------------------------- */

static bool stun_wire_ipv6_read(struct stun_wire_rd *r,
                                struct stun_wire_ipv6 *out) {
    return stun_wire_rd_raw(r, out->addr, 16);
}

static stun_wire_status stun_wire_ipv6_write(struct stun_wire_wr *w,
                                             const struct stun_wire_ipv6 *in) {
    return stun_wire_wr_raw(w, in->addr, 16);
}

static size_t stun_wire_ipv6_size(const struct stun_wire_ipv6 *in) {
    (void)in;
    return 16;
}

/* ---- message Address ---------------------------------------------------- */

static bool stun_wire_address_address_read(struct stun_wire_rd *r,
                                           struct stun_wire_address *out) {
    switch (out->family) {
    case STUN_WIRE_FAMILY_IPV4:
        return stun_wire_ipv4_read(r, &out->address.ipv4);
    case STUN_WIRE_FAMILY_IPV6:
        return stun_wire_ipv6_read(r, &out->address.ipv6);
    default:
        return false; /* unknown tag */
    }
}

static stun_wire_status stun_wire_address_address_write(
    struct stun_wire_wr *w, const struct stun_wire_address *in) {
    switch (in->family) {
    case STUN_WIRE_FAMILY_IPV4:
        return stun_wire_ipv4_write(w, &in->address.ipv4);
    case STUN_WIRE_FAMILY_IPV6:
        return stun_wire_ipv6_write(w, &in->address.ipv6);
    default:
        return STUN_WIRE_INVALID; /* unknown tag */
    }
}

static size_t stun_wire_address_address_size(
    const struct stun_wire_address *in) {
    switch (in->family) {
    case STUN_WIRE_FAMILY_IPV4:
        return stun_wire_ipv4_size(&in->address.ipv4);
    case STUN_WIRE_FAMILY_IPV6:
        return stun_wire_ipv6_size(&in->address.ipv6);
    default:
        return 0; /* unknown tag: encode fails */
    }
}

static bool stun_wire_address_read(struct stun_wire_rd *r,
                                   struct stun_wire_address *out) {
    STUN_WIRE_CHECK(stun_wire_rd_skip(r, 1));
    STUN_WIRE_CHECK(stun_wire_rd_u8(r, &out->family));
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &out->port));
    return stun_wire_address_address_read(r, out);
}

static stun_wire_status stun_wire_address_write(
    struct stun_wire_wr *w, const struct stun_wire_address *in) {
    STUN_WIRE_TRY(stun_wire_wr_zero(w, 1));
    STUN_WIRE_TRY(stun_wire_wr_u8(w, in->family));
    STUN_WIRE_TRY(stun_wire_wr_u16(w, in->port));
    return stun_wire_address_address_write(w, in);
}

static size_t stun_wire_address_size(const struct stun_wire_address *in) {
    return 4 + stun_wire_address_address_size(in);
}

stun_wire_status stun_wire_address_decode(struct stun_wire_address *out,
                                          const uint8_t *buf, size_t len) {
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_address_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_address_encode(const struct stun_wire_address *in,
                                          uint8_t *buf, size_t cap,
                                          size_t *written) {
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_address_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_address_encoded_size(const struct stun_wire_address *in) {
    return stun_wire_address_size(in);
}

/* ---- message Fingerprint ------------------------------------------------ */

static bool stun_wire_fingerprint_read(struct stun_wire_rd *r,
                                       struct stun_wire_fingerprint *out) {
    return stun_wire_rd_u32(r, &out->crc);
}

static stun_wire_status stun_wire_fingerprint_write(
    struct stun_wire_wr *w, const struct stun_wire_fingerprint *in) {
    return stun_wire_wr_u32(w, in->crc);
}

static size_t stun_wire_fingerprint_size(
    const struct stun_wire_fingerprint *in) {
    (void)in;
    return 4;
}

stun_wire_status stun_wire_fingerprint_decode(
    struct stun_wire_fingerprint *out, const uint8_t *buf, size_t len) {
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_fingerprint_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_fingerprint_encode(
    const struct stun_wire_fingerprint *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_fingerprint_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_fingerprint_encoded_size(
    const struct stun_wire_fingerprint *in) {
    return stun_wire_fingerprint_size(in);
}

/* ---- message ErrorCode -------------------------------------------------- */

static bool stun_wire_error_code_read(struct stun_wire_rd *r,
                                      struct stun_wire_error_code *out) {
    uint32_t bits0;
    STUN_WIRE_CHECK(stun_wire_rd_u24(r, &bits0));
    out->class = (uint8_t)(bits0 & 0x7);
    STUN_WIRE_CHECK(stun_wire_rd_u8(r, &out->number));
    return stun_wire_rd_rest(r, &out->reason);
}

static stun_wire_status stun_wire_error_code_write(
    struct stun_wire_wr *w, const struct stun_wire_error_code *in) {
    if (in->class > 0x7)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_wr_u24(w, (uint32_t)(in->class)));
    STUN_WIRE_TRY(stun_wire_wr_u8(w, in->number));
    return stun_wire_wr_raw(w, in->reason.ptr, in->reason.len);
}

static size_t stun_wire_error_code_size(
    const struct stun_wire_error_code *in) {
    return 4 + in->reason.len;
}

stun_wire_status stun_wire_error_code_decode(struct stun_wire_error_code *out,
                                             const uint8_t *buf, size_t len) {
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_error_code_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_error_code_encode(
    const struct stun_wire_error_code *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_error_code_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_error_code_encoded_size(
    const struct stun_wire_error_code *in) {
    return stun_wire_error_code_size(in);
}

/* ---- message Software --------------------------------------------------- */

static bool stun_wire_software_read(struct stun_wire_rd *r,
                                    struct stun_wire_software *out) {
    return stun_wire_rd_rest(r, &out->description);
}

static stun_wire_status stun_wire_software_write(
    struct stun_wire_wr *w, const struct stun_wire_software *in) {
    return stun_wire_wr_raw(w, in->description.ptr, in->description.len);
}

static size_t stun_wire_software_size(const struct stun_wire_software *in) {
    return in->description.len;
}

stun_wire_status stun_wire_software_decode(struct stun_wire_software *out,
                                           const uint8_t *buf, size_t len) {
    if (len > STUN_WIRE_SOFTWARE_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_software_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_software_encode(const struct stun_wire_software *in,
                                           uint8_t *buf, size_t cap,
                                           size_t *written) {
    if (stun_wire_software_size(in) > STUN_WIRE_SOFTWARE_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_software_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_software_encoded_size(const struct stun_wire_software *in) {
    return stun_wire_software_size(in);
}

/* ---- message Username --------------------------------------------------- */

static bool stun_wire_username_read(struct stun_wire_rd *r,
                                    struct stun_wire_username *out) {
    return stun_wire_rd_rest(r, &out->name);
}

static stun_wire_status stun_wire_username_write(
    struct stun_wire_wr *w, const struct stun_wire_username *in) {
    return stun_wire_wr_raw(w, in->name.ptr, in->name.len);
}

static size_t stun_wire_username_size(const struct stun_wire_username *in) {
    return in->name.len;
}

stun_wire_status stun_wire_username_decode(struct stun_wire_username *out,
                                           const uint8_t *buf, size_t len) {
    if (len > STUN_WIRE_USERNAME_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_username_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_username_encode(const struct stun_wire_username *in,
                                           uint8_t *buf, size_t cap,
                                           size_t *written) {
    if (stun_wire_username_size(in) > STUN_WIRE_USERNAME_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_username_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_username_encoded_size(const struct stun_wire_username *in) {
    return stun_wire_username_size(in);
}

/* ---- message Realm ------------------------------------------------------ */

static bool stun_wire_realm_read(struct stun_wire_rd *r,
                                 struct stun_wire_realm *out) {
    return stun_wire_rd_rest(r, &out->name);
}

static stun_wire_status stun_wire_realm_write(
    struct stun_wire_wr *w, const struct stun_wire_realm *in) {
    return stun_wire_wr_raw(w, in->name.ptr, in->name.len);
}

static size_t stun_wire_realm_size(const struct stun_wire_realm *in) {
    return in->name.len;
}

stun_wire_status stun_wire_realm_decode(struct stun_wire_realm *out,
                                        const uint8_t *buf, size_t len) {
    if (len > STUN_WIRE_REALM_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_realm_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_realm_encode(const struct stun_wire_realm *in,
                                        uint8_t *buf, size_t cap,
                                        size_t *written) {
    if (stun_wire_realm_size(in) > STUN_WIRE_REALM_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_realm_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_realm_encoded_size(const struct stun_wire_realm *in) {
    return stun_wire_realm_size(in);
}

/* ---- message Nonce ------------------------------------------------------ */

static bool stun_wire_nonce_read(struct stun_wire_rd *r,
                                 struct stun_wire_nonce *out) {
    return stun_wire_rd_rest(r, &out->value);
}

static stun_wire_status stun_wire_nonce_write(
    struct stun_wire_wr *w, const struct stun_wire_nonce *in) {
    return stun_wire_wr_raw(w, in->value.ptr, in->value.len);
}

static size_t stun_wire_nonce_size(const struct stun_wire_nonce *in) {
    return in->value.len;
}

stun_wire_status stun_wire_nonce_decode(struct stun_wire_nonce *out,
                                        const uint8_t *buf, size_t len) {
    if (len > STUN_WIRE_NONCE_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_nonce_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_nonce_encode(const struct stun_wire_nonce *in,
                                        uint8_t *buf, size_t cap,
                                        size_t *written) {
    if (stun_wire_nonce_size(in) > STUN_WIRE_NONCE_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_nonce_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_nonce_encoded_size(const struct stun_wire_nonce *in) {
    return stun_wire_nonce_size(in);
}

/* ---- message AlternateDomain -------------------------------------------- */

static bool stun_wire_alternate_domain_read(
    struct stun_wire_rd *r, struct stun_wire_alternate_domain *out) {
    return stun_wire_rd_rest(r, &out->name);
}

static stun_wire_status stun_wire_alternate_domain_write(
    struct stun_wire_wr *w, const struct stun_wire_alternate_domain *in) {
    return stun_wire_wr_raw(w, in->name.ptr, in->name.len);
}

static size_t stun_wire_alternate_domain_size(
    const struct stun_wire_alternate_domain *in) {
    return in->name.len;
}

stun_wire_status stun_wire_alternate_domain_decode(
    struct stun_wire_alternate_domain *out, const uint8_t *buf, size_t len) {
    if (len > STUN_WIRE_ALTERNATE_DOMAIN_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_alternate_domain_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_alternate_domain_encode(
    const struct stun_wire_alternate_domain *in, uint8_t *buf, size_t cap,
    size_t *written) {
    if (stun_wire_alternate_domain_size(in) > STUN_WIRE_ALTERNATE_DOMAIN_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_alternate_domain_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_alternate_domain_encoded_size(
    const struct stun_wire_alternate_domain *in) {
    return stun_wire_alternate_domain_size(in);
}

/* ---- message UnknownAttributes ------------------------------------------ */

static bool stun_wire_unknown_attributes_read(
    struct stun_wire_rd *r, struct stun_wire_unknown_attributes *out) {
    return stun_wire_rd_rest(r, &out->types);
}

static stun_wire_status stun_wire_unknown_attributes_write(
    struct stun_wire_wr *w, const struct stun_wire_unknown_attributes *in) {
    return stun_wire_wr_raw(w, in->types.ptr, in->types.len);
}

static size_t stun_wire_unknown_attributes_size(
    const struct stun_wire_unknown_attributes *in) {
    return in->types.len;
}

stun_wire_status stun_wire_unknown_attributes_decode(
    struct stun_wire_unknown_attributes *out, const uint8_t *buf, size_t len) {
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_unknown_attributes_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_unknown_attributes_encode(
    const struct stun_wire_unknown_attributes *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_unknown_attributes_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_unknown_attributes_encoded_size(
    const struct stun_wire_unknown_attributes *in) {
    return stun_wire_unknown_attributes_size(in);
}

/* ---- struct PasswordAlgorithmEntry -------------------------------------- */

static bool stun_wire_password_algorithm_entry_read(
    struct stun_wire_rd *r, struct stun_wire_password_algorithm_entry *out) {
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &out->algorithm));
    uint16_t parameters_len;
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &parameters_len));
    STUN_WIRE_CHECK(stun_wire_rd_bytes(r, &out->parameters, parameters_len));
    return stun_wire_rd_skip(r, stun_wire_pad_len(parameters_len, 4));
}

static stun_wire_status stun_wire_password_algorithm_entry_write(
    struct stun_wire_wr *w,
    const struct stun_wire_password_algorithm_entry *in) {
    STUN_WIRE_TRY(stun_wire_wr_u16(w, in->algorithm));
    if (in->parameters.len > 0xffff)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_wr_u16(w, (uint16_t)(in->parameters.len)));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->parameters.ptr, in->parameters.len));
    return stun_wire_wr_zero(w, stun_wire_pad_len(in->parameters.len, 4));
}

static size_t stun_wire_password_algorithm_entry_size(
    const struct stun_wire_password_algorithm_entry *in) {
    return 4 + in->parameters.len + stun_wire_pad_len(in->parameters.len, 4);
}

/* ---- PasswordAlgorithmEntry[..] ----------------------------------------- */

/* Consumes the rest of r. Fails unless it is a whole number of PasswordAlgorithmEntrys. */
static bool stun_wire_password_algorithm_entry_list_read(
    struct stun_wire_rd *r,
    struct stun_wire_password_algorithm_entry_list *out) {
    const uint8_t *start = r->p;
    struct stun_wire_password_algorithm_entry tmp;
    while (r->p != r->end)
        if (!stun_wire_password_algorithm_entry_read(r, &tmp))
            return false;
    out->raw = start;
    out->raw_len = (size_t)(r->p - start);
    out->items = NULL;
    out->count = 0;
    return true;
}

static stun_wire_status stun_wire_password_algorithm_entry_list_write(
    struct stun_wire_wr *w,
    const struct stun_wire_password_algorithm_entry_list *in) {
    if (in->items != NULL) {
        for (size_t i = 0; i < in->count; i++)
            STUN_WIRE_TRY(stun_wire_password_algorithm_entry_write(w, &in->items[i]));
        return STUN_WIRE_OK;
    }
    if (in->raw_len == 0)
        return STUN_WIRE_OK;
    /* raw may have been filled in by hand: encode never emits bytes that
     * decode would reject. */
    struct stun_wire_rd r = { in->raw, in->raw + in->raw_len };
    struct stun_wire_password_algorithm_entry_list check;
    if (!stun_wire_password_algorithm_entry_list_read(&r, &check))
        return STUN_WIRE_INVALID;
    return stun_wire_wr_raw(w, in->raw, in->raw_len);
}

static size_t stun_wire_password_algorithm_entry_list_size(
    const struct stun_wire_password_algorithm_entry_list *in) {
    if (in->items == NULL)
        return in->raw_len;
    size_t n = 0;
    for (size_t i = 0; i < in->count; i++)
        n += stun_wire_password_algorithm_entry_size(&in->items[i]);
    return n;
}

void stun_wire_password_algorithm_entry_iter_init(
    struct stun_wire_password_algorithm_entry_iter *it,
    const struct stun_wire_password_algorithm_entry_list *list) {
    it->pos = list->raw;
    it->end = list->raw_len != 0 ? list->raw + list->raw_len : list->raw;
}

bool stun_wire_password_algorithm_entry_iter_next(
    struct stun_wire_password_algorithm_entry_iter *it,
    struct stun_wire_password_algorithm_entry *out) {
    if (it->pos == it->end)
        return false;
    struct stun_wire_rd r = { it->pos, it->end };
    if (!stun_wire_password_algorithm_entry_read(&r, out))
        return false;
    it->pos = r.p;
    return true;
}

/* ---- message PasswordAlgorithms ----------------------------------------- */

static bool stun_wire_password_algorithms_read(
    struct stun_wire_rd *r, struct stun_wire_password_algorithms *out) {
    return stun_wire_password_algorithm_entry_list_read(r, &out->algorithms);
}

static stun_wire_status stun_wire_password_algorithms_write(
    struct stun_wire_wr *w, const struct stun_wire_password_algorithms *in) {
    return stun_wire_password_algorithm_entry_list_write(w, &in->algorithms);
}

static size_t stun_wire_password_algorithms_size(
    const struct stun_wire_password_algorithms *in) {
    return stun_wire_password_algorithm_entry_list_size(&in->algorithms);
}

stun_wire_status stun_wire_password_algorithms_decode(
    struct stun_wire_password_algorithms *out, const uint8_t *buf,
    size_t len) {
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_password_algorithms_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_password_algorithms_encode(
    const struct stun_wire_password_algorithms *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_password_algorithms_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_password_algorithms_encoded_size(
    const struct stun_wire_password_algorithms *in) {
    return stun_wire_password_algorithms_size(in);
}

/* ---- message PasswordAlgorithm ------------------------------------------ */

static bool stun_wire_password_algorithm_read(
    struct stun_wire_rd *r, struct stun_wire_password_algorithm *out) {
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &out->algorithm));
    uint16_t parameters_len;
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &parameters_len));
    STUN_WIRE_CHECK(stun_wire_rd_bytes(r, &out->parameters, parameters_len));
    return stun_wire_rd_skip(r, stun_wire_pad_len(parameters_len, 4));
}

static stun_wire_status stun_wire_password_algorithm_write(
    struct stun_wire_wr *w, const struct stun_wire_password_algorithm *in) {
    STUN_WIRE_TRY(stun_wire_wr_u16(w, in->algorithm));
    if (in->parameters.len > 0xffff)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_wr_u16(w, (uint16_t)(in->parameters.len)));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->parameters.ptr, in->parameters.len));
    return stun_wire_wr_zero(w, stun_wire_pad_len(in->parameters.len, 4));
}

static size_t stun_wire_password_algorithm_size(
    const struct stun_wire_password_algorithm *in) {
    return 4 + in->parameters.len + stun_wire_pad_len(in->parameters.len, 4);
}

stun_wire_status stun_wire_password_algorithm_decode(
    struct stun_wire_password_algorithm *out, const uint8_t *buf, size_t len) {
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_password_algorithm_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_password_algorithm_encode(
    const struct stun_wire_password_algorithm *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_password_algorithm_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_password_algorithm_encoded_size(
    const struct stun_wire_password_algorithm *in) {
    return stun_wire_password_algorithm_size(in);
}

/* ---- message MessageIntegrity ------------------------------------------- */

static bool stun_wire_message_integrity_read(
    struct stun_wire_rd *r, struct stun_wire_message_integrity *out) {
    return stun_wire_rd_raw(r, out->hmac, 20);
}

static stun_wire_status stun_wire_message_integrity_write(
    struct stun_wire_wr *w, const struct stun_wire_message_integrity *in) {
    return stun_wire_wr_raw(w, in->hmac, 20);
}

static size_t stun_wire_message_integrity_size(
    const struct stun_wire_message_integrity *in) {
    (void)in;
    return 20;
}

stun_wire_status stun_wire_message_integrity_decode(
    struct stun_wire_message_integrity *out, const uint8_t *buf, size_t len) {
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_message_integrity_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_message_integrity_encode(
    const struct stun_wire_message_integrity *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_message_integrity_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_message_integrity_encoded_size(
    const struct stun_wire_message_integrity *in) {
    return stun_wire_message_integrity_size(in);
}

/* ---- message MessageIntegritySha256 ------------------------------------- */

static bool stun_wire_message_integrity_sha256_read(
    struct stun_wire_rd *r, struct stun_wire_message_integrity_sha256 *out) {
    return stun_wire_rd_raw(r, out->hmac, 32);
}

static stun_wire_status stun_wire_message_integrity_sha256_write(
    struct stun_wire_wr *w,
    const struct stun_wire_message_integrity_sha256 *in) {
    return stun_wire_wr_raw(w, in->hmac, 32);
}

static size_t stun_wire_message_integrity_sha256_size(
    const struct stun_wire_message_integrity_sha256 *in) {
    (void)in;
    return 32;
}

stun_wire_status stun_wire_message_integrity_sha256_decode(
    struct stun_wire_message_integrity_sha256 *out, const uint8_t *buf,
    size_t len) {
    struct stun_wire_rd r = { buf, len != 0 ? buf + len : buf };
    /* The message must account for every byte of the input. */
    if (!stun_wire_message_integrity_sha256_read(&r, out) || r.p != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

stun_wire_status stun_wire_message_integrity_sha256_encode(
    const struct stun_wire_message_integrity_sha256 *in, uint8_t *buf,
    size_t cap, size_t *written) {
    struct stun_wire_wr w = { buf, cap != 0 ? buf + cap : buf };
    STUN_WIRE_TRY(stun_wire_message_integrity_sha256_write(&w, in));
    *written = (size_t)(w.p - buf);
    return STUN_WIRE_OK;
}

size_t stun_wire_message_integrity_sha256_encoded_size(
    const struct stun_wire_message_integrity_sha256 *in) {
    return stun_wire_message_integrity_sha256_size(in);
}
