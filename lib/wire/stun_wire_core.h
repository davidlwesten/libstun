/* Generated from stun.pkt -- do not edit.
 *
 * The layer under stun_wire_gen.c: decoding, with views as offsets into the
 * buffer rather than pointers, and the write cursor. It is not a stable API
 * and may change in any pktc release. A BPF program can include it directly:
 * built for BPF, every read and write is masked to STUN_WIRE_CAP, a power of
 * two the program may define first (default 2048). The buffer must hold
 * STUN_WIRE_CAP bytes, and longer messages are rejected, as are lists of more
 * than STUN_WIRE_LIST_MAX elements (default 32), which keeps each loop within
 * what the verifier explores.
 */
#ifndef STUN_WIRE_CORE_H
#define STUN_WIRE_CORE_H

#include "stun_wire_gen.h"

/* Identifies this header, for schemas that extend this one. */
constexpr uint64_t STUN_WIRE_SCHEMA_HASH = 0x33bfc0bc840e1339;

#ifdef __bpf__
#ifndef STUN_WIRE_CAP
#define STUN_WIRE_CAP 2048
#endif
static_assert((STUN_WIRE_CAP & (STUN_WIRE_CAP - 1)) == 0,
              "STUN_WIRE_CAP must be a power of two");
#ifndef STUN_WIRE_LIST_MAX
#define STUN_WIRE_LIST_MAX 32
#endif
#define STUN_WIRE_INLINE static inline __attribute__((always_inline))
#define STUN_WIRE_AT(off) ((off) & (STUN_WIRE_CAP - 1))
/* Whether *n is nonzero. The empty asm hides *n from the compiler, which
 * could otherwise prove the loop ends on its own and drop the count, leaving
 * the verifier a loop it cannot bound. It is libbpf's barrier_var(). */
STUN_WIRE_INLINE bool stun_wire_more(size_t *n) {
    __asm__ volatile("" : "+r"(*n));
    return *n != 0;
}

#define STUN_WIRE_REPEAT(n) \
    for (size_t stun_wire_n_ = (n) < STUN_WIRE_LIST_MAX ? (n) : STUN_WIRE_LIST_MAX; \
         stun_wire_more(&stun_wire_n_); stun_wire_n_--)
#else
#include <string.h>

#define STUN_WIRE_INLINE static inline
#define STUN_WIRE_AT(off) (off)
#define STUN_WIRE_REPEAT(n) \
    for (size_t stun_wire_n_ = (n); stun_wire_n_ != 0; stun_wire_n_--)
#endif

/* ---- wire primitives ---------------------------------------------------- */

/* Read cursor over buf[off, end). Every read checks bounds first. */
struct stun_wire_rd {
    const uint8_t *buf;
    size_t off;
    size_t end;
};

/* Write cursor over buf[off, end). Every write checks bounds first. */
struct stun_wire_wr {
    uint8_t *buf;
    size_t off;
    size_t end;
};

/* A view decoded from buf, as an offset into it and a length. */
struct stun_wire_span {
    size_t off;
    size_t len;
};

/* A field being written in place, between its _begin and _end: its contents
 * start at start, and its length, if it has one, goes at length_at. */
struct stun_wire_mark {
    size_t start;
    size_t length_at;
};

STUN_WIRE_INLINE size_t stun_wire_rd_left(const struct stun_wire_rd *r) {
    return r->end - r->off;
}

/* The byte i past the cursor; callers check bounds first. */
STUN_WIRE_INLINE uint8_t stun_wire_rd_at(const struct stun_wire_rd *r, size_t i) {
    return r->buf[STUN_WIRE_AT(r->off + i)];
}

STUN_WIRE_INLINE bool stun_wire_rd_u8(struct stun_wire_rd *r, uint8_t *v) {
    if (stun_wire_rd_left(r) < 1)
        return false;
    *v = stun_wire_rd_at(r, 0);
    r->off += 1;
    return true;
}

STUN_WIRE_INLINE bool stun_wire_rd_u16(struct stun_wire_rd *r, uint16_t *v) {
    if (stun_wire_rd_left(r) < 2)
        return false;
    *v = (uint16_t)((uint16_t)stun_wire_rd_at(r, 0) << 8 | stun_wire_rd_at(r, 1));
    r->off += 2;
    return true;
}

STUN_WIRE_INLINE bool stun_wire_rd_u24(struct stun_wire_rd *r, uint32_t *v) {
    if (stun_wire_rd_left(r) < 3)
        return false;
    *v = (uint32_t)stun_wire_rd_at(r, 0) << 16 | (uint32_t)stun_wire_rd_at(r, 1) << 8
       | stun_wire_rd_at(r, 2);
    r->off += 3;
    return true;
}

STUN_WIRE_INLINE bool stun_wire_rd_u32(struct stun_wire_rd *r, uint32_t *v) {
    if (stun_wire_rd_left(r) < 4)
        return false;
    *v = (uint32_t)stun_wire_rd_at(r, 0) << 24 | (uint32_t)stun_wire_rd_at(r, 1) << 16
       | (uint32_t)stun_wire_rd_at(r, 2) << 8 | stun_wire_rd_at(r, 3);
    r->off += 4;
    return true;
}

STUN_WIRE_INLINE bool stun_wire_rd_skip(struct stun_wire_rd *r, size_t n) {
    if (stun_wire_rd_left(r) < n)
        return false;
    r->off += n;
    return true;
}

STUN_WIRE_INLINE bool stun_wire_rd_raw(struct stun_wire_rd *r, uint8_t *dst, size_t n) {
    if (stun_wire_rd_left(r) < n)
        return false;
    for (size_t i = 0; i < n; i++)
        dst[i] = stun_wire_rd_at(r, i);
    r->off += n;
    return true;
}

/* Splits the next n bytes off r into sub. */
STUN_WIRE_INLINE bool stun_wire_rd_sub(struct stun_wire_rd *r, struct stun_wire_rd *sub,
                           size_t n) {
    if (stun_wire_rd_left(r) < n)
        return false;
    sub->buf = r->buf;
    sub->off = r->off;
    sub->end = r->off + n;
    r->off += n;
    return true;
}

STUN_WIRE_INLINE bool stun_wire_rd_rest(struct stun_wire_rd *r, struct stun_wire_span *v) {
    v->off = r->off;
    v->len = stun_wire_rd_left(r);
    r->off = r->end;
    return true;
}

STUN_WIRE_INLINE bool stun_wire_rd_bytes(struct stun_wire_rd *r, struct stun_wire_span *v,
                             size_t n) {
    if (stun_wire_rd_left(r) < n)
        return false;
    v->off = r->off;
    v->len = n;
    r->off += n;
    return true;
}

STUN_WIRE_INLINE size_t stun_wire_wr_left(const struct stun_wire_wr *w) {
    return w->end - w->off;
}

/* Where the byte i past the cursor goes; callers check bounds first. Writers
 * take the buffer and offset into locals first: a byte store could alias the
 * cursor, which would make the compiler reload it after every byte. */
STUN_WIRE_INLINE uint8_t *stun_wire_wr_at(uint8_t *buf, size_t off, size_t i) {
    return &buf[STUN_WIRE_AT(off + i)];
}

STUN_WIRE_INLINE stun_wire_status stun_wire_wr_u8(struct stun_wire_wr *w, uint8_t v) {
    if (stun_wire_wr_left(w) < 1)
        return STUN_WIRE_NOSPACE;
    *stun_wire_wr_at(w->buf, w->off, 0) = v;
    w->off += 1;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_wr_u16(struct stun_wire_wr *w, uint16_t v) {
    if (stun_wire_wr_left(w) < 2)
        return STUN_WIRE_NOSPACE;
    uint8_t *buf = w->buf;
    size_t off = w->off;
    *stun_wire_wr_at(buf, off, 0) = (uint8_t)(v >> 8);
    *stun_wire_wr_at(buf, off, 1) = (uint8_t)v;
    w->off = off + 2;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_wr_u24(struct stun_wire_wr *w, uint32_t v) {
    if (stun_wire_wr_left(w) < 3)
        return STUN_WIRE_NOSPACE;
    uint8_t *buf = w->buf;
    size_t off = w->off;
    *stun_wire_wr_at(buf, off, 0) = (uint8_t)(v >> 16);
    *stun_wire_wr_at(buf, off, 1) = (uint8_t)(v >> 8);
    *stun_wire_wr_at(buf, off, 2) = (uint8_t)v;
    w->off = off + 3;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_wr_u32(struct stun_wire_wr *w, uint32_t v) {
    if (stun_wire_wr_left(w) < 4)
        return STUN_WIRE_NOSPACE;
    uint8_t *buf = w->buf;
    size_t off = w->off;
    *stun_wire_wr_at(buf, off, 0) = (uint8_t)(v >> 24);
    *stun_wire_wr_at(buf, off, 1) = (uint8_t)(v >> 16);
    *stun_wire_wr_at(buf, off, 2) = (uint8_t)(v >> 8);
    *stun_wire_wr_at(buf, off, 3) = (uint8_t)v;
    w->off = off + 4;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_wr_raw(struct stun_wire_wr *w,
                                  const void *restrict src, size_t n) {
    if (stun_wire_wr_left(w) < n)
        return STUN_WIRE_NOSPACE;
#ifdef __bpf__
    uint8_t *buf = w->buf;
    size_t off = w->off;
    for (size_t i = 0; i < n; i++)
        *stun_wire_wr_at(buf, off, i) = ((const uint8_t *)src)[i];
#else
    if (n != 0)
        memcpy(w->buf + w->off, src, n);
#endif
    w->off += n;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_wr_zero(struct stun_wire_wr *w, size_t n) {
    if (stun_wire_wr_left(w) < n)
        return STUN_WIRE_NOSPACE;
#ifdef __bpf__
    uint8_t *buf = w->buf;
    size_t off = w->off;
    for (size_t i = 0; i < n; i++)
        *stun_wire_wr_at(buf, off, i) = 0;
#else
    if (n != 0)
        memset(w->buf + w->off, 0, n);
#endif
    w->off += n;
    return STUN_WIRE_OK;
}

/* Sets the n bytes at at to v, big-endian: fills in a length field that was
 * written as zero. */
STUN_WIRE_INLINE void stun_wire_wr_put(struct stun_wire_wr *w, size_t at, uint32_t v,
                           size_t n) {
    uint8_t *buf = w->buf;
    for (size_t i = 0; i < n; i++)
        *stun_wire_wr_at(buf, at, i) = (uint8_t)(v >> 8 * (n - 1 - i));
}

/* Zero bytes that pad n bytes to a multiple of align. */
STUN_WIRE_INLINE size_t stun_wire_pad_len(size_t n, size_t align) {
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

STUN_WIRE_INLINE bool stun_wire_header_read(struct stun_wire_rd *r,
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

/* Decode one Header; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_header_core_decode(
    struct stun_wire_header *out, const uint8_t *buf, size_t len) {
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_header_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_header_write(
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

/* ---- struct Attribute --------------------------------------------------- */

/* Attribute with offsets into the decoded buffer for views. */
struct stun_wire_attribute_core {
    uint16_t type;
    struct stun_wire_span value;
};

STUN_WIRE_INLINE bool stun_wire_attribute_read(
    struct stun_wire_rd *r, struct stun_wire_attribute_core *out) {
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &out->type));
    uint16_t value_len;
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &value_len));
    STUN_WIRE_CHECK(stun_wire_rd_bytes(r, &out->value, value_len));
    return stun_wire_rd_skip(r, stun_wire_pad_len(value_len, 4));
}

STUN_WIRE_INLINE stun_wire_status stun_wire_attribute_value_begin(
    struct stun_wire_wr *w, const struct stun_wire_attribute *in,
    struct stun_wire_mark *mark) {
    STUN_WIRE_TRY(stun_wire_wr_u16(w, in->type));
    mark->length_at = w->off;
    STUN_WIRE_TRY(stun_wire_wr_zero(w, 2));
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_attribute_value_end(
    struct stun_wire_wr *w, const struct stun_wire_attribute *in,
    struct stun_wire_mark *mark) {
    (void)in;
    size_t len = w->off - mark->start;
    if (len > 0xffff)
        return STUN_WIRE_INVALID;
    stun_wire_wr_put(w, mark->length_at, (uint32_t)len, 2);
    STUN_WIRE_TRY(stun_wire_wr_zero(w, stun_wire_pad_len(len, 4)));
    return STUN_WIRE_OK;
}

/* ---- Attribute[..] ------------------------------------------------------ */

/* Consumes the rest of r. Fails unless it is a whole number of Attributes. */
STUN_WIRE_INLINE bool stun_wire_attribute_list_read(
    struct stun_wire_rd *r, struct stun_wire_span *out) {
    size_t start = r->off;
    struct stun_wire_attribute_core tmp;
    /* Each Attribute takes at least 4 bytes, which bounds the loop. */
    STUN_WIRE_REPEAT(stun_wire_rd_left(r) / 4) {
        if (r->off == r->end)
            break;
        STUN_WIRE_CHECK(stun_wire_attribute_read(r, &tmp));
    }
    out->off = start;
    out->len = r->off - start;
    return r->off == r->end;
}

/* ---- message Message ---------------------------------------------------- */

/* Message with offsets into the decoded buffer for views. */
struct stun_wire_message_core {
    uint8_t method_high;
    uint8_t class_high;
    uint8_t method_mid;
    uint8_t class_low;
    uint8_t method_low;
    uint8_t transaction_id[12];
    struct stun_wire_span attributes;
};

STUN_WIRE_INLINE bool stun_wire_message_read(
    struct stun_wire_rd *r, struct stun_wire_message_core *out) {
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

/* Decode one Message; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_message_core_decode(
    struct stun_wire_message_core *out, const uint8_t *buf, size_t len) {
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_message_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_message_attributes_begin(
    struct stun_wire_wr *w, const struct stun_wire_message *in,
    struct stun_wire_mark *mark) {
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
    mark->length_at = w->off;
    STUN_WIRE_TRY(stun_wire_wr_zero(w, 2));
    STUN_WIRE_TRY(stun_wire_wr_u32(w, (uint32_t)(0x2112a442)));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->transaction_id, 12));
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_message_attributes_end(
    struct stun_wire_wr *w, const struct stun_wire_message *in,
    struct stun_wire_mark *mark) {
    (void)in;
    size_t len = w->off - mark->start;
    if (len > 0xffff)
        return STUN_WIRE_INVALID;
    stun_wire_wr_put(w, mark->length_at, (uint32_t)len, 2);
    return STUN_WIRE_OK;
}

/* ---- struct Ipv4 -------------------------------------------------------- */

STUN_WIRE_INLINE bool stun_wire_ipv4_read(struct stun_wire_rd *r,
                                          struct stun_wire_ipv4 *out) {
    return stun_wire_rd_raw(r, out->addr, 4);
}

STUN_WIRE_INLINE stun_wire_status stun_wire_ipv4_write(
    struct stun_wire_wr *w, const struct stun_wire_ipv4 *in) {
    return stun_wire_wr_raw(w, in->addr, 4);
}

/* ---- struct Ipv6 -------------------------------------------------------- */

STUN_WIRE_INLINE bool stun_wire_ipv6_read(struct stun_wire_rd *r,
                                          struct stun_wire_ipv6 *out) {
    return stun_wire_rd_raw(r, out->addr, 16);
}

STUN_WIRE_INLINE stun_wire_status stun_wire_ipv6_write(
    struct stun_wire_wr *w, const struct stun_wire_ipv6 *in) {
    return stun_wire_wr_raw(w, in->addr, 16);
}

/* ---- message Address ---------------------------------------------------- */

STUN_WIRE_INLINE bool stun_wire_address_address_read(
    struct stun_wire_rd *r, struct stun_wire_address *out) {
    switch (out->family) {
    case STUN_WIRE_FAMILY_IPV4:
        return stun_wire_ipv4_read(r, &out->address.ipv4);
    case STUN_WIRE_FAMILY_IPV6:
        return stun_wire_ipv6_read(r, &out->address.ipv6);
    default:
        return false; /* unknown tag */
    }
}

STUN_WIRE_INLINE bool stun_wire_address_read(struct stun_wire_rd *r,
                                             struct stun_wire_address *out) {
    STUN_WIRE_CHECK(stun_wire_rd_skip(r, 1));
    STUN_WIRE_CHECK(stun_wire_rd_u8(r, &out->family));
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &out->port));
    return stun_wire_address_address_read(r, out);
}

/* Decode one Address; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_address_core_decode(
    struct stun_wire_address *out, const uint8_t *buf, size_t len) {
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_address_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_address_address_write(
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

STUN_WIRE_INLINE stun_wire_status stun_wire_address_write(
    struct stun_wire_wr *w, const struct stun_wire_address *in) {
    STUN_WIRE_TRY(stun_wire_wr_zero(w, 1));
    STUN_WIRE_TRY(stun_wire_wr_u8(w, in->family));
    STUN_WIRE_TRY(stun_wire_wr_u16(w, in->port));
    return stun_wire_address_address_write(w, in);
}

/* ---- message Fingerprint ------------------------------------------------ */

STUN_WIRE_INLINE bool stun_wire_fingerprint_read(
    struct stun_wire_rd *r, struct stun_wire_fingerprint *out) {
    return stun_wire_rd_u32(r, &out->crc);
}

/* Decode one Fingerprint; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_fingerprint_core_decode(
    struct stun_wire_fingerprint *out, const uint8_t *buf, size_t len) {
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_fingerprint_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_fingerprint_write(
    struct stun_wire_wr *w, const struct stun_wire_fingerprint *in) {
    return stun_wire_wr_u32(w, in->crc);
}

/* ---- message ErrorCode -------------------------------------------------- */

/* ErrorCode with offsets into the decoded buffer for views. */
struct stun_wire_error_code_core {
    uint8_t class;
    uint8_t number;
    struct stun_wire_span reason;
};

STUN_WIRE_INLINE bool stun_wire_error_code_read(
    struct stun_wire_rd *r, struct stun_wire_error_code_core *out) {
    uint32_t bits0;
    STUN_WIRE_CHECK(stun_wire_rd_u24(r, &bits0));
    out->class = (uint8_t)(bits0 & 0x7);
    STUN_WIRE_CHECK(stun_wire_rd_u8(r, &out->number));
    return stun_wire_rd_rest(r, &out->reason);
}

/* Decode one ErrorCode; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_error_code_core_decode(
    struct stun_wire_error_code_core *out, const uint8_t *buf, size_t len) {
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_error_code_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_error_code_reason_begin(
    struct stun_wire_wr *w, const struct stun_wire_error_code *in,
    struct stun_wire_mark *mark) {
    if (in->class > 0x7)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_wr_u24(w, (uint32_t)(in->class)));
    STUN_WIRE_TRY(stun_wire_wr_u8(w, in->number));
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_error_code_reason_end(
    struct stun_wire_wr *w, const struct stun_wire_error_code *in,
    struct stun_wire_mark *mark) {
    (void)w;
    (void)in;
    (void)mark;
    return STUN_WIRE_OK;
}

/* ---- message Software --------------------------------------------------- */

/* Software with offsets into the decoded buffer for views. */
struct stun_wire_software_core {
    struct stun_wire_span description;
};

STUN_WIRE_INLINE bool stun_wire_software_read(
    struct stun_wire_rd *r, struct stun_wire_software_core *out) {
    return stun_wire_rd_rest(r, &out->description);
}

/* Decode one Software; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_software_core_decode(
    struct stun_wire_software_core *out, const uint8_t *buf, size_t len) {
    if (len > STUN_WIRE_SOFTWARE_MAX_SIZE)
        return STUN_WIRE_INVALID;
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_software_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_software_description_begin(
    struct stun_wire_wr *w, const struct stun_wire_software *in,
    struct stun_wire_mark *mark) {
    (void)in;
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_software_description_end(
    struct stun_wire_wr *w, const struct stun_wire_software *in,
    struct stun_wire_mark *mark) {
    (void)w;
    (void)in;
    (void)mark;
    return STUN_WIRE_OK;
}

/* ---- message Username --------------------------------------------------- */

/* Username with offsets into the decoded buffer for views. */
struct stun_wire_username_core {
    struct stun_wire_span name;
};

STUN_WIRE_INLINE bool stun_wire_username_read(
    struct stun_wire_rd *r, struct stun_wire_username_core *out) {
    return stun_wire_rd_rest(r, &out->name);
}

/* Decode one Username; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_username_core_decode(
    struct stun_wire_username_core *out, const uint8_t *buf, size_t len) {
    if (len > STUN_WIRE_USERNAME_MAX_SIZE)
        return STUN_WIRE_INVALID;
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_username_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_username_name_begin(
    struct stun_wire_wr *w, const struct stun_wire_username *in,
    struct stun_wire_mark *mark) {
    (void)in;
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_username_name_end(
    struct stun_wire_wr *w, const struct stun_wire_username *in,
    struct stun_wire_mark *mark) {
    (void)w;
    (void)in;
    (void)mark;
    return STUN_WIRE_OK;
}

/* ---- message Realm ------------------------------------------------------ */

/* Realm with offsets into the decoded buffer for views. */
struct stun_wire_realm_core {
    struct stun_wire_span name;
};

STUN_WIRE_INLINE bool stun_wire_realm_read(struct stun_wire_rd *r,
                                           struct stun_wire_realm_core *out) {
    return stun_wire_rd_rest(r, &out->name);
}

/* Decode one Realm; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_realm_core_decode(
    struct stun_wire_realm_core *out, const uint8_t *buf, size_t len) {
    if (len > STUN_WIRE_REALM_MAX_SIZE)
        return STUN_WIRE_INVALID;
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_realm_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_realm_name_begin(
    struct stun_wire_wr *w, const struct stun_wire_realm *in,
    struct stun_wire_mark *mark) {
    (void)in;
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_realm_name_end(
    struct stun_wire_wr *w, const struct stun_wire_realm *in,
    struct stun_wire_mark *mark) {
    (void)w;
    (void)in;
    (void)mark;
    return STUN_WIRE_OK;
}

/* ---- message Nonce ------------------------------------------------------ */

/* Nonce with offsets into the decoded buffer for views. */
struct stun_wire_nonce_core {
    struct stun_wire_span value;
};

STUN_WIRE_INLINE bool stun_wire_nonce_read(struct stun_wire_rd *r,
                                           struct stun_wire_nonce_core *out) {
    return stun_wire_rd_rest(r, &out->value);
}

/* Decode one Nonce; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_nonce_core_decode(
    struct stun_wire_nonce_core *out, const uint8_t *buf, size_t len) {
    if (len > STUN_WIRE_NONCE_MAX_SIZE)
        return STUN_WIRE_INVALID;
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_nonce_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_nonce_value_begin(
    struct stun_wire_wr *w, const struct stun_wire_nonce *in,
    struct stun_wire_mark *mark) {
    (void)in;
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_nonce_value_end(
    struct stun_wire_wr *w, const struct stun_wire_nonce *in,
    struct stun_wire_mark *mark) {
    (void)w;
    (void)in;
    (void)mark;
    return STUN_WIRE_OK;
}

/* ---- message AlternateDomain -------------------------------------------- */

/* AlternateDomain with offsets into the decoded buffer for views. */
struct stun_wire_alternate_domain_core {
    struct stun_wire_span name;
};

STUN_WIRE_INLINE bool stun_wire_alternate_domain_read(
    struct stun_wire_rd *r, struct stun_wire_alternate_domain_core *out) {
    return stun_wire_rd_rest(r, &out->name);
}

/* Decode one AlternateDomain; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_alternate_domain_core_decode(
    struct stun_wire_alternate_domain_core *out, const uint8_t *buf,
    size_t len) {
    if (len > STUN_WIRE_ALTERNATE_DOMAIN_MAX_SIZE)
        return STUN_WIRE_INVALID;
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_alternate_domain_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_alternate_domain_name_begin(
    struct stun_wire_wr *w, const struct stun_wire_alternate_domain *in,
    struct stun_wire_mark *mark) {
    (void)in;
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_alternate_domain_name_end(
    struct stun_wire_wr *w, const struct stun_wire_alternate_domain *in,
    struct stun_wire_mark *mark) {
    (void)w;
    (void)in;
    (void)mark;
    return STUN_WIRE_OK;
}

/* ---- message UnknownAttributes ------------------------------------------ */

/* UnknownAttributes with offsets into the decoded buffer for views. */
struct stun_wire_unknown_attributes_core {
    struct stun_wire_span types;
};

STUN_WIRE_INLINE bool stun_wire_unknown_attributes_read(
    struct stun_wire_rd *r, struct stun_wire_unknown_attributes_core *out) {
    return stun_wire_rd_rest(r, &out->types);
}

/* Decode one UnknownAttributes; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_unknown_attributes_core_decode(
    struct stun_wire_unknown_attributes_core *out, const uint8_t *buf,
    size_t len) {
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_unknown_attributes_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_unknown_attributes_types_begin(
    struct stun_wire_wr *w, const struct stun_wire_unknown_attributes *in,
    struct stun_wire_mark *mark) {
    (void)in;
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_unknown_attributes_types_end(
    struct stun_wire_wr *w, const struct stun_wire_unknown_attributes *in,
    struct stun_wire_mark *mark) {
    (void)w;
    (void)in;
    (void)mark;
    return STUN_WIRE_OK;
}

/* ---- struct PasswordAlgorithmEntry -------------------------------------- */

/* PasswordAlgorithmEntry with offsets into the decoded buffer for views. */
struct stun_wire_password_algorithm_entry_core {
    uint16_t algorithm;
    struct stun_wire_span parameters;
};

STUN_WIRE_INLINE bool stun_wire_password_algorithm_entry_read(
    struct stun_wire_rd *r,
    struct stun_wire_password_algorithm_entry_core *out) {
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &out->algorithm));
    uint16_t parameters_len;
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &parameters_len));
    STUN_WIRE_CHECK(stun_wire_rd_bytes(r, &out->parameters, parameters_len));
    return stun_wire_rd_skip(r, stun_wire_pad_len(parameters_len, 4));
}

STUN_WIRE_INLINE stun_wire_status stun_wire_password_algorithm_entry_parameters_begin(
    struct stun_wire_wr *w,
    const struct stun_wire_password_algorithm_entry *in,
    struct stun_wire_mark *mark) {
    STUN_WIRE_TRY(stun_wire_wr_u16(w, in->algorithm));
    mark->length_at = w->off;
    STUN_WIRE_TRY(stun_wire_wr_zero(w, 2));
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_password_algorithm_entry_parameters_end(
    struct stun_wire_wr *w,
    const struct stun_wire_password_algorithm_entry *in,
    struct stun_wire_mark *mark) {
    (void)in;
    size_t len = w->off - mark->start;
    if (len > 0xffff)
        return STUN_WIRE_INVALID;
    stun_wire_wr_put(w, mark->length_at, (uint32_t)len, 2);
    STUN_WIRE_TRY(stun_wire_wr_zero(w, stun_wire_pad_len(len, 4)));
    return STUN_WIRE_OK;
}

/* ---- PasswordAlgorithmEntry[..] ----------------------------------------- */

/* Consumes the rest of r. Fails unless it is a whole number of PasswordAlgorithmEntrys. */
STUN_WIRE_INLINE bool stun_wire_password_algorithm_entry_list_read(
    struct stun_wire_rd *r, struct stun_wire_span *out) {
    size_t start = r->off;
    struct stun_wire_password_algorithm_entry_core tmp;
    /* Each PasswordAlgorithmEntry takes at least 4 bytes, which bounds the loop. */
    STUN_WIRE_REPEAT(stun_wire_rd_left(r) / 4) {
        if (r->off == r->end)
            break;
        STUN_WIRE_CHECK(stun_wire_password_algorithm_entry_read(r, &tmp));
    }
    out->off = start;
    out->len = r->off - start;
    return r->off == r->end;
}

/* ---- message PasswordAlgorithms ----------------------------------------- */

/* PasswordAlgorithms with offsets into the decoded buffer for views. */
struct stun_wire_password_algorithms_core {
    struct stun_wire_span algorithms;
};

STUN_WIRE_INLINE bool stun_wire_password_algorithms_read(
    struct stun_wire_rd *r, struct stun_wire_password_algorithms_core *out) {
    return stun_wire_password_algorithm_entry_list_read(r, &out->algorithms);
}

/* Decode one PasswordAlgorithms; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_password_algorithms_core_decode(
    struct stun_wire_password_algorithms_core *out, const uint8_t *buf,
    size_t len) {
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_password_algorithms_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_password_algorithms_algorithms_begin(
    struct stun_wire_wr *w, const struct stun_wire_password_algorithms *in,
    struct stun_wire_mark *mark) {
    (void)in;
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_password_algorithms_algorithms_end(
    struct stun_wire_wr *w, const struct stun_wire_password_algorithms *in,
    struct stun_wire_mark *mark) {
    (void)w;
    (void)in;
    (void)mark;
    return STUN_WIRE_OK;
}

/* ---- message PasswordAlgorithm ------------------------------------------ */

/* PasswordAlgorithm with offsets into the decoded buffer for views. */
struct stun_wire_password_algorithm_core {
    uint16_t algorithm;
    struct stun_wire_span parameters;
};

STUN_WIRE_INLINE bool stun_wire_password_algorithm_read(
    struct stun_wire_rd *r, struct stun_wire_password_algorithm_core *out) {
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &out->algorithm));
    uint16_t parameters_len;
    STUN_WIRE_CHECK(stun_wire_rd_u16(r, &parameters_len));
    STUN_WIRE_CHECK(stun_wire_rd_bytes(r, &out->parameters, parameters_len));
    return stun_wire_rd_skip(r, stun_wire_pad_len(parameters_len, 4));
}

/* Decode one PasswordAlgorithm; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_password_algorithm_core_decode(
    struct stun_wire_password_algorithm_core *out, const uint8_t *buf,
    size_t len) {
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_password_algorithm_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_password_algorithm_parameters_begin(
    struct stun_wire_wr *w, const struct stun_wire_password_algorithm *in,
    struct stun_wire_mark *mark) {
    STUN_WIRE_TRY(stun_wire_wr_u16(w, in->algorithm));
    mark->length_at = w->off;
    STUN_WIRE_TRY(stun_wire_wr_zero(w, 2));
    mark->start = w->off;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_password_algorithm_parameters_end(
    struct stun_wire_wr *w, const struct stun_wire_password_algorithm *in,
    struct stun_wire_mark *mark) {
    (void)in;
    size_t len = w->off - mark->start;
    if (len > 0xffff)
        return STUN_WIRE_INVALID;
    stun_wire_wr_put(w, mark->length_at, (uint32_t)len, 2);
    STUN_WIRE_TRY(stun_wire_wr_zero(w, stun_wire_pad_len(len, 4)));
    return STUN_WIRE_OK;
}

/* ---- message MessageIntegrity ------------------------------------------- */

STUN_WIRE_INLINE bool stun_wire_message_integrity_read(
    struct stun_wire_rd *r, struct stun_wire_message_integrity *out) {
    return stun_wire_rd_raw(r, out->hmac, 20);
}

/* Decode one MessageIntegrity; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_message_integrity_core_decode(
    struct stun_wire_message_integrity *out, const uint8_t *buf, size_t len) {
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_message_integrity_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_message_integrity_write(
    struct stun_wire_wr *w, const struct stun_wire_message_integrity *in) {
    return stun_wire_wr_raw(w, in->hmac, 20);
}

/* ---- message MessageIntegritySha256 ------------------------------------- */

STUN_WIRE_INLINE bool stun_wire_message_integrity_sha256_read(
    struct stun_wire_rd *r, struct stun_wire_message_integrity_sha256 *out) {
    return stun_wire_rd_raw(r, out->hmac, 32);
}

/* Decode one MessageIntegritySha256; views in *out are offsets into buf. */
STUN_WIRE_INLINE stun_wire_status stun_wire_message_integrity_sha256_core_decode(
    struct stun_wire_message_integrity_sha256 *out, const uint8_t *buf,
    size_t len) {
#ifdef __bpf__
    if (len > STUN_WIRE_CAP)
        return STUN_WIRE_INVALID;
#endif
    struct stun_wire_rd r = { buf, 0, len };
    /* The message must account for every byte of the input. */
    if (!stun_wire_message_integrity_sha256_read(&r, out) || r.off != r.end)
        return STUN_WIRE_INVALID;
    return STUN_WIRE_OK;
}

STUN_WIRE_INLINE stun_wire_status stun_wire_message_integrity_sha256_write(
    struct stun_wire_wr *w,
    const struct stun_wire_message_integrity_sha256 *in) {
    return stun_wire_wr_raw(w, in->hmac, 32);
}

#endif
