/* Generated from stun.pkt -- do not edit. */
#include "stun_wire_core.h"

/* ---- wire primitives ---------------------------------------------------- */

/* base + off, without adding to a null base. */
static const uint8_t *stun_wire_ptr(const uint8_t *base, size_t off) {
    return off != 0 ? base + off : base;
}

/* ---- message Header ----------------------------------------------------- */

static size_t stun_wire_header_size(const struct stun_wire_header *in) {
    (void)in;
    return 20;
}

stun_wire_status stun_wire_header_decode(struct stun_wire_header *out,
                                         const uint8_t *buf, size_t len) {
    return stun_wire_header_core_decode(out, buf, len);
}

stun_wire_status stun_wire_header_encode(const struct stun_wire_header *in,
                                         uint8_t *buf, size_t cap,
                                         size_t *written) {
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_header_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_header_encoded_size(const struct stun_wire_header *in) {
    return stun_wire_header_size(in);
}

/* ---- struct Attribute --------------------------------------------------- */

static void stun_wire_attribute_view(const uint8_t *base,
                                     const struct stun_wire_attribute_core *in,
                                     struct stun_wire_attribute *out) {
    out->type = in->type;
    out->value.ptr = stun_wire_ptr(base, in->value.off);
    out->value.len = in->value.len;
}

static stun_wire_status stun_wire_attribute_write(
    struct stun_wire_wr *w, const struct stun_wire_attribute *in) {
    struct stun_wire_mark mark;
    if (in->value.len > 0xffff)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_attribute_value_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->value.ptr, in->value.len));
    STUN_WIRE_TRY(stun_wire_attribute_value_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_attribute_size(const struct stun_wire_attribute *in) {
    return 4 + in->value.len + stun_wire_pad_len(in->value.len, 4);
}

/* ---- Attribute[..] ------------------------------------------------------ */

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
    struct stun_wire_rd r = { in->raw, 0, in->raw_len };
    struct stun_wire_span check;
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
    struct stun_wire_rd r = { it->pos, 0, (size_t)(it->end - it->pos) };
    struct stun_wire_attribute_core core;
    if (!stun_wire_attribute_read(&r, &core))
        return false;
    stun_wire_attribute_view(it->pos, &core, out);
    it->pos += r.off;
    return true;
}

/* ---- message Message ---------------------------------------------------- */

static void stun_wire_message_view(const uint8_t *base,
                                   const struct stun_wire_message_core *in,
                                   struct stun_wire_message *out) {
    out->method_high = in->method_high;
    out->class_high = in->class_high;
    out->method_mid = in->method_mid;
    out->class_low = in->class_low;
    out->method_low = in->method_low;
    for (size_t i = 0; i < 12; i++)
        out->transaction_id[i] = in->transaction_id[i];
    out->attributes.raw = stun_wire_ptr(base, in->attributes.off);
    out->attributes.raw_len = in->attributes.len;
    out->attributes.items = NULL;
    out->attributes.count = 0;
}

static stun_wire_status stun_wire_message_write(
    struct stun_wire_wr *w, const struct stun_wire_message *in) {
    struct stun_wire_mark mark;
    if (stun_wire_attribute_list_size(&in->attributes) > 0xffff)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_message_attributes_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_attribute_list_write(w, &in->attributes));
    STUN_WIRE_TRY(stun_wire_message_attributes_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_message_size(const struct stun_wire_message *in) {
    return 20 + stun_wire_attribute_list_size(&in->attributes);
}

stun_wire_status stun_wire_message_decode(struct stun_wire_message *out,
                                          const uint8_t *buf, size_t len) {
    struct stun_wire_message_core core;
    stun_wire_status st = stun_wire_message_core_decode(&core, buf, len);
    if (st == STUN_WIRE_OK)
        stun_wire_message_view(buf, &core, out);
    return st;
}

stun_wire_status stun_wire_message_encode(const struct stun_wire_message *in,
                                          uint8_t *buf, size_t cap,
                                          size_t *written) {
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_message_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_message_encoded_size(const struct stun_wire_message *in) {
    return stun_wire_message_size(in);
}

/* ---- struct Ipv4 -------------------------------------------------------- */

static size_t stun_wire_ipv4_size(const struct stun_wire_ipv4 *in) {
    (void)in;
    return 4;
}

/* ---- struct Ipv6 -------------------------------------------------------- */

static size_t stun_wire_ipv6_size(const struct stun_wire_ipv6 *in) {
    (void)in;
    return 16;
}

/* ---- message Address ---------------------------------------------------- */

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

static size_t stun_wire_address_size(const struct stun_wire_address *in) {
    return 4 + stun_wire_address_address_size(in);
}

stun_wire_status stun_wire_address_decode(struct stun_wire_address *out,
                                          const uint8_t *buf, size_t len) {
    return stun_wire_address_core_decode(out, buf, len);
}

stun_wire_status stun_wire_address_encode(const struct stun_wire_address *in,
                                          uint8_t *buf, size_t cap,
                                          size_t *written) {
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_address_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_address_encoded_size(const struct stun_wire_address *in) {
    return stun_wire_address_size(in);
}

/* ---- message Fingerprint ------------------------------------------------ */

static size_t stun_wire_fingerprint_size(
    const struct stun_wire_fingerprint *in) {
    (void)in;
    return 4;
}

stun_wire_status stun_wire_fingerprint_decode(
    struct stun_wire_fingerprint *out, const uint8_t *buf, size_t len) {
    return stun_wire_fingerprint_core_decode(out, buf, len);
}

stun_wire_status stun_wire_fingerprint_encode(
    const struct stun_wire_fingerprint *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_fingerprint_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_fingerprint_encoded_size(
    const struct stun_wire_fingerprint *in) {
    return stun_wire_fingerprint_size(in);
}

/* ---- message ErrorCode -------------------------------------------------- */

static void stun_wire_error_code_view(
    const uint8_t *base, const struct stun_wire_error_code_core *in,
    struct stun_wire_error_code *out) {
    out->class = in->class;
    out->number = in->number;
    out->reason.ptr = stun_wire_ptr(base, in->reason.off);
    out->reason.len = in->reason.len;
}

static stun_wire_status stun_wire_error_code_write(
    struct stun_wire_wr *w, const struct stun_wire_error_code *in) {
    struct stun_wire_mark mark;
    STUN_WIRE_TRY(stun_wire_error_code_reason_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->reason.ptr, in->reason.len));
    STUN_WIRE_TRY(stun_wire_error_code_reason_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_error_code_size(
    const struct stun_wire_error_code *in) {
    return 4 + in->reason.len;
}

stun_wire_status stun_wire_error_code_decode(struct stun_wire_error_code *out,
                                             const uint8_t *buf, size_t len) {
    struct stun_wire_error_code_core core;
    stun_wire_status st = stun_wire_error_code_core_decode(&core, buf, len);
    if (st == STUN_WIRE_OK)
        stun_wire_error_code_view(buf, &core, out);
    return st;
}

stun_wire_status stun_wire_error_code_encode(
    const struct stun_wire_error_code *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_error_code_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_error_code_encoded_size(
    const struct stun_wire_error_code *in) {
    return stun_wire_error_code_size(in);
}

/* ---- message Software --------------------------------------------------- */

static void stun_wire_software_view(const uint8_t *base,
                                    const struct stun_wire_software_core *in,
                                    struct stun_wire_software *out) {
    out->description.ptr = stun_wire_ptr(base, in->description.off);
    out->description.len = in->description.len;
}

static stun_wire_status stun_wire_software_write(
    struct stun_wire_wr *w, const struct stun_wire_software *in) {
    struct stun_wire_mark mark;
    STUN_WIRE_TRY(stun_wire_software_description_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->description.ptr, in->description.len));
    STUN_WIRE_TRY(stun_wire_software_description_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_software_size(const struct stun_wire_software *in) {
    return in->description.len;
}

stun_wire_status stun_wire_software_decode(struct stun_wire_software *out,
                                           const uint8_t *buf, size_t len) {
    struct stun_wire_software_core core;
    stun_wire_status st = stun_wire_software_core_decode(&core, buf, len);
    if (st == STUN_WIRE_OK)
        stun_wire_software_view(buf, &core, out);
    return st;
}

stun_wire_status stun_wire_software_encode(const struct stun_wire_software *in,
                                           uint8_t *buf, size_t cap,
                                           size_t *written) {
    if (stun_wire_software_size(in) > STUN_WIRE_SOFTWARE_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_software_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_software_encoded_size(const struct stun_wire_software *in) {
    return stun_wire_software_size(in);
}

/* ---- message Username --------------------------------------------------- */

static void stun_wire_username_view(const uint8_t *base,
                                    const struct stun_wire_username_core *in,
                                    struct stun_wire_username *out) {
    out->name.ptr = stun_wire_ptr(base, in->name.off);
    out->name.len = in->name.len;
}

static stun_wire_status stun_wire_username_write(
    struct stun_wire_wr *w, const struct stun_wire_username *in) {
    struct stun_wire_mark mark;
    STUN_WIRE_TRY(stun_wire_username_name_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->name.ptr, in->name.len));
    STUN_WIRE_TRY(stun_wire_username_name_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_username_size(const struct stun_wire_username *in) {
    return in->name.len;
}

stun_wire_status stun_wire_username_decode(struct stun_wire_username *out,
                                           const uint8_t *buf, size_t len) {
    struct stun_wire_username_core core;
    stun_wire_status st = stun_wire_username_core_decode(&core, buf, len);
    if (st == STUN_WIRE_OK)
        stun_wire_username_view(buf, &core, out);
    return st;
}

stun_wire_status stun_wire_username_encode(const struct stun_wire_username *in,
                                           uint8_t *buf, size_t cap,
                                           size_t *written) {
    if (stun_wire_username_size(in) > STUN_WIRE_USERNAME_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_username_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_username_encoded_size(const struct stun_wire_username *in) {
    return stun_wire_username_size(in);
}

/* ---- message Realm ------------------------------------------------------ */

static void stun_wire_realm_view(const uint8_t *base,
                                 const struct stun_wire_realm_core *in,
                                 struct stun_wire_realm *out) {
    out->name.ptr = stun_wire_ptr(base, in->name.off);
    out->name.len = in->name.len;
}

static stun_wire_status stun_wire_realm_write(
    struct stun_wire_wr *w, const struct stun_wire_realm *in) {
    struct stun_wire_mark mark;
    STUN_WIRE_TRY(stun_wire_realm_name_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->name.ptr, in->name.len));
    STUN_WIRE_TRY(stun_wire_realm_name_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_realm_size(const struct stun_wire_realm *in) {
    return in->name.len;
}

stun_wire_status stun_wire_realm_decode(struct stun_wire_realm *out,
                                        const uint8_t *buf, size_t len) {
    struct stun_wire_realm_core core;
    stun_wire_status st = stun_wire_realm_core_decode(&core, buf, len);
    if (st == STUN_WIRE_OK)
        stun_wire_realm_view(buf, &core, out);
    return st;
}

stun_wire_status stun_wire_realm_encode(const struct stun_wire_realm *in,
                                        uint8_t *buf, size_t cap,
                                        size_t *written) {
    if (stun_wire_realm_size(in) > STUN_WIRE_REALM_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_realm_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_realm_encoded_size(const struct stun_wire_realm *in) {
    return stun_wire_realm_size(in);
}

/* ---- message Nonce ------------------------------------------------------ */

static void stun_wire_nonce_view(const uint8_t *base,
                                 const struct stun_wire_nonce_core *in,
                                 struct stun_wire_nonce *out) {
    out->value.ptr = stun_wire_ptr(base, in->value.off);
    out->value.len = in->value.len;
}

static stun_wire_status stun_wire_nonce_write(
    struct stun_wire_wr *w, const struct stun_wire_nonce *in) {
    struct stun_wire_mark mark;
    STUN_WIRE_TRY(stun_wire_nonce_value_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->value.ptr, in->value.len));
    STUN_WIRE_TRY(stun_wire_nonce_value_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_nonce_size(const struct stun_wire_nonce *in) {
    return in->value.len;
}

stun_wire_status stun_wire_nonce_decode(struct stun_wire_nonce *out,
                                        const uint8_t *buf, size_t len) {
    struct stun_wire_nonce_core core;
    stun_wire_status st = stun_wire_nonce_core_decode(&core, buf, len);
    if (st == STUN_WIRE_OK)
        stun_wire_nonce_view(buf, &core, out);
    return st;
}

stun_wire_status stun_wire_nonce_encode(const struct stun_wire_nonce *in,
                                        uint8_t *buf, size_t cap,
                                        size_t *written) {
    if (stun_wire_nonce_size(in) > STUN_WIRE_NONCE_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_nonce_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_nonce_encoded_size(const struct stun_wire_nonce *in) {
    return stun_wire_nonce_size(in);
}

/* ---- message AlternateDomain -------------------------------------------- */

static void stun_wire_alternate_domain_view(
    const uint8_t *base, const struct stun_wire_alternate_domain_core *in,
    struct stun_wire_alternate_domain *out) {
    out->name.ptr = stun_wire_ptr(base, in->name.off);
    out->name.len = in->name.len;
}

static stun_wire_status stun_wire_alternate_domain_write(
    struct stun_wire_wr *w, const struct stun_wire_alternate_domain *in) {
    struct stun_wire_mark mark;
    STUN_WIRE_TRY(stun_wire_alternate_domain_name_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->name.ptr, in->name.len));
    STUN_WIRE_TRY(stun_wire_alternate_domain_name_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_alternate_domain_size(
    const struct stun_wire_alternate_domain *in) {
    return in->name.len;
}

stun_wire_status stun_wire_alternate_domain_decode(
    struct stun_wire_alternate_domain *out, const uint8_t *buf, size_t len) {
    struct stun_wire_alternate_domain_core core;
    stun_wire_status st = stun_wire_alternate_domain_core_decode(&core, buf, len);
    if (st == STUN_WIRE_OK)
        stun_wire_alternate_domain_view(buf, &core, out);
    return st;
}

stun_wire_status stun_wire_alternate_domain_encode(
    const struct stun_wire_alternate_domain *in, uint8_t *buf, size_t cap,
    size_t *written) {
    if (stun_wire_alternate_domain_size(in) > STUN_WIRE_ALTERNATE_DOMAIN_MAX_SIZE)
        return STUN_WIRE_INVALID;
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_alternate_domain_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_alternate_domain_encoded_size(
    const struct stun_wire_alternate_domain *in) {
    return stun_wire_alternate_domain_size(in);
}

/* ---- message UnknownAttributes ------------------------------------------ */

static void stun_wire_unknown_attributes_view(
    const uint8_t *base, const struct stun_wire_unknown_attributes_core *in,
    struct stun_wire_unknown_attributes *out) {
    out->types.ptr = stun_wire_ptr(base, in->types.off);
    out->types.len = in->types.len;
}

static stun_wire_status stun_wire_unknown_attributes_write(
    struct stun_wire_wr *w, const struct stun_wire_unknown_attributes *in) {
    struct stun_wire_mark mark;
    STUN_WIRE_TRY(stun_wire_unknown_attributes_types_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->types.ptr, in->types.len));
    STUN_WIRE_TRY(stun_wire_unknown_attributes_types_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_unknown_attributes_size(
    const struct stun_wire_unknown_attributes *in) {
    return in->types.len;
}

stun_wire_status stun_wire_unknown_attributes_decode(
    struct stun_wire_unknown_attributes *out, const uint8_t *buf, size_t len) {
    struct stun_wire_unknown_attributes_core core;
    stun_wire_status st = stun_wire_unknown_attributes_core_decode(&core, buf, len);
    if (st == STUN_WIRE_OK)
        stun_wire_unknown_attributes_view(buf, &core, out);
    return st;
}

stun_wire_status stun_wire_unknown_attributes_encode(
    const struct stun_wire_unknown_attributes *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_unknown_attributes_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_unknown_attributes_encoded_size(
    const struct stun_wire_unknown_attributes *in) {
    return stun_wire_unknown_attributes_size(in);
}

/* ---- struct PasswordAlgorithmEntry -------------------------------------- */

static void stun_wire_password_algorithm_entry_view(
    const uint8_t *base,
    const struct stun_wire_password_algorithm_entry_core *in,
    struct stun_wire_password_algorithm_entry *out) {
    out->algorithm = in->algorithm;
    out->parameters.ptr = stun_wire_ptr(base, in->parameters.off);
    out->parameters.len = in->parameters.len;
}

static stun_wire_status stun_wire_password_algorithm_entry_write(
    struct stun_wire_wr *w,
    const struct stun_wire_password_algorithm_entry *in) {
    struct stun_wire_mark mark;
    if (in->parameters.len > 0xffff)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_password_algorithm_entry_parameters_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->parameters.ptr, in->parameters.len));
    STUN_WIRE_TRY(stun_wire_password_algorithm_entry_parameters_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_password_algorithm_entry_size(
    const struct stun_wire_password_algorithm_entry *in) {
    return 4 + in->parameters.len + stun_wire_pad_len(in->parameters.len, 4);
}

/* ---- PasswordAlgorithmEntry[..] ----------------------------------------- */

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
    struct stun_wire_rd r = { in->raw, 0, in->raw_len };
    struct stun_wire_span check;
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
    struct stun_wire_rd r = { it->pos, 0, (size_t)(it->end - it->pos) };
    struct stun_wire_password_algorithm_entry_core core;
    if (!stun_wire_password_algorithm_entry_read(&r, &core))
        return false;
    stun_wire_password_algorithm_entry_view(it->pos, &core, out);
    it->pos += r.off;
    return true;
}

/* ---- message PasswordAlgorithms ----------------------------------------- */

static void stun_wire_password_algorithms_view(
    const uint8_t *base, const struct stun_wire_password_algorithms_core *in,
    struct stun_wire_password_algorithms *out) {
    out->algorithms.raw = stun_wire_ptr(base, in->algorithms.off);
    out->algorithms.raw_len = in->algorithms.len;
    out->algorithms.items = NULL;
    out->algorithms.count = 0;
}

static stun_wire_status stun_wire_password_algorithms_write(
    struct stun_wire_wr *w, const struct stun_wire_password_algorithms *in) {
    struct stun_wire_mark mark;
    STUN_WIRE_TRY(stun_wire_password_algorithms_algorithms_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_password_algorithm_entry_list_write(w, &in->algorithms));
    STUN_WIRE_TRY(stun_wire_password_algorithms_algorithms_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_password_algorithms_size(
    const struct stun_wire_password_algorithms *in) {
    return stun_wire_password_algorithm_entry_list_size(&in->algorithms);
}

stun_wire_status stun_wire_password_algorithms_decode(
    struct stun_wire_password_algorithms *out, const uint8_t *buf,
    size_t len) {
    struct stun_wire_password_algorithms_core core;
    stun_wire_status st = stun_wire_password_algorithms_core_decode(&core, buf, len);
    if (st == STUN_WIRE_OK)
        stun_wire_password_algorithms_view(buf, &core, out);
    return st;
}

stun_wire_status stun_wire_password_algorithms_encode(
    const struct stun_wire_password_algorithms *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_password_algorithms_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_password_algorithms_encoded_size(
    const struct stun_wire_password_algorithms *in) {
    return stun_wire_password_algorithms_size(in);
}

/* ---- message PasswordAlgorithm ------------------------------------------ */

static void stun_wire_password_algorithm_view(
    const uint8_t *base, const struct stun_wire_password_algorithm_core *in,
    struct stun_wire_password_algorithm *out) {
    out->algorithm = in->algorithm;
    out->parameters.ptr = stun_wire_ptr(base, in->parameters.off);
    out->parameters.len = in->parameters.len;
}

static stun_wire_status stun_wire_password_algorithm_write(
    struct stun_wire_wr *w, const struct stun_wire_password_algorithm *in) {
    struct stun_wire_mark mark;
    if (in->parameters.len > 0xffff)
        return STUN_WIRE_INVALID;
    STUN_WIRE_TRY(stun_wire_password_algorithm_parameters_begin(w, in, &mark));
    STUN_WIRE_TRY(stun_wire_wr_raw(w, in->parameters.ptr, in->parameters.len));
    STUN_WIRE_TRY(stun_wire_password_algorithm_parameters_end(w, in, &mark));
    return STUN_WIRE_OK;
}

static size_t stun_wire_password_algorithm_size(
    const struct stun_wire_password_algorithm *in) {
    return 4 + in->parameters.len + stun_wire_pad_len(in->parameters.len, 4);
}

stun_wire_status stun_wire_password_algorithm_decode(
    struct stun_wire_password_algorithm *out, const uint8_t *buf, size_t len) {
    struct stun_wire_password_algorithm_core core;
    stun_wire_status st = stun_wire_password_algorithm_core_decode(&core, buf, len);
    if (st == STUN_WIRE_OK)
        stun_wire_password_algorithm_view(buf, &core, out);
    return st;
}

stun_wire_status stun_wire_password_algorithm_encode(
    const struct stun_wire_password_algorithm *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_password_algorithm_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_password_algorithm_encoded_size(
    const struct stun_wire_password_algorithm *in) {
    return stun_wire_password_algorithm_size(in);
}

/* ---- message MessageIntegrity ------------------------------------------- */

static size_t stun_wire_message_integrity_size(
    const struct stun_wire_message_integrity *in) {
    (void)in;
    return 20;
}

stun_wire_status stun_wire_message_integrity_decode(
    struct stun_wire_message_integrity *out, const uint8_t *buf, size_t len) {
    return stun_wire_message_integrity_core_decode(out, buf, len);
}

stun_wire_status stun_wire_message_integrity_encode(
    const struct stun_wire_message_integrity *in, uint8_t *buf, size_t cap,
    size_t *written) {
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_message_integrity_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_message_integrity_encoded_size(
    const struct stun_wire_message_integrity *in) {
    return stun_wire_message_integrity_size(in);
}

/* ---- message MessageIntegritySha256 ------------------------------------- */

static size_t stun_wire_message_integrity_sha256_size(
    const struct stun_wire_message_integrity_sha256 *in) {
    (void)in;
    return 32;
}

stun_wire_status stun_wire_message_integrity_sha256_decode(
    struct stun_wire_message_integrity_sha256 *out, const uint8_t *buf,
    size_t len) {
    return stun_wire_message_integrity_sha256_core_decode(out, buf, len);
}

stun_wire_status stun_wire_message_integrity_sha256_encode(
    const struct stun_wire_message_integrity_sha256 *in, uint8_t *buf,
    size_t cap, size_t *written) {
    struct stun_wire_wr w = { buf, 0, cap };
    STUN_WIRE_TRY(stun_wire_message_integrity_sha256_write(&w, in));
    *written = w.off;
    return STUN_WIRE_OK;
}

size_t stun_wire_message_integrity_sha256_encoded_size(
    const struct stun_wire_message_integrity_sha256 *in) {
    return stun_wire_message_integrity_sha256_size(in);
}
