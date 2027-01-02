#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus) && __cplusplus >= 201703L
#define STUN_NODISCARD [[nodiscard]]
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
#define STUN_NODISCARD [[nodiscard]]
#elif defined(__GNUC__)
#define STUN_NODISCARD __attribute__((warn_unused_result))
#else
#define STUN_NODISCARD
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Milliseconds from a monotonic clock like CLOCK_MONOTONIC
 *
 * Not wall-clock time. Any origin works, only differences matter.
 */
typedef uint64_t stun_time_ms_t;

/** @brief A length of time in milliseconds, unlike a stun_time_ms_t */
typedef uint64_t stun_duration_ms_t;

typedef struct stun_optional_time_ms {
  bool has_value;
  stun_time_ms_t value;
} stun_optional_time_ms_t;

/**
 * @brief Read-only bytes in a buffer the caller owns
 *
 * Whatever hands them out says which buffer they point into, and how long
 * they're valid.
 */
typedef struct stun_const_view {
  size_t size;
  uint8_t const *data;
} stun_const_view_t;

/**
 * @brief A buffer the caller lends to the library, which writes into it
 *
 * The function that takes it says how long the library keeps referring to it,
 * and the caller must keep it alive until then.
 */
typedef struct stun_view {
  size_t size;
  uint8_t *data;
} stun_view_t;

typedef struct stun_ip_address {
  /// IPv4 addresses are IPv4-mapped, ::ffff:a.b.c.d
  uint8_t addr[16];
} stun_ip_address_t;

typedef uint16_t stun_port_t;

typedef struct stun_socket_address {
  stun_ip_address_t ip;
  stun_port_t port;
} stun_socket_address_t;

typedef struct stun_transaction_id {
  uint8_t bytes[12];
} stun_transaction_id_t;

/**
 * @brief An XOR-MAPPED-ADDRESS value in wire form, see
 * stun_xor_address_encode and stun_xor_address_decode
 */
typedef struct stun_xor_address {
  uint8_t value[20];
} stun_xor_address_t;

/**
 * @brief The wire value for `address` in a message with `id`
 *
 * An IPv4-mapped address goes out as IPv4, any other as IPv6.
 */
stun_xor_address_t stun_xor_address_encode(stun_socket_address_t address,
                                           stun_transaction_id_t id);

/**
 * @brief The address `address` carries in a message with `id`
 *
 * A value that isn't one gives the zero address.
 */
stun_socket_address_t stun_xor_address_decode(stun_xor_address_t address,
                                              stun_transaction_id_t id);

/**
 * @brief The types of attribute we know
 *
 * Attributes of other types come as STUN_ATTRIBUTE_OTHER, with their wire
 * type and value, and can be sent that way. So far the agent can send
 * SOFTWARE, USERNAME, REALM, NONCE, PASSWORD-ALGORITHMS, PASSWORD-ALGORITHM,
 * XOR-MAPPED-ADDRESS, MAPPED-ADDRESS, ERROR-CODE, UNKNOWN-ATTRIBUTES,
 * ALTERNATE-SERVER and ALTERNATE-DOMAIN.
 */
typedef enum stun_attribute_type {
  STUN_ATTRIBUTE_OTHER = 0,
  STUN_ATTRIBUTE_ERROR_CODE,
  STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
  STUN_ATTRIBUTE_SOFTWARE,
  STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES,
  STUN_ATTRIBUTE_MAPPED_ADDRESS,
  STUN_ATTRIBUTE_MESSAGE_INTEGRITY,
  STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256,
  STUN_ATTRIBUTE_USERNAME,
  STUN_ATTRIBUTE_REALM,
  STUN_ATTRIBUTE_NONCE,
  STUN_ATTRIBUTE_PASSWORD_ALGORITHMS,
  STUN_ATTRIBUTE_PASSWORD_ALGORITHM,
  STUN_ATTRIBUTE_ALTERNATE_SERVER,
  STUN_ATTRIBUTE_ALTERNATE_DOMAIN,
  STUN_ATTRIBUTE_FINGERPRINT,
} stun_attribute_type_t;

enum {
  /// The most types a UNKNOWN-ATTRIBUTES value lists
  STUN_UNKNOWN_ATTRIBUTES_MAX = 8,
  /// The most bytes a USERNAME value holds
  STUN_USERNAME_MAX = 508,
  /// The most bytes a REALM value holds
  STUN_REALM_MAX = 763,
  /// The most bytes a NONCE value holds
  STUN_NONCE_MAX = 763,
  /// The most bytes an ALTERNATE-DOMAIN value holds
  STUN_ALTERNATE_DOMAIN_MAX = 255,
};

/**
 * @brief A password algorithm, its wire value: how a long-term key is
 *        derived from the password
 *
 * Any 16-bit value can be received; the auth module derives keys with
 * those below.
 */
typedef uint16_t stun_password_algorithm_t;

enum {
  STUN_PASSWORD_ALGORITHM_MD5 = 0x0001,
  STUN_PASSWORD_ALGORITHM_SHA256 = 0x0002,
};

typedef struct stun_unknown_attributes {
  size_t count;
  /// Wire types, as in other.wire_type, not stun_attribute_type_t values
  uint16_t types[STUN_UNKNOWN_ATTRIBUTES_MAX];
} stun_unknown_attributes_t;

enum {
  STUN_HMAC_SHA1_SIZE = 20,
  STUN_HMAC_SHA256_SIZE = 32,
  /// The shortest MESSAGE-INTEGRITY-SHA256 a STUN usage may truncate to
  STUN_HMAC_SHA256_MIN_SIZE = 16,
};

/**
 * @brief The value of MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256
 *
 * Both views borrow from the received datagram.
 */
typedef struct stun_message_integrity {
  /// The message from its first byte up to the attribute, as received
  stun_const_view_t covered;
  /// STUN_HMAC_SHA1_SIZE bytes for MESSAGE-INTEGRITY. For
  /// MESSAGE-INTEGRITY-SHA256, STUN_HMAC_SHA256_MIN_SIZE to
  /// STUN_HMAC_SHA256_SIZE in multiples of 4, the full size unless the STUN
  /// usage allows truncating it
  stun_const_view_t hmac;
} stun_message_integrity_t;

/**
 * @brief An attribute, with its value parsed into the union
 */
typedef struct stun_attribute {
  stun_attribute_type_t type;
  union {
    struct {
      uint16_t wire_type;
      /// Points into the message, without padding
      stun_const_view_t value;
    } other;
    /// See stun_xor_address_t
    stun_xor_address_t xor_mapped_address;
    stun_socket_address_t mapped_address;
    /// Where a 300 (Try Alternate) sends the client. A server includes one
    /// of the request's address family, and may add one of the other; a
    /// client follows it only if the response is authenticated.
    stun_socket_address_t alternate_server;
    /// Points into the message. Up to STUN_ALTERNATE_DOMAIN_MAX bytes, not
    /// checked to be a DNS name. Over TLS or DTLS, the name the alternate
    /// server's certificate is checked against.
    stun_const_view_t alternate_domain;
    /// 300 to 699, without the reason phrase
    uint16_t error_code;
    /// Points into the message. Up to 763 bytes, not checked to be UTF-8.
    stun_const_view_t software;
    /// Points into the message. Up to STUN_USERNAME_MAX bytes, not checked
    /// to be UTF-8.
    stun_const_view_t username;
    /// Points into the message. Up to STUN_REALM_MAX bytes, not checked to
    /// be UTF-8. A server making its own values should keep them to 509
    /// bytes, as RFC 8489 asks; values received are accepted, and can be
    /// sent back, up to STUN_REALM_MAX.
    stun_const_view_t realm;
    /// Points into the message. Up to STUN_NONCE_MAX bytes, opaque to the
    /// client. A server making its own values should keep them to 509
    /// bytes, as RFC 8489 asks; values received are accepted, and can be
    /// sent back, up to STUN_NONCE_MAX.
    stun_const_view_t nonce;
    /// Points into the message: the value as it came, a list of
    /// algorithms, each a 16-bit stun_password_algorithm_t, a 16-bit
    /// length and its parameters padded to 4 bytes. Parsing checks that
    /// the entries frame the value; a client sends it back byte for byte.
    stun_const_view_t password_algorithms;
    /// The algorithm alone: its parameters, which neither MD5 nor SHA-256
    /// has, are neither kept nor sent
    stun_password_algorithm_t password_algorithm;
    /// Comprehension-required types the agent answering 420 didn't
    /// understand; a longer list keeps its first STUN_UNKNOWN_ATTRIBUTES_MAX
    stun_unknown_attributes_t unknown_attributes;
    uint32_t fingerprint;
    /// The HMAC and the covered portion of the message
    stun_message_integrity_t message_integrity;
    /// The same for HMAC-SHA256
    stun_message_integrity_t message_integrity_sha256;
  };
} stun_attribute_t;

/** @brief Whether an attribute of `wire_type` must be understood, below
 *         0x8000, or may be ignored
 */
static inline bool stun_attribute_comprehension_required(uint16_t wire_type) {
  return wire_type < 0x8000;
}

typedef struct stun_optional_attribute {
  bool has_value;
  stun_attribute_t value;
} stun_optional_attribute_t;

/**
 * @brief A received message's attributes, see stun_attribute_next
 *
 * In the order they came in. See stun_agent_receive for how long they can
 * be read.
 */
typedef struct stun_attribute_iterator stun_attribute_iterator_t;

/**
 * @brief Get the next attribute
 *
 * The iterator only moves forward; stun_attribute_rewind starts it over.
 *
 * @returns The attribute, or nothing after the last one
 */
stun_optional_attribute_t
stun_attribute_next(stun_attribute_iterator_t *iterator);

/**
 * @brief Start over at the first attribute
 *
 * So the attributes can be walked more than once, e.g. once for the types
 * the application doesn't understand and again to read the ones it does.
 */
void stun_attribute_rewind(stun_attribute_iterator_t *iterator);

/**
 * @brief The error codes RFC 8489 defines
 *
 * Servers can send others too.
 */
enum {
  STUN_ERROR_CODE_TRY_ALTERNATE = 300,
  STUN_ERROR_CODE_BAD_REQUEST = 400,
  STUN_ERROR_CODE_UNAUTHENTICATED = 401,
  STUN_ERROR_CODE_UNKNOWN_ATTRIBUTE = 420,
  STUN_ERROR_CODE_STALE_NONCE = 438,
  STUN_ERROR_CODE_SERVER_ERROR = 500,
};

/**
 * @brief A STUN method, its wire value
 *
 * Any 12-bit method can be received; the application decides which it
 * handles.
 */
typedef uint16_t stun_method_type_t;

enum {
  STUN_METHOD_BINDING = 0x001,
};

typedef enum stun_class {
  STUN_CLASS_REQUEST = 0,
  STUN_CLASS_INDICATION = 1,
  STUN_CLASS_SUCCESS = 2,
  STUN_CLASS_ERROR = 3,
} stun_class_t;

/**
 * @brief What a message is, without its attributes
 *
 * Points to nothing, so it can be kept as long as it's needed, e.g. to
 * answer a request later.
 */
typedef struct stun_message {
  stun_class_t message_class;
  stun_method_type_t method;
  stun_transaction_id_t transaction_id;
  /// The types the iterator yields, read with stun_message_has
  uint32_t present;
} stun_message_t;

/** @brief Whether a message has an attribute of `type`
 *
 * Only what the iterator yields counts, STUN_ATTRIBUTE_OTHER for any
 * unknown type, so an attribute after MESSAGE-INTEGRITY other than
 * FINGERPRINT isn't there. A message that wasn't parsed has no attributes.
 */
static inline bool stun_message_has(stun_message_t const *message,
                                    stun_attribute_type_t type) {
  return (message->present & (1u << type)) != 0;
}

typedef struct stun_allocator {
  void *(*alloc)(void *ctx, size_t size);
  void (*free)(void *ctx, void *ptr);
  void *ctx;
} stun_allocator_t;

typedef struct stun_rng {
  /// Fills `data` with random bytes, or returns false if it can't. They have
  /// to be cryptographically secure, e.g. from getrandom or arc4random_buf.
  bool (*fill)(void *ctx, size_t size, uint8_t data[]);
  void *ctx;
} stun_rng_t;

typedef struct stun_config {
  stun_allocator_t allocator;
  stun_rng_t rng;
} stun_config_t;

/**
 * @brief The result of a call that can fail, as a category of what the caller
 *        does about it
 */
typedef enum stun_result {
  STUN_RESULT_OK = 0,
  /// The call can't be made with these arguments: fix the calling code
  STUN_RESULT_INVALID,
  /// What it needs doesn't fit in the space the caller gave it
  STUN_RESULT_NO_SPACE,
  /// A callback the caller configured failed
  STUN_RESULT_CALLBACK,
} stun_result_t;

/**
 * @brief A STUN agent
 *
 * An agent has no locks: calls that use the same agent, or read its events'
 * attributes, must not overlap. Different agents can be used from different
 * threads at once, since the library has no global state. If agents share an
 * allocator or RNG, those callbacks have to allow it.
 */
typedef struct stun_agent stun_agent_t;

/**
 * @brief Create a STUN agent
 *
 * `config.rng` is required. If `config.allocator` is left zeroed, malloc and
 * free are used.
 *
 * @param[in] config The agent's configuration, copied into the agent
 *
 * @returns The agent, or nullptr if it couldn't be allocated
 */
stun_agent_t *stun_agent_begin(stun_config_t config);

/**
 * @brief Free the agent
 *
 * Takes the transactions lent to it out of flight and leaves them untouched,
 * see stun_transaction_t.
 */
void stun_agent_end(stun_agent_t *agent);

/**
 * @brief How requests are retransmitted
 *
 * A request's first send goes out as soon as the agent polls, then after
 * `rto`, 2 x `rto`, 4 x `rto` and so on, `attempts` sends in all; FAILURE
 * comes `last_wait` x `rto` after the last one, rto x (2^(attempts-1) - 1 +
 * last_wait) after the first: 39.5 s with the defaults.
 *
 * Precondition: `rto` and `attempts` are at least 1, and that whole
 * schedule fits in `stun_time_ms_t` after any `now` the agent is polled
 * with.
 */
typedef struct stun_retransmit_config {
  /// The first wait, doubling after each send, in ms (RFC 8489's RTO)
  stun_duration_ms_t rto;
  /// Sends in all, the first included (RFC 8489's Rc)
  uint32_t attempts;
  /// The wait after the last send, in multiples of `rto` (RFC 8489's Rm)
  uint32_t last_wait;
} stun_retransmit_config_t;

/** @brief RFC 8489's values, for a caller to build a config from */
enum {
  /// The RTO, in ms
  STUN_RETRANSMIT_DEFAULT_RTO = 500,
  /// Rc, the sends in all
  STUN_RETRANSMIT_DEFAULT_ATTEMPTS = 7,
  /// Rm, the last wait in RTOs
  STUN_RETRANSMIT_DEFAULT_LAST_WAIT = 16,
};

/** @brief The agent's, part of stun_transaction_t */
typedef struct stun_retransmit {
  stun_retransmit_config_t config;
  uint32_t count;
  stun_time_ms_t next;
} stun_retransmit_t;

/** @brief The agent's, part of stun_transaction_t */
typedef enum stun_transport_kind {
  STUN_TRANSPORT_RELIABLE,
  STUN_TRANSPORT_ONCE,
} stun_transport_kind_t;

/** @brief The agent's, part of stun_transaction_t */
typedef struct stun_transport {
  stun_transport_kind_t kind;
  stun_retransmit_t schedule;
} stun_transport_t;

/**
 * @brief A message the caller sends through the agent, with the agent's state
 *        for it
 *
 * The caller owns the transaction and the buffer bound to it, and lends both
 * to a send call: stun_agent_request, stun_agent_indication,
 * stun_agent_success_response or stun_agent_error_response. The call builds
 * the message into the buffer, and the transaction is then in flight until
 *
 * - a request's RESPONSE or FAILURE
 * - an indication's or answer's one SEND
 * - stun_agent_cancel or stun_agent_end
 *
 * While it's in flight, the transaction must stay where it is, since the agent
 * links to it by address, and only `ctx` may be changed. Changing the buffer's
 * bytes gives an unspecified outcome; changing any other member is undefined,
 * and so is lending the transaction to a second agent. One buffer can't be
 * bound to two transactions in flight at the same time.
 *
 * Once out of flight, `message` and its bytes stay as the agent left them, so
 * a send still in progress (e.g. on another thread) can finish. The caller
 * calls stun_transaction_init again before the next send call, but only once
 * its own sends of the message are done: a request's RESPONSE can come while
 * one of its retransmissions is still being sent.
 *
 * A send call that fails leaves the transaction as it was, but the buffer's
 * bytes unspecified.
 */
typedef struct stun_transaction {
  /// The caller's own. The agent never reads or writes it, and the caller may
  /// change it at any time.
  void *ctx;
  /// The agent's
  struct stun_transaction *next;
  /// The agent's
  stun_transport_t transport;
  /// The buffer after stun_transaction_init, the built message after a
  /// successful send call. The caller may read it; only stun_transaction_init
  /// and the agent write it.
  stun_view_t message;
} stun_transaction_t;

/**
 * @brief A message body, being built in a transaction's buffer
 *
 * stun_transaction_init returns one, whose space starts after the room left
 * for the 20-byte header the send call writes.
 * stun_message_builder_write appends attributes after it, and the send call
 * writes the header and adds MESSAGE-INTEGRITY and FINGERPRINT.
 */
typedef struct stun_message_builder {
  /// The buffer, capped at the largest message
  stun_view_t buffer;
  /// How far into `buffer`, the reserved header included
  size_t size;
} stun_message_builder_t;

/**
 * @brief Prepare a transaction for its next message
 *
 * Sets `message` to `buffer` and stores `ctx`, zeroing the rest, and returns
 * the body for the message about to be sent through `transaction`. A send
 * call takes the body returned for that transaction. Never call it while the
 * transaction is in flight, see stun_transaction_t.
 *
 * @param[out] transaction The transaction to initialize
 * @param[in]  buffer      The space to build the message into
 * @param[in]  ctx         Stored in `ctx` for the caller
 */
stun_message_builder_t stun_transaction_init(stun_transaction_t *transaction,
                                             stun_view_t buffer,
                                             void *ctx);

/**
 * @brief Append an attribute to a message body
 *
 * The attribute is copied into the buffer, read only during the call, and
 * none may point into it. The types a body can hold are those
 * stun_attribute_type_t says the agent can send, XOR-MAPPED-ADDRESS's value
 * in wire form (see stun_xor_address_encode), and STUN_ATTRIBUTE_OTHER: an
 * extension's attribute, whose value is written as given, unchecked, and
 * padded with zeros.
 *
 * @param[in,out] builder   The body being built
 * @param[in]     attribute The attribute to append
 *
 * @returns STUN_RESULT_OK, or
 *          - STUN_RESULT_INVALID: a type a body can't hold, or a value that
 *            can't be built: an ERROR-CODE outside 300 to 699, a value
 *            longer than its limit, an XOR-MAPPED-ADDRESS family that is
 *            neither IPv4 nor IPv6, or an other attribute of a wire type
 *            libstun has its own member for
 *          - STUN_RESULT_NO_SPACE: it doesn't fit in the buffer
 *
 * A body that wasn't written is unchanged, but bytes past it may have been.
 */
STUN_NODISCARD stun_result_t
stun_message_builder_write(stun_message_builder_t *builder,
                           stun_attribute_t const *attribute);

/** @brief An HMAC a message is signed with, each a bit of a set */
typedef enum stun_integrity_algorithm {
  /// MESSAGE-INTEGRITY, HMAC-SHA1
  STUN_INTEGRITY_SHA1 = 1 << 0,
  /// MESSAGE-INTEGRITY-SHA256, HMAC-SHA256 at its full STUN_HMAC_SHA256_SIZE
  STUN_INTEGRITY_SHA256 = 1 << 1,
} stun_integrity_algorithm_t;

/**
 * @brief How a sent message is signed
 *
 * An attribute for each algorithm, MESSAGE-INTEGRITY first, before
 * FINGERPRINT. The key is the same for either HMAC: the short-term
 * password, or the long-term key stun_long_term_key derives. An empty
 * one, `(stun_integrity_t){}`, sends the message unsigned.
 */
typedef struct stun_integrity {
  /// Borrowed for the send call; empty only when unsigned
  stun_const_view_t key;
  /// STUN_INTEGRITY_* bits; none only when unsigned
  uint8_t algorithms;
} stun_integrity_t;

/**
 * @brief Send a request whose body the caller built
 *
 * The request's header goes over the body's reserved space with a new random
 * transaction ID. The next poll gives its first SEND, and it's retransmitted
 * as `retransmit` has it until a RESPONSE ends it, or a FAILURE does.
 *
 * The integrity attributes, when `integrity` isn't empty, and FINGERPRINT go
 * after the body's attributes. The body is read during the call and left
 * as it is.
 *
 * @param[in]     agent         The agent to send through
 * @param[in,out] transaction   A transaction that isn't in flight
 * @param[in]     method        The request's method
 * @param[in]     retransmit    How the request is retransmitted
 * @param[in]     integrity     How the message is signed; empty for unsigned
 * @param[in]     body          The body stun_transaction_init returned for
 *                              `transaction`
 *
 * @returns STUN_RESULT_OK, or
 *          - STUN_RESULT_INVALID: `method` doesn't fit in 12 bits, or
 *            `integrity` has a key but no algorithm, an algorithm but no
 *            key, or an unknown algorithm
 *          - STUN_RESULT_NO_SPACE: the message doesn't fit in the buffer
 *          - STUN_RESULT_CALLBACK: the RNG failed
 */
STUN_NODISCARD stun_result_t
stun_agent_request(stun_agent_t *agent,
                   stun_transaction_t *transaction,
                   stun_method_type_t method,
                   stun_retransmit_config_t retransmit,
                   stun_integrity_t integrity,
                   stun_message_builder_t const *body);

/**
 * @brief Send an indication whose body the caller built
 *
 * As stun_agent_request, but the indication gets one SEND and nothing else:
 * no retransmission, RESPONSE or FAILURE. Canceling it before that SEND means
 * it isn't sent.
 *
 * @param[in]     agent         The agent to send through
 * @param[in,out] transaction   A transaction that isn't in flight
 * @param[in]     method        The indication's method
 * @param[in]     integrity     How the message is signed; empty for unsigned
 * @param[in]     body          The body stun_transaction_init returned for
 *                              `transaction`
 *
 * @returns As stun_agent_request
 */
STUN_NODISCARD stun_result_t
stun_agent_indication(stun_agent_t *agent,
                      stun_transaction_t *transaction,
                      stun_method_type_t method,
                      stun_integrity_t integrity,
                      stun_message_builder_t const *body);

/**
 * @brief Answer a received request with a success response
 *
 * The header takes `request`'s method and transaction ID, so a kept copy of
 * the request's message answers it as well as the event's own. The agent
 * doesn't check that the body makes a valid answer, e.g. that a Binding
 * success response has an XOR-MAPPED-ADDRESS.
 *
 * Like an indication, the answer gets one SEND and is never retransmitted: if
 * it's lost, the client retransmits its request. The body is passed as for
 * stun_agent_request.
 *
 * @param[in]     agent         The agent to send through
 * @param[in,out] transaction   A transaction that isn't in flight
 * @param[in]     request       The received request to answer
 * @param[in]     integrity     How the message is signed; empty for unsigned
 * @param[in]     body          The body stun_transaction_init returned for
 *                              `transaction`
 *
 * @returns STUN_RESULT_OK, or
 *          - STUN_RESULT_INVALID: `request`'s method doesn't fit in 12 bits,
 *            `request` isn't a request, or `integrity` is invalid as for
 *            stun_agent_request
 *          - STUN_RESULT_NO_SPACE: the answer doesn't fit in the transaction's
 *            buffer
 */
STUN_NODISCARD stun_result_t
stun_agent_success_response(stun_agent_t *agent,
                            stun_transaction_t *transaction,
                            stun_message_t const *request,
                            stun_integrity_t integrity,
                            stun_message_builder_t const *body);

/**
 * @brief Answer a received request with an error response
 *
 * As stun_agent_success_response, with an error response instead.
 *
 * @param[in]     agent         The agent to send through
 * @param[in,out] transaction   A transaction that isn't in flight
 * @param[in]     request       The received request to answer
 * @param[in]     integrity     How the message is signed; empty for unsigned
 * @param[in]     body          The body stun_transaction_init returned for
 *                              `transaction`
 *
 * @returns As stun_agent_success_response
 */
STUN_NODISCARD stun_result_t
stun_agent_error_response(stun_agent_t *agent,
                          stun_transaction_t *transaction,
                          stun_message_t const *request,
                          stun_integrity_t integrity,
                          stun_message_builder_t const *body);

/**
 * @brief Take a transaction out of flight
 *
 * Nothing more of it is sent and it gets no more events. Does nothing if it
 * isn't in flight. See stun_transaction_t for when it can be reused.
 *
 * @param[in]     agent       The agent the transaction was lent to
 * @param[in,out] transaction The transaction to cancel
 */
void stun_agent_cancel(stun_agent_t *agent, stun_transaction_t *transaction);

/**
 * @brief Put a request that a RESPONSE ended back in flight
 *
 * It keeps its message, transaction ID and schedule, so retransmission
 * carries on and a later answer matches it again.
 *
 * Only for a transaction whose RESPONSE was the last event it gave, before
 * it is stun_transaction_init'd again or used for anything else. The agent
 * can't tell, so nothing checks it.
 *
 * @param[in]     agent       The agent the request was lent to
 * @param[in,out] transaction The request to put back in flight
 */
void stun_agent_resume(stun_agent_t *agent, stun_transaction_t *transaction);

/**
 * @brief Why a request ended without a response, see STUN_EVENT_FAILURE
 */
typedef enum stun_failure {
  /// No usable answer came in time
  STUN_FAILURE_TIMEOUT,
} stun_failure_t;

/**
 * @brief Something the application has to handle, see stun_agent_poll and
 *        stun_agent_receive
 *
 * Later versions may add event types, so ignore any you don't know, e.g. with
 * a default case.
 */
typedef struct stun_event {
  enum {
    /// Send `send.transaction->message`, a request's first transmission or a
    /// retransmission, an indication or an answer, to wherever the
    /// application sends that transaction
    STUN_EVENT_SEND = 0,
    /// Request `response.transaction` got `response.message`
    STUN_EVENT_RESPONSE,
    /// Request `failure.transaction` got no usable answer in time
    STUN_EVENT_FAILURE,
    /// A peer sent `indication.message`
    STUN_EVENT_INDICATION,
    /// A peer sent `request.message`; answer it with
    /// stun_agent_success_response or stun_agent_error_response. Every copy
    /// of a retransmitted request gives its own event. The agent keeps no
    /// answers, so the application answers every copy so the client ends up
    /// in the same state whichever answer it gets: by reprocessing an
    /// idempotent request such as Binding, or from its own state.
    STUN_EVENT_REQUEST,
  } type;
  union {
    struct {
      /// If sending fails, a request's retransmission is already scheduled; an
      /// indication or answer is lost
      stun_transaction_t *transaction;
    } send;
    struct {
      stun_transaction_t *transaction;
      /// A success or error response, see its `message_class`
      stun_message_t message;
      stun_attribute_iterator_t *attributes;
    } response;
    struct {
      stun_transaction_t *transaction;
      stun_failure_t reason;
    } failure;
    struct {
      stun_message_t message;
      stun_attribute_iterator_t *attributes;
    } indication;
    struct {
      stun_message_t message;
      stun_attribute_iterator_t *attributes;
    } request;
  };
} stun_event_t;

typedef struct stun_optional_event {
  bool has_value;
  stun_event_t value;
} stun_optional_event_t;

/**
 * @brief Advance the agent and get the next event
 *
 * Returns STUN_EVENT_SEND, or STUN_EVENT_FAILURE for a request nobody answered.
 * Call this until it returns nothing whenever
 * something happens: a send call, a datagram or the deadline passing. Then wait
 * until stun_agent_deadline or the next datagram.
 *
 * @param[in] agent The agent to advance
 * @param[in] now   The current time
 *
 * @returns The next event, or nothing if there's nothing to do
 */
STUN_NODISCARD stun_optional_event_t stun_agent_poll(stun_agent_t *agent,
                                                     stun_time_ms_t now);

/**
 * @brief Hand a received datagram to the agent and get its event
 *
 * Gives STUN_EVENT_REQUEST or STUN_EVENT_INDICATION for a valid request or
 * indication, and STUN_EVENT_RESPONSE for an answer to a request in flight.
 * A broken message is ignored, and so is an answer to no request in flight.
 * Answers are matched by transaction ID and method, whatever their source, and
 * the first one ends the request.
 *
 * May be called at any time, any number of times between polls. Receive every
 * datagram that's waiting before polling, so that an answer already there
 * isn't timed out.
 *
 * The event's attributes point into `data`: they can be read while `data` is
 * kept and until the next stun_agent_receive or stun_agent_end on this agent.
 * Polling doesn't affect them.
 *
 * @param[in] agent The agent to hand it to
 * @param[in] size  The size of `data`
 * @param[in] data  The datagram's payload
 *
 * @returns The datagram's event, or nothing if it's ignored
 */
STUN_NODISCARD stun_optional_event_t stun_agent_receive(stun_agent_t *agent,
                                                        stun_const_view_t data);

/**
 * @brief When stun_agent_poll next has something to return
 *
 * Empty when nothing is in flight. In the past when something is due already,
 * e.g. right after a send call. Any call that sends, receives, polls or
 * cancels can change it, so ask just before waiting.
 *
 * @param[in] agent The agent to query
 *
 * @returns The deadline, or empty if nothing is scheduled
 */
STUN_NODISCARD stun_optional_time_ms_t
stun_agent_deadline(stun_agent_t const *agent);

/**
 * @brief Check a MESSAGE-INTEGRITY attribute's HMAC against the key
 *
 * @param[in] integrity The attribute, as received
 * @param[in] key       The key the sender used
 *
 * @returns True if the HMAC matches
 */
STUN_NODISCARD bool
stun_integrity_check(stun_message_integrity_t const *integrity,
                     stun_const_view_t key);

/**
 * @brief Check a MESSAGE-INTEGRITY-SHA256 attribute's HMAC against the key
 *
 * A truncated HMAC is compared over the bytes it has; whether to accept one
 * is the caller's to decide.
 *
 * @param[in] integrity The attribute, as received
 * @param[in] key       The key the sender used
 *
 * @returns True if the HMAC matches
 */
STUN_NODISCARD bool
stun_integrity_sha256_check(stun_message_integrity_t const *integrity,
                            stun_const_view_t key);

#ifdef __cplusplus
}
#endif
