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

typedef struct stun_optional_time_ms {
  bool has_value;
  stun_time_ms_t value;
} stun_optional_time_ms_t;

/**
 * @brief Bytes in a buffer the library doesn't own
 *
 * Whatever hands them out says which buffer they point into, and so how long
 * they're valid.
 */
typedef struct stun_bytes {
  size_t size;
  uint8_t const *data;
} stun_const_view_t;

/**
 * @brief A buffer the caller lends to the library, which writes into it
 *
 * The function that takes it says how long the library keeps referring to it,
 * and the caller must keep it alive until then.
 */
typedef struct stun_buffer {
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

/**
 * @brief The types of attribute we know
 *
 * Attributes of other types come as STUN_ATTRIBUTE_UNKNOWN, with their wire
 * type.
 */
typedef enum stun_attribute_type {
  STUN_ATTRIBUTE_UNKNOWN = 0,
  STUN_ATTRIBUTE_ERROR_CODE,
  STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
  STUN_ATTRIBUTE_SOFTWARE,
  STUN_ATTRIBUTE_FINGERPRINT,
} stun_attribute_type_t;

/**
 * @brief An attribute, with its value parsed into the union
 */
typedef struct stun_attribute {
  stun_attribute_type_t type;
  union {
    struct {
      uint16_t wire_type;
    } unknown;
    stun_socket_address_t xor_mapped_address;
    /// 300 to 699, without the reason phrase
    uint16_t error_code;
    /// Points into the message. Up to 763 bytes, not checked to be UTF-8.
    stun_const_view_t software;
    /// As on the wire: the CRC-32 of the message before it
    uint32_t fingerprint;
  };
} stun_attribute_t;

typedef struct stun_optional_attribute {
  bool has_value;
  stun_attribute_t value;
} stun_optional_attribute_t;

/**
 * @brief A received message's attributes, see stun_attribute_next
 *
 * In the order they came in. The agent checked them, e.g. that a Binding
 * success response carries an XOR-MAPPED-ADDRESS and an error response an
 * ERROR-CODE. See stun_agent_receive for how long they can be read.
 */
typedef struct stun_attribute_iterator stun_attribute_iterator_t;

/**
 * @brief Get the next attribute
 *
 * The iterator only moves forward, so each attribute is read once.
 *
 * @returns The attribute, or nothing after the last one
 */
stun_optional_attribute_t
stun_attribute_next(stun_attribute_iterator_t *iterator);

typedef struct stun_transaction_id {
  uint8_t bytes[12];
} stun_transaction_id_t;

typedef enum stun_method_type {
  STUN_METHOD_BINDING,
} stun_method_type_t;

typedef enum stun_class {
  STUN_CLASS_REQUEST = 0,
  STUN_CLASS_INDICATION = 1,
  STUN_CLASS_SUCCESS = 2,
  STUN_CLASS_ERROR = 3,
} stun_class_t;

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
 * @brief What a message is, without its attributes
 *
 * Points to nothing, so it can be kept as long as it's needed, e.g. to
 * answer a request later.
 */
typedef struct stun_message {
  stun_class_t message_class;
  stun_method_type_t method;
  stun_transaction_id_t transaction_id;
} stun_message_t;

typedef struct stun_allocator {
  void *(*alloc)(void *ctx, size_t size);
  void (*free)(void *ctx, void *ptr);
  void *ctx;
} stun_allocator_t;

typedef struct stun_rng {
  /// Fills `data` with random bytes, or returns false if it can't. They have
  /// to be cryptographically secure, e.g. from getrandom or arc4random_buf:
  /// they make up the transaction IDs, which keep others from forging
  /// responses.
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
 * The agent sends the application's messages, handles the responses to its
 * requests, and passes on the requests and indications it receives. The
 * application answers the requests.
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
 * Leaves the transactions and buffers lent to it untouched, after which the
 * caller may re-initialize and reuse them once its own sends of them are done,
 * see stun_transaction_t.
 */
void stun_agent_end(stun_agent_t *agent);

/**
 * @brief When to send a request again
 *
 * Starts zeroed, with the first transmission due right away. After that the
 * client waits 500 ms, doubling every time, and gives up 8 s after the
 * seventh, 39.5 s after the first.
 */
typedef struct stun_retransmit {
  /// Transmissions so far
  uint32_t count;
  /// The next transmission, or when to give up after the last one
  stun_time_ms_t next;
} stun_retransmit_t;

/**
 * @brief A transaction lent by the caller to track a message being sent
 *
 * The caller allocates this and lends it to stun_agent_request,
 * stun_agent_indication or an answer call. The agent borrows it until the
 * request's last event (RESPONSE or FAILURE), until the SEND of an indication
 * or an answer, or until it's canceled. After that, message and its bytes stay
 * as the agent left them until the caller re-initializes or reuses the
 * transaction, so another thread can keep reading them until then. The caller
 * reuses a transaction only once its own sends of it are done, since a
 * RESPONSE can come while a retransmission is still waiting to be sent. An
 * in-flight transaction must stay where it is, neither moved nor copied, since
 * the agent links to it by address.
 *
 * Every field except ctx belongs to the agent; the caller must not change
 * them while the transaction is in flight. Lending a transaction to a second
 * agent while it's in flight is undefined.
 *
 * Changing the buffer's bytes in flight breaks the contract and gives an
 * unspecified outcome, but nothing outside `message` is ever read or sent.
 * In practice an unreadable header ends it with STUN_FAILURE_TIMEOUT. Changing
 * the `message` member itself in flight is undefined.
 */
typedef struct stun_transaction {
  /// The caller's own context. The agent never reads or writes this; the
  /// caller may change it at any time.
  void *ctx;
  /// Links transactions in flight, used by the agent
  struct stun_transaction *next;
  stun_retransmit_t retransmit;
  /// The space to build into after stun_transaction_init and the built message
  /// after a successful send call. The caller may read it (and sends from it);
  /// only init and the agent write it.
  stun_view_t message;
} stun_transaction_t;

/**
 * @brief Initialize a transaction for use
 *
 * Sets `message` to `buffer` and sets `ctx`, zeroing the rest. Call before a
 * transaction's first use; may be called again to rebind, but only while the
 * transaction isn't in flight.
 *
 * No attribute value passed to a send call may point into this buffer, since
 * building copies the values into it. Binding one buffer to two transactions
 * that are in flight at the same time is undefined.
 *
 * @param[out] transaction The transaction to initialize
 * @param[in]  buffer      The buffer to bind to this transaction
 * @param[in]  ctx         The caller's context, stored for the caller's use
 */
void stun_transaction_init(stun_transaction_t *transaction,
                           stun_view_t buffer,
                           void *ctx);

/**
 * @brief Send a request with its attributes
 *
 * Answered by STUN_EVENT_RESPONSE or STUN_EVENT_FAILURE. Requests go out right
 * away, without waiting for each other. The attributes are sent in the order
 * they're given and borrowed for the call only. No attribute value may point
 * into the transaction's buffer, since building copies the values into it.
 *
 * A send call builds into `message` as it stands, so the caller re-initializes
 * before reusing a transaction; without that, a larger message gets
 * STUN_RESULT_NO_SPACE. The message is built into `transaction->message` once,
 * and on success only `message.size` (the built length), the link and the
 * retransmit state are set. STUN_EVENT_SEND carries only the transaction;
 * send `transaction->message` for the first send and every retransmission.
 * The agent borrows the transaction until the request's last event or its
 * cancellation. After that, message and its bytes stay as the agent left them
 * until the caller re-initializes or reuses the transaction, so an asynchronous
 * sender can keep reading them until then.
 *
 * Binding one buffer to two transactions that are in flight at the same time
 * is undefined.
 *
 * On any error the view is unchanged (its bytes unspecified).
 *
 * The application should poll the agent afterwards, see stun_agent_poll.
 *
 * @param[in]     agent         The agent to ask
 * @param[in,out] transaction   An initialized transaction to track this request
 * @param[in]     method        A method, e.g. STUN_METHOD_BINDING
 * @param[in]     count         How many of `attributes` to send, which may be 0
 *                              with `attributes` null
 * @param[in]     attributes    The attributes, in the order they're sent
 *
 * @returns STUN_RESULT_OK on success, otherwise:
 *          - STUN_RESULT_INVALID: `transaction` is already in flight on this
 *            agent, or an attribute type it can't build
 *          - STUN_RESULT_NO_SPACE: the message doesn't fit in
 *            `transaction->message` (the whole buffer only right after
 *            stun_transaction_init)
 *          - STUN_RESULT_CALLBACK: the RNG failed
 */
STUN_NODISCARD stun_result_t
stun_agent_request(stun_agent_t *agent,
                   stun_transaction_t *transaction,
                   stun_method_type_t method,
                   size_t count,
                   stun_attribute_t const attributes[]);

/**
 * @brief Send an indication with its attributes
 *
 * An indication is sent once and never retransmitted: a later poll emits
 * STUN_EVENT_SEND for it once, naming `transaction`. Messages that haven't
 * been sent yet come out in call order, ahead of any retransmission that's
 * due. Nothing else ever comes of an indication, no RESPONSE or FAILURE,
 * unless its buffer is changed in flight, see stun_transaction_t.
 *
 * A send call builds into `message` as it stands, so the caller re-initializes
 * before reusing a transaction; without that, a larger message gets
 * STUN_RESULT_NO_SPACE. The message is built into `transaction->message` once,
 * as for stun_agent_request. No attribute value may point into the
 * transaction's buffer, since building copies the values into it.
 *
 * The agent borrows the transaction only until its SEND: once the application
 * has sent the message, the transaction and buffer are the application's
 * again. After that, message and its bytes stay as the agent left them until
 * the caller re-initializes or reuses the transaction, so an asynchronous
 * sender can keep reading them until then. Cancelling the transaction before
 * the poll that returns its SEND means nothing is sent.
 *
 * Binding one buffer to two transactions that are in flight at the same time
 * is undefined.
 *
 * On any error the view is unchanged (its bytes unspecified).
 *
 * The application should poll the agent afterwards, see stun_agent_poll.
 *
 * @param[in]     agent         The agent to ask
 * @param[in,out] transaction   An initialized transaction to carry this
 *                              indication
 * @param[in]     method        A method, e.g. STUN_METHOD_BINDING
 * @param[in]     count         How many of `attributes` to send, which may be 0
 *                              with `attributes` null
 * @param[in]     attributes    The attributes, in the order they're sent
 *
 * @returns STUN_RESULT_OK on success, otherwise the same categories as
 * stun_agent_request:
 *          - STUN_RESULT_INVALID: `transaction` is already in flight on this
 *            agent, or an attribute type it can't build
 *          - STUN_RESULT_NO_SPACE: the message doesn't fit in
 *            `transaction->message` (the whole buffer only right after
 *            stun_transaction_init)
 *          - STUN_RESULT_CALLBACK: the RNG failed
 */
STUN_NODISCARD stun_result_t
stun_agent_indication(stun_agent_t *agent,
                      stun_transaction_t *transaction,
                      stun_method_type_t method,
                      size_t count,
                      stun_attribute_t const attributes[]);

/**
 * @brief Answer a received request with a success response
 *
 * Builds the answer over `request`'s transaction ID and method, so a request
 * can be answered later from a copy of its message. The attributes are sent
 * in the order they're given and borrowed for the call only; the agent
 * doesn't check that they make a valid answer (e.g. that a Binding success
 * has an XOR-MAPPED-ADDRESS). No attribute value may point into the
 * transaction's buffer, since building copies the values into it.
 *
 * Like an indication, the answer is sent once and never retransmitted: a
 * later poll emits STUN_EVENT_SEND for it once, naming `transaction`. The
 * agent borrows the transaction only until its SEND: once the application has
 * sent the message, the transaction and buffer are the application's again.
 * Cancelling the transaction before the poll that returns its SEND means
 * nothing is sent; a lost answer is asked for again by the client's
 * retransmission.
 *
 * A send call builds into `message` as it stands, so the caller re-initializes
 * before reusing a transaction; without that, a larger message gets
 * STUN_RESULT_NO_SPACE. The message is built into `transaction->message`
 * once, as for stun_agent_request.
 *
 * Binding one buffer to two transactions that are in flight at the same time
 * is undefined.
 *
 * On any error the view is unchanged (its bytes unspecified).
 *
 * The application should poll the agent afterwards, see stun_agent_poll.
 *
 * @param[in]     agent         The agent to ask
 * @param[in,out] transaction   An initialized transaction to carry this answer
 * @param[in]     request       The received request to answer
 * @param[in]     count         How many of `attributes` to send, which may be 0
 *                              with `attributes` null
 * @param[in]     attributes    The attributes, in the order they're sent
 *
 * @returns STUN_RESULT_OK on success, otherwise:
 *          - STUN_RESULT_INVALID: `transaction` is already in flight on this
 *            agent, `request` isn't a request, or an attribute type it can't
 *            build
 *          - STUN_RESULT_NO_SPACE: the answer doesn't fit in
 *            `transaction->message` (the whole buffer only right after
 *            stun_transaction_init)
 */
STUN_NODISCARD stun_result_t
stun_agent_success_response(stun_agent_t *agent,
                            stun_transaction_t *transaction,
                            stun_message_t const *request,
                            size_t count,
                            stun_attribute_t const attributes[]);

/**
 * @brief Answer a received request with an error response
 *
 * As stun_agent_success_response, with STUN_CLASS_ERROR instead.
 *
 * @param[in]     agent         The agent to ask
 * @param[in,out] transaction   An initialized transaction to carry this answer
 * @param[in]     request       The received request to answer
 * @param[in]     count         How many of `attributes` to send, which may be 0
 *                              with `attributes` null
 * @param[in]     attributes    The attributes, in the order they're sent
 *
 * @returns STUN_RESULT_OK on success, otherwise the same categories as
 * stun_agent_success_response
 */
STUN_NODISCARD stun_result_t
stun_agent_error_response(stun_agent_t *agent,
                          stun_transaction_t *transaction,
                          stun_message_t const *request,
                          size_t count,
                          stun_attribute_t const attributes[]);

/**
 * @brief Cancel a transaction, stopping it from getting any more events
 *
 * Unlinks the transaction from the agent's list. After this call, the
 * transaction gets no more events (no RESPONSE, FAILURE, or retransmissions),
 * and both the transaction and its buffer may be re-initialized and reused
 * once the caller's own sends of them are done, see stun_transaction_t.
 * Does nothing if the transaction isn't in flight.
 *
 * @param[in]     agent       The agent managing the transaction
 * @param[in,out] transaction The transaction to cancel
 */
void stun_agent_cancel(stun_agent_t *agent, stun_transaction_t *transaction);

/**
 * @brief Why a request ended without a response, see STUN_EVENT_FAILURE
 */
typedef enum stun_failure {
  /// The server didn't answer in time
  STUN_FAILURE_TIMEOUT,
  /// The server's answer couldn't be used, e.g. it had no address
  STUN_FAILURE_INVALID_RESPONSE,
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
    /// Send the message described by `send`, a request, an indication or an
    /// answer, where the transaction goes (e.g. as its ctx records)
    STUN_EVENT_SEND = 0,
    /// The server answered request `response.transaction` with
    /// `response.message`
    STUN_EVENT_RESPONSE,
    /// Request `failure.transaction` ended without a response for
    /// `failure.reason`
    STUN_EVENT_FAILURE,
    /// A peer sent `indication.message`, which answers nothing
    STUN_EVENT_INDICATION,
    /// A peer sent `request.message`; answer it with
    /// stun_agent_success_response or stun_agent_error_response. Every copy
    /// of a retransmitted request gives its own event.
    STUN_EVENT_REQUEST,
  } type;
  union {
    struct {
      /// Send `transaction->message`. For a request, if sending fails it's fine
      /// to just drop it, the retransmission is already scheduled. A failed
      /// indication or answer send is lost.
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
 * Returns STUN_EVENT_SEND, STUN_EVENT_FAILURE for a request nobody answered,
 * or nothing when there's nothing to do. Call this until it returns nothing
 * whenever something happens: a datagram arrived, the deadline passed or a
 * message was queued. Then wait until stun_agent_deadline or the next
 * datagram.
 *
 * A SEND's `transaction->message` stays as the agent left it until the caller
 * re-initializes or reuses the transaction, see stun_transaction_t.
 *
 * @param[in] agent The agent to advance
 * @param[in] now   The current time
 *
 * @returns The next event to handle, or nothing if there's nothing to do
 */
STUN_NODISCARD stun_optional_event_t stun_agent_poll(stun_agent_t *agent,
                                                     stun_time_ms_t now);

/**
 * @brief Hand a received datagram to the agent and get back its event
 *
 * Returns STUN_EVENT_REQUEST for a valid request, STUN_EVENT_RESPONSE,
 * STUN_EVENT_INDICATION, or STUN_EVENT_FAILURE for a response that can't be
 * used. Empty if the datagram is ignored (not STUN, an invalid indication or
 * request, not answering a request in flight, etc.). Responses are matched by
 * transaction ID whatever their source; the first answer to a request decides
 * it.
 *
 * May be called any number of times before polling, and at any time. The
 * event's attributes can be read until the next stun_agent_receive or
 * stun_agent_end on that agent, and only while `data` is kept, since they
 * point into it. Polling doesn't affect them.
 *
 * Receive everything there is before polling, so that a response already there
 * isn't failed for its deadline.
 *
 * @param[in] agent The agent to update
 * @param[in] size  The size of `data`
 * @param[in] data  The datagram's payload
 *
 * @returns The event the datagram gives, or empty if it's ignored
 */
STUN_NODISCARD stun_optional_event_t stun_agent_receive(stun_agent_t *agent,
                                                        size_t size,
                                                        uint8_t const data[]);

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

#ifdef __cplusplus
}
#endif
