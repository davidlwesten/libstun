#pragma once

#include <byo/stun/stun.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  /// The size of the key stun_long_term_key derives
  STUN_LONG_TERM_KEY_SIZE = 16,
};

/**
 * @brief The key for long-term credentials, MD5(username ":" realm ":"
 *        password)
 *
 * Pass it as integrity_key to the send calls and to stun_integrity_check.
 * All three are already prepared with OpaqueString, as the short-term
 * password is.
 *
 * @param[in]  username The USERNAME value
 * @param[in]  realm    The REALM value the server sent
 * @param[in]  password The user's password, prepared
 * @param[out] key      Where the STUN_LONG_TERM_KEY_SIZE bytes go
 */
void stun_long_term_key(stun_const_view_t username,
                        stun_const_view_t realm,
                        stun_const_view_t password,
                        uint8_t key[STUN_LONG_TERM_KEY_SIZE]);

/**
 * @brief A short-term credential, one per username and password
 *
 * The application fills both members in and keeps the bytes they borrow
 * valid while the client is in use. An answer finds its client through
 * the transaction's ctx, which nothing here reads or writes.
 */
typedef struct stun_auth_client {
  /// The USERNAME to send
  stun_const_view_t username;
  /// The password to sign requests with, and check their answers with
  stun_const_view_t password;
} stun_auth_client_t;

/**
 * @brief Send a request carrying `client`'s USERNAME, signed with its
 *        password
 *
 * The request carries USERNAME, then the caller's attributes. Its answer
 * may not be used until stun_auth_client_response says it may.
 *
 * The attributes are read only during the call, and the transaction's
 * buffer is their only limit, as in stun_agent_request.
 *
 * @param[in]     client      The credential to send and sign with
 * @param[in]     agent       The agent to send through
 * @param[in,out] transaction An initialized transaction that isn't in flight
 * @param[in]     method      The request's method
 * @param[in]     count       How many attributes, 0 with `attributes` null
 * @param[in]     attributes  The attributes to send
 *
 * @returns STUN_RESULT_OK, or
 *          - STUN_RESULT_INVALID: the password is empty, which could sign
 *            nothing worth checking
 *          - as stun_agent_request otherwise
 */
STUN_NODISCARD stun_result_t
stun_auth_client_request(stun_auth_client_t const *client,
                         stun_agent_t *agent,
                         stun_transaction_t *transaction,
                         stun_method_type_t method,
                         size_t count,
                         stun_attribute_t const attributes[]);

/** @brief What a response to a signed request did at its integrity check */
typedef enum stun_auth_verdict {
  /// MESSAGE-INTEGRITY was there and checked with the password
  STUN_AUTH_VERIFIED,
  /// It was absent, or didn't check with the password
  STUN_AUTH_INTEGRITY,
} stun_auth_verdict_t;

/**
 * @brief Whether a response to a request `client` sent can be trusted
 *
 * Nothing taken from the response may be used until this says
 * STUN_AUTH_VERIFIED: an answer forged wholesale would look entirely
 * normal otherwise, which is what the check is for. An empty password is
 * always STUN_AUTH_INTEGRITY, since an HMAC with an empty key is one
 * anyone can compute.
 *
 * A response this turns down ends the request, unless the application puts
 * it back in flight with stun_agent_resume: RFC 8489 wants that over an
 * unreliable transport, where one forged answer would otherwise end a
 * working request, and the request ended over a reliable one. The library
 * doesn't know which one it's on, so this doesn't either.
 *
 * Indications are never checked: they carry no credentials.
 *
 * @param[in] client     The client whose request this answers
 * @param[in] message    The response, from its event
 * @param[in] attributes Its attributes, from its event; this walks a copy,
 *                       so the caller's walk still starts at the first
 *
 * @returns STUN_AUTH_VERIFIED or STUN_AUTH_INTEGRITY
 */
STUN_NODISCARD stun_auth_verdict_t
stun_auth_client_response(stun_auth_client_t const *client,
                          stun_message_t message,
                          stun_attribute_iterator_t const *attributes);

/**
 * @brief The USERNAME a request was authenticated under, the first one it
 *        carries
 *
 * A later one proves nothing. False says the request carries no USERNAME
 * or no MESSAGE-INTEGRITY, and so authenticates nothing: answer it with
 * 400, through stun_auth_server_reject.
 *
 * @param[in]  message    The request, from its event
 * @param[in]  attributes Its attributes, from its event; this walks a copy,
 *                        so the caller's walk still starts at the first
 * @param[out] username   The first USERNAME, borrowed from the datagram
 *                        for as long as the event's attributes are
 *
 * @returns Whether the request carries both
 */
STUN_NODISCARD bool
stun_auth_request_username(stun_message_t message,
                           stun_attribute_iterator_t const *attributes,
                           stun_const_view_t *username);

/**
 * @brief Whether a request's MESSAGE-INTEGRITY checks with `key`, which
 *        the application looked up for its username
 *
 * An empty key never checks, since an HMAC with an empty key is one anyone
 * can compute. False is answered with 401, through
 * stun_auth_server_reject. A request this accepted is answered like any
 * other, with the same key: stun_agent_success_response or
 * stun_agent_error_response.
 *
 * @param[in] message    The request, from its event
 * @param[in] attributes Its attributes, from its event; this walks a copy,
 *                       so the caller's walk still starts at the first
 * @param[in] key        The looked-up key, empty when the username has none
 *
 * @returns Whether the request is authenticated
 */
STUN_NODISCARD bool
stun_auth_request_check(stun_message_t message,
                        stun_attribute_iterator_t const *attributes,
                        stun_const_view_t key);

/**
 * @brief Answer `message` with an unsigned error response carrying
 *        ERROR-CODE `error`
 *
 * For the requests the two checks above turned down, with 400 or 401:
 * signing an answer speaks with an established identity, which a rejected
 * request established none. The answer carries ERROR-CODE `error` and
 * nothing else.
 *
 * @param[in]     agent       The agent the request came in on
 * @param[in,out] transaction An initialized transaction that isn't in flight
 * @param[in]     message     The request to answer, from its event
 * @param[in]     error       The ERROR-CODE to answer with
 *
 * @returns As stun_agent_error_response
 */
STUN_NODISCARD stun_result_t
stun_auth_server_reject(stun_agent_t *agent,
                        stun_transaction_t *transaction,
                        stun_message_t const *message,
                        uint16_t error);

typedef struct stun_auth_credentials {
  stun_const_view_t username;
  stun_const_view_t password;
} stun_auth_credentials_t;

/**
 * @brief An accepted request, with what answering it needs
 *
 * It may be copied and answered later, after further receives too. Its
 * `attributes` borrow from the datagram that carried them and are valid
 * only until the next stun_auth_agent_receive; the key's bytes, which the
 * application owns, must stay valid until the request is answered.
 */
typedef struct stun_auth_request {
  stun_message_t message;
  stun_attribute_iterator_t *attributes;
  /// Signs the answer, empty for an unsigned one
  stun_const_view_t key;
} stun_auth_request_t;

/**
 * @brief A rejected request, only to be passed to stun_auth_agent_reject
 *
 * It may be copied and answered later too. It isn't authenticated: nothing
 * in it is to be used but its method, which says whether to answer at
 * all: RFC 8489 drops a request for an unsupported method, rejected or
 * not. The answer stun_auth_agent_reject gives is otherwise all there is.
 */
typedef struct stun_auth_reject {
  stun_message_t message;
  /// The error code to answer with
  uint16_t error;
} stun_auth_reject_t;

/**
 * @brief How the auth agent asks the application for credentials, see
 *        stun_auth_agent_t
 *
 * An empty key means there is none, as an empty integrity_key does on the
 * stun_agent_t send calls. A null function leaves the agent without that
 * role, as stun_auth_agent_receive says. The server key's bytes must stay
 * valid for as long as a request accepted with it may still be answered;
 * the client key's only until the next call on the auth agent.
 */
typedef struct stun_auth_lookup {
  /// Passed to both functions
  void *ctx;
  /// The key `transaction` was signed with, empty if it wasn't signed
  stun_const_view_t (*client)(void *ctx, stun_transaction_t const *transaction);
  /// The key for `username`, empty to reject the request with 401
  stun_const_view_t (*server)(void *ctx, stun_const_view_t username);
} stun_auth_lookup_t;

/** @brief Why a request ended without a response */
typedef enum stun_auth_failure {
  /// No answer came in time
  STUN_AUTH_FAILURE_TIMEOUT,
  /// An answer came that failed its integrity check, or that there was
  /// no key to check with, see stun_auth_agent_resume
  STUN_AUTH_FAILURE_INTEGRITY,
} stun_auth_failure_t;

/**
 * @brief Something the application has to handle, see stun_auth_agent_poll
 *        and stun_auth_agent_receive
 *
 * Later versions may add event types, so ignore any you don't know, e.g.
 * with a default case.
 */
typedef struct stun_auth_event {
  enum {
    /// Send `send.transaction->message`, as stun_event_t's
    STUN_AUTH_EVENT_SEND = 0,
    /// Request `response.transaction` got `response.message`; a response
    /// reaches it only after a check that passed, one that didn't ends
    /// the request with FAILURE
    STUN_AUTH_EVENT_RESPONSE,
    /// `failure.transaction` ended without a response, as stun_event_t's
    /// does; `failure.reason` is why, and stun_auth_agent_resume can put
    /// an STUN_AUTH_FAILURE_INTEGRITY back in flight
    STUN_AUTH_EVENT_FAILURE,
    /// A peer sent `indication.message`, as stun_event_t's. Indications
    /// carry no credentials and are never authenticated, whatever the
    /// lookups: what one says can't be trusted.
    STUN_AUTH_EVENT_INDICATION,
    /// A peer sent `request.message`, authenticated when a server role took
    /// credentials; answer it with stun_auth_agent_success_response or
    /// stun_auth_agent_error_response, passing the request. Every copy of a
    /// retransmitted request gives its own event. Only the username handed
    /// to lookup.server was authenticated: a request can carry further
    /// USERNAMEs, which prove nothing, so use the one you were asked for.
    STUN_AUTH_EVENT_REQUEST,
    /// A request came that fails the credential checks; answer it with
    /// stun_auth_agent_reject, passing `reject`. Without credentials that
    /// check its MESSAGE-INTEGRITY there's no telling who sent it, or even
    /// whether a real peer did, so nothing in it is to be used but its
    /// method: RFC 8489 drops a request for an unsupported method without
    /// answering, rejected or not.
    STUN_AUTH_EVENT_REJECT,
  } type;
  union {
    struct {
      /// If sending fails, a request's retransmission is already scheduled;
      /// an indication or answer is lost
      stun_transaction_t *transaction;
    } send;
    struct {
      stun_transaction_t *transaction;
      /// A success or error response, see its `message_class`
      stun_message_t message;
      /// Starts at the first attribute the checks read. Borrows from the
      /// received datagram until the next stun_auth_agent_receive.
      stun_attribute_iterator_t *attributes;
    } response;
    struct {
      stun_transaction_t *transaction;
      /// Why the request ended
      stun_auth_failure_t reason;
    } failure;
    struct {
      stun_message_t message;
      stun_attribute_iterator_t *attributes;
    } indication;
    /// STUN_AUTH_EVENT_REQUEST carries the accepted request
    stun_auth_request_t request;
    /// STUN_AUTH_EVENT_REJECT carries the one the checks turned down
    stun_auth_reject_t reject;
  };
} stun_auth_event_t;

typedef struct stun_optional_auth_event {
  bool has_value;
  stun_auth_event_t value;
} stun_optional_auth_event_t;

/**
 * @brief An agent that adds and checks short-term credentials; caller-
 *        owned
 *
 * The application sets both members itself and doesn't change them while
 * the auth agent is in use; `agent` outlives it. Like stun_agent_t, it
 * has no locks: calls that use the same auth agent, or read its events'
 * attributes, must not overlap.
 *
 * While an application has credentials it uses these calls instead of
 * stun_agent_request, stun_agent_receive, stun_agent_poll and the answer
 * calls, so the checks happen instead of being advised. `agent` stays
 * reachable for indications only, and takes no other use.
 */
typedef struct stun_auth_agent {
  /// The agent to wrap, which outlives this one
  stun_agent_t *agent;
  /// How to find credentials
  stun_auth_lookup_t lookup;
} stun_auth_agent_t;

/**
 * @brief Advance the wrapped agent and get the next event
 *
 * As stun_agent_poll: SEND passes through, and a request that ends with no
 * usable answer comes as STUN_AUTH_EVENT_FAILURE with
 * STUN_AUTH_FAILURE_TIMEOUT.
 *
 * @param[in] auth The auth agent to advance
 * @param[in] now  The current time
 *
 * @returns The next event, or nothing if there's nothing to do
 */
STUN_NODISCARD stun_optional_auth_event_t
stun_auth_agent_poll(stun_auth_agent_t *auth, stun_time_ms_t now);

/**
 * @brief Hand a received datagram to the wrapped agent and get its event
 *
 * As stun_agent_receive, with the credential checks:
 *
 * - SEND, INDICATION and failures pass through.
 * - A response is checked with lookup.client's key. A non-empty one: a
 *   RESPONSE only with a MESSAGE-INTEGRITY that checks with it. An empty
 *   one, or no client function: RESPONSE as it is when its request wasn't
 *   signed; a signed request's answers, unverifiable without the key,
 *   can't be trusted either. One ends the request at once with
 *   STUN_AUTH_EVENT_FAILURE and STUN_AUTH_FAILURE_INTEGRITY: RFC 8489
 *   wants it ended over a reliable transport and kept going over an
 *   unreliable one, and the library doesn't know which it is on, so
 *   stun_auth_agent_resume is the application's call.
 * - With lookup.server, a request without USERNAME or without
 *   MESSAGE-INTEGRITY comes as STUN_AUTH_EVENT_REJECT with 400, and one
 *   whose username has no key or whose check fails with 401. Of several
 *   USERNAMEs the first is the one that counts. A REJECT shows no
 *   attributes: it isn't authenticated. Other requests come as REQUEST,
 *   authenticated. No server function: REQUEST as it is.
 *
 * The REQUEST and REJECT events carry in `request` all the answer calls
 * need, and a request stays answerable after further receives.
 *
 * The event's attributes point into `data`: readable while `data` is kept
 * and until the next stun_auth_agent_receive or stun_agent_end on the
 * wrapped agent, as with stun_agent_receive.
 *
 * @param[in] auth The auth agent to hand it to
 * @param[in] size The size of `data`
 * @param[in] data The datagram's payload
 *
 * @returns The event, or nothing if the datagram is ignored, as
 *          stun_agent_receive
 */
STUN_NODISCARD stun_optional_auth_event_t
stun_auth_agent_receive(stun_auth_agent_t *auth, stun_const_view_t data);

/**
 * @brief Send a request, signed with `credentials` when there are any
 *
 * Without credentials this is an unsigned stun_agent_request. With them the
 * request carries USERNAME, then the caller's attributes, and is signed
 * with the password. An empty password is refused: nothing could check a
 * request signed with it.
 *
 * Checking the response asks lookup.client for this password when it
 * arrives, so keep a way to find it again through the transaction's ctx,
 * which the auth agent never reads or writes. With no lookup.client there
 * would be no way to check the answer, so credentials are refused.
 *
 * The attributes are sent in the order given and only read during the call,
 * like stun_agent_request's; the transaction's buffer is the only limit on
 * how many there are.
 *
 * @param[in]     auth        The auth agent to send through
 * @param[in,out] transaction An initialized transaction that isn't in flight
 * @param[in]     credentials The username and non-empty password to send
 *                            and sign with, or nullptr to send unsigned
 * @param[in]     method      The request's method
 * @param[in]     count       How many attributes, 0 with `attributes` null
 * @param[in]     attributes  The attributes to send
 *
 * @returns STUN_RESULT_OK, or
 *          - STUN_RESULT_INVALID: `credentials` has an empty password, or
 *            there is no lookup.client to check the answer with
 *          - as stun_agent_request otherwise
 */
STUN_NODISCARD stun_result_t
stun_auth_agent_request(stun_auth_agent_t *auth,
                        stun_transaction_t *transaction,
                        stun_auth_credentials_t const *credentials,
                        stun_method_type_t method,
                        size_t count,
                        stun_attribute_t const attributes[]);

/**
 * @brief Answer `request` with success
 *
 * Signs with the key that checked the request; one that came with no
 * server role, and so with no key, is answered unsigned.
 *
 * @param[in]     auth        The auth agent whose request is being answered
 * @param[in,out] transaction An initialized transaction that isn't in flight
 * @param[in]     request     The request to answer, from a REQUEST event
 * @param[in]     count       How many attributes, 0 with `attributes` null
 * @param[in]     attributes  The attributes to send
 *
 * @returns STUN_RESULT_OK, or
 *          - as stun_agent_success_response otherwise
 */
STUN_NODISCARD stun_result_t
stun_auth_agent_success_response(stun_auth_agent_t *auth,
                                 stun_transaction_t *transaction,
                                 stun_auth_request_t const *request,
                                 size_t count,
                                 stun_attribute_t const attributes[]);

/**
 * @brief Answer `request` with an error response
 *
 * As stun_auth_agent_success_response, with an error response instead.
 *
 * @param[in]     auth        The auth agent whose request is being answered
 * @param[in,out] transaction An initialized transaction that isn't in flight
 * @param[in]     request     The request to answer, from a REQUEST event
 * @param[in]     count       How many attributes, 0 with `attributes` null
 * @param[in]     attributes  The attributes to send
 *
 * @returns As stun_auth_agent_success_response
 */
STUN_NODISCARD stun_result_t
stun_auth_agent_error_response(stun_auth_agent_t *auth,
                               stun_transaction_t *transaction,
                               stun_auth_request_t const *request,
                               size_t count,
                               stun_attribute_t const attributes[]);

/**
 * @brief Answer the request REJECT turned down, with the error it was
 *        rejected for
 *
 * The answer carries `reject`'s ERROR-CODE, 400 or 401, and isn't signed:
 * it says the credentials didn't work.
 *
 * @param[in]     auth        The auth agent whose request was rejected
 * @param[in,out] transaction An initialized transaction that isn't in flight
 * @param[in]     reject      The request to reject, from a REJECT event
 *
 * @returns STUN_RESULT_OK, or
 *          - as stun_agent_error_response otherwise
 */
STUN_NODISCARD stun_result_t
stun_auth_agent_reject(stun_auth_agent_t *auth,
                       stun_transaction_t *transaction,
                       stun_auth_reject_t const *reject);

/**
 * @brief Put a request whose answer couldn't be trusted back in flight
 *
 * Only for the transaction of a STUN_AUTH_EVENT_FAILURE whose reason is
 * STUN_AUTH_FAILURE_INTEGRITY, before it is initialized again or used for
 * anything else. Its message, transaction ID and schedule are as they
 * were: retransmission carries on from where it was, and a good answer
 * afterwards is still a RESPONSE.
 *
 * Over an unreliable transport RFC 8489 requires resuming: without it,
 * one forged answer ends the request. Over a reliable one it requires the
 * request to end, so don't resume. A resumed request that gets no better
 * answer ends with STUN_AUTH_FAILURE_TIMEOUT; RFC 8489 wants integrity
 * reported then, so an application that resumes should remember it did.
 *
 * @param[in]     auth        The auth agent driving the request
 * @param[in,out] transaction The request to put back in flight
 */
void stun_auth_agent_resume(stun_auth_agent_t *auth,
                            stun_transaction_t *transaction);

#ifdef __cplusplus
}
#endif
