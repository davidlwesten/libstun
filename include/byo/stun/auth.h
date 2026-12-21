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
 * An empty password gives STUN_RESULT_INVALID and writes nothing: the
 * key it would derive is one anyone who knows the username can compute.
 *
 * @param[in]  username The USERNAME value
 * @param[in]  realm    The REALM value the server sent
 * @param[in]  password The user's password, prepared
 * @param[out] key      Where the STUN_LONG_TERM_KEY_SIZE bytes go
 * @return STUN_RESULT_OK once the key is written, STUN_RESULT_INVALID
 *         for an empty password
 */
STUN_NODISCARD stun_result_t
stun_long_term_key(stun_const_view_t username,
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
 * @param[in] attributes Its attributes, from its event, not walked yet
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
 * @param[in]  attributes Its attributes, from its event, not walked yet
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
 * @param[in] attributes Its attributes, from its event, not walked yet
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

#ifdef __cplusplus
}
#endif
