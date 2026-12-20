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

/** @brief What one of the auth calls made of the credentials a message
 *        carries */
typedef enum stun_auth_verdict {
  /// MESSAGE-INTEGRITY was there and checked with the password
  STUN_AUTH_VERIFIED,
  /// It was absent, or didn't check with the password
  STUN_AUTH_INTEGRITY,
  /// A long-term server's request carries everything it needs and checks
  STUN_AUTH_ACCEPTED,
  /// Its MESSAGE-INTEGRITY came without a USERNAME, REALM or NONCE to go
  /// with it: answer it 400
  STUN_AUTH_BAD_REQUEST,
  /// Nothing authenticated it: the request a long-term server answers
  /// with a 401 challenge
  STUN_AUTH_UNAUTHENTICATED,
  /// Its NONCE isn't one made for the server's secret, or has expired:
  /// answer it 438
  STUN_AUTH_STALE_NONCE,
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

/**
 * @brief A long-term server: what it challenges with, and what its
 *        nonces are keyed with
 *
 * The application fills all three in and keeps the bytes the two views
 * borrow valid while the server is in use. A request comes with nothing
 * verified: the application takes its USERNAME, looks a key up under it
 * as it does for short-term credentials, and hands that to
 * stun_auth_long_term_check.
 *
 * The secret is random bytes of its own, never a password or any other
 * credential: every 401 hands out an HMAC under it to anyone who asks,
 * so a secret somebody can guess is a signature anybody can make. It is
 * normally drawn fresh when the process starts; that costs the nonces it
 * had handed out, and their bearers get challenged again.
 */
typedef struct stun_auth_long_term_server {
  /// The REALM this server's challenges carry
  stun_const_view_t realm;
  /// The random bytes its NONCEs are made and checked with, never a
  /// credential
  stun_const_view_t secret;
  /// How long the NONCEs its challenges carry stay valid, and it must be
  /// positive: at 0 every nonce is stale on arrival, and a reject has no
  /// challenge to send
  stun_time_ms_t lifetime;
} stun_auth_long_term_server_t;

/**
 * @brief The first USERNAME a request carries, which proves nothing yet
 *
 * A later one proves nothing either. This one is unverified until the
 * key looked up under it checks, in stun_auth_long_term_check; false
 * says the request carries no USERNAME.
 *
 * @param[in]  attributes The request's attributes, from its event, not
 *                        walked yet
 * @param[out] username   The first USERNAME, borrowed from the datagram
 *                        for as long as the event's attributes are
 *
 * @returns Whether the request carries a USERNAME
 */
STUN_NODISCARD bool
stun_auth_long_term_username(stun_attribute_iterator_t const *attributes,
                             stun_const_view_t *username);

/**
 * @brief How a request to a long-term server stands, once the
 *        application has looked a key up for its username
 *
 * The key is one stun_long_term_key derived for the username, the
 * server's realm and the user's password, or a stored one that came
 * from that. A REALM other than the server's gets nowhere: the key was
 * derived under the server's, so such a request fails at the HMAC, and
 * there is no separate rule for it.
 *
 * A request this accepts is answered like any other, with the same key:
 * stun_agent_success_response or stun_agent_error_response. One it turns
 * down is answered with stun_auth_long_term_reject, which sends the
 * challenge back.
 *
 * @param[in] server     The long-term server the request came in on
 * @param[in] message    The request, from its event
 * @param[in] attributes Its attributes, from its event, not walked yet
 * @param[in] key        The looked-up key, empty when the username has none
 * @param[in] now        The current time, the agent's clock, for the
 *                       NONCE's expiry
 *
 * @returns The request's outcome, in the order the checks come in:
 *          - STUN_AUTH_UNAUTHENTICATED: no MESSAGE-INTEGRITY at all,
 *            which is what the challenge is for, or one that doesn't
 *            check with the key, an empty one checking nothing
 *          - STUN_AUTH_BAD_REQUEST: MESSAGE-INTEGRITY, but no USERNAME,
 *            REALM or NONCE to go with it
 *          - STUN_AUTH_STALE_NONCE: the NONCE isn't one made for the
 *            server's secret, garbled included, or has expired, and a
 *            server with no secret has made none; a lifetime of 0 makes
 *            every nonce stale on arrival
 *          - STUN_AUTH_ACCEPTED: it carries everything and it checks
 */
STUN_NODISCARD stun_auth_verdict_t
stun_auth_long_term_check(stun_auth_long_term_server_t const *server,
                          stun_message_t message,
                          stun_attribute_iterator_t const *attributes,
                          stun_const_view_t key,
                          stun_time_ms_t now);

/**
 * @brief Answer a request a long-term check turned down, unsigned
 *
 * Signing an answer speaks with an established identity, which a
 * rejected request established none. BAD_REQUEST is answered with
 * ERROR-CODE 400 alone; UNAUTHENTICATED and STALE_NONCE with 401 and
 * 438, each carrying the server's REALM and a fresh NONCE that expires
 * at `now` plus the server's lifetime, so the requester can start over.
 *
 * @param[in]     server      The long-term server the request came in on
 * @param[in]     agent       The agent the request came in on
 * @param[in,out] transaction An initialized transaction that isn't in flight
 * @param[in]     message     The request to answer, from its event
 * @param[in]     outcome     The check's verdict, other than ACCEPTED
 * @param[in]     now         The current time, the agent's clock, for the
 *                            NONCE's expiry
 *
 * @returns STUN_RESULT_INVALID for STUN_AUTH_ACCEPTED, which answers
 *          nothing through here, or for a challenge a server with no
 *          secret, or a lifetime of 0, cannot make its NONCE with, or as
 *          stun_agent_error_response
 */
STUN_NODISCARD stun_result_t
stun_auth_long_term_reject(stun_auth_long_term_server_t const *server,
                           stun_agent_t *agent,
                           stun_transaction_t *transaction,
                           stun_message_t const *message,
                           stun_auth_verdict_t outcome,
                           stun_time_ms_t now);

#ifdef __cplusplus
}
#endif
