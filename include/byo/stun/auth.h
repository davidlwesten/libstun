#pragma once

#include <byo/stun/stun.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  /// The size of the key the MD5 password algorithm derives
  STUN_LONG_TERM_KEY_MD5_SIZE = 16,
  /// The size of the key the SHA-256 password algorithm derives, the
  /// largest
  STUN_LONG_TERM_KEY_SHA256_SIZE = 32,
};

/**
 * @brief The key for long-term credentials, the password algorithm's hash
 *        of username ":" realm ":" password
 *
 * Pass it as the key of a stun_integrity_t to the send calls, and to
 * stun_integrity_check or stun_integrity_sha256_check: either HMAC takes a
 * key of either size. All three are used byte for byte, with no Unicode
 * normalization. An empty password derives no key: anyone who knows the
 * username could compute it.
 *
 * @param[in]  algorithm STUN_PASSWORD_ALGORITHM_MD5 or
 *                       STUN_PASSWORD_ALGORITHM_SHA256
 * @param[in]  username  The USERNAME value
 * @param[in]  realm     The REALM value the server sent
 * @param[in]  password  The user's password
 * @param[out] key       Where the key goes, STUN_LONG_TERM_KEY_MD5_SIZE or
 *                       STUN_LONG_TERM_KEY_SHA256_SIZE bytes of it
 * @param[out] size      The key's size
 * @return STUN_RESULT_OK once the key is written, STUN_RESULT_INVALID
 *         for an empty password or another algorithm
 */
STUN_NODISCARD stun_result_t
stun_long_term_key(stun_password_algorithm_t algorithm,
                   stun_const_view_t username,
                   stun_const_view_t realm,
                   stun_const_view_t password,
                   uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE],
                   size_t *size);

/** @brief What one of the auth calls made of the credentials a message
 *        carries */
typedef enum stun_auth_verdict {
  /// MESSAGE-INTEGRITY was there and checked: the message may be used
  STUN_AUTH_VERIFIED,
  /// A response's MESSAGE-INTEGRITY was absent, or didn't check
  STUN_AUTH_UNVERIFIED,
  /// A request's MESSAGE-INTEGRITY came without the credentials that go
  /// with it; to a client, the server's 400
  STUN_AUTH_BAD_REQUEST,
  /// A request nothing authenticated; to a long-term client, a 401 with
  /// nothing new to retry under
  STUN_AUTH_UNAUTHENTICATED,
  /// A request's NONCE isn't the server's, or has expired
  STUN_AUTH_STALE_NONCE,
  /// A challenge taught the client a new realm or nonce: send again
  STUN_AUTH_RETRY,
  /// A learned realm or nonce didn't fit the buffer lent for it, and
  /// nothing was learned
  STUN_AUTH_NO_SPACE,
} stun_auth_verdict_t;

/**
 * @brief The first USERNAME a request carries, to look its key up under
 *
 * It proves nothing until the check the key goes to says
 * STUN_AUTH_VERIFIED.
 *
 * @param[in]  attributes The request's attributes, from its event, not
 *                        walked yet
 * @param[out] username   The first USERNAME, borrowed from the datagram
 *                        for as long as the event's attributes are
 *
 * @returns Whether the request carries a USERNAME
 */
STUN_NODISCARD bool
stun_auth_username(stun_attribute_iterator_t const *attributes,
                   stun_const_view_t *username);

/**
 * @brief A short-term credential, one per username and password
 *
 * The application fills all three members in and keeps the bytes they
 * borrow valid while the client is in use. An answer finds its client
 * through the transaction's ctx.
 */
typedef struct stun_auth_short_term_client {
  /// The USERNAME to send
  stun_const_view_t username;
  /// The password to sign requests with, and check their answers with
  stun_const_view_t password;
  /// The HMAC its requests are signed with, and their answers must be:
  /// the one the server uses, which MESSAGE-INTEGRITY is for older ones
  stun_integrity_algorithm_t algorithm;
} stun_auth_short_term_client_t;

/**
 * @brief Send a request carrying `client`'s USERNAME, signed with its
 *        password and algorithm
 *
 * USERNAME is written after the body's attributes, so the body must not
 * carry one of its own. The answer may not be used until
 * stun_auth_short_term_client_check says STUN_AUTH_VERIFIED.
 *
 * @param[in]     client      The credential to send and sign with
 * @param[in]     agent       The agent to send through
 * @param[in,out] transaction A transaction that isn't in flight
 * @param[in]     method      The request's method
 * @param[in]     retransmit  How the request is retransmitted
 * @param[in,out] body        The body stun_transaction_init returned for
 *                            `transaction`
 *
 * @returns STUN_RESULT_OK, or
 *          - STUN_RESULT_INVALID: the password is empty, or the algorithm
 *            unknown; nothing is written or sent
 *          - as stun_message_builder_write and stun_agent_request otherwise
 */
STUN_NODISCARD stun_result_t
stun_auth_short_term_client_request(stun_auth_short_term_client_t const *client,
                                    stun_agent_t *agent,
                                    stun_transaction_t *transaction,
                                    stun_method_type_t method,
                                    stun_retransmit_config_t retransmit,
                                    stun_message_builder_t *body);

/**
 * @brief Whether a response to a request `client` sent can be trusted
 *
 * Nothing taken from the response may be used until this says
 * STUN_AUTH_VERIFIED. An empty password never verifies, and neither does an
 * answer signed with the other algorithm, signed with both, or with a
 * truncated MESSAGE-INTEGRITY-SHA256. A response this
 * turns down ends the request; over an unreliable transport the
 * application may put it back in flight with stun_agent_resume, so that
 * one forged answer can't end a working request.
 *
 * @param[in] client     The client whose request this answers
 * @param[in] attributes The response's attributes, from its event, not
 *                       walked yet
 *
 * @returns STUN_AUTH_VERIFIED or STUN_AUTH_UNVERIFIED
 */
STUN_NODISCARD stun_auth_verdict_t
stun_auth_short_term_client_check(stun_auth_short_term_client_t const *client,
                                  stun_attribute_iterator_t const *attributes);

/**
 * @brief How a request stands against `key`, which the application looked
 *        up for its username
 *
 * MESSAGE-INTEGRITY-SHA256 is checked when the request carries it, at its
 * full size, else MESSAGE-INTEGRITY. A request this verifies is answered
 * like any other, signed with `integrity`: stun_agent_success_response or
 * stun_agent_error_response. Any other is answered with
 * stun_auth_short_term_server_reject.
 *
 * @param[in]  attributes The request's attributes, from its event, not
 *                        walked yet
 * @param[in]  key        The looked-up key, empty when the username has
 *                        none
 * @param[out] integrity  What to sign the answer with: `key` and the
 *                        algorithm the request was checked with, set for
 *                        STUN_AUTH_VERIFIED only
 *
 * @returns - STUN_AUTH_BAD_REQUEST: no USERNAME, or neither integrity
 *            attribute
 *          - STUN_AUTH_UNAUTHENTICATED: the one checked doesn't check with
 *            the key, an empty one checking nothing
 *          - STUN_AUTH_VERIFIED: it checks
 */
STUN_NODISCARD stun_auth_verdict_t
stun_auth_short_term_server_check(stun_attribute_iterator_t const *attributes,
                                  stun_const_view_t key,
                                  stun_integrity_t *integrity);

/**
 * @brief Answer a request the short-term check turned down, unsigned
 *
 * STUN_AUTH_BAD_REQUEST is answered with 400, STUN_AUTH_UNAUTHENTICATED
 * with 401. ERROR-CODE is written after the body's attributes, so the
 * body may carry attributes of its own, e.g. a SOFTWARE, but not an
 * ERROR-CODE.
 *
 * @param[in]     agent       The agent the request came in on
 * @param[in,out] transaction A transaction that isn't in flight
 * @param[in,out] body        The body stun_transaction_init returned for
 *                            `transaction`
 * @param[in]     message     The request to answer, from its event
 * @param[in]     verdict     The check's verdict
 *
 * @returns STUN_RESULT_INVALID for any other verdict, or as
 *          stun_agent_error_response
 */
STUN_NODISCARD stun_result_t
stun_auth_short_term_server_reject(stun_agent_t *agent,
                                   stun_transaction_t *transaction,
                                   stun_message_builder_t *body,
                                   stun_message_t const *message,
                                   stun_auth_verdict_t verdict);

/** @brief The password algorithms a long-term server offers, each a bit
 *         of a set */
enum {
  STUN_AUTH_ALGORITHM_SHA256 = 1 << 0,
  STUN_AUTH_ALGORITHM_MD5 = 1 << 1,
};

/**
 * @brief A long-term server: what it challenges with, and what its
 *        nonces are keyed with
 *
 * The application fills all of it in and keeps the bytes the two views
 * borrow valid while the server is in use. With no algorithms it's a
 * legacy server: MD5 keys and MESSAGE-INTEGRITY, as RFC 5389 has it. With
 * some, its challenges list them in PASSWORD-ALGORITHMS, SHA-256 first, as
 * RFC 8489 keeps MD5 for legacy systems, and a request that uses one is
 * answered with MESSAGE-INTEGRITY-SHA256; a client that doesn't is still
 * served as a legacy one. Changing the algorithms
 * makes the nonces handed out before stale.
 */
typedef struct stun_auth_long_term_server {
  /// The REALM this server's challenges carry
  stun_const_view_t realm;
  /// Random bytes its NONCEs are made and checked with, never a
  /// credential: every challenge hands out an HMAC under it. Must not be
  /// empty
  stun_const_view_t secret;
  /// How long the NONCEs its challenges carry stay valid; must be
  /// positive
  stun_duration_ms_t lifetime;
  /// The password algorithms it offers, STUN_AUTH_ALGORITHM_* bits; none
  /// for a legacy server
  uint8_t algorithms;
} stun_auth_long_term_server_t;

/**
 * @brief How a long-term server finds a user's key
 *
 * Called by the check once the request has a USERNAME, REALM and NONCE,
 * and an algorithm from the server's offer, or MD5 from a legacy client.
 * Like the username, the algorithm proves nothing until the check says
 * STUN_AUTH_VERIFIED.
 */
typedef struct stun_auth_key_lookup {
  /// Writes the key `username` has under `algorithm` into `key`, as
  /// stun_long_term_key derives it with the server's realm, or a stored
  /// one that came from that, and its size into `size`, at most
  /// STUN_LONG_TERM_KEY_SHA256_SIZE; false for a user with none
  bool (*fn)(void *ctx,
             stun_const_view_t username,
             stun_password_algorithm_t algorithm,
             uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE],
             size_t *size);
  /// Passed to `fn`
  void *ctx;
} stun_auth_key_lookup_t;

/**
 * @brief How a request to a long-term server stands, against the key
 *        `lookup` finds for its username
 *
 * MESSAGE-INTEGRITY-SHA256 is checked when the request carries it, at its
 * full size, else MESSAGE-INTEGRITY; a request under another REALM fails
 * its HMAC. A request this verifies is answered like any other, signed
 * with `integrity`: stun_agent_success_response or
 * stun_agent_error_response. Any other is answered with
 * stun_auth_long_term_server_reject.
 *
 * @param[in]  server     The long-term server the request came in on
 * @param[in]  attributes The request's attributes, from its event, not
 *                        walked yet
 * @param[in]  lookup     How to find the username's key
 * @param[in]  now        The current time, the agent's clock
 * @param[out] key        Where the key goes, which `integrity` borrows
 * @param[out] integrity  What to sign the answer with, set for
 *                        STUN_AUTH_VERIFIED only: the key, and
 *                        STUN_INTEGRITY_SHA256 for a request that uses the
 *                        server's algorithms, STUN_INTEGRITY_SHA1 for a
 *                        legacy one
 *
 * @returns In the order the checks come in:
 *          - STUN_AUTH_UNAUTHENTICATED: neither integrity attribute
 *          - STUN_AUTH_BAD_REQUEST: no USERNAME, REALM or NONCE to go
 *            with it; or, under a NONCE that offered algorithms, a
 *            PASSWORD-ALGORITHM or PASSWORD-ALGORITHMS without the other,
 *            a PASSWORD-ALGORITHMS other than the server's, or a
 *            PASSWORD-ALGORITHM it doesn't offer
 *          - STUN_AUTH_UNAUTHENTICATED: `lookup` finds no key, or the one
 *            checked doesn't check with it
 *          - STUN_AUTH_STALE_NONCE: the NONCE isn't one the server made
 *            for its algorithms, or has expired
 *          - STUN_AUTH_VERIFIED: it carries everything and it checks
 */
STUN_NODISCARD stun_auth_verdict_t
stun_auth_long_term_server_check(stun_auth_long_term_server_t const *server,
                                 stun_attribute_iterator_t const *attributes,
                                 stun_auth_key_lookup_t lookup,
                                 stun_time_ms_t now,
                                 uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE],
                                 stun_integrity_t *integrity);

/**
 * @brief Answer a request the long-term check turned down, unsigned
 *
 * STUN_AUTH_BAD_REQUEST is answered with 400 alone;
 * STUN_AUTH_UNAUTHENTICATED and STUN_AUTH_STALE_NONCE with 401 and 438,
 * carrying the server's REALM, a fresh NONCE that expires at `now` plus
 * the server's lifetime, and the PASSWORD-ALGORITHMS it offers, if any.
 * These are written after the body's attributes, so the body may carry
 * attributes of its own, e.g. a SOFTWARE, but not an ERROR-CODE, REALM,
 * NONCE or PASSWORD-ALGORITHMS.
 *
 * @param[in]     server      The long-term server the request came in on
 * @param[in]     agent       The agent the request came in on
 * @param[in,out] transaction A transaction that isn't in flight
 * @param[in,out] body        The body stun_transaction_init returned for
 *                            `transaction`
 * @param[in]     message     The request to answer, from its event
 * @param[in]     verdict     The check's verdict
 * @param[in]     now         The current time, the agent's clock
 *
 * @returns STUN_RESULT_INVALID for STUN_AUTH_VERIFIED, or as
 *          stun_agent_error_response
 */
STUN_NODISCARD stun_result_t
stun_auth_long_term_server_reject(stun_auth_long_term_server_t const *server,
                                  stun_agent_t *agent,
                                  stun_transaction_t *transaction,
                                  stun_message_builder_t *body,
                                  stun_message_t const *message,
                                  stun_auth_verdict_t verdict,
                                  stun_time_ms_t now);

/**
 * @brief One set of long-term client credentials, and what the server's
 *        challenges have taught it
 *
 * The application fills in the username and password and lends one buffer
 * for what a challenge teaches: its REALM, NONCE and PASSWORD-ALGORITHMS,
 * kept one after another, whose sizes say how much of the buffer each
 * takes, zero meaning nothing learned yet. The key is derived again for
 * every request and every answer, from that request's own credentials.
 *
 * A challenge listing PASSWORD-ALGORITHMS has the client derive its key
 * with the first of SHA-256 and MD5 on the list, and sign with
 * MESSAGE-INTEGRITY-SHA256 alone. One without the list, from a legacy
 * server, has it derive an MD5 key and sign with MESSAGE-INTEGRITY.
 */
typedef struct stun_auth_long_term_client {
  /// Who it authenticates as
  stun_const_view_t username;
  /// The password the key is derived from, with the learned realm
  stun_const_view_t password;
  /// Where the learned values are kept, its capacity; the contents are the
  /// library's while the client lives. A challenge that doesn't fit
  /// teaches nothing
  stun_view_t learned;
  /// How much of `learned` the REALM, NONCE and PASSWORD-ALGORITHMS take,
  /// in that order; 0 is nothing learned, and for the algorithms a legacy
  /// server
  size_t realm_size;
  size_t nonce_size;
  size_t algorithms_size;
} stun_auth_long_term_client_t;

/**
 * @brief Send a request with long-term credentials, or the body as it
 *        stands until a challenge has taught them
 *
 * With nothing learned the body goes out unsigned, for its 401 to teach
 * the realm and nonce. Otherwise USERNAME, REALM and NONCE are written
 * after the body's attributes, so the body must not carry them, with
 * PASSWORD-ALGORITHMS as learned and the PASSWORD-ALGORITHM chosen from
 * it when the server listed some, and the request goes out signed with
 * stun_long_term_key(algorithm, username, realm, password).
 *
 * @param[in]     client      The credentials and what's been learned
 * @param[in]     agent       The agent to send through
 * @param[in,out] transaction A transaction that isn't in flight
 * @param[in]     method      The request's method
 * @param[in]     retransmit  How the request is retransmitted
 * @param[in,out] body        The body stun_transaction_init returned for
 *                            `transaction`
 *
 * @returns STUN_RESULT_OK, or
 *          - STUN_RESULT_INVALID: the password is empty; nothing is sent
 *          - as stun_message_builder_write and stun_agent_request otherwise
 */
STUN_NODISCARD stun_result_t
stun_auth_long_term_client_request(stun_auth_long_term_client_t const *client,
                                   stun_agent_t *agent,
                                   stun_transaction_t *transaction,
                                   stun_method_type_t method,
                                   stun_retransmit_config_t retransmit,
                                   stun_message_builder_t *body);

/**
 * @brief What a response means to a long-term client
 *
 * A 401 or 438 is a challenge. It retries, storing its REALM, NONCE and
 * PASSWORD-ALGORITHMS, when it carries the first two, non-empty, and has
 * something new: a 401 when its realm differs from the one the request
 * carried, or the request carried none; a 438 when its nonce differs from
 * the one the request carried. Any other challenge is UNAUTHENTICATED, as
 * is one whose NONCE says the server offers password algorithms but that
 * lists none, which is how an attacker stripping them shows, one listing
 * neither SHA-256 nor MD5, and one asking for username anonymity, which
 * this client doesn't do. RETRYs aren't capped here, and the
 * realm is taken as sent: an application that wants a bound, or expects a
 * realm, checks before sending again, on a fresh transaction with the same
 * attributes.
 *
 * Any other response is checked with the key the request's own USERNAME,
 * REALM, PASSWORD-ALGORITHM and the client's password give, read from the
 * transaction's buffer, and with the integrity attribute it was signed
 * with, alone. An unsigned request's answer is UNVERIFIED, as is one whose
 * NONCE says the server offers password algorithms but that lists none. As with
 * stun_auth_short_term_client_check, any verdict but VERIFIED and
 * RETRY may come from a forged answer, and the application may resume the
 * request over an unreliable transport.
 *
 * @param[in,out] client      The credentials, and what's been learned
 * @param[in]     transaction The transaction the request went out on, not
 *                            reused yet
 * @param[in]     message     The response, from its event
 * @param[in]     attributes  The response's attributes, from its event,
 *                            not walked yet
 *
 * @returns STUN_AUTH_RETRY, STUN_AUTH_NO_SPACE when the challenge doesn't
 *          fit the buffers and nothing was stored, STUN_AUTH_BAD_REQUEST
 *          for a 400, STUN_AUTH_UNAUTHENTICATED for a challenge with
 *          nothing new, or STUN_AUTH_VERIFIED / STUN_AUTH_UNVERIFIED
 */
STUN_NODISCARD stun_auth_verdict_t
stun_auth_long_term_client_check(stun_auth_long_term_client_t *client,
                                 stun_transaction_t const *transaction,
                                 stun_message_t message,
                                 stun_attribute_iterator_t const *attributes);

#ifdef __cplusplus
}
#endif
