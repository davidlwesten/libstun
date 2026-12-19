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
 * @brief An accepted request, with what answering it needs
 *
 * It may be copied and answered later, after further receives too. Its
 * `attributes` borrow from the datagram that carried them and are valid
 * only until the next stun_agent_receive; the key's bytes, which the
 * application owns, must stay valid until the request is answered.
 */
typedef struct stun_auth_request {
  stun_message_t message;
  stun_attribute_iterator_t *attributes;
  /// Signs the answer, empty for an unsigned one
  stun_const_view_t key;
} stun_auth_request_t;

/**
 * @brief A rejected request, only to be passed to stun_auth_server_reject
 *
 * It may be copied and answered later too. It isn't authenticated: nothing
 * in it is to be used but its method, which says whether to answer at
 * all: RFC 8489 drops a request for an unsupported method, rejected or
 * not. The answer stun_auth_server_reject gives is otherwise all there is.
 */
typedef struct stun_auth_reject {
  stun_message_t message;
  /// The error code to answer with
  uint16_t error;
} stun_auth_reject_t;

/**
 * @brief One set of short-term client credentials; caller-owned
 *
 * The application fills both members in and keeps the bytes they point to
 * valid while the client is in use. One client per credential: several
 * can send through the one agent, each checking the answers to the
 * requests its own credential signed. A RESPONSE names only its
 * transaction; finding the client that sent it, through the
 * transaction's ctx or any other map of the application's, is the
 * application's, and the auth code never reads ctx.
 */
typedef struct stun_auth_client {
  /// The USERNAME the requests carry
  stun_const_view_t username;
  /// The password, used as the key: prepared with OpaqueString, which
  /// changes nothing for ASCII
  stun_const_view_t password;
} stun_auth_client_t;

/**
 * @brief What a response to a signed request turned out to be, see
 *        stun_auth_client_response
 *
 * Later versions may add verdicts, so ignore any you don't know, e.g.
 * with a default case.
 */
typedef enum stun_auth_verdict {
  /// MESSAGE-INTEGRITY was there and checked with the password, so the
  /// response can be used
  STUN_AUTH_VERIFIED,
  /// MESSAGE-INTEGRITY was missing or didn't check, so the request is
  /// over unless the application resumes it, see
  /// stun_auth_client_response
  STUN_AUTH_INTEGRITY,
} stun_auth_verdict_t;

/**
 * @brief Send a request signed with the client's credentials
 *
 * The request carries USERNAME, then the caller's attributes, and is
 * signed with the password as the message ends. An empty password is
 * refused: nothing could check a request signed with it.
 *
 * The attributes are sent in the order given and only read during the
 * call, like stun_agent_request's; the transaction's buffer is the only
 * limit on how many there are.
 *
 * @param[in]     client      The credentials to send and sign with
 * @param[in]     agent       The agent to send through
 * @param[in,out] transaction An initialized transaction that isn't in flight
 * @param[in]     method      The request's method
 * @param[in]     count       How many attributes, 0 with `attributes` null
 * @param[in]     attributes  The attributes to send
 *
 * @returns STUN_RESULT_OK, or
 *          - STUN_RESULT_INVALID: `client` has an empty password
 *          - as stun_agent_request otherwise
 */
STUN_NODISCARD stun_result_t
stun_auth_client_request(stun_auth_client_t const *client,
                         stun_agent_t *agent,
                         stun_transaction_t *transaction,
                         stun_method_type_t method,
                         size_t count,
                         stun_attribute_t const attributes[]);

/**
 * @brief Check a response to a request this client signed
 *
 * A response to a signed request carries no trust of its own: nothing it
 * says may be used until this returns STUN_AUTH_VERIFIED. Call it for a
 * RESPONSE whose request `client` sent; requests sent unsigned with
 * stun_agent_request answer no check, and take their answer as it is.
 *
 * STUN_AUTH_INTEGRITY means the request is over, the receive having
 * ended it. Over an unreliable transport RFC 8489 asks that it go on,
 * since one forged answer would otherwise end it, and stun_agent_resume
 * puts it back where it was; over a reliable one it asks that it end. A
 * resumed request that only ever gets answers like this ends with a
 * timeout, so an application that resumed should remember it did.
 *
 * @param[in] client     The client whose credential signed the request
 * @param[in] message    The response's message, from the RESPONSE event
 * @param[in] attributes The response's attributes, from the same event,
 *                       starting at the first; the walk the check makes
 *                       is its own, so this one is untouched
 *
 * @returns STUN_AUTH_VERIFIED, or STUN_AUTH_INTEGRITY
 */
STUN_NODISCARD stun_auth_verdict_t
stun_auth_client_response(stun_auth_client_t const *client,
                          stun_message_t const *message,
                          stun_attribute_iterator_t *attributes);

/**
 * @brief A short-term server role: how to find the key for a username;
 *        caller-owned
 *
 * The application fills both members in, and the bytes `key` returns
 * must stay valid until every request accepted with them is answered.
 * Hand a REQUEST to stun_auth_server_check; a server without credentials
 * does that not, and answers whatever comes.
 */
typedef struct stun_auth_server {
  /// Passed to `key`
  void *ctx;
  /// The key for `username`, empty for none, which rejects with 401
  stun_const_view_t (*key)(void *ctx, stun_const_view_t username);
} stun_auth_server_t;

/**
 * @brief What stun_auth_server_check made of a request: an accepted
 *        `request` to answer, or a `reject` to refuse it with
 */
typedef struct stun_auth_check {
  /// Whether the request passed the credential checks
  bool accepted;
  /// The request to answer, when it did
  stun_auth_request_t request;
  /// The request to reject, when it didn't
  stun_auth_reject_t reject;
} stun_auth_check_t;

/**
 * @brief Check a REQUEST against the server's credentials
 *
 * A request without USERNAME or without MESSAGE-INTEGRITY is rejected
 * with 400; one whose username has no key, or whose MESSAGE-INTEGRITY
 * doesn't check with it, with 401. Of several USERNAMEs the first is the
 * one that counts, and the only one authenticated: the others prove
 * nothing. Nothing else about the request is used before the check.
 *
 * The attributes start at the first; the walk the check makes is its
 * own, so the application's still starts at the first, and they borrow
 * from the datagram until the next stun_agent_receive, as the event's
 * do.
 *
 * @param[in] server     The server role to check with
 * @param[in] message    The request's message, from the REQUEST event
 * @param[in] attributes The request's attributes, from the same event
 *
 * @returns The accepted request, or the one to reject
 */
STUN_NODISCARD stun_auth_check_t
stun_auth_server_check(stun_auth_server_t const *server,
                       stun_message_t const *message,
                       stun_attribute_iterator_t *attributes);

/**
 * @brief Answer an accepted request with success, signed with its key
 *
 * @param[in]     agent       The agent to send through
 * @param[in,out] transaction An initialized transaction that isn't in flight
 * @param[in]     request     The accepted request to answer
 * @param[in]     count       How many attributes, 0 with `attributes` null
 * @param[in]     attributes  The attributes to send
 *
 * @returns As stun_agent_success_response
 */
STUN_NODISCARD stun_result_t
stun_auth_server_success_response(stun_agent_t *agent,
                                  stun_transaction_t *transaction,
                                  stun_auth_request_t const *request,
                                  size_t count,
                                  stun_attribute_t const attributes[]);

/**
 * @brief Answer an accepted request with an error response, signed with
 *        its key
 *
 * As stun_auth_server_success_response, with an error response instead.
 *
 * @returns As stun_agent_error_response
 */
STUN_NODISCARD stun_result_t
stun_auth_server_error_response(stun_agent_t *agent,
                                stun_transaction_t *transaction,
                                stun_auth_request_t const *request,
                                size_t count,
                                stun_attribute_t const attributes[]);

/**
 * @brief Answer a rejected request with the error it was rejected for
 *
 * The answer carries the reject's ERROR-CODE, 400 or 401, and isn't
 * signed: it says the credentials didn't work.
 *
 * @param[in]     agent       The agent to send through
 * @param[in,out] transaction An initialized transaction that isn't in flight
 * @param[in]     reject      The rejected request to answer
 *
 * @returns As stun_agent_error_response
 */
STUN_NODISCARD stun_result_t
stun_auth_server_reject(stun_agent_t *agent,
                        stun_transaction_t *transaction,
                        stun_auth_reject_t const *reject);

#ifdef __cplusplus
}
#endif
