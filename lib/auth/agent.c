#include <byo/stun/auth.h>

#include "agent.h"
#include "message.h"

#include <assert.h>

// What the checks read of a message, collected from a copy of the event's
// iterator so the application's still starts at the first attribute
typedef struct found {
  stun_const_view_t username;
  bool has_username;
  stun_message_integrity_t integrity;
} found_t;

static found_t collect(stun_attribute_iterator_t const *iterator) {
  stun_attribute_iterator_t copy = *iterator;
  found_t found = {};

  for (auto next = stun_attribute_next(&copy); next.has_value;
       next = stun_attribute_next(&copy)) {
    if (next.value.type == STUN_ATTRIBUTE_USERNAME) {
      if (!found.has_username) {
        // of a repeated attribute, RFC 8489 processes the first
        found.username = next.value.username;
        found.has_username = true;
      }
    } else if (next.value.type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY) {
      found.integrity = next.value.message_integrity;
    }
  }

  return found;
}

// The events that need no checking, with their fields moved over

static stun_optional_auth_event_t as_send(stun_event_t const *event) {
  return (stun_optional_auth_event_t){
      .has_value = true,
      .value =
          {
              .type = STUN_AUTH_EVENT_SEND,
              .send.transaction = event->send.transaction,
          },
  };
}

static stun_optional_auth_event_t as_response(stun_event_t const *event) {
  return (stun_optional_auth_event_t){
      .has_value = true,
      .value =
          {
              .type = STUN_AUTH_EVENT_RESPONSE,
              .response.transaction = event->response.transaction,
              .response.message = event->response.message,
              .response.attributes = event->response.attributes,
          },
  };
}

static stun_optional_auth_event_t as_indication(stun_event_t const *event) {
  return (stun_optional_auth_event_t){
      .has_value = true,
      .value =
          {
              .type = STUN_AUTH_EVENT_INDICATION,
              .indication.message = event->indication.message,
              .indication.attributes = event->indication.attributes,
          },
  };
}

// stun_event_t's failure passes through with its reason
static stun_optional_auth_event_t as_failure(stun_event_t const *event) {
  return (stun_optional_auth_event_t){
      .has_value = true,
      .value =
          {
              .type = STUN_AUTH_EVENT_FAILURE,
              .failure.transaction = event->failure.transaction,
              .failure.reason = STUN_AUTH_FAILURE_TIMEOUT,
          },
  };
}

static stun_optional_auth_event_t
as_integrity_failure(stun_event_t const *event) {
  return (stun_optional_auth_event_t){
      .has_value = true,
      .value =
          {
              .type = STUN_AUTH_EVENT_FAILURE,
              .failure.transaction = event->response.transaction,
              .failure.reason = STUN_AUTH_FAILURE_INTEGRITY,
          },
  };
}

// Whether the request the transaction sent was signed, read from the copy
// the agent keeps in its buffer
static bool request_was_signed(stun_transaction_t const *transaction) {
  stun_attribute_iterator_t attributes;
  auto const parsed =
      stun_message_parse((const_view_t){.size = transaction->message.size,
                                        .data = transaction->message.data},
                         &attributes);

  // bytes that don't read fail closed, like anything else untrusted
  return parsed.status != STUN_MESSAGE_PARSE_VALID ||
         stun_message_has(&parsed.header, STUN_ATTRIBUTE_MESSAGE_INTEGRITY);
}

// The response gets a RESPONSE only when it can be trusted: checked with
// the key its request was signed with or, when there is none to check
// with, unsigned like that request was
static stun_optional_auth_event_t check_response(stun_auth_agent_t *auth,
                                                 stun_event_t const *event) {
  stun_const_view_t const key =
      auth->lookup.client
          ? auth->lookup.client(auth->lookup.ctx, event->response.transaction)
          : (stun_const_view_t){};

  if (key.size > 0) {
    found_t const found = collect(event->response.attributes);

    if (stun_message_has(&event->response.message,
                         STUN_ATTRIBUTE_MESSAGE_INTEGRITY) &&
        stun_integrity_check(&found.integrity, key)) {
      return as_response(event);
    }
  } else if (!request_was_signed(event->response.transaction)) {
    // nothing to check against: an unsigned request takes its answer as it
    // is, while a signed request's, however good, can't be told from one an
    // attacker forged
    return as_response(event);
  }

  // an answer that can't be trusted fails the request at once. The
  // receive has already ended it; whether to put it back is the
  // application's, since only it knows the transport RFC 8489 tells apart
  return as_integrity_failure(event);
}

// The request comes as REQUEST when it passes the checks, and as REJECT
// with the error to answer it with when it doesn't
static stun_optional_auth_event_t as_request(stun_auth_request_t request) {
  return (stun_optional_auth_event_t){
      .has_value = true,
      .value = {.type = STUN_AUTH_EVENT_REQUEST, .request = request},
  };
}

static stun_optional_auth_event_t as_reject(stun_message_t message,
                                            uint16_t error) {
  // a REJECT isn't authenticated: it hands over nothing but the message
  // and the error, and even the message is only good for its method, to
  // drop an unsupported request unanswered
  return (stun_optional_auth_event_t){
      .has_value = true,
      .value =
          {
              .type = STUN_AUTH_EVENT_REJECT,
              .reject = {.message = message, .error = error},
          },
  };
}

static stun_optional_auth_event_t check_request(stun_auth_agent_t *auth,
                                                stun_event_t const *event) {
  stun_auth_request_t request = {
      .message = event->request.message,
      .attributes = event->request.attributes,
  };

  if (!auth->lookup.server) {
    return as_request(request);
  }

  found_t const found = collect(event->request.attributes);

  // a username to look up, and something to check
  if (!found.has_username ||
      !stun_message_has(&event->request.message,
                        STUN_ATTRIBUTE_MESSAGE_INTEGRITY)) {
    return as_reject(request.message, STUN_ERROR_CODE_BAD_REQUEST);
  }

  stun_const_view_t const key =
      auth->lookup.server(auth->lookup.ctx, found.username);

  // an empty key signs nothing, and no MESSAGE-INTEGRITY checks with it
  if (key.size == 0 || !stun_integrity_check(&found.integrity, key)) {
    return as_reject(request.message, STUN_ERROR_CODE_UNAUTHENTICATED);
  }

  request.key = key;
  return as_request(request);
}

void stun_auth_agent_init(stun_auth_agent_t *auth,
                          stun_agent_t *agent,
                          stun_auth_lookup_t lookup) {
  assert(auth);
  assert(agent);

  *auth = (stun_auth_agent_t){.agent = agent, .lookup = lookup};
}

stun_optional_auth_event_t stun_auth_agent_poll(stun_auth_agent_t *auth,
                                                stun_time_ms_t now) {
  assert(auth);

  auto const event = stun_agent_poll(auth->agent, now);
  if (!event.has_value) {
    return (stun_optional_auth_event_t){};
  }

  // poll gives nothing but these two
  switch (event.value.type) {
  case STUN_EVENT_SEND:
    return as_send(&event.value);
  case STUN_EVENT_FAILURE:
    return as_failure(&event.value);
  case STUN_EVENT_RESPONSE:
  case STUN_EVENT_INDICATION:
  case STUN_EVENT_REQUEST:
    break;
  }

  return (stun_optional_auth_event_t){};
}

stun_optional_auth_event_t stun_auth_agent_receive(stun_auth_agent_t *auth,
                                                   size_t size,
                                                   uint8_t const data[]) {
  assert(auth);

  auto const event = stun_agent_receive(auth->agent, size, data);
  if (!event.has_value) {
    return (stun_optional_auth_event_t){};
  }

  switch (event.value.type) {
  case STUN_EVENT_SEND:
    return as_send(&event.value);
  case STUN_EVENT_RESPONSE:
    return check_response(auth, &event.value);
  case STUN_EVENT_FAILURE:
    return as_failure(&event.value);
  case STUN_EVENT_INDICATION:
    return as_indication(&event.value);
  case STUN_EVENT_REQUEST:
    return check_request(auth, &event.value);
  }

  return (stun_optional_auth_event_t){};
}

stun_result_t
stun_auth_agent_request(stun_auth_agent_t *auth,
                        stun_transaction_t *transaction,
                        stun_auth_credentials_t const *credentials,
                        stun_method_type_t method,
                        size_t count,
                        stun_attribute_t const attributes[]) {
  assert(auth);

  if (credentials && !auth->lookup.client) {
    // the answer to a signed request could never be checked
    return STUN_RESULT_INVALID;
  }

  if (!credentials) {
    return stun_agent_request(auth->agent, transaction, method,
                              (stun_const_view_t){}, count, attributes);
  }

  if (credentials->password.size == 0) {
    // an empty key is "don't sign" to the builder, and nothing could check
    // the request later
    return STUN_RESULT_INVALID;
  }

  stun_attribute_t const username = {
      .type = STUN_ATTRIBUTE_USERNAME,
      .username = credentials->username,
  };

  // USERNAME first, then the caller's attributes, signed with the
  // password as the message ends
  stun_message_builder_t builder;
  auto result = stun_agent_send_start(
      auth->agent, transaction, STUN_CLASS_REQUEST, method, nullptr, &builder);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  result = stun_message_builder_write_all(&builder, 1, &username);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  return stun_agent_send_finish(auth->agent, transaction, &builder,
                                credentials->password, count, attributes);
}

stun_result_t
stun_auth_agent_success_response(stun_auth_agent_t *auth,
                                 stun_transaction_t *transaction,
                                 stun_auth_request_t const *request,
                                 size_t count,
                                 stun_attribute_t const attributes[]) {
  assert(auth);
  assert(request);

  return stun_agent_success_response(auth->agent, transaction,
                                     &request->message, request->key, count,
                                     attributes);
}

stun_result_t
stun_auth_agent_error_response(stun_auth_agent_t *auth,
                               stun_transaction_t *transaction,
                               stun_auth_request_t const *request,
                               size_t count,
                               stun_attribute_t const attributes[]) {
  assert(auth);
  assert(request);

  return stun_agent_error_response(auth->agent, transaction, &request->message,
                                   request->key, count, attributes);
}

stun_result_t stun_auth_agent_reject(stun_auth_agent_t *auth,
                                     stun_transaction_t *transaction,
                                     stun_auth_reject_t const *reject) {
  assert(auth);
  assert(reject);

  stun_attribute_t const error = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = reject->error,
  };

  // unsigned: signing an answer speaks with an established identity, and
  // a rejected request established none
  return stun_agent_error_response(auth->agent, transaction, &reject->message,
                                   (stun_const_view_t){}, 1, &error);
}

void stun_auth_agent_resume(stun_auth_agent_t *auth,
                            stun_transaction_t *transaction) {
  assert(auth);
  assert(transaction);

  stun_agent_relink(auth->agent, transaction);
}
