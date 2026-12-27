#include "agent_server.h"

#include <unity.h>

bool sim_agent_server_start(sim_agent_server_t *server,
                            stun_socket_address_t source,
                            stun_rng_t rng,
                            sim_agent_server_send_fn on_send,
                            void *on_send_ctx) {
  server->source = source;
  server->holding = false;
  server->redirect = false;
  server->kept_count = 0;
  server->on_send = on_send;
  server->on_send_ctx = on_send_ctx;

  server->agent = stun_agent_begin((stun_config_t){.rng = rng});
  if (!server->agent) {
    return false;
  }

  return true;
}

void sim_agent_server_end(sim_agent_server_t *server) {
  stun_agent_end(server->agent);
  server->agent = nullptr;
}

void sim_agent_server_hold(sim_agent_server_t *server) {
  server->holding = true;
}

void sim_agent_server_redirect(sim_agent_server_t *server,
                               stun_socket_address_t alternate) {
  server->redirect = true;
  server->alternate = alternate;
}

static void drain_sends(sim_agent_server_t *server, stun_time_ms_t now) {
  for (;;) {
    auto const event = stun_agent_poll(server->agent, now);
    if (!event.has_value) {
      break;
    }

    switch (event.value.type) {
    case STUN_EVENT_SEND:
      server->on_send(server->on_send_ctx, event.value.send.transaction);
      break;
    case STUN_EVENT_REQUEST:
    case STUN_EVENT_INDICATION:
    case STUN_EVENT_RESPONSE:
    case STUN_EVENT_FAILURE:
      TEST_FAIL_MESSAGE("unexpected event from the agent server");
      break;
    default:
      TEST_FAIL_MESSAGE("unexpected event type");
      break;
    }
  }
}

static void answer_one(sim_agent_server_t *server, size_t index) {
  stun_message_t const *request = &server->kept_messages[index];

  auto body =
      stun_transaction_init(&server->transactions[index],
                            (stun_view_t){.size = SIM_AGENT_SERVER_BUFFER_SIZE,
                                          .data = server->buffers[index]},
                            nullptr);

  if (server->redirect) {
    stun_attribute_t const error_code = {
        .type = STUN_ATTRIBUTE_ERROR_CODE,
        .error_code = STUN_ERROR_CODE_TRY_ALTERNATE,
    };
    stun_attribute_t const alternate_server = {
        .type = STUN_ATTRIBUTE_ALTERNATE_SERVER,
        .alternate_server = server->alternate,
    };
    TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                      stun_message_builder_write(&body, &error_code));
    TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                      stun_message_builder_write(&body, &alternate_server));
    TEST_ASSERT_EQUAL_MESSAGE(
        STUN_RESULT_OK,
        stun_agent_error_response(server->agent, &server->transactions[index],
                                  request, (stun_const_view_t){}, &body),
        "agent server failed to redirect a request");
    return;
  }

  stun_attribute_t const attr = {
      .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
      .xor_mapped_address =
          stun_xor_address_encode(server->source, request->transaction_id),
  };
  auto const written = stun_message_builder_write(&body, &attr);
  TEST_ASSERT_EQUAL_MESSAGE(
      STUN_RESULT_OK, written,
      "agent server failed to write the answer's address");

  auto const result =
      stun_agent_success_response(server->agent, &server->transactions[index],
                                  request, (stun_const_view_t){}, &body);
  TEST_ASSERT_EQUAL_MESSAGE(STUN_RESULT_OK, result,
                            "agent server failed to answer a request");
}

void sim_agent_server_answer(sim_agent_server_t *server, stun_time_ms_t now) {
  // newest first so the client gets answers in another order than requests
  for (size_t i = server->kept_count; i > 0; --i) {
    answer_one(server, i - 1);
  }

  server->kept_count = 0;
  server->holding = false;
  drain_sends(server, now);
}

void sim_agent_server_receive(sim_agent_server_t *server,
                              size_t size,
                              uint8_t const data[size],
                              stun_time_ms_t now) {
  auto const received = stun_agent_receive(
      server->agent, (stun_const_view_t){.size = size, .data = data});
  if (!received.has_value) {
    return;
  }

  switch (received.value.type) {
  case STUN_EVENT_REQUEST: {
    TEST_ASSERT_LESS_THAN_size_t_MESSAGE(SIM_AGENT_SERVER_SLOTS,
                                         server->kept_count,
                                         "agent server request table full");

    server->kept_messages[server->kept_count++] =
        received.value.request.message;

    if (!server->holding) {
      sim_agent_server_answer(server, now);
    }
    break;
  }
  case STUN_EVENT_INDICATION:
    break;
  case STUN_EVENT_SEND:
  case STUN_EVENT_RESPONSE:
  case STUN_EVENT_FAILURE:
    TEST_FAIL_MESSAGE("unexpected event from stun_agent_receive");
    break;
  default:
    TEST_FAIL_MESSAGE("unexpected event type from stun_agent_receive");
    break;
  }
}
