#include "sim.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>

#include <string.h>

#include <unity.h>

static constexpr size_t MAX_EVENTS_PER_RUN = 1024;
static constexpr sim_duration_ms_t LATENCY = 10;

static stun_socket_address_t const SERVER_SOURCE = {
    .ip.addr = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1},
    .port = 32853,
};

static bool rng_fill(void *ctx, size_t size, uint8_t data[size]) {
  sim_t *sim = ctx;
  for (size_t i = 0; i < size; ++i) {
    data[i] = (uint8_t)sim_random(&sim->rng_state);
  }
  return true;
}

[[gnu::format(printf, 2, 3)]]
static void trace(sim_t *sim, char const *format, ...) {
  auto const entry = &sim->trace[sim->trace_count++ % SIM_MAX_TRACE];
  entry->at = sim->now;

  va_list args;
  va_start(args, format);
  vsnprintf(entry->text, sizeof(entry->text), format, args);
  va_end(args);
}

static void print_trace(sim_t const *sim) {
  printf("\nseed %" PRIu64 ", timeline in seconds since the start:\n",
         sim->seed);

  auto const count =
      sim->trace_count < SIM_MAX_TRACE ? sim->trace_count : SIM_MAX_TRACE;
  if (count < sim->trace_count) {
    printf("  (%zu older entries dropped)\n", sim->trace_count - count);
  }

  for (size_t i = sim->trace_count - count; i < sim->trace_count; ++i) {
    auto const entry = &sim->trace[i % SIM_MAX_TRACE];
    auto const elapsed = entry->at - sim->started;
    printf("  %8" PRIu64 ".%03" PRIu64 "  %s\n", elapsed / 1000, elapsed % 1000,
           entry->text);
  }
}

static void count_event(sim_t *sim) {
  TEST_ASSERT_LESS_THAN_size_t_MESSAGE(
      MAX_EVENTS_PER_RUN, sim->events_this_run,
      "events keep coming without time passing");
  ++sim->events_this_run;
}

static void
on_client_send(void *ctx, stun_transaction_t *transaction, stun_view_t buffer) {
  sim_t *sim = ctx;
  count_event(sim);
  auto const message = transaction->message;
  trace(sim, "client sent %zu bytes", message.size);
  sim_observer_on_send(&sim->observer, transaction, buffer);
  if (!sim_network_send(&sim->network, sim->now, SIM_ENDPOINT_SERVER,
                        message.size, message.data)) {
    trace(sim, "network lost the client's datagram");
  }
}

static void on_client_event(void *ctx, stun_event_t const *event) {
  sim_t *sim = ctx;
  count_event(sim);

  // verify buffer integrity before freeing the slot
  if (event->type == STUN_EVENT_RESPONSE || event->type == STUN_EVENT_FAILURE) {
    stun_transaction_t *txn = (event->type == STUN_EVENT_RESPONSE)
                                  ? event->response.transaction
                                  : event->failure.transaction;
    auto const buffer = sim_client_buffer(&sim->client, txn);
    sim_observer_verify_buffer(&sim->observer, txn, buffer);
  }

  switch (event->type) {
  case STUN_EVENT_RESPONSE:
    switch (event->response.message.message_class) {
    case STUN_CLASS_SUCCESS:
      trace(sim, "application got a success response");
      break;
    case STUN_CLASS_ERROR:
      trace(sim, "application got an error response");
      break;
    default:
      TEST_FAIL_MESSAGE("a response with neither class");
      break;
    }
    break;
  case STUN_EVENT_FAILURE:
    switch (event->failure.reason) {
    case STUN_FAILURE_TIMEOUT:
      trace(sim, "application got a timeout failure");
      break;
    }
    break;
  case STUN_EVENT_INDICATION:
    trace(sim, "application got an indication");
    break;
  case STUN_EVENT_REQUEST:
    trace(sim, "application got a request");
    break;
  default:
    break;
  }

  sim_observer_on_event(&sim->observer, event);
}

static void on_client_request(void *ctx, stun_transaction_t *transaction) {
  sim_t *sim = ctx;
  trace(sim, "application made a Binding request");
  sim_observer_on_request(&sim->observer, transaction);
}

static void on_client_indication_queued(void *ctx,
                                        stun_transaction_t *transaction) {
  sim_t *sim = ctx;
  trace(sim, "application queued an indication");
  sim_observer_on_request(&sim->observer, transaction);
}

static void on_client_indication_sent(void *ctx,
                                      stun_transaction_t *transaction) {
  sim_t *sim = ctx;
  trace(sim, "indication sent (once)");
  auto const buffer = sim_client_buffer(&sim->client, transaction);
  sim_observer_verify_buffer(&sim->observer, transaction, buffer);
  sim_observer_on_indication_sent(&sim->observer, transaction);
}

static void on_client_cancelled(void *ctx, stun_transaction_t *transaction) {
  sim_t *sim = ctx;
  trace(sim, "application cancelled a request");
  auto const buffer = sim_client_buffer(&sim->client, transaction);
  sim_observer_verify_buffer(&sim->observer, transaction, buffer);
  sim_observer_on_cancel(&sim->observer, transaction);
}

static void on_agent_server_send(void *ctx, stun_transaction_t *transaction) {
  sim_t *sim = ctx;
  count_event(sim);
  auto const message = transaction->message;
  trace(sim, "agent server sent %zu bytes", message.size);
  if (!sim_network_send(&sim->network, sim->now, SIM_ENDPOINT_CLIENT,
                        message.size, message.data)) {
    trace(sim, "network lost the agent server's datagram");
  }
}

static void
deliver_to_server(sim_t *sim, size_t size, uint8_t const data[size]) {
  if (sim->agent_server.agent) {
    trace(sim, "agent server got %zu bytes", size);
    memcpy(sim->received_bytes, data, size);
    sim_agent_server_receive(&sim->agent_server, size, sim->received_bytes,
                             sim->now);
    memset(sim->received_bytes, 0xFF, sizeof(sim->received_bytes));
    return;
  }

  size_t reply_size = 0;
  uint8_t reply[SIM_RESPONSE_MAX_SIZE];
  sim_server_on_datagram(&sim->server, size, data, &reply_size, reply);
  if (reply_size == 0) {
    trace(sim, "server got %zu bytes and stayed silent", size);
    return;
  }

  trace(sim, "server got %zu bytes and answered %zu", size, reply_size);
  if (!sim_network_send(&sim->network, sim->now, SIM_ENDPOINT_CLIENT,
                        reply_size, reply)) {
    trace(sim, "network lost the server's datagram");
  }
}

static void run_client(sim_t *sim) {
  sim->deadline = sim_client_run(&sim->client, sim->now);
  if (sim->deadline.has_value) {
    TEST_ASSERT_GREATER_THAN_UINT64_MESSAGE(
        sim->now, sim->deadline.value, "the agent's deadline isn't after now");
  }
}

static void deliver_due(sim_t *sim) {
  sim_datagram_t datagram;
  while (sim_network_receive(&sim->network, sim->now, &datagram)) {
    switch (datagram.to) {
    case SIM_ENDPOINT_SERVER:
      deliver_to_server(sim, datagram.size, datagram.data);
      break;
    case SIM_ENDPOINT_CLIENT:
      memcpy(sim->received_bytes, datagram.data, datagram.size);
      sim_client_receive(&sim->client, datagram.size, sim->received_bytes);
      memset(sim->received_bytes, 0xFF, sizeof(sim->received_bytes));
      break;
    }
  }
}

static sim_time_ms_t next_time(sim_t const *sim, sim_time_ms_t until) {
  auto next = until;
  if (sim->deadline.has_value && sim->deadline.value < next) {
    next = sim->deadline.value;
  }

  sim_time_ms_t arrival = 0;
  if (sim_network_next_arrival(&sim->network, &arrival) && arrival < next) {
    next = arrival;
  }
  return next;
}

static bool run_protected(sim_t *sim, sim_scenario_t scenario) {
  if (TEST_PROTECT()) {
    scenario(sim);
    return true;
  }
  return false;
}

void sim_run_scenario(sim_scenario_t scenario, uint64_t seeds) {
  for (uint64_t seed = 1; seed <= seeds; ++seed) {
    sim_t sim = {.seed = seed};
    auto const passed = run_protected(&sim, scenario);
    if (!passed || seed == 1) {
      print_trace(&sim);
    }

    if (sim.agent_server.agent) {
      sim_agent_server_end(&sim.agent_server);
    }

    if (sim.client.agent) {
      sim_client_end(&sim.client);
    }

    if (!passed) {
      return;
    }
  }
}

void sim_start(sim_t *sim) {
  sim->rng_state = sim->seed;

  sim->started = sim_random(&sim->rng_state) >> 24;
  sim->now = sim->started;

  sim_network_start(&sim->network, LATENCY);
  sim_server_start(&sim->server, SERVER_SOURCE);
  sim_observer_start(&sim->observer, SERVER_SOURCE);

  TEST_ASSERT_TRUE(
      sim_client_start(&sim->client, (stun_rng_t){.fill = rng_fill, .ctx = sim},
                       (sim_io_t){
                           .on_send = on_client_send,
                           .on_event = on_client_event,
                           .on_request = on_client_request,
                           .on_indication_queued = on_client_indication_queued,
                           .on_indication_sent = on_client_indication_sent,
                           .on_cancelled = on_client_cancelled,
                           .ctx = sim,
                       }));
}

void sim_run_for(sim_t *sim, sim_duration_ms_t duration) {
  auto const until = sim->now + duration;

  while (true) {
    deliver_due(sim);
    run_client(sim);

    if (sim->now == until) {
      return;
    }

    sim->now = next_time(sim, until);
    sim->events_this_run = 0;
  }
}

void sim_set_faults(sim_t *sim, sim_random_faults_config_t config) {
  sim_network_set_faults(&sim->network, config);
}

void sim_set_network_behavior(sim_t *sim, sim_network_behavior_t behavior) {
  sim_network_set_behavior(&sim->network, behavior);
}

void sim_give_client_datagram(sim_t *sim,
                              size_t size,
                              uint8_t const data[size]) {
  TEST_ASSERT_LESS_OR_EQUAL_size_t_MESSAGE(
      SIM_MAX_DATAGRAM_SIZE, size, "datagram too large for received_bytes");
  memcpy(sim->received_bytes, data, size);
  sim_client_receive(&sim->client, size, sim->received_bytes);
  memset(sim->received_bytes, 0xFF, sizeof(sim->received_bytes));
  run_client(sim);
}

void sim_set_server_behavior(sim_t *sim, sim_server_config_t config) {
  sim->server.config = config;
}

sim_server_stats_t sim_server_stats(sim_t const *sim) {
  return sim->server.stats;
}

sim_network_stats_t sim_network_stats(sim_t const *sim) {
  return sim->network.stats;
}

void sim_start_with_agent_server(sim_t *sim) {
  sim_start(sim);
  TEST_ASSERT_TRUE(sim_agent_server_start(
      &sim->agent_server, SERVER_SOURCE,
      (stun_rng_t){.fill = rng_fill, .ctx = sim}, on_agent_server_send, sim));
}

void sim_hold(sim_t *sim) { sim_agent_server_hold(&sim->agent_server); }

void sim_redirect(sim_t *sim, stun_socket_address_t alternate) {
  sim_agent_server_redirect(&sim->agent_server, alternate);
}

void sim_answer(sim_t *sim) {
  sim_agent_server_answer(&sim->agent_server, sim->now);
}

void sim_assert_idle(sim_t const *sim) {
  TEST_ASSERT_EQUAL_size_t_MESSAGE(0, sim_network_in_flight(&sim->network),
                                   "datagrams in flight");
  TEST_ASSERT_FALSE_MESSAGE(sim->deadline.has_value,
                            "the client still has something scheduled");

  if (sim->agent_server.agent) {
    TEST_ASSERT_EQUAL_size_t_MESSAGE(0, sim->agent_server.kept_count,
                                     "the agent server still holds requests");
    TEST_ASSERT_FALSE_MESSAGE(
        stun_agent_deadline(sim->agent_server.agent).has_value,
        "the agent server has something scheduled");
  }
}

stun_transaction_t *sim_binding(sim_t *sim) {
  stun_transaction_t *transaction = nullptr;
  TEST_ASSERT_TRUE(sim_client_acquire(&sim->client, &transaction));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    sim_client_request(&sim->client, transaction));

  // poll after the call so the deadline is current
  sim_run_for(sim, 0);

  return transaction;
}

stun_transaction_t *sim_indication(sim_t *sim) {
  stun_transaction_t *transaction = nullptr;
  TEST_ASSERT_TRUE(sim_client_acquire(&sim->client, &transaction));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    sim_client_indication(&sim->client, transaction));

  // poll after the call so the SEND comes out
  sim_run_for(sim, 0);

  return transaction;
}
