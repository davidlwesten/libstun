#include <byo/stun/stun.h>

#include <errno.h>

#include <unity.h>

#include "runner.h"
#include "sim.h"

static constexpr uint64_t SEEDS = 16;

static constexpr sim_duration_ms_t ROUND_TRIP = 100;

#define SCENARIO(name)                                                         \
  static void name##_scenario(sim_t *sim);                                     \
  static void name() { sim_run_scenario(name##_scenario, SEEDS); }             \
  static void name##_scenario(sim_t *sim)

static stun_transaction_t *binding(sim_t *sim) {
  stun_transaction_t *transaction = nullptr;
  stun_view_t buffer;
  TEST_ASSERT_TRUE(sim_client_acquire(&sim->client, &transaction, &buffer));
  TEST_ASSERT_EQUAL_INT(0,
                        sim_client_request(&sim->client, transaction, buffer));

  // poll after the call so the deadline is current
  sim_run_for(sim, 0);

  return transaction;
}

static stun_transaction_t *indication(sim_t *sim) {
  stun_transaction_t *transaction = nullptr;
  stun_view_t buffer;
  TEST_ASSERT_TRUE(sim_client_acquire(&sim->client, &transaction, &buffer));
  TEST_ASSERT_EQUAL_INT(
      0, sim_client_indication(&sim->client, transaction, buffer));

  // poll after the call so the SEND comes out
  sim_run_for(sim, 0);

  return transaction;
}

SCENARIO(test_sim_binding) {
  sim_start(sim);
  auto const transaction = binding(sim);

  sim_run_for(sim, ROUND_TRIP);
  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL_size_t(1, observed->send_count);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);

  sim_assert_idle(sim);
  TEST_ASSERT_EQUAL_size_t(1, sim_server_stats(sim).requests);
  TEST_ASSERT_EQUAL_size_t(1, sim_server_stats(sim).answers);
}

SCENARIO(test_sim_ebusy) {
  sim_start(sim);

  stun_transaction_t *t = nullptr;
  stun_view_t buffer;
  TEST_ASSERT_TRUE(sim_client_acquire(&sim->client, &t, &buffer));
  TEST_ASSERT_EQUAL_INT(0, sim_client_request(&sim->client, t, buffer));
  sim_run_for(sim, 0);

  // requesting again on the same requested slot passes through to the library
  TEST_ASSERT_EQUAL_INT(EBUSY, sim_client_request(&sim->client, t, buffer));

  // misuse comes back as an error for the caller to catch
  stun_transaction_t stranger = {};
  TEST_ASSERT_EQUAL_INT(EINVAL,
                        sim_client_request(&sim->client, &stranger, buffer));
  TEST_ASSERT_EQUAL_INT(EINVAL, sim_client_cancel(&sim->client, &stranger));

  stun_transaction_t *other = nullptr;
  stun_view_t other_buffer;
  TEST_ASSERT_TRUE(sim_client_acquire(&sim->client, &other, &other_buffer));
  TEST_ASSERT_EQUAL_INT(EINVAL,
                        sim_client_request(&sim->client, t, other_buffer));

  sim_run_for(sim, ROUND_TRIP);
  auto const observed = sim_observer_find(&sim->observer, t);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_second_request_during_retransmit) {
  sim_start(sim);

  sim_set_network_behavior(sim, SIM_NETWORK_DOWN);
  auto const t1 = binding(sim);

  // advance past the first retransmission deadline
  sim_run_for(sim, 600);

  // make a second request while the first is waiting
  sim_set_network_behavior(sim, SIM_NETWORK_UP);
  auto const t2 = binding(sim);

  // t2 succeeds within one round trip; t1 needs its next retransmission
  sim_run_for(sim, 2 * SIM_SECOND);

  auto const o1 = sim_observer_find(&sim->observer, t1);
  TEST_ASSERT_TRUE(o1->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, o1->outcome);

  auto const o2 = sim_observer_find(&sim->observer, t2);
  TEST_ASSERT_TRUE(o2->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, o2->outcome);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_cancel_only_inflight) {
  sim_start(sim);

  auto const t = binding(sim);
  TEST_ASSERT_EQUAL_INT(0, sim_client_cancel(&sim->client, t));

  // let the in-flight datagram arrive and be ignored
  sim_run_for(sim, ROUND_TRIP);

  auto const observed = sim_observer_find(&sim->observer, t);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_CANCELLED, observed->outcome);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_loss) {
  sim_start(sim);

  sim_set_network_behavior(sim, SIM_NETWORK_DOWN);
  auto const transaction = binding(sim);
  sim_run_for(sim, 100);

  auto const lost_after_down = sim_network_stats(sim).lost;
  auto const sends_after_down =
      sim_observer_find(&sim->observer, transaction)->send_count;

  // switch to random faults for the rest of the run
  sim_set_faults(sim, (sim_random_faults_config_t){
                          .loss_percent = 30,
                          .jitter = 10,
                          .rng = sim->seed ^ 0x4C6F737300,
                      });

  sim_run_for(sim, 40 * SIM_SECOND);

  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);
  TEST_ASSERT_GREATER_THAN_UINT64(sends_after_down, observed->send_count);
  TEST_ASSERT_GREATER_OR_EQUAL_UINT64(1, lost_after_down);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_duplicates) {
  sim_start(sim);

  sim_set_faults(sim, (sim_random_faults_config_t){
                          .duplicate_percent = 50,
                          .jitter = 20,
                          .rng = sim->seed ^ 0xD3D14CA7e5,
                      });

  auto const transaction = binding(sim);
  sim_run_for(sim, SIM_SECOND);

  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_outage_long) {
  sim_start(sim);

  sim_set_network_behavior(sim, SIM_NETWORK_DOWN);
  auto const transaction = binding(sim);

  sim_run_for(sim, 60 * SIM_SECOND);

  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_FAILURE_TIMEOUT, observed->outcome);
  TEST_ASSERT_EQUAL_size_t(7, observed->send_count);

  // bring the network back and make a new request that succeeds
  sim_set_network_behavior(sim, SIM_NETWORK_UP);
  auto const t2 = binding(sim);
  sim_run_for(sim, ROUND_TRIP);

  auto const observed2 = sim_observer_find(&sim->observer, t2);
  TEST_ASSERT_TRUE(observed2->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed2->outcome);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_outage_short) {
  sim_start(sim);

  sim_set_network_behavior(sim, SIM_NETWORK_DOWN);
  auto const transaction = binding(sim);
  sim_run_for(sim, 100);

  sim_set_network_behavior(sim, SIM_NETWORK_UP);
  sim_run_for(sim, 5 * SIM_SECOND);

  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_garbage) {
  sim_start(sim);

  auto const transaction = binding(sim);

  static const uint8_t garbage[] = {0xDE, 0xAD, 0xBE, 0xEF,
                                    0xCA, 0xFE, 0xBA, 0xBE};
  sim_give_client_datagram(sim, sizeof(garbage), garbage);

  sim_run_for(sim, ROUND_TRIP);

  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_error_response) {
  sim_start(sim);
  sim_set_server_behavior(sim, (sim_server_config_t){
                                   .behavior = SIM_SERVER_ERROR,
                                   .error_code = STUN_ERROR_BAD_REQUEST,
                               });

  auto const transaction = binding(sim);
  sim_run_for(sim, ROUND_TRIP);

  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_ERROR, observed->outcome);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_BAD_REQUEST, observed->error_code);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_no_address) {
  sim_start(sim);
  sim_set_server_behavior(
      sim, (sim_server_config_t){.behavior = SIM_SERVER_NO_ADDRESS});

  auto const transaction = binding(sim);
  sim_run_for(sim, ROUND_TRIP);

  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_FAILURE_INVALID_RESPONSE, observed->outcome);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_silent_server) {
  sim_start(sim);
  sim_set_server_behavior(sim,
                          (sim_server_config_t){.behavior = SIM_SERVER_SILENT});

  auto const transaction = binding(sim);
  sim_run_for(sim, 60 * SIM_SECOND);

  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_FAILURE_TIMEOUT, observed->outcome);
  TEST_ASSERT_EQUAL_size_t(7, observed->send_count);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_cancel) {
  sim_start(sim);

  auto const t1 = binding(sim);
  auto const t2 = binding(sim);

  TEST_ASSERT_EQUAL_INT(0, sim_client_cancel(&sim->client, t1));

  sim_run_for(sim, ROUND_TRIP);

  auto const observed2 = sim_observer_find(&sim->observer, t2);
  TEST_ASSERT_TRUE(observed2->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed2->outcome);

  auto const observed1 = sim_observer_find(&sim->observer, t1);
  TEST_ASSERT_TRUE(observed1->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_CANCELLED, observed1->outcome);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_cancel_after_end) {
  sim_start(sim);

  auto const transaction = binding(sim);
  sim_run_for(sim, ROUND_TRIP);

  TEST_ASSERT_EQUAL_INT(0, sim_client_cancel(&sim->client, transaction));

  // outcome must still be SUCCESS (cancel on a completed slot is silent)
  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);

  sim_run_for(sim, 0);
  sim_assert_idle(sim);
}

SCENARIO(test_sim_many_requests) {
  sim_start(sim);
  sim_set_faults(sim, (sim_random_faults_config_t){
                          .loss_percent = 30,
                          .duplicate_percent = 20,
                          .jitter = 100,
                          .rng = sim->seed ^ 0x6D616E7900,
                      });

  stun_transaction_t *transactions[8];
  for (int i = 0; i < 8; ++i) {
    transactions[i] = binding(sim);
  }

  sim_run_for(sim, 60 * SIM_SECOND);

  for (int i = 0; i < 8; ++i) {
    auto const observed = sim_observer_find(&sim->observer, transactions[i]);
    TEST_ASSERT_TRUE(observed->has_outcome);
  }

  sim_assert_idle(sim);
}

SCENARIO(test_sim_transaction_reuse) {
  sim_start(sim);

  auto const t1 = binding(sim);
  sim_run_for(sim, ROUND_TRIP);

  auto const observed1 = sim_observer_find(&sim->observer, t1);
  TEST_ASSERT_TRUE(observed1->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed1->outcome);

  stun_transaction_t *reused = nullptr;
  stun_view_t buffer;
  TEST_ASSERT_TRUE(sim_client_acquire(&sim->client, &reused, &buffer));
  TEST_ASSERT_EQUAL_PTR(t1, reused);
  TEST_ASSERT_EQUAL_INT(0, sim_client_request(&sim->client, reused, buffer));
  sim_run_for(sim, ROUND_TRIP);

  auto const observed2 = sim_observer_find(&sim->observer, t1);
  TEST_ASSERT_TRUE(observed2->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed2->outcome);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_indication) {
  sim_start(sim);

  auto const t = indication(sim);

  // the indication was sent exactly once, with no retransmission
  auto const observed = sim_observer_find(&sim->observer, t);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_INDICATION_SENT, observed->outcome);
  TEST_ASSERT_EQUAL_size_t(1, observed->send_count);

  // let the datagram reach the server so it's no longer in flight
  sim_run_for(sim, ROUND_TRIP);

  // the server stayed silent (indications get no answer)
  TEST_ASSERT_EQUAL_size_t(0, sim_server_stats(sim).requests);
  TEST_ASSERT_EQUAL_size_t(1, sim_server_stats(sim).indications);
  TEST_ASSERT_EQUAL_size_t(0, sim_server_stats(sim).answers);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_indication_and_request) {
  sim_start(sim);

  // send a request and an indication together
  auto const t1 = binding(sim);
  auto const t2 = indication(sim);

  // the indication is done immediately; the request still needs its response
  auto const o2 = sim_observer_find(&sim->observer, t2);
  TEST_ASSERT_TRUE(o2->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_INDICATION_SENT, o2->outcome);
  TEST_ASSERT_EQUAL_size_t(1, o2->send_count);

  sim_run_for(sim, ROUND_TRIP);

  auto const o1 = sim_observer_find(&sim->observer, t1);
  TEST_ASSERT_TRUE(o1->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, o1->outcome);
  TEST_ASSERT_EQUAL_size_t(1, o1->send_count);

  TEST_ASSERT_EQUAL_size_t(1, sim_server_stats(sim).requests);
  TEST_ASSERT_EQUAL_size_t(1, sim_server_stats(sim).indications);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_indication_cancelled_before_send) {
  sim_start(sim);

  stun_transaction_t *t = nullptr;
  stun_view_t buffer;
  TEST_ASSERT_TRUE(sim_client_acquire(&sim->client, &t, &buffer));
  TEST_ASSERT_EQUAL_INT(0, sim_client_indication(&sim->client, t, buffer));

  // cancel before polling: nothing is sent
  TEST_ASSERT_EQUAL_INT(0, sim_client_cancel(&sim->client, t));

  sim_run_for(sim, ROUND_TRIP);

  auto const observed = sim_observer_find(&sim->observer, t);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_CANCELLED, observed->outcome);
  TEST_ASSERT_EQUAL_size_t(0, observed->send_count);

  sim_assert_idle(sim);
}

SCENARIO(test_sim_indications_under_faults) {
  sim_start(sim);
  sim_set_faults(sim, (sim_random_faults_config_t){
                          .loss_percent = 30,
                          .duplicate_percent = 20,
                          .jitter = 50,
                          .rng = sim->seed ^ 0xF04D1C7E,
                      });

  // acquire all slots up front so none are reused during the run
  stun_transaction_t *requests[4];
  stun_transaction_t *indications[4];
  for (int i = 0; i < 4; ++i) {
    stun_transaction_t *t = nullptr;
    stun_view_t buffer;
    TEST_ASSERT_TRUE(sim_client_acquire(&sim->client, &t, &buffer));
    TEST_ASSERT_EQUAL_INT(0, sim_client_request(&sim->client, t, buffer));
    requests[i] = t;

    TEST_ASSERT_TRUE(sim_client_acquire(&sim->client, &t, &buffer));
    TEST_ASSERT_EQUAL_INT(0, sim_client_indication(&sim->client, t, buffer));
    indications[i] = t;
  }

  // poll everything that's ready at t=0
  sim_run_for(sim, 0);

  sim_run_for(sim, 60 * SIM_SECOND);

  for (int i = 0; i < 4; ++i) {
    auto const o = sim_observer_find(&sim->observer, requests[i]);
    TEST_ASSERT_TRUE(o->has_outcome);
  }

  for (int i = 0; i < 4; ++i) {
    auto const o = sim_observer_find(&sim->observer, indications[i]);
    TEST_ASSERT_EQUAL(SIM_OUTCOME_INDICATION_SENT, o->outcome);
    TEST_ASSERT_EQUAL_size_t(1, o->send_count);
  }

  // at most 8: duplicates can add extra copies the server receives
  TEST_ASSERT_LESS_OR_EQUAL_size_t(8, sim_server_stats(sim).indications);

  sim_assert_idle(sim);
}

void scenario_tests() {
  RUN_TEST(test_sim_binding);
  RUN_TEST(test_sim_ebusy);
  RUN_TEST(test_sim_second_request_during_retransmit);
  RUN_TEST(test_sim_cancel_only_inflight);
  RUN_TEST(test_sim_loss);
  RUN_TEST(test_sim_duplicates);
  RUN_TEST(test_sim_outage_long);
  RUN_TEST(test_sim_outage_short);
  RUN_TEST(test_sim_garbage);
  RUN_TEST(test_sim_error_response);
  RUN_TEST(test_sim_no_address);
  RUN_TEST(test_sim_silent_server);
  RUN_TEST(test_sim_cancel);
  RUN_TEST(test_sim_cancel_after_end);
  RUN_TEST(test_sim_many_requests);
  RUN_TEST(test_sim_transaction_reuse);
  RUN_TEST(test_sim_indication);
  RUN_TEST(test_sim_indication_and_request);
  RUN_TEST(test_sim_indication_cancelled_before_send);
  RUN_TEST(test_sim_indications_under_faults);
}
