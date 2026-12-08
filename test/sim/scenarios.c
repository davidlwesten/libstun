#include <byo/stun/stun.h>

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

SCENARIO(test_sim_binding) {
  sim_start(sim);
  auto const transaction = binding(sim);

  sim_run_for(sim, ROUND_TRIP);
  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL_size_t(1, observed->send_count);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);

  auto const expected = &sim->server.source;
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected->ip.addr,
                                observed->mapped_address.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(expected->port, observed->mapped_address.port);

  sim_assert_idle(sim);
  TEST_ASSERT_EQUAL_size_t(1, sim_server_stats(sim).requests);
  TEST_ASSERT_EQUAL_size_t(1, sim_server_stats(sim).answers);
}

void scenario_tests() { RUN_TEST(test_sim_binding); }
