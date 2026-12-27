#include <byo/stun/stun.h>

#include <unity.h>

#include "runner.h"
#include "scenario.h"

SIM_SCENARIO(test_sim_agent_server) {
  sim_start_with_agent_server(sim);
  auto const transaction = sim_binding(sim);

  sim_run_for(sim, SIM_ROUND_TRIP);
  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);
  TEST_ASSERT_EQUAL_size_t(1, observed->send_count);

  sim_assert_idle(sim);
}

SIM_SCENARIO(test_sim_agent_server_under_faults) {
  sim_start_with_agent_server(sim);
  sim_set_faults(sim, (sim_random_faults_config_t){
                          .loss_percent = 10,
                          .duplicate_percent = 20,
                          .jitter = 50,
                          .rng = sim->seed ^ 0xA63E0000,
                      });

  stun_transaction_t *transactions[4];
  for (int i = 0; i < 4; ++i) {
    transactions[i] = sim_binding(sim);
  }

  sim_run_for(sim, 40 * SIM_SECOND);

  for (int i = 0; i < 4; ++i) {
    auto const observed = sim_observer_find(&sim->observer, transactions[i]);
    TEST_ASSERT_TRUE(observed->has_outcome);
    TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);
  }

  sim_assert_idle(sim);
}

SIM_SCENARIO(test_sim_agent_server_answers_later) {
  sim_start_with_agent_server(sim);

  sim_hold(sim);

  stun_transaction_t *transactions[3];
  for (int i = 0; i < 3; ++i) {
    transactions[i] = sim_binding(sim);
  }

  sim_run_for(sim, 100);

  for (int i = 0; i < 3; ++i) {
    auto const observed = sim_observer_find(&sim->observer, transactions[i]);
    TEST_ASSERT_FALSE(observed->has_outcome);
  }

  sim_answer(sim);

  sim_run_for(sim, 100);

  for (int i = 0; i < 3; ++i) {
    auto const observed = sim_observer_find(&sim->observer, transactions[i]);
    TEST_ASSERT_TRUE(observed->has_outcome);
    TEST_ASSERT_EQUAL(SIM_OUTCOME_SUCCESS, observed->outcome);
    TEST_ASSERT_EQUAL_size_t(1, observed->send_count);
  }

  sim_assert_idle(sim);
}

SIM_SCENARIO(test_sim_agent_server_redirects) {
  sim_start_with_agent_server(sim);
  stun_socket_address_t const alternate = {
      .ip = {{0x20, 0x01, 0x0D, 0xB8, [15] = 1}},
      .port = 3479,
  };
  sim_redirect(sim, alternate);
  auto const transaction = sim_binding(sim);

  sim_run_for(sim, SIM_ROUND_TRIP);
  auto const observed = sim_observer_find(&sim->observer, transaction);
  TEST_ASSERT_TRUE(observed->has_outcome);
  TEST_ASSERT_EQUAL(SIM_OUTCOME_ERROR, observed->outcome);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_TRY_ALTERNATE, observed->error_code);
  TEST_ASSERT_TRUE(observed->has_alternate);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(alternate.ip.addr,
                                observed->alternate_server.ip.addr,
                                sizeof(alternate.ip.addr));
  TEST_ASSERT_EQUAL_UINT16(alternate.port, observed->alternate_server.port);

  sim_assert_idle(sim);
}

void server_scenario_tests() {
  RUN_TEST(test_sim_agent_server);
  RUN_TEST(test_sim_agent_server_under_faults);
  RUN_TEST(test_sim_agent_server_answers_later);
  RUN_TEST(test_sim_agent_server_redirects);
}
