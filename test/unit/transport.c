#include <unity.h>

#include "runner.h"
#include "transport.h"

static stun_retransmit_config_t const DEFAULTS = {
    .rto = STUN_RETRANSMIT_DEFAULT_RTO,
    .attempts = STUN_RETRANSMIT_DEFAULT_ATTEMPTS,
    .last_wait = STUN_RETRANSMIT_DEFAULT_LAST_WAIT};

static void test_transport_once_sends_once() {
  stun_transport_t transport =
      stun_transport_start(STUN_TRANSPORT_ONCE, (stun_retransmit_config_t){});
  TEST_ASSERT_TRUE(stun_transport_deadline(&transport).has_value);
  TEST_ASSERT_EQUAL(STUN_TRANSPORT_SEND,
                    stun_transport_update(&transport, 1000));
  TEST_ASSERT_FALSE(stun_transport_deadline(&transport).has_value);
}

static void test_transport_reliable_follows_schedule() {
  stun_transport_t transport =
      stun_transport_start(STUN_TRANSPORT_RELIABLE, DEFAULTS);
  TEST_ASSERT_EQUAL(STUN_TRANSPORT_SEND, stun_transport_update(&transport, 0));

  auto const deadline = stun_transport_deadline(&transport);
  TEST_ASSERT_TRUE(deadline.has_value);
  TEST_ASSERT_EQUAL_UINT64(500, deadline.value);
  TEST_ASSERT_EQUAL(STUN_TRANSPORT_WAIT,
                    stun_transport_update(&transport, 499));
  TEST_ASSERT_EQUAL(STUN_TRANSPORT_SEND,
                    stun_transport_update(&transport, 500));
}

static void test_transport_reliable_fails_when_schedule_runs_out() {
  stun_transport_t transport =
      stun_transport_start(STUN_TRANSPORT_RELIABLE, DEFAULTS);
  for (int i = 0; i < 7; ++i) {
    auto const deadline = stun_transport_deadline(&transport);
    TEST_ASSERT_EQUAL(STUN_TRANSPORT_SEND,
                      stun_transport_update(&transport, deadline.value));
  }

  TEST_ASSERT_EQUAL(STUN_TRANSPORT_FAIL,
                    stun_transport_update(&transport, 39500));
}

void transport_tests() {
  RUN_TEST(test_transport_once_sends_once);
  RUN_TEST(test_transport_reliable_follows_schedule);
  RUN_TEST(test_transport_reliable_fails_when_schedule_runs_out);
}
