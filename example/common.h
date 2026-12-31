#pragma once

#include <byo/stun/stun.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>

// The largest datagram the examples read, an Ethernet MTU's worth: more
// than they send, since what arrives isn't theirs to size. A longer one
// is cut short and fails to parse
static constexpr size_t MAX_DATAGRAM_SIZE = 1500;

// Monotonic milliseconds, the clock the agent runs on
stun_time_ms_t now(void);

// The stun_rng callback, reading getrandom
bool fill(void *ctx, size_t size, uint8_t data[]);

// A string's bytes, without the terminator
stun_const_view_t view_of(char const *text);

// A stun_result_t in words, for stderr
char const *result_name(stun_result_t result);

// host, host:port, [host] or [host]:port, port 3478 unless given
typedef struct server {
  char host[256];
  char port[32];
} server_t;

// Split a server argument into its host and port
void parse_server(char const *argument, server_t *server);

// One resolved address of a server, to send datagrams to
typedef struct endpoint {
  struct sockaddr_storage address;
  socklen_t length;
} endpoint_t;

// Resolve a server and pick one of its addresses, the first one in
// `family` when pinned, the first resolved when AF_UNSPEC.  With
// `addrconfig` only families with a configured address count, and
// loopback is not configured, so a host without global IPv6 loses even
// a numeric [::1]
endpoint_t resolve(server_t const *server, int family, bool addrconfig);

// A non-blocking UDP socket for `family`
int udp_socket(int family);

// Wait until `fd` has a datagram or `deadline` passes, true for a datagram
bool wait_readable(int fd, stun_optional_time_ms_t deadline);

// Read one datagram from a socket wait_readable reported, false when there
// was none after all
bool read_datagram(int fd, size_t size, uint8_t data[size], size_t *length);

// Print an address as 1.2.3.4:5000 or [2001:db8::1]:5000
void print_address(FILE *stream, stun_socket_address_t const *address);

// What a Binding answer says
typedef struct binding_answer {
  bool success;
  /// true if a success carried XOR-MAPPED-ADDRESS
  bool has_mapped;
  stun_socket_address_t mapped;
  /// an error's ERROR-CODE, 0 if it had none
  uint16_t error_code;
  /// true if an error carried ALTERNATE-SERVER
  bool has_alternate;
  /// the first one
  stun_socket_address_t alternate;
  /// true if the answer had a comprehension-required type we don't know
  bool has_unknown;
  /// the first such type
  uint16_t unknown_type;
} binding_answer_t;

// Read a Binding answer's attributes
binding_answer_t read_binding_answer(stun_message_t const *message,
                                     stun_attribute_iterator_t *attributes);

// -u user -p password, each null when not given
typedef struct credentials {
  char const *user;
  char const *password;
} credentials_t;

// The 576-byte IPv4 packet a UDP request should stay within when the path
// MTU is unknown, less the 20-byte IP and 8-byte UDP headers; IPv6 allows
// more, and a challenge too large for it fails the send with NO_SPACE
static constexpr size_t MAX_REQUEST_SIZE = 576 - 20 - 8;

// Where a client's exchange with its server stands
typedef enum client_state {
  WAITING,
  SUCCEEDED,
  FAILED,
} client_state_t;

// A client's socket, connected so only its server's datagrams arrive, and
// the agent running its exchange
typedef struct client {
  int socket;
  stun_agent_t *agent;
  /// how requests to the server are retransmitted
  stun_retransmit_config_t retransmit;
} client_t;

// Connect to a server argument and begin an agent, false after printing
// why it couldn't
bool client_begin(char const *server, client_t *client);

// End the agent and close the socket
void client_end(client_t *client);

// What a client does with an answer; WAITING when it sent the request
// again
typedef client_state_t (*response_handler_t)(stun_event_t const *event,
                                             void *ctx);

// Drive the agent until `on_response` ends the exchange the first request
// started, or report why the request couldn't go out
client_state_t client_run(client_t *client,
                          stun_result_t first,
                          response_handler_t on_response,
                          void *ctx);

// Print a Binding answer's mapped address to stdout, or why it has none to
// stderr; true for the address
bool print_answer(stun_message_t const *message,
                  stun_attribute_iterator_t *attributes);
