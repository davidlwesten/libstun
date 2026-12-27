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

// -u user -p password [-r realm], each null when not given
typedef struct credentials {
  char const *user;
  char const *password;
  char const *realm;
} credentials_t;

// Read the credential options, false on an unknown option or when the
// user and password don't come together, or a realm comes without them
bool parse_credentials(int argc, char *argv[], credentials_t *credentials);
