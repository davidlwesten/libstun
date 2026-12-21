#pragma once

#include <byo/stun/stun.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

// Monotonic milliseconds, the clock the agent runs on
stun_time_ms_t now(void);

// The stun_rng callback, reading getrandom
bool fill(void *ctx, size_t size, uint8_t data[]);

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

// A UDP socket for `family`
int udp_socket(int family);

// Wait until `fd` has a datagram or `deadline` passes
void wait_readable(int fd, stun_optional_time_ms_t deadline);

// Print an address as 1.2.3.4:5000 or [2001:db8::1]:5000
void print_address(stun_socket_address_t const *address);
