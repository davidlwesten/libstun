#include "common.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

stun_time_ms_t now(void) {
  struct timespec ts = {};
  [[maybe_unused]] int const result = clock_gettime(CLOCK_MONOTONIC, &ts);
  assert(result == 0);
  return (stun_time_ms_t)ts.tv_sec * 1000 +
         (stun_time_ms_t)ts.tv_nsec / 1000000;
}

stun_const_view_t view_of(char const *text) {
  return (stun_const_view_t){
      .size = strlen(text),
      .data = (uint8_t const *)text,
  };
}

char const *result_name(stun_result_t result) {
  switch (result) {
  case STUN_RESULT_OK:
    return "ok";
  case STUN_RESULT_INVALID:
    return "invalid";
  case STUN_RESULT_NO_SPACE:
    return "no space";
  case STUN_RESULT_CALLBACK:
    return "callback failed";
  }
  return "unknown";
}

bool fill(void * /*ctx*/, size_t size, uint8_t data[]) {
  size_t filled = 0;
  while (filled < size) {
    ssize_t const result = getrandom(data + filled, size - filled, 0);
    if (result < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    filled += (size_t)result;
  }
  return true;
}

void parse_server(char const *argument, server_t *server) {
  snprintf(server->port, sizeof(server->port), "3478");

  char const *host_start = argument;
  char const *host_end = argument + strlen(argument);
  if (argument[0] == '[') {
    char const *bracket = strchr(argument, ']');
    if (!bracket) {
      fprintf(stderr, "%s: unterminated '['\n", argument);
      exit(EXIT_FAILURE);
    }
    host_start++;
    host_end = bracket;
    if (bracket[1] == ':') {
      snprintf(server->port, sizeof(server->port), "%s", bracket + 2);
    }
  } else {
    char const *colon = strchr(argument, ':');
    // more than one colon: a bare IPv6 address
    if (colon && strchr(colon + 1, ':') == nullptr) {
      host_end = colon;
      snprintf(server->port, sizeof(server->port), "%s", colon + 1);
    }
  }

  snprintf(server->host, sizeof(server->host), "%.*s",
           (int)(host_end - host_start), host_start);
}

endpoint_t resolve(server_t const *server, int family, bool addrconfig) {
  int flags = AI_NUMERICSERV;
  if (addrconfig) {
    flags |= AI_ADDRCONFIG;
  }

  struct addrinfo const hints = {
      .ai_family = family,
      .ai_socktype = SOCK_DGRAM,
      .ai_flags = flags,
  };
  struct addrinfo *addresses = nullptr;
  int const error = getaddrinfo(server->host, server->port, &hints, &addresses);
  if (error != 0) {
    fprintf(stderr, "%s: %s\n", server->host, gai_strerror(error));
    exit(EXIT_FAILURE);
  }

  struct addrinfo *chosen = addresses;
  if (family != AF_UNSPEC) {
    for (; chosen; chosen = chosen->ai_next) {
      if (chosen->ai_family == family) {
        break;
      }
    }

    if (!chosen) {
      fprintf(stderr, "%s: no %s address\n", server->host,
              family == AF_INET ? "IPv4" : "IPv6");
      exit(EXIT_FAILURE);
    }
  }

  endpoint_t resolved = {};
  memcpy(&resolved.address, chosen->ai_addr, chosen->ai_addrlen);
  resolved.length = (socklen_t)chosen->ai_addrlen;

  freeaddrinfo(addresses);

  return resolved;
}

int udp_socket(int family) {
  // a datagram poll reported can still be dropped before it's read
  int const fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK, 0);
  if (fd == -1) {
    perror("socket");
    exit(EXIT_FAILURE);
  }
  return fd;
}

bool wait_readable(int fd, stun_optional_time_ms_t deadline) {
  int timeout = -1;
  if (deadline.has_value) {
    auto const current = now();
    timeout = deadline.value > current ? (int)(deadline.value - current) : 0;
  }

  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  int const ready = poll(&pfd, 1, timeout);
  if (ready == -1 && errno != EINTR) {
    perror("poll");
    exit(EXIT_FAILURE);
  }

  return ready > 0;
}

bool read_datagram(int fd, size_t size, uint8_t data[size], size_t *length) {
  ssize_t const received = recv(fd, data, size, 0);
  if (received == -1) {
    if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
      perror("recv");
    }

    return false;
  }

  *length = (size_t)received;
  return true;
}

void print_address(FILE *stream, stun_socket_address_t const *address) {
  static uint8_t const v4_mapped[12] = {[10] = 0xFF, 0xFF};
  char text[INET6_ADDRSTRLEN];

  if (memcmp(address->ip.addr, v4_mapped, sizeof(v4_mapped)) == 0) {
    inet_ntop(AF_INET, address->ip.addr + 12, text, sizeof(text));
    fprintf(stream, "%s:%u\n", text, address->port);
  } else {
    inet_ntop(AF_INET6, address->ip.addr, text, sizeof(text));
    fprintf(stream, "[%s]:%u\n", text, address->port);
  }
}

binding_answer_t read_binding_answer(stun_message_t const *message,
                                     stun_attribute_iterator_t *attributes) {
  binding_answer_t answer = {
      .success = message->message_class == STUN_CLASS_SUCCESS,
      .has_unknown = message->unknown.count > 0,
      .unknown_type = message->unknown.types[0],
  };

  for (auto next = stun_attribute_next(attributes); next.has_value;
       next = stun_attribute_next(attributes)) {
    if (answer.success &&
        next.value.type == STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS) {
      answer.has_mapped = true;
      answer.mapped = stun_xor_address_decode(next.value.xor_mapped_address,
                                              message->transaction_id);
    } else if (!answer.success &&
               next.value.type == STUN_ATTRIBUTE_ERROR_CODE) {
      answer.error_code = next.value.error_code;
    } else if (!answer.success && !answer.has_alternate &&
               next.value.type == STUN_ATTRIBUTE_ALTERNATE_SERVER) {
      answer.has_alternate = true;
      answer.alternate = next.value.alternate_server;
    }
  }

  return answer;
}

bool parse_credentials(int argc, char *argv[], credentials_t *credentials) {
  *credentials = (credentials_t){};
  int opt;
  while ((opt = getopt(argc, argv, "u:p:r:")) != -1) {
    switch (opt) {
    case 'u':
      credentials->user = optarg;
      break;
    case 'p':
      credentials->password = optarg;
      break;
    case 'r':
      credentials->realm = optarg;
      break;
    default:
      return false;
    }
  }

  return (credentials->user == nullptr) == (credentials->password == nullptr) &&
         (credentials->realm == nullptr || credentials->password != nullptr);
}
