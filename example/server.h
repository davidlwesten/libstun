#pragma once

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// host, host:port, [host] or [host]:port, port 3478 unless given
typedef struct server {
  char host[256];
  char port[32];
} server_t;

static void parse_server(char const *argument, server_t *server) {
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
