// SPDX-License-Identifier: Apache-2.0
// Internal socket helpers (POSIX sockets or Winsock) shared by the client transport and the mock Bridge.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace nova::detail {

enum class WaitResult { Ready, Timeout, Error };

// Returns a connected blocking socket or -1 (error text in `err`).
int tcp_connect(const std::string& host, std::uint16_t port, int timeout_ms, std::string& err);
// Listening socket bound to host:port (port 0 = ephemeral); `bound_port` receives the port.
int tcp_listen(const std::string& host, std::uint16_t port, std::uint16_t& bound_port, std::string& err);
// Accepts one connection, -1 on error. `remote` receives the peer's address as PROTOCOL.md 4.3
// defines it: the IP address without port; for IPv6 its /64 prefix ("2001:db8::/64").
int tcp_accept(int listen_fd, std::string& remote);
// A numeric host as PROTOCOL.md 4.3 keys it: IPv4 as is, IPv4-mapped IPv6 as IPv4, other IPv6 as "<prefix>::/64".
std::string address_key(const std::string& host);
bool send_all(int fd, const char* data, std::size_t len);
// recv(); returns bytes read, 0 on orderly close, <0 on error.
long recv_some(int fd, char* buf, std::size_t len);
WaitResult wait_readable(int fd, int timeout_ms);
void shutdown_socket(int fd);
// Half-close: no more sends, the socket can still read.
void shutdown_send(int fd);
void close_socket(int fd);

}  // namespace nova::detail
