// SPDX-License-Identifier: Apache-2.0
// Internal socket helpers (POSIX sockets or Winsock) shared by the client transport and the mock Bridge.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

namespace nova::detail {

enum class WaitResult { Ready, Timeout, Error };

// Returns a connected blocking socket or -1 (error text in `err`). `timeout_ms` covers every address of
// the host; setting `cancelled` from another thread ends the wait within about 100 ms.
// shortcut: resolving a name is not under the timeout, a numeric address needs none; resolve on a thread
// of its own if names with a slow DNS server matter.
int tcp_connect(const std::string& host, std::uint16_t port, int timeout_ms, std::string& err,
                const std::atomic<bool>* cancelled = nullptr);
// Listening socket bound to host:port (port 0 = ephemeral); `bound_port` receives the port.
int tcp_listen(const std::string& host, std::uint16_t port, std::uint16_t& bound_port, std::string& err);
// Accepts one connection, -1 on error. `remote` receives the peer's address as PROTOCOL.md 4.3
// defines it: the IP address without port; for IPv6 its /64 prefix ("2001:db8::/64").
int tcp_accept(int listen_fd, std::string& remote);
// A numeric host as PROTOCOL.md 4.3 keys it: IPv4 as is, IPv4-mapped IPv6 as IPv4, other IPv6 as "<prefix>::/64".
std::string address_key(const std::string& host);
bool send_all(int fd, const char* data, std::size_t len);
// On a socket made non-blocking, send_some and recv_some return kWouldBlock instead of waiting.
void make_nonblocking(int fd);
constexpr long kWouldBlock = -2;
// One send(); returns bytes taken, <0 on error.
long send_some(int fd, const char* data, std::size_t len);
// recv(); returns bytes read, 0 on orderly close, <0 on error.
long recv_some(int fd, char* buf, std::size_t len);
// `or_writable`: Ready also when the socket takes more data.
WaitResult wait_readable(int fd, int timeout_ms, bool or_writable = false);
void shutdown_socket(int fd);
// Half-close: no more sends, the socket can still read.
void shutdown_send(int fd);
void close_socket(int fd);

}  // namespace nova::detail
