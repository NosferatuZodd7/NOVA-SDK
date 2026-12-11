// SPDX-License-Identifier: Apache-2.0
// Internal POSIX socket helpers shared by the client transport and the mock Bridge.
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
// Accepts one connection, -1 on error. `remote` receives "addr:port".
int tcp_accept(int listen_fd, std::string& remote);
bool send_all(int fd, const char* data, std::size_t len);
// recv(); returns bytes read, 0 on orderly close, <0 on error.
long recv_some(int fd, char* buf, std::size_t len);
WaitResult wait_readable(int fd, int timeout_ms);
void shutdown_socket(int fd);
void close_socket(int fd);

}  // namespace nova::detail
