// SPDX-License-Identifier: Apache-2.0
#include "socket_util.hpp"

#if defined(_WIN32)
// shortcut: no winsock port yet; every call fails. Upgrade when a Windows client is needed.
namespace nova::detail {
int tcp_connect(const std::string&, std::uint16_t, int, std::string& err) { err = "TCP transport not implemented on Windows"; return -1; }
int tcp_listen(const std::string&, std::uint16_t, std::uint16_t&, std::string& err) { err = "not implemented on Windows"; return -1; }
int tcp_accept(int, std::string&) { return -1; }
std::string address_key(const std::string& host) { return host; }
bool send_all(int, const char*, std::size_t) { return false; }
long recv_some(int, char*, std::size_t) { return -1; }
WaitResult wait_readable(int, int) { return WaitResult::Error; }
void shutdown_socket(int) {}
void close_socket(int) {}
}  // namespace nova::detail
#else

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 0  // macOS: FD_CLOEXEC is not set atomically
#endif

namespace nova::detail {

namespace {
void configure(int fd) {
    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#if defined(SO_NOSIGPIPE)
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
}
#if defined(MSG_NOSIGNAL)
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif
}  // namespace

int tcp_connect(const std::string& host, std::uint16_t port, int timeout_ms, std::string& err) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    int rc = ::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res);
    if (rc != 0) {
        err = std::string("cannot resolve host: ") + ::gai_strerror(rc);
        return -1;
    }
    int fd = -1;
    err = "connection failed";
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) continue;
        int flags = ::fcntl(fd, F_GETFL, 0);
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        rc = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            pollfd p{fd, POLLOUT, 0};
            rc = ::poll(&p, 1, timeout_ms);
            if (rc == 1) {
                int so_err = 0;
                socklen_t len = sizeof so_err;
                ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len);
                rc = so_err == 0 ? 0 : -1;
                if (so_err) err = std::string("connect: ") + std::strerror(so_err);
            } else {
                err = rc == 0 ? "connect timed out" : "connect: poll failed";
                rc = -1;
            }
        } else if (rc != 0) {
            err = std::string("connect: ") + std::strerror(errno);
        }
        if (rc == 0) {
            ::fcntl(fd, F_SETFL, flags);
            configure(fd);
            break;
        }
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    return fd;
}

int tcp_listen(const std::string& host, std::uint16_t port, std::uint16_t& bound_port, std::string& err) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    addrinfo* res = nullptr;
    int rc = ::getaddrinfo(host.empty() ? nullptr : host.c_str(), std::to_string(port).c_str(), &hints, &res);
    if (rc != 0) {
        err = std::string("cannot resolve bind address: ") + ::gai_strerror(rc);
        return -1;
    }
    int fd = ::socket(res->ai_family, res->ai_socktype | SOCK_CLOEXEC, res->ai_protocol);
    if (fd < 0) {
        err = std::strerror(errno);
        ::freeaddrinfo(res);
        return -1;
    }
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (::bind(fd, res->ai_addr, res->ai_addrlen) != 0 || ::listen(fd, 16) != 0) {
        err = std::string("bind/listen: ") + std::strerror(errno);
        ::close(fd);
        ::freeaddrinfo(res);
        return -1;
    }
    ::freeaddrinfo(res);
    sockaddr_storage ss{};
    socklen_t len = sizeof ss;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len);
    bound_port = ss.ss_family == AF_INET6 ? ntohs(reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port)
                                          : ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
    return fd;
}

std::string address_key(const std::string& host) {
    in6_addr a{};
    if (::inet_pton(AF_INET6, host.c_str(), &a) != 1) return host;  // IPv4 (or a scoped name): as it is
    char out[INET6_ADDRSTRLEN] = {};
    if (IN6_IS_ADDR_V4MAPPED(&a)) return ::inet_ntop(AF_INET, a.s6_addr + 12, out, sizeof out) ? out : host;
    std::memset(a.s6_addr + 8, 0, 8);  // PROTOCOL.md 4.3: an IPv6 peer is identified by its /64
    return ::inet_ntop(AF_INET6, &a, out, sizeof out) ? std::string(out) + "/64" : host;
}

int tcp_accept(int listen_fd, std::string& remote) {
    sockaddr_storage ss{};
    socklen_t len = sizeof ss;
    int fd = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&ss), &len);
    if (fd < 0) return -1;
    ::fcntl(fd, F_SETFD, FD_CLOEXEC);
    configure(fd);
    char host[NI_MAXHOST] = {};
    if (::getnameinfo(reinterpret_cast<sockaddr*>(&ss), len, host, sizeof host, nullptr, 0, NI_NUMERICHOST) == 0)
        remote = address_key(host);
    return fd;
}

bool send_all(int fd, const char* data, std::size_t len) {
    while (len > 0) {
        ssize_t n = ::send(fd, data, len, kSendFlags);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        data += n;
        len -= std::size_t(n);
    }
    return true;
}

long recv_some(int fd, char* buf, std::size_t len) {
    for (;;) {
        ssize_t n = ::recv(fd, buf, len, 0);
        if (n < 0 && errno == EINTR) continue;
        return long(n);
    }
}

WaitResult wait_readable(int fd, int timeout_ms) {
    pollfd p{fd, POLLIN, 0};
    for (;;) {
        int rc = ::poll(&p, 1, timeout_ms < 0 ? 0 : timeout_ms);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) return WaitResult::Error;
        return rc == 0 ? WaitResult::Timeout : WaitResult::Ready;
    }
}

void shutdown_socket(int fd) {
    if (fd >= 0) ::shutdown(fd, SHUT_RDWR);
}

void close_socket(int fd) {
    if (fd >= 0) ::close(fd);
}

}  // namespace nova::detail
#endif
