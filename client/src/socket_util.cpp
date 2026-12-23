// SPDX-License-Identifier: Apache-2.0
#include "socket_util.hpp"

#include <algorithm>
#include <chrono>
#include <climits>
#include <cstring>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <cerrno>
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
#endif

namespace nova::detail {

namespace {

// The few calls that differ between POSIX sockets and Winsock; everything else is shared below.
#if defined(_WIN32)
// A SOCKET is a kernel handle, and Windows keeps handles within 32 bits (sign-extending is safe),
// so the int descriptors used across the SDK can carry one.
SOCKET to_socket(int fd) { return static_cast<SOCKET>(static_cast<std::intptr_t>(fd)); }
int from_socket(SOCKET s) { return s == INVALID_SOCKET ? -1 : static_cast<int>(static_cast<std::intptr_t>(s)); }

std::string error_text(int code) {
    char buf[256] = {};
    DWORD n = ::FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr,
                               static_cast<DWORD>(code), 0, buf, sizeof buf, nullptr);
    std::string s(buf, n);
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '.')) s.pop_back();
    return s.empty() ? "error " + std::to_string(code) : s;
}
int last_error() { return ::WSAGetLastError(); }
std::string resolve_error(int rc) { return error_text(rc); }  // getaddrinfo returns a WSA error code
bool connect_pending(int code) { return code == WSAEWOULDBLOCK; }
bool would_block(int code) { return code == WSAEWOULDBLOCK; }

// Started once and left running: the process exit releases it.
bool winsock_ready(std::string& err) {
    static const int rc = [] {
        WSADATA data;
        return ::WSAStartup(MAKEWORD(2, 2), &data);
    }();
    if (rc != 0) err = "winsock: " + error_text(rc);
    return rc == 0;
}

int open_socket(int family, int type, int protocol) {
    return from_socket(::WSASocketW(family, type, protocol, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
}
void no_inherit(int fd) { ::SetHandleInformation(reinterpret_cast<HANDLE>(to_socket(fd)), HANDLE_FLAG_INHERIT, 0); }
void set_nonblocking(int fd, bool on) {
    u_long mode = on ? 1 : 0;
    ::ioctlsocket(to_socket(fd), FIONBIO, &mode);
}
// select(), not WSAPoll(): WSAPoll misses failed connects before Windows 10 2004.
int wait_for(int fd, bool readable, bool writable, int timeout_ms) {
    fd_set reads, writes, errors;
    FD_ZERO(&reads);
    FD_ZERO(&writes);
    FD_ZERO(&errors);
    if (readable) FD_SET(to_socket(fd), &reads);
    if (writable) FD_SET(to_socket(fd), &writes);
    FD_SET(to_socket(fd), &errors);  // a failed connect is reported here
    timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    int rc = ::select(0, &reads, &writes, &errors, timeout_ms < 0 ? nullptr : &tv);
    return rc > 0 ? 1 : rc;
}
int send_once(int fd, const char* data, std::size_t len) {
    return ::send(to_socket(fd), data, static_cast<int>(len > INT_MAX ? INT_MAX : len), 0);
}
int recv_once(int fd, char* buf, std::size_t len) {
    return ::recv(to_socket(fd), buf, static_cast<int>(len > INT_MAX ? INT_MAX : len), 0);
}
bool interrupted() { return false; }  // Winsock calls are not interrupted by signals
void close_fd(int fd) { ::closesocket(to_socket(fd)); }
constexpr int kShutdownBoth = SD_BOTH;
constexpr int kShutdownSend = SD_SEND;
#else
int to_socket(int fd) { return fd; }

std::string error_text(int code) { return std::strerror(code); }
int last_error() { return errno; }
std::string resolve_error(int rc) { return ::gai_strerror(rc); }
bool connect_pending(int code) { return code == EINPROGRESS; }
bool would_block(int code) { return code == EAGAIN || code == EWOULDBLOCK; }
bool winsock_ready(std::string&) { return true; }

int open_socket(int family, int type, int protocol) { return ::socket(family, type | SOCK_CLOEXEC, protocol); }
void no_inherit(int fd) { ::fcntl(fd, F_SETFD, FD_CLOEXEC); }
void set_nonblocking(int fd, bool on) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    ::fcntl(fd, F_SETFL, on ? flags | O_NONBLOCK : flags & ~O_NONBLOCK);
}
int wait_for(int fd, bool readable, bool writable, int timeout_ms) {
    pollfd p{fd, short((readable ? POLLIN : 0) | (writable ? POLLOUT : 0)), 0};
    return ::poll(&p, 1, timeout_ms);
}
#if defined(MSG_NOSIGNAL)
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif
ssize_t send_once(int fd, const char* data, std::size_t len) { return ::send(fd, data, len, kSendFlags); }
ssize_t recv_once(int fd, char* buf, std::size_t len) { return ::recv(fd, buf, len, 0); }
bool interrupted() { return errno == EINTR; }
void close_fd(int fd) { ::close(fd); }
constexpr int kShutdownBoth = SHUT_RDWR;
constexpr int kShutdownSend = SHUT_WR;
#endif

void configure(int fd) {
    int one = 1;
    ::setsockopt(to_socket(fd), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
#if defined(SO_NOSIGPIPE)
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
}
}  // namespace

int tcp_connect(const std::string& host, std::uint16_t port, int timeout_ms, std::string& err,
                const std::atomic<bool>* cancelled) {
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    auto left_ms = [](Clock::time_point until) {
        return int(std::max<long long>(
            0, std::chrono::duration_cast<std::chrono::milliseconds>(until - Clock::now()).count()));
    };
    if (!winsock_ready(err)) return -1;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    int rc = ::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res);
    if (rc != 0) {
        err = "cannot resolve host: " + resolve_error(rc);
        return -1;
    }
    int fd = -1;
    err = "connection failed";
    int addresses = 0;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) ++addresses;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        // An equal share of what is left, so an address that does not answer leaves time for the next.
        const auto until = Clock::now() + std::chrono::milliseconds(left_ms(deadline) / addresses--);
        fd = open_socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        set_nonblocking(fd, true);
        rc = ::connect(to_socket(fd), ai->ai_addr, static_cast<socklen_t>(ai->ai_addrlen));
        if (rc != 0 && connect_pending(last_error())) {
            do {
                rc = wait_for(fd, false, true, std::min(left_ms(until), 100));
            } while (rc == 0 && left_ms(until) > 0 && !(cancelled && *cancelled));
            if (rc == 1) {
                int so_err = 0;
                socklen_t len = sizeof so_err;
                ::getsockopt(to_socket(fd), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &len);
                rc = so_err == 0 ? 0 : -1;
                if (so_err) err = "connect: " + error_text(so_err);
            } else {
                err = rc == 0 ? "connect timed out" : "connect: poll failed";
                rc = -1;
            }
        } else if (rc != 0) {
            err = "connect: " + error_text(last_error());
        }
        if (rc == 0) {
            set_nonblocking(fd, false);
            configure(fd);
            break;
        }
        close_fd(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    return fd;
}

int tcp_listen(const std::string& host, std::uint16_t port, std::uint16_t& bound_port, std::string& err) {
    if (!winsock_ready(err)) return -1;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    addrinfo* res = nullptr;
    int rc = ::getaddrinfo(host.empty() ? nullptr : host.c_str(), std::to_string(port).c_str(), &hints, &res);
    if (rc != 0) {
        err = "cannot resolve bind address: " + resolve_error(rc);
        return -1;
    }
    int fd = open_socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        err = error_text(last_error());
        ::freeaddrinfo(res);
        return -1;
    }
#if !defined(_WIN32)  // Windows binds over TIME_WAIT anyway; its SO_REUSEADDR would also take a port in use
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#endif
    if (::bind(to_socket(fd), res->ai_addr, static_cast<socklen_t>(res->ai_addrlen)) != 0 ||
        ::listen(to_socket(fd), 16) != 0) {
        err = "bind/listen: " + error_text(last_error());
        close_fd(fd);
        ::freeaddrinfo(res);
        return -1;
    }
    ::freeaddrinfo(res);
    sockaddr_storage ss{};
    socklen_t len = sizeof ss;
    ::getsockname(to_socket(fd), reinterpret_cast<sockaddr*>(&ss), &len);
    bound_port = ss.ss_family == AF_INET6 ? ntohs(reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port)
                                          : ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
    return fd;
}

std::string address_key(const std::string& host) {
    std::string ignored;
    winsock_ready(ignored);  // inet_pton/inet_ntop may run before any socket was opened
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
#if defined(_WIN32)
    int fd = from_socket(::accept(to_socket(listen_fd), reinterpret_cast<sockaddr*>(&ss), &len));
#else
    int fd = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&ss), &len);
#endif
    if (fd < 0) return -1;
    no_inherit(fd);
    configure(fd);
    char host[NI_MAXHOST] = {};
    if (::getnameinfo(reinterpret_cast<sockaddr*>(&ss), len, host, sizeof host, nullptr, 0, NI_NUMERICHOST) == 0)
        remote = address_key(host);
    return fd;
}

bool send_all(int fd, const char* data, std::size_t len) {
    while (len > 0) {
        auto n = send_once(fd, data, len);
        if (n < 0) {
            if (interrupted()) continue;
            return false;
        }
        data += n;
        len -= std::size_t(n);
    }
    return true;
}

void make_nonblocking(int fd) { set_nonblocking(fd, true); }

long send_some(int fd, const char* data, std::size_t len) {
    for (;;) {
        auto n = send_once(fd, data, len);
        if (n >= 0) return long(n);
        if (!interrupted()) return would_block(last_error()) ? kWouldBlock : -1;
    }
}

long recv_some(int fd, char* buf, std::size_t len) {
    for (;;) {
        auto n = recv_once(fd, buf, len);
        if (n >= 0) return long(n);
        if (!interrupted()) return would_block(last_error()) ? kWouldBlock : -1;
    }
}

WaitResult wait_readable(int fd, int timeout_ms, bool or_writable) {
    for (;;) {
        int rc = wait_for(fd, true, or_writable, timeout_ms < 0 ? 0 : timeout_ms);
        if (rc < 0 && interrupted()) continue;
        if (rc < 0) return WaitResult::Error;
        return rc == 0 ? WaitResult::Timeout : WaitResult::Ready;
    }
}

void shutdown_socket(int fd) {
    if (fd >= 0) ::shutdown(to_socket(fd), kShutdownBoth);
}

void shutdown_send(int fd) {
    if (fd >= 0) ::shutdown(to_socket(fd), kShutdownSend);
}

void close_socket(int fd) {
    if (fd >= 0) close_fd(fd);
}

}  // namespace nova::detail
