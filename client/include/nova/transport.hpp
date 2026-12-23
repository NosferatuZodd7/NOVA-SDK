// SPDX-License-Identifier: Apache-2.0
// Transport abstraction: one bidirectional stream of text messages.
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "nova/result.hpp"

namespace nova {

struct Endpoint {
    std::string host = "127.0.0.1";
    std::uint16_t port = 7710;
    std::string path = "/nova/v1";
};

// Thread-safety contract: send() may be called from several threads (the
// client serializes them anyway), receive() from one thread only, close()
// from any thread at any time and must unblock a pending connect() or
// receive().
// Limits: `timeout` is the total for the call, whatever the peer sends (pings,
// half messages). send() and close() must not wait for the peer: a request ends
// at its limit only if they return. The built-in WebSocket transport keeps what
// the socket does not take (at most 16 MiB, then send() returns false) and
// receive() sends it.
class ITransport {
public:
    enum class RecvStatus { Message, Timeout, Closed };

    virtual ~ITransport() = default;
    virtual Result<void> connect(const Endpoint& endpoint, std::chrono::milliseconds timeout) = 0;
    virtual bool send(const std::string& text) = 0;
    virtual RecvStatus receive(std::string& out, std::chrono::milliseconds timeout) = 0;
    virtual void close() = 0;
};

using TransportFactory = std::function<std::unique_ptr<ITransport>()>;

// RFC 6455 over TCP (POSIX sockets: Linux, macOS, BSD). On Windows connect()
// currently fails with TRANSPORT_ERROR (winsock port is a TODO).
std::unique_ptr<ITransport> make_websocket_transport();

// Server side of an in-process transport (implemented by the mock Bridge).
class InProcessServer {
public:
    struct Peer {
        std::function<void(const std::string&)> deliver;  // server -> client message
        std::function<void()> close;                      // server closes the connection
        // Optional: close with a WebSocket close code and reason (PROTOCOL.md 1); `close` when empty.
        std::function<void(std::uint16_t code, const std::string& reason)> close_with;
        // The peer's address as PROTOCOL.md 4.3 defines it (IP address; IPv6: its /64 prefix).
        std::string remote_address = "inprocess";
    };
    virtual ~InProcessServer() = default;
    // Returns a connection id, or nullopt to refuse the connection.
    virtual std::optional<std::uint64_t> on_open(Peer peer) = 0;
    virtual void on_message(std::uint64_t connection, const std::string& text) = 0;
    // Client closed the connection (not called after a server-side close).
    virtual void on_close(std::uint64_t connection) = 0;
};

// Message passing in the same process, no sockets. `server` must outlive the transport.
std::unique_ptr<ITransport> make_inprocess_transport(InProcessServer& server);

}  // namespace nova
