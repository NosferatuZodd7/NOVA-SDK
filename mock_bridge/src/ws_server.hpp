// SPDX-License-Identifier: Apache-2.0
// Minimal blocking WebSocket server (thread per connection) feeding an InProcessServer.
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "nova/result.hpp"
#include "nova/transport.hpp"

namespace nova::mock::detail {

class WsServer {
public:
    // Connection slots (PROTOCOL.md 1): `reserve` is asked before each upgrade (false: HTTP 503 with
    // Retry-After); a reserved upgrade then opens through `open`, or gives the slot back with `release`.
    struct Slots {
        std::function<bool()> reserve;
        std::function<void()> release;
        std::function<std::optional<std::uint64_t>(InProcessServer::Peer)> open;
    };
    WsServer(InProcessServer& handler, Slots slots) : handler_(handler), slots_(std::move(slots)) {}
    ~WsServer() { stop(); }
    Result<std::uint16_t> start(const std::string& host, std::uint16_t port);
    void stop();

    struct ConnIo;  // internal

private:
    void accept_loop();
    void serve(std::shared_ptr<ConnIo> io, const std::string& remote);

    InProcessServer& handler_;
    Slots slots_;
    int listen_fd_ = -1;
    std::atomic<bool> stopping_{false};
    std::thread accept_thread_;
    std::mutex mu_;
    struct Worker {
        std::thread thread;
        std::shared_ptr<ConnIo> io;
    };
    std::vector<Worker> workers_;
};

}  // namespace nova::mock::detail
