// SPDX-License-Identifier: Apache-2.0
// Minimal blocking WebSocket server (thread per connection) feeding an InProcessServer.
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "nova/result.hpp"
#include "nova/transport.hpp"

namespace nova::mock::detail {

class WsServer {
public:
    explicit WsServer(InProcessServer& handler) : handler_(handler) {}
    ~WsServer() { stop(); }
    Result<std::uint16_t> start(const std::string& host, std::uint16_t port);
    void stop();

    struct ConnIo;  // internal

private:
    void accept_loop();
    void serve(std::shared_ptr<ConnIo> io);

    InProcessServer& handler_;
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
