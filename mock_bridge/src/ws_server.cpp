// SPDX-License-Identifier: Apache-2.0
#include "ws_server.hpp"

#include <chrono>

#include "nova/protocol/websocket.hpp"
#include "socket_util.hpp"

namespace nova::mock::detail {

namespace ws = protocol::ws;
namespace net = nova::detail;

struct WsServer::ConnIo {
    std::mutex wmu;
    int fd = -1;
    bool closed = false;  // close frame sent / socket shut down
    std::atomic<bool> done{false};

    bool write(const std::string& bytes) {
        std::lock_guard<std::mutex> lock(wmu);
        return !closed && fd >= 0 && net::send_all(fd, bytes.data(), bytes.size());
    }
    void close_with(std::uint16_t code, const std::string& reason = {}) {
        std::lock_guard<std::mutex> lock(wmu);
        if (closed || fd < 0) return;
        closed = true;
        auto frame = ws::encode_close(ws::Role::Server, code, reason);
        net::send_all(fd, frame.data(), frame.size());
        // Send side only: shutting down reads while the peer still sends makes Windows reset the
        // connection, and the peer then loses this close frame unread (serve() drains instead).
        net::shutdown_send(fd);
    }
    bool is_closed() {
        std::lock_guard<std::mutex> lock(wmu);
        return closed;
    }
};

Result<std::uint16_t> WsServer::start(const std::string& host, std::uint16_t port) {
    std::string err;
    std::uint16_t bound = 0;
    listen_fd_ = net::tcp_listen(host, port, bound, err);
    if (listen_fd_ < 0) return make_error(ErrorCode::TransportError, err);
    accept_thread_ = std::thread([this] { accept_loop(); });
    return bound;
}

void WsServer::stop() {
    if (stopping_.exchange(true)) return;
    if (accept_thread_.joinable()) accept_thread_.join();
    net::close_socket(listen_fd_);
    listen_fd_ = -1;
    std::vector<Worker> workers;
    {
        std::lock_guard<std::mutex> lock(mu_);
        workers.swap(workers_);
    }
    for (auto& w : workers) {
        {
            std::lock_guard<std::mutex> lock(w.io->wmu);
            net::shutdown_socket(w.io->fd);
        }
        w.thread.join();
    }
}

void WsServer::accept_loop() {
    while (!stopping_) {
        if (net::wait_readable(listen_fd_, 100) != net::WaitResult::Ready) continue;
        std::string remote;
        int fd = net::tcp_accept(listen_fd_, remote);
        if (fd < 0) continue;
        auto io = std::make_shared<ConnIo>();
        io->fd = fd;
        std::lock_guard<std::mutex> lock(mu_);
        // Reap finished workers so a long-running mock does not accumulate threads.
        for (auto it = workers_.begin(); it != workers_.end();) {
            if (it->io->done) {
                it->thread.join();
                it = workers_.erase(it);
            } else {
                ++it;
            }
        }
        workers_.push_back({std::thread([this, io, remote] {
                                serve(io, remote);
                                io->done = true;
                            }),
                            io});
    }
}

void WsServer::serve(std::shared_ptr<ConnIo> io, const std::string& remote) {
    char buf[16384];
    std::string head;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    ws::UpgradeRequest req;
    std::size_t consumed = 0;
    std::string err;
    bool upgraded = false;
    while (!stopping_ && std::chrono::steady_clock::now() < deadline) {
        auto st = ws::parse_upgrade_request(head, req, consumed, err);
        if (st == ws::ParseStatus::Invalid) {
            io->write(ws::make_http_error(400, "Bad Request"));
            break;
        }
        if (st == ws::ParseStatus::Ok) {
            if (req.path != protocol::kDefaultPath) {
                io->write(ws::make_http_error(404, "Not Found"));
                break;
            }
            // PROTOCOL.md 1: v1 has no browser clients; a handshake with an Origin header is refused.
            if (req.headers.count("origin")) {
                io->write(ws::make_http_error(403, "Forbidden"));
                break;
            }
            if (!slots_.reserve()) {
                auto resp = ws::make_http_error(503, "Service Unavailable");
                io->write(resp.insert(resp.find("\r\n") + 2, "Retry-After: 1\r\n"));
                break;
            }
            upgraded = io->write(ws::make_upgrade_response(req.key));
            if (!upgraded) slots_.release();
            break;
        }
        if (net::wait_readable(io->fd, 100) != net::WaitResult::Ready) continue;
        long n = net::recv_some(io->fd, buf, sizeof buf);
        if (n <= 0) break;
        head.append(buf, std::size_t(n));
    }

    if (upgraded) {
        ws::Decoder decoder(ws::Role::Server);
        decoder.feed(head.data() + consumed, head.size() - consumed);
        InProcessServer::Peer peer;
        std::weak_ptr<ConnIo> weak = io;
        peer.deliver = [weak](const std::string& text) {
            if (auto p = weak.lock()) p->write(ws::encode_message(ws::Role::Server, ws::Opcode::Text, text));
        };
        peer.close = [weak] {
            if (auto p = weak.lock()) p->close_with(ws::close_code::Normal);
        };
        peer.close_with = [weak](std::uint16_t code, const std::string& reason) {
            if (auto p = weak.lock()) p->close_with(code, reason);
        };
        peer.remote_address = remote;
        auto id = slots_.open(peer);
        bool running = id.has_value();
        while (running && !stopping_ && !io->is_closed()) {
            ws::Message m;
            auto st = decoder.next(m);
            if (st == ws::Decoder::Status::Error) {
                io->close_with(decoder.error_code());
                break;
            }
            if (st == ws::Decoder::Status::Message) {
                switch (m.opcode) {
                    case ws::Opcode::Text: handler_.on_message(*id, m.payload); break;
                    case ws::Opcode::Ping: io->write(ws::encode_message(ws::Role::Server, ws::Opcode::Pong, m.payload)); break;
                    case ws::Opcode::Pong: break;
                    case ws::Opcode::Close: io->close_with(ws::close_code::Normal); running = false; break;
                    default: io->close_with(ws::close_code::UnsupportedData); running = false; break;
                }
                continue;
            }
            auto w = net::wait_readable(io->fd, 200);
            if (w == net::WaitResult::Timeout) continue;
            long n = w == net::WaitResult::Ready ? net::recv_some(io->fd, buf, sizeof buf) : -1;
            if (n <= 0) break;
            decoder.feed(buf, std::size_t(n));
        }
        if (id) handler_.on_close(*id);  // no-op if the bridge already closed it
    }
    // After our last answer (a close frame or an HTTP error): shut down the send side only, then read
    // and drop what the peer still sends until it closes, 2 s or 1 MiB. Closing with unread data
    // resets the connection and the peer may lose that answer.
    {
        std::lock_guard<std::mutex> lock(io->wmu);
        io->closed = true;
        net::shutdown_send(io->fd);
    }
    auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    std::size_t drained = 0;
    while (!stopping_ && drained < (1u << 20) && std::chrono::steady_clock::now() < until) {
        auto w = net::wait_readable(io->fd, 100);
        if (w == net::WaitResult::Timeout) continue;
        long n = w == net::WaitResult::Ready ? net::recv_some(io->fd, buf, sizeof buf) : -1;
        if (n <= 0) break;
        drained += std::size_t(n);
    }
    std::lock_guard<std::mutex> lock(io->wmu);
    net::shutdown_socket(io->fd);
    net::close_socket(io->fd);
    io->fd = -1;
}

}  // namespace nova::mock::detail
