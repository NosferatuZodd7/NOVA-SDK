// SPDX-License-Identifier: Apache-2.0
// WebSocket-over-TCP and in-process transports.
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <condition_variable>
#include <deque>
#include <mutex>

#include "nova/protocol/websocket.hpp"
#include "nova/transport.hpp"
#include "socket_util.hpp"

namespace nova {

namespace ws = protocol::ws;
using Clock = std::chrono::steady_clock;

namespace {

constexpr int kCloseCheckMs = 100;
// What waits for a peer that does not read: 16 MiB, every request in flight at its largest.
constexpr std::size_t kMaxUnsent = protocol::kMaxInFlight * protocol::kMaxMessageBytes;

int remaining_ms(Clock::time_point deadline) {
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    return ms < 0 ? 0 : int(ms);
}

class WebSocketTransport final : public ITransport {
public:
    ~WebSocketTransport() override {
        close();
        detail::close_socket(fd_);
    }

    Result<void> connect(const Endpoint& ep, std::chrono::milliseconds timeout) override {
        auto deadline = Clock::now() + timeout;
        std::string err;
        int fd = detail::tcp_connect(ep.host, ep.port, int(timeout.count()), err, &closed_);
        if (fd < 0) return make_error(ErrorCode::TransportError, err);
        detail::make_nonblocking(fd);
        fd_ = fd;
        std::string key = ws::make_client_key();
        std::string req = ws::make_upgrade_request(ep.host, ep.port, ep.path, key);
        if (!write(req)) return fail("failed to send handshake");
        std::string buf;
        char tmp[4096];
        for (;;) {
            std::size_t consumed = 0;
            auto st = ws::parse_upgrade_response(buf, key, consumed, err);
            if (st == ws::ParseStatus::Ok) {
                decoder_.feed(buf.data() + consumed, buf.size() - consumed);
                return {};
            }
            if (st == ws::ParseStatus::Invalid) return refused(buf, "handshake failed: " + err);
            if (closed_) return fail("closed during handshake");
            if (remaining_ms(deadline) == 0) return fail("handshake timed out");
            long n = read_some(tmp, sizeof tmp, deadline);
            if (n == detail::kWouldBlock) continue;
            if (n <= 0) return fail("connection closed during handshake");
            buf.append(tmp, std::size_t(n));
        }
    }

    bool send(const std::string& text) override {
        if (closed_) return false;
        return write(ws::encode_message(ws::Role::Client, ws::Opcode::Text, text));
    }

    RecvStatus receive(std::string& out, std::chrono::milliseconds timeout) override {
        auto deadline = Clock::now() + timeout;
        char tmp[16384];
        for (bool again = false;; again = true) {
            ws::Message m;
            auto st = decoder_.next(m);
            if (st == ws::Decoder::Status::Error) {
                close_with(decoder_.error_code(), decoder_.error_reason());
                return RecvStatus::Closed;
            }
            if (st == ws::Decoder::Status::Message) {
                switch (m.opcode) {
                    case ws::Opcode::Text: out = std::move(m.payload); return RecvStatus::Message;
                    case ws::Opcode::Ping: pong(std::move(m.payload)); break;
                    case ws::Opcode::Pong: break;
                    case ws::Opcode::Close: close_with(ws::close_code::Normal, ""); return RecvStatus::Closed;
                    default: close_with(ws::close_code::UnsupportedData, "binary not supported"); return RecvStatus::Closed;
                }
            }
            if (closed_ || fd_ < 0) return RecvStatus::Closed;
            // Looked at after every ping, fragment or read, so none of them stretches the limit.
            if (again && remaining_ms(deadline) == 0) return RecvStatus::Timeout;
            if (st == ws::Decoder::Status::Message) continue;
            long n = read_some(tmp, sizeof tmp, deadline);
            if (n == detail::kWouldBlock) continue;
            if (n <= 0) {
                closed_ = true;
                detail::shutdown_socket(fd_);
                return RecvStatus::Closed;
            }
            decoder_.feed(tmp, std::size_t(n));
        }
    }

    void close() override { close_with(ws::close_code::Normal, ""); }

private:
    Result<void> fail(const std::string& msg) {
        closed_ = true;
        detail::shutdown_socket(fd_);
        return make_error(ErrorCode::TransportError, msg);
    }
    // An HTTP answer instead of 101: details.http_status, and for 503 (server full, PROTOCOL.md §1)
    // details.retry_after_ms from Retry-After (seconds).
    Result<void> refused(const std::string& head, const std::string& msg) {
        auto r = fail(msg);
        auto e = r.error();
        if (head.size() >= 12 && head.compare(0, 9, "HTTP/1.1 ") == 0) {
            int status = std::atoi(head.substr(9, 3).c_str());
            e.details["http_status"] = status;
            if (status == 503) {
                std::string lower = head;
                for (auto& ch : lower) ch = char(std::tolower(static_cast<unsigned char>(ch)));
                auto at = lower.find("\r\nretry-after:");
                long secs = at == std::string::npos ? 1 : std::strtol(lower.c_str() + at + 14, nullptr, 10);
                e.details["retry_after_ms"] = std::clamp(secs, 1L, 300L) * 1000;  // the reconnect's longest wait too
            }
        }
        return e;
    }
    // Sends what is left over, then reads what is there; kWouldBlock when nothing came.
    // Short waits: close() from another thread ends this within kCloseCheckMs even where
    // shutdown() does not wake the wait (not confirmed on Windows).
    long read_some(char* buf, std::size_t len, Clock::time_point deadline) {
        bool unsent;
        {
            std::lock_guard<std::mutex> lock(write_mu_);
            flush();
            unsent = !unsent_.empty();
        }
        auto w = detail::wait_readable(fd_, std::min(remaining_ms(deadline), kCloseCheckMs), unsent);
        if (w == detail::WaitResult::Timeout) return detail::kWouldBlock;
        return w == detail::WaitResult::Ready ? detail::recv_some(fd_, buf, len) : -1;
    }
    // Never waits for the peer: what the socket does not take now stays in unsent_ for read_some().
    bool write(const std::string& bytes) {
        std::lock_guard<std::mutex> lock(write_mu_);
        if (fd_ < 0 || unsent_.size() + bytes.size() > kMaxUnsent) return false;
        unsent_ += bytes;
        return flush();
    }
    // Only the latest ping is answered when the peer does not read (RFC 6455 5.5.3).
    void pong(std::string payload) {
        std::lock_guard<std::mutex> lock(write_mu_);
        pong_ = std::move(payload);
        flush();
    }
    // Needs write_mu_. False when the connection is broken.
    bool flush() {
        for (;;) {
            if (unsent_.empty()) {
                if (!pong_) return true;
                unsent_ = ws::encode_message(ws::Role::Client, ws::Opcode::Pong, *pong_);
                pong_.reset();
            }
            long n = detail::send_some(fd_, unsent_.data(), unsent_.size());
            if (n == detail::kWouldBlock) return true;
            if (n < 0) {
                unsent_.clear();
                pong_.reset();
                return false;
            }
            unsent_.erase(0, std::size_t(n));
        }
    }
    void close_with(std::uint16_t code, const std::string& reason) {
        if (closed_.exchange(true) || fd_ < 0) return;
        write(ws::encode_close(ws::Role::Client, code, reason));  // best effort
        detail::shutdown_socket(fd_);
    }

    std::atomic<int> fd_{-1};
    std::atomic<bool> closed_{false};
    std::mutex write_mu_;
    std::string unsent_;               // whole frames, the first may be partly sent; guarded by write_mu_
    std::optional<std::string> pong_;  // the latest ping not answered yet; guarded by write_mu_
    ws::Decoder decoder_{ws::Role::Client};
};

class InProcessTransport final : public ITransport {
    struct Shared {
        std::mutex mu;
        std::condition_variable cv;
        std::deque<std::string> inbox;
        bool closed = false;
    };

public:
    explicit InProcessTransport(InProcessServer& server) : server_(server) {}
    ~InProcessTransport() override { close(); }

    Result<void> connect(const Endpoint&, std::chrono::milliseconds) override {
        auto s = shared_;
        InProcessServer::Peer peer;
        peer.deliver = [s](const std::string& text) {
            std::lock_guard<std::mutex> lock(s->mu);
            if (!s->closed) s->inbox.push_back(text);
            s->cv.notify_all();
        };
        peer.close = [s] {
            std::lock_guard<std::mutex> lock(s->mu);
            s->closed = true;
            s->cv.notify_all();
        };
        auto id = server_.on_open(std::move(peer));
        if (!id) return make_error(ErrorCode::TransportError, "in-process server refused the connection");
        bool closed_meanwhile;
        {
            std::lock_guard<std::mutex> lock(s->mu);
            conn_ = *id;
            closed_meanwhile = closed_early_;
        }
        if (!closed_meanwhile) return {};
        server_.on_close(*id);
        return make_error(ErrorCode::TransportError, "closed while connecting");
    }

    bool send(const std::string& text) override {
        {
            std::lock_guard<std::mutex> lock(shared_->mu);
            if (shared_->closed || !conn_) return false;
        }
        server_.on_message(*conn_, text);
        return true;
    }

    RecvStatus receive(std::string& out, std::chrono::milliseconds timeout) override {
        std::unique_lock<std::mutex> lock(shared_->mu);
        shared_->cv.wait_for(lock, timeout, [&] { return !shared_->inbox.empty() || shared_->closed; });
        // Deliver what the server sent before closing (e.g. a final error response).
        if (!shared_->inbox.empty()) {
            out = std::move(shared_->inbox.front());
            shared_->inbox.pop_front();
            return RecvStatus::Message;
        }
        return shared_->closed ? RecvStatus::Closed : RecvStatus::Timeout;
    }

    void close() override {
        bool notify_server;
        {
            std::lock_guard<std::mutex> lock(shared_->mu);
            notify_server = !shared_->closed && conn_.has_value();
            closed_early_ = !conn_.has_value();
            shared_->closed = true;
            shared_->cv.notify_all();
        }
        if (notify_server) server_.on_close(*conn_);
    }

private:
    InProcessServer& server_;
    std::shared_ptr<Shared> shared_ = std::make_shared<Shared>();
    std::optional<std::uint64_t> conn_;  // guarded by shared_->mu
    bool closed_early_ = false;          // close() came before connect() ended; guarded by shared_->mu
};

}  // namespace

std::unique_ptr<ITransport> make_websocket_transport() { return std::make_unique<WebSocketTransport>(); }
std::unique_ptr<ITransport> make_inprocess_transport(InProcessServer& server) {
    return std::make_unique<InProcessTransport>(server);
}

}  // namespace nova
