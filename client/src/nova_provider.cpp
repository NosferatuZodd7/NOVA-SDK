// SPDX-License-Identifier: Apache-2.0
#include "nova/nova_provider.hpp"

#include <algorithm>
#include <atomic>
#include <mutex>

#include "nova/protocol/envelope.hpp"

namespace nova::provider {

using nlohmann::json;
using namespace std::chrono_literals;

ProviderError from_nova_error(const Error& e) {
    ProviderError p{ErrorKind::Failed, e.message, std::string(protocol::to_string(e.code)), e.retryable};
    switch (e.code) {
        case ErrorCode::MethodNotFound:
        case ErrorCode::CapabilityUnsupported: p.kind = ErrorKind::NotSupported; break;
        case ErrorCode::Unauthenticated:
        case ErrorCode::PermissionDenied: p.kind = ErrorKind::AuthRequired; break;
        case ErrorCode::SessionExpired:  // the client logs in again by itself: try later, never re-pair
            p.kind = ErrorKind::Unreachable;
            p.retryable = true;
            break;
        case ErrorCode::TransportError:
        case ErrorCode::Cancelled: p.kind = ErrorKind::Unreachable; break;
        case ErrorCode::ProtocolError:
        case ErrorCode::UnsupportedVersion:
        case ErrorCode::ReplayDetected: p.kind = ErrorKind::ProviderChanged; break;
        default: break;  // Failed, with the NOVA code and retryable flag
    }
    return p;
}

namespace {

// Provider capability -> the NOVA Bridge capability that fulfils it. The rest has no NOVA method in v1.
struct Mapping {
    Capability cap;
    const char* bridge;
};
constexpr Mapping kMapping[] = {{Capability::Status, "system.status"}, {Capability::Events, "events"}};

// Who answered a login. info_provider and major come from system.getInfo and stay empty without READ_SYSTEM.
struct Identity {
    std::string hello_provider;
    std::optional<std::string> info_provider;
    std::optional<int> major;
};

std::optional<std::string> identity_change(const Identity& was, const Identity& now) {
    if (was.hello_provider != now.hello_provider)
        return "hello provider \"" + was.hello_provider + "\" became \"" + now.hello_provider + "\"";
    if (was.info_provider && now.info_provider && *was.info_provider != *now.info_provider)
        return "provider.id \"" + *was.info_provider + "\" became \"" + *now.info_provider + "\"";
    if (was.major && now.major && *was.major != *now.major)
        return "protocol major " + std::to_string(*was.major) + " became " + std::to_string(*now.major);
    return std::nullopt;
}

ProviderError changed(const std::string& what) {
    return {ErrorKind::ProviderChanged, "unexpected answer from the NOVA Bridge: " + what, {}, false};
}

// No exception crosses the interface: malformed answers become ProviderChanged, anything else Failed.
template <typename F>
auto guarded(F&& f) -> decltype(f()) {
    try {
        return f();
    } catch (const json::exception& e) {
        return changed(e.what());
    } catch (const std::exception& e) {
        return ProviderError{ErrorKind::Failed, e.what(), {}, false};
    } catch (...) {
        return ProviderError{ErrorKind::Failed, "unknown error", {}, false};
    }
}

template <typename T>
nova::Result<T> wait(Future<T> f, std::chrono::milliseconds timeout) {
    // The client answers every request by its deadline; the margin only guards against a stuck client.
    if (f.wait_for(timeout + 2s) != std::future_status::ready)
        return make_error(ErrorCode::TransportError, "no answer from the NOVA Bridge");
    return f.get();
}

}  // namespace

struct NovaProvider::Impl {
    NovaProviderOptions o;
    std::mutex mu;
    std::atomic<bool> verify{false};    // set by every (re)login, cleared by the identity check
    std::atomic<bool> changed{false};   // sticky ProviderChanged
    std::optional<Identity> identity;   // guarded by mu
    std::string changed_what;           // guarded by mu
    Client client;                      // last: destroyed first, its state handler touches the atomics

    explicit Impl(NovaProviderOptions opts) : o(std::move(opts)) {
        client.on_state_change([this](ConnectionState s) {
            if (s == ConnectionState::Authenticated) verify = true;
        });
    }

    ProviderError changed_error() const {
        return {ErrorKind::ProviderChanged, "the NOVA Bridge's provider changed: " + changed_what, {}, false};
    }

    ConnectionOptions connection(bool with_credentials) const {
        ConnectionOptions c;
        c.endpoint = o.endpoint;
        if (with_credentials) c.credentials = o.credentials;
        c.client_kind = o.client_kind;
        c.client_name = o.client_name;
        c.connect_timeout = o.timeout;
        c.request_timeout = o.timeout;
        c.transport_factory = o.transport_factory;
        return c;
    }

    // Connects and logs in on first use; afterwards the client reconnects by itself.
    // The first login records the identity, every later one must match it.
    std::optional<ProviderError> connect() {
        if (!o.credentials) return ProviderError{ErrorKind::AuthRequired, "not paired with this NOVA Bridge", {}, false};
        std::lock_guard<std::mutex> lock(mu);
        if (changed) return changed_error();
        switch (client.state()) {
            case ConnectionState::Authenticated:
            case ConnectionState::Connected: break;
            case ConnectionState::Connecting:
            case ConnectionState::Reconnecting:
                return ProviderError{ErrorKind::Unreachable, "reconnecting to the NOVA Bridge", "TRANSPORT_ERROR", true};
            case ConnectionState::Disconnected:
                if (auto r = client.connect(connection(true)); !r) return from_nova_error(r.error());
                break;
        }
        if (!verify.exchange(false)) return std::nullopt;
        auto now = current_identity();
        if (!now) {
            verify = true;  // check again on the next call
            return from_nova_error(now.error());
        }
        if (!identity) {
            identity = *now;
        } else if (auto what = identity_change(*identity, *now)) {
            changed_what = *what;
            changed = true;
            client.disconnect();  // no more events from a Bridge this object no longer vouches for
            return changed_error();
        }
        return std::nullopt;
    }

    nova::Result<Identity> current_identity() {
        Identity id;
        id.hello_provider = client.hello().value_or(ServerHello{}).provider;
        if (auto c = client.capability("system.info"); c && c->usable()) {
            auto info = call("system.getInfo", json::object());
            if (!info) return info.error();
            try {
                id.info_provider = info->at("provider").at("id").get<std::string>();
                id.major = protocol::parse_version_major(info->at("protocol_version").get<std::string>());
            } catch (const json::exception& e) {
                return make_error(ErrorCode::ProtocolError, std::string("system.getInfo: ") + e.what());
            }
            if (!id.major) return make_error(ErrorCode::ProtocolError, "system.getInfo protocol_version is not a version");
        }
        return id;
    }

    // A short-lived anonymous connection: detect() and version() need no pairing.
    nova::Result<ServerHello> probe_hello() {
        Client probe;
        auto c = connection(false);
        c.reconnect.enabled = false;
        if (auto r = probe.connect(c); !r) return r.error();
        auto h = probe.hello();
        probe.disconnect();
        if (!h) return make_error(ErrorCode::TransportError, "no hello");
        return *h;
    }
    // HTTP 503: a NOVA Bridge that is full (PROTOCOL.md §1), not "no NOVA here".
    static std::optional<ProviderError> full(const nova::Result<ServerHello>& h) {
        if (h || h.error().details.value("http_status", 0) != 503) return std::nullopt;
        return ProviderError{ErrorKind::Unreachable, "the NOVA Bridge has no free connection; retry later", "HTTP_503", true};
    }

    bool untested() const {
        if (o.tested_versions.empty()) return false;
        auto h = client.hello();
        return !h || std::find(o.tested_versions.begin(), o.tested_versions.end(), h->bridge_version) ==
                         o.tested_versions.end();
    }

    // Unsupported -> NotSupported, Untested -> VersionUntested, scope not granted -> AuthRequired,
    // all without a request. Unavailable is left to the Bridge (CAPABILITY_UNAVAILABLE -> Failed, retryable).
    std::optional<ProviderError> gate(Capability cap, const char* bridge_cap) {
        if (auto e = connect()) return e;
        auto c = client.capability(bridge_cap);
        if (!c || !c->supported) return not_supported("nova", cap);
        if (untested() && !o.allow_untested)
            return ProviderError{ErrorKind::VersionUntested,
                                 "NOVA Bridge " + client.hello().value_or(ServerHello{}).bridge_version +
                                     " is not in the tested list",
                                 {}, false};
        if (!c->granted)
            return ProviderError{ErrorKind::AuthRequired,
                                 "this pairing lacks " +
                                     std::string(c->permission_required ? protocol::to_string(*c->permission_required)
                                                                        : "the scope"),
                                 "PERMISSION_DENIED", false};
        return std::nullopt;
    }

    nova::Result<json> call(const std::string& method, json params) {
        return wait(client.call(method, std::move(params)), o.timeout);
    }
};

NovaProvider::NovaProvider(NovaProviderOptions options) : impl_(std::make_unique<Impl>(std::move(options))) {}
NovaProvider::~NovaProvider() = default;

Result<bool> NovaProvider::detect() {
    return guarded([&]() -> Result<bool> {
        auto h = impl_->probe_hello();
        if (auto e = Impl::full(h)) return *e;
        return h && std::any_of(h->protocol_versions.begin(), h->protocol_versions.end(),
                                [](const std::string& v) { return protocol::parse_version_major(v) == 1; });
    });
}

Result<std::string> NovaProvider::version() {
    return guarded([&]() -> Result<std::string> {
        if (impl_->changed) {
            std::lock_guard<std::mutex> lock(impl_->mu);
            return impl_->changed_error();
        }
        auto own = impl_->client.hello();
        auto h = own ? nova::Result<ServerHello>(*own) : impl_->probe_hello();
        if (auto e = Impl::full(h)) return *e;
        if (!h) return ProviderError{ErrorKind::Unreachable, "no NOVA Bridge answered", {}, true};
        if (h->bridge_version.empty()) return changed("hello has no bridge_version");
        return h->bridge_version;
    });
}

Result<CapabilityMap> NovaProvider::capabilities() {
    return guarded([&]() -> Result<CapabilityMap> {
        if (auto e = impl_->connect()) return *e;
        CapabilityMap m;
        for (auto c : kAllCapabilities) m[c] = Support::Unsupported;
        const bool untested = impl_->untested();
        for (const auto& [cap, bridge] : kMapping)
            if (auto c = impl_->client.capability(bridge); c && c->supported)
                m[cap] = untested ? Support::Untested : Support::Supported;
        return m;
    });
}

Result<ConsoleStatus> NovaProvider::status() {
    return guarded([&]() -> Result<ConsoleStatus> {
        if (auto e = impl_->gate(Capability::Status, "system.status")) return *e;
        // The mapped method proves the Bridge answers now. Its fields describe the Bridge (uptime_ms is the
        // Bridge's, not the console's), so none is copied. Free space and network: no NOVA method in v1.
        if (auto r = impl_->call("system.getStatus", json::object()); !r) return from_nova_error(r.error());
        ConsoleStatus s;
        s.provider_version = impl_->client.hello().value_or(ServerHello{}).bridge_version;
        // Best effort: a field whose call is not usable or fails stays empty.
        if (auto c = impl_->client.capability("system.info"); c && c->usable())
            if (auto info = impl_->call("system.getInfo", json::object()))
                if (auto f = info->find("firmware"); f != info->end() && f->is_string()) s.firmware = f->get<std::string>();
        if (auto c = impl_->client.capability("games.active"); c && c->usable()) {
            if (auto a = impl_->call("games.getActive", json::object())) {
                s.running_title_known = true;
                if (a->is_object()) s.running_title = TitleRef{a->at("title_id").get<std::string>(), a->value("name", "")};
            }
        }
        return s;
    });
}

Result<SubscriptionId> NovaProvider::subscribe(std::vector<EventKind> kinds, EventSink sink) {
    return guarded([&]() -> Result<SubscriptionId> {
        if (auto e = impl_->gate(Capability::Events, "events")) return *e;
        if (kinds.empty() || !sink) return ProviderError{ErrorKind::Failed, "kinds and sink are required", {}, false};
        bool want_title = false, want_other = false;
        for (auto k : kinds) {
            if (k == EventKind::Other) {
                want_other = true;
            } else if (k == EventKind::TitleChanged) {
                auto a = impl_->client.capability("events.game.started");
                auto b = impl_->client.capability("events.game.exited");
                if (!a || !a->supported || !b || !b->supported)
                    return ProviderError{ErrorKind::NotSupported, "this NOVA Bridge does not report title changes", {}, false};
                want_title = true;
            } else {
                return ProviderError{ErrorKind::NotSupported, "NOVA has no " + std::string(to_string(k)) + " events", {}, false};
            }
        }
        std::vector<std::string> patterns = want_other ? std::vector<std::string>{"*"}
                                                       : std::vector<std::string>{"game.started", "game.exited"};
        auto handler = [want_title, want_other, sink, impl = impl_.get()](const EventMessage& m) {
            if (impl->changed) return;
            try {  // runs on the client's I/O thread: nothing may escape
                ProviderEvent ev;
                ev.name = m.name;
                ev.payload = m.payload.dump();
                const json& p = m.payload;
                if (want_title && m.name == "game.exited") {
                    ev.kind = EventKind::TitleChanged;
                } else if (want_title && m.name == "game.started" && p.is_object() && p.contains("title_id") &&
                           p["title_id"].is_string()) {
                    ev.kind = EventKind::TitleChanged;
                    ev.title = TitleRef{p["title_id"].get<std::string>(),
                                        p.contains("name") && p["name"].is_string() ? p["name"].get<std::string>() : ""};
                } else if (!want_other) {
                    return;
                }
                sink(ev);
            } catch (...) {
            }
        };
        auto r = wait(impl_->client.subscribe(std::move(patterns), handler), impl_->o.timeout);
        if (!r) return from_nova_error(r.error());
        return *r;
    });
}

Result<void> NovaProvider::unsubscribe(SubscriptionId id) {
    return guarded([&]() -> Result<void> {
        impl_->client.unsubscribe(id);
        return {};
    });
}

}  // namespace nova::provider
