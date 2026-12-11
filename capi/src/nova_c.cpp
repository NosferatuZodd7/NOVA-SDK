// SPDX-License-Identifier: Apache-2.0
#include "nova/nova_c.h"

#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <optional>

#include "nova/client.hpp"
#include "nova/protocol/version.hpp"

struct nova_client {
    nova::Client client;
    std::mutex mu;
    std::optional<nova::PairingTicket> ticket;  // from the last pair_begin (holds the client nonce)
};

namespace {

using nlohmann::json;

nova_status_t to_status(nova::ErrorCode c) { return static_cast<nova_status_t>(static_cast<int>(c)); }

void put(char** out, const std::string& s) {
    if (!out) return;
    *out = static_cast<char*>(std::malloc(s.size() + 1));
    if (*out) std::memcpy(*out, s.c_str(), s.size() + 1);
}

nova_status_t fail(const nova::Error& e, char** out) {
    put(out, nova::protocol::to_json(e).dump());
    return to_status(e.code);
}

template <typename T>
nova::Result<T> wait(nova::Future<T> f) {
    return f.get();  // every request has a deadline enforced by the I/O thread
}

// Exceptions must never cross the C boundary.
template <typename F>
nova_status_t guarded(F&& f) {
    try {
        return f();
    } catch (const std::bad_alloc&) {
        return NOVA_ERR_OUT_OF_MEMORY;
    } catch (...) {
        return NOVA_ERR_INTERNAL;
    }
}

}  // namespace

extern "C" {

void nova_connect_options_init(nova_connect_options_t* o) {
    if (!o) return;
    std::memset(o, 0, sizeof *o);
    o->struct_size = sizeof *o;
    o->client_kind = NOVA_CLIENT_KIND_DESKTOP;
    o->auto_reconnect = 1;
}

uint32_t nova_abi_version(void) { return NOVA_C_ABI_VERSION; }
const char* nova_sdk_version(void) { return NOVA_SDK_VERSION_STRING; }

const char* nova_status_string(nova_status_t s) {
    switch (s) {
        case NOVA_OK: return "OK";
        case NOVA_ERR_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
        case NOVA_ERR_OUT_OF_MEMORY: return "OUT_OF_MEMORY";
        default: return nova::protocol::to_string(static_cast<nova::ErrorCode>(static_cast<int>(s))).data();
    }
}

nova_status_t nova_client_create(nova_client_t** out) {
    if (!out) return NOVA_ERR_INVALID_ARGUMENT;
    *out = new (std::nothrow) nova_client();
    return *out ? NOVA_OK : NOVA_ERR_OUT_OF_MEMORY;
}

void nova_client_destroy(nova_client_t* c) { delete c; }

nova_status_t nova_client_connect(nova_client_t* c, const nova_connect_options_t* o, char** out_error) {
    if (out_error) *out_error = nullptr;
    if (!c || !o || o->struct_size < sizeof(nova_connect_options_t)) return NOVA_ERR_INVALID_ARGUMENT;
    if ((o->device_id == nullptr) != (o->device_secret == nullptr)) return NOVA_ERR_INVALID_ARGUMENT;
    return guarded([&] {
        nova::ConnectionOptions opts;
        if (o->host) opts.endpoint.host = o->host;
        if (o->port) opts.endpoint.port = o->port;
        if (o->device_id) opts.credentials = nova::DeviceCredentials{o->device_id, o->device_secret};
        opts.client_kind = o->client_kind == NOVA_CLIENT_KIND_TV ? nova::ClientKind::Tv : nova::ClientKind::Desktop;
        if (o->connect_timeout_ms) opts.connect_timeout = std::chrono::milliseconds(o->connect_timeout_ms);
        if (o->request_timeout_ms) opts.request_timeout = std::chrono::milliseconds(o->request_timeout_ms);
        opts.reconnect.enabled = o->auto_reconnect != 0;
        auto r = c->client.connect(opts);
        return r ? NOVA_OK : fail(r.error(), out_error);
    });
}

void nova_client_disconnect(nova_client_t* c) {
    if (c) c->client.disconnect();
}

int nova_client_is_authenticated(nova_client_t* c) {
    return c && c->client.state() == nova::ConnectionState::Authenticated ? 1 : 0;
}

nova_status_t nova_client_call(nova_client_t* c, const char* method, const char* params_json, char** out,
                               uint32_t timeout_ms) {
    if (out) *out = nullptr;
    if (!c || !method) return NOVA_ERR_INVALID_ARGUMENT;
    return guarded([&] {
        json params = json::object();
        if (params_json) {
            params = json::parse(params_json, nullptr, false);
            if (params.is_discarded() || !params.is_object()) return NOVA_ERR_INVALID_ARGUMENT;
        }
        nova::CallOptions co;
        if (timeout_ms) co.timeout = std::chrono::milliseconds(timeout_ms);
        auto r = wait(c->client.call(method, std::move(params), co));
        if (!r) return fail(r.error(), out);
        put(out, r->dump());
        return NOVA_OK;
    });
}

nova_status_t nova_client_get_system_info(nova_client_t* c, char** out) {
    return nova_client_call(c, "system.getInfo", nullptr, out, 0);
}

nova_status_t nova_client_get_capabilities(nova_client_t* c, char** out) {
    if (out) *out = nullptr;
    if (!c || !out) return NOVA_ERR_INVALID_ARGUMENT;
    return guarded([&] {
        json arr = json::array();
        for (const auto& cap : c->client.capabilities()) arr.push_back(nova::protocol::to_json(cap));
        put(out, json{{"capabilities", arr}}.dump());
        return NOVA_OK;
    });
}

nova_status_t nova_client_pair_begin(nova_client_t* c, const char* name, nova_client_kind_t kind, char** out_id) {
    if (out_id) *out_id = nullptr;
    if (!c || !name || !out_id) return NOVA_ERR_INVALID_ARGUMENT;
    return guarded([&] {
        auto k = kind == NOVA_CLIENT_KIND_TV ? nova::ClientKind::Tv : nova::ClientKind::Desktop;
        auto r = wait(c->client.pair_begin(name, k));
        if (!r) return to_status(r.error().code);
        {
            std::lock_guard<std::mutex> lock(c->mu);
            c->ticket = *r;
        }
        put(out_id, r->pairing_id);
        return NOVA_OK;
    });
}

nova_status_t nova_client_pair_complete(nova_client_t* c, const char* pairing_id, const char* code, char** out) {
    if (out) *out = nullptr;
    if (!c || !pairing_id || !code || !out) return NOVA_ERR_INVALID_ARGUMENT;
    return guarded([&] {
        nova::PairingTicket ticket;
        {
            std::lock_guard<std::mutex> lock(c->mu);
            if (!c->ticket || c->ticket->pairing_id != pairing_id) return NOVA_ERR_INVALID_ARGUMENT;
            ticket = *c->ticket;
        }
        auto r = wait(c->client.pair_complete(ticket, code));
        if (!r) return fail(r.error(), out);
        {
            std::lock_guard<std::mutex> lock(c->mu);
            c->ticket.reset();
        }
        put(out, json{{"device_id", r->credentials.device_id},
                      {"device_secret", r->credentials.device_secret},
                      {"granted_scopes", r->granted_scopes.to_strings()}}
                     .dump());
        return NOVA_OK;
    });
}

nova_status_t nova_client_login(nova_client_t* c, const char* device_id, const char* device_secret, char** out_error) {
    if (out_error) *out_error = nullptr;
    if (!c || !device_id || !device_secret) return NOVA_ERR_INVALID_ARGUMENT;
    return guarded([&] {
        auto r = wait(c->client.login(nova::DeviceCredentials{device_id, device_secret}));
        return r ? NOVA_OK : fail(r.error(), out_error);
    });
}

nova_status_t nova_client_subscribe(nova_client_t* c, const char* const* patterns, size_t count,
                                    nova_event_callback_t cb, void* user, uint64_t* out_sub) {
    if (!c || !patterns || count == 0 || !cb) return NOVA_ERR_INVALID_ARGUMENT;
    return guarded([&] {
        std::vector<std::string> pats;
        for (size_t i = 0; i < count; ++i) {
            if (!patterns[i]) return NOVA_ERR_INVALID_ARGUMENT;
            pats.emplace_back(patterns[i]);
        }
        auto r = wait(c->client.subscribe(std::move(pats), [cb, user](const nova::EventMessage& e) {
            std::string payload = e.payload.dump();
            cb(e.name.c_str(), payload.c_str(), user);
        }));
        if (!r) return to_status(r.error().code);
        if (out_sub) *out_sub = *r;
        return NOVA_OK;
    });
}

void nova_client_unsubscribe(nova_client_t* c, uint64_t sub) {
    if (!c) return;
    try {
        c->client.unsubscribe(sub);
    } catch (...) {
    }
}

void nova_string_free(char* s) { std::free(s); }

}  // extern "C"
