// SPDX-License-Identifier: Apache-2.0
// NovaProvider: the reference ConsoleProvider, over a NOVA Bridge (docs/PROVIDER.md).
// Protocol v1 gives NOVA two of the ten capabilities, status and events; the
// other eight are Unsupported and answer NotSupported. NOVA's own log
// (diagnostics.getLogs) is not klog: reach it through nova::Client.
#pragma once

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "nova/client.hpp"
#include "nova/provider.hpp"

namespace nova::provider {

struct NovaProviderOptions {
    Endpoint endpoint;  // the Bridge, ws://host:7710/nova/v1 by default
    // From NOVA pairing (Client::pair_begin/pair_complete). Without them only
    // detect() and version() work; everything else answers AuthRequired.
    std::optional<DeviceCredentials> credentials;
    std::string client_name = "nova-provider";
    ClientKind client_kind = ClientKind::Desktop;
    std::chrono::milliseconds timeout = std::chrono::seconds(10);  // connect, and each call
    // Bridge versions (hello bridge_version) the app has tested. Empty: the
    // Bridge's manifest alone decides. Otherwise an unlisted Bridge version
    // turns Supported into Untested.
    std::vector<std::string> tested_versions;
    bool allow_untested = false;         // let operations on Untested capabilities run
    TransportFactory transport_factory;  // empty: WebSocket over TCP
};

// A NOVA error in the provider taxonomy (PROVIDER.md, "NovaProvider").
// NovaProvider also records system.getInfo provider.id and the protocol major
// at its first login and checks them after every (re)login: a different
// answer is ProviderChanged, from then on, for that NovaProvider object.
ProviderError from_nova_error(const Error& e);

class NovaProvider final : public ConsoleProvider {
public:
    explicit NovaProvider(NovaProviderOptions options);
    ~NovaProvider() override;
    NovaProvider(const NovaProvider&) = delete;
    NovaProvider& operator=(const NovaProvider&) = delete;

    std::string id() const override { return "nova"; }
    std::string display_name() const override { return "NOVA"; }
    Result<bool> detect() override;
    Result<std::string> version() override;
    Result<CapabilityMap> capabilities() override;

    Result<ConsoleStatus> status() override;
    // Kinds: Other (every NOVA event, raw) and TitleChanged (from game.started / game.exited,
    // when the Bridge reports them). Other kinds answer NotSupported.
    Result<SubscriptionId> subscribe(std::vector<EventKind> kinds, EventSink sink) override;
    Result<void> unsubscribe(SubscriptionId id) override;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace nova::provider
