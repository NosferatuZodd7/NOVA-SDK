// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nova::protocol {

// PROTOCOL.md §4.1. Numeric values are stable (C ABI bit positions).
enum class Scope : std::uint8_t {
    ReadSystem = 0,
    ReadLibrary = 1,
    ReadTelemetry = 2,
    ReadDiagnostics = 3,
    MediaStream = 4,
    MediaExport = 5,
    ManagePlugins = 6,
    ManageProfiles = 7,
    ManageJobs = 8,
    AdminOperations = 9,
    // Draft 1.2 (PROTOCOL.md §10; not released, needs hardware test).
    ReadFiles = 10,      // opt-in: granted only when requested by name, never by default
    ReadKernelLog = 11,  // privileged: needs the user's approval through the provider
    NotifyConsole = 12,  // opt-in, like ReadFiles (§10.3)
    ReadDiscovery = 13,  // opt-in, like ReadFiles (§10.5)
    PairRemotePlay = 14,  // privileged, like ReadKernelLog (§10.8)
};
constexpr int kScopeCount = 15;

std::string_view to_string(Scope s);
std::optional<Scope> scope_from_string(std::string_view s);

class ScopeSet {
public:
    constexpr ScopeSet() = default;
    constexpr explicit ScopeSet(std::uint32_t bits) : bits_(bits & ((1u << kScopeCount) - 1)) {}
    ScopeSet(std::initializer_list<Scope> scopes) { for (Scope s : scopes) add(s); }

    bool has(Scope s) const { return bits_ & (1u << unsigned(s)); }
    void add(Scope s) { bits_ |= 1u << unsigned(s); }
    void remove(Scope s) { bits_ &= ~(1u << unsigned(s)); }
    bool contains(ScopeSet other) const { return (bits_ & other.bits_) == other.bits_; }
    ScopeSet intersect(ScopeSet o) const { return ScopeSet(bits_ & o.bits_); }
    ScopeSet unite(ScopeSet o) const { return ScopeSet(bits_ | o.bits_); }
    bool empty() const { return bits_ == 0; }
    std::uint32_t bits() const { return bits_; }
    std::vector<std::string> to_strings() const;  // in enum order
    // nullopt if any string is not a known scope.
    static std::optional<ScopeSet> from_strings(const std::vector<std::string>& names);
    friend bool operator==(ScopeSet a, ScopeSet b) { return a.bits_ == b.bits_; }
    friend bool operator!=(ScopeSet a, ScopeSet b) { return a.bits_ != b.bits_; }

private:
    std::uint32_t bits_ = 0;
};

enum class ClientKind : std::uint8_t { Tv = 0, Desktop = 1 };
std::string_view to_string(ClientKind k);
std::optional<ClientKind> client_kind_from_string(std::string_view s);

// Default grant per client kind (§4.1).
ScopeSet default_scopes(ClientKind kind);
// Scopes that are never granted by default and need console approval.
ScopeSet privileged_scopes();
// Draft 1.2: scopes that need no approval but are granted only when requested by name (READ_FILES,
// NOTIFY_CONSOLE, READ_DISCOVERY), to any client kind (they are in no default and no kind's ceiling
// excludes them).
ScopeSet opt_in_scopes();

}  // namespace nova::protocol
