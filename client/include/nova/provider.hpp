// SPDX-License-Identifier: Apache-2.0
// ConsoleProvider: the app-side interface to whatever runs on the console
// (docs/PROVIDER.md). NOVA is one provider (nova/nova_provider.hpp); adapters
// for other payloads live in the apps. Nothing here is specific to a payload.
//
// Rules: every operation returns a Result (value or ProviderError) and never
// throws; operations may block up to the provider's timeout, so call them off
// UI threads; an operation whose capability is Unsupported answers
// NotSupported without contacting the console.
#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "nova/result.hpp"

namespace nova::provider {

// The capability vocabulary, in the maintainer's priority order.
enum class Capability : std::uint8_t { Install, Uninstall, InstallQueue, Status, Events, RestMode, Klog, Saves, Files, Notify };
inline constexpr std::array<Capability, 10> kAllCapabilities = {
    Capability::Install, Capability::Uninstall, Capability::InstallQueue, Capability::Status, Capability::Events,
    Capability::RestMode, Capability::Klog, Capability::Saves, Capability::Files, Capability::Notify};
std::string_view to_string(Capability c);  // "install", "installQueue", ... (PROVIDER.md names)
std::optional<Capability> capability_from_string(std::string_view s);

// Untested: the provider's version is not in the tested list.
enum class Support : std::uint8_t { Supported, Unsupported, Untested };
std::string_view to_string(Support s);  // "supported" | "unsupported" | "untested"

enum class ErrorKind : std::uint8_t { NotSupported, VersionUntested, Unreachable, AuthRequired, ProviderChanged, Failed };
std::string_view to_string(ErrorKind k);  // "notSupported", ...

struct ProviderError {
    ErrorKind kind = ErrorKind::Failed;
    std::string message;     // human-readable detail
    std::string code;        // the provider's own error code when it gave one (NOVA: the wire code), else empty
    bool retryable = false;  // a later retry may succeed
};
std::string error_text(const ProviderError& e);

template <typename T>
using Result = nova::Result<T, ProviderError>;

using CapabilityMap = std::map<Capability, Support>;  // always holds all ten capabilities
using Bytes = std::vector<std::uint8_t>;

struct TitleRef {
    std::string title_id;
    std::string name;  // may be empty
};

// Fields the provider cannot observe are empty, never guessed.
struct ConsoleStatus {
    std::optional<std::string> firmware;         // console system software version
    std::string provider_version;                // same as version()
    std::optional<std::uint64_t> uptime_ms;      // console uptime
    std::optional<std::uint64_t> free_space_bytes;
    bool running_title_known = false;            // false: the provider cannot tell what runs
    std::optional<TitleRef> running_title;       // empty and known: nothing is running
    std::optional<std::string> network;          // "wired" | "wifi"
};

struct LogLine {  // one kernel log line
    std::string ts;  // ISO-8601 UTC, may be empty
    std::string text;
};
struct LogPage {
    std::vector<LogLine> lines;
    std::optional<std::string> next_cursor;  // empty: nothing more now
};

enum class InstallState : std::uint8_t { Queued, Downloading, Installing, Completed, Failed, Cancelled };
std::string_view to_string(InstallState s);

struct InstallRequest {
    std::string url;       // http(s) URL of the package; the server must support Range requests
    std::string title_id;  // optional, for display
    std::string name;      // optional, for display
};
struct InstallTask {
    std::string id;
    std::string title_id;
    std::string name;
    InstallState state = InstallState::Queued;
    std::optional<double> progress;  // 0..1, empty when unknown
    std::uint64_t bytes_done = 0;
    std::optional<std::uint64_t> bytes_total;
    std::string error;  // set when state == Failed
};

struct SaveRef {
    std::string user;  // opaque local user handle chosen by the provider (never an account id)
    std::string title_id;
    std::string dir_name;
};
struct SaveFolder {
    SaveRef ref;
    std::optional<std::uint64_t> size_bytes;
    std::string modified_at;
};
struct FileEntry {
    std::string path;
    bool directory = false;
    std::optional<std::uint64_t> size_bytes;
    std::string modified_at;
};

enum class EventKind : std::uint8_t { TitleChanged, InstallProgress, PowerChanged, StreamableChanged, Other };
std::string_view to_string(EventKind k);

struct ProviderEvent {
    EventKind kind = EventKind::Other;
    std::string name;                    // the provider's own event name
    std::optional<TitleRef> title;       // TitleChanged: the new foreground title, empty = none
    std::optional<InstallTask> install;  // InstallProgress
    std::string power_state;             // PowerChanged: "rest" | "on"
    std::optional<bool> streamable;      // StreamableChanged: can the current screen be streamed by Remote Play
    std::string payload;                 // the provider's payload as JSON text
};
// Called on a provider thread: return quickly, never block on the provider.
using EventSink = std::function<void(const ProviderEvent&)>;
using SubscriptionId = std::uint64_t;

ProviderError not_supported(std::string_view provider_id, Capability c);

class ConsoleProvider {
public:
    virtual ~ConsoleProvider() = default;

    virtual std::string id() const = 0;            // stable lowercase id, e.g. "nova"
    virtual std::string display_name() const = 0;  // e.g. "NOVA"
    // true: this provider answers at the configured console. Never needs credentials.
    virtual Result<bool> detect() = 0;
    // The provider's own version string, as it reports it.
    virtual Result<std::string> version() = 0;
    virtual Result<CapabilityMap> capabilities() = 0;

    // Operations, grouped by capability. The defaults answer NotSupported.
    virtual Result<ConsoleStatus> status();                                                         // status
    virtual Result<SubscriptionId> subscribe(std::vector<EventKind> kinds, EventSink sink);         // events
    virtual Result<void> unsubscribe(SubscriptionId id);                                            // events
    virtual Result<LogPage> read_klog(std::optional<std::string> cursor, std::uint32_t limit);      // klog: kernel log only
    virtual Result<InstallTask> install(const InstallRequest& request);                             // install
    virtual Result<void> uninstall(const std::string& title_id);                                    // uninstall
    virtual Result<std::vector<InstallTask>> install_queue();                                       // installQueue
    virtual Result<InstallTask> cancel_install(const std::string& task_id);                         // installQueue
    virtual Result<void> enter_rest_mode();                                                         // restMode
    virtual Result<std::vector<SaveFolder>> list_saves(const std::string& title_id);                // saves; "" = all
    virtual Result<std::vector<FileEntry>> list_save_files(const SaveRef& save);                    // saves
    virtual Result<Bytes> read_save_file(const SaveRef& save, const std::string& path, std::uint64_t offset,
                                         std::uint32_t length);                                     // saves
    virtual Result<void> write_save_file(const SaveRef& save, const std::string& path, std::uint64_t offset,
                                         const Bytes& data);                                        // saves
    virtual Result<std::vector<FileEntry>> list_files(const std::string& path);                     // files
    virtual Result<Bytes> read_file(const std::string& path, std::uint64_t offset, std::uint32_t length);  // files
    virtual Result<void> write_file(const std::string& path, std::uint64_t offset, const Bytes& data);     // files
    virtual Result<void> notify(const std::string& message);  // notify: an on-screen notification on the console
};

}  // namespace nova::provider
