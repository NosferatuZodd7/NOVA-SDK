// SPDX-License-Identifier: Apache-2.0
#include "nova/provider.hpp"

namespace nova::provider {

namespace {
constexpr std::array<std::string_view, 10> kCapabilityNames = {
    "install", "uninstall", "installQueue", "status", "events", "restMode", "klog", "saves", "files", "notify"};
}

std::string_view to_string(Capability c) { return kCapabilityNames[std::size_t(c)]; }

std::optional<Capability> capability_from_string(std::string_view s) {
    for (std::size_t i = 0; i < kCapabilityNames.size(); ++i)
        if (kCapabilityNames[i] == s) return Capability(i);
    return std::nullopt;
}

std::string_view to_string(Support s) {
    switch (s) {
        case Support::Supported: return "supported";
        case Support::Unsupported: return "unsupported";
        case Support::Untested: return "untested";
    }
    return "unsupported";
}

std::string_view to_string(ErrorKind k) {
    switch (k) {
        case ErrorKind::NotSupported: return "notSupported";
        case ErrorKind::VersionUntested: return "versionUntested";
        case ErrorKind::Unreachable: return "unreachable";
        case ErrorKind::AuthRequired: return "authRequired";
        case ErrorKind::ProviderChanged: return "providerChanged";
        case ErrorKind::Failed: return "failed";
    }
    return "failed";
}

std::string_view to_string(InstallState s) {
    switch (s) {
        case InstallState::Queued: return "queued";
        case InstallState::Downloading: return "downloading";
        case InstallState::Installing: return "installing";
        case InstallState::Completed: return "completed";
        case InstallState::Failed: return "failed";
        case InstallState::Cancelled: return "cancelled";
    }
    return "queued";
}

std::string_view to_string(EventKind k) {
    switch (k) {
        case EventKind::TitleChanged: return "titleChanged";
        case EventKind::InstallProgress: return "installProgress";
        case EventKind::PowerChanged: return "powerChanged";
        case EventKind::StreamableChanged: return "streamableChanged";
        case EventKind::Other: return "other";
    }
    return "other";
}

std::string error_text(const ProviderError& e) {
    return std::string(to_string(e.kind)) + (e.code.empty() ? "" : " (" + e.code + ")") + ": " + e.message;
}

ProviderError not_supported(std::string_view provider_id, Capability c) {
    return {ErrorKind::NotSupported, std::string(provider_id) + " does not support " + std::string(to_string(c)), {}, false};
}

Result<ConsoleStatus> ConsoleProvider::status() { return not_supported(id(), Capability::Status); }
Result<SubscriptionId> ConsoleProvider::subscribe(std::vector<EventKind>, EventSink) {
    return not_supported(id(), Capability::Events);
}
Result<void> ConsoleProvider::unsubscribe(SubscriptionId) { return not_supported(id(), Capability::Events); }
Result<LogPage> ConsoleProvider::read_klog(std::optional<std::string>, std::uint32_t) {
    return not_supported(id(), Capability::Klog);
}
Result<InstallTask> ConsoleProvider::install(const InstallRequest&) { return not_supported(id(), Capability::Install); }
Result<void> ConsoleProvider::uninstall(const std::string&) { return not_supported(id(), Capability::Uninstall); }
Result<std::vector<InstallTask>> ConsoleProvider::install_queue() { return not_supported(id(), Capability::InstallQueue); }
Result<InstallTask> ConsoleProvider::cancel_install(const std::string&) {
    return not_supported(id(), Capability::InstallQueue);
}
Result<void> ConsoleProvider::enter_rest_mode() { return not_supported(id(), Capability::RestMode); }
Result<std::vector<SaveFolder>> ConsoleProvider::list_saves(const std::string&) {
    return not_supported(id(), Capability::Saves);
}
Result<std::vector<FileEntry>> ConsoleProvider::list_save_files(const SaveRef&) {
    return not_supported(id(), Capability::Saves);
}
Result<Bytes> ConsoleProvider::read_save_file(const SaveRef&, const std::string&, std::uint64_t, std::uint32_t) {
    return not_supported(id(), Capability::Saves);
}
Result<void> ConsoleProvider::write_save_file(const SaveRef&, const std::string&, std::uint64_t, const Bytes&) {
    return not_supported(id(), Capability::Saves);
}
Result<std::vector<FileEntry>> ConsoleProvider::list_files(const std::string&) {
    return not_supported(id(), Capability::Files);
}
Result<Bytes> ConsoleProvider::read_file(const std::string&, std::uint64_t, std::uint32_t) {
    return not_supported(id(), Capability::Files);
}
Result<void> ConsoleProvider::write_file(const std::string&, std::uint64_t, const Bytes&) {
    return not_supported(id(), Capability::Files);
}
Result<void> ConsoleProvider::notify(const std::string&) { return not_supported(id(), Capability::Notify); }

}  // namespace nova::provider
