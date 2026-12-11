// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#define NOVA_SDK_VERSION_MAJOR 0
#define NOVA_SDK_VERSION_MINOR 1
#define NOVA_SDK_VERSION_PATCH 1
#define NOVA_SDK_VERSION_STRING "0.1.1"

namespace nova::protocol {

inline constexpr std::string_view kProtocolName = "nova.bridge";
inline constexpr std::string_view kProtocolVersion = "1.0";
inline constexpr int kProtocolMajor = 1;
inline constexpr std::string_view kEventSchemaVersion = "1.0";
inline constexpr std::uint16_t kDefaultPort = 7710;
inline constexpr std::string_view kDefaultPath = "/nova/v1";

inline constexpr std::size_t kMaxMessageBytes = 256 * 1024;  // §1 frame limit
inline constexpr std::size_t kMaxInFlight = 64;
inline constexpr std::size_t kMaxPageLimit = 200;
inline constexpr std::size_t kMaxIdLength = 64;

// "2026-12-11T10:00:00.000Z" for the given milliseconds since the Unix epoch.
std::string format_timestamp(std::int64_t unix_ms);
std::string now_timestamp();
std::int64_t now_unix_ms();

}  // namespace nova::protocol
