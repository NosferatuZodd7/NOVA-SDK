# Third-party notices

## nlohmann/json 3.11.3

- Files: `third_party/nlohmann/json.hpp` (unmodified single-header release,
  `single_include/nlohmann/json.hpp` at tag v3.11.3).
- License: MIT, full text in `third_party/nlohmann/LICENSE.MIT`.
- Copyright (c) 2013-2023 Niels Lohmann.
- Installed with the SDK headers as `include/nova/third_party/nlohmann/json.hpp`.

## Own implementations (no third-party code)

SHA-1, SHA-256, HMAC-SHA256, base64, the WebSocket codec and the test harness
are written for this project from the public specifications (FIPS 180-4,
RFC 2104, RFC 4648, RFC 6455) and are covered by the SDK's Apache-2.0 license.
Test vectors come from FIPS 180-2 examples, RFC 3174, RFC 4231, RFC 4648 and
RFC 6455.
