/* SPDX-License-Identifier: Apache-2.0 */
/*
 * nova_c.h - stable C ABI for the NOVA SDK client.
 *
 * ABI rules
 *   - All handles are opaque. Structs passed in start with `struct_size`; set
 *     it to sizeof(the struct) so later versions can append fields.
 *   - NOVA_C_ABI_VERSION increases only on incompatible changes. Compare
 *     nova_abi_version() with the macro at runtime when loading dynamically.
 *
 * Ownership and string lifetime
 *   - Input strings are borrowed for the duration of the call only.
 *   - Every `char**` output receives a NUL-terminated UTF-8 string allocated by
 *     the library (or NULL). The caller owns it and must release it with
 *     nova_string_free(). Never free() it yourself.
 *   - Strings passed to callbacks are valid only during the callback.
 *   - nova_status_string() returns a static string; do not free it.
 *
 * Errors
 *   - Functions return nova_status_t. NOVA_OK is 0; values 1..15 match the
 *     protocol error codes (PROTOCOL.md section 3); 100+ are SDK-local.
 *   - When a call fails after reaching the Bridge, `*out_json` (if non-NULL)
 *     receives the error object as JSON: {"code","message","retryable","details"}.
 *
 * Thread safety
 *   - Functions on one nova_client_t may be called from several threads, except
 *     nova_client_destroy(), which must not race any other call on that handle.
 *   - Callbacks run on the client's internal I/O thread. They must not block
 *     and must not call nova_client_call()/typed helpers (which wait for that
 *     same thread) or nova_client_destroy()/nova_client_disconnect().
 */
#ifndef NOVA_NOVA_C_H
#define NOVA_NOVA_C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) && defined(NOVA_C_SHARED)
#  if defined(NOVA_C_BUILDING)
#    define NOVA_C_API __declspec(dllexport)
#  else
#    define NOVA_C_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) && defined(NOVA_C_SHARED)
#  define NOVA_C_API __attribute__((visibility("default")))
#else
#  define NOVA_C_API
#endif

#define NOVA_C_ABI_VERSION 1

typedef enum nova_status {
    NOVA_OK = 0,
    NOVA_ERR_INVALID_REQUEST = 1,
    NOVA_ERR_UNSUPPORTED_VERSION = 2,
    NOVA_ERR_METHOD_NOT_FOUND = 3,
    NOVA_ERR_UNAUTHENTICATED = 4,
    NOVA_ERR_PERMISSION_DENIED = 5,
    NOVA_ERR_CAPABILITY_UNSUPPORTED = 6,
    NOVA_ERR_CAPABILITY_UNAVAILABLE = 7,
    NOVA_ERR_NOT_FOUND = 8,
    NOVA_ERR_CONFLICT = 9,
    NOVA_ERR_RATE_LIMITED = 10,
    NOVA_ERR_PAYLOAD_TOO_LARGE = 11,
    NOVA_ERR_DEADLINE_EXCEEDED = 12,
    NOVA_ERR_BACKEND_ERROR = 13,
    NOVA_ERR_INTERNAL = 14,
    NOVA_ERR_REPLAY_DETECTED = 15,
    NOVA_ERR_SESSION_EXPIRED = 16,
    NOVA_ERR_TRANSPORT = 100,
    NOVA_ERR_CANCELLED = 101,
    NOVA_ERR_PROTOCOL = 102,
    NOVA_ERR_UNKNOWN = 103,
    NOVA_ERR_INVALID_ARGUMENT = 200, /* bad argument to a C function (NULL handle, bad JSON...) */
    NOVA_ERR_OUT_OF_MEMORY = 201
} nova_status_t;

typedef struct nova_client nova_client_t;

typedef enum nova_client_kind { NOVA_CLIENT_KIND_TV = 0, NOVA_CLIENT_KIND_DESKTOP = 1 } nova_client_kind_t;

typedef struct nova_connect_options {
    uint32_t struct_size;          /* sizeof(nova_connect_options_t) */
    const char* host;              /* NULL: "127.0.0.1" */
    uint16_t port;                 /* 0: 7710 */
    const char* device_id;         /* NULL: anonymous connection (pairing) */
    const char* device_secret;     /* 64 hex chars, required with device_id */
    nova_client_kind_t client_kind;
    uint32_t connect_timeout_ms;   /* 0: 5000 */
    uint32_t request_timeout_ms;   /* 0: 10000 */
    int auto_reconnect;            /* non-zero: reconnect with backoff after a lost connection */
} nova_connect_options_t;

/* Fills `options` with defaults (sets struct_size). */
NOVA_C_API void nova_connect_options_init(nova_connect_options_t* options);

NOVA_C_API uint32_t nova_abi_version(void);
/* SDK version, e.g. "0.1.1". Static string. */
NOVA_C_API const char* nova_sdk_version(void);
/* "OK", "PERMISSION_DENIED", ... Static string. */
NOVA_C_API const char* nova_status_string(nova_status_t status);

NOVA_C_API nova_status_t nova_client_create(nova_client_t** out_client);
/* Disconnects and frees. Safe with NULL. */
NOVA_C_API void nova_client_destroy(nova_client_t* client);

/* Blocking connect (+ login when credentials are given). */
NOVA_C_API nova_status_t nova_client_connect(nova_client_t* client, const nova_connect_options_t* options,
                                             char** out_error_json);
NOVA_C_API void nova_client_disconnect(nova_client_t* client);
/* 1 when logged in, 0 otherwise. */
NOVA_C_API int nova_client_is_authenticated(nova_client_t* client);

/* Generic request. `params_json` may be NULL ("{}"). On success
 * `*out_result_json` receives the result; on failure the error object.
 * timeout_ms 0 uses the connection default. Blocks until done. */
NOVA_C_API nova_status_t nova_client_call(nova_client_t* client, const char* method, const char* params_json,
                                          char** out_result_json, uint32_t timeout_ms);

/* Typed helpers (results as JSON, same shapes as the protocol). */
NOVA_C_API nova_status_t nova_client_get_system_info(nova_client_t* client, char** out_json);
/* The capability manifest negotiated at login: {"capabilities":[...]} (no round trip). */
NOVA_C_API nova_status_t nova_client_get_capabilities(nova_client_t* client, char** out_json);

/* Pairing on an anonymous connection. `out_pairing_id` must be freed. */
NOVA_C_API nova_status_t nova_client_pair_begin(nova_client_t* client, const char* client_name,
                                                nova_client_kind_t kind, char** out_pairing_id);
/* `code`: the 6 digits from the provider's local output channel or the console's screen (this API does not say which,
 * so name both to the user). On success `*out_credentials_json` =
 * {"device_id","device_secret","granted_scopes"}: store it securely. */
NOVA_C_API nova_status_t nova_client_pair_complete(nova_client_t* client, const char* pairing_id, const char* code,
                                                   char** out_credentials_json);
NOVA_C_API nova_status_t nova_client_login(nova_client_t* client, const char* device_id, const char* device_secret,
                                           char** out_error_json);

/* Event callback: event name, full payload JSON, user pointer. */
typedef void (*nova_event_callback_t)(const char* event_name, const char* payload_json, void* user_data);
/* Subscribes to `patterns` (exact names, "job.*", "*"). `*out_subscription`
 * receives an id for nova_client_unsubscribe(). */
NOVA_C_API nova_status_t nova_client_subscribe(nova_client_t* client, const char* const* patterns, size_t count,
                                               nova_event_callback_t callback, void* user_data,
                                               uint64_t* out_subscription);
NOVA_C_API void nova_client_unsubscribe(nova_client_t* client, uint64_t subscription);

NOVA_C_API void nova_string_free(char* s);

#ifdef __cplusplus
}
#endif

#endif /* NOVA_NOVA_C_H */
