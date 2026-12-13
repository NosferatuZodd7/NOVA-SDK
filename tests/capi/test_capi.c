/* SPDX-License-Identifier: Apache-2.0 */
/* C ABI test: compiled as C11 against nova/nova_c.h only. */
#define _POSIX_C_SOURCE 200809L /* nanosleep */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

#include "nova/nova_c.h"

int test_bridge_start(unsigned short* port);
void test_bridge_emit(const char* name);
void test_bridge_stop(void);

static int failures = 0, checks = 0;
#define CHECK(x)                                                         \
    do {                                                                 \
        ++checks;                                                        \
        if (!(x)) {                                                      \
            ++failures;                                                  \
            fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); \
        }                                                                \
    } while (0)

static volatile int events_seen = 0;
static void on_event(const char* name, const char* payload, void* user) {
    (void)payload;
    if (strcmp(name, "system.warning") == 0 && user == (void*)&events_seen) events_seen++;
}

static void sleep_ms(long ms) {
#if defined(_WIN32)
    Sleep((DWORD)ms);
#else
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
#endif
}

/* Extracts a "key":"value" string from flat JSON (test helper only). */
static void json_str(const char* json, const char* key, char* out, size_t cap) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    const char* p = strstr(json, pat);
    out[0] = 0;
    if (!p) return;
    p += strlen(pat);
    size_t n = 0;
    while (p[n] && p[n] != '"' && n + 1 < cap) { out[n] = p[n]; n++; }
    out[n] = 0;
}

int main(void) {
    unsigned short port = 0;
    if (test_bridge_start(&port) != 0) { fprintf(stderr, "bridge start failed\n"); return 1; }

    CHECK(nova_abi_version() == NOVA_C_ABI_VERSION);
    CHECK(strcmp(nova_status_string(NOVA_ERR_PERMISSION_DENIED), "PERMISSION_DENIED") == 0);
    CHECK(strcmp(nova_status_string(NOVA_OK), "OK") == 0);
    CHECK(strlen(nova_sdk_version()) > 0);
    CHECK(nova_client_create(NULL) == NOVA_ERR_INVALID_ARGUMENT);
    nova_client_destroy(NULL);
    nova_string_free(NULL);

    nova_client_t* c = NULL;
    CHECK(nova_client_create(&c) == NOVA_OK && c != NULL);

    nova_connect_options_t o;
    nova_connect_options_init(&o);
    CHECK(o.struct_size == sizeof o);
    o.host = "127.0.0.1";
    o.port = port;
    o.client_kind = NOVA_CLIENT_KIND_TV;
    o.connect_timeout_ms = 2000;
    o.request_timeout_ms = 2000;
    char* out = NULL;
    CHECK(nova_client_call(c, "system.getInfo", NULL, &out, 0) == NOVA_ERR_TRANSPORT);  /* not connected */
    nova_string_free(out);
    CHECK(nova_client_connect(c, &o, &out) == NOVA_OK);
    CHECK(out == NULL);
    CHECK(nova_client_is_authenticated(c) == 0);

    /* Pairing. */
    char* pairing_id = NULL;
    CHECK(nova_client_pair_begin(c, "c-abi-test", NOVA_CLIENT_KIND_TV, &pairing_id) == NOVA_OK);
    CHECK(pairing_id != NULL);
    char* creds = NULL;
    CHECK(nova_client_pair_complete(c, pairing_id, "000000", &creds) == NOVA_ERR_UNAUTHENTICATED);
    CHECK(creds != NULL && strstr(creds, "UNAUTHENTICATED") != NULL);
    nova_string_free(creds);
    creds = NULL;
    CHECK(nova_client_pair_complete(c, pairing_id, "135790", &creds) == NOVA_OK);
    nova_string_free(pairing_id);
    char device_id[128], secret[128];
    json_str(creds ? creds : "", "device_id", device_id, sizeof device_id);
    json_str(creds ? creds : "", "device_secret", secret, sizeof secret);
    nova_string_free(creds);
    CHECK(strlen(secret) == 64);
    CHECK(nova_client_login(c, device_id, secret, &out) == NOVA_OK);
    CHECK(nova_client_is_authenticated(c) == 1);

    /* Typed helpers and generic call. */
    out = NULL;
    CHECK(nova_client_get_system_info(c, &out) == NOVA_OK);
    CHECK(out && strstr(out, "\"firmware\"") != NULL);
    nova_string_free(out);
    out = NULL;
    CHECK(nova_client_get_capabilities(c, &out) == NOVA_OK);
    CHECK(out && strstr(out, "telemetry.metrics") != NULL);
    nova_string_free(out);
    out = NULL;
    CHECK(nova_client_call(c, "games.getLibrary", "{\"limit\":2}", &out, 0) == NOVA_OK);
    CHECK(out && strstr(out, "next_cursor") != NULL);
    nova_string_free(out);
    out = NULL;
    CHECK(nova_client_call(c, "games.getLibrary", "[1]", &out, 0) == NOVA_ERR_INVALID_ARGUMENT);
    CHECK(out == NULL);
    /* TV devices lack MANAGE_JOBS: error object comes back as JSON. */
    CHECK(nova_client_call(c, "jobs.cancel", "{\"job_id\":\"job-1\"}", &out, 0) == NOVA_ERR_PERMISSION_DENIED);
    CHECK(out && strstr(out, "\"retryable\":false") != NULL);
    nova_string_free(out);

    /* Events. */
    const char* patterns[] = {"system.*"};
    uint64_t sub = 0;
    CHECK(nova_client_subscribe(c, patterns, 1, on_event, (void*)&events_seen, &sub) == NOVA_OK);
    test_bridge_emit("system.warning");
    for (int i = 0; i < 200 && events_seen == 0; ++i) sleep_ms(10);
    CHECK(events_seen == 1);
    nova_client_unsubscribe(c, sub);

    /* Reconnect-free reuse: disconnect, then connect with stored credentials. */
    nova_client_disconnect(c);
    CHECK(nova_client_is_authenticated(c) == 0);
    o.device_id = device_id;
    o.device_secret = secret;
    CHECK(nova_client_connect(c, &o, NULL) == NOVA_OK);
    CHECK(nova_client_is_authenticated(c) == 1);
    nova_client_destroy(c);

    /* Wrong secret: error JSON is returned and must be freed by the caller. */
    CHECK(nova_client_create(&c) == NOVA_OK);
    secret[0] = secret[0] == 'a' ? 'b' : 'a';
    out = NULL;
    CHECK(nova_client_connect(c, &o, &out) == NOVA_ERR_UNAUTHENTICATED);
    CHECK(out && strstr(out, "UNAUTHENTICATED") != NULL);
    nova_string_free(out);
    o.device_secret = NULL;
    CHECK(nova_client_connect(c, &o, NULL) == NOVA_ERR_INVALID_ARGUMENT);
    o.struct_size = 4;
    CHECK(nova_client_connect(c, &o, NULL) == NOVA_ERR_INVALID_ARGUMENT);
    nova_client_destroy(c);

    test_bridge_stop();
    fprintf(stderr, "C ABI test: %d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
