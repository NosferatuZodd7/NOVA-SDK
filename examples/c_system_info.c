/* SPDX-License-Identifier: Apache-2.0 */
/* Prints system.getInfo using the C ABI.
 *
 *   c_system_info <host> [port] [device_id device_secret]
 *
 * Without credentials the connection is anonymous and the Bridge returns the
 * reduced pre-login view (no firmware or provider details). */
#include <stdio.h>
#include <stdlib.h>

#include "nova/nova_c.h"

int main(int argc, char** argv) {
    nova_client_t* client = NULL;
    nova_connect_options_t opts;
    char* json = NULL;
    nova_status_t st;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <host> [port] [device_id device_secret]\n", argv[0]);
        return 2;
    }
    if (nova_abi_version() != NOVA_C_ABI_VERSION) {
        fprintf(stderr, "nova_c ABI mismatch\n");
        return 1;
    }
    nova_connect_options_init(&opts);
    opts.host = argv[1];
    if (argc > 2) opts.port = (uint16_t)atoi(argv[2]);
    if (argc > 4) {
        opts.device_id = argv[3];
        opts.device_secret = argv[4];
    }
    opts.auto_reconnect = 0;

    if (nova_client_create(&client) != NOVA_OK) return 1;
    st = nova_client_connect(client, &opts, &json);
    if (st != NOVA_OK) {
        fprintf(stderr, "connect failed: %s %s\n", nova_status_string(st), json ? json : "");
        nova_string_free(json);
        nova_client_destroy(client);
        return 1;
    }
    st = nova_client_get_system_info(client, &json);
    printf("%s: %s\n", nova_status_string(st), json ? json : "(null)");
    nova_string_free(json); /* the caller owns every returned string */
    nova_client_destroy(client);
    return st == NOVA_OK ? 0 : 1;
}
