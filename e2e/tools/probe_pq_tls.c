// SPDX-License-Identifier: MPL-2.0

/* Optional provider probe; not a daemon transport. Build against OpenSSL 3.5+:
 * cc -std=c11 -Wall -Wextra -Werror e2e/tools/probe_pq_tls.c \
 *   $(pkg-config --cflags --libs openssl) -o /tmp/rustle-probe-pq
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define REQUIRE(expr) do {                                              \
    if (!(expr)) {                                                      \
        fprintf(stderr, "probe failed at line %d: %s\n", __LINE__, #expr); \
        ERR_print_errors_fp(stderr);                                    \
        exit(EXIT_FAILURE);                                             \
    }                                                                   \
} while (0)

static const unsigned char identity[] = "rustle-sync/pq1";
static const unsigned char suite[] = {0x13, 0x02};
static const char hybrid_group[] = "X25519MLKEM768";

static SSL_SESSION *new_psk(SSL *ssl)
{
    const SSL_CIPHER *cipher = SSL_CIPHER_find(ssl, suite);
    SSL_SESSION *session = SSL_SESSION_new();
    const unsigned char *key = SSL_get_app_data(ssl);
    if (cipher == NULL || session == NULL || key == NULL ||
        !SSL_SESSION_set_protocol_version(session, TLS1_3_VERSION) ||
        !SSL_SESSION_set_cipher(session, cipher) ||
        !SSL_SESSION_set1_master_key(session, key, 48)) {
        SSL_SESSION_free(session);
        return NULL;
    }
    return session;
}

static int client_psk(SSL *ssl, const EVP_MD *md, const unsigned char **id,
                      size_t *id_len, SSL_SESSION **session)
{
    if (md != NULL && !EVP_MD_is_a(md, "SHA384"))
        return 0;
    *id = identity;
    *id_len = sizeof(identity) - 1;
    return (*session = new_psk(ssl)) != NULL;
}

static int server_psk(SSL *ssl, const unsigned char *id, size_t id_len,
                      SSL_SESSION **session)
{
    if (id_len != sizeof(identity) - 1 || memcmp(id, identity, id_len) != 0)
        return 0;
    return (*session = new_psk(ssl)) != NULL;
}

static SSL_CTX *context(const char *group)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    REQUIRE(ctx != NULL);
    REQUIRE(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    REQUIRE(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    REQUIRE(SSL_CTX_set1_groups_list(ctx, group));
    REQUIRE(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384"));
    SSL_CTX_clear_options(ctx, SSL_OP_ALLOW_NO_DHE_KEX);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    REQUIRE(SSL_CTX_set_num_tickets(ctx, 0));
    REQUIRE(SSL_CTX_set_max_early_data(ctx, 0));
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    return ctx;
}

/* OpenSSL returns SSL_ERROR_WANT_* for partial I/O. Never feed a failed
 * handshake's transport back into a legacy tunnel. */
static int step(SSL *ssl)
{
    if (SSL_is_init_finished(ssl))
        return 1;
    int rc = SSL_do_handshake(ssl);
    if (rc == 1)
        return 1;
    int failure = SSL_get_error(ssl, rc);
    return failure == SSL_ERROR_WANT_READ || failure == SSL_ERROR_WANT_WRITE ? 0 : -1;
}

static void verify(SSL *ssl)
{
    const char *group = SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl));
    REQUIRE(group != NULL && strcmp(group, hybrid_group) == 0);
    REQUIRE(SSL_version(ssl) == TLS1_3_VERSION);
    REQUIRE(SSL_CIPHER_get_protocol_id(SSL_get_current_cipher(ssl)) == 0x1302);
    /* OpenSSL exposes successful external PSK use as session reuse. The
     * probe configured no cert, tickets, cache or preexisting session. */
    REQUIRE(SSL_session_reused(ssl));
    REQUIRE(SSL_get_early_data_status(ssl) == SSL_EARLY_DATA_NOT_SENT);
}

static void probe(int mismatch, const char *server_group, int missing_psk, int expect_success)
{
    SSL_CTX *cc = context(hybrid_group), *sc = context(server_group);
    SSL_CTX_set_psk_use_session_callback(cc, client_psk);
    if (!missing_psk)
        SSL_CTX_set_psk_find_session_callback(sc, server_psk);
    SSL *client = SSL_new(cc), *server = SSL_new(sc);
    REQUIRE(client != NULL && server != NULL);
    unsigned char client_key[48], server_key[48];
    /* Deterministic synthetic PSKs, not credentials. Hashing the exact SRP
     * transcript and verifying the proofs are separate test prerequisites. */
    memset(client_key, 0x71, sizeof(client_key));
    memcpy(server_key, client_key, sizeof(client_key));
    if (mismatch)
        server_key[0] ^= 1;
    REQUIRE(SSL_set_app_data(client, client_key));
    REQUIRE(SSL_set_app_data(server, server_key));
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);
    BIO *cw = NULL, *sw = NULL;
    /* Force partial I/O: the hybrid key shares are larger than 256 bytes. */
    REQUIRE(BIO_new_bio_pair(&cw, 256, &sw, 256));
    SSL_set_bio(client, cw, cw);
    SSL_set_bio(server, sw, sw);
    int c = 0, s = 0;
    for (int i = 0; i < 1000 && (c != 1 || s != 1); i++) {
        c = step(client);
        if (c < 0)
            break;
        s = step(server);
        if (s < 0)
            break;
    }
    if (expect_success) {
        REQUIRE(c == 1 && s == 1);
        verify(client);
        verify(server);
        REQUIRE(SSL_write(client, "test", 4) == 4);
        char message[4];
        REQUIRE(SSL_read(server, message, sizeof(message)) == sizeof(message));
        REQUIRE(memcmp(message, "test", sizeof(message)) == 0);
    } else {
        REQUIRE(c < 0 || s < 0);
        REQUIRE(!SSL_is_init_finished(client) && !SSL_is_init_finished(server));
    }

    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    OPENSSL_cleanse(client_key, sizeof(client_key));
    OPENSSL_cleanse(server_key, sizeof(server_key));
    ERR_clear_error();
}

int main(void)
{
    probe(0, hybrid_group, 0, 1);
    probe(1, hybrid_group, 0, 0);
    probe(0, "X25519", 0, 0);
    probe(0, hybrid_group, 1, 0);
    puts("Fragmented hybrid TLS 1.3 external PSK handshake passed; wrong PSK, missing PSK and classical-only group rejected.");
    return 0;
}
