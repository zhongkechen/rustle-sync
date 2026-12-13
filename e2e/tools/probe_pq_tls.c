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

enum RecordTest { INTACT, INVALID_TAG, TRUNCATED };

static void test_application_record(SSL *client, SSL *server, enum RecordTest mode)
{
    if (mode == INTACT) {
        char message[4];
        REQUIRE(SSL_write(client, "test", 4) == 4);
        REQUIRE(SSL_read(server, message, sizeof(message)) == sizeof(message));
        REQUIRE(memcmp(message, "test", sizeof(message)) == 0);
        return;
    }

    /* Reconnect the already-negotiated record layer to in-memory carriers
     * so the test can modify one encrypted application record in transit. */
    BIO *sender = BIO_new(BIO_s_mem()), *receiver = BIO_new(BIO_s_mem());
    REQUIRE(sender != NULL && receiver != NULL);
    SSL_set_bio(client, sender, sender);
    SSL_set_bio(server, receiver, receiver);

    REQUIRE(SSL_write(client, "test", 4) == 4);
    unsigned char encrypted[256];
    int len = BIO_read(sender, encrypted, sizeof(encrypted));
    REQUIRE(len > 5 && len < (int)sizeof(encrypted));
    REQUIRE(BIO_ctrl_pending(sender) == 0);
    if (mode == INVALID_TAG)
        encrypted[len - 1] ^= 1;
    else {
        len -= 1;
        BIO_set_mem_eof_return(receiver, 0);
    }
    REQUIRE(BIO_write(receiver, encrypted, len) == len);

    unsigned char message[4] = {0};
    int rc = SSL_read(server, message, sizeof(message));
    REQUIRE(rc <= 0 && SSL_get_error(server, rc) == SSL_ERROR_SSL);
    REQUIRE(memcmp(message, (unsigned char[4]){0}, sizeof(message)) == 0);
}

static void probe(int mismatch, const char *server_group, int missing_psk, int expect_success,
                  enum RecordTest record_mode)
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
        test_application_record(client, server, record_mode);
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

/* RFC 9266's tls-exporter channel binding. This checks the provider
 * prerequisite for ADR 0005, not application identity or authorization. */
static void exporter(SSL *ssl, unsigned char out[32])
{
    static const char label[] = "EXPORTER-Channel-Binding";
    const char *group = SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl));
    REQUIRE(SSL_version(ssl) == TLS1_3_VERSION);
    REQUIRE(group != NULL && strcmp(group, hybrid_group) == 0);
    REQUIRE(!SSL_session_reused(ssl));
    REQUIRE(SSL_get_early_data_status(ssl) == SSL_EARLY_DATA_NOT_SENT);
    REQUIRE(SSL_export_keying_material(ssl, out, 32, label, sizeof(label) - 1,
                                       NULL, 0, 1));
}

/* A disposable TLS certificate supplies handshake mechanics only. No
 * application authorization or certificate identity is inferred from it. */
static void install_probe_certificate(SSL_CTX *ctx)
{
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    X509 *cert = X509_new();
    REQUIRE(key != NULL && cert != NULL);
    REQUIRE(X509_set_version(cert, 2));
    REQUIRE(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1));
    REQUIRE(X509_gmtime_adj(X509_getm_notBefore(cert), -60) != NULL);
    REQUIRE(X509_gmtime_adj(X509_getm_notAfter(cert), 60) != NULL);
    REQUIRE(X509_set_pubkey(cert, key));
    X509_NAME *name = X509_get_subject_name(cert);
    REQUIRE(name != NULL);
    REQUIRE(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                       (const unsigned char *)"provider-probe",
                                       -1, -1, 0));
    REQUIRE(X509_set_issuer_name(cert, name));
    REQUIRE(X509_sign(cert, key, NULL) > 0);
    REQUIRE(SSL_CTX_use_certificate(ctx, cert));
    REQUIRE(SSL_CTX_use_PrivateKey(ctx, key));
    X509_free(cert);
    EVP_PKEY_free(key);
}

static void probe_exporter(const char *server_group, unsigned char out[32])
{
    SSL_CTX *cc = context(hybrid_group), *sc = context(server_group);
    install_probe_certificate(sc);
    SSL *client = SSL_new(cc), *server = SSL_new(sc);
    REQUIRE(client != NULL && server != NULL);
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);
    BIO *cw = NULL, *sw = NULL;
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
    if (out != NULL) {
        unsigned char server_binding[32];
        REQUIRE(c == 1 && s == 1);
        exporter(client, out);
        exporter(server, server_binding);
        REQUIRE(CRYPTO_memcmp(out, server_binding, sizeof(server_binding)) == 0);
        OPENSSL_cleanse(server_binding, sizeof(server_binding));
    } else {
        REQUIRE(c < 0 || s < 0);
        REQUIRE(!SSL_is_init_finished(client) && !SSL_is_init_finished(server));
    }
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    ERR_clear_error();
}

int main(void)
{
    probe(0, hybrid_group, 0, 1, INTACT);
    probe(0, hybrid_group, 0, 1, INVALID_TAG);
    probe(0, hybrid_group, 0, 1, TRUNCATED);
    puts("Hybrid TLS rejects records with an invalid tag or a truncated body without delivering application bytes.");
    probe(1, hybrid_group, 0, 0, INTACT);
    probe(0, "X25519", 0, 0, INTACT);
    probe(0, hybrid_group, 1, 0, INTACT);
    puts("Fragmented hybrid TLS 1.3 external PSK handshake passed; wrong PSK, missing PSK and classical-only group rejected.");
    unsigned char first[32], second[32];
    probe_exporter(hybrid_group, first);
    probe_exporter(hybrid_group, second);
    REQUIRE(CRYPTO_memcmp(first, second, sizeof(first)) != 0);
    OPENSSL_cleanse(first, sizeof(first));
    OPENSSL_cleanse(second, sizeof(second));
    probe_exporter("X25519", NULL);
    puts("Hybrid TLS channel binding agrees across peers, differs across sessions and rejects a classical-only group.");
    return 0;
}
