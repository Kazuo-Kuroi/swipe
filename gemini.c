#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <errno.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/x509_crt.h>

#include "url.h"
#include "util.h"
#include "progress.h"

#define GEMINI_PORT 1965
#define GEMINI_BUF_SIZE 8192

int
gemini_transfer(UrlResource *rsrc)
{
    Url *u = rsrc->url;
    int ret = -1;
    mbedtls_net_context server_fd;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    FILE *out = NULL;
    char buf[8192];
    ssize_t n;
    long total = 0;

    if (!rsrc || !u || !u->host || !u->file)
        return -1;

    /* --- Setup output file --- */
    out = fopen(rsrc->outfile ? rsrc->outfile : u->file, "wb");
    if (!out)
        return -1;

    /* --- TLS / network init --- */
    mbedtls_net_init(&server_fd);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&cacert);
    mbedtls_ctr_drbg_init(&ctr_drbg);
    mbedtls_entropy_init(&entropy);

    /* Seed RNG */
    if (mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                              NULL, 0) != 0)
        goto cleanup;

    /* Connect to server */
    char portstr[6];
    snprintf(portstr, sizeof(portstr), "%d", u->port ? u->port : 1965);
    if (mbedtls_net_connect(&server_fd, u->host, portstr, MBEDTLS_NET_PROTO_TCP) != 0)
        goto cleanup;

    /* Configure SSL */
    if (mbedtls_ssl_config_defaults(&conf,
            MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_TRANSPORT_STREAM,
            MBEDTLS_SSL_PRESET_DEFAULT) != 0)
        goto cleanup;

    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &ctr_drbg);
    if (mbedtls_ssl_setup(&ssl, &conf) != 0)
        goto cleanup;

    mbedtls_ssl_set_bio(&ssl, &server_fd, mbedtls_net_send, mbedtls_net_recv, NULL);

    /* Perform TLS handshake */
    while (mbedtls_ssl_handshake(&ssl) != 0)
        ;

    /* --- Send Gemini request --- */
    char request[1024];
    snprintf(request, sizeof(request), "gemini://%s%s\r\n", u->host, u->path ? u->path : "/");
    if (mbedtls_ssl_write(&ssl, (unsigned char *)request, strlen(request)) <= 0)
        goto cleanup;

    /* --- Read status line --- */
    char status_line[128];
    size_t pos = 0;
    while (pos < sizeof(status_line)-1) {
        n = mbedtls_ssl_read(&ssl, (unsigned char *)&status_line[pos], 1);
        if (n <= 0)
            goto cleanup;
        if (status_line[pos] == '\n') {
            pos++;
            break;
        }
        pos++;
    }
    status_line[pos] = '\0';

    int code = atoi(status_line);
    if (code / 10 != 2)  /* 2x = success */
        goto cleanup;

    /* --- Read body and write to file --- */
    while ((n = mbedtls_ssl_read(&ssl, (unsigned char *)buf, sizeof(buf))) > 0) {
        if (fwrite(buf, 1, n, out) < (size_t)n) {
            goto cleanup;
        }
        total += n;
    }

    ret = 0;  /* success */

cleanup:
    if (out) fclose(out);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&cacert);
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_net_free(&server_fd);

    return ret;
}

