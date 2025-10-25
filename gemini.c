#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>

#include "url.h"
#include "progress.h"

int gemini_download(Url *url, Progress *p)
{
    int ret = 0;
    FILE *fp = NULL;
    char buf[8192];
    char request[1024];
    char header[1024];
    size_t len, hdr_len = 0;
    long total = 0;

    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    const char *pers = "gemini";

    /* Init contexts */
    mbedtls_net_init(&net);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    /* Seed RNG */
    ret = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
        (const unsigned char *)pers, strlen(pers));
    if (ret != 0) goto cleanup;

    /* Connect to port 1965 */
    ret = mbedtls_net_connect(&net, url->host, "1965", MBEDTLS_NET_PROTO_TCP);
    if (ret != 0) goto cleanup;

    /* SSL config */
    ret = mbedtls_ssl_config_defaults(&conf,
        MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_STREAM,
        MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) goto cleanup;

    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &ctr_drbg);

    ret = mbedtls_ssl_setup(&ssl, &conf);
    if (ret != 0) goto cleanup;

    mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, NULL);
    mbedtls_ssl_set_hostname(&ssl, url->host);

    /* Handshake */
    while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
            ret != MBEDTLS_ERR_SSL_WANT_WRITE)
            goto cleanup;
    }

    /* Send request */
    snprintf(request, sizeof(request), "gemini://%s%s%s\r\n",
        url->host,
        url->path ? url->path : "/",
        url->file ? url->file : "");
    len = strlen(request);
    ret = mbedtls_ssl_write(&ssl, (const unsigned char *)request, len);
    if (ret <= 0) goto cleanup;

    /* Read header */
    while (hdr_len < sizeof(header) - 1) {
        unsigned char c;
        ret = mbedtls_ssl_read(&ssl, &c, 1);
        if (ret <= 0) goto cleanup;
        if (c == '\n') break;
        header[hdr_len++] = (char)c;
    }
    header[hdr_len] = '\0';

    /* Check status code */
    if (strncmp(header, "20 ", 3) != 0) {
        fprintf(stderr, "Gemini: %s\n", header);
        ret = -1;
        goto cleanup;
    }

    /* Open output file */
    fp = fopen(url->file ? url->file : "output.gmi", "wb");
    if (!fp) { perror("fopen"); ret = -1; goto cleanup; }

    /* Init progress */
    if (p) {
        p->current = 0;
        p->start_time = double_time();
    }

    /* Read body */
    while ((ret = mbedtls_ssl_read(&ssl, (unsigned char *)buf, sizeof(buf))) > 0) {
        size_t written = fwrite(buf, 1, ret, fp);
        if (written < (size_t)ret) { perror("fwrite"); ret = -1; break; }
        total += written;
        if (p) progress_update(p, total);
    }

    if (ret < 0 && ret != MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
        fprintf(stderr, "Gemini read err: -0x%x\n", -ret);

cleanup:
    if (fp) fclose(fp);
    mbedtls_ssl_close_notify(&ssl);
    mbedtls_net_free(&net);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    if (p) progress_destroy(p);
    return ret;
}
