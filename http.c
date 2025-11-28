#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <ctype.h>
#include <pwd.h>

#include <sys/types.h>

#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/net_sockets.h>

#include "url.h"
#include "util.h"
#include "http.h"
#include "options.h"
#include "io.h"
#include "progress.h"
#include "net_func.h"
extern int default_opts;

int redirect_count = 0;
#define REDIRECT_MAX 10

#define USER_AGENT "swipe/" VERSION

typedef struct _HttpHeader  HttpHeader;
typedef struct _HttpHeaderEntry HttpHeaderEntry;

typedef struct _List            List;

struct _List {
        void *data;
        List *next;
};

struct _HttpHeader {
    List *header_list;
};

struct _HttpHeaderEntry {
    char *key;
    char *value;
};

/* Simple wrapper struct for mbedTLS SSL session */
typedef struct {
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_entropy_context entropy;
    mbedtls_x509_crt cacert;
} SSLSession;

static int
ssl_connect(SSLSession *sess, const char *hostname, const char *port)
{
    int ret;
    const char *pers = "swipe";

    mbedtls_net_init(&sess->net);
    mbedtls_ssl_init(&sess->ssl);
    mbedtls_ssl_config_init(&sess->conf);
    mbedtls_ctr_drbg_init(&sess->ctr_drbg);
    mbedtls_entropy_init(&sess->entropy);
    mbedtls_x509_crt_init(&sess->cacert);

    if ((ret = mbedtls_ctr_drbg_seed(&sess->ctr_drbg, mbedtls_entropy_func,
                                     &sess->entropy,
                                     (const unsigned char *) pers,
                                     strlen(pers))) != 0) {
        return -1;
    }

    if ((ret = mbedtls_net_connect(&sess->net, hostname, port, MBEDTLS_NET_PROTO_TCP)) != 0) {
        return -1;
    }

    if ((ret = mbedtls_ssl_config_defaults(&sess->conf,
                                           MBEDTLS_SSL_IS_CLIENT,
                                           MBEDTLS_SSL_TRANSPORT_STREAM,
                                           MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
        return -1;
    }

    mbedtls_ssl_conf_authmode(&sess->conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
    mbedtls_ssl_conf_ca_chain(&sess->conf, &sess->cacert, NULL);
    mbedtls_ssl_conf_rng(&sess->conf, mbedtls_ctr_drbg_random, &sess->ctr_drbg);

    if ((ret = mbedtls_ssl_setup(&sess->ssl, &sess->conf)) != 0)
        return -1;

    if ((ret = mbedtls_ssl_set_hostname(&sess->ssl, hostname)) != 0)
        return -1;

    mbedtls_ssl_set_bio(&sess->ssl, &sess->net,
                        mbedtls_net_send, mbedtls_net_recv, NULL);

    while ((ret = mbedtls_ssl_handshake(&sess->ssl)) != 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
            ret != MBEDTLS_ERR_SSL_WANT_WRITE)
            return -1;
    }

    return 0;
}

static void
ssl_close(SSLSession *sess)
{
    if (!sess) return;
    mbedtls_ssl_close_notify(&sess->ssl);
    mbedtls_net_free(&sess->net);
    mbedtls_x509_crt_free(&sess->cacert);
    mbedtls_ssl_free(&sess->ssl);
    mbedtls_ssl_config_free(&sess->conf);
    mbedtls_ctr_drbg_free(&sess->ctr_drbg);
    mbedtls_entropy_free(&sess->entropy);
}

static char *
build_request(UrlResource *rsrc)
{
    Url *u;
    char *request;
    char *path;
    char *host;
    size_t len;

    if (!rsrc || !(u = rsrc->url)) return NULL;

    path = (u->path && *u->path) ? u->path : "/";
    host = (u->host && *u->host) ? u->host : "localhost";

#if !defined(__sgi) /* IRIX snprintf() isn't c99 compatible*/
    len = snprintf(NULL, 0,
                   "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n",
                   path, host, USER_AGENT) + 1;
#else
    len = strlen("GET  HTTP/1.1\r\nHost: \r\nUser-Agent: \r\nConnection: close\r\n\r\n")
        + strlen(path)
        + strlen(host)
        + strlen(USER_AGENT)
        + 1;
#endif

    request = malloc(len);
    if (!request) return NULL;

    snprintf(request, len,
             "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n",
             path, host, USER_AGENT);

    return request;
}

int
http_transfer(UrlResource *rsrc)
{
    Url *u = rsrc->url;
    int sock;
    FILE *out = NULL;
    char *request = NULL;
    int use_ssl = 0;
#ifdef USE_SSL
    SSLSession sess;
#endif
    int ret = 0;

/* Ensure output filename is valid */
if (!rsrc->outfile || !*rsrc->outfile) {
    const char *path = u->path ? u->path : "/";
    const char *last = strrchr(path, '/');
    if (last && *(last+1)) {
        /* URL ends with a filename, use it */
        rsrc->outfile = strdup(last + 1);
    } else {
        /* URL ends with '/' or path is empty, use index.html */
        rsrc->outfile = strdup("index.html");
    }
    if (!rsrc->outfile) {
        report(ERR, "Failed to allocate default output filename");
#ifdef USE_SSL
        if (use_ssl) ssl_close(&sess);
#endif
        close(sock);
        return 0;
    }
}

    if (!u) return 0;
    if (!u->port)
        u->port = (u->service_type == SERVICE_HTTPS) ? 443 : 80;

    sock = tcp_connect(u->host, u->port);
    if (sock < 0) return 0;

    if (u->service_type == SERVICE_HTTPS) {
#ifdef USE_SSL
        use_ssl = 1;
        if (ssl_connect(&sess, u->host, "443") != 0) {
            report(ERR, "SSL handshake failed");
            close(sock);
            return 0;
        }
#else
        report(ERR, "SSL requested but not compiled in");
        close(sock);
        return 0;
#endif
    }

    request = build_request(rsrc);
    if (!request) {
#ifdef USE_SSL
        if (use_ssl) ssl_close(&sess);
#endif
        close(sock);
        return 0;
    }

    if (use_ssl) {
#ifdef USE_SSL
        mbedtls_ssl_write(&sess.ssl, (unsigned char *)request, strlen(request));
#endif
    } else
        write(sock, request, strlen(request));

    free(request);

    out = open_outfile(rsrc);
    if (!out) {
#ifdef USE_SSL
        if (use_ssl) ssl_close(&sess);
#endif
        close(sock);
        return 0;
    }

    /* delegate to util.c functions */
    if (use_ssl)
#ifdef USE_SSL
        ret = dump_data_ssl(rsrc, &sess.ssl, out);
#else
        ret = 0;
#endif
    else
        ret = dump_data(rsrc, sock, out);

#ifdef USE_SSL
    if (use_ssl) ssl_close(&sess);
#endif
    close(sock);
    fclose(out);

    return ret;
}

