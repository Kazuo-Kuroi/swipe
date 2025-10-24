/* -*- mode: C; c-basic-offset: 8; indent-tabs-mode: nil; tab-width: 8 -*- */

#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <pwd.h>
#include "url.h"
#include "http.h"
#include "options.h"
#include "util.h"
#include "llist.h"

/* mbedTLS additions for HTTPS */
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/error.h>

extern int default_opts;

int redirect_count = 0;
#define REDIRECT_MAX 10

#define USER_AGENT "https-snarf/" VERSION " (http://www.xach.com/snarf)"
#define MOZILLA_USER_AGENT "Mozilla/4.0 (X11; Unix;)"
#define MSIE_USER_AGENT "Mozilla/4.0 (Compatible; MSIE 4.0)"

typedef struct _HttpHeader 	HttpHeader;
typedef struct _HttpHeaderEntry HttpHeaderEntry;

struct _HttpHeader {
        List *header_list;
};

struct _HttpHeaderEntry {
        char *key;
        char *value;
};

static HttpHeader *make_http_header(const char *raw)
{
    HttpHeader *h;
    const char *line, *next;
    
    h = (HttpHeader *) malloc(sizeof(HttpHeader));
    if (!h) return NULL;

    h->header_list = list_new();

    /* Skip status line: "HTTP/1.x 200 OK\r\n" */
    line = raw;
    next = strchr(line, '\n');
    if (next) line = next + 1;

    /* Loop over remaining lines */
    while (*line) {
        /* End of headers is empty line */
        if ((line[0] == '\r' && line[1] == '\n') || line[0] == '\n')
            break;

        /* Find end of current line */
        next = strchr(line, '\n');
        {
            size_t line_len;
            const char *colon;
            HttpHeaderEntry *he;

            line_len = next ? (size_t)(next - line) : strlen(line);

            /* Find colon separating key and value */
            colon = memchr(line, ':', line_len);
            if (!colon) {
                /* Malformed line; skip */
                line = next ? next + 1 : line + line_len;
                continue;
            }

            /* Allocate header entry */
            he = (HttpHeaderEntry *) malloc(sizeof(HttpHeaderEntry));
            if (!he) return h; /* partial list if malloc fails */

            /* Key = part before colon */
            he->key = strndup(line, colon - line);
            string_lowercase(he->key);

            /* Value = part after colon + optional space */
            {
                const char *val_start = colon + 1;
                size_t val_len;

                if (*val_start == ' ') val_start++;
                val_len = line_len - (val_start - line);
                he->value = strndup(val_start, val_len);
            }

            list_append(h->header_list, he);

            /* Move to next line */
            line = next ? next + 1 : line + line_len;
        }
    }

    return h;
}


static void
free_http_header(HttpHeader *h)
{
        List *l;
        List *l1;
        HttpHeaderEntry *he;

        if (h == NULL) {
                return;
        }

        l = h->header_list;
        while (l && l->data) {
                he = l->data;
                free(he->key);
                free(he->value);
                free(l->data);
                l = l->next;
        }

        l = h->header_list;
        while (l) {
                l1 = l->next;
                free(l);
                l = l1;
        }
}
                        

static char *
get_header_value(char *key, HttpHeader *header)
{
        char *value		= NULL;
        char *retval 		= NULL;
        List *l			= NULL;
        HttpHeaderEntry *he	= NULL;

        l = header->header_list;

        while (l && l->data) {
                he = l->data;
                if (strcmp(he->key, key) == 0) {
                        return strdup(he->value);
                }
                l = l->next;
        }

        return NULL;
}

static char *get_raw_header(int fd, int use_ssl, mbedtls_ssl_context *ssl)
{
    size_t bufsize = 1024;
    size_t len = 0;
    char *header;
    ssize_t n;
    char chunk[512];

    header = (char *) malloc(bufsize);
    if (!header) return NULL;

    while (1) {
        if (use_ssl)
            n = mbedtls_ssl_read(ssl, (unsigned char *)chunk, sizeof(chunk));
        else
            n = read(fd, chunk, sizeof(chunk));

        if (n <= 0)
            break;

        if (len + n + 1 > bufsize) {
            bufsize *= 2;
            header = (char *) realloc(header, bufsize);
            if (!header) return NULL;
        }

        memcpy(header + len, chunk, n);
        len += n;
        header[len] = '\0';

        /* end-of-headers */
        if (len >= 4 && memcmp(header + len - 4, "\r\n\r\n", 4) == 0)
            break;
        if (len >= 2 && memcmp(header + len - 2, "\n\n", 2) == 0)
            break;
    }

    return header;
}
static char *get_request(UrlResource *rsrc)
{
    Url *u;
    char *request;
    char *auth;
    char buf[BUFSIZE];
    off_t file_size;

    /* URL we're requesting */
    u = rsrc->url;

    /* Start with the GET line and Host header */
    request = strconcat("GET ", u->path, u->file, " HTTP/1.0\r\n",
                        "Host: ", u->host, "\r\n", NULL);

    /* Add HTTP Basic Auth if username/password present */
    if (u->username && u->password) {
        auth = strconcat(u->username, ":", u->password, NULL);
        auth = base64(auth, strlen(auth));
        request = strconcat(request, "Authorization: Basic ", auth, "\r\n", NULL);
    }

    /* Add Proxy Authorization if credentials present */
    if (rsrc->proxy_username && rsrc->proxy_password) {
        auth = strconcat(rsrc->proxy_username, ":", rsrc->proxy_password, NULL);
        auth = base64(auth, strlen(auth));
        request = strconcat(request, "Proxy-Authorization: Basic ", auth, "\r\n", NULL);
    }

    /* Add Range header if resuming a download */
    if ((rsrc->options & OPT_RESUME) &&
        (file_size = get_file_size(rsrc->outfile))) {
        sprintf(buf, "%ld-", (long int)file_size);
        request = strconcat(request, "Range: bytes=", buf, "\r\n", NULL);
    }

    /* Set User-Agent: environment variable overrides everything */
    request = strconcat(request, "User-Agent: ", NULL);

    if (getenv("SNARF_HTTP_USER_AGENT")) {
        request = strconcat(request, getenv("SNARF_HTTP_USER_AGENT"), NULL);
    } else if (rsrc->options & OPT_BE_MOZILLA) {
        request = strconcat(request, MOZILLA_USER_AGENT, NULL);
    } else if (rsrc->options & OPT_BE_MSIE) {
        request = strconcat(request, MSIE_USER_AGENT, NULL);
    } else {
        request = strconcat(request, USER_AGENT, NULL);
    }

    /* Close User-Agent header */
    request = strconcat(request, "\r\n", NULL);

    /* Optional Referer header */
    if (getenv("SNARF_HTTP_REFERER")) {
        request = strconcat(request, "Referer: ", getenv("SNARF_HTTP_REFERER"), "\r\n", NULL);
    }

    /* End of headers */
    request = strconcat(request, "\r\n", NULL);

    return request;
}

/* 
 * Connect to a host, either directly or via a proxy, optionally using SSL.
 * Returns: 1 on success, 0 on failure.
 * Out parameters:
 *   sock_fd -> connected TCP socket
 *   ssl_ctx -> initialized SSL context if use_ssl != 0
 */
static int connect_to_host(const char *host, int port, int use_ssl,
                           int *sock_fd,
                           mbedtls_ssl_context *ssl,
                           mbedtls_ssl_config *conf,
                           mbedtls_ctr_drbg_context *ctr_drbg,
                           mbedtls_entropy_context *entropy)
{
    const char *pers = "snarf_https";
    int ret;

    /* Connect TCP first */
    *sock_fd = tcp_connect(host, port);
    if (!*sock_fd) {
        report(ERR, "Could not connect to %s:%d", host, port);
        return 0;
    }

    /* If no SSL, we are done */
    if (!use_ssl)
        return 1;

    /* Initialize mbedTLS structures */
    mbedtls_ssl_init(ssl);
    mbedtls_ssl_config_init(conf);
    mbedtls_ctr_drbg_init(ctr_drbg);
    mbedtls_entropy_init(entropy);

    if ((ret = mbedtls_ctr_drbg_seed(ctr_drbg, mbedtls_entropy_func, entropy,
                                     (const unsigned char *)pers, strlen(pers))) != 0) {
        report(ERR, "Failed to initialize RNG");
        return 0;
    }

    if ((ret = mbedtls_ssl_config_defaults(conf,
                                           MBEDTLS_SSL_IS_CLIENT,
                                           MBEDTLS_SSL_TRANSPORT_STREAM,
                                           MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
        report(ERR, "SSL config failed");
        return 0;
    }

    mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
    mbedtls_ssl_conf_rng(conf, mbedtls_ctr_drbg_random, ctr_drbg);

    if ((ret = mbedtls_ssl_setup(ssl, conf)) != 0) {
        report(ERR, "SSL setup failed");
        return 0;
    }

    /* Set hostname for SNI and verification */
    mbedtls_ssl_set_hostname(ssl, host);

    /* Bind SSL context to TCP socket */
    mbedtls_ssl_set_bio(ssl, sock_fd, mbedtls_net_send, mbedtls_net_recv, NULL);

    {
        mbedtls_net_context server_fd;
        mbedtls_net_init(&server_fd);
        server_fd.fd = *sock_fd;
        mbedtls_ssl_set_bio(ssl, &server_fd, mbedtls_net_send, mbedtls_net_recv, NULL);
    }

    /* Perform SSL handshake */
    if ((ret = mbedtls_ssl_handshake(ssl)) != 0) {
        char errbuf[128];
        mbedtls_strerror(ret, errbuf, sizeof(errbuf));
        report(ERR, "SSL handshake failed: %s", errbuf);
        return 0;
    }

    return 1;
}

/* Cleanup SSL structures if use_ssl != 0 */
static void cleanup_ssl(int use_ssl,
                        mbedtls_ssl_context *ssl,
                        mbedtls_ssl_config *conf,
                        mbedtls_ctr_drbg_context *ctr_drbg,
                        mbedtls_entropy_context *entropy)
{
    if (!use_ssl)
        return;

    mbedtls_ssl_close_notify(ssl);
    mbedtls_ssl_free(ssl);
    mbedtls_ssl_config_free(conf);
    mbedtls_ctr_drbg_free(ctr_drbg);
    mbedtls_entropy_free(entropy);
}

int http_transfer(UrlResource *rsrc)
{
    FILE *out = NULL;
    Url *u = rsrc->url;
    Url *proxy_url = NULL;
    Url *redir_u = NULL;
    char *request = NULL;
    char *raw_header = NULL;
    HttpHeader *header = NULL;
    char *len_string = NULL;
    char *new_location = NULL;
    char buf[BUFSIZE];
    int sock = 0;
    ssize_t bytes_read;
    int retval = 0;
    int use_ssl = 0;
    int i;

    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_entropy_context entropy;

    if (redirect_count > REDIRECT_MAX) {
        report(ERR, "Redirection max count exceeded (looping redirect?)");
        redirect_count = 0;
        return 0;
    }

    if (!u->host || !*(u->host)) {
        report(ERR, "No host specified");
        return 0;
    }

    if (!rsrc->proxy) rsrc->proxy = get_proxy("HTTP_PROXY");

    if (!rsrc->outfile) {
        rsrc->outfile = strdup(u->file ? u->file : "index.html");
    }

    if (!u->path) u->path = strdup("/");
    if (!u->file) u->file = strdup("");

    if (strncmp(u->full_url, "https://", 8) == 0) {
        use_ssl = 1;
        if (!u->port) u->port = 443;
    } else {
        if (!u->port) u->port = 80;
    }

    rsrc->options |= default_opts;

    /* Proxy setup */
    if (rsrc->proxy) {
        proxy_url = url_new();
        url_init(proxy_url, rsrc->proxy);
        if (!proxy_url->port) proxy_url->port = 80;

        if (!proxy_url->host) {
            report(ERR, "Bad proxy `%s'", rsrc->proxy);
            retval = 0;
            goto cleanup;
        }

        if (proxy_url->username) rsrc->proxy_username = strdup(proxy_url->username);
        if (proxy_url->password) rsrc->proxy_password = strdup(proxy_url->password);

        if (proxy_url->username && !proxy_url->password) {
            char *prompt = strconcat("Password for proxy ", proxy_url->username, "@",
                                     proxy_url->host, ": ", NULL);
            proxy_url->password = strdup(getpass(prompt));
            free(prompt);
        }

        if (!connect_to_host(proxy_url->host, proxy_url->port,
                             use_ssl, &sock, &ssl, &conf, &ctr_drbg, &entropy)) {
            retval = 0;
            goto cleanup;
        }

        /* full URL for proxy GET */
        u->path = strdup("");
        u->file = strdup(u->full_url);
    } else {
        if (!connect_to_host(u->host, u->port,
                             use_ssl, &sock, &ssl, &conf, &ctr_drbg, &entropy)) {
            retval = 0;
            goto cleanup;
        }
    }

    request = get_request(rsrc);

    /* Send request */
    if (use_ssl)
        mbedtls_ssl_write(&ssl, (unsigned char *)request, strlen(request));
    else
        write(sock, request, strlen(request));

    /* Open output file */
    out = open_outfile(rsrc);
    if (!out) {
        report(ERR, "Opening %s: %s", rsrc->outfile, strerror(errno));
        retval = 0;
        goto cleanup;
    }

    /* Read everything in a single loop: headers + body */
    size_t header_capacity = 1024;
    size_t header_len = 0;
    raw_header = malloc(header_capacity);
    if (!raw_header) goto cleanup;

    int headers_parsed = 0;

    while (1) {
        if (use_ssl)
            bytes_read = mbedtls_ssl_read(&ssl, (unsigned char *)buf, sizeof(buf));
        else
            bytes_read = read(sock, buf, sizeof(buf));

        if (bytes_read <= 0) break;

        if (!headers_parsed) {
            /* Grow header buffer if needed */
            if (header_len + bytes_read + 1 > header_capacity) {
                header_capacity *= 2;
                raw_header = realloc(raw_header, header_capacity);
                if (!raw_header) goto cleanup;
            }

            memcpy(raw_header + header_len, buf, bytes_read);
            header_len += bytes_read;
            raw_header[header_len] = '\0';

            /* Detect end-of-headers */
            char *end_hdr = strstr(raw_header, "\r\n\r\n");
            if (!end_hdr) end_hdr = strstr(raw_header, "\n\n");

            if (end_hdr) {
                headers_parsed = 1;

                size_t hdr_end_idx = (end_hdr - raw_header) + ((end_hdr[1] == '\n') ? 2 : 4);
                size_t body_bytes = header_len - hdr_end_idx;

                header = make_http_header(raw_header);

                if (rsrc->options & OPT_VERBOSE)
                    fwrite(raw_header, 1, hdr_end_idx, stderr);

                /* Handle redirects */
                new_location = get_header_value("location", header);
                if (raw_header[9] == '3' && new_location) {
                    redir_u = url_new();
                    redir_u->username = safe_strdup(u->username);
                    redir_u->password = safe_strdup(u->password);
                    url_init(redir_u, new_location);
                    rsrc->url = redir_u;
                    redirect_count++;
                    retval = transfer(rsrc);
                    goto cleanup;
                }

                /* Handle 4xx/5xx errors */
                if (raw_header[9] == '4' || raw_header[9] == '5') {
                    raw_header[hdr_end_idx] = '\0';
                    report(ERR, "HTTP error from server: %s", raw_header);
                    retval = 0;
                    goto cleanup;
                }

                /* Content length / range */
                len_string = get_header_value("content-length", header);
                if (len_string) rsrc->outfile_size = (off_t)atoi(len_string);
                if (get_header_value("content-range", header))
                    rsrc->outfile_size += rsrc->outfile_offset;

                /* Write body bytes already read */
                if (body_bytes) {
                    if (write(fileno(out), raw_header + hdr_end_idx, body_bytes) != body_bytes) {
                        perror("write");
                        retval = 0;
                        goto cleanup;
                    }
                }
            }

        } else {
            /* Write body */
            if (write(fileno(out), buf, bytes_read) != bytes_read) {
                perror("write");
                retval = 0;
                goto cleanup;
            }
        }
    }

    retval = 1;

cleanup:
    free_http_header(header);
    free(raw_header);
    cleanup_ssl(use_ssl, &ssl, &conf, &ctr_drbg, &entropy);

    if (sock) close(sock);
    if (out && out != stdout) fclose(out);

    return retval;
}
