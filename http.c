#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <ctype.h>
#include <sys/types.h>
#include <pwd.h>

#include "url.h"
#include "http.h"
#include "options.h"
#include "util.h"
#include "llist.h"
#include "progress.h"

extern int default_opts;

int redirect_count = 0;
#define REDIRECT_MAX 10

#define USER_AGENT "snarf/" VERSION " (http://www.xach.com/snarf)"
#define MOZILLA_USER_AGENT "Mozilla/4.0 (X11; Unix; Hi-mom)"
#define MSIE_USER_AGENT "Mozilla/4.0 (Compatible; MSIE 4.0)"

typedef struct _HttpHeader  HttpHeader;
typedef struct _HttpHeaderEntry HttpHeaderEntry;

struct _HttpHeader {
    List *header_list;
};

struct _HttpHeaderEntry {
    char *key;
    char *value;
};

#ifdef USE_SSL
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>

/* Simple wrapper struct for mbedTLS SSL session */
typedef struct {
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_entropy_context entropy;
    mbedtls_x509_crt cacert;
} SSLSession;

/*
 * Initialize and connect an SSL session.
 * Returns 0 on success, -1 on failure.
 */
static int
ssl_connect(SSLSession *sess, const char *hostname, const char *port)
{
    int ret;
    const char *pers = "https_snarf";

    mbedtls_net_init(&sess->net);
    mbedtls_ssl_init(&sess->ssl);
    mbedtls_ssl_config_init(&sess->conf);
    mbedtls_ctr_drbg_init(&sess->ctr_drbg);
    mbedtls_entropy_init(&sess->entropy);
    mbedtls_x509_crt_init(&sess->cacert);

    /* Seed the random number generator */
    if ((ret = mbedtls_ctr_drbg_seed(&sess->ctr_drbg, mbedtls_entropy_func,
                                     &sess->entropy,
                                     (const unsigned char *) pers,
                                     strlen(pers))) != 0) {
        return -1;
    }

    /* Connect TCP socket first */
    if ((ret = mbedtls_net_connect(&sess->net, hostname, port, MBEDTLS_NET_PROTO_TCP)) != 0) {
        return -1;
    }

    /* Setup SSL config */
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

    /* Perform handshake */
    while ((ret = mbedtls_ssl_handshake(&sess->ssl)) != 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
            ret != MBEDTLS_ERR_SSL_WANT_WRITE)
            return -1;
    }

    return 0;
}

/*
 * Gracefully close and free SSL session.
 */
static void
ssl_close(SSLSession *sess)
{
    if (sess == NULL)
        return;

    mbedtls_ssl_close_notify(&sess->ssl);
    mbedtls_net_free(&sess->net);
    mbedtls_x509_crt_free(&sess->cacert);
    mbedtls_ssl_free(&sess->ssl);
    mbedtls_ssl_config_free(&sess->conf);
    mbedtls_ctr_drbg_free(&sess->ctr_drbg);
    mbedtls_entropy_free(&sess->entropy);
}
#endif /* USE_SSL */


/* Provide strndup fallback for systems missing it */
#ifndef HAVE_STRNDUP
static char *
local_strndup(const char *s, size_t n)
{
    char *p;
    size_t len = 0;
    while (len < n && s[len]) len++;
    p = (char *)malloc(len + 1);
    if (!p) return NULL;
    memcpy(p, s, len);
    p[len] = '\0';
    return p;
}
#define strndup local_strndup
#endif

static HttpHeader *
make_http_header(char *r)
{
    HttpHeader *h = NULL;
    HttpHeaderEntry *he = NULL;
    char *s = NULL;
    char *raw_header = NULL;
    char *raw_header_head = NULL;

    if (!r) return NULL;

    raw_header = strdup(r);
    raw_header_head = raw_header;

    h = (HttpHeader *) malloc(sizeof(HttpHeader));
    if (!h) {
        free(raw_header_head);
        return NULL;
    }
    h->header_list = list_new();

    /* Skip the first line: "HTTP/1.X NNN Comment\r?\n" */
    s = raw_header;
    while (*s != '\0' && *s != '\r' && *s != '\n') s++;
    while (*s != '\0' && isspace((unsigned char)*s)) s++;

    raw_header = s;

    s = strstr(raw_header, ": ");
    while (s) {
        *s++ = '\0'; /* terminate key */
        he = (HttpHeaderEntry *) malloc(sizeof(HttpHeaderEntry));
        if (!he) break;
        he->key = strdup(raw_header);
        if (he->key) string_lowercase(he->key);

        s++; /* skip past space after colon */
        raw_header = s;
        while (*s != '\0' && *s != '\r' && *s != '\n') s++;
        *s++ = '\0';
        he->value = strdup(raw_header);
        list_append(h->header_list, he);

        while (*s != '\0' && isspace((unsigned char)*s)) s++;
        raw_header = s;
        s = strstr(raw_header, ": ");
    }

    free(raw_header_head);
    return h;
}

static void
free_http_header(HttpHeader *h)
{
    List *l;
    List *l1;
    HttpHeaderEntry *he;

    if (h == NULL) return;

    l = h->header_list;
    while (l && l->data) {
        he = (HttpHeaderEntry *) l->data;
        if (he) {
            free(he->key);
            free(he->value);
            free(he);
        }
        l = l->next;
    }

    l = h->header_list;
    while (l) {
        l1 = l->next;
        free(l);
        l = l1;
    }
    free(h);
}

static char *
get_header_value(char *key, HttpHeader *header)
{
    List *l = NULL;
    HttpHeaderEntry *he = NULL;

    if (!key || !header) return NULL;

    l = header->header_list;
    while (l && l->data) {
        he = (HttpHeaderEntry *) l->data;
        if (he && he->key && strcmp(he->key, key) == 0) {
            return strdup(he->value);
        }
        l = l->next;
    }
    return NULL;
}

/*
 * Read from socket until header terminator is found (\r\n\r\n or \n\n).
 * Returns a malloc'd buffer containing all bytes read (header + any extra).
 * On return:
 *   *hdr_end_offset is set to the index (in the returned buffer) where headers end (i.e. first byte of body).
 * If the function fails, returns NULL.
 *
 * Note: caller must free() the returned buffer.
 */
static char *
read_until_headers(int fd, size_t *hdr_end_offset)
{
    size_t capacity = 4096;
    size_t len = 0;
    char *buf = NULL;
    ssize_t n;
    char readbuf[1024];
    char *p;

    if (!hdr_end_offset) return NULL;
    *hdr_end_offset = 0;

    buf = (char *)malloc(capacity);
    if (!buf) return NULL;

    while (1) {
        n = read(fd, readbuf, sizeof(readbuf));
        if (n < 0) {
            /* read error */
            free(buf);
            return NULL;
        }
        if (n == 0) {
            /* connection closed, treat what we have as header (maybe invalid) */
            break;
        }

        if (len + (size_t)n + 1 > capacity) {
            size_t newcap = capacity * 2;
            if (newcap < len + (size_t)n + 1) newcap = len + (size_t)n + 1;
            buf = (char *)realloc(buf, newcap);
            if (!buf) return NULL;
            capacity = newcap;
        }

        memcpy(buf + len, readbuf, n);
        len += n;
        buf[len] = '\0';

        /* search for \r\n\r\n first, then \n\n */
        p = strstr(buf, "\r\n\r\n");
        if (p) {
            *hdr_end_offset = (size_t)( (p - buf) + 4 );
            return buf;
        }
        p = strstr(buf, "\n\n");
        if (p) {
            *hdr_end_offset = (size_t)( (p - buf) + 2 );
            return buf;
        }

        /* continue reading */
    }

    /* If we get here, there was no header terminator but connection closed.
     * Return what we have and set hdr_end_offset to len (no body).
     */
    *hdr_end_offset = len;
    return buf;
}

static char *
build_request(UrlResource *rsrc)
{
    Url *u;
    char *request;
    char *path;
    char *host;
    size_t len;

    if (!rsrc || !(u = rsrc->url))
        return NULL;

    /* Default to root if no path */
    path = (u->path && *u->path) ? u->path : "/";

    /* Host header is required in HTTP/1.1 */
    host = (u->host && *u->host) ? u->host : "localhost";

    /* Calculate needed length */
    len = strlen("GET  HTTP/1.1\r\nHost: \r\nUser-Agent: snarf\r\nConnection: close\r\n\r\n")
          + strlen(path)
          + strlen(host)
          + 1;

    request = (char *)malloc(len);
    if (!request)
        return NULL;

    /* Format the request */
    sprintf(request,
            "GET %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: snarf\r\n"
            "Connection: close\r\n"
            "\r\n",
            path,
            host);

    return request;
}

/*
 * Stream remaining data from fd into out, updating progress.
 * Returns 1 on success, 0 on failure.
 */
static int
stream_body_with_progress(UrlResource *rsrc, int fd, FILE *out, off_t already_written)
{
    Progress *p = NULL;
    char buf[BUFSIZE];
    ssize_t n;
    off_t total = already_written;
    int ok = 0;

    p = progress_new();
    if (!p) return 0;

    if (!progress_init(p, rsrc, rsrc->outfile_size)) {
        /* still proceed, but progress_init may return 0 on some builds */
    }

    if (!(rsrc->options & OPT_NORESUME) && rsrc->outfile_offset) {
        progress_update(p, rsrc->outfile_offset);
        p->offset = rsrc->outfile_offset;
    }

    while (1) {
        n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            /* read error */
            perror("read");
            ok = 0;
            break;
        }
        if (n == 0) {
            /* EOF */
            ok = 1;
            break;
        }
        if (fwrite(buf, 1, n, out) != (size_t)n) {
            perror("write");
            ok = 0;
            break;
        }
        total += n;
        progress_update(p, (long int) n);
    }

    progress_destroy(p);
    return ok;
}

/*
 * Primary HTTP transfer function (HTTP only).
 * Follows the original snarf behavior: respects proxy if set, handles redirects,
 * and uses the progress API. No SSL support here.
 */
int
http_transfer(UrlResource *rsrc)
{
    FILE *out = NULL;
    Url *u = NULL;
    Url *proxy_url = NULL;
    Url *redir_u = NULL;
    char *request = NULL;
    char *hdr_buf = NULL;
    size_t hdr_end = 0;
    HttpHeader *header = NULL;
    char *len_string = NULL;
    char *new_location = NULL;
    int sock = 0;
    int retval = 0;
    off_t leftover_written = 0;
    int redirected = 0;

    if (redirect_count > REDIRECT_MAX) {
        report(ERR, "redirection max count exceeded (looping redirect?)");
        redirect_count = 0;
        return 0;
    }

    u = rsrc->url;
    if (!u || !u->host || !*(u->host)) {
        report(ERR, "no host specified");
        return 0;
    }

    if (!rsrc->proxy) rsrc->proxy = get_proxy("HTTP_PROXY");

    if (!rsrc->outfile) {
        if (u->file) rsrc->outfile = strdup(u->file);
        else rsrc->outfile = strdup("index.html");
    }

    if (!u->path) u->path = strdup("/");
    if (!u->file) u->file = strdup("");
    if (!u->port) u->port = 80;

    rsrc->options |= default_opts;

    /* Connect (via proxy or direct) and send request */
    if (rsrc->proxy) {
        proxy_url = url_new();
        url_init(proxy_url, rsrc->proxy);
        if (!proxy_url->port) proxy_url->port = 80;
        if (!proxy_url->host) {
            report(ERR, "bad proxy `%s'", rsrc->proxy);
            retval = 0;
            goto cleanup;
        }
        if (proxy_url->username) rsrc->proxy_username = strdup(proxy_url->username);
        if (proxy_url->password) rsrc->proxy_password = strdup(proxy_url->password);

        if (proxy_url->username && !proxy_url->password) {
            char *prompt = NULL;
            prompt = strconcat("Password for proxy ", proxy_url->username, "@",
                               proxy_url->host, ": ", NULL);
            proxy_url->password = strdup(getpass(prompt));
            free(prompt);
        }

        sock = tcp_connect(proxy_url->host, proxy_url->port);
        if (!sock) {
            retval = 0;
            goto cleanup;
        }

        /* For proxy GET the request line must contain full URL */
        u->path = strdup("");
        u->file = strdup(u->full_url);

        request = build_request(rsrc);
        if (!request) {
            retval = 0;
            goto cleanup;
        }
        if (write(sock, request, strlen(request)) != (ssize_t)strlen(request)) {
            perror("write");
            retval = 0;
            goto cleanup;
        }
    } else {
        sock = tcp_connect(u->host, u->port);
        if (!sock) {
            retval = 0;
            goto cleanup;
        }

        request = build_request(rsrc);
        if (!request) {
            retval = 0;
            goto cleanup;
        }
        if (write(sock, request, strlen(request)) != (ssize_t)strlen(request)) {
            perror("write");
            retval = 0;
            goto cleanup;
        }
    }

    /* open outfile now so we can write leftover body immediately */
    out = open_outfile(rsrc);
    if (!out) {
        report(ERR, "opening %s: %s", rsrc->outfile, strerror(errno));
        retval = 0;
        goto cleanup;
    }

    /* read full header (and any leftover body bytes) */
    hdr_buf = read_until_headers(sock, &hdr_end);
    if (!hdr_buf) {
        /* If we failed to read headers, stream remaining raw data to file */
        /* Attempt to drain whatever is left */
        stream_body_with_progress(rsrc, sock, out, 0);
        retval = 0;
        goto cleanup;
    }

    /* Separate header from body */
    if (hdr_end > 0 && hdr_end <= strlen(hdr_buf)) {
        char *hdr_copy = NULL;
        size_t header_len = hdr_end;

        hdr_copy = (char *)malloc(header_len + 1);
        if (!hdr_copy) {
            retval = 0;
            goto cleanup;
        }
        memcpy(hdr_copy, hdr_buf, header_len);
        hdr_copy[header_len] = '\0';

        header = make_http_header(hdr_copy);
        free(hdr_copy);
    } else {
        header = NULL;
    }

    if (rsrc->options & OPT_VERBOSE) {
        if (hdr_end > 0) {
            fwrite(hdr_buf, 1, hdr_end, stderr);
        } else {
            /* print all we have */
            fwrite(hdr_buf, 1, strlen(hdr_buf), stderr);
        }
    }

    /* If server didn't speak HTTP (no HTTP/ in status), just write everything read and stream the rest */
    if (!hdr_buf || (hdr_end >= 4 && !(hdr_buf[0]=='H' && hdr_buf[1]=='T' && hdr_buf[2]=='T' && hdr_buf[3]=='P'))) {
        /* write all bytes we read */
        if (hdr_buf) {
            size_t have = strlen(hdr_buf);
            if (have > 0) {
                if (fwrite(hdr_buf, 1, have, out) != have) {
                    perror("write");
                    retval = 0;
                    goto cleanup;
                }
                leftover_written = (off_t)have;
            }
        }
        /* stream remainder */
        if (!stream_body_with_progress(rsrc, sock, out, leftover_written)) {
            retval = 0;
            goto cleanup;
        }
        retval = 1;
        goto cleanup;
    }

    /* Handle redirects (3xx) if present */
    new_location = get_header_value("location", header);
    if (hdr_buf && hdr_buf[9] && hdr_buf[9] == '3' && new_location) {
        redir_u = url_new();
        /* preserve username/password */
        if (u->username) redir_u->username = strdup(u->username);
        if (u->password) redir_u->password = strdup(u->password);
        url_init(redir_u, new_location);
        rsrc->url = redir_u;
        redirect_count++;
        redirected = 1;
        /* cleanup and call transfer() */
        free(new_location);
        retval = transfer(rsrc);
        goto cleanup;
    }
    if (new_location) free(new_location);

    /* handle 4xx/5xx errors */
    if (hdr_buf && hdr_buf[9] && (hdr_buf[9] == '4' || hdr_buf[9] == '5')) {
        int j;
        char *status = strdup(hdr_buf);
        for (j = 0; status[j] && status[j] != '\n'; j++);
        status[j] = '\0';
        report(ERR, "HTTP error from server: %s", status);
        free(status);
        retval = 0;
        goto cleanup;
    }

    /* Determine content length if present */
    len_string = get_header_value("content-length", header);
    if (len_string) {
        rsrc->outfile_size = (off_t)atoi(len_string);
        free(len_string);
    }

    /* If we have leftover body bytes after header, write them first */
    if (hdr_buf && hdr_end < strlen(hdr_buf)) {
        size_t leftover = strlen(hdr_buf) - hdr_end;
        if (leftover > 0) {
            if (fwrite(hdr_buf + hdr_end, 1, leftover, out) != leftover) {
                perror("write");
                retval = 0;
                goto cleanup;
            }
            leftover_written = (off_t)leftover;
        }
    } else {
        leftover_written = 0;
    }

    /* Stream the rest of the body, reporting progress (start with leftover_written) */
    if (!stream_body_with_progress(rsrc, sock, out, leftover_written)) {
        retval = 0;
        goto cleanup;
    }

    retval = 1;

cleanup:
    free_http_header(header);
    if (hdr_buf) free(hdr_buf);
    if (request) free(request);
    if (sock) close(sock);
    if (out) fclose(out);
    if (proxy_url) {
        if (proxy_url->host) free(proxy_url->host);
        free(proxy_url);
    }
    /* If we redirected, transfer() already handled the work; redirect_count was incremented. */
    return retval;
}
