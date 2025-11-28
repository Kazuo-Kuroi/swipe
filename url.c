#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "url.h"
#include "util.h"

int is_probably_an_url(const char *string)
{
    return strstr(string, "://") != NULL;
}

Url *url_new(void)
{
    Url *u = calloc(1, sizeof(Url));
    return u;
}

void url_destroy(Url *u)
{
    if (!u) return;

    free(u->full_url);
    free(u->username);
    free(u->password);
    free(u->host);
    free(u->path);
    free(u->file);

    memset(u, 0, sizeof(*u));  // reset for reuse
}


UrlResource *url_resource_new(void)
{
    return calloc(1, sizeof(UrlResource));
}

void url_resource_destroy(UrlResource *r)
{
    if (!r) return;
    url_destroy(r->url);
    free(r->outfile);
    free(r->proxy);
    free(r->proxy_username);
    free(r->proxy_password);
    free(r);
}

/* --- URL parsing --- */

static const char *detect_service(const char *url, Url *u)
{
    if (strncasecmp(url, "http://", 7) == 0) {
        u->service_type = SERVICE_HTTP;
        return url + 7;
    } 
    if (strncasecmp(url, "https://", 8) == 0) {
        u->service_type = SERVICE_HTTPS;
        return url + 8;
    }
    if (strncasecmp(url, "ftp://", 6) == 0) {
        u->service_type = SERVICE_FTP;
        return url + 6;
    }
    
    if (strncasecmp(url, "gemini://", 9) == 0) {
        u->service_type = SERVICE_GEMINI;
        return url + 9;
    }
    
    if (strncasecmp(url, "gopher://", 9) == 0) {
        u->service_type = SERVICE_GOPHER;
        return url + 9;
    }

    /* defaults */
    if (strncasecmp(url, "www", 3) == 0) {
        u->service_type = SERVICE_HTTP;
        u->full_url = strconcat("http://", u->full_url, NULL);
    } else if (strncasecmp(url, "ftp", 3) == 0) {
        u->service_type = SERVICE_FTP;
        u->full_url = strconcat("ftp://", u->full_url, NULL);
    } else {
        u->service_type = SERVICE_HTTP;
        u->full_url = strconcat("http://", u->full_url, NULL);
    }

    return url;
}

static const char *extract_userinfo(const char *s, Url *u)
{
    const char *at = strchr(s, '@');
    if (!at)
        return s;

    const char *colon = strchr(s, ':');
    if (colon && colon < at) {
        u->username = strndup(s, colon - s);
        u->password = strndup(colon + 1, at - colon - 1);
    } else {
        u->username = strndup(s, at - s);
    }

    return at + 1;
}

static const char *extract_hostport(const char *s, Url *u)
{
    const char *p = s;
    while (*p && *p != '/' && *p != ':')
        p++;

    u->host = strndup(s, p - s);

    if (*p == ':') {
        const char *portstart = ++p;
        while (isdigit((unsigned char)*p))
            p++;
        if (portstart != p) {
            char *tmp = strndup(portstart, p - portstart);
            if (tmp) {
                u->port = atoi(tmp);
                free(tmp);
            }
        }
    }

    return p;
}

static const char *extract_pathfile(const char *s, Url *u)
{
    if (!*s)
        return s;

    const char *slash = strrchr(s, '/');

    /* Set full path first */
    u->path = strdup(s);

    if (slash) {
        /* Extract file name */
        u->file = strdup(slash + 1);
    } else {
        /* Whole thing is a file name */
        u->file = strdup(s);
    }

    return s;
}

Url *url_init(Url *u, const char *string)
{
    if (!u || !string)
        return NULL;

    /* Clean up any previous contents first */
    memset(u, 0, sizeof(*u));

    u->full_url = strdup(string);
    if (!u->full_url)
        return NULL;

    const char *sp = detect_service(string, u);
    if (!sp)
        return NULL;

    sp = extract_userinfo(sp, u);
    sp = extract_hostport(sp, u);
    sp = extract_pathfile(sp, u);

    if (!u->host || !*u->host)
        return NULL;

    return u;
}

