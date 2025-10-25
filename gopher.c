/* -*- mode: C; c-basic-offset: 8; indent-tabs-mode: nil; tab-width: 8 -*- */

#include "config.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include "url.h"
#include "gopher.h"
#include "options.h"
#include "util.h"
#include "http.h"
#include "progress.h"

static int
gopher_setup(UrlResource *rsrc)
{
    Url *u = rsrc->url;

    rsrc->proxy = get_proxy("GOPHER_PROXY");
    if (rsrc->proxy)
        return 0;  /* will be handled by http_transfer() */

    if (!u->path) {
        u->path = strdup("");
    } else if (strlen(u->path) > 1) {
        char *tmp = strdup(u->path + 2);  /* skip leading slashes */
        free(u->path);
        u->path = tmp;
    }

    if (!u->file)
        u->file = strdup("");

    if (!u->port)
        u->port = 70;

    if (!rsrc->outfile)
        rsrc->outfile = strdup("gopherindex.txt");

    return 1;
}


int gopher_transfer(UrlResource *rsrc)
{
    Url *u = rsrc->url;
    int sock = 0;
    FILE *out = NULL;
    char *request = NULL;
    char buf[BUFSIZE];
    ssize_t n;

    /* check for proxy */
    rsrc->proxy = get_proxy("GOPHER_PROXY");
    if (rsrc->proxy)
        return http_transfer(rsrc);

    /* normalize URL parts */
    if (!u->path)
        u->path = strdup("");
    else if (strlen(u->path) > 1) {
        char *tmp = strdup(u->path + 2);  /* skip leading "/<type>" */
        free(u->path);
        u->path = tmp;
    }

    if (!u->file)
        u->file = strdup("");

    if (!u->port)
        u->port = 70;

    if (!rsrc->outfile)
        rsrc->outfile = strdup("gopherindex.txt");

    /* connect to server */
    sock = tcp_connect(u->host, u->port);
    if (!sock)
        return 0;

    /* build request line */
    request = strconcat(u->path, u->file, "\r\n", NULL);
    if (!request) {
        close(sock);
        return 0;
    }
    write(sock, request, strlen(request));
    free(request);

    /* open output file */
    out = open_outfile(rsrc);
    if (!out) {
        report(ERR, "opening %s: %s", rsrc->outfile, strerror(errno));
        close(sock);
        return 0;
    }

    /* read from socket, strip CRs */
    while ((n = read(sock, buf, BUFSIZE)) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] != '\r')
                fputc(buf[i], out);
        }
    }

    /* cleanup */
    fclose(out);
    close(sock);
    return 1;  /* success */
}
