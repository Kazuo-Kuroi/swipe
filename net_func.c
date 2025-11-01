#include "config.h"

#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <netdb.h>
#include <unistd.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>

#include "net_func.h"
#include "util.h"

char *
get_proxy(const char *firstchoice)
{
    if (!firstchoice)
        return NULL;

    char *proxy = getenv(firstchoice);
    if (proxy)
        return proxy;

    /* Try lowercase version */
    char *help = strdup(firstchoice);
    if (help) {
        string_lowercase(help);
        proxy = getenv(help);
        free(help);
        if (proxy)
            return proxy;
    }

    /* Fallbacks */
    if ((proxy = getenv("SWIPE_PROXY")))
        return proxy;

    if ((proxy = getenv("PROXY")))
        return proxy;

    return NULL;
}

int
tcp_connect(char *remote_host, int port)
{
    struct hostent *host;
    struct sockaddr_in sa;
    int sock_fd;

    if (!remote_host || port <= 0)
        return 0;

    host = gethostbyname(remote_host);
    if (!host) {
        herror(remote_host);
        return 0;
    }

    memset(&sa, 0, sizeof(sa));                 /* ensure clean struct */
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    memcpy(&sa.sin_addr, host->h_addr, host->h_length);

    if ((sock_fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("socket");
        return 0;
    }

    if (connect(sock_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror(remote_host);
        close(sock_fd);                         /* cleanup on fail */
        return 0;
    }

    return sock_fd;
}

