/* FTP client implementation for file transfer */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <errno.h>

#ifdef HAVE_STDARG_H
# include <stdarg.h>
#endif

#include <sys/types.h>
#include <sys/socket.h>

#include "http.h"
#include "util.h"
#include "url.h"
#include "ftp.h"
#include "options.h"

#include "config.h"

#define FTP_BUF_SIZE 1024

/* Perform FTP transfer for the given resource */
int ftp_transfer(UrlResource *rsrc)
{
    int ctrl_sock = -1;
    int data_sock = -1;
    Progress *p = NULL;
    int use_passive = 1;   /* default: passive mode */
    int ret = -1;
    char cmd[512];
    int resp;
    char full_path[1024];

    /* 1. Connect and authenticate */
    ctrl_sock = ftp_connect_control(
        rsrc->url->host,
        rsrc->url->port,
        rsrc->url->username,
        rsrc->url->password
    );

    if (ctrl_sock < 0) {
        goto cleanup;
    }

    /* 2. Binary transfer mode */
    resp = ftp_send_command(ctrl_sock, "TYPE I\r\n");
    if (resp / 100 != 2) {
        goto cleanup;
    }

    /* 3. Setup data connection */
    data_sock = ftp_connect_passive(ctrl_sock);
    if (data_sock < 0) {
        use_passive = 0;
        data_sock = ftp_connect_active(ctrl_sock);
        if (data_sock < 0) {
            goto cleanup;
        }
    }

    /* 4. Issue RETR command */
    if (rsrc->url->file && *rsrc->url->file) {
        snprintf(full_path, sizeof(full_path), "%s%s",
                 rsrc->url->path, rsrc->url->file);
    } else {
        strncpy(full_path, rsrc->url->path, sizeof(full_path));
        full_path[sizeof(full_path)-1] = '\0';
    }

    snprintf(cmd, sizeof(cmd), "RETR %s\r\n", full_path);

    resp = ftp_send_command(ctrl_sock, cmd);
    if (resp / 100 != 1) {
        goto cleanup;
    }

    /* 5. For active mode, accept the connection */
    if (!use_passive) {
        int new_sock = ftp_accept_active(data_sock);
        if (new_sock < 0)
            goto cleanup;
        data_sock = new_sock;
    }

    /* 6. Transfer file */
    p = progress_new();
    progress_init(p, rsrc, 0);

    if (ftp_download_file(rsrc, data_sock, p) < 0) {
        goto cleanup;
    }

    progress_destroy(p);
    p = NULL;

    /* 7. Close control connection cleanly */
    ftp_close_control(ctrl_sock, 1);
    ctrl_sock = -1;
    ret = 0;

cleanup:
    if (data_sock >= 0)
        close(data_sock);
    if (ctrl_sock >= 0)
        ftp_close_control(ctrl_sock, 1);
    if (p)
        progress_destroy(p);

    return ret;
}

/* Connect to server in passive mode and return data socket */
int ftp_connect_passive(int control_sock)
{
    int data_sock;
    struct sockaddr_in sa;
    char buf[512];
    ssize_t n;
    char *start, *end;
    size_t len;
    char ip_buf[64];
    int ip1, ip2, ip3, ip4, p1, p2;
    char ip_str[32];
    unsigned short port;

    /* Send PASV command */
    if (send(control_sock, "PASV\r\n", 6, 0) < 0) {
        perror("send PASV");
        return -1;
    }

    /* Read response */
    n = recv(control_sock, buf, sizeof(buf) - 1, 0);
    if (n <= 0) {
        perror("recv PASV");
        return -1;
    }
    buf[n] = '\0';

    if (strncmp(buf, "227", 3) != 0) {
        return -1;
    }

    /* Extract IP and port from response */
    start = strchr(buf, '(');
    end   = strrchr(buf, ')');
    if (!start || !end || end <= start) {
        return -1;
    }

    len = end - start - 1;
    if (len >= sizeof(ip_buf))
        len = sizeof(ip_buf) - 1;

    memcpy(ip_buf, start + 1, len);
    ip_buf[len] = '\0';

    if (sscanf(ip_buf, "%d,%d,%d,%d,%d,%d",
               &ip1,&ip2,&ip3,&ip4,&p1,&p2) != 6) {
        return -1;
    }

    snprintf(ip_str, sizeof(ip_str), "%d.%d.%d.%d", ip1, ip2, ip3, ip4);
    port = (p1 << 8) | p2;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, ip_str, &sa.sin_addr) <= 0) {
        return -1;
    }

    data_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (data_sock < 0) {
        perror("socket");
        return -1;
    }

    if (connect(data_sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("connect data socket");
        close(data_sock);
        return -1;
    }

    return data_sock;
}

/* Connect to server in active mode and return listening socket */
int ftp_connect_active(int control_sock)
{
    int data_sock;
    struct sockaddr_in sa;
    socklen_t len = sizeof(sa);
    int port, p1, p2, resp;
    unsigned char *ip;
    char cmd[128];

    data_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (data_sock < 0) {
        perror("socket");
        return -1;
    }

    /* Bind to any local address, random port */
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = 0;

    if (bind(data_sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("bind");
        close(data_sock);
        return -1;
    }

    /* Get the assigned port and IP */
    if (getsockname(data_sock, (struct sockaddr *)&sa, &len) < 0) {
        perror("getsockname");
        close(data_sock);
        return -1;
    }

    port = ntohs(sa.sin_port);
    p1 = port / 256;
    p2 = port % 256;
    ip = (unsigned char *)&sa.sin_addr.s_addr;

    /* Send PORT command */
    snprintf(cmd, sizeof(cmd),
             "PORT %d,%d,%d,%d,%d,%d\r\n",
             ip[0], ip[1], ip[2], ip[3], p1, p2);

    resp = ftp_send_command(control_sock, cmd);
    if (resp != 200) {
        close(data_sock);
        return -1;
    }

    if (listen(data_sock, 1) < 0) {
        perror("listen");
        close(data_sock);
        return -1;
    }

    return data_sock;
}

/* Send a command to the FTP control socket and return response code */
int ftp_send_command(int sock, const char *cmd)
{
    char buf[1024];
    ssize_t n;
    int code = 0, first_code = 0;
    int done = 0;

    if (send(sock, cmd, strlen(cmd), 0) < 0) {
        perror("send");
        return -1;
    }

    while (!done) {
        n = recv(sock, buf, sizeof(buf) - 1, 0);
        if (n <= 0) {
            perror("recv");
            return -1;
        }
        buf[n] = '\0';

        char *line = buf;
        while (line) {
            char *next = strchr(line, '\n');
            if (next) *next++ = '\0';

            if (isdigit(line[0]) && isdigit(line[1]) && isdigit(line[2])) {
                code = atoi(line);
                if (first_code == 0) first_code = code;

                if (line[3] == ' ')
                    done = 1;
            }

            line = next;
        }
    }

    return code;
}

/* Connect and login to FTP control socket */
int ftp_connect_control(const char *host, int port,
                        const char *user, const char *pass)
{
    int sock;
    struct sockaddr_in sa;
    struct hostent *he;

    if (!host) return -1;
    if (!user) user = "anonymous";
    if (!pass) pass = "swipe@i";
    if (port == 0) port = 21;

    he = gethostbyname(host);
    if (!he) return -1;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    memcpy(&sa.sin_addr, he->h_addr_list[0], he->h_length);

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    /* Set a 10s receive timeout */
    {
        struct timeval tv = {10, 0};
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    if (connect(sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(sock);
        return -1;
    }

    /* Read 220 greeting */
    {
        char greet[256];
        ssize_t n = recv(sock, greet, sizeof(greet)-1, 0);
        if (n <= 0) {
            close(sock);
            return -1;
        }
        greet[n] = '\0';
        if (strncmp(greet, "220", 3) != 0) {
            close(sock);
            return -1;
        }
    }

    /* Send USER */
    {
        char user_cmd[256];
        snprintf(user_cmd, sizeof(user_cmd), "USER %s\r\n", user);
        int code = ftp_send_command(sock, user_cmd);
        if (code == 230) {
            return sock;
        } else if (code == 331) {
            char pass_cmd[256];
            snprintf(pass_cmd, sizeof(pass_cmd), "PASS %s\r\n", pass);
            code = ftp_send_command(sock, pass_cmd);
            if (code == 230) {
                return sock;
            } else {
                close(sock);
                return -1;
            }
        } else {
            close(sock);
            return -1;
        }
    }
}

/* Accept incoming connection in active mode */
int ftp_accept_active(int listen_sock)
{
    int client_sock;
    struct sockaddr_in sa;
    socklen_t len = sizeof(sa);

    for (;;) {
        client_sock = accept(listen_sock, (struct sockaddr *)&sa, &len);
        if (client_sock < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        break;
    }

    close(listen_sock);
    return client_sock;
}

/* Close FTP control socket */
void ftp_close_control(int control_sock, int send_quit)
{
    if (send_quit)
        ftp_send_command(control_sock, "QUIT");
    close(control_sock);
}

/* Close FTP data socket */
void ftp_close_data(int data_sock)
{
    close(data_sock);
}

/* Download file from data socket to local file */
int ftp_download_file(UrlResource *rsrc, int data_sock, Progress *p)
{
    FILE *fp;
    char buf[8192];
    ssize_t n;
    long total = 0;
    int ret = 0;

    if (!rsrc || !rsrc->url || !rsrc->url->file)
        return -1;

    fp = fopen(rsrc->url->file, "wb");
    if (!fp) {
        close(data_sock);
        return -1;
    }

    if (p) {
        p->current = p->offset;
        p->start_time = double_time();
    }

    while ((n = recv(data_sock, buf, sizeof(buf), 0)) > 0) {
        size_t written = fwrite(buf, 1, (size_t)n, fp);
        if (written < (size_t)n) {
            ret = -1;
            break;
        }
        total += written;
        if (p)
            progress_update(p, total);
    }

    if (n < 0)
        ret = -1;

    fclose(fp);
    close(data_sock);

    return ret;
}
