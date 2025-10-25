#include <config.h>

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

#ifdef HAVE_STDARG_H
# include <stdarg.h>
#endif

#include <netdb.h>

#ifdef USE_SOCKS5
#define SOCKS
#include <socks.h>
#endif

#include <errno.h>
#include "http.h"
#include "util.h"
#include "url.h"
#include "ftp.h"
#include "options.h"

int
ftp_transfer(UrlResource *rsrc)
{
    int ctrl_sock = -1;
    int data_sock = -1;
    Progress *p = NULL;
    int use_passive = 1;   /* default: passive mode */
    int ret = -1;
    char cmd[512];
    int resp;

    /* --- 1. Connect and authenticate --- */
    ctrl_sock = ftp_connect_control(
        rsrc->url->host,
        rsrc->url->port,
        rsrc->url->username,
        rsrc->url->password
    );

    if (ctrl_sock < 0) {
        fprintf(stderr, "FTP: Failed to connect to %s\n", rsrc->url->host);
        goto cleanup;
    }

    /* --- 2. Binary transfer mode --- */
    resp = ftp_send_command(ctrl_sock, "TYPE I\r\n");
    if (resp / 100 != 2) {
        fprintf(stderr, "FTP: Failed to set binary mode.\n");
        goto cleanup;
    }

    /* --- 3. Setup data connection --- */
    data_sock = ftp_connect_passive(ctrl_sock);
    if (data_sock < 0) {
        fprintf(stderr, "FTP: Passive mode failed, trying active...\n");
        use_passive = 0;
        data_sock = ftp_connect_active(ctrl_sock);
        if (data_sock < 0) {
            fprintf(stderr, "FTP: Could not establish data connection.\n");
            goto cleanup;
        }
    }

    /* --- 4. Issue RETR command --- */
    snprintf(cmd, sizeof(cmd), "RETR %s\r\n", rsrc->url->path);
    resp = ftp_send_command(ctrl_sock, cmd);
    if (resp / 100 != 1) {   /* 150 = "File status okay; opening data connection" */
        fprintf(stderr, "FTP: RETR command failed (response %d)\n", resp);
        goto cleanup;
    }

    /* --- 5. For active mode, accept the connection --- */
    if (!use_passive) {
        int new_sock = ftp_accept_active(data_sock);
        if (new_sock < 0)
            goto cleanup;
        data_sock = new_sock;
    }

    /* --- 6. Transfer file --- */
    p = progress_new();
    progress_init(p, rsrc, 0);

    if (ftp_download_file(rsrc, data_sock, p) < 0) {
        fprintf(stderr, "FTP: Error during file transfer.\n");
        goto cleanup;
    }

    progress_destroy(p);
    p = NULL;

    /* --- 7. Close control connection cleanly --- */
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

int ftp_connect_control(const char *host, int port, 
    const char *user, const char *pass) {

    int sock;
    struct sockaddr_in sa;
    struct hostent *he;
    char *line;
    char user_buf[256];
    char pass_buf[256];
    char greet_buf[64];
    int resp;
    int greet = 0;
  
    /* Are we doing anonymous? */
    
    if (port == 0)
        port = 21;
    
    if (user == NULL)
        user = "anonymous";
    
    if (pass == NULL)
        pass = "snarf@i";
    
    /* Resolve the hostname */

	memset(&sa, 0, sizeof(sa));
	he = gethostbyname(host);
	if (he == NULL) {
    	fprintf(stderr, "Error resolving domain name %s\n", host);
    	return -1;
	}
	memcpy(&sa.sin_addr, he->h_addr_list[0], he->h_length);

	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);

	sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock < 0) {
    	perror("socket");
    	return -1;
	}

	if (connect(sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
    	perror("connect");
    	return -1;
	}

/* Inline read: wait for 220 greeting */
greet = recv(sock, greet_buf, sizeof(greet_buf) - 1, 0);
if (greet <= 0) {
    perror("recv");
    close(sock);
    return -1;
}
greet_buf[greet] = '\0';

if (strncmp(greet_buf, "220", 3) != 0) {
    fprintf(stderr, "Unexpected FTP greeting: %s\n", greet_buf);
    close(sock);
    return -1;
}

snprintf(user_buf, sizeof(user_buf), "USER %s\r\n", user);
snprintf(pass_buf, sizeof(pass_buf), "PASS %s\r\n", pass);

resp = ftp_send_command(sock, user_buf);
if (resp == 230) {
    return sock;
} else if (resp == 331) {
    resp = ftp_send_command(sock, pass_buf);
    if (resp == 230) {
        return sock;
    } else {
        fprintf(stderr, "FTP login failed: wrong password\n");
        close(sock);
        return -1;
    }
} else {
    fprintf(stderr, "FTP login failed: unexpected response %d\n", resp);
    close(sock);
    return -1;
}

}

    
int ftp_connect_passive(int control_sock) {
    int data_sock;
    struct sockaddr_in sa;
    char *line;
    char *start, *end;
    size_t len;
    char ip_buf[64];
    int ip1, ip2, ip3, ip4, p1, p2;
    char ip_str[32];
    unsigned short port;

    line = ftp_send_command(control_sock, "PASV\r\n");
    if (!line) {
        fprintf(stderr, "Error: No response from server.\n");
        return -1;
    }

    if (strncmp(line, "227", 3) != 0) {
        fprintf(stderr, "Passive connection failed: Try -a for active connection.\n");
        return -1;
    }

    start = strchr(line, '(');
    end = strrchr(line, ')');

    if (start == NULL || end == NULL || end <= start) {
        fprintf(stderr, "Error: Malformed PASV response from FTP server.\n");
        return -1;
    }

    len = end - start - 1;
    if (len >= sizeof(ip_buf))
        len = sizeof(ip_buf) - 1;

    memcpy(ip_buf, start + 1, len);
    ip_buf[len] = '\0';

    // Parse the comma-separated IP and port parts
    if (sscanf(ip_buf, "%d,%d,%d,%d,%d,%d",
               &ip1, &ip2, &ip3, &ip4, &p1, &p2) != 6) {
        fprintf(stderr, "Error: Could not parse PASV response numbers.\n");
        return -1;
    }

    snprintf(ip_str, sizeof(ip_str), "%d.%d.%d.%d", ip1, ip2, ip3, ip4);
    port = (p1 << 8) | p2;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, ip_str, &sa.sin_addr) <= 0) {
        fprintf(stderr, "Error: Invalid IP address parsed from PASV response.\n");
        return -1;
    }

    printf("Connecting to %s:%u ...\n", ip_str, port);
    
    data_sock = socket(AF_INET, SOCK_STREAM, 0);

    if (data_sock < 0) {
        perror("socket");
        return -1;
    }

    if (connect(data_sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("connect");
        return -1;
    }
     
    return data_sock;
}


int ftp_connect_active(int control_sock) {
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
    sa.sin_port = 0;  /* 0 = pick an available port */

    if (bind(data_sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("bind");
        close(data_sock);
        return -1;
    }

    /* Get the port and IP assigned */
    if (getsockname(data_sock, (struct sockaddr *)&sa, &len) < 0) {
        perror("getsockname");
        close(data_sock);
        return -1;
    }

    port = ntohs(sa.sin_port);
    p1 = port / 256;
    p2 = port % 256;
    ip = (unsigned char *)&sa.sin_addr.s_addr;

    /* Build and send PORT command */
    snprintf(cmd, sizeof(cmd),
             "PORT %d,%d,%d,%d,%d,%d\r\n",
             ip[0], ip[1], ip[2], ip[3], p1, p2);

    resp = ftp_send_command(control_sock, cmd);
    if (resp != 200) {
        fprintf(stderr, "FTP PORT failed: %d\n", resp);
        close(data_sock);
        return -1;
    }

    /* Prepare to accept incoming data connection */
    if (listen(data_sock, 1) < 0) {
        perror("listen");
        close(data_sock);
        return -1;
    }

    return data_sock;
}

int ftp_send_command(int sock, const char *cmd) {
    char buf[1024];
    ssize_t n;
    int code = 0;
    int first_code = 0;
    int done = 0;

    /* Send command */
    if (send(sock, cmd, strlen(cmd), 0) < 0) {
        perror("send");
        return -1;
    }

    /* Read response loop */
    while (!done) {
        n = recv(sock, buf, sizeof(buf) - 1, 0);
        if (n <= 0) {
            perror("recv");
            return -1;
        }
        buf[n] = '\0';

        /* Parse code (first 3 chars are digits) */
        if (isdigit(buf[0]) && isdigit(buf[1]) && isdigit(buf[2])) {
            code = atoi(buf);

            /* Check if this is the final line */
            if (buf[3] == ' ') {
                done = 1;
            } else if (first_code == 0) {
                first_code = code;
            } else if (code == first_code && buf[3] == ' ') {
                done = 1;
            }
        }
    }

    return code;
}

int ftp_accept_active(int listen_sock) {
    int client_sock;
    struct sockaddr_in sa;
    socklen_t len = sizeof(sa);

    for (;;) {
        client_sock = accept(listen_sock, (struct sockaddr *)&sa, &len);

        if (client_sock < 0) {
            if (errno == EINTR) {
                // interrupted by signal, retry
                continue;
            } else {
                perror("accept");
                return -1;
            }
        }
        break;
    }

    close(listen_sock);
    return client_sock;
}

void ftp_close_control(int control_sock, int send_quit) {
    
    if (send_quit == 1) {
        ftp_send_command(control_sock,"QUIT");
        close(control_sock);
    } else {
        close(control_sock);
    }
}

void ftp_close_data(int data_sock) {
     close(data_sock);
}

int ftp_download_file(UrlResource *rsrc, int data_sock, Progress *p)
{
    FILE *fp = NULL;
    char buf[8192];
    ssize_t n;
    long total = 0;
    int ret = 0;

    if (p) {
        p->current = p->offset;
        p->start_time = double_time();
    }

    while ((n = recv(data_sock, buf, sizeof(buf), 0)) > 0) {
        size_t written = fwrite(buf, 1, n, fp);
        if (written < (size_t)n) {
            perror("fwrite");
            ret = -1;
            break;
        }
        total += written;
        if (p)
            progress_update(p, total);
    }

    if (n < 0) {
        perror("recv");
        ret = -1;
    }

    fclose(fp);
    close(data_sock);

    if (p)
        progress_destroy(p);

    return ret;
}

