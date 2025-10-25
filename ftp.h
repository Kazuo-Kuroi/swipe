/* ftp.h - Clean FTP interface for snarf
 *
 * Provides control and data connection handling, plus file transfer.
 * Supports passive and active FTP, binary mode, resume, and basic progress reporting.
 */

#ifndef FTP_H
#define FTP_H

#include <stdio.h>
#include "url.h"
#include "progress.h"   /* for Progress struct */

/* --- Control connection --- */

/**
 * Connect to an FTP server and perform login.
 * Returns a connected control socket on success, -1 on failure.
 * host: server hostname
 * port: server port (default 21)
 * user: username (anonymous if NULL)
 * pass: password (snarf@ by default)
 */
int ftp_connect_control(const char *host, int port, const char *user, const char *pass);

/**
 * Send an FTP command to the control socket.
 * Returns 0 on success, -1 on error.
 */
int ftp_send_command(int control_sock, const char *cmd);

/**
 * Close control connection and optionally send QUIT.
 */
void ftp_close_control(int control_sock, int send_quit);


/* --- Data connection --- */

/**
 * Connect to server in passive mode.
 * Returns a connected data socket on success, -1 on failure.
 */
int ftp_connect_passive(int control_sock);

/**
 * Set up active mode data socket. Returns listening socket, or -1 on error.
 */
int ftp_connect_active(int control_sock);

/**
 * Accept incoming connection for active mode data transfer.
 * Returns connected socket, or -1 on error.
 */
int ftp_accept_active(int listen_sock);

/**
 * Close data socket (passive or accepted active connection).
 */
void ftp_close_data(int data_sock);


/* --- File transfer --- */

/**
 * Download a file or directory listing via an open data socket.
 * Returns 1 on success, 0 on failure.
 * rsrc: UrlResource containing output path, progress options, resume offset, etc.
 * data_sock: connected data socket
 * p: optional Progress object (can be NULL)
 */
int ftp_download_file(UrlResource *rsrc, int data_sock, Progress *p);

#endif /* FTP_H */
