#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

#include "options.h"
#include "progress.h"
#include "util.h"
#include "io.h"

int
dump_data(UrlResource *rsrc, int sock, FILE *out)
{
        int out_fd              = fileno(out);
        Progress *p             = NULL;
        int bytes_read          = 0;
        ssize_t written         = 0;
        char buf[BUFSIZE];

        /* if we already have all of it */
        if( !(rsrc->options & OPT_NORESUME) ) {
                if( rsrc->outfile_size &&
                    (rsrc->outfile_offset >= rsrc->outfile_size) ) {
                        report(WARN, "you already have all of `%s', skipping",
                             rsrc->outfile);
                        close(sock);
                        return 0;
                }
        }

        p = progress_new();
        progress_init(p, rsrc, rsrc->outfile_size);
        if (!(rsrc->options & OPT_NORESUME)) {
                progress_update(p, rsrc->outfile_offset);
                p->offset = rsrc->outfile_offset;
        }


        while( (bytes_read = read(sock, buf, BUFSIZE)) ) {
                progress_update(p, bytes_read);
                written = write(out_fd, buf, bytes_read);
                if( written == -1 ) {
                        perror("write");
                        close(sock);
                        return 0;
                }
        }

        close(sock);
        progress_destroy(p);
        return 1;
}

int
dump_data_ssl(UrlResource *rsrc, mbedtls_ssl_context *ssl, FILE *out)
{
    char buf[BUFSIZE];
    int len;
    int header_done = 0;
    Progress *p = NULL;
    size_t total_written = 0;

    p = progress_new();
    progress_init(p, rsrc, rsrc->outfile_size);

    while (1) {
        len = mbedtls_ssl_read(ssl, (unsigned char *)buf, sizeof(buf));
        if (len <= 0)
            break;

        if (!header_done) {
            /* Find end of HTTP headers (\r\n\r\n or \n\n) */
            char *body = NULL;
            int body_len = len;

            body = strstr(buf, "\r\n\r\n");
            if (body) {
                body += 4; /* skip past header */
                body_len = len - (body - buf);
                header_done = 1;
            } else {
                body = strstr(buf, "\n\n");
                if (body) {
                    body += 2;
                    body_len = len - (body - buf);
                    header_done = 1;
                } else {
                    /* headers not done yet, skip this chunk */
                    continue;
                }
            }

            fwrite(body, 1, body_len, out);
            total_written += body_len;
            progress_update(p, total_written);
        } else {
            fwrite(buf, 1, len, out);
            total_written += len;
            progress_update(p, total_written);
        }
    }

    progress_destroy(p);
    return (total_written > 0);
}
