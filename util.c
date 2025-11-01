#include "util.h"
#include "progress.h"
#include "config.h"
#include "ftp.h"
#include "gopher.h"
#include "gemini.h"
#include "http.h"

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

#if (defined(HAVE_SYS_IOCTL_H) && defined(GUESS_WINSIZE))
/* Needed for SunOS */
#ifndef BSD_COMP
#define BSD_COMP
#endif
#include <sys/ioctl.h>
#endif

#include <ctype.h>
#include <errno.h>
#include <time.h>
#include "url.h"
#include "options.h"


#if defined(__sgi) /* add other OSes lacking here */
char *
strndup(const char *str, size_t maxlen)
{
        char *copy;
        size_t len;

        len = strnlen(str, maxlen);
        copy = malloc(len + 1);
        if (copy != NULL) {
                (void)memcpy(copy, str, len);
                copy[len] = '\0';
        }

        return copy;
}
#endif

void
repchar(FILE *fp, char ch, int count)
{
    if (!fp || count <= 0)
        return;

    while (count-- > 0) {
        if (fputc(ch, fp) == EOF)
            break;  /* stop on write error */
    }
}
 
char *
string_lowercase(char *string)
{
    char *start = string;

    if (!string)
        return NULL;

    while (*string) {
        *string = (char)tolower((unsigned char)*string);
        string++;
    }

    return start;
}

off_t
get_file_size(const char *file)
{
    struct stat file_info;

    if (!file || !*file)
        return -1;

    /* Treat "-" as stdin sentinel */
    if (strcmp(file, "-") == 0)
        return -1;

    if (stat(file, &file_info) == -1)
        return -1;

    return file_info.st_size;
}

char *
strconcat(const char *first, ...)
{
    va_list args;
    const char *s;
    size_t total_len;
    char *result;
    char *p;

    /* Check for NULL input */
    if (first == NULL)
        return NULL;

    /* --- First pass: calculate total length --- */
    total_len = strlen(first);
    va_start(args, first);
    s = va_arg(args, const char *);
    while (s != NULL) {
        total_len += strlen(s);
        s = va_arg(args, const char *);
    }
    va_end(args);

    /* --- Allocate memory for concatenated string --- */
    result = (char *)malloc(total_len + 1);
    if (result == NULL)
        return NULL;

    /* --- Second pass: copy strings efficiently --- */
    p = result;
    strcpy(p, first);
    p += strlen(first);

    va_start(args, first);
    s = va_arg(args, const char *);
    while (s != NULL) {
        size_t len = strlen(s);
        memcpy(p, s, len);
        p += len;
        s = va_arg(args, const char *);
    }
    va_end(args);

    *p = '\0';
    return result;
}

void
report(enum report_levels lev, const char *format, ...)
{
    switch (lev) {
    case DEBUG:
        fprintf(stderr, "debug: ");
        break;
    case WARN:
        fprintf(stderr, "warning: ");
        break;
    case ERR:
        fprintf(stderr, "error: ");
        break;
    default:
        break;
    }

    if (format) {
        va_list args;
        va_start(args, format);
        vfprintf(stderr, format, args);
        va_end(args);
    }

    if (lev == ERR && errno)
        fprintf(stderr, ": %d\n", errno), perror("system");
    else
        fprintf(stderr, "\n");
}

int
transfer(UrlResource *rsrc)
{
    int i = 0;  /* default to failure */

    if (!rsrc || !rsrc->url) {
        report(ERR, "null resource passed to transfer()");
        return 0;
    }

    switch (rsrc->url->service_type) {
    case SERVICE_HTTP:
    case SERVICE_HTTPS:
        i = http_transfer(rsrc);
        break;
    case SERVICE_FTP:
        i = ftp_transfer(rsrc);
        break;
    case SERVICE_GEMINI:
        i = gemini_transfer(rsrc);
        break;
    case SERVICE_GOPHER:
        i = gopher_transfer(rsrc);
        break;
    default:
        report(ERR, "bad url: %s", rsrc->url->full_url);
        i = 0;
        break;
    }

    return i;
}

