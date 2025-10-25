
#include <mbedtls/ssl.h>
#include <sys/types.h>
#include <stdio.h>
#include "url.h"
#include "config.h"

#ifndef UTIL_H
#define UTIL_H

enum report_levels { DEBUG, WARN, ERR };

char *string_lowercase(char *);
int dump_data(UrlResource *rsrc, int sock, FILE *out);
int dump_data_ssl(UrlResource *rsrc, mbedtls_ssl_context *ssl, FILE *out);
char *strconcat(const char *, ...);
void report(enum report_levels, char *, ...);
off_t get_file_size(const char *);
void repchar(FILE *fp, char ch, int count);
int transfer(UrlResource *rsrc);
int guess_winsize();

#if defined(__sgi)
char * strndup(const char *str, size_t maxlen);
#endif
extern int debug_enabled;

#define open_outfile(x)  (((x)->outfile[0] == '-') ? stdout : real_open_outfile(x))
#define real_open_outfile(x)  (((x)->options & OPT_RESUME && !((x)->options & OPT_NORESUME)) ? (fopen((x)->outfile, "a")) : (fopen((x)->outfile, "w")))

#define BUFSIZE (5*2048)



#endif
