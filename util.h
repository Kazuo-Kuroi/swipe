
#include <mbedtls/ssl.h>
#include <sys/types.h>
#include <stdio.h>
#include "url.h"
#include "config.h"

#ifndef UTIL_H
#define UTIL_H

enum report_levels { DEBUG, WARN, ERR };

char *string_lowercase(char *);
int
dump_data(UrlResource *rsrc, int sock, FILE *out,
          int use_ssl,
          mbedtls_ssl_context *ssl);
char *strconcat(const char *, ...);
char *base64(char *, int);
void report(enum report_levels, char *, ...);
off_t get_file_size(const char *);
void repchar(FILE *fp, char ch, int count);
int transfer(UrlResource *rsrc);

#ifndef HAVE_STRDUP
char *strdup(const char *s);
#endif

extern int debug_enabled;

#define open_outfile(x)  (((x)->outfile[0] == '-') ? stdout : real_open_outfile(x))
#define real_open_outfile(x)  (((x)->options & OPT_RESUME && !((x)->options & OPT_NORESUME)) ? (fopen((x)->outfile, "a")) : (fopen((x)->outfile, "w")))

#define safe_free(x)		if(x) free(x)
#define safe_strdup(x)		( (x) ? strdup(x) : NULL )
#define BUFSIZE (5*2048)



#endif
