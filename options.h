#ifndef OPTIONS_H
#define OPTIONS_H

#define OPT_RESUME      (1 << 0)
#define OPT_VERBOSE     (1 << 1)
#define OPT_QUIET       (1 << 2)
#define OPT_ACTIVE      (1 << 3)
#define OPT_NORESUME    (1 << 4)
#define OPT_PROGRESS    (1 << 5)

/* 
 * Functions
 */
unsigned char set_options(unsigned char opts, const char *optstring);

extern int default_opts;

#endif /* OPTIONS_H */

