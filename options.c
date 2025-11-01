#include "config.h"

#include "options.h"
#include "util.h"

int default_opts;

unsigned char
set_options(unsigned char opts, const char *optstring)
{
    int i;

    /* Default: no resume unless explicitly requested */
    opts |= OPT_NORESUME;

    for (i = 0; optstring && optstring[i]; i++) {
        switch (optstring[i]) {
        case '-':
            break;

        case 'r':  /* enable resume for this invocation */
            opts &= ~OPT_NORESUME;
            opts |= OPT_RESUME;
            break;

        case 'R':  /* enable resume globally */
            default_opts &= ~OPT_NORESUME;
            default_opts |= OPT_RESUME;
            break;

        case 'v':
            opts |= OPT_VERBOSE;
            break;
        case 'V':
            default_opts |= OPT_VERBOSE;
            break;

        case 'a':
            opts |= OPT_ACTIVE;
            break;
        case 'A':
            default_opts |= OPT_ACTIVE;
            break;

        case 'q':
            opts |= OPT_QUIET;
            break;
        case 'Q':
            default_opts |= OPT_QUIET;
            break;

        case 'p':
            opts |= OPT_PROGRESS;
            break;
        case 'P':
            default_opts |= OPT_PROGRESS;
            break;

        default:
            fprintf(stderr, "unknown option `%c', ignoring\n", optstring[i]);
            break;
        }
    }

    return opts;
}

