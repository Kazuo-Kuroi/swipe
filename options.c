#include "config.h"

#include "options.h"
#include "util.h"

int default_opts;

unsigned char
set_options(unsigned char opts, char *optstring)
{
        int i;

        for(i = 0; optstring[i]; i++) {
                switch (optstring[i]) {
                case '-':
                        break;

                case 'r':
                        opts |= OPT_RESUME;
                        break;
                case 'R':
                        default_opts |= OPT_RESUME;
                        break;
                case 'n':
                        opts |= OPT_NORESUME;
                        break;
                case 'N':
                        opts |= OPT_NORESUME;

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
                }
        }

        return opts;
}
