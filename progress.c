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

#include "options.h"
#include "progress.h"
#include "url.h"
#include "config.h"
#include "util.h"

char output_buf[BUFSIZ];

#define PROGRESS_MARGIN_LEFT   30
#define PROGRESS_MARGIN_RIGHT  9
#define PROGRESS_PADDING       16

double double_time(void) {
#ifdef HAVE_GETTIMEOFDAY
	struct timeval tv;
	gettimeofday(&tv, NULL);
    return tv.tv_sec + (tv.tv_usec / 1000000.00);
#else
    return time();
#endif
}

Progress *
progress_new(void)
{
        Progress *new_progress;

        new_progress = malloc(sizeof(Progress));

        new_progress->tty	= 0;
        new_progress->length 	= 0;
        new_progress->current 	= 0;
        new_progress->offset	= 0;
        new_progress->overflow	= 0;
        new_progress->max_hashes= 0;
        new_progress->cur_hashes= 0;

        new_progress->start_time = double_time();

        return new_progress;
}

int
progress_init(Progress *p, UrlResource *rsrc, long int len)
{
    char filename[25];
    int win_width = 79;
    int total_units = 0;
    char *cols_env;

    if (!p)
        return 0;

    p->rsrc = rsrc;

#ifndef PROGRESS_DEFAULT_OFF
    if (rsrc->options & OPT_PROGRESS) {
        p->tty = 1;
    } else {
        if (!isatty(2) || rsrc->outfile[0] == '-' ||
            (rsrc->options & OPT_QUIET)) {
            p->tty = 0;
            return 1;
        } else {
            p->tty = 1;
        }
    }
#else
    if (rsrc->options & OPT_PROGRESS)
        p->tty = 1;
    else {
        p->tty = 0;
        return 1;
    }
#endif /* PROGRESS_DEFAULT_OFF */

    /* --- Determine terminal width --- */
    cols_env = getenv("COLUMNS");

#if defined(HAVE_SYS_IOCTL_H) && defined(TIOCGWINSZ)
    {
        struct winsize ws;
        if (ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0)
            win_width = ws.ws_col - 1;
        else if (cols_env)
            win_width = atoi(cols_env);
    }
#else
    if (cols_env)
        win_width = atoi(cols_env);
#endif
    if (win_width <= 0)
        win_width = 79;

    /* --- Layout calculations --- */
    if (win_width > PROGRESS_MARGIN_LEFT)
        total_units = win_width - (PROGRESS_MARGIN_LEFT +
                                   PROGRESS_MARGIN_RIGHT +
                                   PROGRESS_PADDING);
    else
        total_units = 20;

    p->length = len;

    /* Buffered stderr: smoother progress display */
    static char output_buf[BUFSIZ];
    setbuf(stderr, output_buf);

    fprintf(stderr, "%s (", rsrc->url->full_url);

    if (total_units && len > 0) {
        p->max_hashes = total_units;
        fprintf(stderr, "%dK", (int)(len / 1024));
    } else {
        fprintf(stderr, "unknown size");
    }

    fprintf(stderr, ")\n");

    p->current = 0;

    strncpy(filename, rsrc->outfile, 24);
    filename[24] = '\0';

    fprintf(stderr, "%-25s[", filename);

    if (p->length)
        repchar(stderr, ' ', p->max_hashes);
    else
        fputc('+', stderr);

    fprintf(stderr, "] %7dK", (int)p->current);
    fflush(stderr);
    return 1;
}

void
progress_update(Progress *	p, 
                long int 	increment)
{
        unsigned int units;
        char *anim = "-\\|/";

        if( !(p->tty) )
                return;

        p->current += increment;

        if (strlen(p->rsrc->outfile) > 24) {
                p->rsrc->outfile[24] = '\0';
        }

        fprintf(stderr, "\r");
        fprintf(stderr, "%-25s [", p->rsrc->outfile);
        

        if( p->length ) {
                float percent_done = (float )p->current / p->length;
                double elapsed;
                float rate;

                units = percent_done * p->max_hashes;
                if( units )
                        repchar(stderr, '#', units);
                repchar(stderr, ' ', p->max_hashes - units);
                fprintf(stderr, "] ");
                fprintf(stderr, "%7dK", (int )(p->current / 1024));
       
                elapsed = double_time() - p->start_time;

                if (elapsed) 
                        rate = ((p->current - p->offset) / elapsed) / 1024;
                else
                        rate = 0;

                /* The first few runs give extra-high values, so skip them */
                if (rate > 999999)
                        rate = 0;

                fprintf(stderr, " | %7.2fK/s", rate);
                
        } else {
                /* length is unknown, so just draw a little spinny thingy */
                fprintf(stderr, "%c]", anim[p->frame++ % 4]);
                fprintf(stderr, " %7dK", (int )(p->current / 1024));
        }

        fflush(stderr);
        return;
}


void 
progress_destroy(Progress *p)
{
        double elapsed = 0;
        double kbytes;
        if( p && (!p->tty) )
                return;

        elapsed = double_time() - p->start_time;

        fprintf(stderr, "\n");

        if( elapsed ) {
                kbytes = ((float )(p->current - p->offset) / elapsed) / 1024.0;
                fprintf(stderr, "%ld bytes transferred " 
                        "in %.2f sec (%.2fk/sec)\n",
                        p->current - p->offset, elapsed, kbytes);
        } else {
                fprintf(stderr, "%ld bytes transferred " 
                        "in less than a second\n", p->current);
        }

        fflush(stderr);

        free(p);
}
