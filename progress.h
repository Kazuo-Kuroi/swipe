#ifndef PROGRESS_H
#define PROGRESS_H

typedef struct _UrlResource UrlResource;

typedef struct _Progress Progress;

struct _Progress {
        unsigned char tty;      /* if we have a tty */
        long int length;        /* total length */
        long int current;       /* current position */
        long int offset;        /* if we're resuming, save the offset */
        int max_hashes;         /* max number of hashes to print */
        int cur_hashes;         /* total hashes printed so far*/
        int overflow;           /* save the remainder */
        unsigned char frame;    /* frame for the spinny animation */
        double start_time;      /* for calculating k/sec */
        UrlResource *rsrc;      /* Info such as file name and offset */
};

Progress *progress_new(void);
int progress_init(Progress *, UrlResource *, long int);
void progress_update(Progress *, long int);
void progress_destroy(Progress *);
double double_time(void);

#endif /* PROGRESS_H */
