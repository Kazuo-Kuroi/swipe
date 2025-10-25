
#ifndef LLIST_H
#define LLIST_H

typedef struct _List 		List;

struct _List {
        void *data;
        List *next;
};



/* Funcs */


List *		list_new(void);
List *		list_append(List *, void *);

#endif /* LLIST_H */
