#ifndef DATADEXTER_UTILS_H
#define DATADEXTER_UTILS_H

/* Minimal utilities header for small helper functions moved out of main.c */

/* `done` is used by the exit callback; defined in main.c */
extern int done;

/* start callback thread that listens for the PSP exit callback */
void setupcb(void);

#endif /* DATADEXTER_UTILS_H */
