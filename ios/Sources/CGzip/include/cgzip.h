#ifndef CGZIP_H
#define CGZIP_H
#include <stddef.h>
/* Return 0 on success (*out is malloc'ed, free with sc_free), -1 corrupt/failure, -2 output exceeds max. */
int sc_gzip(const unsigned char *in, size_t len, unsigned char **out, size_t *out_len);
int sc_gunzip(const unsigned char *in, size_t len, size_t max, unsigned char **out, size_t *out_len);
void sc_free(void *p);
#endif
