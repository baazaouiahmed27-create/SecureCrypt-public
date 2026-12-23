#include "cgzip.h"
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <zlib.h>

void sc_free(void *p) { free(p); }

int sc_gzip(const unsigned char *in, size_t len, unsigned char **out, size_t *out_len) {
    z_stream s; memset(&s, 0, sizeof s);
    if (len > UINT_MAX / 2) return -1;
    if (deflateInit2(&s, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return -1;
    size_t cap = deflateBound(&s, (uLong)len) + 32;
    unsigned char *b = malloc(cap);
    if (!b) { deflateEnd(&s); return -1; }
    s.next_in = (Bytef *)in; s.avail_in = (uInt)len; s.next_out = b; s.avail_out = (uInt)cap;
    int r = deflate(&s, Z_FINISH);
    *out_len = s.total_out; deflateEnd(&s);
    if (r != Z_STREAM_END) { free(b); return -1; }
    *out = b; return 0;
}

int sc_gunzip(const unsigned char *in, size_t len, size_t max, unsigned char **out, size_t *out_len) {
    z_stream s; memset(&s, 0, sizeof s);
    if (len > UINT_MAX / 2) return -1;
    if (inflateInit2(&s, 15 + 16) != Z_OK) return -1;
    size_t cap = 65536, n = 0;
    unsigned char *b = malloc(cap);
    if (!b) { inflateEnd(&s); return -1; }
    s.next_in = (Bytef *)in; s.avail_in = (uInt)len;
    for (;;) {
        if (n == cap) {
            unsigned char *nb = realloc(b, cap * 2);
            if (!nb) goto bad;
            b = nb; cap *= 2;
        }
        s.next_out = b + n; s.avail_out = (uInt)(cap - n);
        int r = inflate(&s, Z_NO_FLUSH);
        n = cap - s.avail_out;
        if (n > max) { free(b); inflateEnd(&s); return -2; }
        if (r == Z_STREAM_END) break;
        if (r != Z_OK) goto bad;
        if (s.avail_in == 0 && s.avail_out != 0) goto bad; /* truncated */
    }
    inflateEnd(&s); *out = b; *out_len = n; return 0;
bad:
    free(b); inflateEnd(&s); return -1;
}
