/* HTTP/2 (RFC 7540) + HPACK (RFC 7541 w/ Huffman) + gRPC/Protobuf framing
 * inspection module for local in-process TLS Hooks (OpenSSL, BoringSSL, Go TLS).
 *
 * Included directly by native/guard/agent_guard.c. Never uses network proxies.
 * Fail-closed on unknown compression, malformed frames, or policy denial.
 */
#ifndef TTRACE_HTTP2_GRPC_H
#define TTRACE_HTTP2_GRPC_H

#define H2_PREFACE_LEN 24u
#define H2_MAX_STREAMS 64u
#define H2_DYN_MAX_ENTRIES 128u
#define H2_HDR_LIMIT (64u * 1024u)

static const unsigned char H2_PREFACE[H2_PREFACE_LEN] = {
    'P','R','I',' ','*',' ','H','T','T','P','/','2','.','0','\r','\n',
    '\r','\n','S','M','\r','\n','\r','\n'
};

/* RFC 7541 Appendix A Static Table (indices 1..61) */
typedef struct { const char *name; const char *value; } HpackPair;
static const HpackPair HPACK_STATIC[62] = {
    {"", ""},
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"},
    {"accept-language", ""},
    {"accept-ranges", ""},
    {"accept", ""},
    {"access-control-allow-origin", ""},
    {"age", ""},
    {"allow", ""},
    {"authorization", ""},
    {"cache-control", ""},
    {"content-disposition", ""},
    {"content-encoding", ""},
    {"content-language", ""},
    {"content-length", ""},
    {"content-location", ""},
    {"content-range", ""},
    {"content-type", ""},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"expect", ""},
    {"expires", ""},
    {"from", ""},
    {"host", ""},
    {"if-match", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"if-range", ""},
    {"if-unmodified-since", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"max-forwards", ""},
    {"proxy-authenticate", ""},
    {"proxy-authorization", ""},
    {"range", ""},
    {"referer", ""},
    {"refresh", ""},
    {"retry-after", ""},
    {"server", ""},
    {"set-cookie", ""},
    {"strict-transport-security", ""},
    {"transfer-encoding", ""},
    {"user-agent", ""},
    {"vary", ""},
    {"via", ""},
    {"www-authenticate", ""},
};

/* RFC 7541 Appendix B Canonical Huffman Codes & Bit Lengths */
static const uint32_t HPACK_HUFF_CODE[256] = {
    0x1ff8,0x7fffd8,0xfffffe2,0xfffffe3,0xfffffe4,0xfffffe5,0xfffffe6,0xfffffe7,
    0xfffffe8,0xffffea,0x3ffffffc,0xfffffe9,0xfffffea,0x3ffffffd,0xfffffeb,0xfffffec,
    0xfffffed,0xfffffee,0xfffffef,0xffffff0,0xffffff1,0xffffff2,0x3ffffffe,0xffffff3,
    0xffffff4,0xffffff5,0xffffff6,0xffffff7,0xffffff8,0xffffff9,0xffffffa,0xffffffb,
    0x14,0x3f8,0x3f9,0xffa,0x1ff9,0x15,0xf8,0x7fa,
    0x3fa,0x3fb,0xf9,0x7fb,0xfa,0x16,0x17,0x18,
    0x0,0x1,0x2,0x19,0x1a,0x1b,0x1c,0x1d,
    0x1e,0x1f,0x5c,0xfb,0x7ffc,0x20,0xffb,0x3fc,
    0x1ffa,0x21,0x5d,0x5e,0x5f,0x60,0x61,0x62,
    0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,
    0x6b,0x6c,0x6d,0x6e,0x6f,0x70,0x71,0x72,
    0xfc,0x73,0xfd,0x1ffb,0x7fff0,0x1ffc,0x3ffc,0x22,
    0x7ffd,0x3,0x23,0x4,0x24,0x5,0x25,0x26,
    0x27,0x6,0x74,0x75,0x28,0x29,0x2a,0x7,
    0x2b,0x76,0x2c,0x8,0x9,0x2d,0x77,0x78,
    0x79,0x7a,0x7b,0x7ffe,0x7fc,0x3ffd,0x1ffd,0xffffffc,
    0xfffe6,0x3fffd2,0xfffe7,0xfffe8,0x3fffd3,0x3fffd4,0x3fffd5,0x7fffd9,
    0x3fffd6,0x7fffda,0x7fffdb,0x7fffdc,0x7fffdd,0x7fffde,0xffffeb,0x7fffdf,
    0xffffec,0xffffed,0x3fffd7,0x7fffe0,0xffffee,0x7fffe1,0x7fffe2,0x7fffe3,
    0x7fffe4,0x1fffdc,0x3fffd8,0x7fffe5,0x3fffd9,0x7fffe6,0x7fffe7,0xffffef,
    0x3fffda,0x1fffdd,0xfffe9,0x3fffdb,0x3fffdc,0x7fffe8,0x7fffe9,0x1fffde,
    0x7fffea,0x3fffdd,0x3fffde,0xfffff0,0x1fffdf,0x3fffdf,0x7fffeb,0x7fffec,
    0x1fffe0,0x1fffe1,0x3fffe0,0x1fffe2,0x7fffed,0x3fffe1,0x7fffee,0x7fffef,
    0xfffea,0x3fffe2,0x3fffe3,0x3fffe4,0x7ffff0,0x3fffe5,0x3fffe6,0x7ffff1,
    0x3ffffe0,0x3ffffe1,0xfffeb,0x7fff1,0x3fffe7,0x7ffff2,0x3fffe8,0x1ffffec,
    0x3ffffe2,0x3ffffe3,0x3ffffe4,0x7ffffde,0x7ffffdf,0x3ffffe5,0xfffff1,0x1ffffed,
    0x7fff2,0x1fffe3,0x3ffffe6,0x7ffffe0,0x7ffffe1,0x3ffffe7,0x7ffffe2,0xfffff2,
    0x1fffe4,0x1fffe5,0x3ffffe8,0x3ffffe9,0xffffffd,0x7ffffe3,0x7ffffe4,0x7ffffe5,
    0xfffec,0xfffff3,0xfffed,0x1fffe6,0x3fffe9,0x1fffe7,0x1fffe8,0x7ffff3,
    0x3fffea,0x3fffeb,0x1ffffee,0x1ffffef,0xfffff4,0xfffff5,0x3ffffea,0x7ffff4,
    0x3ffffeb,0x7ffffe6,0x3ffffec,0x3ffffed,0x7ffffe7,0x7ffffe8,0x7ffffe9,0x7ffffea,
    0x7ffffeb,0xffffffe,0x7ffffec,0x7ffffed,0x7ffffee,0x7ffffef,0x7fffff0,0x3ffffee,
};

static const uint8_t HPACK_HUFF_LEN[256] = {
    13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28,
    28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,
    6,10,10,12,13,6,8,11,10,10,8,11,8,6,6,6,
    5,5,5,6,6,6,6,6,6,6,7,8,15,6,12,10,
    13,6,7,7,7,7,7,7,7,7,7,7,7,7,7,7,
    7,7,7,7,7,7,7,7,8,7,8,13,19,13,14,6,
    15,5,6,5,6,5,6,6,6,5,7,7,6,6,6,5,
    6,7,6,5,5,6,7,7,7,7,7,15,11,14,13,28,
    20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23,
    24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,
    22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23,
    21,21,22,21,23,22,23,23,20,22,22,22,23,22,22,23,
    26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25,
    19,21,26,27,27,26,27,24,21,21,26,26,28,27,27,27,
    20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23,
    26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26,
};

typedef struct {
    int16_t left;
    int16_t right;
    int16_t sym; /* >= 0 if leaf */
} HpackHuffNode;

static HpackHuffNode hpack_huff_tree[514];
static volatile LONG hpack_huff_ready;

static void hpack_huff_init(void) {
    if (InterlockedCompareExchange(&hpack_huff_ready, 1, 0) != 0) {
        while (hpack_huff_ready != 2) Sleep(0);
        return;
    }
    int16_t count = 1;
    hpack_huff_tree[0].left = -1;
    hpack_huff_tree[0].right = -1;
    hpack_huff_tree[0].sym = -1;
    for (int sym = 0; sym < 256; ++sym) {
        uint32_t code = HPACK_HUFF_CODE[sym];
        uint8_t bits = HPACK_HUFF_LEN[sym];
        int16_t cur = 0;
        for (int b = (int)bits - 1; b >= 0; --b) {
            int bit = (int)((code >> b) & 1u);
            int16_t nxt = bit ? hpack_huff_tree[cur].right : hpack_huff_tree[cur].left;
            if (nxt < 0) {
                nxt = count++;
                hpack_huff_tree[nxt].left = -1;
                hpack_huff_tree[nxt].right = -1;
                hpack_huff_tree[nxt].sym = -1;
                if (bit) hpack_huff_tree[cur].right = nxt;
                else hpack_huff_tree[cur].left = nxt;
            }
            cur = nxt;
        }
        hpack_huff_tree[cur].sym = (int16_t)sym;
    }
    InterlockedExchange(&hpack_huff_ready, 2);
}

static int hpack_huff_decode(const unsigned char *in, size_t in_len,
                             char *out, size_t out_cap, size_t *out_len) {
    if (hpack_huff_ready != 2) hpack_huff_init();
    int16_t cur = 0;
    size_t w = 0;
    int pending_bits = 0;
    uint32_t pending_val = 0;
    for (size_t i = 0; i < in_len; ++i) {
        unsigned char byte = in[i];
        for (int b = 7; b >= 0; --b) {
            int bit = (byte >> b) & 1;
            pending_val = (pending_val << 1) | (uint32_t)bit;
            pending_bits++;
            cur = bit ? hpack_huff_tree[cur].right : hpack_huff_tree[cur].left;
            if (cur < 0) return 0;
            if (hpack_huff_tree[cur].sym >= 0) {
                if (w + 1 >= out_cap) return 0;
                out[w++] = (char)(unsigned char)hpack_huff_tree[cur].sym;
                cur = 0;
                pending_bits = 0;
                pending_val = 0;
            }
        }
    }
    /* RFC 7541 Section 5.2: trailing padding must be <= 7 bits, all 1s */
    if (pending_bits > 7) return 0;
    if (pending_bits > 0 && pending_val != ((1u << pending_bits) - 1u)) return 0;
    out[w] = 0;
    *out_len = w;
    return 1;
}

typedef struct {
    char *name;
    char *value;
    size_t size; /* strlen(name) + strlen(value) + 32 */
} HpackDynEntry;

typedef struct {
    uint32_t id;
    int in_use;
    int headers_done;
    int is_grpc;
    int is_json;
    int is_model;
    int is_gzip;
    int unknown_encoding;
    int is_grpc_gzip;
    int unknown_grpc_encoding;
    char method[16];
    char path[512];
    char authority[256];
    char content_type[128];
    unsigned char *data_buf;
    size_t data_len;
    size_t data_cap;
    unsigned char *raw_frames;
    size_t raw_len;
    size_t raw_cap;
    ULONGLONG last_tick;
} H2Stream;

typedef struct H2State {
    unsigned char *rx;
    size_t rx_len;
    size_t rx_cap;
    int preface_done;
    /* In-flight HEADERS + CONTINUATION accumulation */
    uint32_t hdr_stream_id;
    int hdr_end_stream;
    int hdr_active;
    unsigned char *hdr_frag;
    size_t hdr_frag_len;
    size_t hdr_frag_cap;
    unsigned char *hdr_raw;
    size_t hdr_raw_len;
    size_t hdr_raw_cap;
    /* HPACK dynamic table (newest at index 0) */
    HpackDynEntry dyn[H2_DYN_MAX_ENTRIES];
    size_t dyn_count;
    size_t dyn_bytes;
    size_t dyn_max_bytes;
    /* Active streams */
    H2Stream streams[H2_MAX_STREAMS];
} H2State;

static int buf_append(unsigned char **buf, size_t *len, size_t *cap,
                      const unsigned char *src, size_t n, size_t limit) {
    if (!n) return 1;
    if (*len + n > limit) return 0;
    if (*len + n > *cap) {
        size_t need = *len + n + 4096u;
        size_t dbl = *cap ? (*cap * 2u) : 8192u;
        size_t ncap = dbl > need ? dbl : need;
        if (ncap > limit + 4096u) ncap = limit + 4096u;
        if (ncap < *len + n) return 0;
        unsigned char *g = HeapAlloc(GetProcessHeap(), 0, ncap);
        if (!g) return 0;
        if (*buf && *len) memcpy(g, *buf, *len);
        if (*buf) { SecureZeroMemory(*buf, *cap); HeapFree(GetProcessHeap(), 0, *buf); }
        *buf = g;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, n);
    *len += n;
    return 1;
}

static void h2_stream_reset(H2Stream *s) {
    if (s->data_buf) {
        SecureZeroMemory(s->data_buf, s->data_cap);
        HeapFree(GetProcessHeap(), 0, s->data_buf);
    }
    if (s->raw_frames) {
        SecureZeroMemory(s->raw_frames, s->raw_cap);
        HeapFree(GetProcessHeap(), 0, s->raw_frames);
    }
    memset(s, 0, sizeof(*s));
}

static void h2_state_free(H2State *h2) {
    if (!h2) return;
    if (h2->rx) { SecureZeroMemory(h2->rx, h2->rx_cap); HeapFree(GetProcessHeap(), 0, h2->rx); }
    if (h2->hdr_frag) { SecureZeroMemory(h2->hdr_frag, h2->hdr_frag_cap); HeapFree(GetProcessHeap(), 0, h2->hdr_frag); }
    if (h2->hdr_raw) { SecureZeroMemory(h2->hdr_raw, h2->hdr_raw_cap); HeapFree(GetProcessHeap(), 0, h2->hdr_raw); }
    for (size_t i = 0; i < h2->dyn_count; ++i) {
        if (h2->dyn[i].name) HeapFree(GetProcessHeap(), 0, h2->dyn[i].name);
        if (h2->dyn[i].value) HeapFree(GetProcessHeap(), 0, h2->dyn[i].value);
    }
    for (size_t i = 0; i < H2_MAX_STREAMS; ++i) h2_stream_reset(&h2->streams[i]);
    HeapFree(GetProcessHeap(), 0, h2);
}

static H2State *h2_state_alloc(void) {
    H2State *h2 = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(H2State));
    if (!h2) return NULL;
    h2->dyn_max_bytes = 4096u;
    return h2;
}

static H2Stream *h2_find_stream(H2State *h2, uint32_t sid, int create) {
    H2Stream *empty = NULL, *oldest = NULL;
    for (size_t i = 0; i < H2_MAX_STREAMS; ++i) {
        H2Stream *s = &h2->streams[i];
        if (s->in_use && s->id == sid) {
            s->last_tick = GetTickCount64();
            return s;
        }
        if (!s->in_use && !empty) empty = s;
        if (s->in_use && (!oldest || s->last_tick < oldest->last_tick)) oldest = s;
    }
    if (!create) return NULL;
    H2Stream *dst = empty ? empty : oldest;
    h2_stream_reset(dst);
    dst->id = sid;
    dst->in_use = 1;
    dst->last_tick = GetTickCount64();
    return dst;
}

#if TTRACE_TLS_GOTLS
static int h2_has_pending_unapproved(const H2State *h2) {
    if (!h2) return 0;
    if (h2->hdr_active || h2->rx_len > 0) return 1;
    for (size_t i = 0; i < H2_MAX_STREAMS; ++i) {
        if (h2->streams[i].in_use && h2->streams[i].raw_len > 0) return 1;
    }
    return 0;
}
#endif

static void hpack_dyn_evict(H2State *h2, size_t max_bytes) {
    while (h2->dyn_count > 0 && h2->dyn_bytes > max_bytes) {
        size_t idx = h2->dyn_count - 1;
        h2->dyn_bytes -= h2->dyn[idx].size;
        HeapFree(GetProcessHeap(), 0, h2->dyn[idx].name);
        HeapFree(GetProcessHeap(), 0, h2->dyn[idx].value);
        h2->dyn[idx].name = NULL;
        h2->dyn[idx].value = NULL;
        h2->dyn[idx].size = 0;
        h2->dyn_count--;
    }
}

static void hpack_dyn_insert(H2State *h2, const char *name, const char *value) {
    size_t nlen = strlen(name), vlen = strlen(value);
    size_t esize = nlen + vlen + 32u;
    if (esize > h2->dyn_max_bytes) {
        hpack_dyn_evict(h2, 0);
        return;
    }
    hpack_dyn_evict(h2, h2->dyn_max_bytes - esize);
    if (h2->dyn_count == H2_DYN_MAX_ENTRIES) {
        size_t last = H2_DYN_MAX_ENTRIES - 1;
        h2->dyn_bytes -= h2->dyn[last].size;
        HeapFree(GetProcessHeap(), 0, h2->dyn[last].name);
        HeapFree(GetProcessHeap(), 0, h2->dyn[last].value);
        h2->dyn_count--;
    }
    char *nc = HeapAlloc(GetProcessHeap(), 0, nlen + 1);
    char *vc = HeapAlloc(GetProcessHeap(), 0, vlen + 1);
    if (!nc || !vc) {
        if (nc) HeapFree(GetProcessHeap(), 0, nc);
        if (vc) HeapFree(GetProcessHeap(), 0, vc);
        return;
    }
    memcpy(nc, name, nlen + 1);
    memcpy(vc, value, vlen + 1);
    if (h2->dyn_count > 0)
        memmove(&h2->dyn[1], &h2->dyn[0], h2->dyn_count * sizeof(HpackDynEntry));
    h2->dyn[0].name = nc;
    h2->dyn[0].value = vc;
    h2->dyn[0].size = esize;
    h2->dyn_count++;
    h2->dyn_bytes += esize;
}

static int hpack_lookup(const H2State *h2, size_t idx, const char **name, const char **value) {
    if (idx == 0) return 0;
    if (idx <= 61u) {
        *name = HPACK_STATIC[idx].name;
        *value = HPACK_STATIC[idx].value;
        return 1;
    }
    size_t di = idx - 62u;
    if (di >= h2->dyn_count) return 0;
    *name = h2->dyn[di].name;
    *value = h2->dyn[di].value;
    return 1;
}

static int hpack_read_int(const unsigned char *buf, size_t len, size_t *pos,
                          int prefix_bits, size_t *out) {
    if (*pos >= len) return 0;
    uint32_t mask = (1u << prefix_bits) - 1u;
    size_t val = buf[(*pos)++] & mask;
    if (val < mask) { *out = val; return 1; }
    size_t m = 0;
    while (*pos < len) {
        unsigned char b = buf[(*pos)++];
        if (m >= 28) return 0;
        val += (size_t)(b & 0x7fu) << m;
        if (!(b & 0x80u)) { *out = val; return 1; }
        m += 7;
    }
    return 0;
}

static int hpack_read_str(const unsigned char *buf, size_t len, size_t *pos,
                          char *out, size_t cap) {
    if (*pos >= len) return 0;
    int huff = (buf[*pos] & 0x80u) != 0;
    size_t slen = 0;
    if (!hpack_read_int(buf, len, pos, 7, &slen) || *pos + slen > len) return 0;
    const unsigned char *raw = buf + *pos;
    *pos += slen;
    if (huff) {
        size_t decoded = 0;
        return hpack_huff_decode(raw, slen, out, cap, &decoded);
    }
    size_t copy = slen < (cap - 1) ? slen : (cap - 1);
    memcpy(out, raw, copy);
    out[copy] = 0;
    return 1;
}

static int h2_path_is_model(const char *path) {
    size_t n = 0;
    while (path[n] && path[n] != '?') ++n;
    const unsigned char *p = (const unsigned char *)path;
    return path_ends_with(p, n, "/v1/messages") ||
           path_ends_with(p, n, "/v1/messages/count_tokens") ||
           path_ends_with(p, n, "/v1/chat/completions") ||
           path_ends_with(p, n, "/chat/completions") ||
           path_ends_with(p, n, "/v1/responses") ||
           path_ends_with(p, n, "/responses") ||
           path_ends_with(p, n, ":generateContent") ||
           path_ends_with(p, n, ":streamGenerateContent");
}

static void h2_apply_header(H2Stream *s, const char *name, const char *value) {
    if (!strcmp(name, ":method")) {
        snprintf(s->method, sizeof(s->method), "%s", value);
    } else if (!strcmp(name, ":path")) {
        snprintf(s->path, sizeof(s->path), "%s", value);
        if (h2_path_is_model(s->path)) s->is_model = 1;
    } else if (!strcmp(name, ":authority")) {
        snprintf(s->authority, sizeof(s->authority), "%s", value);
    } else if (!strcmp(name, "content-type")) {
        snprintf(s->content_type, sizeof(s->content_type), "%s", value);
        size_t vl = strlen(value);
        if (ascii_icontains((const unsigned char *)value, vl, "application/grpc") ||
            ascii_icontains((const unsigned char *)value, vl, "application/proto") ||
            ascii_icontains((const unsigned char *)value, vl, "application/connect+proto")) {
            s->is_grpc = 1;
            s->is_model = 1;
        }
        if (ascii_icontains((const unsigned char *)value, vl, "application/json") ||
            ascii_icontains((const unsigned char *)value, vl, "application/connect+json")) {
            s->is_json = 1;
        }
    } else if (!strcmp(name, "content-encoding")) {
        size_t vl = strlen(value);
        if (header_value((const unsigned char *)value, vl, "gzip")) s->is_gzip = 1;
        else if (!header_value((const unsigned char *)value, vl, "identity")) s->unknown_encoding = 1;
    } else if (!strcmp(name, "grpc-encoding")) {
        size_t vl = strlen(value);
        if (header_value((const unsigned char *)value, vl, "gzip")) s->is_grpc_gzip = 1;
        else if (!header_value((const unsigned char *)value, vl, "identity")) s->unknown_grpc_encoding = 1;
    }
}

static int hpack_decode_block(H2State *h2, H2Stream *s, const unsigned char *buf, size_t len) {
    size_t pos = 0;
    char name_buf[512], val_buf[2048];
    while (pos < len) {
        unsigned char b = buf[pos];
        if (b & 0x80u) {
            /* Indexed Header Field Representation */
            size_t idx = 0;
            if (!hpack_read_int(buf, len, &pos, 7, &idx)) return 0;
            const char *n = NULL, *v = NULL;
            if (!hpack_lookup(h2, idx, &n, &v)) return 0;
            h2_apply_header(s, n, v);
        } else if ((b & 0xc0u) == 0x40u) {
            /* Literal Header Field with Incremental Indexing */
            size_t idx = 0;
            if (!hpack_read_int(buf, len, &pos, 6, &idx)) return 0;
            const char *n = NULL, *ignored = NULL;
            if (idx > 0) {
                if (!hpack_lookup(h2, idx, &n, &ignored)) return 0;
            } else {
                if (!hpack_read_str(buf, len, &pos, name_buf, sizeof(name_buf))) return 0;
                n = name_buf;
            }
            if (!hpack_read_str(buf, len, &pos, val_buf, sizeof(val_buf))) return 0;
            hpack_dyn_insert(h2, n, val_buf);
            h2_apply_header(s, n, val_buf);
        } else if ((b & 0xe0u) == 0x20u) {
            /* Dynamic Table Size Update */
            size_t new_max = 0;
            if (!hpack_read_int(buf, len, &pos, 5, &new_max)) return 0;
            if (new_max > 65536u) new_max = 65536u;
            h2->dyn_max_bytes = new_max;
            hpack_dyn_evict(h2, new_max);
        } else {
            /* Literal Header Field without Indexing (0000xxxx) or Never Indexed (0001xxxx) */
            size_t idx = 0;
            if (!hpack_read_int(buf, len, &pos, 4, &idx)) return 0;
            const char *n = NULL, *ignored = NULL;
            if (idx > 0) {
                if (!hpack_lookup(h2, idx, &n, &ignored)) return 0;
            } else {
                if (!hpack_read_str(buf, len, &pos, name_buf, sizeof(name_buf))) return 0;
                n = name_buf;
            }
            if (!hpack_read_str(buf, len, &pos, val_buf, sizeof(val_buf))) return 0;
            h2_apply_header(s, n, val_buf);
        }
    }
    return 1;
}

static size_t base64_encode_buf(const unsigned char *src, size_t len, char *dst) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, w = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1] << 8) | src[i + 2];
        dst[w++] = tbl[(v >> 18) & 63];
        dst[w++] = tbl[(v >> 12) & 63];
        dst[w++] = tbl[(v >> 6) & 63];
        dst[w++] = tbl[v & 63];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)src[i] << 16;
        if (i + 1 < len) v |= (uint32_t)src[i + 1] << 8;
        dst[w++] = tbl[(v >> 18) & 63];
        dst[w++] = tbl[(v >> 12) & 63];
        dst[w++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        dst[w++] = '=';
    }
    dst[w] = 0;
    return w;
}

static int h2_check_grpc_message(const H2Stream *s, const unsigned char *msg, size_t msg_len) {
    size_t b64_len = ((msg_len + 2u) / 3u) * 4u;
    size_t cap = b64_len + 2048u;
    char *env = HeapAlloc(GetProcessHeap(), 0, cap);
    if (!env) return 0;
    size_t n = 0;
    static const char p1[] = "{\"ttrace_grpc_envelope\":1,\"method\":";
    static const char p2[] = ",\"path\":";
    static const char p3[] = ",\"authority\":";
    static const char p4[] = ",\"content_type\":";
    static const char p5[] = ",\"protobuf_base64\":\"";
    memcpy(env + n, p1, sizeof(p1) - 1); n += sizeof(p1) - 1;
    n += quote(env + n, (const unsigned char *)s->method, strlen(s->method));
    memcpy(env + n, p2, sizeof(p2) - 1); n += sizeof(p2) - 1;
    n += quote(env + n, (const unsigned char *)s->path, strlen(s->path));
    memcpy(env + n, p3, sizeof(p3) - 1); n += sizeof(p3) - 1;
    n += quote(env + n, (const unsigned char *)s->authority, strlen(s->authority));
    memcpy(env + n, p4, sizeof(p4) - 1); n += sizeof(p4) - 1;
    n += quote(env + n, (const unsigned char *)s->content_type, strlen(s->content_type));
    memcpy(env + n, p5, sizeof(p5) - 1); n += sizeof(p5) - 1;
    n += base64_encode_buf(msg, msg_len, env + n);
    env[n++] = '"'; env[n++] = '}'; env[n] = 0;
    DWORD wait_ms = model_reply_wait_ms((const unsigned char *)env, n, DECISION_MS);
    int allowed = policy_ex("model.request", "http", (const unsigned char *)env, n,
                            GetTickCount64() + wait_ms, NULL, NULL);
    SecureZeroMemory(env, cap);
    HeapFree(GetProcessHeap(), 0, env);
    return allowed;
}

static int h2_check_headers_line(const H2Stream *s) {
    char buf[1024];
    int n = snprintf(buf, sizeof(buf), "%s %s\nHost: %s",
                     s->method[0] ? s->method : "POST",
                     s->path[0] ? s->path : "/",
                     s->authority);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return 0;
    return policy_ex("network.egress", "http", (const unsigned char *)buf, (size_t)n,
                     GetTickCount64() + DECISION_MS, NULL, NULL);
}

static int h2_inspect_stream_body(H2Stream *s, int end_stream) {
    if (s->is_grpc) {
        size_t off = 0;
        while (off + 5 <= s->data_len) {
            unsigned char comp = s->data_buf[off];
            uint32_t mlen = ((uint32_t)s->data_buf[off + 1] << 24) |
                            ((uint32_t)s->data_buf[off + 2] << 16) |
                            ((uint32_t)s->data_buf[off + 3] << 8) |
                            (uint32_t)s->data_buf[off + 4];
            if (comp > 1 || mlen > BODY_LIMIT) return -1;
            if (off + 5u + (size_t)mlen > s->data_len) break;
            const unsigned char *payload = s->data_buf + off + 5u;
            size_t payload_len = (size_t)mlen;
            unsigned char *inflated = NULL;
            size_t inflated_len = 0;
            if (comp == 1) {
                if (s->unknown_grpc_encoding || !s->is_grpc_gzip ||
                    !gzip_decompress(payload, payload_len, &inflated, &inflated_len))
                    return -1;
                payload = inflated;
                payload_len = inflated_len;
            }
            int ok = h2_check_grpc_message(s, payload, payload_len);
            if (inflated) {
                SecureZeroMemory(inflated, inflated_len);
                HeapFree(GetProcessHeap(), 0, inflated);
            }
            if (!ok && lease_state() != LEASE_STOPPED) return -1;
            off += 5u + (size_t)mlen;
        }
        if (off > 0) {
            size_t rem = s->data_len - off;
            if (rem) memmove(s->data_buf, s->data_buf + off, rem);
            s->data_len = rem;
        }
        if (end_stream && s->data_len > 0) return -1; /* truncated gRPC frame */
        /* Only flush raw DATA frames when zero uninspected bytes remain */
        return (s->data_len == 0) ? 1 : 0;
    }

    if (!end_stream) return 0; /* buffer REST HTTP/2 DATA until END_STREAM */
    if (s->unknown_encoding) return -1;
    const unsigned char *body = s->data_buf;
    size_t body_len = s->data_len;
    unsigned char *inflated = NULL;
    size_t inflated_len = 0;
    if (s->is_gzip && body_len > 0) {
        if (!gzip_decompress(body, body_len, &inflated, &inflated_len)) return -1;
        body = inflated; body_len = inflated_len;
    }
    int allowed = 0;
    if (s->is_model) {
        if (body_len == 0) {
            allowed = 0;
        } else {
            DWORD wait_ms = model_reply_wait_ms(body, body_len, DECISION_MS);
            allowed = policy_ex("model.request", "http", body, body_len,
                                GetTickCount64() + wait_ms, NULL, NULL);
        }
    } else {
        unsigned char *clean_body = NULL;
        size_t clean_len = 0;
        int text_ok = (body_len == 0) || complete_http_text(body, body_len, &clean_body, &clean_len);
        if (text_ok) {
            size_t cap = strlen(s->method) + strlen(s->path) + strlen(s->authority) + clean_len + 32u;
            unsigned char *insp = HeapAlloc(GetProcessHeap(), 0, cap);
            if (insp) {
                int hlen = snprintf((char *)insp, cap, "%s %s\nHost: %s",
                                    s->method[0] ? s->method : "POST",
                                    s->path[0] ? s->path : "/", s->authority);
                size_t n = hlen > 0 ? (size_t)hlen : 0;
                if (clean_len) {
                    memcpy(insp + n, "\n\n", 2); n += 2;
                    memcpy(insp + n, clean_body, clean_len); n += clean_len;
                }
                allowed = policy_ex("network.egress", "http", insp, n,
                                    GetTickCount64() + DECISION_MS, NULL, NULL);
                SecureZeroMemory(insp, cap);
                HeapFree(GetProcessHeap(), 0, insp);
            }
        }
        if (clean_body) { SecureZeroMemory(clean_body, clean_len); HeapFree(GetProcessHeap(), 0, clean_body); }
    }
    if (inflated) { SecureZeroMemory(inflated, inflated_len); HeapFree(GetProcessHeap(), 0, inflated); }
    return (allowed || lease_state() == LEASE_STOPPED) ? 1 : -1;
}

/* Process one incoming plaintext chunk on an HTTP/2 TLS connection.
 * Returns >= 0 (orig len) on allow/buffered, or deny_fn(...) on fail-closed deny. */
static int h2_process_write(ConnSlot *c, const unsigned char *data, size_t len,
                            void *emit_ctx, EmitFn emit_fn, DenyFn deny_fn) {
    if (!c->h2) {
        c->h2 = h2_state_alloc();
        if (!c->h2) {
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, len);
        }
    }
    H2State *h2 = (H2State *)c->h2;
    if (!buf_append(&h2->rx, &h2->rx_len, &h2->rx_cap, data, len, BODY_LIMIT + HEADER_LIMIT)) {
        c->state = CONN_DENYING;
        return deny_fn(emit_ctx, deny_mode(), len, len);
    }

    unsigned char *out = NULL;
    size_t out_len = 0, out_cap = 0;

    if (!h2->preface_done) {
        size_t chk = h2->rx_len < H2_PREFACE_LEN ? h2->rx_len : H2_PREFACE_LEN;
        if (memcmp(h2->rx, H2_PREFACE, chk) != 0) {
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, h2->rx_len);
        }
        if (h2->rx_len < H2_PREFACE_LEN) return (int)len;
        if (!buf_append(&out, &out_len, &out_cap, H2_PREFACE, H2_PREFACE_LEN, BODY_LIMIT + HEADER_LIMIT)) {
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, len);
        }
        h2->preface_done = 1;
        size_t rem = h2->rx_len - H2_PREFACE_LEN;
        if (rem) memmove(h2->rx, h2->rx + H2_PREFACE_LEN, rem);
        h2->rx_len = rem;
    }

    size_t off = 0;
    int denied = 0;
    while (off + 9u <= h2->rx_len) {
        const unsigned char *f = h2->rx + off;
        uint32_t flen = ((uint32_t)f[0] << 16) | ((uint32_t)f[1] << 8) | (uint32_t)f[2];
        unsigned char ftype = f[3];
        unsigned char fflags = f[4];
        uint32_t sid = (((uint32_t)f[5] & 0x7fu) << 24) | ((uint32_t)f[6] << 16) |
                       ((uint32_t)f[7] << 8) | (uint32_t)f[8];
        if (flen > BODY_LIMIT) { denied = 1; break; }
        size_t ftotal = 9u + (size_t)flen;
        if (off + ftotal > h2->rx_len) break;
        const unsigned char *fpay = f + 9u;

        if (ftype == 0x1 || ftype == 0x9) { /* HEADERS or CONTINUATION */
            size_t frag_off = 0, frag_len = flen;
            if (ftype == 0x1) {
                if (h2->hdr_active) { denied = 1; break; }
                if (fflags & 0x08u) { /* PADDED */
                    if (frag_len < 1) { denied = 1; break; }
                    size_t pad = fpay[0];
                    frag_off += 1;
                    if (frag_off + pad > frag_len) { denied = 1; break; }
                    frag_len -= pad;
                }
                if (fflags & 0x20u) { /* PRIORITY */
                    if (frag_off + 5u > frag_len) { denied = 1; break; }
                    frag_off += 5u;
                }
                h2->hdr_active = 1;
                h2->hdr_stream_id = sid;
                h2->hdr_end_stream = (fflags & 0x01u) != 0;
                h2->hdr_frag_len = 0;
                h2->hdr_raw_len = 0;
            } else if (!h2->hdr_active || sid != h2->hdr_stream_id) {
                denied = 1; break;
            }
            if (!buf_append(&h2->hdr_frag, &h2->hdr_frag_len, &h2->hdr_frag_cap,
                            fpay + frag_off, frag_len - frag_off, H2_HDR_LIMIT) ||
                !buf_append(&h2->hdr_raw, &h2->hdr_raw_len, &h2->hdr_raw_cap,
                            f, ftotal, H2_HDR_LIMIT + 4096u)) {
                denied = 1; break;
            }
            if (fflags & 0x04u) { /* END_HEADERS */
                H2Stream *s = h2_find_stream(h2, h2->hdr_stream_id, 1);
                if (!s || !hpack_decode_block(h2, s, h2->hdr_frag, h2->hdr_frag_len)) {
                    denied = 1; break;
                }
                s->headers_done = 1;
                int hdr_ok = h2_check_headers_line(s);
                if (!hdr_ok && lease_state() != LEASE_STOPPED) { denied = 1; break; }
                if (h2->hdr_end_stream) {
                    if (!buf_append(&out, &out_len, &out_cap, h2->hdr_raw, h2->hdr_raw_len,
                                    BODY_LIMIT + HEADER_LIMIT)) {
                        denied = 1; break;
                    }
                    h2_stream_reset(s);
                } else {
                    /* Hold HEADERS until DATA is approved so denied streams send 0 bytes to peer. */
                    if (!buf_append(&s->raw_frames, &s->raw_len, &s->raw_cap,
                                    h2->hdr_raw, h2->hdr_raw_len, BODY_LIMIT + HEADER_LIMIT)) {
                        denied = 1; break;
                    }
                }
                h2->hdr_active = 0;
                h2->hdr_frag_len = 0;
                h2->hdr_raw_len = 0;
            }
        } else if (ftype == 0x0) { /* DATA */
            H2Stream *s = h2_find_stream(h2, sid, 0);
            if (!s) { denied = 1; break; }
            size_t d_off = 0, d_len = flen;
            if (fflags & 0x08u) { /* PADDED */
                if (d_len < 1) { denied = 1; break; }
                size_t pad = fpay[0];
                d_off += 1;
                if (d_off + pad > d_len) { denied = 1; break; }
                d_len -= pad;
            }
            if (!buf_append(&s->data_buf, &s->data_len, &s->data_cap,
                            fpay + d_off, d_len - d_off, BODY_LIMIT) ||
                !buf_append(&s->raw_frames, &s->raw_len, &s->raw_cap,
                            f, ftotal, BODY_LIMIT + HEADER_LIMIT)) {
                denied = 1; break;
            }
            int end_stream = (fflags & 0x01u) != 0;
            int verdict = h2_inspect_stream_body(s, end_stream);
            if (verdict < 0) { denied = 1; break; }
            if (verdict > 0) {
                if (!buf_append(&out, &out_len, &out_cap, s->raw_frames, s->raw_len,
                                BODY_LIMIT + HEADER_LIMIT)) {
                    denied = 1; break;
                }
                s->raw_len = 0;
                if (end_stream) h2_stream_reset(s);
            }
        } else {
            /* SETTINGS (0x4), PRIORITY (0x2), RST_STREAM (0x3), PING (0x6),
             * GOAWAY (0x7), WINDOW_UPDATE (0x8) */
            if (ftype == 0x3 && sid > 0) {
                H2Stream *s = h2_find_stream(h2, sid, 0);
                if (s) h2_stream_reset(s);
            }
            if (!buf_append(&out, &out_len, &out_cap, f, ftotal, BODY_LIMIT + HEADER_LIMIT)) {
                denied = 1; break;
            }
        }
        off += ftotal;
    }

    if (off > 0) {
        size_t rem = h2->rx_len - off;
        if (rem) memmove(h2->rx, h2->rx + off, rem);
        h2->rx_len = rem;
    }

    if (denied) {
        if (out) { SecureZeroMemory(out, out_cap); HeapFree(GetProcessHeap(), 0, out); }
        h2_state_free(h2);
        c->h2 = NULL;
        c->state = CONN_DENYING;
        c->deny_return_mode = deny_mode();
        return deny_fn(emit_ctx, c->deny_return_mode, len, len);
    }

    int rc = (int)len;
    if (out_len > 0) {
        rc = conn_emit_or_flush(c, out, out_len, CONN_HTTP2, data, len, emit_ctx, emit_fn);
    }
    if (out) { SecureZeroMemory(out, out_cap); HeapFree(GetProcessHeap(), 0, out); }
    return rc;
}

#endif /* TTRACE_HTTP2_GRPC_H */
