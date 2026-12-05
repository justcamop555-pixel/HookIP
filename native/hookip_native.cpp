// HookIP native ClientHello parser.
// Hot-path parser shared with the Python fallback. Keep the ABI in sync with
// hookip/native.py; the Python wrapper falls back to tlsfrag.py on any
// rejection or missing DLL.
#include <cstdint>
#include <cstddef>

#ifndef HOOKIP_NATIVE_EXPORTS
#define HOOKIP_NATIVE_EXPORTS
#endif

#if defined(_WIN32)
#define HOOKIP_API extern "C" __declspec(dllexport)
#else
#define HOOKIP_API extern "C" __attribute__((visibility("default")))
#endif

struct HookipHelloInfo {
    uint32_t total;
    uint32_t sni_start;
    uint32_t sni_end;
    int32_t has_sni;
};

HOOKIP_API uint32_t hookip_native_abi(void) {
    return 1;
}

static inline uint16_t be16(const unsigned char* p) {
    return (uint16_t)((uint16_t)p[0] << 8 | (uint16_t)p[1]);
}

static inline bool fits(size_t p, size_t n, size_t end) {
    return p <= end && n <= end - p;
}

HOOKIP_API int hookip_parse_client_hello(
    const unsigned char* data, uint32_t len, int allow_partial,
    HookipHelloInfo* out) {
    if (!data || !out) return 0;
    out->total = 0;
    out->sni_start = 0;
    out->sni_end = 0;
    out->has_sni = 0;

    if (len < 5 || data[0] != 0x16) return 0;
    uint32_t reclen = be16(data + 3);
    if (reclen == 0) return 0;
    uint32_t total = 5u + reclen;
    if (total > len) {
        if (!allow_partial || len < 6) return 0;
        total = len;
    }
    uint32_t blen = total - 5u;
    const unsigned char* body = data + 5;
    if (blen < 1 || body[0] != 0x01) return 0;

    uint32_t p = 4;
    if (!fits(p, 2, blen)) return 0;
    p += 2;
    if (!fits(p, 32, blen)) return 0;
    p += 32;
    if (!fits(p, 1, blen)) return 0;
    uint32_t slen = body[p++];
    if (!fits(p, slen, blen)) return 0;
    p += slen;
    if (!fits(p, 2, blen)) return 0;
    uint32_t clen = be16(body + p);
    p += 2;
    if (!fits(p, clen, blen)) return 0;
    p += clen;
    if (!fits(p, 1, blen)) return 0;
    uint32_t comp = body[p++];
    if (!fits(p, comp, blen)) return 0;
    p += comp;
    if (!fits(p, 2, blen)) return 0;
    uint32_t ext_total = be16(body + p);
    p += 2;
    if (p > blen) return 0;
    uint32_t ext_end = p + ext_total;
    if (ext_end > blen) ext_end = blen;

    int has_sni = 0;
    uint32_t sni_start = 0, sni_end = 0;
    while (p + 4 <= ext_end) {
        uint16_t etype = be16(body + p);
        uint16_t elen = be16(body + p + 2);
        p += 4;
        if (p + elen > ext_end) break;  // malformed extension tail
        if (etype == 0 && !has_sni && elen >= 5) {
            uint32_t q = p + 2;                  // skip server_name_list len
            uint32_t list_len = be16(body + p);
            uint32_t list_end = q + list_len;
            if (list_end > p + elen) list_end = p + elen;
            while (q + 3 <= list_end) {
                uint8_t etype2 = body[q];
                uint32_t nlen = be16(body + q + 1);
                if (q + 3 + nlen > list_end) break;
                if (etype2 == 0) {
                    sni_start = 5u + q + 3u;
                    sni_end = sni_start + nlen;
                    has_sni = 1;
                    break;
                }
                q += 3 + nlen;
            }
        }
        p += elen;
    }
    out->total = total;
    out->sni_start = sni_start;
    out->sni_end = sni_end;
    out->has_sni = has_sni;
    return 1;
}
