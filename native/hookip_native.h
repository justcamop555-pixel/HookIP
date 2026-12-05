#pragma once
#include <cstdint>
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
HOOKIP_API uint32_t hookip_native_abi(void);
HOOKIP_API int hookip_parse_client_hello(
    const unsigned char* data, uint32_t len, int allow_partial,
    HookipHelloInfo* out);
