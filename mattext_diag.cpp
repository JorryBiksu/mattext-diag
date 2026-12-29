#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d9.h>
#include <cstdio>
#include <cstdint>
#include <cstdarg>
#include <cstring>
#include <vector>
#include <string>
#include <algorithm>

#if defined(_MSC_VER)
#include <intrin.h>
#define GET_RETADDR() _ReturnAddress()
#else
#define GET_RETADDR() __builtin_return_address(0)
#endif

typedef HRESULT(WINAPI* ResetFn)(
    IDirect3DDevice9*, D3DPRESENT_PARAMETERS*);
typedef HRESULT(WINAPI* CreateTextureFn)(
    IDirect3DDevice9*, UINT, UINT, UINT, DWORD, D3DFORMAT, D3DPOOL, IDirect3DTexture9**, HANDLE*);
typedef HRESULT(WINAPI* UpdateSurfaceFn)(
    IDirect3DDevice9*, IDirect3DSurface9*, const RECT*, IDirect3DSurface9*, const POINT*);
typedef HRESULT(WINAPI* UpdateTextureFn)(
    IDirect3DDevice9*, IDirect3DBaseTexture9*, IDirect3DBaseTexture9*);
typedef HRESULT(WINAPI* StretchRectFn)(
    IDirect3DDevice9*, IDirect3DSurface9*, const RECT*, IDirect3DSurface9*, const RECT*, D3DTEXTUREFILTERTYPE);
typedef HRESULT(WINAPI* SetRenderTargetFn)(
    IDirect3DDevice9*, DWORD, IDirect3DSurface9*);
typedef HRESULT(WINAPI* EndSceneFn)(IDirect3DDevice9*);
typedef HRESULT(WINAPI* CreateStateBlockFn)(
    IDirect3DDevice9*, D3DSTATEBLOCKTYPE, IDirect3DStateBlock9**);
typedef HRESULT(WINAPI* EndStateBlockFn)(
    IDirect3DDevice9*, IDirect3DStateBlock9**);
typedef HRESULT(WINAPI* SetTextureFn)(
    IDirect3DDevice9*, DWORD, IDirect3DBaseTexture9*);
typedef HRESULT(WINAPI* DrawPrimitiveFn)(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, UINT);
typedef HRESULT(WINAPI* DrawIndexedPrimitiveFn)(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, INT, UINT, UINT, UINT, UINT);
typedef HRESULT(WINAPI* DrawPrimitiveUPFn)(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, const void*, UINT);
typedef HRESULT(WINAPI* DrawIndexedPrimitiveUPFn)(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, UINT, UINT, const void*, D3DFORMAT, const void*, UINT);

struct VtblHook {
    void**                   vtbl;
    ResetFn                  origReset;
    CreateTextureFn          origCreateTexture;
    UpdateSurfaceFn          origUpdateSurface;
    UpdateTextureFn          origUpdateTexture;
    StretchRectFn            origStretchRect;
    SetRenderTargetFn        origSetRT;
    EndSceneFn               origEndScene;
    CreateStateBlockFn       origCreateSB;
    EndStateBlockFn          origEndSB;
    SetTextureFn             origSetTexture;
    DrawPrimitiveFn          origDP;
    DrawIndexedPrimitiveFn   origDIP;
    DrawPrimitiveUPFn        origDPUP;
    DrawIndexedPrimitiveUPFn origDIPUP;
    char                     ctMod[64];
    char                     rtMod[64];
    char                     esMod[64];
    char                     stMod[64];
    char                     dipMod[64];
    volatile LONG            esHits;
    volatile LONG            ctHits;
    volatile LONG            rtHits;
    volatile LONG            fStHits;
    volatile LONG            fDirectStHits;
    volatile LONG            fDpHits;
    volatile LONG            fDipHits;
    volatile LONG            fDpupHits;
    volatile LONG            fDipupHits;
    volatile LONG            fUpdSurfHits;
    volatile LONG            fUpdTexHits;
    volatile LONG            fStretchHits;
    volatile LONG            fCreateSBHits;
    volatile LONG            fEndSBHits;
};

static const int MAX_VTBL_HOOKS = 16;
static VtblHook      g_hooks[MAX_VTBL_HOOKS];
static volatile LONG g_hookCount      = 0;
static volatile LONG g_activeDev      = 0;
static volatile LONG g_activeHookIdx  = -1;
static volatile LONG g_stripMode      = 0; // 0=normal, 1=st0 non-DXT non-RT, 2=st>=1 non-DXT non-RT, 3=MatText RT only, 4=128x16 only
static volatile LONG g_bbW            = 1920;
static volatile LONG g_bbH            = 1080;
static volatile LONG g_texProbedMask  = 0;
static DWORD         g_tlsStDepth     = TLS_OUT_OF_INDEXES;

// Pantauan device & vtable d3d9.dll asli
static uintptr_t     g_d3d9DevPtr     = 0;
static uintptr_t     g_d3d9OrigVtbl   = 0;

// Hotpatch d3d9.dll::SetTexture
static volatile LONG g_detourAttempted   = 0;
static volatile LONG g_detourInstalled   = 0;
static SetTextureFn  g_detourOrigFn      = nullptr;
static void*         g_detourTargetAddr  = nullptr;
static char          g_detourStatus[160] = "not-attempted";
static volatile LONG g_detourTotalCalls  = 0;
static volatile LONG g_detourBypassCalls = 0;
static volatile LONG g_detourNullCalls   = 0;
static volatile LONG g_detourMode3Drops  = 0;
static volatile LONG g_hookMode3Drops    = 0;
static volatile LONG g_dipInspected      = 0;

static CRITICAL_SECTION g_cs;
static CRITICAL_SECTION g_logCs;
static CRITICAL_SECTION g_hookCs;
static volatile bool    g_csReady        = false;
static volatile LONG    g_triggerCapture = 0;
static volatile LONG    g_dumpsDone      = 0;
static bool             g_capturing      = false;

struct RTRec {
    IDirect3DTexture9* tex;
    uintptr_t          ptr;
    D3DSURFACE_DESC    desc;
    DWORD              levels;
    uint32_t           hiMask;
    uint32_t           stMask;
    uint32_t           stDirMask;
    char               tMod[48];
    char               rtCaller[64];
    DWORD              hitCount;
    DWORD              lastTick;
    bool               lastPS;
    bool               lastVS;
    bool               seenInFrameST;

    // Detour d3d9.dll::SetTexture
    bool               seenInDetour;
    bool               detBypass;
    DWORD              detCalls;
    uint32_t           detStageMask;
    char               detCaller[64];

    // Inspeksi saat DrawPrimitive / DrawIndexedPrimitive
    bool               seenInDIP;
    DWORD              dipCalls;
    uint32_t           dipHiMask;
    uint32_t           dipStageMask;
    bool               dipIsIndexed;
    UINT               dipPrimCount;
    UINT               dipNumVerts;
    uintptr_t          dipPsPtr;
    uintptr_t          dipVsPtr;
    DWORD              dipAlphaBlend;
    DWORD              dipSrcBlend;
    DWORD              dipDstBlend;
    DWORD              dipAlphaTest;
    DWORD              dipAlphaRef;
    DWORD              dipAlphaFunc;
    DWORD              dipZEnable;
    DWORD              dipZWrite;
    DWORD              dipTFactor;
    DWORD              dipFog;
    DWORD              dipColorOp0;
    DWORD              dipAlphaOp0;
    DWORD              dipColorArg10;
    DWORD              dipColorArg20;
    DWORD              dipAlphaArg10;
    DWORD              dipAlphaArg20;
    DWORD              dipFVF;
    bool               dipHasVDecl;
    uintptr_t          dipSt1Ptr;
    UINT               dipSt1W;
    UINT               dipSt1H;
    DWORD              dipSt1Fmt;
    char               dipCaller[64];
};

struct TexRec {
    uint32_t           hiMask;
    uint32_t           directMask;
    DWORD              hitCount;
    IDirect3DTexture9* tex;
    uintptr_t          ptr;
    D3DSURFACE_DESC    desc;
    DWORD              levels;
    DWORD              stage;
    bool               hasPS;
    bool               hasVS;
    int                rtIdx;
    char               tMod[48];
};

struct BypassRec {
    uintptr_t ptr;
    DWORD     stage;
    DWORD     calls;
    UINT      w;
    UINT      h;
    DWORD     fmt;
    DWORD     usage;
    DWORD     pool;
    int       rtIdx;
    char      caller[64];
};

struct DipExtraRec {
    uintptr_t ptr;
    DWORD     stage;
    DWORD     calls;
    UINT      w;
    UINT      h;
    DWORD     fmt;
    DWORD     usage;
    DWORD     pool;
    bool      hasPS;
    bool      hasVS;
    char      caller[64];
};

struct ImgStats {
    DWORD       diffRgb;
    DWORD       diffRaw;
    UINT        minA;
    UINT        maxA;
    DWORD       blackOpaque;
    DWORD       whiteOpaque;
    const char* tag;
};

struct DepthGuard {
    DWORD tls;
    bool  isTop;
    explicit DepthGuard(DWORD tlsIdx) : tls(tlsIdx), isTop(true) {
        if (tls != TLS_OUT_OF_INDEXES) {
            intptr_t d = (intptr_t)TlsGetValue(tls);
            isTop = (d == 0);
            TlsSetValue(tls, (LPVOID)(d + 1));
        }
    }
    ~DepthGuard() {
        if (tls != TLS_OUT_OF_INDEXES) {
            intptr_t d = (intptr_t)TlsGetValue(tls);
            if (d > 0) TlsSetValue(tls, (LPVOID)(d - 1));
        }
    }
};

static std::vector<RTRec>  g_rtList;
static std::vector<TexRec> g_uncomp;
static std::vector<TexRec> g_fourcc;

static const int MAX_BYPASS_RECS = 64;
static BypassRec     g_bypasses[MAX_BYPASS_RECS];
static int           g_bypassCount = 0;

static const int MAX_DIP_EXTRA = 64;
static DipExtraRec   g_dipExtra[MAX_DIP_EXTRA];
static int           g_dipExtraCount = 0;

static volatile LONG g_skipFloatFmt  = 0;
static volatile LONG g_skipNonTex    = 0;
static volatile LONG g_skipQIFail    = 0;
static volatile LONG g_skipDescFail  = 0;
static volatile LONG g_rtSetTexMatch = 0;

static HRESULT WINAPI Hook_Reset(IDirect3DDevice9*, D3DPRESENT_PARAMETERS*);
static HRESULT WINAPI Hook_CreateTexture(
    IDirect3DDevice9*, UINT, UINT, UINT, DWORD, D3DFORMAT, D3DPOOL, IDirect3DTexture9**, HANDLE*);
static HRESULT WINAPI Hook_UpdateSurface(
    IDirect3DDevice9*, IDirect3DSurface9*, const RECT*, IDirect3DSurface9*, const POINT*);
static HRESULT WINAPI Hook_UpdateTexture(
    IDirect3DDevice9*, IDirect3DBaseTexture9*, IDirect3DBaseTexture9*);
static HRESULT WINAPI Hook_StretchRect(
    IDirect3DDevice9*, IDirect3DSurface9*, const RECT*, IDirect3DSurface9*, const RECT*, D3DTEXTUREFILTERTYPE);
static HRESULT WINAPI Hook_SetRenderTarget(
    IDirect3DDevice9*, DWORD, IDirect3DSurface9*);
static HRESULT WINAPI Hook_EndScene(IDirect3DDevice9*);
static HRESULT WINAPI Hook_CreateStateBlock(
    IDirect3DDevice9*, D3DSTATEBLOCKTYPE, IDirect3DStateBlock9**);
static HRESULT WINAPI Hook_EndStateBlock(
    IDirect3DDevice9*, IDirect3DStateBlock9**);
static HRESULT WINAPI Hook_SetTexture(
    IDirect3DDevice9*, DWORD, IDirect3DBaseTexture9*);
static HRESULT WINAPI Hook_DrawPrimitive(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, UINT);
static HRESULT WINAPI Hook_DrawIndexedPrimitive(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, INT, UINT, UINT, UINT, UINT);
static HRESULT WINAPI Hook_DrawPrimitiveUP(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, const void*, UINT);
static HRESULT WINAPI Hook_DrawIndexedPrimitiveUP(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, UINT, UINT, const void*, D3DFORMAT, const void*, UINT);

static int InstallVtblHook(IDirect3DDevice9* dev, const char* tag);

static bool IsReadablePtr(const void* p, size_t len) {
    if (!p) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return false;
    if (mbi.State != MEM_COMMIT) return false;
    DWORD prot = mbi.Protect & 0xFF;
    if (prot == PAGE_NOACCESS || prot == PAGE_GUARD) return false;
    uintptr_t start = (uintptr_t)p;
    uintptr_t end   = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    return (start + len) <= end;
}

static void StartupLog(const char* fmt, ...) {
    if (!g_csReady) return;
    EnterCriticalSection(&g_logCs);
    CreateDirectoryA("mattext_dump", nullptr);
    FILE* f = fopen("mattext_dump\\startup.txt", "a");
    if (f) {
        SYSTEMTIME st{};
        GetLocalTime(&st);
        fprintf(f, "[%02u:%02u:%02u.%03u] ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
        va_list ap;
        va_start(ap, fmt);
        vfprintf(f, fmt, ap);
        va_end(ap);
        fprintf(f, "\n");
        fclose(f);
    }
    LeaveCriticalSection(&g_logCs);
}

static void GetOwnerModule(void* addr, char* out, size_t outSize) {
    HMODULE mod = nullptr;
    if (addr && GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCSTR)addr, &mod) && mod) {
        char full[MAX_PATH]{};
        if (GetModuleFileNameA(mod, full, MAX_PATH) > 0) {
            const char* slash = strrchr(full, '\\');
            snprintf(out, outSize, "%s", slash ? (slash + 1) : full);
            return;
        }
    }
    snprintf(out, outSize, "unknown(0x%08lX)", (unsigned long)(uintptr_t)addr);
}

static void GetModuleAndOffset(void* addr, char* out, size_t outSize) {
    HMODULE mod = nullptr;
    if (addr && GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCSTR)addr, &mod) && mod) {
        char full[MAX_PATH]{};
        if (GetModuleFileNameA(mod, full, MAX_PATH) > 0) {
            const char* slash = strrchr(full, '\\');
            unsigned long off = (unsigned long)((uintptr_t)addr - (uintptr_t)mod);
            snprintf(out, outSize, "%s+0x%lX", slash ? (slash + 1) : full, off);
            return;
        }
    }
    snprintf(out, outSize, "0x%08lX", (unsigned long)(uintptr_t)addr);
}

static void GetObjMod(const void* obj, char* out, size_t outSize) {
    if (!IsReadablePtr(obj, sizeof(void*))) {
        snprintf(out, outSize, "badptr");
        return;
    }
    void** vtbl = *(void***)obj;
    if (!IsReadablePtr(vtbl, sizeof(void*))) {
        snprintf(out, outSize, "badvtbl");
        return;
    }
    GetOwnerModule(vtbl[0], out, outSize);
}

static VtblHook* FindHook(IDirect3DDevice9* dev, int* outIdx = nullptr) {
    if (!dev) return nullptr;
    void** vtbl = *(void***)dev;
    LONG count = g_hookCount;
    for (LONG i = 0; i < count; ++i) {
        if (g_hooks[i].vtbl == vtbl) {
            if (outIdx) *outIdx = (int)i;
            return &g_hooks[i];
        }
    }
    return nullptr;
}

static void TryHookDevice(IDirect3DDevice9* d, const char* tag) {
    if (!d || !IsReadablePtr(d, sizeof(void*))) return;
    if (FindHook(d) != nullptr) return;
    InstallVtblHook(d, tag);
}

static void ProbeDeviceFromSurf(IDirect3DSurface9* pSurf, const char* tag) {
    if (!pSurf) return;
    IDirect3DDevice9* d = nullptr;
    if (SUCCEEDED(pSurf->GetDevice(&d)) && d) {
        TryHookDevice(d, tag);
        d->Release();
    }
}

static void ProbeDeviceFromTex(IDirect3DBaseTexture9* pTex, const char* tag) {
    if (!pTex) return;
    IDirect3DDevice9* d = nullptr;
    if (SUCCEEDED(pTex->GetDevice(&d)) && d) {
        TryHookDevice(d, tag);
        d->Release();
    }
}

static bool IsFloatOrDepthFmt(DWORD fmt) {
    if (fmt >= 111 && fmt <= 116) return true;
    if (fmt >= 70 && fmt <= 84) return true;
    return false;
}

static bool IsFullscreenBuf(UINT w, UINT h) {
    UINT bbw = (UINT)g_bbW;
    UINT bbh = (UINT)g_bbH;
    if (bbw == 0 || bbh == 0) return false;
    if (w == bbw && h == bbh) return true;
    if (w == (bbw / 2) && h == (bbh / 2)) return true;
    return false;
}

static void FormatToStr(DWORD fmt, char* out, size_t outSize) {
    if (fmt > 200) {
        unsigned char c0 = (unsigned char)(fmt & 0xFF);
        unsigned char c1 = (unsigned char)((fmt >> 8) & 0xFF);
        unsigned char c2 = (unsigned char)((fmt >> 16) & 0xFF);
        unsigned char c3 = (unsigned char)((fmt >> 24) & 0xFF);
        if (c0 >= 32 && c0 <= 126 && c1 >= 32 && c1 <= 126 &&
            c2 >= 32 && c2 <= 126 && c3 >= 32 && c3 <= 126) {
            snprintf(out, outSize, "%c%c%c%c", c0, c1, c2, c3);
            return;
        }
    }
    snprintf(out, outSize, "%lu", (unsigned long)fmt);
}

static void MaskToStr(uint32_t mask, char* out, size_t outSize) {
    size_t pos = 0;
    if (mask == 0) {
        snprintf(out, outSize, "-");
        return;
    }
    if (pos + 1 < outSize) out[pos++] = 'h';
    for (int i = 0; i < MAX_VTBL_HOOKS && pos + 2 < outSize; ++i) {
        if (mask & (1u << i)) {
            if (i < 10) out[pos++] = (char)('0' + i);
            else out[pos++] = (char)('a' + (i - 10));
        }
    }
    out[pos] = '\0';
}

static void StageMaskToStr(uint32_t mask, char* out, size_t outSize) {
    size_t pos = 0;
    if (mask == 0) {
        snprintf(out, outSize, "-");
        return;
    }
    for (int i = 0; i < 16 && pos + 3 < outSize; ++i) {
        if (mask & (1u << i)) {
            if (pos > 0) out[pos++] = ',';
            pos += (size_t)snprintf(out + pos, outSize - pos, "%d", i);
        }
    }
    out[pos] = '\0';
}

static int FindTrackedRTIdxUnlocked(uintptr_t ptr) {
    for (size_t i = 0; i < g_rtList.size(); ++i) {
        if (g_rtList[i].ptr == ptr) return (int)i;
    }
    return -1;
}

static bool IsMatTextCandidateRTUnlocked(int rtIdx) {
    if (rtIdx < 0 || rtIdx >= (int)g_rtList.size()) return false;
    const RTRec& r = g_rtList[rtIdx];
    if (r.desc.Format != D3DFMT_A8R8G8B8) return false;
    if (IsFullscreenBuf(r.desc.Width, r.desc.Height)) return false;
    return (r.desc.Width >= 128 && r.desc.Height >= 32 &&
            r.desc.Width <= 512 && r.desc.Height <= 512 &&
            r.hitCount <= 5);
}

static void ReleaseAllTrackedRTs() {
    std::vector<RTRec> local;
    EnterCriticalSection(&g_cs);
    local = std::move(g_rtList);
    g_rtList.clear();
    LeaveCriticalSection(&g_cs);
    for (auto& e : local) {
        if (e.tex) e.tex->Release();
    }
}

static void DeleteOldV6Bmps() {
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileA("mattext_dump\\v6_*.bmp", &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            char p[MAX_PATH]{};
            snprintf(p, sizeof(p), "mattext_dump\\%s", fd.cFileName);
            DeleteFileA(p);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

static bool WriteBmp32Smart(
    const char* path, const BYTE* src, INT pitch, UINT w, UINT h, bool isArgb, ImgStats* outSt) {
    ImgStats st{};
    st.minA = 255;
    st.maxA = 0;
    st.tag  = "XRGB";
    if (outSt) *outSt = st;
    if (!src || pitch <= 0 || w == 0 || h == 0 || (UINT)pitch < w * 4) return false;

    uint32_t firstRaw = 0, firstRgb = 0;
    bool hasFirst = false;

    for (UINT y = 0; y < h; ++y) {
        const uint32_t* px = (const uint32_t*)(src + (size_t)y * (size_t)pitch);
        for (UINT x = 0; x < w; ++x) {
            uint32_t p = px[x];
            uint32_t rgb = p & 0x00FFFFFFu;
            UINT a = isArgb ? ((p >> 24) & 0xFFu) : 255u;
            UINT r = (p >> 16) & 0xFFu;
            UINT g = (p >> 8)  & 0xFFu;
            UINT b = p & 0xFFu;

            if (!hasFirst) {
                firstRaw = p;
                firstRgb = rgb;
                hasFirst = true;
            } else {
                if (p != firstRaw) st.diffRaw++;
                if (rgb != firstRgb) st.diffRgb++;
            }
            if (a < st.minA) st.minA = a;
            if (a > st.maxA) st.maxA = a;
            if (a > 128) {
                if (r < 40 && g < 40 && b < 40) st.blackOpaque++;
                if (r > 215 && g > 215 && b > 215) st.whiteOpaque++;
            }
        }
    }

    int mode = 0;
    if (!isArgb) {
        st.tag = "XRGB";
        mode = 0;
    } else if (st.maxA == 0) {
        st.tag = "A=0!";
        mode = 1;
    } else if (st.minA < 255) {
        st.tag = "CHK";
        mode = 2;
    } else {
        st.tag = "OPQ";
        mode = 0;
    }

    FILE* f = fopen(path, "wb");
    if (!f) return false;

    DWORD rowBytes = w * 4;
    DWORD imgBytes = rowBytes * h;

    BITMAPFILEHEADER bfh{};
    bfh.bfType = 0x4D42;
    bfh.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
    bfh.bfSize = bfh.bfOffBits + imgBytes;

    BITMAPINFOHEADER bih{};
    bih.biSize = sizeof(BITMAPINFOHEADER);
    bih.biWidth = (LONG)w;
    bih.biHeight = -(LONG)h;
    bih.biPlanes = 1;
    bih.biBitCount = 32;
    bih.biCompression = BI_RGB;
    bih.biSizeImage = imgBytes;

    fwrite(&bfh, sizeof(bfh), 1, f);
    fwrite(&bih, sizeof(bih), 1, f);

    std::vector<uint32_t> rowBuf(w);
    for (UINT y = 0; y < h; ++y) {
        const uint32_t* px = (const uint32_t*)(src + (size_t)y * (size_t)pitch);
        for (UINT x = 0; x < w; ++x) {
            uint32_t p = px[x];
            if (mode == 2) {
                UINT a = (p >> 24) & 0xFFu;
                UINT r = (p >> 16) & 0xFFu;
                UINT g = (p >> 8)  & 0xFFu;
                UINT b = p & 0xFFu;
                bool light = (((x >> 3) ^ (y >> 3)) & 1u) != 0;
                UINT bgR = light ? 30u  : 20u;
                UINT bgG = light ? 158u : 110u;
                UINT bgB = light ? 158u : 110u;
                UINT oR = (r * a + bgR * (255u - a)) / 255u;
                UINT oG = (g * a + bgG * (255u - a)) / 255u;
                UINT oB = (b * a + bgB * (255u - a)) / 255u;
                rowBuf[x] = 0xFF000000u | (oR << 16) | (oG << 8) | oB;
            } else {
                rowBuf[x] = 0xFF000000u | (p & 0x00FFFFFFu);
            }
        }
        fwrite(rowBuf.data(), 1, rowBytes, f);
    }

    fclose(f);
    if (outSt) *outSt = st;
    return true;
}

static uint32_t Rgb565ToBgra(uint16_t c) {
    uint32_t r = (c >> 11) & 0x1Fu;
    uint32_t g = (c >> 5)  & 0x3Fu;
    uint32_t b = c & 0x1Fu;
    r = (r << 3) | (r >> 2);
    g = (g << 2) | (g >> 4);
    b = (b << 3) | (b >> 2);
    return 0xFF000000u | (r << 16) | (g << 8) | b;
}

static bool DecodeDxtToBmp32(
    const BYTE* src, INT pitch, UINT w, UINT h, D3DFORMAT fmt, const char* path, ImgStats* outSt) {
    if (!src || pitch <= 0 || w == 0 || h == 0 || w > 2048 || h > 2048) return false;
    bool isDxt1 = (fmt == D3DFMT_DXT1);
    bool isDxt3 = (fmt == D3DFMT_DXT3);
    bool isDxt5 = (fmt == D3DFMT_DXT5);
    if (!isDxt1 && !isDxt3 && !isDxt5) return false;

    UINT bxCount = (w + 3) / 4;
    UINT byCount = (h + 3) / 4;
    UINT blkBytes = isDxt1 ? 8 : 16;
    if ((INT)(bxCount * blkBytes) > pitch) return false;

    std::vector<uint32_t> img((size_t)w * (size_t)h, 0);

    for (UINT by = 0; by < byCount; ++by) {
        const BYTE* rowPtr = src + (size_t)by * (size_t)pitch;
        for (UINT bx = 0; bx < bxCount; ++bx) {
            const BYTE* blk = rowPtr + (size_t)bx * blkBytes;
            const BYTE* alphaBlk = isDxt1 ? nullptr : blk;
            const BYTE* colorBlk = isDxt1 ? blk : (blk + 8);

            uint16_t c0 = 0, c1 = 0;
            uint32_t bits = 0;
            memcpy(&c0, colorBlk + 0, 2);
            memcpy(&c1, colorBlk + 2, 2);
            memcpy(&bits, colorBlk + 4, 4);

            uint32_t col[4];
            col[0] = Rgb565ToBgra(c0);
            col[1] = Rgb565ToBgra(c1);
            uint32_t r0 = (col[0] >> 16) & 0xFFu, g0 = (col[0] >> 8) & 0xFFu, b0 = col[0] & 0xFFu;
            uint32_t r1 = (col[1] >> 16) & 0xFFu, g1 = (col[1] >> 8) & 0xFFu, b1 = col[1] & 0xFFu;

            if (isDxt1 && c0 <= c1) {
                col[2] = 0xFF000000u | (((r0 + r1) / 2u) << 16) | (((g0 + g1) / 2u) << 8) | ((b0 + b1) / 2u);
                col[3] = 0x00000000u;
            } else {
                col[2] = 0xFF000000u | (((2u * r0 + r1) / 3u) << 16) | (((2u * g0 + g1) / 3u) << 8) | ((2u * b0 + b1) / 3u);
                col[3] = 0xFF000000u | (((r0 + 2u * r1) / 3u) << 16) | (((g0 + 2u * g1) / 3u) << 8) | ((b0 + 2u * b1) / 3u);
            }

            uint32_t aLut[8]{};
            uint64_t aBits = 0;
            if (isDxt5) {
                uint32_t a0 = alphaBlk[0], a1 = alphaBlk[1];
                aLut[0] = a0; aLut[1] = a1;
                if (a0 > a1) {
                    aLut[2] = (6u * a0 + 1u * a1) / 7u;
                    aLut[3] = (5u * a0 + 2u * a1) / 7u;
                    aLut[4] = (4u * a0 + 3u * a1) / 7u;
                    aLut[5] = (3u * a0 + 4u * a1) / 7u;
                    aLut[6] = (2u * a0 + 5u * a1) / 7u;
                    aLut[7] = (1u * a0 + 6u * a1) / 7u;
                } else {
                    aLut[2] = (4u * a0 + 1u * a1) / 5u;
                    aLut[3] = (3u * a0 + 2u * a1) / 5u;
                    aLut[4] = (2u * a0 + 3u * a1) / 5u;
                    aLut[5] = (1u * a0 + 4u * a1) / 5u;
                    aLut[6] = 0u;
                    aLut[7] = 255u;
                }
                for (int i = 0; i < 6; ++i) aBits |= ((uint64_t)alphaBlk[2 + i]) << (8 * i);
            }

            for (UINT py = 0; py < 4; ++py) {
                UINT dy = by * 4 + py;
                if (dy >= h) continue;
                for (UINT px = 0; px < 4; ++px) {
                    UINT dx = bx * 4 + px;
                    if (dx >= w) continue;
                    UINT pIdx = py * 4 + px;
                    uint32_t pxCol = col[(bits >> (2u * pIdx)) & 3u];
                    if (isDxt3) {
                        uint8_t ab = alphaBlk[py * 2 + (px >> 1)];
                        uint32_t a = (px & 1u) ? (ab >> 4) : (ab & 0xFu);
                        a = (a << 4) | a;
                        pxCol = (pxCol & 0x00FFFFFFu) | (a << 24);
                    } else if (isDxt5) {
                        uint32_t a = aLut[(aBits >> (3u * pIdx)) & 7u];
                        pxCol = (pxCol & 0x00FFFFFFu) | (a << 24);
                    }
                    img[(size_t)dy * (size_t)w + (size_t)dx] = pxCol;
                }
            }
        }
    }

    return WriteBmp32Smart(path, (const BYTE*)img.data(), (INT)(w * 4), w, h, true, outSt);
}

static bool SaveTexAnyBmp(
    IDirect3DDevice9* dev, IDirect3DTexture9* tex, const D3DSURFACE_DESC& desc,
    const char* path, ImgStats* outSt, char* errOut, size_t errSize) {
    if (errOut && errSize) errOut[0] = '\0';

    if (desc.MultiSampleType != D3DMULTISAMPLE_NONE) {
        snprintf(errOut, errSize, "SKIP_MSAA");
        return false;
    }
    if (desc.Width == 0 || desc.Height == 0 || desc.Width > 2048 || desc.Height > 2048) {
        snprintf(errOut, errSize, "SKIP_SIZE");
        return false;
    }

    if (desc.Format == D3DFMT_A8R8G8B8 || desc.Format == D3DFMT_X8R8G8B8) {
        bool isArgb = (desc.Format == D3DFMT_A8R8G8B8);
        if (desc.Pool == D3DPOOL_DEFAULT && (desc.Usage & D3DUSAGE_RENDERTARGET)) {
            IDirect3DSurface9* src = nullptr;
            HRESULT hr = tex->GetSurfaceLevel(0, &src);
            if (FAILED(hr) || !src) {
                snprintf(errOut, errSize, "FAIL_SURF(0x%08lX)", (unsigned long)hr);
                return false;
            }
            IDirect3DSurface9* sys = nullptr;
            hr = dev->CreateOffscreenPlainSurface(desc.Width, desc.Height, desc.Format, D3DPOOL_SYSTEMMEM, &sys, nullptr);
            if (FAILED(hr) || !sys) {
                src->Release();
                snprintf(errOut, errSize, "FAIL_SYS(0x%08lX)", (unsigned long)hr);
                return false;
            }
            bool ok = false;
            hr = dev->GetRenderTargetData(src, sys);
            if (SUCCEEDED(hr)) {
                D3DLOCKED_RECT lr{};
                hr = sys->LockRect(&lr, nullptr, D3DLOCK_READONLY);
                if (SUCCEEDED(hr)) {
                    ok = WriteBmp32Smart(path, (const BYTE*)lr.pBits, lr.Pitch, desc.Width, desc.Height, isArgb, outSt);
                    sys->UnlockRect();
                    if (!ok) snprintf(errOut, errSize, "FAIL_WRITE");
                } else {
                    snprintf(errOut, errSize, "FAIL_SYSLOCK(0x%08lX)", (unsigned long)hr);
                }
            } else {
                snprintf(errOut, errSize, "FAIL_GRTD(0x%08lX)", (unsigned long)hr);
            }
            sys->Release();
            src->Release();
            return ok;
        }
        if (desc.Pool == D3DPOOL_MANAGED || desc.Pool == D3DPOOL_SYSTEMMEM || (desc.Usage & D3DUSAGE_DYNAMIC)) {
            D3DLOCKED_RECT lr{};
            HRESULT hr = tex->LockRect(0, &lr, nullptr, D3DLOCK_READONLY);
            if (SUCCEEDED(hr)) {
                bool ok = WriteBmp32Smart(path, (const BYTE*)lr.pBits, lr.Pitch, desc.Width, desc.Height, isArgb, outSt);
                tex->UnlockRect(0);
                if (!ok) snprintf(errOut, errSize, "FAIL_WRITE");
                return ok;
            }
            snprintf(errOut, errSize, "FAIL_LOCK(0x%08lX)", (unsigned long)hr);
            return false;
        }
        snprintf(errOut, errSize, "SKIP_POOL");
        return false;
    }

    if (desc.Format == D3DFMT_DXT1 || desc.Format == D3DFMT_DXT3 || desc.Format == D3DFMT_DXT5) {
        if (desc.Pool == D3DPOOL_MANAGED || desc.Pool == D3DPOOL_SYSTEMMEM || (desc.Usage & D3DUSAGE_DYNAMIC)) {
            D3DLOCKED_RECT lr{};
            HRESULT hr = tex->LockRect(0, &lr, nullptr, D3DLOCK_READONLY);
            if (SUCCEEDED(hr)) {
                bool ok = DecodeDxtToBmp32((const BYTE*)lr.pBits, lr.Pitch, desc.Width, desc.Height, desc.Format, path, outSt);
                tex->UnlockRect(0);
                if (!ok) snprintf(errOut, errSize, "FAIL_DXT_DEC");
                return ok;
            }
            snprintf(errOut, errSize, "FAIL_DXT_LOCK(0x%08lX)", (unsigned long)hr);
            return false;
        }
        snprintf(errOut, errSize, "SKIP_DXT_POOL0");
        return false;
    }

    snprintf(errOut, errSize, "SKIP_FMT");
    return false;
}

static HRESULT WINAPI Detour_RealSetTexture(IDirect3DDevice9* dev, DWORD stage, IDirect3DBaseTexture9* pTex) {
    DepthGuard dg(g_tlsStDepth);
    LONG sm  = g_stripMode;
    bool cap = g_capturing;

    if (cap) {
        InterlockedIncrement(&g_detourTotalCalls);
        if (!pTex) InterlockedIncrement(&g_detourNullCalls);
        if (dg.isTop) InterlockedIncrement(&g_detourBypassCalls);
    }

    if (sm == 3 && pTex && IsReadablePtr(pTex, sizeof(void*))) {
        bool drop = false;
        EnterCriticalSection(&g_cs);
        int ri = FindTrackedRTIdxUnlocked((uintptr_t)pTex);
        if (ri >= 0 && IsMatTextCandidateRTUnlocked(ri)) drop = true;
        LeaveCriticalSection(&g_cs);
        if (drop) {
            InterlockedIncrement(&g_detourMode3Drops);
            return g_detourOrigFn(dev, stage, nullptr);
        }
    }

    if (cap && pTex && IsReadablePtr(pTex, sizeof(void*))) {
        void* retAddr = GET_RETADDR();
        int matchedRT = -1;
        EnterCriticalSection(&g_cs);
        matchedRT = FindTrackedRTIdxUnlocked((uintptr_t)pTex);
        if (matchedRT >= 0) {
            RTRec& r = g_rtList[matchedRT];
            r.seenInDetour = true;
            if (dg.isTop) r.detBypass = true;
            r.detCalls++;
            if (stage < 16) r.detStageMask |= (1u << stage);
            if (r.detCaller[0] == '\0') {
                GetModuleAndOffset(retAddr, r.detCaller, sizeof(r.detCaller));
            }
        }
        LeaveCriticalSection(&g_cs);

        if (dg.isTop || matchedRT >= 0) {
            D3DSURFACE_DESC desc{};
            bool gotDesc = false;
            if (pTex->GetType() == D3DRTYPE_TEXTURE) {
                IDirect3DTexture9* tex = nullptr;
                if (SUCCEEDED(pTex->QueryInterface(__uuidof(IDirect3DTexture9), (void**)&tex)) && tex) {
                    gotDesc = SUCCEEDED(tex->GetLevelDesc(0, &desc));
                    tex->Release();
                }
            }
            if (dg.isTop) {
                EnterCriticalSection(&g_cs);
                int idx = -1;
                for (int i = 0; i < g_bypassCount; ++i) {
                    if (g_bypasses[i].ptr == (uintptr_t)pTex && g_bypasses[i].stage == stage) {
                        idx = i;
                        break;
                    }
                }
                if (idx >= 0) {
                    g_bypasses[idx].calls++;
                } else if (g_bypassCount < MAX_BYPASS_RECS) {
                    BypassRec& br = g_bypasses[g_bypassCount++];
                    memset(&br, 0, sizeof(br));
                    br.ptr   = (uintptr_t)pTex;
                    br.stage = stage;
                    br.calls = 1;
                    br.rtIdx = matchedRT;
                    if (gotDesc) {
                        br.w     = desc.Width;
                        br.h     = desc.Height;
                        br.fmt   = (DWORD)desc.Format;
                        br.usage = desc.Usage;
                        br.pool  = (DWORD)desc.Pool;
                    }
                    GetModuleAndOffset(retAddr, br.caller, sizeof(br.caller));
                }
                LeaveCriticalSection(&g_cs);
            }
        }
    }

    return g_detourOrigFn(dev, stage, pTex);
}

static void InstallRealSetTextureDetour(void* fn) {
    if (InterlockedCompareExchange(&g_detourAttempted, 1, 0) != 0) return;

    char owner[64]{};
    GetOwnerModule(fn, owner, sizeof(owner));
    uint8_t* p = (uint8_t*)fn;
    g_detourTargetAddr = fn;

    if (_stricmp(owner, "d3d9.dll") != 0) {
        snprintf(g_detourStatus, sizeof(g_detourStatus), "skip(owner=%s)", owner);
        StartupLog("Detour d3d9::SetTexture dilewati: owner=%s addr=0x%08lX", owner, (unsigned long)(uintptr_t)fn);
        return;
    }
    if (!IsReadablePtr(p - 5, 16)) {
        snprintf(g_detourStatus, sizeof(g_detourStatus), "skip(unreadable)");
        StartupLog("Detour d3d9::SetTexture dilewati: unreadable addr=0x%08lX", (unsigned long)(uintptr_t)fn);
        return;
    }

    bool padNop = (p[-5] == 0x90 && p[-4] == 0x90 && p[-3] == 0x90 && p[-2] == 0x90 && p[-1] == 0x90);
    bool padInt = (p[-5] == 0xCC && p[-4] == 0xCC && p[-3] == 0xCC && p[-2] == 0xCC && p[-1] == 0xCC);
    bool movEdi = (p[0] == 0x8B && p[1] == 0xFF);

    if ((padNop || padInt) && movEdi) {
        DWORD oldProt = 0;
        if (VirtualProtect(p - 5, 7, PAGE_EXECUTE_READWRITE, &oldProt)) {
            g_detourOrigFn = (SetTextureFn)(p + 2);
            MemoryBarrier();

            p[-5] = 0xE9;
            int32_t rel = (int32_t)((uintptr_t)&Detour_RealSetTexture - (uintptr_t)p);
            memcpy(p - 4, &rel, 4);
            MemoryBarrier();
            *(volatile uint16_t*)p = 0xF9EB; // jmp short -7 -> p-5

            VirtualProtect(p - 5, 7, oldProt, &oldProt);
            FlushInstructionCache(GetCurrentProcess(), p - 5, 7);
            InterlockedExchange(&g_detourInstalled, 1);
            snprintf(g_detourStatus, sizeof(g_detourStatus), "hotpatch-OK(addr=0x%08lX pad=%s)",
                (unsigned long)(uintptr_t)fn, padNop ? "NOP" : "CC");
            StartupLog("Detour d3d9::SetTexture hotpatch OK! addr=0x%08lX pad=%s",
                (unsigned long)(uintptr_t)fn, padNop ? "NOP" : "CC");
            return;
        }
        snprintf(g_detourStatus, sizeof(g_detourStatus), "fail(VirtualProtect)");
        StartupLog("Detour d3d9::SetTexture GAGAL VirtualProtect addr=0x%08lX", (unsigned long)(uintptr_t)fn);
        return;
    }

    char hex[64]{};
    size_t pos = 0;
    for (int i = -5; i < 11 && pos + 4 < sizeof(hex); ++i) {
        pos += (size_t)snprintf(hex + pos, sizeof(hex) - pos, "%02X ", p[i]);
    }
    snprintf(g_detourStatus, sizeof(g_detourStatus), "skip(non-hotpatch: %s)", hex);
    StartupLog("Detour d3d9::SetTexture dilewati (bukan hotpatch) addr=0x%08lX bytes=[%s]",
        (unsigned long)(uintptr_t)fn, hex);
}

static void InspectDrawCall(
    IDirect3DDevice9* dev, int hi, bool isIndexed, UINT primCount, UINT numVerts, void* retAddr) {
    if (!g_capturing || !dev) return;
    InterlockedIncrement(&g_dipInspected);

    for (DWORD s = 0; s < 2; ++s) {
        IDirect3DBaseTexture9* bt = nullptr;
        if (FAILED(dev->GetTexture(s, &bt)) || !bt) continue;

        if (bt->GetType() != D3DRTYPE_TEXTURE) {
            bt->Release();
            continue;
        }

        IDirect3DTexture9* tex = nullptr;
        if (FAILED(bt->QueryInterface(__uuidof(IDirect3DTexture9), (void**)&tex)) || !tex) {
            bt->Release();
            continue;
        }

        int rtIdx = -1;
        bool needDetails = false;
        EnterCriticalSection(&g_cs);
        rtIdx = FindTrackedRTIdxUnlocked((uintptr_t)tex);
        if (rtIdx < 0 && (uintptr_t)bt != (uintptr_t)tex) {
            rtIdx = FindTrackedRTIdxUnlocked((uintptr_t)bt);
        }
        if (rtIdx >= 0) {
            RTRec& r = g_rtList[rtIdx];
            needDetails = !r.seenInDIP;
            r.seenInDIP = true;
            r.dipCalls++;
            if (hi >= 0 && hi < MAX_VTBL_HOOKS) r.dipHiMask |= (1u << hi);
            if (s < 16) r.dipStageMask |= (1u << s);
        }
        LeaveCriticalSection(&g_cs);

        if (rtIdx >= 0 && needDetails) {
            IDirect3DPixelShader9* ps = nullptr;
            IDirect3DVertexShader9* vs = nullptr;
            IDirect3DVertexDeclaration9* vd = nullptr;
            dev->GetPixelShader(&ps);
            dev->GetVertexShader(&vs);
            dev->GetVertexDeclaration(&vd);

            DWORD ab = 0, sb = 0, db = 0, at = 0, ar = 0, af = 0, ze = 0, zw = 0, tf = 0, fg = 0, fvf = 0;
            DWORD cop = 0, aop = 0, ca1 = 0, ca2 = 0, aa1 = 0, aa2 = 0;
            dev->GetRenderState(D3DRS_ALPHABLENDENABLE, &ab);
            dev->GetRenderState(D3DRS_SRCBLEND, &sb);
            dev->GetRenderState(D3DRS_DESTBLEND, &db);
            dev->GetRenderState(D3DRS_ALPHATESTENABLE, &at);
            dev->GetRenderState(D3DRS_ALPHAREF, &ar);
            dev->GetRenderState(D3DRS_ALPHAFUNC, &af);
            dev->GetRenderState(D3DRS_ZENABLE, &ze);
            dev->GetRenderState(D3DRS_ZWRITEENABLE, &zw);
            dev->GetRenderState(D3DRS_TEXTUREFACTOR, &tf);
            dev->GetRenderState(D3DRS_FOGENABLE, &fg);
            dev->GetFVF(&fvf);
            dev->GetTextureStageState(0, D3DTSS_COLOROP, &cop);
            dev->GetTextureStageState(0, D3DTSS_ALPHAOP, &aop);
            dev->GetTextureStageState(0, D3DTSS_COLORARG1, &ca1);
            dev->GetTextureStageState(0, D3DTSS_COLORARG2, &ca2);
            dev->GetTextureStageState(0, D3DTSS_ALPHAARG1, &aa1);
            dev->GetTextureStageState(0, D3DTSS_ALPHAARG2, &aa2);

            uintptr_t st1Ptr = 0;
            UINT st1W = 0, st1H = 0;
            DWORD st1Fmt = 0;
            if (s == 0) {
                IDirect3DBaseTexture9* bt1 = nullptr;
                if (SUCCEEDED(dev->GetTexture(1, &bt1)) && bt1) {
                    st1Ptr = (uintptr_t)bt1;
                    if (bt1->GetType() == D3DRTYPE_TEXTURE) {
                        IDirect3DTexture9* t1 = nullptr;
                        if (SUCCEEDED(bt1->QueryInterface(__uuidof(IDirect3DTexture9), (void**)&t1)) && t1) {
                            D3DSURFACE_DESC d1{};
                            if (SUCCEEDED(t1->GetLevelDesc(0, &d1))) {
                                st1W = d1.Width;
                                st1H = d1.Height;
                                st1Fmt = (DWORD)d1.Format;
                            }
                            t1->Release();
                        }
                    }
                    bt1->Release();
                }
            }

            EnterCriticalSection(&g_cs);
            if (rtIdx < (int)g_rtList.size()) {
                RTRec& r = g_rtList[rtIdx];
                r.dipIsIndexed  = isIndexed;
                r.dipPrimCount  = primCount;
                r.dipNumVerts   = numVerts;
                r.dipPsPtr      = (uintptr_t)ps;
                r.dipVsPtr      = (uintptr_t)vs;
                r.dipHasVDecl   = (vd != nullptr);
                r.dipAlphaBlend = ab;
                r.dipSrcBlend   = sb;
                r.dipDstBlend   = db;
                r.dipAlphaTest  = at;
                r.dipAlphaRef   = ar;
                r.dipAlphaFunc  = af;
                r.dipZEnable    = ze;
                r.dipZWrite     = zw;
                r.dipTFactor    = tf;
                r.dipFog        = fg;
                r.dipFVF        = fvf;
                r.dipColorOp0   = cop;
                r.dipAlphaOp0   = aop;
                r.dipColorArg10 = ca1;
                r.dipColorArg20 = ca2;
                r.dipAlphaArg10 = aa1;
                r.dipAlphaArg20 = aa2;
                r.dipSt1Ptr     = st1Ptr;
                r.dipSt1W       = st1W;
                r.dipSt1H       = st1H;
                r.dipSt1Fmt     = st1Fmt;
                GetModuleAndOffset(retAddr, r.dipCaller, sizeof(r.dipCaller));
            }
            LeaveCriticalSection(&g_cs);

            if (ps) ps->Release();
            if (vs) vs->Release();
            if (vd) vd->Release();
        } else if (rtIdx < 0) {
            D3DSURFACE_DESC desc{};
            if (SUCCEEDED(tex->GetLevelDesc(0, &desc))) {
                DWORD fmt = (DWORD)desc.Format;
                bool interesting = ((desc.Usage & D3DUSAGE_RENDERTARGET) != 0 && !IsFloatOrDepthFmt(fmt)) ||
                                   ((desc.Width == 512 && (desc.Height == 128 || desc.Height == 256 || desc.Height == 512)) && fmt <= 200) ||
                                   (desc.Width == 128 && desc.Height == 64 && fmt <= 200) ||
                                   (desc.Width == 128 && desc.Height == 16 && fmt <= 200);
                if (interesting) {
                    bool exists = false;
                    EnterCriticalSection(&g_cs);
                    for (int i = 0; i < g_dipExtraCount; ++i) {
                        if (g_dipExtra[i].ptr == (uintptr_t)tex && g_dipExtra[i].stage == s) {
                            g_dipExtra[i].calls++;
                            exists = true;
                            break;
                        }
                    }
                    LeaveCriticalSection(&g_cs);

                    if (!exists) {
                        IDirect3DPixelShader9* ps = nullptr;
                        IDirect3DVertexShader9* vs = nullptr;
                        dev->GetPixelShader(&ps);
                        dev->GetVertexShader(&vs);
                        bool hasPS = (ps != nullptr);
                        bool hasVS = (vs != nullptr);
                        if (ps) ps->Release();
                        if (vs) vs->Release();

                        EnterCriticalSection(&g_cs);
                        bool exists2 = false;
                        for (int i = 0; i < g_dipExtraCount; ++i) {
                            if (g_dipExtra[i].ptr == (uintptr_t)tex && g_dipExtra[i].stage == s) {
                                g_dipExtra[i].calls++;
                                exists2 = true;
                                break;
                            }
                        }
                        if (!exists2 && g_dipExtraCount < MAX_DIP_EXTRA) {
                            DipExtraRec& de = g_dipExtra[g_dipExtraCount++];
                            memset(&de, 0, sizeof(de));
                            de.ptr   = (uintptr_t)tex;
                            de.stage = s;
                            de.calls = 1;
                            de.w     = desc.Width;
                            de.h     = desc.Height;
                            de.fmt   = fmt;
                            de.usage = desc.Usage;
                            de.pool  = (DWORD)desc.Pool;
                            de.hasPS = hasPS;
                            de.hasVS = hasVS;
                            GetModuleAndOffset(retAddr, de.caller, sizeof(de.caller));
                        }
                        LeaveCriticalSection(&g_cs);
                    }
                }
            }
        }

        tex->Release();
        bt->Release();
    }
}

static HRESULT WINAPI Hook_Reset(IDirect3DDevice9* dev, D3DPRESENT_PARAMETERS* pPP) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origReset) return D3DERR_INVALIDCALL;
    ReleaseAllTrackedRTs();
    InterlockedExchange(&g_texProbedMask, 0);
    g_d3d9DevPtr = 0;
    StartupLog("Reset dipanggil -> tracked RT dilepas aman");
    return hk->origReset(dev, pPP);
}

static HRESULT WINAPI Hook_CreateTexture(
    IDirect3DDevice9* dev, UINT w, UINT h, UINT levels, DWORD usage,
    D3DFORMAT fmt, D3DPOOL pool, IDirect3DTexture9** ppTex, HANDLE* pShared) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origCreateTexture) return D3DERR_INVALIDCALL;
    InterlockedIncrement(&hk->ctHits);
    return hk->origCreateTexture(dev, w, h, levels, usage, fmt, pool, ppTex, pShared);
}

static HRESULT WINAPI Hook_UpdateSurface(
    IDirect3DDevice9* dev, IDirect3DSurface9* pSrc, const RECT* pSR,
    IDirect3DSurface9* pDst, const POINT* pDP) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origUpdateSurface) return D3DERR_INVALIDCALL;
    if (g_capturing) InterlockedIncrement(&hk->fUpdSurfHits);
    return hk->origUpdateSurface(dev, pSrc, pSR, pDst, pDP);
}

static HRESULT WINAPI Hook_UpdateTexture(
    IDirect3DDevice9* dev, IDirect3DBaseTexture9* pSrc, IDirect3DBaseTexture9* pDst) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origUpdateTexture) return D3DERR_INVALIDCALL;
    if (g_capturing) InterlockedIncrement(&hk->fUpdTexHits);
    return hk->origUpdateTexture(dev, pSrc, pDst);
}

static HRESULT WINAPI Hook_StretchRect(
    IDirect3DDevice9* dev, IDirect3DSurface9* pSrc, const RECT* pSR,
    IDirect3DSurface9* pDst, const RECT* pDR, D3DTEXTUREFILTERTYPE filter) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origStretchRect) return D3DERR_INVALIDCALL;
    if (g_capturing) InterlockedIncrement(&hk->fStretchHits);
    return hk->origStretchRect(dev, pSrc, pSR, pDst, pDR, filter);
}

static HRESULT WINAPI Hook_CreateStateBlock(
    IDirect3DDevice9* dev, D3DSTATEBLOCKTYPE type, IDirect3DStateBlock9** ppSB) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origCreateSB) return D3DERR_INVALIDCALL;
    if (g_capturing) InterlockedIncrement(&hk->fCreateSBHits);
    return hk->origCreateSB(dev, type, ppSB);
}

static HRESULT WINAPI Hook_EndStateBlock(
    IDirect3DDevice9* dev, IDirect3DStateBlock9** ppSB) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origEndSB) return D3DERR_INVALIDCALL;
    if (g_capturing) InterlockedIncrement(&hk->fEndSBHits);
    return hk->origEndSB(dev, ppSB);
}

static HRESULT WINAPI Hook_SetRenderTarget(IDirect3DDevice9* dev, DWORD idx, IDirect3DSurface9* pRT) {
    int hi = -1;
    VtblHook* hk = FindHook(dev, &hi);
    if (!hk || !hk->origSetRT) return D3DERR_INVALIDCALL;

    InterlockedIncrement(&hk->rtHits);

    if (idx == 0 && pRT) {
        D3DSURFACE_DESC sdesc{};
        if (SUCCEEDED(pRT->GetDesc(&sdesc))) {
            DWORD fmt = (DWORD)sdesc.Format;
            if (!IsFloatOrDepthFmt(fmt) &&
                sdesc.Width >= 16 && sdesc.Height >= 16 &&
                sdesc.Width <= 1024 && sdesc.Height <= 1024 &&
                (sdesc.Format == D3DFMT_A8R8G8B8 || sdesc.Format == D3DFMT_X8R8G8B8)) {
                IDirect3DTexture9* tex = nullptr;
                if (SUCCEEDED(pRT->GetContainer(__uuidof(IDirect3DTexture9), (void**)&tex)) && tex) {
                    IDirect3DPixelShader9* ps = nullptr;
                    IDirect3DVertexShader9* vs = nullptr;
                    dev->GetPixelShader(&ps);
                    dev->GetVertexShader(&vs);
                    bool hasPS = (ps != nullptr);
                    bool hasVS = (vs != nullptr);
                    if (ps) ps->Release();
                    if (vs) vs->Release();

                    void* retAddr = GET_RETADDR();
                    DWORD tick = GetTickCount();
                    bool keepRef = false;
                    EnterCriticalSection(&g_cs);
                    int found = FindTrackedRTIdxUnlocked((uintptr_t)tex);
                    if (found >= 0) {
                        RTRec& r = g_rtList[found];
                        r.hiMask |= (1u << hi);
                        r.hitCount++;
                        r.lastTick = tick;
                        r.lastPS = hasPS;
                        r.lastVS = hasVS;
                    } else if (g_rtList.size() < 64) {
                        D3DSURFACE_DESC tdesc = sdesc;
                        tex->GetLevelDesc(0, &tdesc);
                        RTRec rec{};
                        rec.tex      = tex;
                        rec.ptr      = (uintptr_t)tex;
                        rec.desc     = tdesc;
                        rec.levels   = tex->GetLevelCount();
                        rec.hiMask   = (1u << hi);
                        rec.hitCount = 1;
                        rec.lastTick = tick;
                        rec.lastPS   = hasPS;
                        rec.lastVS   = hasVS;
                        GetObjMod(tex, rec.tMod, sizeof(rec.tMod));
                        GetModuleAndOffset(retAddr, rec.rtCaller, sizeof(rec.rtCaller));
                        g_rtList.push_back(rec);
                        keepRef = true;
                    }
                    LeaveCriticalSection(&g_cs);

                    if (keepRef) {
                        ProbeDeviceFromSurf(pRT, "rt-GetDevice");
                        ProbeDeviceFromTex(tex, "rtTex-GetDevice");
                    } else {
                        tex->Release();
                    }
                }
            }
        }
    }

    return hk->origSetRT(dev, idx, pRT);
}

static HRESULT WINAPI Hook_DrawPrimitive(IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, UINT startV, UINT primCount) {
    int hi = -1;
    VtblHook* hk = FindHook(dev, &hi);
    if (!hk || !hk->origDP) return D3DERR_INVALIDCALL;
    if (g_capturing) {
        InterlockedIncrement(&hk->fDpHits);
        InspectDrawCall(dev, hi, false, primCount, 0, GET_RETADDR());
    }
    return hk->origDP(dev, pt, startV, primCount);
}

static HRESULT WINAPI Hook_DrawIndexedPrimitive(
    IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, INT baseV, UINT minV, UINT numV, UINT startI, UINT primCount) {
    int hi = -1;
    VtblHook* hk = FindHook(dev, &hi);
    if (!hk || !hk->origDIP) return D3DERR_INVALIDCALL;
    if (g_capturing) {
        InterlockedIncrement(&hk->fDipHits);
        InspectDrawCall(dev, hi, true, primCount, numV, GET_RETADDR());
    }
    return hk->origDIP(dev, pt, baseV, minV, numV, startI, primCount);
}

static HRESULT WINAPI Hook_DrawPrimitiveUP(
    IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, UINT primCount, const void* vData, UINT stride) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origDPUP) return D3DERR_INVALIDCALL;
    if (g_capturing) InterlockedIncrement(&hk->fDpupHits);
    return hk->origDPUP(dev, pt, primCount, vData, stride);
}

static HRESULT WINAPI Hook_DrawIndexedPrimitiveUP(
    IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, UINT minV, UINT numV, UINT primCount,
    const void* iData, D3DFORMAT iFmt, const void* vData, UINT stride) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origDIPUP) return D3DERR_INVALIDCALL;
    if (g_capturing) InterlockedIncrement(&hk->fDipupHits);
    return hk->origDIPUP(dev, pt, minV, numV, primCount, iData, iFmt, vData, stride);
}

static HRESULT WINAPI Hook_SetTexture(IDirect3DDevice9* dev, DWORD stage, IDirect3DBaseTexture9* pTex) {
    int hi = -1;
    VtblHook* hk = FindHook(dev, &hi);
    if (!hk || !hk->origSetTexture) return D3DERR_INVALIDCALL;

    DepthGuard dg(g_tlsStDepth);
    LONG sm  = g_stripMode;
    bool cap = g_capturing;

    if (cap) {
        InterlockedIncrement(&hk->fStHits);
        if (dg.isTop) InterlockedIncrement(&hk->fDirectStHits);
    }

    if (pTex && hi >= 0 && hi < MAX_VTBL_HOOKS) {
        LONG bit = (1L << hi);
        if ((g_texProbedMask & bit) == 0 && IsReadablePtr(pTex, sizeof(void*))) {
            g_texProbedMask |= bit;
            ProbeDeviceFromTex(pTex, "stTex-GetDevice");
        }
    }

    if ((cap || sm != 0) && pTex && IsReadablePtr(pTex, sizeof(void*))) {
        D3DRESOURCETYPE rt = pTex->GetType();
        if (rt != D3DRTYPE_TEXTURE) {
            if (cap) InterlockedIncrement(&g_skipNonTex);
        } else {
            IDirect3DTexture9* tex = nullptr;
            if (FAILED(pTex->QueryInterface(__uuidof(IDirect3DTexture9), (void**)&tex)) || !tex) {
                if (cap) InterlockedIncrement(&g_skipQIFail);
            } else {
                D3DSURFACE_DESC desc{};
                if (FAILED(tex->GetLevelDesc(0, &desc))) {
                    if (cap) InterlockedIncrement(&g_skipDescFail);
                    tex->Release();
                } else {
                    DWORD fmt     = (DWORD)desc.Format;
                    bool isFourCC = (fmt > 200);
                    bool isFloat  = IsFloatOrDepthFmt(fmt);
                    bool isRT     = (desc.Usage & D3DUSAGE_RENDERTARGET) != 0;

                    int rtIdxChecked = -1;
                    bool isMatTextRT = false;
                    if (cap || sm == 3) {
                        EnterCriticalSection(&g_cs);
                        rtIdxChecked = FindTrackedRTIdxUnlocked((uintptr_t)tex);
                        if (rtIdxChecked >= 0 && sm == 3) {
                            isMatTextRT = IsMatTextCandidateRTUnlocked(rtIdxChecked);
                        }
                        if (cap && !isFloat) {
                            if (rtIdxChecked >= 0) {
                                g_rtList[rtIdxChecked].seenInFrameST = true;
                                g_rtList[rtIdxChecked].stMask |= (1u << hi);
                                if (dg.isTop) g_rtList[rtIdxChecked].stDirMask |= (1u << hi);
                                InterlockedIncrement(&g_rtSetTexMatch);
                            }
                            auto& vec = isFourCC ? g_fourcc : g_uncomp;
                            size_t capMax = isFourCC ? 256 : 192;
                            auto it = std::find_if(vec.begin(), vec.end(),
                                [tex](const TexRec& e) { return e.ptr == (uintptr_t)tex; });
                            if (it != vec.end()) {
                                it->hiMask |= (1u << hi);
                                if (dg.isTop) it->directMask |= (1u << hi);
                                it->hitCount++;
                                if (it->rtIdx < 0 && rtIdxChecked >= 0) it->rtIdx = rtIdxChecked;
                            } else if (vec.size() < capMax) {
                                LeaveCriticalSection(&g_cs);
                                IDirect3DPixelShader9* ps = nullptr;
                                IDirect3DVertexShader9* vs = nullptr;
                                dev->GetPixelShader(&ps);
                                dev->GetVertexShader(&vs);
                                bool hasPS = (ps != nullptr);
                                bool hasVS = (vs != nullptr);
                                if (ps) ps->Release();
                                if (vs) vs->Release();

                                EnterCriticalSection(&g_cs);
                                auto it2 = std::find_if(vec.begin(), vec.end(),
                                    [tex](const TexRec& e) { return e.ptr == (uintptr_t)tex; });
                                if (it2 != vec.end()) {
                                    it2->hiMask |= (1u << hi);
                                    if (dg.isTop) it2->directMask |= (1u << hi);
                                    it2->hitCount++;
                                } else if (vec.size() < capMax) {
                                    int rtIdx2 = FindTrackedRTIdxUnlocked((uintptr_t)tex);
                                    TexRec tr{};
                                    tr.hiMask     = (1u << hi);
                                    tr.directMask = dg.isTop ? (1u << hi) : 0;
                                    tr.hitCount   = 1;
                                    tex->AddRef();
                                    tr.tex        = tex;
                                    tr.ptr        = (uintptr_t)tex;
                                    tr.desc       = desc;
                                    tr.levels     = tex->GetLevelCount();
                                    tr.stage      = stage;
                                    tr.hasPS      = hasPS;
                                    tr.hasVS      = hasVS;
                                    tr.rtIdx      = rtIdx2;
                                    GetObjMod(tex, tr.tMod, sizeof(tr.tMod));
                                    vec.push_back(tr);
                                }
                            }
                        } else if (cap && isFloat) {
                            InterlockedIncrement(&g_skipFloatFmt);
                        }
                        LeaveCriticalSection(&g_cs);
                    }

                    if (sm != 0) {
                        bool drop = false;
                        if (sm == 1 && stage == 0 && !isFourCC && !isRT && !isFloat) drop = true;
                        else if (sm == 2 && stage >= 1 && !isFourCC && !isRT && !isFloat) drop = true;
                        else if (sm == 3 && isMatTextRT) {
                            drop = true;
                            InterlockedIncrement(&g_hookMode3Drops);
                        } else if (sm == 4 && !isFourCC && !isRT && !isFloat &&
                                   desc.Width == 128 && desc.Height == 16) drop = true;

                        if (drop) {
                            tex->Release();
                            return hk->origSetTexture(dev, stage, nullptr);
                        }
                    }
                    tex->Release();
                }
            }
        }
    }

    return hk->origSetTexture(dev, stage, pTex);
}

static HRESULT WINAPI Hook_EndScene(IDirect3DDevice9* dev) {
    int hi = -1;
    VtblHook* hk = FindHook(dev, &hi);
    if (!hk || !hk->origEndScene) return D3DERR_INVALIDCALL;

    LONG hits = InterlockedIncrement(&hk->esHits);
    if (hits == 1) {
        StartupLog("First EndScene hit [h%d]! dev=0x%08lX owner=%s",
            hi, (unsigned long)(uintptr_t)dev, hk->esMod);
    }

    if ((DWORD)(uintptr_t)dev == (DWORD)g_activeDev) {
        if (g_capturing) {
            g_capturing = false;
            CreateDirectoryA("mattext_dump", nullptr);
            DeleteOldV6Bmps();

            IDirect3DSurface9* bb = nullptr;
            if (SUCCEEDED(dev->GetBackBuffer(0, 0, D3DBACKBUFFER_TYPE_MONO, &bb)) && bb) {
                D3DSURFACE_DESC bd{};
                if (SUCCEEDED(bb->GetDesc(&bd)) && bd.Width > 0 && bd.Height > 0) {
                    InterlockedExchange(&g_bbW, (LONG)bd.Width);
                    InterlockedExchange(&g_bbH, (LONG)bd.Height);
                }
                ProbeDeviceFromSurf(bb, "bb-GetDevice");
                bb->Release();
            }
            IDirect3DSurface9* rt0 = nullptr;
            if (SUCCEEDED(dev->GetRenderTarget(0, &rt0)) && rt0) {
                ProbeDeviceFromSurf(rt0, "rt0-GetDevice");
                rt0->Release();
            }

            uintptr_t currD3d9Vtbl = 0;
            if (g_d3d9DevPtr && IsReadablePtr((void*)g_d3d9DevPtr, sizeof(void*))) {
                currD3d9Vtbl = (uintptr_t)(*(void**)g_d3d9DevPtr);
            }

            std::vector<RTRec>  localRTs;
            std::vector<TexRec> localUncomp;
            std::vector<TexRec> localFourcc;
            std::vector<BypassRec> localBypasses;
            std::vector<DipExtraRec> localDipExtra;

            EnterCriticalSection(&g_cs);
            localRTs = g_rtList;
            for (auto& r : localRTs) {
                if (r.tex) r.tex->AddRef();
            }
            localUncomp = std::move(g_uncomp);
            localFourcc = std::move(g_fourcc);
            g_uncomp.clear();
            g_fourcc.clear();
            for (int i = 0; i < g_bypassCount; ++i) localBypasses.push_back(g_bypasses[i]);
            for (int i = 0; i < g_dipExtraCount; ++i) localDipExtra.push_back(g_dipExtra[i]);
            LeaveCriticalSection(&g_cs);

            SYSTEMTIME st{};
            GetLocalTime(&st);

            FILE* log = fopen("mattext_dump\\log.txt", "w");
            int savedRT = 0, savedU = 0, savedDxt = 0;

            if (log) {
                fprintf(log, "=== DIAG v2.6 (%02u:%02u:%02u) ===\n", st.wHour, st.wMinute, st.wSecond);
                fprintf(log, "activeHook=h%d activeDev=0x%08lX curr 0xC97C28=0x%08lX bb=%ldx%ld stripMode=%ld\n",
                    hi, (unsigned long)(uintptr_t)dev, (unsigned long)*(DWORD*)0xC97C28,
                    (long)g_bbW, (long)g_bbH, (long)g_stripMode);
                fprintf(log, "d3d9Dev=0x%08lX origVtbl=0x%08lX currVtbl=0x%08lX swapped=%d\n",
                    (unsigned long)g_d3d9DevPtr, (unsigned long)g_d3d9OrigVtbl, (unsigned long)currD3d9Vtbl,
                    (g_d3d9OrigVtbl && currD3d9Vtbl && g_d3d9OrigVtbl != currD3d9Vtbl) ? 1 : 0);
                fprintf(log, "detour: %s | total=%ld bypass=%ld null=%ld mode3Drops(det=%ld hk=%ld) dipInspected=%ld\n",
                    g_detourStatus, (long)g_detourTotalCalls, (long)g_detourBypassCalls, (long)g_detourNullCalls,
                    (long)g_detourMode3Drops, (long)g_hookMode3Drops, (long)g_dipInspected);

                LONG hc = g_hookCount;
                for (LONG i = 0; i < hc; ++i) {
                    const auto& h = g_hooks[i];
                    fprintf(log,
                        "[h%ld] vtbl=0x%08lX esHits=%ld ctTotal=%ld rtTotal=%ld | CT=%s RT=%s ES=%s ST=%s DIP=%s | "
                        "frame: ST=%ld dirST=%ld DP=%ld DIP=%ld DPUP=%ld DIPUP=%ld updS=%ld updT=%ld str=%ld cSB=%ld eSB=%ld\n",
                        (long)i, (unsigned long)(uintptr_t)h.vtbl, (long)h.esHits, (long)h.ctHits, (long)h.rtHits,
                        h.ctMod, h.rtMod, h.esMod, h.stMod, h.dipMod,
                        (long)h.fStHits, (long)h.fDirectStHits, (long)h.fDpHits, (long)h.fDipHits,
                        (long)h.fDpupHits, (long)h.fDipupHits,
                        (long)h.fUpdSurfHits, (long)h.fUpdTexHits, (long)h.fStretchHits,
                        (long)h.fCreateSBHits, (long)h.fEndSBHits);
                }
                fprintf(log, "frame skipFloat=%ld skipNonTex=%ld skipQI=%ld skipDesc=%ld rtSetTexMatches=%ld\n\n",
                    (long)g_skipFloatFmt, (long)g_skipNonTex, (long)g_skipQIFail,
                    (long)g_skipDescFail, (long)g_rtSetTexMatch);

                fprintf(log, "--- Tracked SetRenderTarget non-float 16..1024 (%zu) ---\n", localRTs.size());
                for (size_t i = 0; i < localRTs.size(); ++i) {
                    auto& r = localRTs[i];
                    char fmtStr[16], rtMask[24], stMask[24], dirMask[24], detSt[32], dipSt[32], dipHi[24];
                    char path[140], err[64];
                    FormatToStr((DWORD)r.desc.Format, fmtStr, sizeof(fmtStr));
                    MaskToStr(r.hiMask, rtMask, sizeof(rtMask));
                    MaskToStr(r.stMask, stMask, sizeof(stMask));
                    MaskToStr(r.stDirMask, dirMask, sizeof(dirMask));
                    StageMaskToStr(r.detStageMask, detSt, sizeof(detSt));
                    StageMaskToStr(r.dipStageMask, dipSt, sizeof(dipSt));
                    MaskToStr(r.dipHiMask, dipHi, sizeof(dipHi));
                    ImgStats ist{};
                    snprintf(path, sizeof(path), "mattext_dump\\v6_rt_%02zu_%ux%u_f%s_%s.bmp",
                        i, r.desc.Width, r.desc.Height, fmtStr, rtMask);
                    bool ok = SaveTexAnyBmp(dev, r.tex, r.desc, path, &ist, err, sizeof(err));
                    if (ok) savedRT++;
                    fprintf(log,
                        "[RT %02zu] rt=%s rtCal=%s ptr=0x%08lX %ux%u fmt=%s u=0x%lX p=%lu hits=%lu tick=%lu "
                        "inST=%d(st=%s dir=%s) inDet=%d(byp=%d c=%lu s=%s cal=%s) inDIP=%d(hi=%s c=%lu s=%s) -> %s",
                        i, rtMask, r.rtCaller, (unsigned long)r.ptr, r.desc.Width, r.desc.Height,
                        fmtStr, (unsigned long)r.desc.Usage, (unsigned long)r.desc.Pool, r.hitCount, r.lastTick,
                        r.seenInFrameST ? 1 : 0, stMask, dirMask,
                        r.seenInDetour ? 1 : 0, r.detBypass ? 1 : 0, r.detCalls, detSt, r.detCaller[0] ? r.detCaller : "-",
                        r.seenInDIP ? 1 : 0, dipHi, r.dipCalls, dipSt,
                        ok ? path : err);
                    if (ok) {
                        fprintf(log, " [%s diffRgb=%lu A=%u..%u blk=%lu wht=%lu]",
                            ist.tag, ist.diffRgb, ist.minA, ist.maxA, ist.blackOpaque, ist.whiteOpaque);
                    }
                    fprintf(log, "\n");
                }

                fprintf(log, "\n--- Draw-time GetTexture details for Tracked RTs ---\n");
                int dipMatchedRTs = 0;
                for (size_t i = 0; i < localRTs.size(); ++i) {
                    auto& r = localRTs[i];
                    if (!r.seenInDIP) continue;
                    dipMatchedRTs++;
                    char st1Fmt[16];
                    FormatToStr(r.dipSt1Fmt, st1Fmt, sizeof(st1Fmt));
                    fprintf(log,
                        "[RT %02zu] %s prim=%u nv=%u cal=%s PS=0x%08lX VS=0x%08lX vd=%d fvf=0x%lX | "
                        "AB=%lu(%lu,%lu) AT=%lu(ref=%lu fn=%lu) Z=%lu ZW=%lu TF=0x%08lX FOG=%lu | "
                        "TSS0 cOp=%lu(a1=%lu,a2=%lu) aOp=%lu(a1=%lu,a2=%lu) | st1=0x%08lX(%ux%u f=%s)\n",
                        i, r.dipIsIndexed ? "DIP" : "DP", r.dipPrimCount, r.dipNumVerts, r.dipCaller,
                        (unsigned long)r.dipPsPtr, (unsigned long)r.dipVsPtr, r.dipHasVDecl ? 1 : 0, (unsigned long)r.dipFVF,
                        r.dipAlphaBlend, r.dipSrcBlend, r.dipDstBlend,
                        r.dipAlphaTest, r.dipAlphaRef, r.dipAlphaFunc,
                        r.dipZEnable, r.dipZWrite, (unsigned long)r.dipTFactor, r.dipFog,
                        r.dipColorOp0, r.dipColorArg10, r.dipColorArg20,
                        r.dipAlphaOp0, r.dipAlphaArg10, r.dipAlphaArg20,
                        (unsigned long)r.dipSt1Ptr, r.dipSt1W, r.dipSt1H, st1Fmt);
                }
                if (dipMatchedRTs == 0) fprintf(log, "(tidak ada tracked RT yang muncul di GetTexture saat DIP/DP)\n");

                fprintf(log, "\n--- Real d3d9::SetTexture BYPASS calls (depth==0) (%zu) ---\n", localBypasses.size());
                for (size_t i = 0; i < localBypasses.size(); ++i) {
                    const auto& b = localBypasses[i];
                    char fmtStr[16];
                    FormatToStr(b.fmt, fmtStr, sizeof(fmtStr));
                    fprintf(log, "[BYP %02zu] ptr=0x%08lX st=%lu calls=%lu %ux%u fmt=%s u=0x%lX p=%lu rtIdx=%d cal=%s\n",
                        i, (unsigned long)b.ptr, b.stage, b.calls, b.w, b.h, fmtStr,
                        (unsigned long)b.usage, (unsigned long)b.pool, b.rtIdx, b.caller);
                }

                fprintf(log, "\n--- DIP/DP extra RT/MaterialText candidates not in g_rtList (%zu) ---\n", localDipExtra.size());
                for (size_t i = 0; i < localDipExtra.size(); ++i) {
                    const auto& d = localDipExtra[i];
                    char fmtStr[16];
                    FormatToStr(d.fmt, fmtStr, sizeof(fmtStr));
                    fprintf(log, "[DX %02zu] ptr=0x%08lX st=%lu calls=%lu %ux%u fmt=%s u=0x%lX p=%lu PS=%d VS=%d cal=%s\n",
                        i, (unsigned long)d.ptr, d.stage, d.calls, d.w, d.h, fmtStr,
                        (unsigned long)d.usage, (unsigned long)d.pool, d.hasPS ? 1 : 0, d.hasVS ? 1 : 0, d.caller);
                }

                fprintf(log, "\n--- Uncompressed textures bound this frame (%zu) ---\n", localUncomp.size());
                for (size_t i = 0; i < localUncomp.size(); ++i) {
                    auto& e = localUncomp[i];
                    char fmtStr[16], maskStr[24], dirStr[24], path[140] = "-", err[64] = "";
                    FormatToStr((DWORD)e.desc.Format, fmtStr, sizeof(fmtStr));
                    MaskToStr(e.hiMask, maskStr, sizeof(maskStr));
                    MaskToStr(e.directMask, dirStr, sizeof(dirStr));
                    ImgStats ist{};
                    bool saved = false;
                    if (e.desc.Width >= 16 && e.desc.Height >= 16 && savedU < 80 &&
                        (e.desc.Format == D3DFMT_A8R8G8B8 || e.desc.Format == D3DFMT_X8R8G8B8)) {
                        snprintf(path, sizeof(path), "mattext_dump\\v6_u_%02zu_%ux%u_f%s_%s.bmp",
                            i, e.desc.Width, e.desc.Height, fmtStr, maskStr);
                        saved = SaveTexAnyBmp(dev, e.tex, e.desc, path, &ist, err, sizeof(err));
                        if (saved) savedU++;
                        else snprintf(path, sizeof(path), "%s", err);
                    }
                    fprintf(log,
                        "[U %02zu] m=%s dir=%s ptr=0x%08lX st=%lu calls=%lu %ux%u L=%lu fmt=%s "
                        "u=0x%lX p=%lu PS=%d VS=%d rtIdx=%d -> %s",
                        i, maskStr, dirStr, (unsigned long)e.ptr, e.stage, e.hitCount,
                        e.desc.Width, e.desc.Height, e.levels, fmtStr,
                        (unsigned long)e.desc.Usage, (unsigned long)e.desc.Pool,
                        e.hasPS ? 1 : 0, e.hasVS ? 1 : 0, e.rtIdx, path);
                    if (saved) {
                        fprintf(log, " [%s diffRgb=%lu A=%u..%u]", ist.tag, ist.diffRgb, ist.minA, ist.maxA);
                    }
                    fprintf(log, "\n");
                }

                fprintf(log, "\n--- FourCC / DXT summary: count=%zu (hanya simpan 10 pertama yang lockable) ---\n",
                    localFourcc.size());
                for (size_t i = 0; i < localFourcc.size() && savedDxt < 10; ++i) {
                    auto& e = localFourcc[i];
                    if (e.levels == 1 && e.desc.Width >= 16 && e.desc.Height >= 16) {
                        char fmtStr[16], path[140], err[64];
                        ImgStats ist{};
                        FormatToStr((DWORD)e.desc.Format, fmtStr, sizeof(fmtStr));
                        snprintf(path, sizeof(path), "mattext_dump\\v6_dxt_%03zu_%s_%ux%u_L%lu.bmp",
                            i, fmtStr, e.desc.Width, e.desc.Height, e.levels);
                        if (SaveTexAnyBmp(dev, e.tex, e.desc, path, &ist, err, sizeof(err))) {
                            fprintf(log, "[D %03zu] st=%lu calls=%lu %ux%u %s -> %s [%s diffRgb=%lu]\n",
                                i, e.stage, e.hitCount, e.desc.Width, e.desc.Height, fmtStr, path, ist.tag, ist.diffRgb);
                            savedDxt++;
                        }
                    }
                }
                fclose(log);
            }

            for (auto& r : localRTs) {
                if (r.tex) r.tex->Release();
            }
            for (auto& e : localUncomp) e.tex->Release();
            for (auto& e : localFourcc) e.tex->Release();

            LONG dn = InterlockedIncrement(&g_dumpsDone);
            StartupLog("Dump #%ld selesai [h%d]: hooks=%ld rt=%zu(saved=%d) detByp=%zu dipExtra=%zu dipRT=%d",
                (long)dn, hi, (long)g_hookCount, localRTs.size(), savedRT, localBypasses.size(),
                localDipExtra.size(), dipMatchedRTs);
            Beep(880, 120);
        } else if (InterlockedCompareExchange(&g_triggerCapture, 0, 1) == 1) {
            LONG hc = g_hookCount;
            for (LONG i = 0; i < hc; ++i) {
                g_hooks[i].fStHits       = 0;
                g_hooks[i].fDirectStHits = 0;
                g_hooks[i].fDpHits       = 0;
                g_hooks[i].fDipHits      = 0;
                g_hooks[i].fDpupHits     = 0;
                g_hooks[i].fDipupHits    = 0;
                g_hooks[i].fUpdSurfHits  = 0;
                g_hooks[i].fUpdTexHits   = 0;
                g_hooks[i].fStretchHits  = 0;
                g_hooks[i].fCreateSBHits = 0;
                g_hooks[i].fEndSBHits    = 0;
            }
            EnterCriticalSection(&g_cs);
            for (auto& r : g_rtList) {
                r.seenInFrameST = false;
                r.stMask        = 0;
                r.stDirMask     = 0;
                r.seenInDetour  = false;
                r.detBypass     = false;
                r.detCalls      = 0;
                r.detStageMask  = 0;
                r.detCaller[0]  = '\0';
                r.seenInDIP     = false;
                r.dipCalls      = 0;
                r.dipHiMask     = 0;
                r.dipStageMask  = 0;
                r.dipCaller[0]  = '\0';
            }
            g_bypassCount   = 0;
            g_dipExtraCount = 0;
            LeaveCriticalSection(&g_cs);
            g_skipFloatFmt      = 0;
            g_skipNonTex        = 0;
            g_skipQIFail        = 0;
            g_skipDescFail      = 0;
            g_rtSetTexMatch     = 0;
            g_detourTotalCalls  = 0;
            g_detourBypassCalls = 0;
            g_detourNullCalls   = 0;
            g_detourMode3Drops  = 0;
            g_hookMode3Drops    = 0;
            g_dipInspected      = 0;
            g_capturing         = true;
        }
    }

    return hk->origEndScene(dev);
}

static bool PatchSlot(void** vtbl, int idx, void* hookFn) {
    if (vtbl[idx] == hookFn) return true;
    DWORD oldProt = 0;
    if (VirtualProtect(&vtbl[idx], sizeof(void*), PAGE_EXECUTE_READWRITE, &oldProt)) {
        vtbl[idx] = hookFn;
        VirtualProtect(&vtbl[idx], sizeof(void*), oldProt, &oldProt);
        return true;
    }
    return false;
}

static int InstallVtblHook(IDirect3DDevice9* dev, const char* tag) {
    if (!IsReadablePtr(dev, sizeof(void*))) return -1;
    void** vtbl = *(void***)dev;
    if (!IsReadablePtr(vtbl, 85 * sizeof(void*))) return -1;

    EnterCriticalSection(&g_hookCs);

    LONG count = g_hookCount;
    for (LONG i = 0; i < count; ++i) {
        if (g_hooks[i].vtbl == vtbl) {
            LeaveCriticalSection(&g_hookCs);
            return (int)i;
        }
    }
    if (count >= MAX_VTBL_HOOKS) {
        LeaveCriticalSection(&g_hookCs);
        return -1;
    }

    VtblHook& hk = g_hooks[count];
    memset(&hk, 0, sizeof(hk));
    hk.vtbl = vtbl;

    void* origRST   = (vtbl[16] == (void*)&Hook_Reset && count > 0)                  ? (void*)g_hooks[0].origReset         : vtbl[16];
    void* origCT    = (vtbl[23] == (void*)&Hook_CreateTexture && count > 0)          ? (void*)g_hooks[0].origCreateTexture : vtbl[23];
    void* origUS    = (vtbl[30] == (void*)&Hook_UpdateSurface && count > 0)          ? (void*)g_hooks[0].origUpdateSurface : vtbl[30];
    void* origUT    = (vtbl[31] == (void*)&Hook_UpdateTexture && count > 0)          ? (void*)g_hooks[0].origUpdateTexture : vtbl[31];
    void* origSTR   = (vtbl[34] == (void*)&Hook_StretchRect && count > 0)            ? (void*)g_hooks[0].origStretchRect   : vtbl[34];
    void* origRT    = (vtbl[37] == (void*)&Hook_SetRenderTarget && count > 0)        ? (void*)g_hooks[0].origSetRT         : vtbl[37];
    void* origES    = (vtbl[42] == (void*)&Hook_EndScene && count > 0)               ? (void*)g_hooks[0].origEndScene      : vtbl[42];
    void* origCSB   = (vtbl[59] == (void*)&Hook_CreateStateBlock && count > 0)       ? (void*)g_hooks[0].origCreateSB      : vtbl[59];
    void* origESB   = (vtbl[61] == (void*)&Hook_EndStateBlock && count > 0)          ? (void*)g_hooks[0].origEndSB         : vtbl[61];
    void* origST    = (vtbl[65] == (void*)&Hook_SetTexture && count > 0)             ? (void*)g_hooks[0].origSetTexture    : vtbl[65];
    void* origDP    = (vtbl[81] == (void*)&Hook_DrawPrimitive && count > 0)          ? (void*)g_hooks[0].origDP            : vtbl[81];
    void* origDIP   = (vtbl[82] == (void*)&Hook_DrawIndexedPrimitive && count > 0)   ? (void*)g_hooks[0].origDIP           : vtbl[82];
    void* origDPUP  = (vtbl[83] == (void*)&Hook_DrawPrimitiveUP && count > 0)        ? (void*)g_hooks[0].origDPUP          : vtbl[83];
    void* origDIPUP = (vtbl[84] == (void*)&Hook_DrawIndexedPrimitiveUP && count > 0) ? (void*)g_hooks[0].origDIPUP         : vtbl[84];

    hk.origReset         = (ResetFn)origRST;
    hk.origCreateTexture = (CreateTextureFn)origCT;
    hk.origUpdateSurface = (UpdateSurfaceFn)origUS;
    hk.origUpdateTexture = (UpdateTextureFn)origUT;
    hk.origStretchRect   = (StretchRectFn)origSTR;
    hk.origSetRT         = (SetRenderTargetFn)origRT;
    hk.origEndScene      = (EndSceneFn)origES;
    hk.origCreateSB      = (CreateStateBlockFn)origCSB;
    hk.origEndSB         = (EndStateBlockFn)origESB;
    hk.origSetTexture    = (SetTextureFn)origST;
    hk.origDP            = (DrawPrimitiveFn)origDP;
    hk.origDIP           = (DrawIndexedPrimitiveFn)origDIP;
    hk.origDPUP          = (DrawPrimitiveUPFn)origDPUP;
    hk.origDIPUP         = (DrawIndexedPrimitiveUPFn)origDIPUP;

    GetOwnerModule(origCT,  hk.ctMod,  sizeof(hk.ctMod));
    GetOwnerModule(origRT,  hk.rtMod,  sizeof(hk.rtMod));
    GetOwnerModule(origES,  hk.esMod,  sizeof(hk.esMod));
    GetOwnerModule(origST,  hk.stMod,  sizeof(hk.stMod));
    GetOwnerModule(origDIP, hk.dipMod, sizeof(hk.dipMod));

    bool isD3d9Real = (_stricmp(hk.stMod, "d3d9.dll") == 0);
    if (isD3d9Real && g_d3d9DevPtr == 0) {
        g_d3d9DevPtr   = (uintptr_t)dev;
        g_d3d9OrigVtbl = (uintptr_t)vtbl;
    }

    MemoryBarrier();
    InterlockedExchange(&g_hookCount, count + 1);

    PatchSlot(vtbl, 16, (void*)&Hook_Reset);
    PatchSlot(vtbl, 23, (void*)&Hook_CreateTexture);
    PatchSlot(vtbl, 30, (void*)&Hook_UpdateSurface);
    PatchSlot(vtbl, 31, (void*)&Hook_UpdateTexture);
    PatchSlot(vtbl, 34, (void*)&Hook_StretchRect);
    PatchSlot(vtbl, 37, (void*)&Hook_SetRenderTarget);
    PatchSlot(vtbl, 59, (void*)&Hook_CreateStateBlock);
    PatchSlot(vtbl, 61, (void*)&Hook_EndStateBlock);
    bool stOk = PatchSlot(vtbl, 65, (void*)&Hook_SetTexture);
    PatchSlot(vtbl, 81, (void*)&Hook_DrawPrimitive);
    PatchSlot(vtbl, 82, (void*)&Hook_DrawIndexedPrimitive);
    PatchSlot(vtbl, 83, (void*)&Hook_DrawPrimitiveUP);
    PatchSlot(vtbl, 84, (void*)&Hook_DrawIndexedPrimitiveUP);
    PatchSlot(vtbl, 42, (void*)&Hook_EndScene);

    LeaveCriticalSection(&g_hookCs);

    StartupLog("Patched [h%ld] (%s) dev=0x%08lX vtbl=0x%08lX stOk=%d | CT=%s RT=%s ES=%s ST=%s DIP=%s",
        (long)count, tag, (unsigned long)(uintptr_t)dev, (unsigned long)(uintptr_t)vtbl, stOk ? 1 : 0,
        hk.ctMod, hk.rtMod, hk.esMod, hk.stMod, hk.dipMod);

    if (isD3d9Real) {
        InstallRealSetTextureDetour(origST);
    }
    return (int)count;
}

static DWORD WINAPI InitThread(LPVOID) {
    InitializeCriticalSection(&g_cs);
    InitializeCriticalSection(&g_logCs);
    InitializeCriticalSection(&g_hookCs);
    g_tlsStDepth = TlsAlloc();
    g_csReady = true;

    CreateDirectoryA("mattext_dump", nullptr);
    DeleteFileA("mattext_dump\\startup.txt");

    char cwd[MAX_PATH]{};
    GetCurrentDirectoryA(MAX_PATH, cwd);
    StartupLog("=== mattext_diag v2.6 loaded === cwd=%s tls=%lu", cwd, (unsigned long)g_tlsStDepth);

    IDirect3DDevice9* dev = nullptr;
    for (int i = 0; i < 600; ++i) {
        dev = *(IDirect3DDevice9**)0xC97C28;
        if (dev) break;
        Sleep(100);
    }
    if (!dev) {
        StartupLog("GAGAL: 0xC97C28 tetap NULL");
        return 0;
    }

    Sleep(1500);
    DWORD currDev = *(DWORD*)0xC97C28;
    if (currDev) {
        int hi = InstallVtblHook((IDirect3DDevice9*)currDev, "init");
        if (hi >= 0) {
            InterlockedExchange(&g_activeDev, (LONG)currDev);
            InterlockedExchange(&g_activeHookIdx, hi);
        }
    }

    bool prevF9 = false, prevF11 = false;
    while (true) {
        DWORD nowDev = *(DWORD*)0xC97C28;
        if (nowDev && nowDev != (DWORD)g_activeDev) {
            Sleep(50);
            nowDev = *(DWORD*)0xC97C28;
            if (nowDev && nowDev != (DWORD)g_activeDev) {
                DWORD oldDev = (DWORD)g_activeDev;
                int hi = InstallVtblHook((IDirect3DDevice9*)nowDev, "device-change");
                if (hi >= 0) {
                    InterlockedExchange(&g_activeDev, (LONG)nowDev);
                    InterlockedExchange(&g_activeHookIdx, hi);
                    StartupLog("activeDev pindah: 0x%08lX -> 0x%08lX [h%d]",
                        (unsigned long)oldDev, (unsigned long)nowDev, hi);
                }
            }
        }

        bool f9  = (GetAsyncKeyState(VK_F9)  & 0x8000) != 0;
        bool f11 = (GetAsyncKeyState(VK_F11) & 0x8000) != 0;

        if (f11 && !prevF11) {
            LONG nm = (g_stripMode + 1) % 5;
            InterlockedExchange(&g_stripMode, nm);
            StartupLog("F11 stripMode -> %ld", (long)nm);
            if (nm == 0) {
                Beep(1200, 80);
            } else if (nm == 1) {
                Beep(450, 120);
            } else if (nm == 2) {
                Beep(650, 70); Sleep(50); Beep(650, 70);
            } else if (nm == 3) {
                Beep(850, 60); Sleep(45); Beep(850, 60); Sleep(45); Beep(850, 60);
            } else {
                Beep(1050, 50); Sleep(35); Beep(1050, 50); Sleep(35); Beep(1050, 50); Sleep(35); Beep(1050, 50);
            }
        }

        if (f9 && !prevF9) {
            InterlockedExchange(&g_triggerCapture, 1);
            StartupLog("F9 dump diminta (stripMode=%ld)", (long)g_stripMode);
        }

        prevF9 = f9;
        prevF11 = f11;
        Sleep(40);
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hMod);
        CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
    }
    return TRUE;
}
