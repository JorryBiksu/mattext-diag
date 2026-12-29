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

typedef HRESULT(WINAPI* ResetFn)(
    IDirect3DDevice9*, D3DPRESENT_PARAMETERS*);
typedef HRESULT(WINAPI* CreateTextureFn)(
    IDirect3DDevice9*, UINT, UINT, UINT, DWORD, D3DFORMAT, D3DPOOL, IDirect3DTexture9**, HANDLE*);
typedef HRESULT(WINAPI* SetRenderTargetFn)(
    IDirect3DDevice9*, DWORD, IDirect3DSurface9*);
typedef HRESULT(WINAPI* EndSceneFn)(IDirect3DDevice9*);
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
    SetRenderTargetFn        origSetRT;
    EndSceneFn               origEndScene;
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
    volatile LONG            fDpHits;
    volatile LONG            fDipHits;
    volatile LONG            fDpupHits;
    volatile LONG            fDipupHits;
};

static const int MAX_VTBL_HOOKS = 16;
static VtblHook      g_hooks[MAX_VTBL_HOOKS];
static volatile LONG g_hookCount     = 0;
static volatile LONG g_activeDev     = 0;
static volatile LONG g_activeHookIdx = -1;
static volatile LONG g_stripMode     = 0; // 0=normal, 1=non-FourCC non-RT, 2=FourCC, 3=RT<=1024

static CRITICAL_SECTION g_cs;
static CRITICAL_SECTION g_logCs;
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
    DWORD              hitCount;
    DWORD              lastTick;
    bool               lastPS;
    bool               lastVS;
    bool               seenInFrameST;
};

struct TexRec {
    uint32_t           hiMask;
    DWORD              hitCount;
    IDirect3DTexture9* tex;
    uintptr_t          ptr;
    D3DSURFACE_DESC    desc;
    DWORD              levels;
    DWORD              stage;
    bool               hasPS;
    bool               hasVS;
    int                rtIdx;
};

static std::vector<RTRec>  g_rtList;
static std::vector<TexRec> g_uncomp;
static std::vector<TexRec> g_fourcc;

static volatile LONG g_skipFloatFmt  = 0;
static volatile LONG g_skipNonTex    = 0;
static volatile LONG g_rtSetTexMatch = 0;

static HRESULT WINAPI Hook_Reset(IDirect3DDevice9*, D3DPRESENT_PARAMETERS*);
static HRESULT WINAPI Hook_CreateTexture(
    IDirect3DDevice9*, UINT, UINT, UINT, DWORD, D3DFORMAT, D3DPOOL, IDirect3DTexture9**, HANDLE*);
static HRESULT WINAPI Hook_SetRenderTarget(
    IDirect3DDevice9*, DWORD, IDirect3DSurface9*);
static HRESULT WINAPI Hook_EndScene(IDirect3DDevice9*);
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

static bool IsFloatOrDepthFmt(DWORD fmt) {
    if (fmt >= 111 && fmt <= 116) return true; // R16F..A32B32G32R32F
    if (fmt >= 70 && fmt <= 84) return true;   // Depth/Stencil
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
    if (pos + 1 < outSize) out[pos++] = 'h';
    for (int i = 0; i < MAX_VTBL_HOOKS && pos + 2 < outSize; ++i) {
        if (mask & (1u << i)) {
            if (i < 10) out[pos++] = (char)('0' + i);
            else out[pos++] = (char)('a' + (i - 10));
        }
    }
    if (pos == 1 && pos + 1 < outSize) out[pos++] = '-';
    out[pos] = '\0';
}

static int FindTrackedRTIdxUnlocked(uintptr_t ptr) {
    for (size_t i = 0; i < g_rtList.size(); ++i) {
        if (g_rtList[i].ptr == ptr) return (int)i;
    }
    return -1;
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

static void DeleteOldV4Bmps() {
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileA("mattext_dump\\v4_*.bmp", &fd);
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

static bool WriteBmp32(const char* path, const BYTE* src, INT pitch, UINT w, UINT h, DWORD* outDiff) {
    if (outDiff) *outDiff = 0;
    if (!src || pitch <= 0 || w == 0 || h == 0) return false;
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

    uint32_t firstPx = 0;
    bool hasFirst = false;
    DWORD diffCount = 0;

    for (UINT y = 0; y < h; ++y) {
        const BYTE* row = src + (size_t)y * (size_t)pitch;
        const uint32_t* px = (const uint32_t*)row;
        for (UINT x = 0; x < w; ++x) {
            if (!hasFirst) { firstPx = px[x]; hasFirst = true; }
            else if (px[x] != firstPx) diffCount++;
        }
        fwrite(row, 1, rowBytes, f);
    }
    fclose(f);
    if (outDiff) *outDiff = diffCount;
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
    const BYTE* src, INT pitch, UINT w, UINT h, D3DFORMAT fmt, const char* path, DWORD* outDiff) {
    if (outDiff) *outDiff = 0;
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

    return WriteBmp32(path, (const BYTE*)img.data(), (INT)(w * 4), w, h, outDiff);
}

static bool SaveTexAnyBmp(
    IDirect3DDevice9* dev, IDirect3DTexture9* tex, const D3DSURFACE_DESC& desc,
    const char* path, DWORD* outDiff, char* errOut, size_t errSize) {
    if (outDiff) *outDiff = 0;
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
                    ok = WriteBmp32(path, (const BYTE*)lr.pBits, lr.Pitch, desc.Width, desc.Height, outDiff);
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
                bool ok = WriteBmp32(path, (const BYTE*)lr.pBits, lr.Pitch, desc.Width, desc.Height, outDiff);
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
                bool ok = DecodeDxtToBmp32((const BYTE*)lr.pBits, lr.Pitch, desc.Width, desc.Height, desc.Format, path, outDiff);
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

static HRESULT WINAPI Hook_Reset(IDirect3DDevice9* dev, D3DPRESENT_PARAMETERS* pPP) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origReset) return D3DERR_INVALIDCALL;
    ReleaseAllTrackedRTs();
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
                        g_rtList.push_back({ tex, (uintptr_t)tex, tdesc, tex->GetLevelCount(),
                            (1u << hi), 1, tick, hasPS, hasVS, false });
                        keepRef = true;
                    }
                    LeaveCriticalSection(&g_cs);
                    if (!keepRef) tex->Release();
                }
            }
        }
    }

    return hk->origSetRT(dev, idx, pRT);
}

static HRESULT WINAPI Hook_DrawPrimitive(IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, UINT startV, UINT primCount) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origDP) return D3DERR_INVALIDCALL;
    if (g_capturing) InterlockedIncrement(&hk->fDpHits);
    return hk->origDP(dev, pt, startV, primCount);
}

static HRESULT WINAPI Hook_DrawIndexedPrimitive(
    IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, INT baseV, UINT minV, UINT numV, UINT startI, UINT primCount) {
    VtblHook* hk = FindHook(dev);
    if (!hk || !hk->origDIP) return D3DERR_INVALIDCALL;
    if (g_capturing) InterlockedIncrement(&hk->fDipHits);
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

    LONG sm = g_stripMode;
    bool cap = g_capturing;

    if (cap) InterlockedIncrement(&hk->fStHits);

    if ((cap || sm != 0) && pTex) {
        if (pTex->GetType() != D3DRTYPE_TEXTURE) {
            if (cap) InterlockedIncrement(&g_skipNonTex);
        } else {
            IDirect3DTexture9* tex = nullptr;
            if (SUCCEEDED(pTex->QueryInterface(__uuidof(IDirect3DTexture9), (void**)&tex)) && tex) {
                D3DSURFACE_DESC desc{};
                if (SUCCEEDED(tex->GetLevelDesc(0, &desc))) {
                    DWORD fmt     = (DWORD)desc.Format;
                    bool isFourCC = (fmt > 200);
                    bool isFloat  = IsFloatOrDepthFmt(fmt);
                    bool isRT     = (desc.Usage & D3DUSAGE_RENDERTARGET) != 0;

                    if (cap) {
                        if (isFloat) {
                            InterlockedIncrement(&g_skipFloatFmt);
                        } else {
                            auto& vec = isFourCC ? g_fourcc : g_uncomp;
                            size_t capMax = isFourCC ? 256 : 192;
                            bool needInsert = false;

                            EnterCriticalSection(&g_cs);
                            int rtIdx = FindTrackedRTIdxUnlocked((uintptr_t)tex);
                            if (rtIdx >= 0) {
                                g_rtList[rtIdx].seenInFrameST = true;
                                InterlockedIncrement(&g_rtSetTexMatch);
                            }
                            auto it = std::find_if(vec.begin(), vec.end(),
                                [tex](const TexRec& e) { return e.ptr == (uintptr_t)tex; });
                            if (it != vec.end()) {
                                it->hiMask |= (1u << hi);
                                it->hitCount++;
                                if (it->rtIdx < 0 && rtIdx >= 0) it->rtIdx = rtIdx;
                            } else if (vec.size() < capMax) {
                                needInsert = true;
                            }
                            LeaveCriticalSection(&g_cs);

                            if (needInsert) {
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
                                    it2->hitCount++;
                                } else if (vec.size() < capMax) {
                                    int rtIdx2 = FindTrackedRTIdxUnlocked((uintptr_t)tex);
                                    tex->AddRef();
                                    vec.push_back({ (1u << hi), 1, tex, (uintptr_t)tex, desc,
                                        tex->GetLevelCount(), stage, hasPS, hasVS, rtIdx2 });
                                }
                                LeaveCriticalSection(&g_cs);
                            }
                        }
                    }

                    // F11 strip bekerja di semua hook (h0, h1, h2)
                    // Melindungi RT layar penuh (>=960x540) supaya Proper Shaders tidak gelap
                    if (sm != 0) {
                        bool drop = false;
                        if (sm == 1 && !isFourCC && !isRT && !isFloat) drop = true;
                        else if (sm == 2 && isFourCC) drop = true;
                        else if (sm == 3 && isRT && !isFloat &&
                                 desc.Width <= 1024 && desc.Height <= 1024 && desc.Height >= 16) drop = true;
                        if (drop) {
                            tex->Release();
                            return hk->origSetTexture(dev, stage, nullptr);
                        }
                    }
                }
                tex->Release();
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
            DeleteOldV4Bmps();

            std::vector<RTRec>  localRTs;
            std::vector<TexRec> localUncomp;
            std::vector<TexRec> localFourcc;

            EnterCriticalSection(&g_cs);
            localRTs = g_rtList;
            for (auto& r : localRTs) {
                if (r.tex) r.tex->AddRef();
            }
            localUncomp = std::move(g_uncomp);
            localFourcc = std::move(g_fourcc);
            g_uncomp.clear();
            g_fourcc.clear();
            LeaveCriticalSection(&g_cs);

            SYSTEMTIME st{};
            GetLocalTime(&st);

            FILE* log = fopen("mattext_dump\\log.txt", "w");
            int savedRT = 0, savedU = 0, savedDxt = 0;

            if (log) {
                fprintf(log, "=== DIAG v2.4 (%02u:%02u:%02u) ===\n", st.wHour, st.wMinute, st.wSecond);
                fprintf(log, "activeHook=h%d activeDev=0x%08lX curr 0xC97C28=0x%08lX stripMode=%ld\n",
                    hi, (unsigned long)(uintptr_t)dev, (unsigned long)*(DWORD*)0xC97C28, (long)g_stripMode);
                LONG hc = g_hookCount;
                for (LONG i = 0; i < hc; ++i) {
                    const auto& h = g_hooks[i];
                    fprintf(log,
                        "[h%ld] vtbl=0x%08lX esHits=%ld ctTotal=%ld rtTotal=%ld | CT=%s RT=%s ES=%s ST=%s DIP=%s | frame: ST=%ld DP=%ld DIP=%ld DPUP=%ld DIPUP=%ld\n",
                        (long)i, (unsigned long)(uintptr_t)h.vtbl, (long)h.esHits, (long)h.ctHits, (long)h.rtHits,
                        h.ctMod, h.rtMod, h.esMod, h.stMod, h.dipMod,
                        (long)h.fStHits, (long)h.fDpHits, (long)h.fDipHits, (long)h.fDpupHits, (long)h.fDipupHits);
                }
                fprintf(log, "frame skipFloat=%ld skipNonTex=%ld rtSetTexMatches=%ld\n\n",
                    (long)g_skipFloatFmt, (long)g_skipNonTex, (long)g_rtSetTexMatch);

                fprintf(log, "--- Tracked SetRenderTarget non-float 16..1024 (%zu) ---\n", localRTs.size());
                for (size_t i = 0; i < localRTs.size(); ++i) {
                    auto& r = localRTs[i];
                    char fmtStr[16], maskStr[24], path[140], err[64];
                    FormatToStr((DWORD)r.desc.Format, fmtStr, sizeof(fmtStr));
                    MaskToStr(r.hiMask, maskStr, sizeof(maskStr));
                    DWORD diff = 0;
                    snprintf(path, sizeof(path), "mattext_dump\\v4_rt_%02zu_%ux%u_f%s_%s.bmp",
                        i, r.desc.Width, r.desc.Height, fmtStr, maskStr);
                    bool ok = SaveTexAnyBmp(dev, r.tex, r.desc, path, &diff, err, sizeof(err));
                    if (ok) savedRT++;
                    fprintf(log, "[RT %02zu] %s ptr=0x%08lX %ux%u L=%lu fmt=%s u=0x%lX p=%lu hits=%lu lastPS=%d lastVS=%d tick=%lu inST=%d -> %s",
                        i, maskStr, (unsigned long)r.ptr, r.desc.Width, r.desc.Height,
                        r.levels, fmtStr, (unsigned long)r.desc.Usage, (unsigned long)r.desc.Pool,
                        r.hitCount, r.lastPS ? 1 : 0, r.lastVS ? 1 : 0, r.lastTick,
                        r.seenInFrameST ? 1 : 0, ok ? path : err);
                    if (ok) {
                        if (diff == 0) fprintf(log, " (SOLID!)");
                        else fprintf(log, " (diff=%lu)", diff);
                    }
                    fprintf(log, "\n");
                }

                fprintf(log, "\n--- Uncompressed textures bound this frame (%zu) ---\n", localUncomp.size());
                for (size_t i = 0; i < localUncomp.size(); ++i) {
                    auto& e = localUncomp[i];
                    char fmtStr[16], maskStr[24], path[140] = "-", err[64] = "";
                    FormatToStr((DWORD)e.desc.Format, fmtStr, sizeof(fmtStr));
                    MaskToStr(e.hiMask, maskStr, sizeof(maskStr));
                    DWORD diff = 0;
                    bool saved = false;
                    if (e.desc.Width >= 16 && e.desc.Height >= 16 && savedU < 80 &&
                        (e.desc.Format == D3DFMT_A8R8G8B8 || e.desc.Format == D3DFMT_X8R8G8B8)) {
                        snprintf(path, sizeof(path), "mattext_dump\\v4_u_%02zu_%ux%u_f%s_%s.bmp",
                            i, e.desc.Width, e.desc.Height, fmtStr, maskStr);
                        saved = SaveTexAnyBmp(dev, e.tex, e.desc, path, &diff, err, sizeof(err));
                        if (saved) savedU++;
                        else snprintf(path, sizeof(path), "%s", err);
                    }
                    fprintf(log, "[U %02zu] %s ptr=0x%08lX st=%lu calls=%lu %ux%u L=%lu fmt=%s u=0x%lX p=%lu PS=%d VS=%d rtIdx=%d -> %s",
                        i, maskStr, (unsigned long)e.ptr, e.stage, e.hitCount, e.desc.Width, e.desc.Height,
                        e.levels, fmtStr, (unsigned long)e.desc.Usage, (unsigned long)e.desc.Pool,
                        e.hasPS ? 1 : 0, e.hasVS ? 1 : 0, e.rtIdx, path);
                    if (saved) {
                        if (diff == 0) fprintf(log, " (SOLID!)");
                        else fprintf(log, " (diff=%lu)", diff);
                    }
                    fprintf(log, "\n");
                }

                // Pass 1: prioritaskan DXT L=1
                std::vector<std::string> dxtRes(localFourcc.size(), "-");
                for (size_t i = 0; i < localFourcc.size() && savedDxt < 100; ++i) {
                    auto& e = localFourcc[i];
                    if (e.levels == 1 && e.desc.Width >= 16 && e.desc.Height >= 16) {
                        char fmtStr[16], path[140], err[64];
                        DWORD diff = 0;
                        FormatToStr((DWORD)e.desc.Format, fmtStr, sizeof(fmtStr));
                        snprintf(path, sizeof(path), "mattext_dump\\v4_dxt_%03zu_%s_%ux%u_L%lu.bmp",
                            i, fmtStr, e.desc.Width, e.desc.Height, e.levels);
                        if (SaveTexAnyBmp(dev, e.tex, e.desc, path, &diff, err, sizeof(err))) {
                            char buf[180];
                            snprintf(buf, sizeof(buf), "%s (%s)", path, diff == 0 ? "SOLID!" : "ok");
                            dxtRes[i] = buf;
                            savedDxt++;
                        } else {
                            dxtRes[i] = err;
                        }
                    }
                }
                // Pass 2: DXT mipmapped <= 512x512
                for (size_t i = 0; i < localFourcc.size() && savedDxt < 150; ++i) {
                    if (dxtRes[i] != "-") continue;
                    auto& e = localFourcc[i];
                    if (e.levels > 1 && e.desc.Width >= 16 && e.desc.Height >= 16 &&
                        e.desc.Width <= 512 && e.desc.Height <= 512) {
                        char fmtStr[16], path[140], err[64];
                        DWORD diff = 0;
                        FormatToStr((DWORD)e.desc.Format, fmtStr, sizeof(fmtStr));
                        snprintf(path, sizeof(path), "mattext_dump\\v4_dxt_%03zu_%s_%ux%u_L%lu.bmp",
                            i, fmtStr, e.desc.Width, e.desc.Height, e.levels);
                        if (SaveTexAnyBmp(dev, e.tex, e.desc, path, &diff, err, sizeof(err))) {
                            char buf[180];
                            snprintf(buf, sizeof(buf), "%s (%s)", path, diff == 0 ? "SOLID!" : "ok");
                            dxtRes[i] = buf;
                            savedDxt++;
                        } else {
                            dxtRes[i] = err;
                        }
                    }
                }

                fprintf(log, "\n--- FourCC / DXT textures bound this frame (%zu, saved=%d) ---\n",
                    localFourcc.size(), savedDxt);
                for (size_t i = 0; i < localFourcc.size(); ++i) {
                    auto& e = localFourcc[i];
                    char fmtStr[16], maskStr[24];
                    FormatToStr((DWORD)e.desc.Format, fmtStr, sizeof(fmtStr));
                    MaskToStr(e.hiMask, maskStr, sizeof(maskStr));
                    fprintf(log, "[D %03zu] %s ptr=0x%08lX st=%lu calls=%lu %ux%u L=%lu fmt=%s u=0x%lX p=%lu PS=%d VS=%d -> %s\n",
                        i, maskStr, (unsigned long)e.ptr, e.stage, e.hitCount, e.desc.Width, e.desc.Height,
                        e.levels, fmtStr, (unsigned long)e.desc.Usage, (unsigned long)e.desc.Pool,
                        e.hasPS ? 1 : 0, e.hasVS ? 1 : 0, dxtRes[i].c_str());
                }
                fclose(log);
            }

            for (auto& r : localRTs) {
                if (r.tex) r.tex->Release();
            }
            for (auto& e : localUncomp) e.tex->Release();
            for (auto& e : localFourcc) e.tex->Release();

            LONG dn = InterlockedIncrement(&g_dumpsDone);
            StartupLog("Dump #%ld selesai [h%d]: rt=%zu(saved=%d) uncomp=%zu(saved=%d) fourcc=%zu(saved=%d) rtMatch=%ld",
                (long)dn, hi, localRTs.size(), savedRT, localUncomp.size(), savedU,
                localFourcc.size(), savedDxt, (long)g_rtSetTexMatch);
            Beep(880, 120);
        } else if (InterlockedCompareExchange(&g_triggerCapture, 0, 1) == 1) {
            LONG hc = g_hookCount;
            for (LONG i = 0; i < hc; ++i) {
                g_hooks[i].fStHits = 0;
                g_hooks[i].fDpHits = 0;
                g_hooks[i].fDipHits = 0;
                g_hooks[i].fDpupHits = 0;
                g_hooks[i].fDipupHits = 0;
            }
            EnterCriticalSection(&g_cs);
            for (auto& r : g_rtList) r.seenInFrameST = false;
            LeaveCriticalSection(&g_cs);
            g_skipFloatFmt  = 0;
            g_skipNonTex    = 0;
            g_rtSetTexMatch = 0;
            g_capturing     = true;
        }
    }

    return hk->origEndScene(dev);
}

static void PatchSlot(void** vtbl, int idx, void* hookFn) {
    if (vtbl[idx] == hookFn) return;
    DWORD oldProt = 0;
    if (VirtualProtect(&vtbl[idx], sizeof(void*), PAGE_EXECUTE_READWRITE, &oldProt)) {
        vtbl[idx] = hookFn;
        VirtualProtect(&vtbl[idx], sizeof(void*), oldProt, &oldProt);
    }
}

static int InstallVtblHook(IDirect3DDevice9* dev, const char* tag) {
    if (!IsReadablePtr(dev, sizeof(void*))) return -1;
    void** vtbl = *(void***)dev;
    if (!IsReadablePtr(vtbl, 85 * sizeof(void*))) return -1;

    LONG count = g_hookCount;
    for (LONG i = 0; i < count; ++i) {
        if (g_hooks[i].vtbl == vtbl) return (int)i;
    }
    if (count >= MAX_VTBL_HOOKS) return -1;

    VtblHook& hk = g_hooks[count];
    memset(&hk, 0, sizeof(hk));
    hk.vtbl = vtbl;

    void* origRST   = (vtbl[16] == (void*)&Hook_Reset && count > 0)                  ? (void*)g_hooks[0].origReset         : vtbl[16];
    void* origCT    = (vtbl[23] == (void*)&Hook_CreateTexture && count > 0)          ? (void*)g_hooks[0].origCreateTexture : vtbl[23];
    void* origRT    = (vtbl[37] == (void*)&Hook_SetRenderTarget && count > 0)        ? (void*)g_hooks[0].origSetRT         : vtbl[37];
    void* origES    = (vtbl[42] == (void*)&Hook_EndScene && count > 0)               ? (void*)g_hooks[0].origEndScene      : vtbl[42];
    void* origST    = (vtbl[65] == (void*)&Hook_SetTexture && count > 0)             ? (void*)g_hooks[0].origSetTexture    : vtbl[65];
    void* origDP    = (vtbl[81] == (void*)&Hook_DrawPrimitive && count > 0)          ? (void*)g_hooks[0].origDP            : vtbl[81];
    void* origDIP   = (vtbl[82] == (void*)&Hook_DrawIndexedPrimitive && count > 0)   ? (void*)g_hooks[0].origDIP           : vtbl[82];
    void* origDPUP  = (vtbl[83] == (void*)&Hook_DrawPrimitiveUP && count > 0)        ? (void*)g_hooks[0].origDPUP          : vtbl[83];
    void* origDIPUP = (vtbl[84] == (void*)&Hook_DrawIndexedPrimitiveUP && count > 0) ? (void*)g_hooks[0].origDIPUP         : vtbl[84];

    hk.origReset         = (ResetFn)origRST;
    hk.origCreateTexture = (CreateTextureFn)origCT;
    hk.origSetRT         = (SetRenderTargetFn)origRT;
    hk.origEndScene      = (EndSceneFn)origES;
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

    MemoryBarrier();
    InterlockedExchange(&g_hookCount, count + 1);

    PatchSlot(vtbl, 16, (void*)&Hook_Reset);
    PatchSlot(vtbl, 23, (void*)&Hook_CreateTexture);
    PatchSlot(vtbl, 37, (void*)&Hook_SetRenderTarget);
    PatchSlot(vtbl, 65, (void*)&Hook_SetTexture);
    PatchSlot(vtbl, 81, (void*)&Hook_DrawPrimitive);
    PatchSlot(vtbl, 82, (void*)&Hook_DrawIndexedPrimitive);
    PatchSlot(vtbl, 83, (void*)&Hook_DrawPrimitiveUP);
    PatchSlot(vtbl, 84, (void*)&Hook_DrawIndexedPrimitiveUP);
    PatchSlot(vtbl, 42, (void*)&Hook_EndScene);

    StartupLog("Patched [h%ld] (%s) dev=0x%08lX vtbl=0x%08lX | CT=%s RT=%s ES=%s ST=%s DIP=%s",
        (long)count, tag, (unsigned long)(uintptr_t)dev, (unsigned long)(uintptr_t)vtbl,
        hk.ctMod, hk.rtMod, hk.esMod, hk.stMod, hk.dipMod);
    return (int)count;
}

static DWORD WINAPI InitThread(LPVOID) {
    InitializeCriticalSection(&g_cs);
    InitializeCriticalSection(&g_logCs);
    g_csReady = true;

    CreateDirectoryA("mattext_dump", nullptr);
    DeleteFileA("mattext_dump\\startup.txt");

    char cwd[MAX_PATH]{};
    GetCurrentDirectoryA(MAX_PATH, cwd);
    StartupLog("=== mattext_diag v2.4 loaded === cwd=%s", cwd);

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
            LONG nm = (g_stripMode + 1) % 4;
            InterlockedExchange(&g_stripMode, nm);
            StartupLog("F11 stripMode -> %ld", (long)nm);
            if (nm == 0) {
                Beep(1200, 80);
            } else if (nm == 1) {
                Beep(500, 120);
            } else if (nm == 2) {
                Beep(700, 80); Sleep(60); Beep(700, 80);
            } else {
                Beep(950, 80); Sleep(50); Beep(950, 80); Sleep(50); Beep(950, 80);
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
