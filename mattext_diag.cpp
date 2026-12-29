#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d9.h>
#include <cstdio>
#include <cstdint>
#include <cstdarg>
#include <cstring>
#include <vector>
#include <algorithm>

typedef HRESULT(WINAPI* CreateTextureFn)(
    IDirect3DDevice9*, UINT, UINT, UINT, DWORD, D3DFORMAT, D3DPOOL, IDirect3DTexture9**, HANDLE*);
typedef HRESULT(WINAPI* SetRenderTargetFn)(
    IDirect3DDevice9*, DWORD, IDirect3DSurface9*);
typedef HRESULT(WINAPI* EndSceneFn)(IDirect3DDevice9*);
typedef HRESULT(WINAPI* SetTextureFn)(
    IDirect3DDevice9*, DWORD, IDirect3DBaseTexture9*);
typedef HRESULT(WINAPI* DrawIndexedPrimitiveFn)(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, INT, UINT, UINT, UINT, UINT);

struct VtblHook {
    void**                 vtbl;
    CreateTextureFn        origCreateTexture;
    SetRenderTargetFn      origSetRT;
    EndSceneFn             origEndScene;
    SetTextureFn           origSetTexture;
    DrawIndexedPrimitiveFn origDIP;
    char                   ctMod[64];
    char                   rtMod[64];
    char                   esMod[64];
    char                   stMod[64];
    char                   dipMod[64];
    volatile LONG          esHits;
};

static const int MAX_VTBL_HOOKS = 16;
static VtblHook      g_hooks[MAX_VTBL_HOOKS];
static volatile LONG g_hookCount     = 0;
static volatile LONG g_activeDev     = 0;
static volatile LONG g_activeHookIdx = -1;

static CRITICAL_SECTION g_cs;
static CRITICAL_SECTION g_logCs;
static volatile bool    g_csReady        = false;
static volatile LONG    g_triggerCapture = 0;
static volatile LONG    g_dumpsDone      = 0;
static bool             g_capturing      = false;

struct CreateRec {
    int       hi;
    uintptr_t ptr;
    UINT      w, h, levels;
    DWORD     usage;
    DWORD     fmt;
    DWORD     pool;
    HRESULT   hr;
    DWORD     tick;
};

struct RtRec {
    int       hi;
    uintptr_t surfPtr;
    uintptr_t texPtr;
    UINT      w, h;
    DWORD     usage;
    DWORD     fmt;
    DWORD     pool;
    DWORD     idx;
};

struct TexRec {
    int                hi;
    IDirect3DTexture9* tex;
    uintptr_t          ptr;
    D3DSURFACE_DESC    desc;
    DWORD              levels;
    DWORD              stage;
    bool               hasPS;
    bool               hasVS;
    bool               saved;
};

static std::vector<CreateRec> g_creates;
static std::vector<RtRec>     g_rts;
static std::vector<TexRec>    g_uncomp;

static DWORD g_setTexCalls  = 0;
static DWORD g_dipCalls     = 0;
static DWORD g_skipFloatFmt = 0;
static DWORD g_skipFourCC   = 0;
static DWORD g_skipNonTex   = 0;

static HRESULT WINAPI Hook_CreateTexture(
    IDirect3DDevice9*, UINT, UINT, UINT, DWORD, D3DFORMAT, D3DPOOL, IDirect3DTexture9**, HANDLE*);
static HRESULT WINAPI Hook_SetRenderTarget(
    IDirect3DDevice9*, DWORD, IDirect3DSurface9*);
static HRESULT WINAPI Hook_EndScene(IDirect3DDevice9*);
static HRESULT WINAPI Hook_SetTexture(
    IDirect3DDevice9*, DWORD, IDirect3DBaseTexture9*);
static HRESULT WINAPI Hook_DrawIndexedPrimitive(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, INT, UINT, UINT, UINT, UINT);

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
    if (fmt >= 70 && fmt <= 84) return true;   // Depth/Stencil formats
    return false;
}

static void WriteBmp32(const char* path, const BYTE* src, INT pitch, UINT w, UINT h) {
    if (!src || pitch <= 0 || w == 0 || h == 0) return;
    FILE* f = fopen(path, "wb");
    if (!f) return;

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
    for (UINT y = 0; y < h; ++y) {
        fwrite(src + y * pitch, 1, rowBytes, f);
    }
    fclose(f);
}

static bool SaveTexBmp32(IDirect3DDevice9* dev, IDirect3DTexture9* tex, const D3DSURFACE_DESC& desc, const char* path) {
    if (desc.Format != D3DFMT_A8R8G8B8 && desc.Format != D3DFMT_X8R8G8B8) return false;
    if (desc.MultiSampleType != D3DMULTISAMPLE_NONE) return false;

    if (desc.Pool == D3DPOOL_DEFAULT && (desc.Usage & D3DUSAGE_RENDERTARGET)) {
        IDirect3DSurface9* src = nullptr;
        if (FAILED(tex->GetSurfaceLevel(0, &src)) || !src) return false;
        IDirect3DSurface9* sys = nullptr;
        if (FAILED(dev->CreateOffscreenPlainSurface(desc.Width, desc.Height, desc.Format, D3DPOOL_SYSTEMMEM, &sys, nullptr)) || !sys) {
            src->Release();
            return false;
        }
        bool ok = false;
        if (SUCCEEDED(dev->GetRenderTargetData(src, sys))) {
            D3DLOCKED_RECT lr{};
            if (SUCCEEDED(sys->LockRect(&lr, nullptr, D3DLOCK_READONLY))) {
                WriteBmp32(path, (const BYTE*)lr.pBits, lr.Pitch, desc.Width, desc.Height);
                sys->UnlockRect();
                ok = true;
            }
        }
        sys->Release();
        src->Release();
        return ok;
    }

    if (desc.Pool == D3DPOOL_MANAGED || desc.Pool == D3DPOOL_SYSTEMMEM || (desc.Usage & D3DUSAGE_DYNAMIC)) {
        D3DLOCKED_RECT lr{};
        if (SUCCEEDED(tex->LockRect(0, &lr, nullptr, D3DLOCK_READONLY))) {
            WriteBmp32(path, (const BYTE*)lr.pBits, lr.Pitch, desc.Width, desc.Height);
            tex->UnlockRect(0);
            return true;
        }
    }
    return false;
}

static HRESULT WINAPI Hook_CreateTexture(
    IDirect3DDevice9* dev, UINT w, UINT h, UINT levels, DWORD usage,
    D3DFORMAT fmt, D3DPOOL pool, IDirect3DTexture9** ppTex, HANDLE* pShared) {
    int hi = -1;
    VtblHook* hk = FindHook(dev, &hi);
    if (!hk || !hk->origCreateTexture) return D3DERR_INVALIDCALL;

    HRESULT hr = hk->origCreateTexture(dev, w, h, levels, usage, fmt, pool, ppTex, pShared);
    if (g_csReady && !IsFloatOrDepthFmt((DWORD)fmt) && (DWORD)fmt <= 200) {
        if ((usage & (D3DUSAGE_RENDERTARGET | D3DUSAGE_DYNAMIC)) || pool == D3DPOOL_DEFAULT || levels == 1) {
            EnterCriticalSection(&g_cs);
            if (g_creates.size() < 512) {
                uintptr_t p = (SUCCEEDED(hr) && ppTex && *ppTex) ? (uintptr_t)(*ppTex) : 0;
                g_creates.push_back({ hi, p, w, h, levels, usage, (DWORD)fmt, (DWORD)pool, hr, GetTickCount() });
            }
            LeaveCriticalSection(&g_cs);
        }
    }
    return hr;
}

static HRESULT WINAPI Hook_SetRenderTarget(IDirect3DDevice9* dev, DWORD idx, IDirect3DSurface9* pRT) {
    int hi = -1;
    VtblHook* hk = FindHook(dev, &hi);
    if (!hk || !hk->origSetRT) return D3DERR_INVALIDCALL;

    if (g_csReady && pRT) {
        D3DSURFACE_DESC desc{};
        if (SUCCEEDED(pRT->GetDesc(&desc)) && !IsFloatOrDepthFmt((DWORD)desc.Format) && (DWORD)desc.Format <= 200) {
            if (desc.Width <= 1024 && desc.Height <= 1024) {
                IDirect3DTexture9* owner = nullptr;
                uintptr_t texPtr = 0;
                if (SUCCEEDED(pRT->GetContainer(__uuidof(IDirect3DTexture9), (void**)&owner)) && owner) {
                    texPtr = (uintptr_t)owner;
                    owner->Release();
                }
                uintptr_t surfPtr = (uintptr_t)pRT;
                EnterCriticalSection(&g_cs);
                bool exists = false;
                for (const auto& r : g_rts) {
                    if (r.surfPtr == surfPtr) { exists = true; break; }
                }
                if (!exists && g_rts.size() < 128) {
                    g_rts.push_back({ hi, surfPtr, texPtr, desc.Width, desc.Height, desc.Usage, (DWORD)desc.Format, (DWORD)desc.Pool, idx });
                }
                LeaveCriticalSection(&g_cs);
            }
        }
    }
    return hk->origSetRT(dev, idx, pRT);
}

static HRESULT WINAPI Hook_DrawIndexedPrimitive(
    IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, INT baseV, UINT minV, UINT numV, UINT startI, UINT primCount) {
    int hi = -1;
    VtblHook* hk = FindHook(dev, &hi);
    if (!hk || !hk->origDIP) return D3DERR_INVALIDCALL;

    if (g_capturing && (DWORD)(uintptr_t)dev == (DWORD)g_activeDev) g_dipCalls++;
    return hk->origDIP(dev, pt, baseV, minV, numV, startI, primCount);
}

static HRESULT WINAPI Hook_SetTexture(IDirect3DDevice9* dev, DWORD stage, IDirect3DBaseTexture9* pTex) {
    int hi = -1;
    VtblHook* hk = FindHook(dev, &hi);
    if (!hk || !hk->origSetTexture) return D3DERR_INVALIDCALL;

    if (g_capturing && pTex) {
        bool isOuter = ((DWORD)(uintptr_t)dev == (DWORD)g_activeDev);
        if (isOuter) g_setTexCalls++;
        if (pTex->GetType() != D3DRTYPE_TEXTURE) {
            if (isOuter) g_skipNonTex++;
        } else {
            IDirect3DTexture9* tex = nullptr;
            if (SUCCEEDED(pTex->QueryInterface(__uuidof(IDirect3DTexture9), (void**)&tex)) && tex) {
                D3DSURFACE_DESC desc{};
                if (SUCCEEDED(tex->GetLevelDesc(0, &desc))) {
                    DWORD fmt = (DWORD)desc.Format;
                    if (IsFloatOrDepthFmt(fmt)) {
                        if (isOuter) g_skipFloatFmt++;
                    } else if (fmt > 200) {
                        if (isOuter) g_skipFourCC++;
                    } else {
                        EnterCriticalSection(&g_cs);
                        auto it = std::find_if(g_uncomp.begin(), g_uncomp.end(),
                            [tex](const TexRec& e) { return e.ptr == (uintptr_t)tex; });
                        if (it == g_uncomp.end() && g_uncomp.size() < 256) {
                            IDirect3DPixelShader9* ps = nullptr;
                            IDirect3DVertexShader9* vs = nullptr;
                            dev->GetPixelShader(&ps);
                            dev->GetVertexShader(&vs);
                            bool hasPS = (ps != nullptr);
                            bool hasVS = (vs != nullptr);
                            if (ps) ps->Release();
                            if (vs) vs->Release();
                            g_uncomp.push_back({ hi, tex, (uintptr_t)tex, desc, tex->GetLevelCount(), stage, hasPS, hasVS, false });
                            tex = nullptr;
                        }
                        LeaveCriticalSection(&g_cs);
                    }
                }
                if (tex) tex->Release();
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

            EnterCriticalSection(&g_cs);
            std::vector<TexRec>    localTex = std::move(g_uncomp);
            std::vector<CreateRec> localCT  = g_creates;
            std::vector<RtRec>     localRT  = g_rts;
            g_uncomp.clear();
            LeaveCriticalSection(&g_cs);

            SYSTEMTIME st{};
            GetLocalTime(&st);

            FILE* log = fopen("mattext_dump\\log.txt", "w");
            if (log) {
                fprintf(log, "=== DIAG v2.2 (%02u:%02u:%02u) ===\n", st.wHour, st.wMinute, st.wSecond);
                fprintf(log, "activeHook=h%d activeDev=0x%08lX curr 0xC97C28=0x%08lX\n",
                    hi, (unsigned long)(uintptr_t)dev, (unsigned long)*(DWORD*)0xC97C28);
                LONG hc = g_hookCount;
                for (LONG i = 0; i < hc; ++i) {
                    const auto& h = g_hooks[i];
                    fprintf(log, "[h%ld] vtbl=0x%08lX esHits=%ld | CT=%s RT=%s ES=%s ST=%s DIP=%s\n",
                        (long)i, (unsigned long)(uintptr_t)h.vtbl, (long)h.esHits,
                        h.ctMod, h.rtMod, h.esMod, h.stMod, h.dipMod);
                }
                fprintf(log, "frame SetTexture=%lu DIP=%lu skipFloat=%lu skipFourCC=%lu skipNonTex=%lu\n\n",
                    g_setTexCalls, g_dipCalls, g_skipFloatFmt, g_skipFourCC, g_skipNonTex);

                fprintf(log, "--- Uncompressed textures bound this frame (%zu) ---\n", localTex.size());
                int savedCount = 0;
                for (size_t i = 0; i < localTex.size(); ++i) {
                    auto& e = localTex[i];
                    bool shouldSave = (e.desc.Format == D3DFMT_A8R8G8B8 || e.desc.Format == D3DFMT_X8R8G8B8) &&
                        ((e.desc.Usage & (D3DUSAGE_RENDERTARGET | D3DUSAGE_DYNAMIC)) ||
                         e.desc.Pool == D3DPOOL_DEFAULT ||
                         (e.levels == 1 && e.desc.Width >= 32 && e.desc.Height >= 32));
                    char bmpName[128] = "-";
                    if (shouldSave && savedCount < 50) {
                        snprintf(bmpName, sizeof(bmpName), "mattext_dump\\v2_%02zu_%ux%u_f%lu_u%lX.bmp",
                            i, e.desc.Width, e.desc.Height, (unsigned long)e.desc.Format, (unsigned long)e.desc.Usage);
                        if (SaveTexBmp32(dev, e.tex, e.desc, bmpName)) {
                            e.saved = true;
                            savedCount++;
                        } else {
                            snprintf(bmpName, sizeof(bmpName), "SAVE_FAIL");
                        }
                    }
                    fprintf(log, "[%02zu] h%d ptr=0x%08lX st=%lu %ux%u lvl=%lu fmt=%lu usage=0x%lX pool=%lu PS=%d VS=%d -> %s\n",
                        i, e.hi, (unsigned long)e.ptr, e.stage, e.desc.Width, e.desc.Height,
                        e.levels, (unsigned long)e.desc.Format, (unsigned long)e.desc.Usage,
                        (unsigned long)e.desc.Pool, e.hasPS ? 1 : 0, e.hasVS ? 1 : 0, bmpName);
                    e.tex->Release();
                }

                fprintf(log, "\n--- SetRenderTarget non-float <=1024 seen (%zu) ---\n", localRT.size());
                for (size_t i = 0; i < localRT.size(); ++i) {
                    const auto& r = localRT[i];
                    fprintf(log, "[RT %02zu] h%d idx=%lu surf=0x%08lX tex=0x%08lX %ux%u fmt=%lu usage=0x%lX pool=%lu\n",
                        i, r.hi, r.idx, (unsigned long)r.surfPtr, (unsigned long)r.texPtr,
                        r.w, r.h, (unsigned long)r.fmt, (unsigned long)r.usage, (unsigned long)r.pool);
                }

                fprintf(log, "\n--- CreateTexture non-float RT/Dyn/Default/lvl1 seen (%zu) ---\n", localCT.size());
                for (size_t i = 0; i < localCT.size(); ++i) {
                    const auto& c = localCT[i];
                    fprintf(log, "[CT %02zu] h%d t=%lu hr=0x%08lX ptr=0x%08lX %ux%u lvl=%u fmt=%lu usage=0x%lX pool=%lu\n",
                        i, c.hi, c.tick, (unsigned long)c.hr, (unsigned long)c.ptr,
                        c.w, c.h, c.levels, (unsigned long)c.fmt, (unsigned long)c.usage, (unsigned long)c.pool);
                }
                fclose(log);
            } else {
                for (auto& e : localTex) e.tex->Release();
            }
            LONG dn = InterlockedIncrement(&g_dumpsDone);
            StartupLog("Dump #%ld selesai [h%d]: uncomp=%zu rt=%zu ct=%zu",
                (long)dn, hi, localTex.size(), localRT.size(), localCT.size());
            Beep(880, 120);
        } else if (InterlockedCompareExchange(&g_triggerCapture, 0, 1) == 1) {
            g_setTexCalls  = 0;
            g_dipCalls     = 0;
            g_skipFloatFmt = 0;
            g_skipFourCC   = 0;
            g_skipNonTex   = 0;
            g_capturing    = true;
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
    if (!IsReadablePtr(vtbl, 83 * sizeof(void*))) return -1;

    LONG count = g_hookCount;
    for (LONG i = 0; i < count; ++i) {
        if (g_hooks[i].vtbl == vtbl) {
            StartupLog("%s: dev=0x%08lX pakai vtbl sama [h%ld]",
                tag, (unsigned long)(uintptr_t)dev, (long)i);
            return (int)i;
        }
    }

    if (count >= MAX_VTBL_HOOKS) {
        StartupLog("GAGAL: batas MAX_VTBL_HOOKS (%d) tercapai", MAX_VTBL_HOOKS);
        return -1;
    }

    VtblHook& hk = g_hooks[count];
    memset(&hk, 0, sizeof(hk));
    hk.vtbl = vtbl;

    void* origCT  = (vtbl[23] == (void*)&Hook_CreateTexture && count > 0)        ? (void*)g_hooks[0].origCreateTexture : vtbl[23];
    void* origRT  = (vtbl[37] == (void*)&Hook_SetRenderTarget && count > 0)      ? (void*)g_hooks[0].origSetRT         : vtbl[37];
    void* origES  = (vtbl[42] == (void*)&Hook_EndScene && count > 0)             ? (void*)g_hooks[0].origEndScene      : vtbl[42];
    void* origST  = (vtbl[65] == (void*)&Hook_SetTexture && count > 0)           ? (void*)g_hooks[0].origSetTexture    : vtbl[65];
    void* origDIP = (vtbl[82] == (void*)&Hook_DrawIndexedPrimitive && count > 0) ? (void*)g_hooks[0].origDIP           : vtbl[82];

    hk.origCreateTexture = (CreateTextureFn)origCT;
    hk.origSetRT         = (SetRenderTargetFn)origRT;
    hk.origEndScene      = (EndSceneFn)origES;
    hk.origSetTexture    = (SetTextureFn)origST;
    hk.origDIP           = (DrawIndexedPrimitiveFn)origDIP;

    GetOwnerModule(origCT,  hk.ctMod,  sizeof(hk.ctMod));
    GetOwnerModule(origRT,  hk.rtMod,  sizeof(hk.rtMod));
    GetOwnerModule(origES,  hk.esMod,  sizeof(hk.esMod));
    GetOwnerModule(origST,  hk.stMod,  sizeof(hk.stMod));
    GetOwnerModule(origDIP, hk.dipMod, sizeof(hk.dipMod));

    MemoryBarrier();
    InterlockedExchange(&g_hookCount, count + 1);

    PatchSlot(vtbl, 23, (void*)&Hook_CreateTexture);
    PatchSlot(vtbl, 37, (void*)&Hook_SetRenderTarget);
    PatchSlot(vtbl, 65, (void*)&Hook_SetTexture);
    PatchSlot(vtbl, 82, (void*)&Hook_DrawIndexedPrimitive);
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
    StartupLog("=== mattext_diag v2.2 loaded === cwd=%s", cwd);

    IDirect3DDevice9* dev = nullptr;
    for (int i = 0; i < 600; ++i) {
        dev = *(IDirect3DDevice9**)0xC97C28;
        if (dev) break;
        Sleep(100);
    }
    if (!dev) {
        StartupLog("GAGAL: 0xC97C28 tetap NULL setelah 60 detik");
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

    bool prevDown = false;
    while (true) {
        // Cek apakah pointer device di 0xC97C28 diganti oleh wrapper/proxy lain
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

        bool down = ((GetAsyncKeyState(VK_F9) & 0x8000) != 0) ||
                    ((GetAsyncKeyState(VK_F11) & 0x8000) != 0);
        if (down && !prevDown) {
            LONG hi = g_activeHookIdx;
            LONG hitsBefore  = (hi >= 0 && hi < g_hookCount) ? g_hooks[hi].esHits : -1;
            LONG dumpsBefore = g_dumpsDone;
            InterlockedExchange(&g_triggerCapture, 1);
            StartupLog("Hotkey terdeteksi! activeHook=h%ld hits=%ld activeDev=0x%08lX",
                (long)hi, (long)hitsBefore, (unsigned long)(DWORD)g_activeDev);

            Sleep(800);
            LONG hitsAfter = (hi >= 0 && hi < g_hookCount) ? g_hooks[hi].esHits : -1;
            if (hitsAfter == hitsBefore) {
                char modNow[64] = "null";
                DWORD chkDev = *(DWORD*)0xC97C28;
                if (chkDev && IsReadablePtr((void*)chkDev, sizeof(void*))) {
                    void** curVtbl = *(void***)chkDev;
                    if (IsReadablePtr(curVtbl, 43 * sizeof(void*))) {
                        GetOwnerModule(curVtbl[42], modNow, sizeof(modNow));
                    }
                }
                StartupLog("PERINGATAN: EndScene [h%ld] tidak jalan! currDev=0x%08lX vtbl[42]_owner=%s",
                    (long)hi, (unsigned long)chkDev, modNow);
                Beep(300, 250);
            } else if (g_dumpsDone == dumpsBefore) {
                Sleep(400);
                if (g_dumpsDone == dumpsBefore) {
                    StartupLog("PERINGATAN: EndScene jalan (+%ld) tapi dump belum selesai",
                        (long)(hitsAfter - hitsBefore));
                }
            }
        }
        prevDown = down;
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
