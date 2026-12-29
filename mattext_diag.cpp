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

static CreateTextureFn        g_origCreateTexture = nullptr;
static SetRenderTargetFn      g_origSetRT         = nullptr;
static EndSceneFn             g_origEndScene      = nullptr;
static SetTextureFn           g_origSetTexture    = nullptr;
static DrawIndexedPrimitiveFn g_origDIP           = nullptr;

static CRITICAL_SECTION g_cs;
static CRITICAL_SECTION g_logCs;
static volatile bool    g_csReady        = false;
static volatile LONG    g_triggerCapture = 0;
static volatile LONG    g_endSceneHits   = 0;
static volatile LONG    g_dumpsDone      = 0;
static bool             g_capturing      = false;
static DWORD            g_devPtr         = 0;

struct CreateRec {
    uintptr_t ptr;
    UINT      w, h, levels;
    DWORD     usage;
    DWORD     fmt;
    DWORD     pool;
    HRESULT   hr;
    DWORD     tick;
};

struct RtRec {
    uintptr_t surfPtr;
    uintptr_t texPtr;
    UINT      w, h;
    DWORD     usage;
    DWORD     fmt;
    DWORD     pool;
    DWORD     idx;
};

struct TexRec {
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
    HRESULT hr = g_origCreateTexture(dev, w, h, levels, usage, fmt, pool, ppTex, pShared);
    if (g_csReady && !IsFloatOrDepthFmt((DWORD)fmt) && (DWORD)fmt <= 200) {
        if ((usage & (D3DUSAGE_RENDERTARGET | D3DUSAGE_DYNAMIC)) || pool == D3DPOOL_DEFAULT || levels == 1) {
            EnterCriticalSection(&g_cs);
            if (g_creates.size() < 512) {
                uintptr_t p = (SUCCEEDED(hr) && ppTex && *ppTex) ? (uintptr_t)(*ppTex) : 0;
                g_creates.push_back({ p, w, h, levels, usage, (DWORD)fmt, (DWORD)pool, hr, GetTickCount() });
            }
            LeaveCriticalSection(&g_cs);
        }
    }
    return hr;
}

static HRESULT WINAPI Hook_SetRenderTarget(IDirect3DDevice9* dev, DWORD idx, IDirect3DSurface9* pRT) {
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
                    g_rts.push_back({ surfPtr, texPtr, desc.Width, desc.Height, desc.Usage, (DWORD)desc.Format, (DWORD)desc.Pool, idx });
                }
                LeaveCriticalSection(&g_cs);
            }
        }
    }
    return g_origSetRT(dev, idx, pRT);
}

static HRESULT WINAPI Hook_DrawIndexedPrimitive(
    IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, INT baseV, UINT minV, UINT numV, UINT startI, UINT primCount) {
    if (g_capturing) g_dipCalls++;
    return g_origDIP(dev, pt, baseV, minV, numV, startI, primCount);
}

static HRESULT WINAPI Hook_SetTexture(IDirect3DDevice9* dev, DWORD stage, IDirect3DBaseTexture9* pTex) {
    if (g_capturing && pTex) {
        g_setTexCalls++;
        if (pTex->GetType() != D3DRTYPE_TEXTURE) {
            g_skipNonTex++;
        } else {
            IDirect3DTexture9* tex = nullptr;
            if (SUCCEEDED(pTex->QueryInterface(__uuidof(IDirect3DTexture9), (void**)&tex)) && tex) {
                D3DSURFACE_DESC desc{};
                if (SUCCEEDED(tex->GetLevelDesc(0, &desc))) {
                    DWORD fmt = (DWORD)desc.Format;
                    if (IsFloatOrDepthFmt(fmt)) {
                        g_skipFloatFmt++;
                    } else if (fmt > 200) {
                        g_skipFourCC++;
                    } else {
                        EnterCriticalSection(&g_cs);
                        auto it = std::find_if(g_uncomp.begin(), g_uncomp.end(),
                            [tex](const TexRec& e) { return e.ptr == (uintptr_t)tex; });
                        if (it == g_uncomp.end() && g_uncomp.size() < 150) {
                            IDirect3DPixelShader9* ps = nullptr;
                            IDirect3DVertexShader9* vs = nullptr;
                            dev->GetPixelShader(&ps);
                            dev->GetVertexShader(&vs);
                            bool hasPS = (ps != nullptr);
                            bool hasVS = (vs != nullptr);
                            if (ps) ps->Release();
                            if (vs) vs->Release();
                            g_uncomp.push_back({ tex, (uintptr_t)tex, desc, tex->GetLevelCount(), stage, hasPS, hasVS, false });
                            tex = nullptr;
                        }
                        LeaveCriticalSection(&g_cs);
                    }
                }
                if (tex) tex->Release();
            }
        }
    }
    return g_origSetTexture(dev, stage, pTex);
}

static HRESULT WINAPI Hook_EndScene(IDirect3DDevice9* dev) {
    LONG hits = InterlockedIncrement(&g_endSceneHits);
    if (hits == 1) {
        StartupLog("First EndScene hit! dev=0x%08lX", (unsigned long)(uintptr_t)dev);
    }

    if (g_capturing) {
        g_capturing = false;
        CreateDirectoryA("mattext_dump", nullptr);

        char modCT[128], modRT[128], modES[128], modST[128], modDIP[128];
        GetOwnerModule((void*)g_origCreateTexture, modCT, sizeof(modCT));
        GetOwnerModule((void*)g_origSetRT, modRT, sizeof(modRT));
        GetOwnerModule((void*)g_origEndScene, modES, sizeof(modES));
        GetOwnerModule((void*)g_origSetTexture, modST, sizeof(modST));
        GetOwnerModule((void*)g_origDIP, modDIP, sizeof(modDIP));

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
            fprintf(log, "=== DIAG v2.1 (%02u:%02u:%02u) ===\n", st.wHour, st.wMinute, st.wSecond);
            fprintf(log, "dev=0x%08lX (curr 0xC97C28=0x%08lX) endSceneHits=%ld\n",
                (unsigned long)g_devPtr, (unsigned long)*(DWORD*)0xC97C28, (long)hits);
            fprintf(log, "owner CreateTexture : %s\n", modCT);
            fprintf(log, "owner SetRT         : %s\n", modRT);
            fprintf(log, "owner EndScene      : %s\n", modES);
            fprintf(log, "owner SetTexture    : %s\n", modST);
            fprintf(log, "owner DrawIndexedP  : %s\n", modDIP);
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
                if (shouldSave && savedCount < 40) {
                    snprintf(bmpName, sizeof(bmpName), "mattext_dump\\v2_%02zu_%ux%u_f%lu_u%lX.bmp",
                        i, e.desc.Width, e.desc.Height, (unsigned long)e.desc.Format, (unsigned long)e.desc.Usage);
                    if (SaveTexBmp32(dev, e.tex, e.desc, bmpName)) {
                        e.saved = true;
                        savedCount++;
                    } else {
                        snprintf(bmpName, sizeof(bmpName), "SAVE_FAIL");
                    }
                }
                fprintf(log, "[%02zu] ptr=0x%08lX st=%lu %ux%u lvl=%lu fmt=%lu usage=0x%lX pool=%lu PS=%d VS=%d -> %s\n",
                    i, (unsigned long)e.ptr, e.stage, e.desc.Width, e.desc.Height,
                    e.levels, (unsigned long)e.desc.Format, (unsigned long)e.desc.Usage,
                    (unsigned long)e.desc.Pool, e.hasPS ? 1 : 0, e.hasVS ? 1 : 0, bmpName);
                e.tex->Release();
            }

            fprintf(log, "\n--- SetRenderTarget non-float <=1024 seen (%zu) ---\n", localRT.size());
            for (size_t i = 0; i < localRT.size(); ++i) {
                const auto& r = localRT[i];
                fprintf(log, "[RT %02zu] idx=%lu surf=0x%08lX tex=0x%08lX %ux%u fmt=%lu usage=0x%lX pool=%lu\n",
                    i, r.idx, (unsigned long)r.surfPtr, (unsigned long)r.texPtr,
                    r.w, r.h, (unsigned long)r.fmt, (unsigned long)r.usage, (unsigned long)r.pool);
            }

            fprintf(log, "\n--- CreateTexture non-float RT/Dyn/Default/lvl1 seen (%zu) ---\n", localCT.size());
            for (size_t i = 0; i < localCT.size(); ++i) {
                const auto& c = localCT[i];
                fprintf(log, "[CT %02zu] t=%lu hr=0x%08lX ptr=0x%08lX %ux%u lvl=%u fmt=%lu usage=0x%lX pool=%lu\n",
                    i, c.tick, (unsigned long)c.hr, (unsigned long)c.ptr,
                    c.w, c.h, c.levels, (unsigned long)c.fmt, (unsigned long)c.usage, (unsigned long)c.pool);
            }
            fclose(log);
        } else {
            for (auto& e : localTex) e.tex->Release();
        }
        LONG dn = InterlockedIncrement(&g_dumpsDone);
        StartupLog("Dump #%ld selesai: uncomp=%zu rt=%zu ct=%zu", (long)dn, localTex.size(), localRT.size(), localCT.size());
        Beep(880, 120);
    } else if (InterlockedCompareExchange(&g_triggerCapture, 0, 1) == 1) {
        g_setTexCalls  = 0;
        g_dipCalls     = 0;
        g_skipFloatFmt = 0;
        g_skipFourCC   = 0;
        g_skipNonTex   = 0;
        g_capturing    = true;
    }
    return g_origEndScene(dev);
}

static void PatchSlot(void** vtbl, int idx, void* hookFn, void** origOut) {
    DWORD oldProt = 0;
    if (VirtualProtect(&vtbl[idx], sizeof(void*), PAGE_EXECUTE_READWRITE, &oldProt)) {
        *origOut = vtbl[idx];
        vtbl[idx] = hookFn;
        VirtualProtect(&vtbl[idx], sizeof(void*), oldProt, &oldProt);
    }
}

static DWORD WINAPI InitThread(LPVOID) {
    InitializeCriticalSection(&g_cs);
    InitializeCriticalSection(&g_logCs);
    g_csReady = true;

    CreateDirectoryA("mattext_dump", nullptr);
    DeleteFileA("mattext_dump\\startup.txt");

    char cwd[MAX_PATH]{};
    GetCurrentDirectoryA(MAX_PATH, cwd);
    StartupLog("=== mattext_diag v2.1 loaded === cwd=%s", cwd);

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

    Sleep(3000);
    dev = *(IDirect3DDevice9**)0xC97C28;
    if (!dev) {
        StartupLog("GAGAL: 0xC97C28 menjadi NULL setelah Sleep(3000)");
        return 0;
    }
    g_devPtr = (DWORD)(uintptr_t)dev;

    void** vtbl = *(void***)dev;
    char modCT[128], modRT[128], modES[128], modST[128], modDIP[128];
    GetOwnerModule(vtbl[23], modCT, sizeof(modCT));
    GetOwnerModule(vtbl[37], modRT, sizeof(modRT));
    GetOwnerModule(vtbl[42], modES, sizeof(modES));
    GetOwnerModule(vtbl[65], modST, sizeof(modST));
    GetOwnerModule(vtbl[82], modDIP, sizeof(modDIP));
    StartupLog("Patched dev=0x%08lX vtbl=0x%08lX | CT=%s RT=%s ES=%s ST=%s DIP=%s",
        (unsigned long)g_devPtr, (unsigned long)(uintptr_t)vtbl, modCT, modRT, modES, modST, modDIP);

    PatchSlot(vtbl, 23, (void*)&Hook_CreateTexture,        (void**)&g_origCreateTexture);
    PatchSlot(vtbl, 37, (void*)&Hook_SetRenderTarget,      (void**)&g_origSetRT);
    PatchSlot(vtbl, 65, (void*)&Hook_SetTexture,           (void**)&g_origSetTexture);
    PatchSlot(vtbl, 82, (void*)&Hook_DrawIndexedPrimitive, (void**)&g_origDIP);
    PatchSlot(vtbl, 42, (void*)&Hook_EndScene,             (void**)&g_origEndScene);

    // Watchdog hotkey (F9 atau F11) - tidak bergantung pada flag LSB "& 1"
    bool prevDown = false;
    while (true) {
        bool down = ((GetAsyncKeyState(VK_F9) & 0x8000) != 0) ||
                    ((GetAsyncKeyState(VK_F11) & 0x8000) != 0);
        if (down && !prevDown) {
            LONG hitsBefore  = g_endSceneHits;
            LONG dumpsBefore = g_dumpsDone;
            DWORD currDev    = *(DWORD*)0xC97C28;
            InterlockedExchange(&g_triggerCapture, 1);
            StartupLog("Hotkey terdeteksi! hits=%ld currDev=0x%08lX", (long)hitsBefore, (unsigned long)currDev);

            Sleep(700);
            if (g_endSceneHits == hitsBefore) {
                char modNow[128] = "null";
                if (currDev) {
                    void** curVtbl = *(void***)currDev;
                    GetOwnerModule(curVtbl[42], modNow, sizeof(modNow));
                }
                StartupLog("PERINGATAN: EndScene hook TIDAK terpanggil setelah hotkey! currDev=0x%08lX vtbl[42]_owner=%s",
                    (unsigned long)currDev, modNow);
                Beep(300, 250);
            } else if (g_dumpsDone == dumpsBefore) {
                Sleep(400);
                if (g_dumpsDone == dumpsBefore) {
                    StartupLog("PERINGATAN: EndScene jalan (+%ld) tapi dump belum selesai", (long)(g_endSceneHits - hitsBefore));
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
