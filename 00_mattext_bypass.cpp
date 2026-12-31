#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <d3d9.h>

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// =========================
// Tipe fungsi D3D9 (x86 COM)
// =========================
using Reset_t = HRESULT(STDMETHODCALLTYPE*)(
    IDirect3DDevice9* self,
    D3DPRESENT_PARAMETERS* pPresentationParameters);

using SetRenderTarget_t = HRESULT(STDMETHODCALLTYPE*)(
    IDirect3DDevice9* self,
    DWORD renderTargetIndex,
    IDirect3DSurface9* pRenderTarget);

using DrawPrimitive_t = HRESULT(STDMETHODCALLTYPE*)(
    IDirect3DDevice9* self,
    D3DPRIMITIVETYPE primType,
    UINT startVertex,
    UINT primCount);

using DrawIndexedPrimitive_t = HRESULT(STDMETHODCALLTYPE*)(
    IDirect3DDevice9* self,
    D3DPRIMITIVETYPE primType,
    INT baseVertexIndex,
    UINT minVertexIndex,
    UINT numVertices,
    UINT startIndex,
    UINT primCount);

using DrawPrimitiveUP_t = HRESULT(STDMETHODCALLTYPE*)(
    IDirect3DDevice9* self,
    D3DPRIMITIVETYPE primType,
    UINT primCount,
    const void* pVertexStreamZeroData,
    UINT vertexStreamZeroStride);

using DrawIndexedPrimitiveUP_t = HRESULT(STDMETHODCALLTYPE*)(
    IDirect3DDevice9* self,
    D3DPRIMITIVETYPE primType,
    UINT minVertexIndex,
    UINT numVertices,
    UINT primCount,
    const void* pIndexData,
    D3DFORMAT indexDataFormat,
    const void* pVertexStreamZeroData,
    UINT vertexStreamZeroStride);

using D3DCompile_t = HRESULT(WINAPI*)(
    LPCVOID pSrcData, SIZE_T srcDataSize, LPCSTR pSourceName,
    const void* pDefines, void* pInclude, LPCSTR pEntrypoint,
    LPCSTR pTarget, UINT flags1, UINT flags2,
    void** ppCode, void** ppErrorMsgs);

struct MiniBlobVtbl {
    HRESULT(STDMETHODCALLTYPE* QueryInterface)(void*, REFIID, void**);
    ULONG(STDMETHODCALLTYPE* AddRef)(void*);
    ULONG(STDMETHODCALLTYPE* Release)(void*);
    LPVOID(STDMETHODCALLTYPE* GetBufferPointer)(void*);
    SIZE_T(STDMETHODCALLTYPE* GetBufferSize)(void*);
};
struct MiniBlob { MiniBlobVtbl* vtbl; };

// Helper IID agar aman di MinGW-w64 tanpa perlu -ldxguid
static REFIID GetTex9IID() {
#ifdef _MSC_VER
    return __uuidof(IDirect3DTexture9);
#else
    static const GUID kIID_IDirect3DTexture9 = {
        0x85c31227, 0x3de5, 0x4f00, { 0x9b, 0x3a, 0xf1, 0x1a, 0xc3, 0x8c, 0x18, 0xb5 }
    };
    return kIID_IDirect3DTexture9;
#endif
}

// Slot vtable IDirect3DDevice9
static constexpr size_t VTBL_RESET = 16;
static constexpr size_t VTBL_SETRT = 37;
static constexpr size_t VTBL_DP    = 81;
static constexpr size_t VTBL_DIP   = 82;
static constexpr size_t VTBL_DPUP  = 83;
static constexpr size_t VTBL_DIPUP = 84;

static constexpr size_t kHookSlots[6] = {
    VTBL_RESET, VTBL_SETRT, VTBL_DP, VTBL_DIP, VTBL_DPUP, VTBL_DIPUP
};

struct Config {
    bool enabled = true;
    int mode = 1;                  // 0=log only, 1=safe patch, 2=aggressive (+ps_3_0 fallback)
    bool patchOffscreen = true;
    bool patchWorld = true;
    bool forceNoCullWorld = true;
    bool worldTexOnly = false;     // true = TSS0 SELECTARG1 (abaikan vertex color/diffuse hitam)
    bool dumpBmp = true;
    int maxBmpDumps = 6;
    int maxBypassLogs = 80;
    uintptr_t devicePtrAddr = 0x00C97C28;
};

struct OrigVtbl {
    void* fn[6] = {};
    bool warnedWrap[6] = {};
};

struct RTStat {
    uintptr_t texPtr = 0;
    UINT w = 0;
    UINT h = 0;
    DWORD fmt = 0;
    bool sampPreset = false;
    bool dumped = false;
    uint32_t drawCount = 0;
};

struct ScopedFlag {
    bool& ref;
    explicit ScopedFlag(bool& r) : ref(r) { ref = true; }
    ~ScopedFlag() { ref = false; }
    ScopedFlag(const ScopedFlag&) = delete;
    ScopedFlag& operator=(const ScopedFlag&) = delete;
};

template <typename T>
static inline void SafeRelease(T*& p) {
    if (p) {
        p->Release();
        p = nullptr;
    }
}

// =========================
// State Global
// =========================
static HMODULE g_hSelf = nullptr;
static HMODULE g_hD3D9 = nullptr;
static HANDLE g_hThread = nullptr;

static char g_dirPath[MAX_PATH] = {};
static char g_logPath[MAX_PATH] = {};
static char g_iniPath[MAX_PATH] = {};
static Config g_cfg;

static std::mutex g_logMtx;
static std::mutex g_vtblMtx;
static std::mutex g_rtMtx;

static std::unordered_map<uintptr_t, OrigVtbl> g_origByVtbl;
static std::unordered_set<uintptr_t> g_trackedTexs;
static std::unordered_map<uintptr_t, RTStat> g_rtStats;

static std::atomic<bool> g_running{ false };
static std::atomic<bool> g_bbDirty{ true };
static std::atomic<UINT> g_bbW{ 0 };
static std::atomic<UINT> g_bbH{ 0 };
static std::atomic<DWORD> g_bbFmt{ 0 };
static std::atomic<DWORD> g_lastBBTryTick{ 0 };
static std::atomic<int> g_logCount{ 0 };
static std::atomic<int> g_worldHitLogs{ 0 };
static std::atomic<int> g_dumpCount{ 0 };
static std::atomic<int> g_dumpCountOther{ 0 };
static std::atomic<uint32_t> g_totalOffscreenDraws{ 0 };
static std::atomic<uint32_t> g_totalWorldHits{ 0 };

static IDirect3DDevice9* g_lastDev = nullptr;
static void** g_lastVtbl = nullptr;

// Fallback Pixel Shader 3.0 untuk Mode=2 jika propershaders memakai VS 3.0
static IDirect3DPixelShader9* g_fallbackPS3 = nullptr;
static IDirect3DDevice9* g_fallbackPSDev = nullptr;
static bool g_triedCompilePS3 = false;

// Re-entrancy guard per thread (aman untuk wrapper SAMPGraphicRestore -> propershaders)
static thread_local bool g_inBypass = false;

// Forward declarations hook
static HRESULT STDMETHODCALLTYPE HookReset(IDirect3DDevice9*, D3DPRESENT_PARAMETERS*);
static HRESULT STDMETHODCALLTYPE HookSetRT(IDirect3DDevice9*, DWORD, IDirect3DSurface9*);
static HRESULT STDMETHODCALLTYPE HookDP(IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, UINT);
static HRESULT STDMETHODCALLTYPE HookDIP(IDirect3DDevice9*, D3DPRIMITIVETYPE, INT, UINT, UINT, UINT, UINT);
static HRESULT STDMETHODCALLTYPE HookDPUP(IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, const void*, UINT);
static HRESULT STDMETHODCALLTYPE HookDIPUP(IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, UINT, UINT, const void*, D3DFORMAT, const void*, UINT);

static void* GetHookFuncByIndex(int i) {
    switch (i) {
    case 0: return reinterpret_cast<void*>(&HookReset);
    case 1: return reinterpret_cast<void*>(&HookSetRT);
    case 2: return reinterpret_cast<void*>(&HookDP);
    case 3: return reinterpret_cast<void*>(&HookDIP);
    case 4: return reinterpret_cast<void*>(&HookDPUP);
    case 5: return reinterpret_cast<void*>(&HookDIPUP);
    default: return nullptr;
    }
}

// =========================
// Helper Pembacaan Memori Aman (MSVC SEH / MinGW VirtualQuery)
// =========================
#ifndef _MSC_VER
static bool IsReadableRange(const void* addr, size_t bytes) {
    if (!addr || bytes == 0) return false;
    uintptr_t start = reinterpret_cast<uintptr_t>(addr);
    uintptr_t end = start + bytes;
    if (end < start) return false;

    uintptr_t cur = start;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<const void*>(cur), &mbi, sizeof(mbi)) == 0) {
            return false;
        }
        if (mbi.State != MEM_COMMIT) return false;

        const DWORD prot = mbi.Protect;
        if ((prot & PAGE_GUARD) || (prot & PAGE_NOACCESS)) return false;

        const DWORD readableMask =
            PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
            PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if ((prot & readableMask) == 0) return false;

        uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (regionEnd <= cur) return false;
        cur = regionEnd;
    }
    return true;
}
#endif

static bool SafeReadPtrRaw(const void* addr, void** out) {
    if (!addr || !out) return false;
#ifdef _MSC_VER
    __try {
        *out = *reinterpret_cast<void* const*>(addr);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
#else
    if (!IsReadableRange(addr, sizeof(void*))) return false;
    *out = *reinterpret_cast<void* const*>(addr);
    return true;
#endif
}

static bool SafeGetVtbl(const void* obj, void*** outVtbl) {
    void* raw = nullptr;
    if (!SafeReadPtrRaw(obj, &raw) || !raw) return false;
    *outVtbl = reinterpret_cast<void**>(raw);
    return true;
}

static bool PatchVtableSlot(void** vtbl, size_t index, void* newFn) {
    if (!vtbl || !newFn) return false;
    DWORD oldProt = 0;
    void** slot = &vtbl[index];
    if (!VirtualProtect(slot, sizeof(void*), PAGE_EXECUTE_READWRITE, &oldProt)) {
        return false;
    }
    InterlockedExchangePointer(slot, newFn);
    DWORD dummy = 0;
    VirtualProtect(slot, sizeof(void*), oldProt, &dummy);
    return true;
}

static void RestoreVtableSlot(void** vtbl, size_t index, void* hookFn, void* origFn) {
    void* cur = nullptr;
    if (!SafeReadPtrRaw(&vtbl[index], &cur)) return;
    if (cur == hookFn && origFn) {
        PatchVtableSlot(vtbl, index, origFn);
    }
}

// =========================
// Path, INI & Logging
// =========================
static void BuildPaths() {
    char selfPath[MAX_PATH] = {};
    GetModuleFileNameA(g_hSelf, selfPath, MAX_PATH);
    char* slash = std::strrchr(selfPath, '\\');
    if (!slash) slash = std::strrchr(selfPath, '/');
    if (slash) *(slash + 1) = '\0';

    std::snprintf(g_dirPath, sizeof(g_dirPath), "%s", selfPath);
    std::snprintf(g_logPath, sizeof(g_logPath), "%s00_mattext_bypass_2.log", selfPath);
    std::snprintf(g_iniPath, sizeof(g_iniPath), "%s00_mattext_bypass.ini", selfPath);
}

static void WriteLog(const char* fmt, ...) {
    if (!g_logPath[0]) return;
    SYSTEMTIME st{};
    GetLocalTime(&st);

    char msg[1024] = {};
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    std::lock_guard<std::mutex> lock(g_logMtx);
    FILE* f = std::fopen(g_logPath, "a");
    if (!f) return;
    std::fprintf(f, "[%02d:%02d:%02d.%03d] %s\n",
                 st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, msg);
    std::fclose(f);
}

static void LoadConfig() {
    g_cfg.enabled = GetPrivateProfileIntA("Settings", "Enabled", 1, g_iniPath) != 0;
    g_cfg.mode = GetPrivateProfileIntA("Settings", "Mode", 1, g_iniPath);
    g_cfg.patchOffscreen = GetPrivateProfileIntA("Settings", "PatchOffscreen", 1, g_iniPath) != 0;
    g_cfg.patchWorld = GetPrivateProfileIntA("Settings", "PatchWorld", 1, g_iniPath) != 0;
    g_cfg.forceNoCullWorld = GetPrivateProfileIntA("Settings", "ForceNoCullWorld", 1, g_iniPath) != 0;
    g_cfg.worldTexOnly = GetPrivateProfileIntA("Settings", "WorldTexOnly", 0, g_iniPath) != 0;
    g_cfg.dumpBmp = GetPrivateProfileIntA("Settings", "DumpBmp", 1, g_iniPath) != 0;
    g_cfg.maxBmpDumps = GetPrivateProfileIntA("Settings", "MaxBmpDumps", 6, g_iniPath);
    g_cfg.maxBypassLogs = GetPrivateProfileIntA("Settings", "MaxBypassLogs", 80, g_iniPath);

    char addrBuf[64] = {};
    GetPrivateProfileStringA("Settings", "DevicePtrAddr", "0xC97C28", addrBuf, sizeof(addrBuf), g_iniPath);
    unsigned long parsed = std::strtoul(addrBuf, nullptr, 0);
    if (parsed != 0) g_cfg.devicePtrAddr = static_cast<uintptr_t>(parsed);
}

static void FormatAddr(const void* addr, char* out, size_t outSz) {
    if (!addr) {
        std::snprintf(out, outSz, "NULL");
        return;
    }
    HMODULE mod = nullptr;
    if (GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(addr), &mod) && mod) {
        char path[MAX_PATH] = {};
        if (GetModuleFileNameA(mod, path, MAX_PATH) > 0) {
            const char* name = std::strrchr(path, '\\');
            if (!name) name = std::strrchr(path, '/');
            name = name ? (name + 1) : path;
            uintptr_t off = reinterpret_cast<uintptr_t>(addr) - reinterpret_cast<uintptr_t>(mod);
            std::snprintf(out, outSz, "%s+0x%X", name, static_cast<unsigned int>(off));
            return;
        }
    }
    std::snprintf(out, outSz, "0x%08X", static_cast<unsigned int>(reinterpret_cast<uintptr_t>(addr)));
}

// Hot-path: self pasti valid karena method vtable-nya sedang dipanggil
static OrigVtbl GetOrigForObject(const void* self) {
    if (!self) return OrigVtbl{};
    void* raw = *reinterpret_cast<void* const*>(self);
    if (!raw) return OrigVtbl{};
    uintptr_t vtblKey = reinterpret_cast<uintptr_t>(raw);
    std::lock_guard<std::mutex> lock(g_vtblMtx);
    auto it = g_origByVtbl.find(vtblKey);
    return (it != g_origByVtbl.end()) ? it->second : OrigVtbl{};
}

static bool IsPowerOfTwo(UINT x) {
    return x != 0 && (x & (x - 1)) == 0;
}

static bool IsColorRTFormat(DWORD fmt) {
    return fmt == D3DFMT_A8R8G8B8 || fmt == D3DFMT_X8R8G8B8;
}

static bool IsSampMatTextPreset(UINT w, UINT h, DWORD fmt) {
    return IsColorRTFormat(fmt) &&
           IsPowerOfTwo(w) && IsPowerOfTwo(h) &&
           w >= 32 && h >= 32 && w <= 512 && h <= 512;
}

static bool CanLogGeneral() {
    int cur = g_logCount.load();
    if (cur >= g_cfg.maxBypassLogs) return false;
    return g_logCount.fetch_add(1) < g_cfg.maxBypassLogs;
}

static bool CanLogWorldHit() {
    int cur = g_worldHitLogs.load();
    if (cur >= g_cfg.maxBypassLogs) return false;
    return g_worldHitLogs.fetch_add(1) < g_cfg.maxBypassLogs;
}

static void RefreshBackBufferInfo(IDirect3DDevice9* self) {
    if (!g_bbDirty.load()) return;
    DWORD now = GetTickCount();
    if (static_cast<DWORD>(now - g_lastBBTryTick.load()) < 500) return;
    g_lastBBTryTick.store(now);

    IDirect3DSurface9* bb = nullptr;
    if (SUCCEEDED(self->GetBackBuffer(0, 0, D3DBACKBUFFER_TYPE_MONO, &bb)) && bb) {
        D3DSURFACE_DESC desc{};
        if (SUCCEEDED(bb->GetDesc(&desc))) {
            g_bbW.store(desc.Width);
            g_bbH.store(desc.Height);
            g_bbFmt.store(static_cast<DWORD>(desc.Format));
            g_bbDirty.store(false);
            WriteLog("INFO: BB=%ux%u(f=%u) | Mode=%d OffscreenPatch=%d WorldPatch=%d NoCull=%d TexOnly=%d",
                     desc.Width, desc.Height, static_cast<unsigned int>(desc.Format),
                     g_cfg.mode, g_cfg.patchOffscreen ? 1 : 0, g_cfg.patchWorld ? 1 : 0,
                     g_cfg.forceNoCullWorld ? 1 : 0, g_cfg.worldTexOnly ? 1 : 0);
        }
        SafeRelease(bb);
    }
}

static UINT GetVSVersionMajor(IDirect3DVertexShader9* vs) {
    if (!vs) return 0;
    UINT sz = 0;
    if (FAILED(vs->GetFunction(nullptr, &sz)) || sz < 4 || sz > 65536) return 0;
    std::vector<uint8_t> buf(sz);
    if (FAILED(vs->GetFunction(buf.data(), &sz))) return 0;
    DWORD token = 0;
    std::memcpy(&token, buf.data(), sizeof(DWORD));
    return (token >> 8) & 0xFF;
}

// Compile ps_3_0 passthrough sederhana secara dinamis (untuk Mode=2 + VS 3.0)
static IDirect3DPixelShader9* GetOrCreateFallbackPS3(IDirect3DDevice9* self) {
    if (g_fallbackPS3 && g_fallbackPSDev == self) return g_fallbackPS3;
    if (g_fallbackPS3 && g_fallbackPSDev != self) {
        SafeRelease(g_fallbackPS3);
        g_fallbackPSDev = nullptr;
        g_triedCompilePS3 = false;
    }
    if (g_triedCompilePS3) return nullptr;
    g_triedCompilePS3 = true;

    HMODULE hComp = LoadLibraryA("d3dcompiler_47.dll");
    if (!hComp) hComp = LoadLibraryA("d3dcompiler_43.dll");
    if (!hComp) {
        WriteLog("WARN: d3dcompiler_47/43.dll tidak ditemukan; fallback ps_3_0 dinonaktifkan.");
        return nullptr;
    }

    auto compileFn = reinterpret_cast<D3DCompile_t>(
        reinterpret_cast<void*>(GetProcAddress(hComp, "D3DCompile")));
    if (!compileFn) {
        WriteLog("WARN: D3DCompile tidak ditemukan di d3dcompiler.");
        return nullptr;
    }

    static const char kHLSL[] =
        "sampler2D s0 : register(s0);\n"
        "float4 main(float2 uv : TEXCOORD0) : COLOR0 { return tex2D(s0, uv); }\n";

    void* rawBlob = nullptr;
    void* rawErr = nullptr;
    HRESULT hr = compileFn(kHLSL, sizeof(kHLSL) - 1, "mattext_ps3", nullptr, nullptr,
                           "main", "ps_3_0", 0, 0, &rawBlob, &rawErr);
    if (rawErr) {
        reinterpret_cast<MiniBlob*>(rawErr)->vtbl->Release(rawErr);
    }
    if (FAILED(hr) || !rawBlob) {
        WriteLog("WARN: Gagal compile fallback ps_3_0 (hr=0x%08X).", static_cast<unsigned int>(hr));
        return nullptr;
    }

    auto* blob = reinterpret_cast<MiniBlob*>(rawBlob);
    const void* code = blob->vtbl->GetBufferPointer(rawBlob);
    SIZE_T sz = blob->vtbl->GetBufferSize(rawBlob);
    if (code && sz >= 4) {
        hr = self->CreatePixelShader(reinterpret_cast<const DWORD*>(code), &g_fallbackPS3);
        if (SUCCEEDED(hr) && g_fallbackPS3) {
            g_fallbackPSDev = self;
            WriteLog("OK: Fallback ps_3_0 passthrough siap (dev=0x%08X).",
                     static_cast<unsigned int>(reinterpret_cast<uintptr_t>(self)));
        } else {
            WriteLog("WARN: CreatePixelShader fallback ps_3_0 gagal (hr=0x%08X).",
                     static_cast<unsigned int>(hr));
            g_fallbackPS3 = nullptr;
        }
    }
    blob->vtbl->Release(rawBlob);
    return g_fallbackPS3;
}

// Dump tekstur RT ke BMP 24-bit (di-composite di atas ungu gelap 128,0,128)
static void DumpSurfaceStatsAndBmp(IDirect3DDevice9* self, IDirect3DSurface9* rtSurf,
                                   const RTStat& st, bool allowFileWrite) {
    D3DSURFACE_DESC desc{};
    if (FAILED(rtSurf->GetDesc(&desc))) return;
    if (!IsColorRTFormat(static_cast<DWORD>(desc.Format))) return;
    if (desc.MultiSampleType != D3DMULTISAMPLE_NONE) return;
    if (desc.Width == 0 || desc.Height == 0 || desc.Width > 1024 || desc.Height > 1024) return;

    IDirect3DSurface9* sysSurf = nullptr;
    if (FAILED(self->CreateOffscreenPlainSurface(desc.Width, desc.Height, desc.Format,
                                                 D3DPOOL_SYSTEMMEM, &sysSurf, nullptr)) || !sysSurf) {
        return;
    }

    HRESULT hrCopy = self->GetRenderTargetData(rtSurf, sysSurf);
    if (FAILED(hrCopy)) {
        WriteLog("DIAG_DUMP_FAIL tex=0x%08X %ux%u GetRenderTargetData hr=0x%08X",
                 static_cast<unsigned int>(st.texPtr), desc.Width, desc.Height,
                 static_cast<unsigned int>(hrCopy));
        SafeRelease(sysSurf);
        return;
    }

    D3DLOCKED_RECT lr{};
    if (FAILED(sysSurf->LockRect(&lr, nullptr, D3DLOCK_READONLY))) {
        SafeRelease(sysSurf);
        return;
    }

    const uint32_t total = desc.Width * desc.Height;
    uint32_t alphaGt0 = 0;
    uint32_t alphaEq255 = 0;
    uint32_t rgbGt0 = 0;
    const bool hasAlpha = (desc.Format == D3DFMT_A8R8G8B8);

    char bmpName[MAX_PATH] = {};
    FILE* f = nullptr;
    LONG stride = ((static_cast<LONG>(desc.Width) * 3) + 3) & ~3;
    std::vector<uint8_t> row;

    if (allowFileWrite && g_cfg.dumpBmp) {
        int id = g_dumpCount.fetch_add(1);
        std::snprintf(bmpName, sizeof(bmpName), "%smattext_dump_%d_%ux%u.bmp",
                      g_dirPath, id, desc.Width, desc.Height);
        f = std::fopen(bmpName, "wb");
        if (f) {
            BITMAPFILEHEADER bfh{};
            BITMAPINFOHEADER bih{};
            bfh.bfType = 0x4D42;
            bfh.bfOffBits = sizeof(bfh) + sizeof(bih);
            bfh.bfSize = bfh.bfOffBits + static_cast<DWORD>(stride * desc.Height);
            bih.biSize = sizeof(bih);
            bih.biWidth = static_cast<LONG>(desc.Width);
            bih.biHeight = -static_cast<LONG>(desc.Height);
            bih.biPlanes = 1;
            bih.biBitCount = 24;
            bih.biCompression = BI_RGB;
            std::fwrite(&bfh, 1, sizeof(bfh), f);
            std::fwrite(&bih, 1, sizeof(bih), f);
            row.assign(static_cast<size_t>(stride), 0);
        }
    }

    for (UINT y = 0; y < desc.Height; ++y) {
        const uint8_t* src = static_cast<const uint8_t*>(lr.pBits) + y * lr.Pitch;
        for (UINT x = 0; x < desc.Width; ++x) {
            const uint8_t b = src[x * 4 + 0];
            const uint8_t g = src[x * 4 + 1];
            const uint8_t r = src[x * 4 + 2];
            const uint8_t a = hasAlpha ? src[x * 4 + 3] : 255;

            if (a > 0) ++alphaGt0;
            if (a == 255) ++alphaEq255;
            if (r > 0 || g > 0 || b > 0) ++rgbGt0;

            if (f) {
                row[x * 3 + 0] = static_cast<uint8_t>((b * a + 128 * (255 - a)) / 255);
                row[x * 3 + 1] = static_cast<uint8_t>((g * a + 0   * (255 - a)) / 255);
                row[x * 3 + 2] = static_cast<uint8_t>((r * a + 128 * (255 - a)) / 255);
            }
        }
        if (f) {
            std::fwrite(row.data(), 1, static_cast<size_t>(stride), f);
        }
    }

    if (f) std::fclose(f);
    sysSurf->UnlockRect();
    SafeRelease(sysSurf);

    WriteLog("RT_BAKED tex=0x%08X %ux%u(f=%u,samp=%d) draws=%u alpha>0=%u/%u alpha255=%u rgb>0=%u%s%s",
             static_cast<unsigned int>(st.texPtr), desc.Width, desc.Height,
             static_cast<unsigned int>(desc.Format), st.sampPreset ? 1 : 0,
             st.drawCount, alphaGt0, total, alphaEq255, rgbGt0,
             f ? " bmp=" : "", f ? bmpName : "");
}

// =========================
// Inti Tambalan Draw (OFFSCREEN_RT & WORLD_RT)
// =========================
template <typename CallOrigFn>
static HRESULT ExecutePatchedDraw(
    IDirect3DDevice9* self,
    const char* tag,
    UINT primCount,
    UINT numVerts,
    CallOrigFn&& callOrig)
{
    RefreshBackBufferInfo(self);
    const UINT bbW = g_bbW.load();
    const UINT bbH = g_bbH.load();

    bool isOffscreen = false;
    bool isColorRT = false;
    bool isTrackedSelfRT = false;
    UINT rtW = 0, rtH = 0;
    DWORD rtFmt = 0;
    uintptr_t rtSurfKey = 0;

    IDirect3DSurface9* rt = nullptr;
    if (SUCCEEDED(self->GetRenderTarget(0, &rt)) && rt) {
        rtSurfKey = reinterpret_cast<uintptr_t>(rt);
        D3DSURFACE_DESC rd{};
        if (SUCCEEDED(rt->GetDesc(&rd))) {
            rtW = rd.Width;
            rtH = rd.Height;
            rtFmt = static_cast<DWORD>(rd.Format);
            isColorRT = IsColorRTFormat(rtFmt);
            if (bbW > 0 && bbH > 0 && (rtW != bbW || rtH != bbH)) {
                isOffscreen = true;
            }
        }
        SafeRelease(rt);
    }

    if (isOffscreen && isColorRT) {
        std::lock_guard<std::mutex> lock(g_rtMtx);
        auto it = g_rtStats.find(rtSurfKey);
        if (it != g_rtStats.end()) {
            it->second.drawCount++;
            isTrackedSelfRT = true;
        }
        g_totalOffscreenDraws.fetch_add(1);
    }

    uintptr_t tex0Ptr = 0;
    bool isMatTextWorldHit = false;
    UINT texW = 0, texH = 0;
    DWORD texFmt = 0;

    if (!isOffscreen) {
        IDirect3DBaseTexture9* baseTex = nullptr;
        if (SUCCEEDED(self->GetTexture(0, &baseTex)) && baseTex) {
            tex0Ptr = reinterpret_cast<uintptr_t>(baseTex);
            {
                std::lock_guard<std::mutex> lock(g_rtMtx);
                if (g_trackedTexs.find(tex0Ptr) != g_trackedTexs.end()) {
                    isMatTextWorldHit = true;
                }
            }
            if (isMatTextWorldHit && baseTex->GetType() == D3DRTYPE_TEXTURE) {
                D3DSURFACE_DESC td{};
                if (SUCCEEDED(static_cast<IDirect3DTexture9*>(baseTex)->GetLevelDesc(0, &td))) {
                    texW = td.Width;
                    texH = td.Height;
                    texFmt = static_cast<DWORD>(td.Format);
                }
            }
            SafeRelease(baseTex);
        }
    }

    if (!isOffscreen && !isMatTextWorldHit) {
        return callOrig();
    }

    const bool doPatch = (g_cfg.mode >= 1) && (
        (isOffscreen && isColorRT && g_cfg.patchOffscreen && isTrackedSelfRT) ||
        (isMatTextWorldHit && g_cfg.patchWorld)
    );

    const bool logOff = isOffscreen && CanLogGeneral();
    const bool logHit = isMatTextWorldHit && CanLogWorldHit();
    if (isMatTextWorldHit) g_totalWorldHits.fetch_add(1);

    DWORD origCW = 0x0F, origScissor = 0, origStencil = 0, origZ = 0, origCull = 0;
    DWORD origLight = 0, origFog = 0;
    DWORD origAT = 0, origARef = 0, origAFunc = 0;
    DWORD origAB = 0, origSrcB = 0, origDstB = 0;
    DWORD origCOp = 0, origCA1 = 0, origCA2 = 0;
    DWORD origAOp = 0, origAA1 = 0, origAA2 = 0;

    IDirect3DPixelShader9* origPS = nullptr;
    IDirect3DVertexShader9* origVS = nullptr;
    UINT vsMajor = 0;
    DWORD fvf = 0;

    if (doPatch || logOff || logHit) {
        self->GetRenderState(D3DRS_COLORWRITEENABLE, &origCW);
        self->GetRenderState(D3DRS_SCISSORTESTENABLE, &origScissor);
        self->GetRenderState(D3DRS_STENCILENABLE, &origStencil);
        self->GetRenderState(D3DRS_ZENABLE, &origZ);
        self->GetRenderState(D3DRS_CULLMODE, &origCull);
        self->GetRenderState(D3DRS_LIGHTING, &origLight);
        self->GetRenderState(D3DRS_FOGENABLE, &origFog);
        self->GetRenderState(D3DRS_ALPHATESTENABLE, &origAT);
        self->GetRenderState(D3DRS_ALPHAREF, &origARef);
        self->GetRenderState(D3DRS_ALPHAFUNC, &origAFunc);
        self->GetRenderState(D3DRS_ALPHABLENDENABLE, &origAB);
        self->GetRenderState(D3DRS_SRCBLEND, &origSrcB);
        self->GetRenderState(D3DRS_DESTBLEND, &origDstB);
        self->GetTextureStageState(0, D3DTSS_COLOROP, &origCOp);
        self->GetTextureStageState(0, D3DTSS_COLORARG1, &origCA1);
        self->GetTextureStageState(0, D3DTSS_COLORARG2, &origCA2);
        self->GetTextureStageState(0, D3DTSS_ALPHAOP, &origAOp);
        self->GetTextureStageState(0, D3DTSS_ALPHAARG1, &origAA1);
        self->GetTextureStageState(0, D3DTSS_ALPHAARG2, &origAA2);
        self->GetPixelShader(&origPS);
        self->GetVertexShader(&origVS);
        self->GetFVF(&fvf);
        if (origVS) vsMajor = GetVSVersionMajor(origVS);
    }

    bool mCW = false, mScissor = false, mStencil = false, mZ = false, mCull = false;
    bool mLight = false, mFog = false, mAT = false, mAB = false, mTSS = false, mPS = false;
    const char* psAction = "KEEP";

    if (doPatch) {
        if (origCW != 0x0F) { self->SetRenderState(D3DRS_COLORWRITEENABLE, 0x0F); mCW = true; }
        if (origScissor)    { self->SetRenderState(D3DRS_SCISSORTESTENABLE, FALSE); mScissor = true; }

        if (isOffscreen) {
            if (origStencil) { self->SetRenderState(D3DRS_STENCILENABLE, FALSE); mStencil = true; }
            if (origZ != D3DZB_FALSE) { self->SetRenderState(D3DRS_ZENABLE, D3DZB_FALSE); mZ = true; }
            if (origCull != D3DCULL_NONE) { self->SetRenderState(D3DRS_CULLMODE, D3DCULL_NONE); mCull = true; }
            if (origLight) { self->SetRenderState(D3DRS_LIGHTING, FALSE); mLight = true; }
            if (origFog)   { self->SetRenderState(D3DRS_FOGENABLE, FALSE); mFog = true; }
            if (origAT)    { self->SetRenderState(D3DRS_ALPHATESTENABLE, FALSE); mAT = true; }

            if (origAB && origSrcB == D3DBLEND_ZERO && origDstB == D3DBLEND_ONE) {
                self->SetRenderState(D3DRS_SRCBLEND, D3DBLEND_SRCALPHA);
                self->SetRenderState(D3DRS_DESTBLEND, D3DBLEND_INVSRCALPHA);
                mAB = true;
            }
            if (origCOp == D3DTOP_DISABLE || origAOp == D3DTOP_DISABLE) {
                self->SetTextureStageState(0, D3DTSS_COLOROP, D3DTOP_MODULATE);
                self->SetTextureStageState(0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
                self->SetTextureStageState(0, D3DTSS_COLORARG2, D3DTA_DIFFUSE);
                self->SetTextureStageState(0, D3DTSS_ALPHAOP, D3DTOP_MODULATE);
                self->SetTextureStageState(0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
                self->SetTextureStageState(0, D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
                mTSS = true;
            }
        } else {
            if (g_cfg.forceNoCullWorld && origCull != D3DCULL_NONE) {
                self->SetRenderState(D3DRS_CULLMODE, D3DCULL_NONE);
                mCull = true;
            }
            if (origAT && (origAFunc != D3DCMP_GREATEREQUAL || origARef > 1)) {
                self->SetRenderState(D3DRS_ALPHAFUNC, D3DCMP_GREATEREQUAL);
                self->SetRenderState(D3DRS_ALPHAREF, 1);
                mAT = true;
            }
            if (origAB && origSrcB == D3DBLEND_ZERO && origDstB == D3DBLEND_ONE) {
                self->SetRenderState(D3DRS_SRCBLEND, D3DBLEND_SRCALPHA);
                self->SetRenderState(D3DRS_DESTBLEND, D3DBLEND_INVSRCALPHA);
                mAB = true;
            }
            if (g_cfg.worldTexOnly) {
                self->SetTextureStageState(0, D3DTSS_COLOROP, D3DTOP_SELECTARG1);
                self->SetTextureStageState(0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
                self->SetTextureStageState(0, D3DTSS_ALPHAOP, D3DTOP_SELECTARG1);
                self->SetTextureStageState(0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
                mTSS = true;
            } else if (origCOp == D3DTOP_DISABLE || origAOp == D3DTOP_DISABLE) {
                self->SetTextureStageState(0, D3DTSS_COLOROP, D3DTOP_MODULATE);
                self->SetTextureStageState(0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
                self->SetTextureStageState(0, D3DTSS_COLORARG2, D3DTA_DIFFUSE);
                self->SetTextureStageState(0, D3DTSS_ALPHAOP, D3DTOP_MODULATE);
                self->SetTextureStageState(0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
                self->SetTextureStageState(0, D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
                mTSS = true;
            }
        }

        if (origPS != nullptr) {
            if (!origVS || vsMajor < 3) {
                if (SUCCEEDED(self->SetPixelShader(nullptr))) {
                    mPS = true;
                    psAction = "NULL";
                }
            } else if (g_cfg.mode >= 2) {
                IDirect3DPixelShader9* fbPS = GetOrCreateFallbackPS3(self);
                if (fbPS && SUCCEEDED(self->SetPixelShader(fbPS))) {
                    mPS = true;
                    psAction = "FB_PS3";
                } else {
                    psAction = "VS3_NO_FB";
                }
            } else {
                psAction = "VS3_SKIP_NULL";
            }
        }
    }

    HRESULT hr = callOrig();

    if (mPS)      self->SetPixelShader(origPS);
    if (mCW)      self->SetRenderState(D3DRS_COLORWRITEENABLE, origCW);
    if (mScissor) self->SetRenderState(D3DRS_SCISSORTESTENABLE, origScissor);
    if (mStencil) self->SetRenderState(D3DRS_STENCILENABLE, origStencil);
    if (mZ)       self->SetRenderState(D3DRS_ZENABLE, origZ);
    if (mCull)    self->SetRenderState(D3DRS_CULLMODE, origCull);
    if (mLight)   self->SetRenderState(D3DRS_LIGHTING, origLight);
    if (mFog)     self->SetRenderState(D3DRS_FOGENABLE, origFog);
    if (mAT) {
        self->SetRenderState(D3DRS_ALPHATESTENABLE, origAT);
        self->SetRenderState(D3DRS_ALPHAFUNC, origAFunc);
        self->SetRenderState(D3DRS_ALPHAREF, origARef);
    }
    if (mAB) {
        self->SetRenderState(D3DRS_ALPHABLENDENABLE, origAB);
        self->SetRenderState(D3DRS_SRCBLEND, origSrcB);
        self->SetRenderState(D3DRS_DESTBLEND, origDstB);
    }
    if (mTSS) {
        self->SetTextureStageState(0, D3DTSS_COLOROP, origCOp);
        self->SetTextureStageState(0, D3DTSS_COLORARG1, origCA1);
        self->SetTextureStageState(0, D3DTSS_COLORARG2, origCA2);
        self->SetTextureStageState(0, D3DTSS_ALPHAOP, origAOp);
        self->SetTextureStageState(0, D3DTSS_ALPHAARG1, origAA1);
        self->SetTextureStageState(0, D3DTSS_ALPHAARG2, origAA2);
    }

    if (logHit) {
        WriteLog("WORLD_RT_HIT[%s] hr=0x%08X tex=0x%08X(%ux%u,f=%u) RT=%ux%u PS=%d->%s VS=%d(v%u) FVF=0x%X CW=0x%X AT=%u(ref=%u,fn=%u) AB=%u(%u,%u) CULL=%u prim=%u,v=%u",
                 tag, static_cast<unsigned int>(hr),
                 static_cast<unsigned int>(tex0Ptr), texW, texH, static_cast<unsigned int>(texFmt),
                 rtW, rtH, origPS ? 1 : 0, psAction, origVS ? 1 : 0, vsMajor,
                 static_cast<unsigned int>(fvf), static_cast<unsigned int>(origCW),
                 origAT, origARef, origAFunc, origAB, origSrcB, origDstB, origCull,
                 primCount, numVerts);
    } else if (logOff) {
        WriteLog("OFFSCREEN_RT[%s] hr=0x%08X RT=%ux%u(f=%u) PS=%d->%s VS=%d(v%u) FVF=0x%X CW=0x%X Z=%u SC=%u ST=%u AT=%u AB=%u(%u,%u) CULL=%u prim=%u,v=%u",
                 tag, static_cast<unsigned int>(hr),
                 rtW, rtH, static_cast<unsigned int>(rtFmt),
                 origPS ? 1 : 0, psAction, origVS ? 1 : 0, vsMajor,
                 static_cast<unsigned int>(fvf), static_cast<unsigned int>(origCW),
                 origZ, origScissor, origStencil, origAT, origAB, origSrcB, origDstB, origCull,
                 primCount, numVerts);
    }

    SafeRelease(origPS);
    SafeRelease(origVS);
    return hr;
}

// =========================
// Hook Functions
// =========================
static HRESULT STDMETHODCALLTYPE HookReset(
    IDirect3DDevice9* self, D3DPRESENT_PARAMETERS* pParams)
{
    OrigVtbl orig = GetOrigForObject(self);
    auto origFn = reinterpret_cast<Reset_t>(orig.fn[0]);
    if (!origFn) return D3DERR_INVALIDCALL;

    if (g_inBypass) return origFn(self, pParams);
    ScopedFlag guard(g_inBypass);

    SafeRelease(g_fallbackPS3);
    g_fallbackPSDev = nullptr;
    g_triedCompilePS3 = false;
    {
        std::lock_guard<std::mutex> lock(g_rtMtx);
        g_trackedTexs.clear();
        g_rtStats.clear();
    }
    g_bbDirty.store(true);

    return origFn(self, pParams);
}

static HRESULT STDMETHODCALLTYPE HookSetRT(
    IDirect3DDevice9* self, DWORD rtIndex, IDirect3DSurface9* pRT)
{
    OrigVtbl orig = GetOrigForObject(self);
    auto origFn = reinterpret_cast<SetRenderTarget_t>(orig.fn[1]);
    if (!origFn) return D3DERR_INVALIDCALL;

    if (g_inBypass || !g_cfg.enabled || rtIndex != 0) {
        return origFn(self, rtIndex, pRT);
    }
    ScopedFlag guard(g_inBypass);
    RefreshBackBufferInfo(self);

    IDirect3DSurface9* prevRT = nullptr;
    if (SUCCEEDED(self->GetRenderTarget(0, &prevRT)) && prevRT && prevRT != pRT) {
        RTStat toDump{};
        bool shouldDump = false;
        bool writeFile = false;
        {
            std::lock_guard<std::mutex> lock(g_rtMtx);
            auto it = g_rtStats.find(reinterpret_cast<uintptr_t>(prevRT));
            if (it != g_rtStats.end() && it->second.drawCount > 0 && !it->second.dumped) {
                it->second.dumped = true;
                toDump = it->second;
                shouldDump = true;
                if (toDump.sampPreset) {
                    writeFile = (g_dumpCount.load() < g_cfg.maxBmpDumps);
                } else {
                    writeFile = (g_dumpCountOther.fetch_add(1) < 2 && g_dumpCount.load() < g_cfg.maxBmpDumps);
                }
            }
        }
        if (shouldDump) {
            DumpSurfaceStatsAndBmp(self, prevRT, toDump, writeFile);
        }
    }
    SafeRelease(prevRT);

    HRESULT hr = origFn(self, rtIndex, pRT);

    if (SUCCEEDED(hr) && pRT) {
        D3DSURFACE_DESC desc{};
        if (SUCCEEDED(pRT->GetDesc(&desc))) {
            const UINT bbW = g_bbW.load();
            const UINT bbH = g_bbH.load();
            const DWORD fmt = static_cast<DWORD>(desc.Format);
            const bool isOff = (bbW > 0 && bbH > 0) && (desc.Width != bbW || desc.Height != bbH);

            if (isOff && IsColorRTFormat(fmt) && desc.Width >= 16 && desc.Height >= 16 &&
                desc.Width <= 1024 && desc.Height <= 1024) {
                IDirect3DTexture9* tex = nullptr;
                uintptr_t texPtr = 0;
                if (SUCCEEDED(pRT->GetContainer(GetTex9IID(),
                                                reinterpret_cast<void**>(&tex))) && tex) {
                    texPtr = reinterpret_cast<uintptr_t>(tex);
                    SafeRelease(tex);
                }
                if (texPtr != 0) {
                    std::lock_guard<std::mutex> lock(g_rtMtx);
                    g_trackedTexs.insert(texPtr);
                    RTStat& st = g_rtStats[reinterpret_cast<uintptr_t>(pRT)];
                    st.texPtr = texPtr;
                    st.w = desc.Width;
                    st.h = desc.Height;
                    st.fmt = fmt;
                    st.sampPreset = IsSampMatTextPreset(desc.Width, desc.Height, fmt);
                    if (st.drawCount == 0 && CanLogGeneral()) {
                        WriteLog("RT_TRACK tex=0x%08X surf=0x%08X %ux%u(f=%u,samp=%d)",
                                 static_cast<unsigned int>(texPtr),
                                 static_cast<unsigned int>(reinterpret_cast<uintptr_t>(pRT)),
                                 desc.Width, desc.Height, static_cast<unsigned int>(fmt),
                                 st.sampPreset ? 1 : 0);
                    }
                }
            }
        }
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE HookDP(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE pt, UINT startVertex, UINT primCount)
{
    OrigVtbl orig = GetOrigForObject(self);
    auto origFn = reinterpret_cast<DrawPrimitive_t>(orig.fn[2]);
    if (!origFn) return D3DERR_INVALIDCALL;
    if (g_inBypass || !g_cfg.enabled) return origFn(self, pt, startVertex, primCount);

    ScopedFlag guard(g_inBypass);
    return ExecutePatchedDraw(self, "DP", primCount, 0, [&]() {
        return origFn(self, pt, startVertex, primCount);
    });
}

static HRESULT STDMETHODCALLTYPE HookDIP(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE pt, INT baseVertexIndex,
    UINT minVertexIndex, UINT numVertices, UINT startIndex, UINT primCount)
{
    OrigVtbl orig = GetOrigForObject(self);
    auto origFn = reinterpret_cast<DrawIndexedPrimitive_t>(orig.fn[3]);
    if (!origFn) return D3DERR_INVALIDCALL;
    if (g_inBypass || !g_cfg.enabled) {
        return origFn(self, pt, baseVertexIndex, minVertexIndex, numVertices, startIndex, primCount);
    }

    ScopedFlag guard(g_inBypass);
    return ExecutePatchedDraw(self, "DIP", primCount, numVertices, [&]() {
        return origFn(self, pt, baseVertexIndex, minVertexIndex, numVertices, startIndex, primCount);
    });
}

static HRESULT STDMETHODCALLTYPE HookDPUP(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE pt, UINT primCount,
    const void* pVertData, UINT stride)
{
    OrigVtbl orig = GetOrigForObject(self);
    auto origFn = reinterpret_cast<DrawPrimitiveUP_t>(orig.fn[4]);
    if (!origFn) return D3DERR_INVALIDCALL;
    if (g_inBypass || !g_cfg.enabled) return origFn(self, pt, primCount, pVertData, stride);

    ScopedFlag guard(g_inBypass);
    return ExecutePatchedDraw(self, "DPUP", primCount, 0, [&]() {
        return origFn(self, pt, primCount, pVertData, stride);
    });
}

static HRESULT STDMETHODCALLTYPE HookDIPUP(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE pt, UINT minVertexIndex,
    UINT numVertices, UINT primCount, const void* pIndexData,
    D3DFORMAT idxFmt, const void* pVertData, UINT stride)
{
    OrigVtbl orig = GetOrigForObject(self);
    auto origFn = reinterpret_cast<DrawIndexedPrimitiveUP_t>(orig.fn[5]);
    if (!origFn) return D3DERR_INVALIDCALL;
    if (g_inBypass || !g_cfg.enabled) {
        return origFn(self, pt, minVertexIndex, numVertices, primCount, pIndexData, idxFmt, pVertData, stride);
    }

    ScopedFlag guard(g_inBypass);
    return ExecutePatchedDraw(self, "DIPUP", primCount, numVertices, [&]() {
        return origFn(self, pt, minVertexIndex, numVertices, primCount, pIndexData, idxFmt, pVertData, stride);
    });
}

// =========================
// Pemasangan & Restorasi Hook Per-Vtable
// =========================
static void EnsureDeviceHooked(IDirect3DDevice9* dev) {
    void** vtbl = nullptr;
    if (!SafeGetVtbl(dev, &vtbl)) return;

    void* curFns[6] = {};
    for (int i = 0; i < 6; ++i) {
        if (!SafeReadPtrRaw(&vtbl[kHookSlots[i]], &curFns[i])) return;
    }

    uintptr_t vtblKey = reinterpret_cast<uintptr_t>(vtbl);
    bool isNewVtbl = false;
    bool devChanged = (dev != g_lastDev || vtbl != g_lastVtbl);
    bool shouldPatch[6] = {};
    bool warnWrap[6] = {};
    void* savedFns[6] = {};

    {
        std::lock_guard<std::mutex> lock(g_vtblMtx);
        auto it = g_origByVtbl.find(vtblKey);
        if (it == g_origByVtbl.end()) {
            for (int i = 0; i < 6; ++i) {
                if (curFns[i] == GetHookFuncByIndex(i)) return;
            }
            OrigVtbl entry{};
            for (int i = 0; i < 6; ++i) {
                entry.fn[i] = curFns[i];
                savedFns[i] = curFns[i];
                shouldPatch[i] = true;
            }
            g_origByVtbl.emplace(vtblKey, entry);
            isNewVtbl = true;
        } else {
            OrigVtbl& entry = it->second;
            for (int i = 0; i < 6; ++i) {
                savedFns[i] = entry.fn[i];
                if (curFns[i] == savedFns[i]) {
                    shouldPatch[i] = true;
                } else if (curFns[i] != GetHookFuncByIndex(i) && !entry.warnedWrap[i]) {
                    entry.warnedWrap[i] = true;
                    warnWrap[i] = true;
                }
            }
        }
    }

    bool anyPatched = false;
    for (int i = 0; i < 6; ++i) {
        if (warnWrap[i]) {
            char buf[96];
            FormatAddr(curFns[i], buf, sizeof(buf));
            WriteLog("WARN: vtable[%u] dibungkus mod lain (%s); tidak ditimpa balik.",
                     static_cast<unsigned int>(kHookSlots[i]), buf);
        }
        if (shouldPatch[i]) {
            if (PatchVtableSlot(vtbl, kHookSlots[i], GetHookFuncByIndex(i))) {
                anyPatched = true;
            }
        }
    }

    if (isNewVtbl || anyPatched) {
        char sDIP[96], sRT[96];
        FormatAddr(savedFns[3], sDIP, sizeof(sDIP));
        FormatAddr(savedFns[1], sRT, sizeof(sRT));
        WriteLog("OK: Hook terpasang dev=0x%08X vtbl=0x%08X oSetRT=%s oDIP=%s",
                 static_cast<unsigned int>(reinterpret_cast<uintptr_t>(dev)),
                 static_cast<unsigned int>(vtblKey), sRT, sDIP);
    }

    if (devChanged) {
        g_lastDev = dev;
        g_lastVtbl = vtbl;
        g_bbDirty.store(true);
    }
}

static void RestoreAllVtables() {
    std::lock_guard<std::mutex> lock(g_vtblMtx);
    for (const auto& kv : g_origByVtbl) {
        void** vtbl = reinterpret_cast<void**>(kv.first);
        for (int i = 0; i < 6; ++i) {
            RestoreVtableSlot(vtbl, kHookSlots[i], GetHookFuncByIndex(i), kv.second.fn[i]);
        }
    }
    g_origByVtbl.clear();
}

static DWORD WINAPI InitThread(LPVOID) {
    BuildPaths();
    LoadConfig();
    WriteLog("00_mattext_bypass patch+diag start | Enabled=%d Mode=%d DevicePtrAddr=0x%X",
             g_cfg.enabled ? 1 : 0, g_cfg.mode, static_cast<unsigned int>(g_cfg.devicePtrAddr));

    while (g_running.load()) {
        if (!g_hD3D9) g_hD3D9 = GetModuleHandleA("d3d9.dll");
        void* devRaw = nullptr;
        if (g_hD3D9 && SafeReadPtrRaw(reinterpret_cast<const void*>(g_cfg.devicePtrAddr), &devRaw) && devRaw) {
            break;
        }
        Sleep(100);
    }
    if (!g_running.load()) return 0;

    DWORD lastSummary = GetTickCount();
    while (g_running.load()) {
        void* devRaw = nullptr;
        if (SafeReadPtrRaw(reinterpret_cast<const void*>(g_cfg.devicePtrAddr), &devRaw) && devRaw) {
            EnsureDeviceHooked(reinterpret_cast<IDirect3DDevice9*>(devRaw));
        }

        DWORD now = GetTickCount();
        if (static_cast<DWORD>(now - lastSummary) >= 5000) {
            lastSummary = now;
            size_t tracked = 0;
            {
                std::lock_guard<std::mutex> lock(g_rtMtx);
                tracked = g_trackedTexs.size();
            }
            WriteLog("HEARTBEAT trackedRTs=%u offscreenDraws=%u worldHits=%u dumps=%d",
                     static_cast<unsigned int>(tracked),
                     g_totalOffscreenDraws.load(), g_totalWorldHits.load(), g_dumpCount.load());
        }
        Sleep(200);
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpvReserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_hSelf = hModule;
        DisableThreadLibraryCalls(hModule);
        g_running.store(true);
        g_hThread = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
    } else if (reason == DLL_PROCESS_DETACH) {
        g_running.store(false);
        if (!lpvReserved) {
            if (g_hThread) {
                WaitForSingleObject(g_hThread, 2000);
                CloseHandle(g_hThread);
                g_hThread = nullptr;
            }
            SafeRelease(g_fallbackPS3);
            RestoreAllVtables();
        } else if (g_hThread) {
            CloseHandle(g_hThread);
            g_hThread = nullptr;
        }
    }
    return TRUE;
}
