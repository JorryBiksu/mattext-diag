#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <d3d9.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

// =========================
// Tipe fungsi D3D9
// =========================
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

struct Config {
    bool enabled = true;
    int mode = 1;
    bool useRealD3D9 = true;
    uintptr_t devicePtrAddr = 0x00C97C28;
    int maxBypassLogs = 64;
};

struct OrigVtbl {
    DrawPrimitive_t oDP = nullptr;
    DrawIndexedPrimitive_t oDIP = nullptr;
    bool warnedWrapDP = false;
    bool warnedWrapDIP = false;
};

struct DrawInfo {
    bool isOffscreenRT = false;
    UINT texW = 0, texH = 0;
    DWORD texFmt = 0, texPool = 0, texUsage = 0;
    UINT rtW = 0, rtH = 0;
    DWORD rtFmt = 0;
    bool hasPS = false;
    bool hasVS = false;
    UINT vsMajor = 0;
    DWORD alphaTest = 0, alphaRef = 0, alphaFunc = 0, alphaBlend = 0;
};

struct ScopedFlag {
    bool& ref;
    explicit ScopedFlag(bool& r) : ref(r) { ref = true; }
    ~ScopedFlag() { ref = false; }
    ScopedFlag(const ScopedFlag&) = delete;
    ScopedFlag& operator=(const ScopedFlag&) = delete;
};

// =========================
// State global
// =========================
static HMODULE g_hSelf = nullptr;
static HMODULE g_hD3D9 = nullptr;
static HANDLE g_hThread = nullptr;

static char g_logPath[MAX_PATH] = {};
static char g_iniPath[MAX_PATH] = {};
static Config g_cfg;

static std::mutex g_logMtx;
static std::mutex g_vtblMtx;
static std::unordered_map<uintptr_t, OrigVtbl> g_origByVtbl;

static std::atomic<bool> g_running{ false };
static std::atomic<bool> g_bbDirty{ true };
static std::atomic<UINT> g_bbW{ 0 };
static std::atomic<UINT> g_bbH{ 0 };
static std::atomic<DWORD> g_bbFmt{ 0 };
static std::atomic<int> g_logCount{ 0 };
static std::atomic<ULONGLONG> g_lastBBTryTick{ 0 };

static IDirect3DDevice9* g_lastDev = nullptr;
static void** g_lastVtbl = nullptr;

// Guard re-entrancy per thread agar panggilan dari SAMPGraphicRestore -> propershaders
// langsung diteruskan ke fungsi asli milik vtable tersebut tanpa bypass ulang
static thread_local bool g_inBypass = false;

// Slot vtable IDirect3DDevice9 (x86 COM)
static constexpr size_t VTBL_QI      = 0;
static constexpr size_t VTBL_TEST    = 3;
static constexpr size_t VTBL_GETCAPS = 7;
static constexpr size_t VTBL_GETCP   = 9;
static constexpr size_t VTBL_RESET   = 16;
static constexpr size_t VTBL_SETRT   = 37;
static constexpr size_t VTBL_SETRS   = 57;
static constexpr size_t VTBL_SETTSS  = 67;
static constexpr size_t VTBL_DP      = 81;
static constexpr size_t VTBL_DIP     = 82;
static constexpr size_t VTBL_DPUP    = 83;
static constexpr size_t VTBL_DIPUP   = 84;
static constexpr size_t VTBL_SETVS   = 92;
static constexpr size_t VTBL_SETPS   = 107;

static constexpr size_t kCoreSlots[12] = {
    VTBL_QI, VTBL_TEST, VTBL_GETCAPS, VTBL_GETCP,
    VTBL_RESET, VTBL_SETRT, VTBL_SETRS, VTBL_SETTSS,
    VTBL_DP, VTBL_DIP, VTBL_DPUP, VTBL_DIPUP
};

// =========================
// Helper aman (SEH terpisah agar bebas error C2712)
// =========================
static bool SafeReadPtrRaw(const void* addr, void** out) {
    if (!addr || !out) return false;
    __try {
        *out = *reinterpret_cast<void* const*>(addr);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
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
    g_cfg.useRealD3D9 = GetPrivateProfileIntA("Settings", "UseRealD3D9", 1, g_iniPath) != 0;
    g_cfg.maxBypassLogs = GetPrivateProfileIntA("Settings", "MaxBypassLogs", 64, g_iniPath);

    char addrBuf[64] = {};
    GetPrivateProfileStringA("Settings", "DevicePtrAddr", "0xC97C28", addrBuf, sizeof(addrBuf), g_iniPath);
    unsigned long parsed = std::strtoul(addrBuf, nullptr, 0);
    if (parsed != 0) {
        g_cfg.devicePtrAddr = static_cast<uintptr_t>(parsed);
    }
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

static bool IsAddrInModule(const void* addr, HMODULE target) {
    if (!addr || !target) return false;
    HMODULE mod = nullptr;
    return GetModuleHandleExA(
               GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
               reinterpret_cast<LPCSTR>(addr), &mod) &&
           mod == target;
}

static int CountCoreInD3D9(void** vtbl, HMODULE hD3D9) {
    int count = 0;
    for (size_t idx : kCoreSlots) {
        void* fn = nullptr;
        if (SafeReadPtrRaw(&vtbl[idx], &fn) && IsAddrInModule(fn, hD3D9)) {
            ++count;
        }
    }
    return count;
}

static void DumpVtbl(void** vtbl) {
    auto slotStr = [vtbl](size_t idx, char* buf, size_t sz) {
        void* fn = nullptr;
        if (SafeReadPtrRaw(&vtbl[idx], &fn)) {
            FormatAddr(fn, buf, sz);
        } else {
            std::snprintf(buf, sz, "INVALID");
        }
    };

    char sQI[96], sTest[96], sCaps[96], sCP[96], sReset[96], sSetRT[96], sSetRS[96];
    char sSetTSS[96], sDP[96], sDIP[96], sDPUP[96], sDIPUP[96], sSetVS[96], sSetPS[96];

    slotStr(VTBL_QI, sQI, sizeof(sQI));
    slotStr(VTBL_TEST, sTest, sizeof(sTest));
    slotStr(VTBL_GETCAPS, sCaps, sizeof(sCaps));
    slotStr(VTBL_GETCP, sCP, sizeof(sCP));
    slotStr(VTBL_RESET, sReset, sizeof(sReset));
    slotStr(VTBL_SETRT, sSetRT, sizeof(sSetRT));
    slotStr(VTBL_SETRS, sSetRS, sizeof(sSetRS));

    slotStr(VTBL_SETTSS, sSetTSS, sizeof(sSetTSS));
    slotStr(VTBL_DP, sDP, sizeof(sDP));
    slotStr(VTBL_DIP, sDIP, sizeof(sDIP));
    slotStr(VTBL_DPUP, sDPUP, sizeof(sDPUP));
    slotStr(VTBL_DIPUP, sDIPUP, sizeof(sDIPUP));
    slotStr(VTBL_SETVS, sSetVS, sizeof(sSetVS));
    slotStr(VTBL_SETPS, sSetPS, sizeof(sSetPS));

    WriteLog("VTBL[GAME](0x%08X): QI=%s TestCoop=%s GetCaps=%s GetCP=%s Reset=%s SetRT=%s SetRS=%s",
             static_cast<unsigned int>(reinterpret_cast<uintptr_t>(vtbl)),
             sQI, sTest, sCaps, sCP, sReset, sSetRT, sSetRS);
    WriteLog("VTBL[GAME+]: SetTSS=%s DP=%s DIP=%s DPUP=%s DIPUP=%s SetVS=%s SetPS=%s",
             sSetTSS, sDP, sDIP, sDPUP, sDIPUP, sSetVS, sSetPS);
}

// =========================
// Ambil original function per-vtable
// =========================
static OrigVtbl GetOrigForObject(const void* self) {
    void** vtbl = nullptr;
    if (!SafeGetVtbl(self, &vtbl)) return OrigVtbl{};

    std::lock_guard<std::mutex> lock(g_vtblMtx);
    auto it = g_origByVtbl.find(reinterpret_cast<uintptr_t>(vtbl));
    return (it != g_origByVtbl.end()) ? it->second : OrigVtbl{};
}

// Update info backbuffer HANYA dari render thread (aman untuk single-threaded D3D9)
static void RefreshBackBufferInfo(IDirect3DDevice9* self) {
    if (!g_bbDirty.load()) return;

    ULONGLONG now = GetTickCount64();
    ULONGLONG prev = g_lastBBTryTick.load();
    if (now - prev < 500) return;
    g_lastBBTryTick.store(now);

    IDirect3DSurface9* bb = nullptr;
    if (SUCCEEDED(self->GetBackBuffer(0, 0, D3DBACKBUFFER_TYPE_MONO, &bb)) && bb) {
        D3DSURFACE_DESC desc{};
        if (SUCCEEDED(bb->GetDesc(&desc))) {
            g_bbW.store(desc.Width);
            g_bbH.store(desc.Height);
            g_bbFmt.store(static_cast<DWORD>(desc.Format));
            g_bbDirty.store(false);
            WriteLog("INFO: BB=%ux%u(f=%u) | BYPASS_STATUS=FALLBACK_CHAIN_SAFE (src=NONE realDev=0x00000000)",
                     desc.Width, desc.Height, static_cast<unsigned int>(desc.Format));
        }
        bb->Release();
    }
}

static void QueryDrawInfo(IDirect3DDevice9* self, DrawInfo& info) {
    info = DrawInfo{};

    IDirect3DSurface9* rt = nullptr;
    if (SUCCEEDED(self->GetRenderTarget(0, &rt)) && rt) {
        D3DSURFACE_DESC rd{};
        if (SUCCEEDED(rt->GetDesc(&rd))) {
            info.rtW = rd.Width;
            info.rtH = rd.Height;
            info.rtFmt = static_cast<DWORD>(rd.Format);
            UINT bbW = g_bbW.load();
            UINT bbH = g_bbH.load();
            if (bbW > 0 && bbH > 0 && (rd.Width != bbW || rd.Height != bbH)) {
                info.isOffscreenRT = true;
            }
        }
        rt->Release();
    }

    IDirect3DBaseTexture9* baseTex = nullptr;
    if (SUCCEEDED(self->GetTexture(0, &baseTex)) && baseTex) {
        if (baseTex->GetType() == D3DRTYPE_TEXTURE) {
            auto* tex2d = static_cast<IDirect3DTexture9*>(baseTex);
            D3DSURFACE_DESC td{};
            if (SUCCEEDED(tex2d->GetLevelDesc(0, &td))) {
                info.texW = td.Width;
                info.texH = td.Height;
                info.texFmt = static_cast<DWORD>(td.Format);
                info.texPool = static_cast<DWORD>(td.Pool);
                info.texUsage = td.Usage;
            }
        }
        baseTex->Release();
    }

    IDirect3DPixelShader9* ps = nullptr;
    if (SUCCEEDED(self->GetPixelShader(&ps)) && ps) {
        info.hasPS = true;
        ps->Release();
    }

    IDirect3DVertexShader9* vs = nullptr;
    if (SUCCEEDED(self->GetVertexShader(&vs)) && vs) {
        info.hasVS = true;
        UINT sz = 0;
        if (SUCCEEDED(vs->GetFunction(nullptr, &sz)) && sz >= 4 && sz <= 65536) {
            std::vector<uint8_t> buf(sz);
            if (SUCCEEDED(vs->GetFunction(buf.data(), &sz))) {
                DWORD token = 0;
                std::memcpy(&token, buf.data(), sizeof(DWORD));
                info.vsMajor = (token >> 8) & 0xFF;
            }
        }
        vs->Release();
    }

    self->GetRenderState(D3DRS_ALPHATESTENABLE, &info.alphaTest);
    self->GetRenderState(D3DRS_ALPHAREF, &info.alphaRef);
    self->GetRenderState(D3DRS_ALPHAFUNC, &info.alphaFunc);
    self->GetRenderState(D3DRS_ALPHABLENDENABLE, &info.alphaBlend);
}

static bool ShouldLogDraw() {
    int cur = g_logCount.load();
    if (cur >= g_cfg.maxBypassLogs) return false;
    return g_logCount.fetch_add(1) < g_cfg.maxBypassLogs;
}

// =========================================================================
// TODO: Masukkan logika bypass material/text asli kamu di dalam blok ini.
// Saat ini default-nya passthrough aman menggunakan origFn milik vtable `self`.
// =========================================================================
static HRESULT ApplyBypassAndDrawDIP(
    IDirect3DDevice9* self,
    DrawIndexedPrimitive_t origDIP,
    D3DPRIMITIVETYPE primType,
    INT baseVertexIndex,
    UINT minVertexIndex,
    UINT numVertices,
    UINT startIndex,
    UINT primCount)
{
    bool doLog = ShouldLogDraw();
    DrawInfo info{};
    if (doLog) {
        QueryDrawInfo(self, info);
        WriteLog("PRE_BYPASS[DIP] %s self=0x%08X dev=0x%08X via=FALLBACK_CHAIN tex=%ux%u(f=%u,p=%u,u=%u) RT=%ux%u(f=%u) prim=%u,v=%u",
                 info.isOffscreenRT ? "OFFSCREEN_RT" : "WORLD_RT",
                 static_cast<unsigned int>(reinterpret_cast<uintptr_t>(self)),
                 static_cast<unsigned int>(reinterpret_cast<uintptr_t>(self)),
                 info.texW, info.texH, info.texFmt, info.texPool, info.texUsage,
                 info.rtW, info.rtH, info.rtFmt,
                 primCount, numVertices);
    }

    // TODO: Jika butuh mengubah render state / pixel shader / vertex shader
    // sebelum draw, simpan nilai lama dulu lalu restore setelah origDIP selesai.

    HRESULT hr = origDIP(self, primType, baseVertexIndex, minVertexIndex,
                         numVertices, startIndex, primCount);

    if (doLog) {
        WriteLog("BYPASS[DIP] %s via=FALLBACK_CHAIN hr=0x%08X tex=%ux%u(f=%u,p=%u,u=%u) RT=%ux%u(f=%u) PS=%d VS=%d(v%u) AT=%u(ref=%u,fn=%u) AB=%u prim=%u,v=%u",
                 info.isOffscreenRT ? "OFFSCREEN_RT" : "WORLD_RT",
                 static_cast<unsigned int>(hr),
                 info.texW, info.texH, info.texFmt, info.texPool, info.texUsage,
                 info.rtW, info.rtH, info.rtFmt,
                 info.hasPS ? 1 : 0, info.hasVS ? 1 : 0, info.vsMajor,
                 info.alphaTest, info.alphaRef, info.alphaFunc, info.alphaBlend,
                 primCount, numVertices);
    }
    return hr;
}

static HRESULT ApplyBypassAndDrawDP(
    IDirect3DDevice9* self,
    DrawPrimitive_t origDP,
    D3DPRIMITIVETYPE primType,
    UINT startVertex,
    UINT primCount)
{
    bool doLog = ShouldLogDraw();
    DrawInfo info{};
    if (doLog) {
        QueryDrawInfo(self, info);
    }

    // TODO: Masukkan logika bypass DrawPrimitive kamu di sini jika ada.

    HRESULT hr = origDP(self, primType, startVertex, primCount);

    if (doLog) {
        WriteLog("BYPASS[DP] %s via=FALLBACK_CHAIN hr=0x%08X tex=%ux%u(f=%u,p=%u,u=%u) RT=%ux%u(f=%u) PS=%d VS=%d(v%u) AT=%u(ref=%u,fn=%u) AB=%u prim=%u,v=0",
                 info.isOffscreenRT ? "OFFSCREEN_RT" : "WORLD_RT",
                 static_cast<unsigned int>(hr),
                 info.texW, info.texH, info.texFmt, info.texPool, info.texUsage,
                 info.rtW, info.rtH, info.rtFmt,
                 info.hasPS ? 1 : 0, info.hasVS ? 1 : 0, info.vsMajor,
                 info.alphaTest, info.alphaRef, info.alphaFunc, info.alphaBlend,
                 primCount);
    }
    return hr;
}

// =========================
// Hook Functions
// =========================
static HRESULT STDMETHODCALLTYPE HookDP(
    IDirect3DDevice9* self,
    D3DPRIMITIVETYPE primType,
    UINT startVertex,
    UINT primCount)
{
    OrigVtbl orig = GetOrigForObject(self);
    if (!orig.oDP) return D3DERR_INVALIDCALL;

    if (g_inBypass || !g_cfg.enabled) {
        return orig.oDP(self, primType, startVertex, primCount);
    }

    ScopedFlag guard(g_inBypass);
    RefreshBackBufferInfo(self);
    return ApplyBypassAndDrawDP(self, orig.oDP, primType, startVertex, primCount);
}

static HRESULT STDMETHODCALLTYPE HookDIP(
    IDirect3DDevice9* self,
    D3DPRIMITIVETYPE primType,
    INT baseVertexIndex,
    UINT minVertexIndex,
    UINT numVertices,
    UINT startIndex,
    UINT primCount)
{
    OrigVtbl orig = GetOrigForObject(self);
    if (!orig.oDIP) return D3DERR_INVALIDCALL;

    if (g_inBypass || !g_cfg.enabled) {
        return orig.oDIP(self, primType, baseVertexIndex, minVertexIndex,
                         numVertices, startIndex, primCount);
    }

    ScopedFlag guard(g_inBypass);
    RefreshBackBufferInfo(self);
    return ApplyBypassAndDrawDIP(self, orig.oDIP, primType, baseVertexIndex,
                                 minVertexIndex, numVertices, startIndex, primCount);
}

// =========================
// Pemasangan & verifikasi hook per-vtable
// =========================
static void EnsureDeviceHooked(IDirect3DDevice9* dev) {
    void** vtbl = nullptr;
    if (!SafeGetVtbl(dev, &vtbl)) return;

    void* curDP = nullptr;
    void* curDIP = nullptr;
    if (!SafeReadPtrRaw(&vtbl[VTBL_DP], &curDP) ||
        !SafeReadPtrRaw(&vtbl[VTBL_DIP], &curDIP)) {
        return;
    }

    uintptr_t vtblKey = reinterpret_cast<uintptr_t>(vtbl);

    bool isNewVtbl = false;
    bool devChanged = (dev != g_lastDev || vtbl != g_lastVtbl);
    bool shouldPatchDP = false;
    bool shouldPatchDIP = false;
    bool warnWrapDP = false;
    bool warnWrapDIP = false;
    void* savedDP = nullptr;
    void* savedDIP = nullptr;

    {
        std::lock_guard<std::mutex> lock(g_vtblMtx);
        auto it = g_origByVtbl.find(vtblKey);
        if (it == g_origByVtbl.end()) {
            // Vtable baru: simpan asli SEBELUM di-patch
            if (curDP == reinterpret_cast<void*>(&HookDP) ||
                curDIP == reinterpret_cast<void*>(&HookDIP)) {
                return;
            }
            OrigVtbl entry{};
            entry.oDP = reinterpret_cast<DrawPrimitive_t>(curDP);
            entry.oDIP = reinterpret_cast<DrawIndexedPrimitive_t>(curDIP);
            g_origByVtbl.emplace(vtblKey, entry);

            isNewVtbl = true;
            shouldPatchDP = true;
            shouldPatchDIP = true;
            savedDP = curDP;
            savedDIP = curDIP;
        } else {
            OrigVtbl& entry = it->second;
            savedDP = reinterpret_cast<void*>(entry.oDP);
            savedDIP = reinterpret_cast<void*>(entry.oDIP);

            // Jika vtable dikembalikan ke fungsi asli awal, aman dipasang ulang
            if (curDP == savedDP) {
                shouldPatchDP = true;
            } else if (curDP != reinterpret_cast<void*>(&HookDP) && !entry.warnedWrapDP) {
                // Mod lain membungkus di atas hook kita -> JANGAN timpa balik agar tidak loop!
                entry.warnedWrapDP = true;
                warnWrapDP = true;
            }

            if (curDIP == savedDIP) {
                shouldPatchDIP = true;
            } else if (curDIP != reinterpret_cast<void*>(&HookDIP) && !entry.warnedWrapDIP) {
                entry.warnedWrapDIP = true;
                warnWrapDIP = true;
            }
        }
    }

    if (isNewVtbl) {
        if (g_lastDev != nullptr) {
            WriteLog("INFO: vtable[82] tertimpa atau device berubah (0x%08X), verifikasi & pasang ulang hook...",
                     static_cast<unsigned int>(reinterpret_cast<uintptr_t>(dev)));
        }
        DumpVtbl(vtbl);

        int coreCount = CountCoreInD3D9(vtbl, g_hD3D9);
        if (coreCount < 12) {
            WriteLog("WARN: dev=0x%08X tampak sebagai COM WRAPPER (coreInD3D9=%d/12). Pointer DUMMY_DEVICE TIDAK dipakai demi mencegah crash!",
                     static_cast<unsigned int>(reinterpret_cast<uintptr_t>(dev)), coreCount);
        }
    } else if (devChanged) {
        WriteLog("INFO: device pointer berubah ke 0x%08X (vtable sudah tercatat 0x%08X)",
                 static_cast<unsigned int>(reinterpret_cast<uintptr_t>(dev)),
                 static_cast<unsigned int>(vtblKey));
    }

    if (warnWrapDP) {
        char buf[96];
        FormatAddr(curDP, buf, sizeof(buf));
        WriteLog("WARN: vtable[81] dibungkus mod lain (%s); tidak ditimpa balik untuk mencegah rekursi.", buf);
    }
    if (warnWrapDIP) {
        char buf[96];
        FormatAddr(curDIP, buf, sizeof(buf));
        WriteLog("WARN: vtable[82] dibungkus mod lain (%s); tidak ditimpa balik untuk mencegah rekursi.", buf);
    }

    bool okDP = !shouldPatchDP || PatchVtableSlot(vtbl, VTBL_DP, reinterpret_cast<void*>(&HookDP));
    bool okDIP = !shouldPatchDIP || PatchVtableSlot(vtbl, VTBL_DIP, reinterpret_cast<void*>(&HookDIP));

    if (isNewVtbl || (shouldPatchDIP && okDIP) || (shouldPatchDP && okDP)) {
        char oDipStr[96];
        FormatAddr(savedDIP, oDipStr, sizeof(oDipStr));
        WriteLog("%s: Hook device terpasang dev=0x%08X vtbl=0x%08X oDIP=%s | REAL_DIP=NULL (verified=0 src=NONE realDev=0x00000000)",
                 (okDP && okDIP) ? "OK" : "WARN",
                 static_cast<unsigned int>(reinterpret_cast<uintptr_t>(dev)),
                 static_cast<unsigned int>(vtblKey),
                 oDipStr);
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
        auto** vtbl = reinterpret_cast<void**>(kv.first);
        RestoreVtableSlot(vtbl, VTBL_DP, reinterpret_cast<void*>(&HookDP),
                          reinterpret_cast<void*>(kv.second.oDP));
        RestoreVtableSlot(vtbl, VTBL_DIP, reinterpret_cast<void*>(&HookDIP),
                          reinterpret_cast<void*>(kv.second.oDIP));
    }
    g_origByVtbl.clear();
}

// =========================
// Background Init / Monitor Thread
// =========================
static DWORD WINAPI InitThread(LPVOID) {
    BuildPaths();
    LoadConfig();

    WriteLog("[EARLY] InitThread start | d3d9Mod=0x%08X",
             static_cast<unsigned int>(reinterpret_cast<uintptr_t>(GetModuleHandleA("d3d9.dll"))));

    // Tunggu sampai d3d9.dll dan device pointer GTA SA tersedia
    while (g_running.load()) {
        if (!g_hD3D9) {
            g_hD3D9 = GetModuleHandleA("d3d9.dll");
        }
        void* devRaw = nullptr;
        if (g_hD3D9 && SafeReadPtrRaw(reinterpret_cast<const void*>(g_cfg.devicePtrAddr), &devRaw) && devRaw) {
            break;
        }
        Sleep(100);
    }

    if (!g_running.load()) return 0;

    char d3dPath[MAX_PATH] = {};
    GetModuleFileNameA(g_hD3D9, d3dPath, MAX_PATH);

    WriteLog("00_mattext_bypass start | Enabled=%d Mode=%d UseRealD3D9=%d DevicePtrAddr=0x%X | d3d9=%s (0x%08X)",
             g_cfg.enabled ? 1 : 0,
             g_cfg.mode,
             g_cfg.useRealD3D9 ? 1 : 0,
             static_cast<unsigned int>(g_cfg.devicePtrAddr),
             d3dPath,
             static_cast<unsigned int>(reinterpret_cast<uintptr_t>(g_hD3D9)));

    // Pantau pergantian device / vtable (misal saat SAMPGraphicRestore membuat wrapper baru)
    while (g_running.load()) {
        void* devRaw = nullptr;
        if (SafeReadPtrRaw(reinterpret_cast<const void*>(g_cfg.devicePtrAddr), &devRaw) && devRaw) {
            EnsureDeviceHooked(reinterpret_cast<IDirect3DDevice9*>(devRaw));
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
        // Hanya tunggu thread & restore jika di-unload manual (lpvReserved == nullptr)
        if (!lpvReserved) {
            if (g_hThread) {
                WaitForSingleObject(g_hThread, 2000);
                CloseHandle(g_hThread);
                g_hThread = nullptr;
            }
            RestoreAllVtables();
        } else if (g_hThread) {
            CloseHandle(g_hThread);
            g_hThread = nullptr;
        }
    }
    return TRUE;
}
