#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _CRT_SECURE_NO_WARNINGS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <d3d9.h>

#ifdef _MSC_VER
#include <intrin.h>
#pragma intrinsic(_ReturnAddress)
#define GET_RET_ADDR() _ReturnAddress()
#else
#define GET_RET_ADDR() __builtin_return_address(0)
#endif

#include <atomic>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// ============================================================================
// Constants & D3D9 VTable indices (x86 GTA SA 1.0 US)
// ============================================================================
static constexpr uintptr_t ADDR_RWD3D9_DEVICE = 0xC97C28;

static constexpr size_t VTBL_RESET           = 16;
static constexpr size_t VTBL_UPDATESURFACE   = 30;
static constexpr size_t VTBL_UPDATETEXTURE   = 31;
static constexpr size_t VTBL_GETRTDATA       = 32;
static constexpr size_t VTBL_STRETCHRECT     = 34;
static constexpr size_t VTBL_SETRT           = 37;
static constexpr size_t VTBL_SETTEXTURE      = 65;
static constexpr size_t VTBL_DRAWPRIMITIVE   = 81;
static constexpr size_t VTBL_DRAWINDEXED     = 82;
static constexpr size_t VTBL_DRAWPRIMITIVEUP = 83;
static constexpr size_t VTBL_DRAWINDEXEDUP   = 84;

static constexpr size_t MAX_HOOK_LAYERS      = 16;
static constexpr DWORD  MAX_TEX_STAGES       = 8;
static constexpr DWORD  MAX_SHADOW_STAGES    = 16;
static constexpr size_t MAX_TRACKED_TEXS     = 512;
static constexpr size_t MAX_READBACK_ENTRIES = 256;
static constexpr size_t MAX_SEEN_SET         = 4096;

// Minimal ID3DBlob interface so we don't need d3dcompiler.h / d3dcompiler.lib
struct ID3DBlob_Min : public IUnknown {
    virtual LPVOID STDMETHODCALLTYPE GetBufferPointer() = 0;
    virtual SIZE_T STDMETHODCALLTYPE GetBufferSize() = 0;
};

using PFN_D3DCompile = HRESULT(WINAPI*)(
    LPCVOID pSrcData, SIZE_T SrcDataSize, LPCSTR pSourceName,
    const void* pDefines, void* pInclude, LPCSTR pEntrypoint,
    LPCSTR pTarget, UINT Flags1, UINT Flags2,
    ID3DBlob_Min** ppCode, ID3DBlob_Min** ppErrorMsgs);

using PFN_Reset         = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, D3DPRESENT_PARAMETERS*);
using PFN_UpdateSurface = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, IDirect3DSurface9*, const RECT*, IDirect3DSurface9*, const POINT*);
using PFN_UpdateTex     = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, IDirect3DBaseTexture9*, IDirect3DBaseTexture9*);
using PFN_GetRTData     = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, IDirect3DSurface9*, IDirect3DSurface9*);
using PFN_StretchRect   = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, IDirect3DSurface9*, const RECT*, IDirect3DSurface9*, const RECT*, D3DTEXTUREFILTERTYPE);
using PFN_SetRT         = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, DWORD, IDirect3DSurface9*);
using PFN_SetTex        = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, DWORD, IDirect3DBaseTexture9*);
using PFN_DP            = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, UINT);
using PFN_DIP           = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, D3DPRIMITIVETYPE, INT, UINT, UINT, UINT, UINT);
using PFN_DPUP          = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, const void*, UINT);
using PFN_DIPUP         = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, UINT, UINT, const void*, D3DFORMAT, const void*, UINT);

enum class DrawKind {
    DP,
    DIP,
    DPUP,
    DIPUP
};

struct Config {
    int enabled              = 1;
    int mode                 = 1;   // 0=observe, 1=FFP NULL PS (skip VS3), 2=FFP + ps_3_0 fallback
    int offscreenPatch       = 1;   // 1=patch candidate RT baking draws too
    int ps3IgnoreVertexColor = 0;   // 1=sample tex2D only if vs_3_0 doesn't output COLOR0
    int enableDumps          = 1;   // 1=allow BMP dumps via GetRenderTargetData
    int useStackTrace        = 1;   // 1=walk stack frames for samp.dll detection
    int logUntrackedRT       = 1;   // 1=log untracked f=21/22 RT textures
    int logNonRtOddAspect    = 1;   // 1=log non-RT f=21/22 odd-aspect textures in SetTexture
    int maxBakedLogs         = 120;
    int maxOffscreenLogs     = 120;
    int maxRealHitLogs       = 120;
    int maxCopyHitLogs       = 60;
    int maxSetTexLogs        = 80;
    int maxMismatchLogs      = 40;
    int maxEvictLogs         = 60;
    int maxUntrackedLogs     = 80;
    int maxNonRtLogs         = 60;
    int maxCopyLogs          = 60;
    int maxReadbackLogs      = 60;
    int maxNormalDumps       = 6;
    int maxRgbZeroDumps      = 6;
    int keepTextSwap         = 1;   // 1=do not put original textures back after samp draws a text object
    int paintTest            = 0;   // 1=fill every candidate RT with magenta after baking
};

struct TexMeta {
    UINT      w           = 0;
    UINT      h           = 0;
    D3DFORMAT fmt         = D3DFMT_UNKNOWN;
    DWORD     usage       = 0;
    bool      fromSamp    = false;
    bool      fromCopy    = false;
    uint32_t  draws       = 0;
    bool      bakedLogged = false;
};

struct ReadbackMeta {
    UINT      w        = 0;
    UINT      h        = 0;
    D3DFORMAT fmt      = D3DFMT_UNKNOWN;
    uintptr_t srcRT    = 0;
    bool      fromSamp = false;
};

struct HookSlotState {
    std::atomic<uintptr_t> origs[MAX_HOOK_LAYERS];
    size_t                 count       = 0;
    bool                   limitLogged = false;
};

// ============================================================================
// Globals
// ============================================================================
static HMODULE          g_selfMod = nullptr;
static std::string      g_baseDir;
static std::string      g_iniPath;
static std::string      g_logPath;
static FILE*            g_logFile = nullptr;
static CRITICAL_SECTION g_logCs;
static CRITICAL_SECTION g_stateCs;
static Config           g_cfg;

static HookSlotState g_resetState{};
static HookSlotState g_updateSurfState{};
static HookSlotState g_updateTexState{};
static HookSlotState g_getRTDataState{};
static HookSlotState g_stretchRectState{};
static HookSlotState g_setRTState{};
static HookSlotState g_setTexState{};
static HookSlotState g_dpState{};
static HookSlotState g_dipState{};
static HookSlotState g_dpupState{};
static HookSlotState g_dipupState{};

static DWORD g_tlsInReset  = TLS_OUT_OF_INDEXES;
static DWORD g_tlsInSetRT  = TLS_OUT_OF_INDEXES;
static DWORD g_tlsInSetTex = TLS_OUT_OF_INDEXES;
static DWORD g_tlsInDraw   = TLS_OUT_OF_INDEXES;
static DWORD g_tlsInCopy   = TLS_OUT_OF_INDEXES;

static uintptr_t g_sampBase = 0;
static uintptr_t g_sampEnd  = 0;

static UINT      g_bbW   = 0;
static UINT      g_bbH   = 0;
static D3DFORMAT g_bbFmt = D3DFMT_UNKNOWN;

static std::unordered_map<uintptr_t, TexMeta>      g_trackedTexs;
static std::unordered_map<uintptr_t, ReadbackMeta> g_readbackSurfs;
static std::unordered_map<uintptr_t, ReadbackMeta> g_readbackTexs;
static std::unordered_map<uintptr_t, uint32_t>     g_vsVerCache;
static std::unordered_set<uint64_t>                g_untrackedSeen;
static std::unordered_set<uint64_t>                g_nonRtSeen;
static std::unordered_set<uint64_t>                g_setTexHitSeen;
static std::unordered_set<uint64_t>                g_mismatchSeen;
static std::unordered_set<uintptr_t>               g_setTexChecked;
static std::atomic<uintptr_t>                      g_shadowTex[MAX_SHADOW_STAGES];
static std::atomic<uint32_t>                       g_trackedCount{0};
static std::atomic<uint32_t>                       g_readbackCount{0};

static uintptr_t g_currentRT      = 0;
static uint32_t  g_currentRTDraws = 0;
static bool      g_isWorldRT      = false;
static bool      g_currentRTFromSamp = false;

static IDirect3DPixelShader9* g_fallbackPS3[MAX_TEX_STAGES] = {};
static IDirect3DDevice9*      g_ps3Device    = nullptr;
static bool                   g_ps3InitTried = false;

static std::atomic<uint32_t> g_offscreenDraws{0};
static std::atomic<uint32_t> g_realWorldHits{0};
static std::atomic<uint32_t> g_copyWorldHits{0};
static std::atomic<uint32_t> g_setTexHits{0};
static std::atomic<uint32_t> g_shadowMismatches{0};
static std::atomic<uint32_t> g_staleEvicted{0};
static std::atomic<uint32_t> g_copiesTracked{0};
static std::atomic<uint32_t> g_readbacks{0};
static std::atomic<uint32_t> g_totalSetTex{0};
static std::atomic<uint32_t> g_totalDP{0};
static std::atomic<uint32_t> g_totalDIP{0};
static std::atomic<uint32_t> g_totalDPUP{0};
static std::atomic<uint32_t> g_totalDIPUP{0};

static std::atomic<int> g_trackLogs{0};
static std::atomic<int> g_bakedLogs{0};
static std::atomic<int> g_offscreenLogs{0};
static std::atomic<int> g_realHitLogs{0};
static std::atomic<int> g_copyHitLogs{0};
static std::atomic<int> g_setTexLogs{0};
static std::atomic<int> g_mismatchLogs{0};
static std::atomic<int> g_evictLogs{0};
static std::atomic<int> g_untrackedLogs{0};
static std::atomic<int> g_nonRtLogs{0};
static std::atomic<int> g_copyLogs{0};
static std::atomic<int> g_readbackLogs{0};

static std::atomic<uint32_t> g_dumpIdx{0};
static std::atomic<int>      g_normalDumps{0};
static std::atomic<int>      g_rgbZeroDumps{0};

// ============================================================================
// TLS Guard (avoids MinGW thread_local quirks in dynamically loaded ASI)
// ============================================================================
static inline bool TlsIsSet(DWORD slot) {
    return (slot != TLS_OUT_OF_INDEXES) && (TlsGetValue(slot) != nullptr);
}

struct TlsFlagGuard {
    DWORD slot;
    bool  active;

    explicit TlsFlagGuard(DWORD s) : slot(s), active(false) {
        if (slot != TLS_OUT_OF_INDEXES && TlsGetValue(slot) == nullptr) {
            TlsSetValue(slot, reinterpret_cast<LPVOID>(1));
            active = true;
        }
    }
    ~TlsFlagGuard() {
        if (active) {
            TlsSetValue(slot, nullptr);
        }
    }
    TlsFlagGuard(const TlsFlagGuard&) = delete;
    TlsFlagGuard& operator=(const TlsFlagGuard&) = delete;
};

// ============================================================================
// Logging & Utility Helpers
// ============================================================================
static void LogFmt(const char* fmt, ...) {
    EnterCriticalSection(&g_logCs);
    if (!g_logFile) {
        LeaveCriticalSection(&g_logCs);
        return;
    }

    SYSTEMTIME st{};
    GetLocalTime(&st);
    std::fprintf(g_logFile, "[%02u:%02u:%02u.%03u] ",
                 st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);

    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(g_logFile, fmt, ap);
    va_end(ap);

    std::fputc('\n', g_logFile);
    std::fflush(g_logFile);
    LeaveCriticalSection(&g_logCs);
}

static const char* FormatFmtStr(D3DFORMAT fmt, char buf[16]) {
    unsigned v = static_cast<unsigned>(fmt);
    if (v == 21) return "A8R8G8B8";
    if (v == 22) return "X8R8G8B8";
    if (v == 20) return "R8G8B8";
    if (v == 113) return "A16B16G16R16F";
    if (v == 114) return "R32F";
    unsigned char c0 = static_cast<unsigned char>(v & 0xFF);
    unsigned char c1 = static_cast<unsigned char>((v >> 8) & 0xFF);
    unsigned char c2 = static_cast<unsigned char>((v >> 16) & 0xFF);
    unsigned char c3 = static_cast<unsigned char>((v >> 24) & 0xFF);
    if (c0 >= 32 && c0 < 127 && c1 >= 32 && c1 < 127 &&
        c2 >= 32 && c2 < 127 && c3 >= 32 && c3 < 127) {
        std::snprintf(buf, 16, "%c%c%c%c", c0, c1, c2, c3);
    } else {
        std::snprintf(buf, 16, "%u", v);
    }
    return buf;
}

static std::string GetDirOfModule(HMODULE mod) {
    char path[MAX_PATH] = {};
    GetModuleFileNameA(mod, path, MAX_PATH);
    std::string s(path);
    size_t pos = s.find_last_of("\\/");
    return (pos != std::string::npos) ? s.substr(0, pos + 1) : ".\\";
}

static std::string FormatOwnerOffset(void* addr) {
    if (!addr) return "null";
    HMODULE mod = nullptr;
    if (!GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(addr), &mod) || !mod) {
        char buf[32] = {};
        std::snprintf(buf, sizeof(buf), "0x%08X", static_cast<unsigned>(reinterpret_cast<uintptr_t>(addr)));
        return buf;
    }
    char path[MAX_PATH] = {};
    GetModuleFileNameA(mod, path, MAX_PATH);
    const char* name = std::strrchr(path, '\\');
    name = name ? (name + 1) : path;

    uintptr_t off = reinterpret_cast<uintptr_t>(addr) - reinterpret_cast<uintptr_t>(mod);
    char buf[MAX_PATH + 32] = {};
    std::snprintf(buf, sizeof(buf), "%s(+0x%X)", name, static_cast<unsigned>(off));
    return buf;
}

static void LoadConfig() {
    g_cfg.enabled              = GetPrivateProfileIntA("Config", "Enabled", 1, g_iniPath.c_str());
    g_cfg.mode                 = GetPrivateProfileIntA("Config", "Mode", 1, g_iniPath.c_str());
    g_cfg.offscreenPatch       = GetPrivateProfileIntA("Config", "OffscreenPatch", 1, g_iniPath.c_str());
    g_cfg.ps3IgnoreVertexColor = GetPrivateProfileIntA("Config", "PS3IgnoreVertexColor", 0, g_iniPath.c_str());
    g_cfg.keepTextSwap         = GetPrivateProfileIntA("Config", "KeepTextSwap", 1, g_iniPath.c_str());
    g_cfg.enableDumps          = GetPrivateProfileIntA("Config", "EnableDumps", 1, g_iniPath.c_str());
    g_cfg.useStackTrace        = GetPrivateProfileIntA("Config", "UseStackTrace", 1, g_iniPath.c_str());
    g_cfg.logUntrackedRT       = GetPrivateProfileIntA("Config", "LogUntrackedRT", 1, g_iniPath.c_str());
    g_cfg.logNonRtOddAspect    = GetPrivateProfileIntA("Config", "LogNonRtOddAspect", 1, g_iniPath.c_str());
    g_cfg.maxBakedLogs         = GetPrivateProfileIntA("Config", "MaxBakedLogs", 120, g_iniPath.c_str());
    g_cfg.maxOffscreenLogs     = GetPrivateProfileIntA("Config", "MaxOffscreenLogs", 120, g_iniPath.c_str());
    g_cfg.maxRealHitLogs       = GetPrivateProfileIntA("Config", "MaxRealHitLogs", 120, g_iniPath.c_str());
    g_cfg.maxCopyHitLogs       = GetPrivateProfileIntA("Config", "MaxCopyHitLogs", 60, g_iniPath.c_str());
    g_cfg.maxSetTexLogs        = GetPrivateProfileIntA("Config", "MaxSetTexLogs", 80, g_iniPath.c_str());
    g_cfg.maxMismatchLogs      = GetPrivateProfileIntA("Config", "MaxMismatchLogs", 40, g_iniPath.c_str());
    g_cfg.maxEvictLogs         = GetPrivateProfileIntA("Config", "MaxEvictLogs", 60, g_iniPath.c_str());
    g_cfg.maxUntrackedLogs     = GetPrivateProfileIntA("Config", "MaxUntrackedLogs", 80, g_iniPath.c_str());
    g_cfg.maxNonRtLogs         = GetPrivateProfileIntA("Config", "MaxNonRtLogs", 60, g_iniPath.c_str());
    g_cfg.maxCopyLogs          = GetPrivateProfileIntA("Config", "MaxCopyLogs", 60, g_iniPath.c_str());
    g_cfg.maxReadbackLogs      = GetPrivateProfileIntA("Config", "MaxReadbackLogs", 60, g_iniPath.c_str());
    g_cfg.maxNormalDumps       = GetPrivateProfileIntA("Config", "MaxNormalDumps", 6, g_iniPath.c_str());
    g_cfg.maxRgbZeroDumps      = GetPrivateProfileIntA("Config", "MaxRgbZeroDumps", 6, g_iniPath.c_str());
    g_cfg.paintTest            = GetPrivateProfileIntA("Config", "PaintTest", 0, g_iniPath.c_str());
}

static bool SafeReadPtr(uintptr_t addr, void** outVal) {
    if (!addr || !outVal) return false;
#ifdef _MSC_VER
    __try {
        *outVal = *reinterpret_cast<void**>(addr);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
#else
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi) &&
        mbi.State == MEM_COMMIT &&
        !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
        (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                        PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) {
        uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (addr + sizeof(void*) <= regionEnd) {
            *outVal = *reinterpret_cast<void**>(addr);
            return true;
        }
    }
    return false;
#endif
}

static IDirect3DDevice9* SafeGetGameDevice() {
    void* ptr = nullptr;
    if (!SafeReadPtr(ADDR_RWD3D9_DEVICE, &ptr)) return nullptr;
    return reinterpret_cast<IDirect3DDevice9*>(ptr);
}

static bool RefreshSampBounds() {
    if (g_sampBase != 0) return true;
    HMODULE h = GetModuleHandleA("samp.dll");
    if (!h) return false;
    uintptr_t base = reinterpret_cast<uintptr_t>(h);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    g_sampBase = base;
    g_sampEnd  = base + nt->OptionalHeader.SizeOfImage;
    return true;
}

static bool IsCalledFromSamp(void* retAddr) {
    if (!RefreshSampBounds()) return false;
    uintptr_t ra = reinterpret_cast<uintptr_t>(retAddr);
    if (ra >= g_sampBase && ra < g_sampEnd) return true;

    if (!g_cfg.useStackTrace) return false;

    void* frames[12] = {};
    USHORT count = CaptureStackBackTrace(1, 12, frames, nullptr);
    for (USHORT i = 0; i < count; ++i) {
        uintptr_t a = reinterpret_cast<uintptr_t>(frames[i]);
        if (a >= g_sampBase && a < g_sampEnd) return true;
    }
    return false;
}

// ============================================================================
// v6: lifetime tag stored ON the D3D resource (SetPrivateData + IUnknown).
// D3D9 releases it when the texture is really destroyed, so it survives pointer
// reuse and (if wrappers forward private data) wrapper/pointer mismatches.
// ============================================================================
static const GUID kTagGuid =
    { 0x7a1c3e52, 0x9b0d, 0x4f6a, { 0x8e, 0x21, 0x5c, 0x44, 0x1a, 0x90, 0xd3, 0x17 } };
static std::atomic<uint32_t> g_liveTags{0};
static std::atomic<uint32_t> g_tagSerial{0};
static std::atomic<uint32_t> g_tagDead{0};
static std::atomic<uint32_t> g_tagBinds{0};
static std::atomic<uint32_t> g_tagDraws{0};
static std::atomic<uint32_t> g_tagOnly{0};

struct RtTag final : public IUnknown {
    std::atomic<ULONG>    refs{1};
    std::atomic<uint32_t> bakes{0}, binds{0}, draws{0};
    uintptr_t tex     = 0;
    uint32_t  serial  = 0;
    UINT      w       = 0, h = 0;
    DWORD     born    = 0;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void** out) override {
        if (out) *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG left = --refs;
        if (left != 0) return left;

        EnterCriticalSection(&g_stateCs);
        auto it = g_trackedTexs.find(tex);
        if (it != g_trackedTexs.end() && !it->second.fromCopy) {
            g_trackedTexs.erase(it);
            g_trackedCount.store(static_cast<uint32_t>(g_trackedTexs.size()), std::memory_order_relaxed);
        }
        LeaveCriticalSection(&g_stateCs);

        --g_liveTags;
        ++g_tagDead;
        LogFmt("RT_DEAD #%u tex=0x%08X %ux%u age=%lums bakes=%u binds=%u draws=%u",
               serial, static_cast<unsigned>(tex), w, h,
               static_cast<unsigned long>(GetTickCount() - born),
               bakes.load(), binds.load(), draws.load());
        delete this;
        return 0;
    }
};

// Returns an AddRef'ed tag (caller must Release) or nullptr.
static RtTag* GetRtTag(IDirect3DBaseTexture9* tex) {
    if (!tex || g_liveTags.load(std::memory_order_relaxed) == 0) return nullptr;
    IUnknown* unk = nullptr;
    DWORD size = sizeof(unk);
    if (FAILED(tex->GetPrivateData(kTagGuid, &unk, &size)) || !unk) return nullptr;
    return static_cast<RtTag*>(unk);
}

static void TagRenderTarget(IDirect3DTexture9* tex, UINT w, UINT h) {
    if (RtTag* old = GetRtTag(tex)) {
        ++old->bakes;
        old->Release();
        return;
    }
    RtTag* tag  = new RtTag();
    tag->tex    = reinterpret_cast<uintptr_t>(tex);
    tag->serial = ++g_tagSerial;
    tag->w      = w;
    tag->h      = h;
    tag->born   = GetTickCount();
    tag->bakes  = 1;
    if (SUCCEEDED(tex->SetPrivateData(kTagGuid, static_cast<IUnknown*>(tag),
                                      sizeof(IUnknown*), D3DSPD_IUNKNOWN))) {
        ++g_liveTags;
        LogFmt("RT_TAG #%u tex=0x%08X %ux%u", tag->serial, static_cast<unsigned>(tag->tex), w, h);
        tag->Release();   // the resource now holds the only reference
    } else {
        LogFmt("RT_TAG FAILED tex=0x%08X", static_cast<unsigned>(tag->tex));
        delete tag;
    }
}

// v7: scan the raw stack for return addresses (works without frame pointers)
static std::atomic<int> g_stackLogs{0};

static bool LooksLikeReturnAddress(uintptr_t a) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (a < 0x10000 || VirtualQuery(reinterpret_cast<LPCVOID>(a), &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
        !(mbi.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) return false;
    if (a - reinterpret_cast<uintptr_t>(mbi.BaseAddress) < 7) return false;
    const BYTE* p = reinterpret_cast<const BYTE*>(a);
    auto callRm = [&](int back) { return p[-back] == 0xFF && ((p[-back + 1] >> 3) & 7) == 2; };
    return p[-5] == 0xE8 || callRm(2) || callRm(3) || callRm(6) || callRm(7);
}

static void LogStack(const char* why, uint32_t id) {
    if (g_stackLogs.fetch_add(1, std::memory_order_relaxed) >= 40) return;
    volatile uintptr_t anchor = 0;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(const_cast<uintptr_t*>(&anchor), &mbi, sizeof(mbi)) != sizeof(mbi)) return;
    const uintptr_t* p   = const_cast<const uintptr_t*>(&anchor);
    const uintptr_t* end = reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize);
    std::string out;
    int found = 0;
    for (int i = 0; p < end && i < 16384 && found < 48; ++p, ++i) {
        uintptr_t a = *p;
        if (!LooksLikeReturnAddress(a)) continue;
        HMODULE mod = nullptr;
        if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                reinterpret_cast<LPCSTR>(a), &mod) || mod == g_selfMod) continue;
        out += " ";
        out += FormatOwnerOffset(reinterpret_cast<void*>(a));
        ++found;
    }
    LogFmt("STACK[%s #%u]%s", why, id, out.c_str());
}

// v9: list every call/jmp in gta_sa.exe .text that now leaves the exe (= hooks)
static void DumpGameHooks() {
    HMODULE samp = GetModuleHandleA("samp.dll");
    HMODULE exe  = GetModuleHandleA(nullptr);
    char path[MAX_PATH] = {};
    if (samp) GetModuleFileNameA(samp, path, MAX_PATH);
    LogFmt("SAMP_PATH %s base=0x%08X", samp ? path : "(not loaded)",
           static_cast<unsigned>(reinterpret_cast<uintptr_t>(samp)));

    const uintptr_t base = reinterpret_cast<uintptr_t>(exe);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    const uintptr_t exeEnd = base + nt->OptionalHeader.SizeOfImage;

    int n = 0;
    const uintptr_t stop = 0x857000;   // end of code, GTA SA 1.0 US
    for (uintptr_t a = 0x401000; a < stop && n < 1500; ) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(a), &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        uintptr_t end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (end > stop) end = stop;
        if (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
            for (uintptr_t i = a; i + 5 <= end && n < 1500; ++i) {
                const BYTE* c = reinterpret_cast<const BYTE*>(i);
                if (c[0] != 0xE8 && c[0] != 0xE9) continue;
                int32_t rel = 0;
                std::memcpy(&rel, c + 1, 4);
                uintptr_t t = i + 5 + rel;
                if (t >= base && t < exeEnd) continue;
                MEMORY_BASIC_INFORMATION tm{};
                if (t < 0x10000 || VirtualQuery(reinterpret_cast<LPCVOID>(t), &tm, sizeof(tm)) != sizeof(tm)) continue;
                if (tm.State != MEM_COMMIT ||
                    !(tm.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) continue;
                LogFmt("GAMEHOOK 0x%06X %s -> %s", static_cast<unsigned>(i),
                       c[0] == 0xE8 ? "call" : "jmp",
                       FormatOwnerOffset(reinterpret_cast<void*>(t)).c_str());
                ++n;
            }
        }
        a = end;
    }
    LogFmt("GAMEHOOK total=%d", n);
}

// ============================================================================
// v10 PROBE: follow SA-MP's object draw path (samp.dll 0.3.7-R5 offsets only)
// Counting only; every hook calls the original.
// ============================================================================
extern "C" {
    volatile LONG g_pEarly = 0, g_pLate = 0, g_pObjE = 0, g_pObjL = 0, g_pDrawIm = 0;
    void* g_oEarly = nullptr; void* g_oLate = nullptr; void* g_oObjE = nullptr;
    void* g_oObjL = nullptr;  void* g_oDrawIm = nullptr;
}
#define PROBE_THUNK(name, cnt, orig) \
    __attribute__((naked)) static void name() { \
        __asm__ __volatile__("lock incl _" #cnt "\n\t jmp *_" #orig "\n"); }
PROBE_THUNK(PtEarly,  g_pEarly,  g_oEarly)    // call at 0x53DFDD
PROBE_THUNK(PtLate,   g_pLate,   g_oLate)     // call at 0x53E019
PROBE_THUNK(PtObjE,   g_pObjE,   g_oObjE)     // object draw, early list
PROBE_THUNK(PtObjL,   g_pObjL,   g_oObjL)     // object draw, late list
PROBE_THUNK(PtDrawIm, g_pDrawIm, g_oDrawIm)   // -> RenderOneNonRoad

typedef void (__thiscall *PFN_ObjRender)(void*);
static PFN_ObjRender g_oObjRender = nullptr;
static uintptr_t g_probeSamp = 0;
static volatile bool g_pInRender = false;
static uint32_t g_pCurDip = 0, g_pCurTag = 0, g_pCurTex = 0;
static uint32_t g_pRender = 0, g_pSampObj = 0, g_pMatObj = 0, g_pMatDip = 0,
                g_pMatNoDip = 0, g_pMatSetTex = 0, g_pMatTag = 0, g_pObjLogs = 0;
static void* g_pSeen[32] = {};

static void ProbeMatDraw() {
    static uint32_t n = 0;
    ++g_pCurDip;
    if (n < 3) LogStack("matdraw", ++n);
}

// SA-MP object currently being rendered, only if it carries material/text
static BYTE* ProbeMatObj() {
    if (!g_pInRender) return nullptr;
    BYTE* o = *reinterpret_cast<BYTE**>(g_probeSamp + 0x1516E0);
    if (!o || *reinterpret_cast<DWORD*>(o + 0x118B) == 0) return nullptr;
    return o;
}

static void __fastcall HkObjRender(void* self, void*) {
    ++g_pRender;
    const bool outer = g_pInRender;
    g_pCurDip = g_pCurTag = g_pCurTex = 0;
    g_pInRender = true;
    g_oObjRender(self);
    BYTE* samp = *reinterpret_cast<BYTE**>(g_probeSamp + 0x1516E0);
    BYTE* o = ProbeMatObj();
    g_pInRender = outer;
    if (samp) ++g_pSampObj;
    if (!o) return;
    ++g_pMatObj;
    if (g_pCurDip) ++g_pMatDip; else ++g_pMatNoDip;
    for (int i = 0; i < 32; ++i) {
        if (g_pSeen[i] == o) return;
        if (!g_pSeen[i]) {
            g_pSeen[i] = o;
            ++g_pObjLogs;
            LogFmt("PROBE_OBJ #%u obj=0x%08X draws=%u setTex=%u bakedBinds=%u",
                   g_pObjLogs, static_cast<unsigned>(reinterpret_cast<uintptr_t>(o)),
                   g_pCurDip, g_pCurTex, g_pCurTag);
            return;
        }
    }
}

// redirect an E8 call if it still points at the expected samp function
static bool ProbeCall(uintptr_t site, uintptr_t expect, void* thunk, void** orig) {
    BYTE* c = reinterpret_cast<BYTE*>(site);
    if (c[0] != 0xE8) return false;
    int32_t rel = 0;
    std::memcpy(&rel, c + 1, 4);
    if (site + 5 + rel != expect) return false;
    DWORD old = 0;
    if (!VirtualProtect(c, 5, PAGE_EXECUTE_READWRITE, &old)) return false;
    *orig = reinterpret_cast<void*>(expect);
    rel = static_cast<int32_t>(reinterpret_cast<uintptr_t>(thunk) - (site + 5));
    InterlockedExchange(reinterpret_cast<volatile LONG*>(c + 1), rel);
    VirtualProtect(c, 5, old, &old);
    FlushInstructionCache(GetCurrentProcess(), c, 5);
    return true;
}

// FIX attempt: samp puts the original material textures back right after
// CObject::Render (call at samp+0xA9ED5, callback samp+0xA8B50). A renderer
// that draws later then sees the blank texture. NOP only that call.
static void KeepTextSwap(uintptr_t samp) {
    BYTE* c = reinterpret_cast<BYTE*>(samp + 0xA9ED5);
    int32_t rel = 0;
    std::memcpy(&rel, c + 1, 4);
    if (c[0] != 0xE8 || samp + 0xA9EDA + rel != samp + 0xB14C0) {
        LogFmt("FIX KeepTextSwap: unexpected bytes, not applied");
        return;
    }
    DWORD old = 0;
    if (!VirtualProtect(c, 5, PAGE_EXECUTE_READWRITE, &old)) return;
    std::memset(c, 0x90, 5);
    VirtualProtect(c, 5, old, &old);
    FlushInstructionCache(GetCurrentProcess(), c, 5);
    LogFmt("FIX KeepTextSwap applied");
}

static void ProbeInstall() {
    static bool done = false;
    if (done) return;
    const uintptr_t samp = reinterpret_cast<uintptr_t>(GetModuleHandleA("samp.dll"));
    if (!samp) return;
    // R5 signature: "mov eax, 0x59F180" inside the CObject::Render hook
    static const BYTE sig[5] = {0xB8, 0x80, 0xF1, 0x59, 0x00};
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
        samp + reinterpret_cast<const IMAGE_DOS_HEADER*>(samp)->e_lfanew);
    if (nt->OptionalHeader.SizeOfImage < 0x160000 ||
        std::memcmp(reinterpret_cast<const void*>(samp + 0xA4630), sig, 5) != 0) {
        LogFmt("PROBE off: samp.dll is not 0.3.7-R5");
        done = true;
        return;
    }
    // 0x53E019 is a call in the stock game too, so check the targets: wait
    // until samp owns both the draw call and the CObject::Render slot
    const uintptr_t site = 0x53E019;
    int32_t siteRel = 0;
    std::memcpy(&siteRel, reinterpret_cast<const void*>(site + 1), 4);
    const bool callReady = site + 5 + siteRel == samp + 0xA50D0;
    const bool slotReady = *reinterpret_cast<const uintptr_t*>(0x866FA8) == samp + 0xA4570;
    static DWORD callSince = 0;
    if (!callReady) return;
    if (!callSince) callSince = GetTickCount();
    // slot taken by someone else: give up waiting after 30s and report it
    if (!slotReady && GetTickCount() - callSince < 30000) return;
    done = true;
    g_probeSamp = samp;
    if (g_cfg.keepTextSwap) KeepTextSwap(samp);

    const bool a = ProbeCall(0x53DFDD, samp + 0xA5090, reinterpret_cast<void*>(&PtEarly), &g_oEarly);
    const bool b = ProbeCall(0x53E019, samp + 0xA50D0, reinterpret_cast<void*>(&PtLate), &g_oLate);
    const bool c = ProbeCall(samp + 0x12BBD, samp + 0xA9F90, reinterpret_cast<void*>(&PtObjE), &g_oObjE);
    const bool d = ProbeCall(samp + 0x12DCB, samp + 0xA9F90, reinterpret_cast<void*>(&PtObjL), &g_oObjL);
    const bool e = ProbeCall(samp + 0xAA0B0, samp + 0xA8F60, reinterpret_cast<void*>(&PtDrawIm), &g_oDrawIm);

    void** slot = reinterpret_cast<void**>(0x866FA8);   // CObject vtable: Render
    void* cur = *slot;
    LogFmt("PROBE vtRender=%s (samp hook %s)", FormatOwnerOffset(cur).c_str(),
           reinterpret_cast<uintptr_t>(cur) == samp + 0xA4570 ? "intact" : "REPLACED");
    DWORD old = 0;
    bool f = false;
    if (VirtualProtect(slot, sizeof(void*), PAGE_EXECUTE_READWRITE, &old)) {
        g_oObjRender = reinterpret_cast<PFN_ObjRender>(cur);
        *slot = reinterpret_cast<void*>(&HkObjRender);
        VirtualProtect(slot, sizeof(void*), old, &old);
        f = true;
    }
    LogFmt("PROBE installed early=%d late=%d objE=%d objL=%d drawIm=%d render=%d", a, b, c, d, e, f);
}

static void ProbeReport() {
    if (!g_probeSamp) return;
    LogFmt("PROBE early=%ld late=%ld objEarly=%ld objLate=%ld drawImm=%ld render=%u "
           "sampObj=%u matObj=%u matDrawn=%u matNotDrawn=%u matSetTex=%u bakedBinds=%u",
           g_pEarly, g_pLate, g_pObjE, g_pObjL, g_pDrawIm, g_pRender, g_pSampObj,
           g_pMatObj, g_pMatDip, g_pMatNoDip, g_pMatSetTex, g_pMatTag);
    LogFmt("PROBE vtRender now=%s", FormatOwnerOffset(*reinterpret_cast<void**>(0x866FA8)).c_str());
}

static bool IsPowerOfTwo(UINT v) {
    return v != 0 && (v & (v - 1)) == 0;
}

static bool IsUncompressedARGB(D3DFORMAT fmt) {
    return fmt == D3DFMT_A8R8G8B8 || fmt == D3DFMT_X8R8G8B8;
}

static bool IsCandidateRTDescOnly(UINT w, UINT h, D3DFORMAT fmt) {
    if (!IsUncompressedARGB(fmt)) return false;
    if (!IsPowerOfTwo(w) || !IsPowerOfTwo(h)) return false;
    if (w > 512 || h > 512) return false;
    if (w < 128 && h < 128) return false;
    if (w < 16 || h < 16) return false;
    return true;
}

static bool IsCandidateRT(UINT w, UINT h, D3DFORMAT fmt, bool fromSamp) {
    (void)fromSamp;   // v7: stack detection is unreliable; keep it as info only
    return IsCandidateRTDescOnly(w, h, fmt);
}

static bool IsOddMatTextSize(UINT w, UINT h) {
    return (w == 512 && h == 128) ||
           (w == 512 && h == 256) ||
           (w == 256 && h == 128) ||
           (w == 256 && h == 64)  ||
           (w == 256 && h == 32)  ||
           (w == 128 && h == 64)  ||
           (w == 128 && h == 32);
}

static bool GetTex2DInfo(IDirect3DBaseTexture9* baseTex, uintptr_t& outTex2DPtr, D3DSURFACE_DESC& outDesc) {
    outTex2DPtr = 0;
    outDesc = {};
    if (!baseTex || baseTex->GetType() != D3DRTYPE_TEXTURE) return false;

    IDirect3DTexture9* t2d = nullptr;
    if (FAILED(baseTex->QueryInterface(IID_IDirect3DTexture9,
                                       reinterpret_cast<void**>(&t2d))) || !t2d) {
        return false;
    }
    bool ok = SUCCEEDED(t2d->GetLevelDesc(0, &outDesc));
    if (ok) outTex2DPtr = reinterpret_cast<uintptr_t>(t2d);
    t2d->Release();
    return ok;
}

static bool ValidateTrackedMeta(const TexMeta& meta, const D3DSURFACE_DESC& td) {
    bool usageOk = meta.fromCopy
        ? (td.Usage == meta.usage)
        : ((td.Usage & D3DUSAGE_RENDERTARGET) != 0);
    return td.Width == meta.w && td.Height == meta.h && td.Format == meta.fmt && usageOk;
}

static void EvictStaleTracked(uintptr_t ptr, const char* tag, DWORD stage,
                              const TexMeta& meta, const D3DSURFACE_DESC& td, DWORD rtype) {
    EnterCriticalSection(&g_stateCs);
    auto it = g_trackedTexs.find(ptr);
    if (it != g_trackedTexs.end()) {
        g_trackedTexs.erase(it);
        g_trackedCount.store(static_cast<uint32_t>(g_trackedTexs.size()), std::memory_order_relaxed);
    }
    LeaveCriticalSection(&g_stateCs);

    g_staleEvicted.fetch_add(1, std::memory_order_relaxed);
    if (g_evictLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxEvictLogs) {
        char bakedFmt[16] = {}, nowFmt[16] = {};
        LogFmt("STALE_EVICT[%s] stage=%u tex=0x%08X baked=%ux%u(%s,copy=%d) "
               "now=%ux%u(%s,usage=0x%X,type=%u)",
               tag, stage, static_cast<unsigned>(ptr),
               meta.w, meta.h, FormatFmtStr(meta.fmt, bakedFmt), meta.fromCopy ? 1 : 0,
               td.Width, td.Height, FormatFmtStr(td.Format, nowFmt),
               static_cast<unsigned>(td.Usage), static_cast<unsigned>(rtype));
    }
}

static void UpdateBackbufferInfo(IDirect3DDevice9* dev) {
    IDirect3DSurface9* bb = nullptr;
    if (SUCCEEDED(dev->GetBackBuffer(0, 0, D3DBACKBUFFER_TYPE_MONO, &bb)) && bb) {
        D3DSURFACE_DESC sd{};
        if (SUCCEEDED(bb->GetDesc(&sd))) {
            g_bbW   = sd.Width;
            g_bbH   = sd.Height;
            g_bbFmt = sd.Format;
        }
        bb->Release();
    }
}

static void GetCurrentRTInfo(IDirect3DDevice9* dev, UINT& outW, UINT& outH, D3DFORMAT& outFmt) {
    outW = 0;
    outH = 0;
    outFmt = D3DFMT_UNKNOWN;
    IDirect3DSurface9* surf = nullptr;
    if (SUCCEEDED(dev->GetRenderTarget(0, &surf)) && surf) {
        D3DSURFACE_DESC sd{};
        if (SUCCEEDED(surf->GetDesc(&sd))) {
            outW   = sd.Width;
            outH   = sd.Height;
            outFmt = sd.Format;
        }
        surf->Release();
    }
}

static uint32_t GetVSVersionMajor(IDirect3DVertexShader9* vs) {
    if (!vs) return 0;
    uintptr_t key = reinterpret_cast<uintptr_t>(vs);

    EnterCriticalSection(&g_stateCs);
    auto it = g_vsVerCache.find(key);
    if (it != g_vsVerCache.end()) {
        uint32_t cached = it->second;
        LeaveCriticalSection(&g_stateCs);
        return cached;
    }
    LeaveCriticalSection(&g_stateCs);

    uint32_t major = 0;
    UINT sz = 0;
    if (SUCCEEDED(vs->GetFunction(nullptr, &sz)) && sz >= sizeof(DWORD)) {
        std::vector<BYTE> buf(sz);
        if (SUCCEEDED(vs->GetFunction(buf.data(), &sz))) {
            DWORD tok = *reinterpret_cast<const DWORD*>(buf.data());
            major = D3DSHADER_VERSION_MAJOR(tok);
        }
    }

    EnterCriticalSection(&g_stateCs);
    if (g_vsVerCache.size() > 2048) g_vsVerCache.clear();
    g_vsVerCache[key] = major;
    LeaveCriticalSection(&g_stateCs);
    return major;
}

static void EnsureFallbackPS3(IDirect3DDevice9* dev) {
    if (g_ps3InitTried && g_ps3Device == dev) return;
    if (g_ps3Device != dev) {
        for (DWORD stage = 0; stage < MAX_TEX_STAGES; ++stage) {
            g_fallbackPS3[stage] = nullptr;
        }
        g_ps3Device = dev;
    }
    g_ps3InitTried = true;

    HMODULE hComp = LoadLibraryA("d3dcompiler_47.dll");
    if (!hComp) hComp = LoadLibraryA("d3dcompiler_43.dll");
    if (!hComp) {
        LogFmt("PS3_INIT FAILED: d3dcompiler_47/43.dll not found");
        return;
    }

    auto fnCompile = reinterpret_cast<PFN_D3DCompile>(GetProcAddress(hComp, "D3DCompile"));
    if (!fnCompile) {
        LogFmt("PS3_INIT FAILED: D3DCompile export missing");
        return;
    }

    int okCount = 0;
    for (DWORD stage = 0; stage < MAX_TEX_STAGES; ++stage) {
        char hlsl[256] = {};
        if (g_cfg.ps3IgnoreVertexColor) {
            std::snprintf(hlsl, sizeof(hlsl),
                "sampler2D sTex : register(s%u);\n"
                "float4 main(float2 uv : TEXCOORD0) : COLOR0 { return tex2D(sTex, uv); }\n",
                stage);
        } else {
            std::snprintf(hlsl, sizeof(hlsl),
                "sampler2D sTex : register(s%u);\n"
                "float4 main(float2 uv : TEXCOORD0, float4 col : COLOR0) : COLOR0 { return tex2D(sTex, uv) * col; }\n",
                stage);
        }

        ID3DBlob_Min* code = nullptr;
        ID3DBlob_Min* errs = nullptr;
        HRESULT hr = fnCompile(hlsl, std::strlen(hlsl), "fb_ps3", nullptr, nullptr,
                               "main", "ps_3_0", 0, 0, &code, &errs);
        if (SUCCEEDED(hr) && code) {
            hr = dev->CreatePixelShader(reinterpret_cast<const DWORD*>(code->GetBufferPointer()),
                                        &g_fallbackPS3[stage]);
            if (SUCCEEDED(hr)) {
                ++okCount;
            } else {
                LogFmt("PS3_INIT CreatePixelShader(s%u) hr=0x%08X", stage, static_cast<unsigned>(hr));
            }
        } else {
            const char* msg = (errs && errs->GetBufferPointer())
                ? static_cast<const char*>(errs->GetBufferPointer())
                : "unknown";
            LogFmt("PS3_INIT D3DCompile(s%u) hr=0x%08X err=%s", stage, static_cast<unsigned>(hr), msg);
        }
        if (code) code->Release();
        if (errs) errs->Release();
    }
    LogFmt("PS3_INIT OK (%d/%u shaders, ignoreVertexColor=%d)",
           okCount, static_cast<unsigned>(MAX_TEX_STAGES), g_cfg.ps3IgnoreVertexColor);
}

static void RegisterCopiedTexture(const char* copyTag, void* callerAddr,
                                  uintptr_t srcPtr, const D3DSURFACE_DESC& srcDesc,
                                  bool srcFromSamp, uintptr_t dstPtr,
                                  const D3DSURFACE_DESC& dstDesc) {
    if (!srcPtr || !dstPtr || dstPtr == srcPtr) return;

    char sf[16] = {}, df[16] = {};
    if (!IsUncompressedARGB(dstDesc.Format) ||
        dstDesc.Width != srcDesc.Width || dstDesc.Height != srcDesc.Height) {
        if (g_copyLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxCopyLogs) {
            LogFmt("TEX_COPY_SKIP[%s] caller=%s src=0x%08X(%ux%u,%s) -> dst=0x%08X(%ux%u,%s,usage=0x%X)",
                   copyTag, FormatOwnerOffset(callerAddr).c_str(),
                   static_cast<unsigned>(srcPtr), srcDesc.Width, srcDesc.Height, FormatFmtStr(srcDesc.Format, sf),
                   static_cast<unsigned>(dstPtr), dstDesc.Width, dstDesc.Height, FormatFmtStr(dstDesc.Format, df),
                   static_cast<unsigned>(dstDesc.Usage));
        }
        return;
    }

    bool added = false;
    EnterCriticalSection(&g_stateCs);
    if (g_trackedTexs.size() < MAX_TRACKED_TEXS || g_trackedTexs.find(dstPtr) != g_trackedTexs.end()) {
        TexMeta& m    = g_trackedTexs[dstPtr];
        m.w           = dstDesc.Width;
        m.h           = dstDesc.Height;
        m.fmt         = dstDesc.Format;
        m.usage       = dstDesc.Usage;
        m.fromSamp    = srcFromSamp;
        m.fromCopy    = true;
        m.draws       = 0;
        m.bakedLogged = true;
        g_trackedCount.store(static_cast<uint32_t>(g_trackedTexs.size()), std::memory_order_relaxed);
        added = true;
    }
    LeaveCriticalSection(&g_stateCs);

    if (added) {
        g_copiesTracked.fetch_add(1, std::memory_order_relaxed);
        if (g_copyLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxCopyLogs) {
            LogFmt("TEX_COPY[%s] caller=%s src=0x%08X(%ux%u,%s) -> dst=0x%08X(%ux%u,%s,usage=0x%X,pool=%u)",
                   copyTag, FormatOwnerOffset(callerAddr).c_str(),
                   static_cast<unsigned>(srcPtr), srcDesc.Width, srcDesc.Height, FormatFmtStr(srcDesc.Format, sf),
                   static_cast<unsigned>(dstPtr), dstDesc.Width, dstDesc.Height, FormatFmtStr(dstDesc.Format, df),
                   static_cast<unsigned>(dstDesc.Usage), static_cast<unsigned>(dstDesc.Pool));
        }
    }
}

static void ClearTransientCachesOnReset() {
    EnterCriticalSection(&g_stateCs);
    g_trackedTexs.clear();
    g_readbackSurfs.clear();
    g_readbackTexs.clear();
    g_vsVerCache.clear();
    g_untrackedSeen.clear();
    g_nonRtSeen.clear();
    g_setTexHitSeen.clear();
    g_mismatchSeen.clear();
    g_setTexChecked.clear();
    g_trackedCount.store(0, std::memory_order_relaxed);
    g_readbackCount.store(0, std::memory_order_relaxed);
    LeaveCriticalSection(&g_stateCs);

    for (DWORD i = 0; i < MAX_SHADOW_STAGES; ++i) {
        g_shadowTex[i].store(0, std::memory_order_relaxed);
    }
}

// ============================================================================
// Pixel Analysis & BMP Dump
// ============================================================================
static bool SaveSurfaceToBMP(const char* path, UINT w, UINT h, D3DFORMAT fmt,
                             const uint8_t* bits, int pitch) {
    FILE* f = std::fopen(path, "wb");
    if (!f) return false;

    const uint32_t rowBytes = (w * 3u + 3u) & ~3u;
    const uint32_t imgSize  = rowBytes * h;

    BITMAPFILEHEADER bfh{};
    bfh.bfType    = 0x4D42;
    bfh.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
    bfh.bfSize    = bfh.bfOffBits + imgSize;

    BITMAPINFOHEADER bih{};
    bih.biSize        = sizeof(BITMAPINFOHEADER);
    bih.biWidth       = static_cast<LONG>(w);
    bih.biHeight      = static_cast<LONG>(h); // bottom-up
    bih.biPlanes      = 1;
    bih.biBitCount    = 24;
    bih.biCompression = BI_RGB;
    bih.biSizeImage   = imgSize;

    std::fwrite(&bfh, 1, sizeof(bfh), f);
    std::fwrite(&bih, 1, sizeof(bih), f);

    std::vector<uint8_t> row(rowBytes, 0);
    for (int y = static_cast<int>(h) - 1; y >= 0; --y) {
        const auto* src = reinterpret_cast<const uint32_t*>(bits + static_cast<ptrdiff_t>(y) * pitch);
        for (UINT x = 0; x < w; ++x) {
            uint32_t px = src[x];
            uint8_t b = static_cast<uint8_t>(px & 0xFF);
            uint8_t g = static_cast<uint8_t>((px >> 8) & 0xFF);
            uint8_t r = static_cast<uint8_t>((px >> 16) & 0xFF);
            uint8_t a = static_cast<uint8_t>((px >> 24) & 0xFF);
            if (fmt == D3DFMT_A8R8G8B8) {
                r = static_cast<uint8_t>((r * a + 128u * (255u - a)) / 255u);
                g = static_cast<uint8_t>((g * a) / 255u);
                b = static_cast<uint8_t>((b * a + 128u * (255u - a)) / 255u);
            }
            row[x * 3 + 0] = b;
            row[x * 3 + 1] = g;
            row[x * 3 + 2] = r;
        }
        std::fwrite(row.data(), 1, rowBytes, f);
    }
    std::fclose(f);
    return true;
}

static void AnalyzeAndMaybeDump(IDirect3DDevice9* dev, IDirect3DSurface9* rtSurf,
                                uintptr_t texPtr, const TexMeta& meta, uint32_t draws) {
    if (!g_cfg.enableDumps) return;

    D3DSURFACE_DESC sd{};
    if (FAILED(rtSurf->GetDesc(&sd)) || sd.MultiSampleType != D3DMULTISAMPLE_NONE) return;
    if (!IsUncompressedARGB(sd.Format)) return;
    if (sd.Width == 0 || sd.Height == 0 || sd.Width > 512 || sd.Height > 512) return;

    IDirect3DSurface9* sysSurf = nullptr;
    if (FAILED(dev->CreateOffscreenPlainSurface(
            sd.Width, sd.Height, sd.Format, D3DPOOL_SYSTEMMEM, &sysSurf, nullptr)) || !sysSurf) {
        return;
    }

    HRESULT hrCopy = E_FAIL;
    {
        // Prevent our own GetRenderTargetData hook from logging our dumper readback
        TlsFlagGuard copyGuard(g_tlsInCopy);
        hrCopy = dev->GetRenderTargetData(rtSurf, sysSurf);
    }

    if (SUCCEEDED(hrCopy)) {
        D3DLOCKED_RECT lr{};
        if (SUCCEEDED(sysSurf->LockRect(&lr, nullptr, D3DLOCK_READONLY)) && lr.pBits) {
            const uint8_t* bits = static_cast<const uint8_t*>(lr.pBits);
            uint32_t total = sd.Width * sd.Height;
            uint32_t alphaPos = 0, alpha255 = 0, rgbPos = 0;

            for (UINT y = 0; y < sd.Height; ++y) {
                const auto* row = reinterpret_cast<const uint32_t*>(bits + static_cast<ptrdiff_t>(y) * lr.Pitch);
                for (UINT x = 0; x < sd.Width; ++x) {
                    uint32_t px = row[x];
                    uint8_t a = static_cast<uint8_t>((px >> 24) & 0xFF);
                    if (a > 0) ++alphaPos;
                    if (a == 255) ++alpha255;
                    if ((px & 0x00FFFFFFu) != 0) ++rgbPos;
                }
            }

            if (g_bakedLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxBakedLogs) {
                LogFmt("RT_BAKED tex=0x%08X %ux%u(f=%u,samp=%d) draws=%u alpha>0=%u/%u alpha255=%u rgb>0=%u",
                       static_cast<unsigned>(texPtr), sd.Width, sd.Height,
                       static_cast<unsigned>(sd.Format), meta.fromSamp ? 1 : 0,
                       draws, alphaPos, total, alpha255, rgbPos);
            }

            bool isRgbZero = (sd.Format == D3DFMT_A8R8G8B8 && rgbPos == 0 && alphaPos > 0);
            bool doDump = false;
            if (isRgbZero) {
                if (g_rgbZeroDumps.load(std::memory_order_relaxed) < g_cfg.maxRgbZeroDumps) {
                    g_rgbZeroDumps.fetch_add(1, std::memory_order_relaxed);
                    doDump = true;
                }
            } else {
                if (g_normalDumps.load(std::memory_order_relaxed) < g_cfg.maxNormalDumps) {
                    g_normalDumps.fetch_add(1, std::memory_order_relaxed);
                    doDump = true;
                }
            }

            if (doDump) {
                uint32_t idx = g_dumpIdx.fetch_add(1, std::memory_order_relaxed);
                char path[MAX_PATH] = {};
                std::snprintf(path, sizeof(path), "%smattext_dump_%u_%ux%u_f%u%s.bmp",
                              g_baseDir.c_str(), idx, sd.Width, sd.Height,
                              static_cast<unsigned>(sd.Format), isRgbZero ? "_rgb0" : "");
                if (SaveSurfaceToBMP(path, sd.Width, sd.Height, sd.Format, bits, lr.Pitch)) {
                    LogFmt("RT_DUMP saved %s", path);
                }
            }
            sysSurf->UnlockRect();
        }
    }
    sysSurf->Release();
}

// ============================================================================
// Core Hook Implementations (per-layer origFn prevents recursion cycles)
// ============================================================================
static HRESULT ExecutePatchedDraw(IDirect3DDevice9* self, DrawKind kind, const char* drawTag,
                                  D3DPRIMITIVETYPE type, INT baseVert, UINT minVert,
                                  UINT numVerts, UINT startIndexOrVert, UINT primCount,
                                  const void* pIndexData, D3DFORMAT idxFmt,
                                  const void* pVertData, UINT vertStride,
                                  PFN_DP origDP, PFN_DIP origDIP,
                                  PFN_DPUP origDPUP, PFN_DIPUP origDIPUP) {
    auto CallOrig = [&]() -> HRESULT {
        switch (kind) {
            case DrawKind::DP:
                return origDP(self, type, startIndexOrVert, primCount);
            case DrawKind::DIP:
                return origDIP(self, type, baseVert, minVert, numVerts, startIndexOrVert, primCount);
            case DrawKind::DPUP:
                return origDPUP(self, type, primCount, pVertData, vertStride);
            case DrawKind::DIPUP:
                return origDIPUP(self, type, minVert, numVerts, primCount, pIndexData, idxFmt, pVertData, vertStride);
        }
        return D3DERR_INVALIDCALL;
    };

    if (!g_cfg.enabled || TlsIsSet(g_tlsInDraw)) {
        return CallOrig();
    }
    TlsFlagGuard guard(g_tlsInDraw);

    switch (kind) {
        case DrawKind::DP: g_totalDP.fetch_add(1, std::memory_order_relaxed); if (ProbeMatObj()) ProbeMatDraw(); break;
        case DrawKind::DIP: g_totalDIP.fetch_add(1, std::memory_order_relaxed); if (ProbeMatObj()) ProbeMatDraw(); break;
        case DrawKind::DPUP:  g_totalDPUP.fetch_add(1, std::memory_order_relaxed); break;
        case DrawKind::DIPUP: g_totalDIPUP.fetch_add(1, std::memory_order_relaxed); break;
    }

    // ------------------------------------------------------------------------
    // Case A: Offscreen baking on a candidate RT (f=21/22, samp=1, 128..512 POT)
    // ------------------------------------------------------------------------
    if (g_currentRT != 0) {
        ++g_currentRTDraws;
        g_offscreenDraws.fetch_add(1, std::memory_order_relaxed);

        IDirect3DPixelShader9*  origPS = nullptr;
        IDirect3DVertexShader9* origVS = nullptr;
        self->GetPixelShader(&origPS);
        self->GetVertexShader(&origVS);
        uint32_t vsMajor = GetVSVersionMajor(origVS);

        const char* action = (origPS == nullptr) ? "PS=0(FFP)" : "PS=KEEP";
        bool psChanged = false;

        if (g_cfg.offscreenPatch && g_cfg.mode != 0 && origPS != nullptr && g_currentRTFromSamp) {
            if (vsMajor >= 3) {
                if (g_cfg.mode == 2) {
                    EnsureFallbackPS3(self);
                    if (g_fallbackPS3[0]) {
                        self->SetPixelShader(g_fallbackPS3[0]);
                        psChanged = true;
                        action = "PS=1->FB_PS3(s0)";
                    } else {
                        action = "PS=1->FB_PS3_MISSING";
                    }
                } else {
                    action = "PS=1->VS3_SKIP_NULL";
                }
            } else {
                self->SetPixelShader(nullptr);
                psChanged = true;
                action = "PS=1->NULL";
            }
        }

        if (g_offscreenLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxOffscreenLogs) {
            DWORD fvf = 0, ab = 0, at = 0, z = 0;
            self->GetFVF(&fvf);
            self->GetRenderState(D3DRS_ALPHABLENDENABLE, &ab);
            self->GetRenderState(D3DRS_ALPHATESTENABLE, &at);
            self->GetRenderState(D3DRS_ZENABLE, &z);
            LogFmt("OFFSCREEN_RT[%s] tex=0x%08X %s VS=%d(v%u) FVF=0x%X AB=%u AT=%u Z=%u prim=%u",
                   drawTag, static_cast<unsigned>(g_currentRT), action,
                   origVS ? 1 : 0, vsMajor, static_cast<unsigned>(fvf),
                   ab, at, z, primCount);
        }

        HRESULT hr = CallOrig();
        if (psChanged) self->SetPixelShader(origPS);
        if (origPS) origPS->Release();
        if (origVS) origVS->Release();
        return hr;
    }

    // ------------------------------------------------------------------------
    // Case B: Non-candidate-bake draw -> scan stage 0..7 + compare shadowTex
    // ------------------------------------------------------------------------
    const bool checkUntracked = (g_cfg.logUntrackedRT != 0) &&
                                (g_untrackedLogs.load(std::memory_order_relaxed) < g_cfg.maxUntrackedLogs);
    const bool hasTracked = (g_trackedCount.load(std::memory_order_relaxed) > 0);

    if (hasTracked || checkUntracked) {
        int       hitStage = -1;
        uintptr_t hitPtr   = 0;
        TexMeta   hitMeta{};

        for (DWORD stage = 0; stage < MAX_TEX_STAGES; ++stage) {
            IDirect3DBaseTexture9* baseTex = nullptr;
            if (FAILED(self->GetTexture(stage, &baseTex)) || !baseTex) {
                uintptr_t shPtr = g_shadowTex[stage].load(std::memory_order_relaxed);
                if (shPtr != 0 && g_mismatchLogs.load(std::memory_order_relaxed) < g_cfg.maxMismatchLogs) {
                    uint64_t key = (static_cast<uint64_t>(shPtr) << 4) | static_cast<uint64_t>(stage & 0xF);
                    bool first = false;
                    EnterCriticalSection(&g_stateCs);
                    if (g_mismatchSeen.size() < MAX_SEEN_SET && g_mismatchSeen.find(key) == g_mismatchSeen.end()) {
                        g_mismatchSeen.insert(key);
                        first = true;
                    }
                    LeaveCriticalSection(&g_stateCs);
                    if (first && g_mismatchLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxMismatchLogs) {
                        g_shadowMismatches.fetch_add(1, std::memory_order_relaxed);
                        LogFmt("SHADOW_MISMATCH[%s] stage=%u shadow=0x%08X getTex=NULL prim=%u",
                               drawTag, stage, static_cast<unsigned>(shPtr), primCount);
                    }
                }
                continue;
            }

            uintptr_t ptr = reinterpret_cast<uintptr_t>(baseTex);
            uintptr_t shPtr = g_shadowTex[stage].load(std::memory_order_relaxed);

            if (RtTag* tag = GetRtTag(baseTex)) {
                ++g_tagDraws;
                if (tag->draws++ == 0) {
                    UINT rtW = 0, rtH = 0;
                    D3DFORMAT rtFmt = D3DFMT_UNKNOWN;
                    GetCurrentRTInfo(self, rtW, rtH, rtFmt);
                    LogFmt("TAG_DRAW[%s] #%u stage=%u boundPtr=0x%08X bakedPtr=0x%08X rt=%ux%u",
                           drawTag, tag->serial, stage, static_cast<unsigned>(ptr),
                           static_cast<unsigned>(tag->tex), rtW, rtH);
                }
                if (tag->draws.load() == 1) LogStack("draw", tag->serial);
                if (ptr != tag->tex) ++g_tagOnly;
                tag->Release();
            }
            if (shPtr != 0 && shPtr != ptr &&
                g_mismatchLogs.load(std::memory_order_relaxed) < g_cfg.maxMismatchLogs) {
                uint64_t key = (static_cast<uint64_t>(shPtr) << 4) | static_cast<uint64_t>(stage & 0xF);
                bool first = false;
                EnterCriticalSection(&g_stateCs);
                if (g_mismatchSeen.size() < MAX_SEEN_SET && g_mismatchSeen.find(key) == g_mismatchSeen.end()) {
                    g_mismatchSeen.insert(key);
                    first = true;
                }
                LeaveCriticalSection(&g_stateCs);
                if (first && g_mismatchLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxMismatchLogs) {
                    g_shadowMismatches.fetch_add(1, std::memory_order_relaxed);
                    LogFmt("SHADOW_MISMATCH[%s] stage=%u shadow=0x%08X getTex=0x%08X prim=%u",
                           drawTag, stage, static_cast<unsigned>(shPtr), static_cast<unsigned>(ptr), primCount);
                }
            }

            TexMeta meta{};
            bool found = false;

            if (hasTracked) {
                EnterCriticalSection(&g_stateCs);
                auto it = g_trackedTexs.find(ptr);
                if (it != g_trackedTexs.end()) {
                    meta = it->second;
                    found = true;
                }
                LeaveCriticalSection(&g_stateCs);
            }

            if (!found) {
                if (checkUntracked && baseTex->GetType() == D3DRTYPE_TEXTURE) {
                    uintptr_t t2dPtr = 0;
                    D3DSURFACE_DESC td{};
                    if (GetTex2DInfo(baseTex, t2dPtr, td) &&
                        (td.Usage & D3DUSAGE_RENDERTARGET) != 0 &&
                        IsCandidateRTDescOnly(td.Width, td.Height, td.Format)) {
                        uint64_t seenKey = (static_cast<uint64_t>(t2dPtr) << 4) | static_cast<uint64_t>(stage & 0xF);
                        bool firstSeen = false;
                        EnterCriticalSection(&g_stateCs);
                        if (g_untrackedSeen.size() < MAX_SEEN_SET &&
                            g_untrackedSeen.find(seenKey) == g_untrackedSeen.end()) {
                            g_untrackedSeen.insert(seenKey);
                            firstSeen = true;
                        }
                        LeaveCriticalSection(&g_stateCs);

                        if (firstSeen &&
                            g_untrackedLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxUntrackedLogs) {
                            UINT rtW = 0, rtH = 0;
                            D3DFORMAT rtFmt = D3DFMT_UNKNOWN;
                            GetCurrentRTInfo(self, rtW, rtH, rtFmt);

                            IDirect3DPixelShader9*  dbgPS = nullptr;
                            IDirect3DVertexShader9* dbgVS = nullptr;
                            self->GetPixelShader(&dbgPS);
                            self->GetVertexShader(&dbgVS);
                            uint32_t vsMaj = GetVSVersionMajor(dbgVS);
                            char tf[16] = {}, rf[16] = {};

                            LogFmt("UNTRACKED_RT[%s] stage=%u isWorldRT=%d rt=%ux%u(%s) "
                                   "tex=0x%08X(t2d=0x%08X) %ux%u(%s,usage=0x%X,pool=%u) PS=%d VS=%d(v%u) prim=%u",
                                   drawTag, stage, g_isWorldRT ? 1 : 0,
                                   rtW, rtH, FormatFmtStr(rtFmt, rf),
                                   static_cast<unsigned>(ptr), static_cast<unsigned>(t2dPtr),
                                   td.Width, td.Height, FormatFmtStr(td.Format, tf),
                                   static_cast<unsigned>(td.Usage), static_cast<unsigned>(td.Pool),
                                   dbgPS ? 1 : 0, dbgVS ? 1 : 0, vsMaj, primCount);

                            LogStack("worlddraw", primCount);
                            if (dbgPS) dbgPS->Release();
                            if (dbgVS) dbgVS->Release();
                        }
                    }
                }
                baseTex->Release();
                continue;
            }

            D3DSURFACE_DESC td{};
            uintptr_t t2dPtr = 0;
            D3DRESOURCETYPE rtype = baseTex->GetType();
            bool valid = GetTex2DInfo(baseTex, t2dPtr, td) && ValidateTrackedMeta(meta, td);

            if (!valid) {
                EvictStaleTracked(ptr, drawTag, stage, meta, td, static_cast<DWORD>(rtype));
                baseTex->Release();
                continue;
            }

            hitStage = static_cast<int>(stage);
            hitPtr   = ptr;
            hitMeta  = meta;
            baseTex->Release();
            break;
        }

        if (hitStage >= 0) {
            if (hitMeta.fromCopy) {
                g_copyWorldHits.fetch_add(1, std::memory_order_relaxed);
            } else {
                g_realWorldHits.fetch_add(1, std::memory_order_relaxed);
            }

            IDirect3DPixelShader9*  origPS = nullptr;
            IDirect3DVertexShader9* origVS = nullptr;
            self->GetPixelShader(&origPS);
            self->GetVertexShader(&origVS);
            uint32_t vsMajor = GetVSVersionMajor(origVS);

            const char* action = "PS=KEEP";
            bool psChanged = false;
            char actionBuf[48] = {};

            if (g_cfg.mode != 0 && origPS != nullptr && hitMeta.fromSamp) {
                if (vsMajor >= 3) {
                    if (g_cfg.mode == 2) {
                        EnsureFallbackPS3(self);
                        if (g_fallbackPS3[hitStage]) {
                            self->SetPixelShader(g_fallbackPS3[hitStage]);
                            psChanged = true;
                            std::snprintf(actionBuf, sizeof(actionBuf), "PS=1->FB_PS3(s%d)", hitStage);
                            action = actionBuf;
                        } else {
                            action = "PS=1->FB_PS3_MISSING";
                        }
                    } else {
                        action = "PS=1->VS3_SKIP_NULL";
                    }
                } else {
                    self->SetPixelShader(nullptr);
                    psChanged = true;
                    action = "PS=1->NULL";
                }
            } else if (origPS == nullptr) {
                action = "PS=0(FFP)";
            }

            bool doLog = hitMeta.fromCopy
                ? (g_copyHitLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxCopyHitLogs)
                : (g_realHitLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxRealHitLogs);

            if (doLog) {
                UINT rtW = 0, rtH = 0;
                D3DFORMAT rtFmt = D3DFMT_UNKNOWN;
                GetCurrentRTInfo(self, rtW, rtH, rtFmt);

                DWORD fvf = 0, ab = 0, srcB = 0, dstB = 0, at = 0, atRef = 0, atFn = 0, z = 0;
                DWORD cop = 0, aop = 0;
                self->GetFVF(&fvf);
                self->GetRenderState(D3DRS_ALPHABLENDENABLE, &ab);
                self->GetRenderState(D3DRS_SRCBLEND, &srcB);
                self->GetRenderState(D3DRS_DESTBLEND, &dstB);
                self->GetRenderState(D3DRS_ALPHATESTENABLE, &at);
                self->GetRenderState(D3DRS_ALPHAREF, &atRef);
                self->GetRenderState(D3DRS_ALPHAFUNC, &atFn);
                self->GetRenderState(D3DRS_ZENABLE, &z);
                self->GetTextureStageState(static_cast<DWORD>(hitStage), D3DTSS_COLOROP, &cop);
                self->GetTextureStageState(static_cast<DWORD>(hitStage), D3DTSS_ALPHAOP, &aop);
                char tf[16] = {}, rf[16] = {};

                LogFmt("WORLD_RT_HIT[%s] isWorldRT=%d rt=%ux%u(%s) stage=%d tex=0x%08X(%ux%u,%s,copy=%d) "
                       "%s VS=%d(v%u) FVF=0x%X AB=%u(s=%u,d=%u) AT=%u(ref=%u,fn=%u) Z=%u TSS(c=%u,a=%u) prim=%u",
                       drawTag, g_isWorldRT ? 1 : 0, rtW, rtH, FormatFmtStr(rtFmt, rf),
                       hitStage, static_cast<unsigned>(hitPtr),
                       hitMeta.w, hitMeta.h, FormatFmtStr(hitMeta.fmt, tf), hitMeta.fromCopy ? 1 : 0,
                       action, origVS ? 1 : 0, vsMajor, static_cast<unsigned>(fvf),
                       ab, srcB, dstB, at, atRef, atFn, z, cop, aop, primCount);
            }

            HRESULT hr = CallOrig();
            if (psChanged) self->SetPixelShader(origPS);
            if (origPS) origPS->Release();
            if (origVS) origVS->Release();
            return hr;
        }
    }

    return CallOrig();
}

static HRESULT HookReset_Impl(IDirect3DDevice9* self, D3DPRESENT_PARAMETERS* pp, PFN_Reset origFn) {
    if (TlsIsSet(g_tlsInReset)) {
        return origFn(self, pp);
    }
    TlsFlagGuard guard(g_tlsInReset);

    ClearTransientCachesOnReset();
    g_currentRT      = 0;
    g_currentRTDraws = 0;
    g_isWorldRT      = false;

    HRESULT hr = origFn(self, pp);
    if (SUCCEEDED(hr)) {
        UpdateBackbufferInfo(self);
    }
    LogFmt("DEVICE_RESET hr=0x%08X bb=%ux%u(f=%u)",
           static_cast<unsigned>(hr), g_bbW, g_bbH, static_cast<unsigned>(g_bbFmt));
    return hr;
}

static HRESULT HookGetRTData_Impl(IDirect3DDevice9* self, IDirect3DSurface9* pSrcSurf,
                                  IDirect3DSurface9* pDstSurf, void* callerAddr, PFN_GetRTData origFn) {
    HRESULT hr = origFn(self, pSrcSurf, pDstSurf);
    if (FAILED(hr) || !g_cfg.enabled || !pSrcSurf || !pDstSurf || TlsIsSet(g_tlsInCopy) ||
        g_trackedCount.load(std::memory_order_relaxed) == 0) {
        return hr;
    }
    TlsFlagGuard guard(g_tlsInCopy);

    D3DSURFACE_DESC srcSd{};
    if (FAILED(pSrcSurf->GetDesc(&srcSd))) return hr;

    IDirect3DTexture9* srcTex = nullptr;
    if (SUCCEEDED(pSrcSurf->GetContainer(IID_IDirect3DTexture9,
                                         reinterpret_cast<void**>(&srcTex))) && srcTex) {
        uintptr_t srcPtr = reinterpret_cast<uintptr_t>(srcTex);
        TexMeta meta{};
        bool found = false;

        EnterCriticalSection(&g_stateCs);
        auto it = g_trackedTexs.find(srcPtr);
        if (it != g_trackedTexs.end()) {
            meta = it->second;
            found = true;
        }
        LeaveCriticalSection(&g_stateCs);

        if (found) {
            if (!ValidateTrackedMeta(meta, srcSd)) {
                EvictStaleTracked(srcPtr, "GetRTData", 0, meta, srcSd, static_cast<DWORD>(D3DRTYPE_TEXTURE));
            } else {
                D3DSURFACE_DESC dstSd{};
                if (SUCCEEDED(pDstSurf->GetDesc(&dstSd))) {
                    uintptr_t dstSurfPtr = reinterpret_cast<uintptr_t>(pDstSurf);
                    uintptr_t dstTexPtr  = 0;
                    IDirect3DTexture9* dstTex = nullptr;
                    if (SUCCEEDED(pDstSurf->GetContainer(IID_IDirect3DTexture9,
                                                         reinterpret_cast<void**>(&dstTex))) && dstTex) {
                        dstTexPtr = reinterpret_cast<uintptr_t>(dstTex);
                        dstTex->Release();
                    }

                    ReadbackMeta rm{};
                    rm.w        = dstSd.Width;
                    rm.h        = dstSd.Height;
                    rm.fmt      = dstSd.Format;
                    rm.srcRT    = srcPtr;
                    rm.fromSamp = meta.fromSamp;

                    EnterCriticalSection(&g_stateCs);
                    if (g_readbackSurfs.size() >= MAX_READBACK_ENTRIES) g_readbackSurfs.clear();
                    g_readbackSurfs[dstSurfPtr] = rm;
                    if (dstTexPtr != 0) {
                        if (g_readbackTexs.size() >= MAX_READBACK_ENTRIES) g_readbackTexs.clear();
                        g_readbackTexs[dstTexPtr] = rm;
                    }
                    g_readbackCount.store(static_cast<uint32_t>(g_readbackSurfs.size() + g_readbackTexs.size()),
                                          std::memory_order_relaxed);
                    LeaveCriticalSection(&g_stateCs);

                    g_readbacks.fetch_add(1, std::memory_order_relaxed);
                    if (g_readbackLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxReadbackLogs) {
                        char sf[16] = {}, df[16] = {};
                        LogFmt("RT_READBACK[GetRTData] caller=%s src=0x%08X(%ux%u,%s) -> dstSurf=0x%08X dstTex=0x%08X(%ux%u,%s,pool=%u)",
                               FormatOwnerOffset(callerAddr).c_str(),
                               static_cast<unsigned>(srcPtr), srcSd.Width, srcSd.Height, FormatFmtStr(srcSd.Format, sf),
                               static_cast<unsigned>(dstSurfPtr), static_cast<unsigned>(dstTexPtr),
                               dstSd.Width, dstSd.Height, FormatFmtStr(dstSd.Format, df),
                               static_cast<unsigned>(dstSd.Pool));
                    }
                }
            }
        }
        srcTex->Release();
    }
    return hr;
}

static HRESULT HookUpdateSurface_Impl(IDirect3DDevice9* self, IDirect3DSurface9* pSrcSurf,
                                      const RECT* pSrcRect, IDirect3DSurface9* pDstSurf,
                                      const POINT* pDstPt, void* callerAddr, PFN_UpdateSurface origFn) {
    HRESULT hr = origFn(self, pSrcSurf, pSrcRect, pDstSurf, pDstPt);
    if (FAILED(hr) || !g_cfg.enabled || !pSrcSurf || !pDstSurf || TlsIsSet(g_tlsInCopy)) {
        return hr;
    }
    if (g_trackedCount.load(std::memory_order_relaxed) == 0 &&
        g_readbackCount.load(std::memory_order_relaxed) == 0) {
        return hr;
    }
    TlsFlagGuard guard(g_tlsInCopy);

    D3DSURFACE_DESC srcSd{};
    if (FAILED(pSrcSurf->GetDesc(&srcSd))) return hr;

    uintptr_t srcSurfPtr = reinterpret_cast<uintptr_t>(pSrcSurf);
    bool match = false;
    bool fromSamp = false;
    uintptr_t logSrcPtr = srcSurfPtr;

    EnterCriticalSection(&g_stateCs);
    auto rit = g_readbackSurfs.find(srcSurfPtr);
    if (rit != g_readbackSurfs.end()) {
        if (rit->second.w == srcSd.Width && rit->second.h == srcSd.Height && rit->second.fmt == srcSd.Format) {
            match = true;
            fromSamp = rit->second.fromSamp;
            logSrcPtr = rit->second.srcRT;
        } else {
            g_readbackSurfs.erase(rit);
        }
    }
    LeaveCriticalSection(&g_stateCs);

    if (!match && g_trackedCount.load(std::memory_order_relaxed) > 0) {
        IDirect3DTexture9* srcTex = nullptr;
        if (SUCCEEDED(pSrcSurf->GetContainer(IID_IDirect3DTexture9,
                                             reinterpret_cast<void**>(&srcTex))) && srcTex) {
            uintptr_t srcTexPtr = reinterpret_cast<uintptr_t>(srcTex);
            TexMeta meta{};
            bool found = false;

            EnterCriticalSection(&g_stateCs);
            auto it = g_trackedTexs.find(srcTexPtr);
            if (it != g_trackedTexs.end()) {
                meta = it->second;
                found = true;
            }
            LeaveCriticalSection(&g_stateCs);

            if (found) {
                if (ValidateTrackedMeta(meta, srcSd)) {
                    match = true;
                    fromSamp = meta.fromSamp;
                    logSrcPtr = srcTexPtr;
                } else {
                    EvictStaleTracked(srcTexPtr, "UpdateSurface", 0, meta, srcSd, static_cast<DWORD>(D3DRTYPE_TEXTURE));
                }
            }
            srcTex->Release();
        }
    }

    if (match) {
        IDirect3DTexture9* dstTex = nullptr;
        if (SUCCEEDED(pDstSurf->GetContainer(IID_IDirect3DTexture9,
                                             reinterpret_cast<void**>(&dstTex))) && dstTex) {
            D3DSURFACE_DESC dstSd{};
            if (SUCCEEDED(dstTex->GetLevelDesc(0, &dstSd))) {
                RegisterCopiedTexture("UpdateSurface", callerAddr, logSrcPtr, srcSd, fromSamp,
                                      reinterpret_cast<uintptr_t>(dstTex), dstSd);
            }
            dstTex->Release();
        }
    }
    return hr;
}

static HRESULT HookUpdateTex_Impl(IDirect3DDevice9* self, IDirect3DBaseTexture9* pSrc,
                                  IDirect3DBaseTexture9* pDst, void* callerAddr, PFN_UpdateTex origFn) {
    HRESULT hr = origFn(self, pSrc, pDst);
    if (FAILED(hr) || !g_cfg.enabled || !pSrc || !pDst || TlsIsSet(g_tlsInCopy)) {
        return hr;
    }
    if (g_trackedCount.load(std::memory_order_relaxed) == 0 &&
        g_readbackCount.load(std::memory_order_relaxed) == 0) {
        return hr;
    }
    TlsFlagGuard guard(g_tlsInCopy);

    uintptr_t srcTexPtr = 0, dstTexPtr = 0;
    D3DSURFACE_DESC srcSd{}, dstSd{};
    if (!GetTex2DInfo(pSrc, srcTexPtr, srcSd) || !GetTex2DInfo(pDst, dstTexPtr, dstSd)) {
        return hr;
    }

    bool match = false;
    bool fromSamp = false;
    uintptr_t logSrcPtr = srcTexPtr;

    EnterCriticalSection(&g_stateCs);
    auto rit = g_readbackTexs.find(srcTexPtr);
    if (rit != g_readbackTexs.end()) {
        if (rit->second.w == srcSd.Width && rit->second.h == srcSd.Height && rit->second.fmt == srcSd.Format) {
            match = true;
            fromSamp = rit->second.fromSamp;
            logSrcPtr = rit->second.srcRT;
        } else {
            g_readbackTexs.erase(rit);
        }
    }
    LeaveCriticalSection(&g_stateCs);

    if (!match && g_trackedCount.load(std::memory_order_relaxed) > 0) {
        TexMeta meta{};
        bool found = false;

        EnterCriticalSection(&g_stateCs);
        auto it = g_trackedTexs.find(srcTexPtr);
        if (it != g_trackedTexs.end()) {
            meta = it->second;
            found = true;
        }
        LeaveCriticalSection(&g_stateCs);

        if (found) {
            // Crucial v5 fix: verify src still matches original RT desc before trusting pointer
            if (ValidateTrackedMeta(meta, srcSd)) {
                match = true;
                fromSamp = meta.fromSamp;
                logSrcPtr = srcTexPtr;
            } else {
                EvictStaleTracked(srcTexPtr, "UpdateTexture", 0, meta, srcSd, static_cast<DWORD>(D3DRTYPE_TEXTURE));
            }
        }
    }

    if (match) {
        RegisterCopiedTexture("UpdateTexture", callerAddr, logSrcPtr, srcSd, fromSamp, dstTexPtr, dstSd);
    }
    return hr;
}

static HRESULT HookStretchRect_Impl(IDirect3DDevice9* self, IDirect3DSurface9* pSrcSurf,
                                    const RECT* pSrcRect, IDirect3DSurface9* pDstSurf,
                                    const RECT* pDstRect, D3DTEXTUREFILTERTYPE filter,
                                    void* callerAddr, PFN_StretchRect origFn) {
    HRESULT hr = origFn(self, pSrcSurf, pSrcRect, pDstSurf, pDstRect, filter);
    if (FAILED(hr) || !g_cfg.enabled || !pSrcSurf || !pDstSurf || TlsIsSet(g_tlsInCopy) ||
        g_trackedCount.load(std::memory_order_relaxed) == 0) {
        return hr;
    }
    TlsFlagGuard guard(g_tlsInCopy);

    D3DSURFACE_DESC srcSd{};
    if (FAILED(pSrcSurf->GetDesc(&srcSd))) return hr;

    IDirect3DTexture9* srcTex = nullptr;
    if (SUCCEEDED(pSrcSurf->GetContainer(IID_IDirect3DTexture9,
                                         reinterpret_cast<void**>(&srcTex))) && srcTex) {
        uintptr_t srcPtr = reinterpret_cast<uintptr_t>(srcTex);
        TexMeta meta{};
        bool found = false;

        EnterCriticalSection(&g_stateCs);
        auto it = g_trackedTexs.find(srcPtr);
        if (it != g_trackedTexs.end()) {
            meta = it->second;
            found = true;
        }
        LeaveCriticalSection(&g_stateCs);

        if (found) {
            if (!ValidateTrackedMeta(meta, srcSd)) {
                EvictStaleTracked(srcPtr, "StretchRect", 0, meta, srcSd, static_cast<DWORD>(D3DRTYPE_TEXTURE));
            } else {
                IDirect3DTexture9* dstTex = nullptr;
                if (SUCCEEDED(pDstSurf->GetContainer(IID_IDirect3DTexture9,
                                                     reinterpret_cast<void**>(&dstTex))) && dstTex) {
                    D3DSURFACE_DESC dstSd{};
                    if (SUCCEEDED(dstTex->GetLevelDesc(0, &dstSd))) {
                        RegisterCopiedTexture("StretchRect", callerAddr, srcPtr, srcSd, meta.fromSamp,
                                              reinterpret_cast<uintptr_t>(dstTex), dstSd);
                    }
                    dstTex->Release();
                }
            }
        }
        srcTex->Release();
    }
    return hr;
}

static HRESULT HookSetTex_Impl(IDirect3DDevice9* self, DWORD stage,
                               IDirect3DBaseTexture9* pTex, void* callerAddr, PFN_SetTex origFn) {
    if (!g_cfg.enabled || TlsIsSet(g_tlsInSetTex)) {
        return origFn(self, stage, pTex);
    }
    TlsFlagGuard guard(g_tlsInSetTex);

    g_totalSetTex.fetch_add(1, std::memory_order_relaxed);
    if (stage < MAX_SHADOW_STAGES) {
        g_shadowTex[stage].store(0, std::memory_order_relaxed);
    }

    if (!pTex) {
        return origFn(self, stage, pTex);
    }

    uintptr_t ptr = reinterpret_cast<uintptr_t>(pTex);

    const bool probeMat = ProbeMatObj() != nullptr;
    if (probeMat) {
        ++g_pCurTex; ++g_pMatSetTex;
        static uint32_t shown = 0;
        static void* seen[40] = {};
        bool known = false;
        for (uint32_t i = 0; i < shown; ++i) known = known || seen[i] == pTex;
        if (!known && shown < 40) {
            seen[shown++] = pTex;
            D3DSURFACE_DESC d{};
            if (pTex->GetType() == D3DRTYPE_TEXTURE)
                static_cast<IDirect3DTexture9*>(pTex)->GetLevelDesc(0, &d);
            RtTag* t = GetRtTag(pTex);
            LogFmt("PROBE_TEX tex=0x%08X %ux%u f=%u stage=%u textTag=%u caller=%s",
                   static_cast<unsigned>(ptr), d.Width, d.Height,
                   static_cast<unsigned>(d.Format), stage, t ? t->serial : 0,
                   FormatOwnerOffset(callerAddr).c_str());
            if (t) t->Release();
        }
    }

    if (RtTag* tag = GetRtTag(pTex)) {
        ++g_tagBinds;
        if (probeMat) { ++g_pCurTag; ++g_pMatTag; }
        if (tag->binds++ == 0) {
            LogFmt("TAG_BIND #%u caller=%s stage=%u boundPtr=0x%08X bakedPtr=0x%08X",
                   tag->serial, FormatOwnerOffset(callerAddr).c_str(), stage,
                   static_cast<unsigned>(ptr), static_cast<unsigned>(tag->tex));
            LogStack("bind", tag->serial);
        }
        tag->Release();
    }

    bool hasTracked = (g_trackedCount.load(std::memory_order_relaxed) > 0);
    TexMeta meta{};
    bool found = false;

    if (hasTracked) {
        EnterCriticalSection(&g_stateCs);
        auto it = g_trackedTexs.find(ptr);
        if (it != g_trackedTexs.end()) {
            meta = it->second;
            found = true;
        }
        LeaveCriticalSection(&g_stateCs);
    }

    if (found) {
        uintptr_t t2dPtr = 0;
        D3DSURFACE_DESC td{};
        D3DRESOURCETYPE rtype = pTex->GetType();
        if (GetTex2DInfo(pTex, t2dPtr, td) && ValidateTrackedMeta(meta, td)) {
            if (stage < MAX_SHADOW_STAGES) {
                g_shadowTex[stage].store(ptr, std::memory_order_relaxed);
            }
            g_setTexHits.fetch_add(1, std::memory_order_relaxed);

            uint64_t key = (static_cast<uint64_t>(ptr) << 4) | static_cast<uint64_t>(stage & 0xF);
            bool first = false;
            EnterCriticalSection(&g_stateCs);
            if (g_setTexHitSeen.size() < MAX_SEEN_SET && g_setTexHitSeen.find(key) == g_setTexHitSeen.end()) {
                g_setTexHitSeen.insert(key);
                first = true;
            }
            LeaveCriticalSection(&g_stateCs);

            if (first && g_setTexLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxSetTexLogs) {
                char tf[16] = {};
                LogFmt("SET_TEX_HIT caller=%s stage=%u tex=0x%08X(t2d=0x%08X) %ux%u(%s,usage=0x%X,pool=%u,copy=%d)",
                       FormatOwnerOffset(callerAddr).c_str(), stage,
                       static_cast<unsigned>(ptr), static_cast<unsigned>(t2dPtr),
                       td.Width, td.Height, FormatFmtStr(td.Format, tf),
                       static_cast<unsigned>(td.Usage), static_cast<unsigned>(td.Pool),
                       meta.fromCopy ? 1 : 0);
            }
        } else {
            EvictStaleTracked(ptr, "SetTex", stage, meta, td, static_cast<DWORD>(rtype));
        }
        return origFn(self, stage, pTex);
    }

    // One-time inspection per texture pointer while diagnostic quotas remain
    bool wantRT    = (g_cfg.logUntrackedRT != 0) && (g_untrackedLogs.load(std::memory_order_relaxed) < g_cfg.maxUntrackedLogs);
    bool wantNonRT = (g_cfg.logNonRtOddAspect != 0) && (g_nonRtLogs.load(std::memory_order_relaxed) < g_cfg.maxNonRtLogs);
    if (wantRT || wantNonRT) {
        bool shouldInspect = false;
        EnterCriticalSection(&g_stateCs);
        if (g_setTexChecked.size() < MAX_SEEN_SET && g_setTexChecked.find(ptr) == g_setTexChecked.end()) {
            g_setTexChecked.insert(ptr);
            shouldInspect = true;
        }
        LeaveCriticalSection(&g_stateCs);

        if (shouldInspect && pTex->GetType() == D3DRTYPE_TEXTURE) {
            uintptr_t t2dPtr = 0;
            D3DSURFACE_DESC td{};
            if (GetTex2DInfo(pTex, t2dPtr, td) && IsUncompressedARGB(td.Format)) {
                bool isRT = (td.Usage & D3DUSAGE_RENDERTARGET) != 0;
                if (isRT && wantRT && (td.Width <= 1024 && td.Height <= 1024)) {
                    uint64_t key = (static_cast<uint64_t>(t2dPtr) << 4) | static_cast<uint64_t>(stage & 0xF);
                    bool first = false;
                    EnterCriticalSection(&g_stateCs);
                    if (g_untrackedSeen.size() < MAX_SEEN_SET && g_untrackedSeen.find(key) == g_untrackedSeen.end()) {
                        g_untrackedSeen.insert(key);
                        first = true;
                    }
                    LeaveCriticalSection(&g_stateCs);
                    if (first && g_untrackedLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxUntrackedLogs) {
                        char tf[16] = {};
                        LogFmt("UNTRACKED_RT[SetTex] caller=%s stage=%u tex=0x%08X(t2d=0x%08X) %ux%u(%s,usage=0x%X,pool=%u)",
                               FormatOwnerOffset(callerAddr).c_str(), stage,
                               static_cast<unsigned>(ptr), static_cast<unsigned>(t2dPtr),
                               td.Width, td.Height, FormatFmtStr(td.Format, tf),
                               static_cast<unsigned>(td.Usage), static_cast<unsigned>(td.Pool));
                    }
                } else if (!isRT && wantNonRT && IsOddMatTextSize(td.Width, td.Height)) {
                    uint64_t key = (static_cast<uint64_t>(t2dPtr) << 4) | static_cast<uint64_t>(stage & 0xF);
                    bool first = false;
                    EnterCriticalSection(&g_stateCs);
                    if (g_nonRtSeen.size() < MAX_SEEN_SET && g_nonRtSeen.find(key) == g_nonRtSeen.end()) {
                        g_nonRtSeen.insert(key);
                        first = true;
                    }
                    LeaveCriticalSection(&g_stateCs);
                    if (first && g_nonRtLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxNonRtLogs) {
                        char tf[16] = {};
                        LogFmt("UNTRACKED_NONRT[SetTex] caller=%s stage=%u tex=0x%08X(t2d=0x%08X) %ux%u(%s,usage=0x%X,pool=%u)",
                               FormatOwnerOffset(callerAddr).c_str(), stage,
                               static_cast<unsigned>(ptr), static_cast<unsigned>(t2dPtr),
                               td.Width, td.Height, FormatFmtStr(td.Format, tf),
                               static_cast<unsigned>(td.Usage), static_cast<unsigned>(td.Pool));
                    }
                }
            }
        }
    }

    return origFn(self, stage, pTex);
}

static HRESULT HookSetRT_Impl(IDirect3DDevice9* self, DWORD rtIndex,
                              IDirect3DSurface9* pRenderTarget, void* callerAddr, PFN_SetRT origFn) {
    if (rtIndex != 0 || TlsIsSet(g_tlsInSetRT)) {
        return origFn(self, rtIndex, pRenderTarget);
    }
    TlsFlagGuard guard(g_tlsInSetRT);

    if (g_bbW == 0 || g_bbH == 0) {
        UpdateBackbufferInfo(self);
    }

    // 1. Finalize previous candidate RT before switching away
    uintptr_t prevRT    = g_currentRT;
    uint32_t  prevDraws = g_currentRTDraws;
    if (prevRT != 0 && prevDraws > 0) {
        TexMeta meta{};
        bool shouldAnalyze = false;

        EnterCriticalSection(&g_stateCs);
        auto it = g_trackedTexs.find(prevRT);
        if (it != g_trackedTexs.end()) {
            it->second.draws += prevDraws;
            meta = it->second;
            if (!it->second.bakedLogged) {
                it->second.bakedLogged = true;
                shouldAnalyze = true;
            }
        }
        LeaveCriticalSection(&g_stateCs);

        if (shouldAnalyze) {
            IDirect3DSurface9* prevSurf = nullptr;
            if (SUCCEEDED(self->GetRenderTarget(0, &prevSurf)) && prevSurf) {
                IDirect3DTexture9* prevTex = nullptr;
                if (SUCCEEDED(prevSurf->GetContainer(IID_IDirect3DTexture9,
                                                     reinterpret_cast<void**>(&prevTex))) && prevTex) {
                    if (reinterpret_cast<uintptr_t>(prevTex) == prevRT) {
                        AnalyzeAndMaybeDump(self, prevSurf, prevRT, meta, prevDraws);
                    }
                    prevTex->Release();
                }
                prevSurf->Release();
            }
        }
    }

    if (g_cfg.paintTest && prevRT != 0 && prevDraws > 0) {
        IDirect3DSurface9* surf = nullptr;
        if (SUCCEEDED(self->GetRenderTarget(0, &surf)) && surf) {
            IDirect3DTexture9* owner = nullptr;
            if (SUCCEEDED(surf->GetContainer(IID_IDirect3DTexture9,
                                             reinterpret_cast<void**>(&owner))) && owner) {
                if (reinterpret_cast<uintptr_t>(owner) == prevRT) {
                    HRESULT fill = self->ColorFill(surf, nullptr, D3DCOLOR_ARGB(255, 255, 0, 255));
                    LogFmt("PAINT tex=0x%08X hr=0x%08X",
                           static_cast<unsigned>(prevRT), static_cast<unsigned>(fill));
                }
                owner->Release();
            }
            surf->Release();
        }
    }

    // 2. Execute original SetRenderTarget
    HRESULT hr = origFn(self, rtIndex, pRenderTarget);

    // 3. Classify the new RT
    if (SUCCEEDED(hr)) {
        g_currentRT      = 0;
        g_currentRTDraws = 0;
        g_isWorldRT      = false;

        if (!pRenderTarget) {
            g_isWorldRT = true;
        } else {
            D3DSURFACE_DESC sd{};
            if (SUCCEEDED(pRenderTarget->GetDesc(&sd))) {
                if (g_bbW > 0 && g_bbH > 0 && sd.Width == g_bbW && sd.Height == g_bbH) {
                    g_isWorldRT = true;
                } else {
                    bool fromSamp = IsCalledFromSamp(callerAddr);
                    if (IsCandidateRT(sd.Width, sd.Height, sd.Format, fromSamp)) {
                        IDirect3DTexture9* tex = nullptr;
                        if (SUCCEEDED(pRenderTarget->GetContainer(IID_IDirect3DTexture9,
                                                                  reinterpret_cast<void**>(&tex))) && tex) {
                            uintptr_t texPtr = reinterpret_cast<uintptr_t>(tex);
                            bool newlyTracked = false;

                            EnterCriticalSection(&g_stateCs);
                            auto it = g_trackedTexs.find(texPtr);
                            if (it == g_trackedTexs.end()) {
                                if (g_trackedTexs.size() < MAX_TRACKED_TEXS) {
                                    TexMeta m{};
                                    m.w           = sd.Width;
                                    m.h           = sd.Height;
                                    m.fmt         = sd.Format;
                                    m.usage       = sd.Usage;
                                    m.fromSamp    = fromSamp;
                                    m.fromCopy    = false;
                                    m.draws       = 0;
                                    m.bakedLogged = false;
                                    g_trackedTexs[texPtr] = m;
                                    g_trackedCount.store(static_cast<uint32_t>(g_trackedTexs.size()),
                                                         std::memory_order_relaxed);
                                    newlyTracked = true;
                                }
                            } else if (it->second.w != sd.Width || it->second.h != sd.Height ||
                                       it->second.fmt != sd.Format || it->second.fromCopy) {
                                it->second.w           = sd.Width;
                                it->second.h           = sd.Height;
                                it->second.fmt         = sd.Format;
                                it->second.usage       = sd.Usage;
                                it->second.fromSamp    = fromSamp;
                                it->second.fromCopy    = false;
                                it->second.draws       = 0;
                                it->second.bakedLogged = false;
                                newlyTracked = true;
                            }
                            if (newlyTracked) {
                                // Fresh SetTexture inspection after new RT is allocated/baked
                                g_setTexChecked.clear();
                            }
                            LeaveCriticalSection(&g_stateCs);

                            g_currentRT = texPtr;
                            g_currentRTFromSamp = fromSamp;
                            if (newlyTracked && g_tagSerial.load() < 6) LogStack("bake", g_tagSerial.load() + 1);
                            if (newlyTracked &&
                                g_trackLogs.fetch_add(1, std::memory_order_relaxed) < g_cfg.maxBakedLogs) {
                                LogFmt("RT_TRACK tex=0x%08X %ux%u(f=%u,usage=0x%X,pool=%u,samp=%d)",
                                       static_cast<unsigned>(texPtr), sd.Width, sd.Height,
                                       static_cast<unsigned>(sd.Format),
                                       static_cast<unsigned>(sd.Usage),
                                       static_cast<unsigned>(sd.Pool),
                                       fromSamp ? 1 : 0);
                            }
                            TagRenderTarget(tex, sd.Width, sd.Height);
                            tex->Release();
                        }
                    }
                }
            }
        }
    }

    return hr;
}

// ============================================================================
// Templated Per-Layer VTable Stubs (DAG chain: orig[N] can only call stub[<N])
// ============================================================================
template <size_t N>
static HRESULT STDMETHODCALLTYPE HookReset_T(IDirect3DDevice9* self, D3DPRESENT_PARAMETERS* pp) {
    auto origFn = reinterpret_cast<PFN_Reset>(g_resetState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return HookReset_Impl(self, pp, origFn);
}

template <size_t N>
static HRESULT STDMETHODCALLTYPE HookUpdateSurface_T(IDirect3DDevice9* self,
                                                     IDirect3DSurface9* src, const RECT* srcRect,
                                                     IDirect3DSurface9* dst, const POINT* dstPt) {
    auto origFn = reinterpret_cast<PFN_UpdateSurface>(g_updateSurfState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return HookUpdateSurface_Impl(self, src, srcRect, dst, dstPt, GET_RET_ADDR(), origFn);
}

template <size_t N>
static HRESULT STDMETHODCALLTYPE HookUpdateTex_T(IDirect3DDevice9* self,
                                                 IDirect3DBaseTexture9* src,
                                                 IDirect3DBaseTexture9* dst) {
    auto origFn = reinterpret_cast<PFN_UpdateTex>(g_updateTexState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return HookUpdateTex_Impl(self, src, dst, GET_RET_ADDR(), origFn);
}

template <size_t N>
static HRESULT STDMETHODCALLTYPE HookGetRTData_T(IDirect3DDevice9* self,
                                                 IDirect3DSurface9* src,
                                                 IDirect3DSurface9* dst) {
    auto origFn = reinterpret_cast<PFN_GetRTData>(g_getRTDataState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return HookGetRTData_Impl(self, src, dst, GET_RET_ADDR(), origFn);
}

template <size_t N>
static HRESULT STDMETHODCALLTYPE HookStretchRect_T(IDirect3DDevice9* self,
                                                   IDirect3DSurface9* src, const RECT* srcRect,
                                                   IDirect3DSurface9* dst, const RECT* dstRect,
                                                   D3DTEXTUREFILTERTYPE filter) {
    auto origFn = reinterpret_cast<PFN_StretchRect>(g_stretchRectState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return HookStretchRect_Impl(self, src, srcRect, dst, dstRect, filter, GET_RET_ADDR(), origFn);
}

template <size_t N>
static HRESULT STDMETHODCALLTYPE HookSetRT_T(IDirect3DDevice9* self, DWORD rtIndex, IDirect3DSurface9* rt) {
    auto origFn = reinterpret_cast<PFN_SetRT>(g_setRTState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return HookSetRT_Impl(self, rtIndex, rt, GET_RET_ADDR(), origFn);
}

template <size_t N>
static HRESULT STDMETHODCALLTYPE HookSetTex_T(IDirect3DDevice9* self, DWORD stage, IDirect3DBaseTexture9* tex) {
    auto origFn = reinterpret_cast<PFN_SetTex>(g_setTexState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return HookSetTex_Impl(self, stage, tex, GET_RET_ADDR(), origFn);
}

template <size_t N>
static HRESULT STDMETHODCALLTYPE HookDP_T(IDirect3DDevice9* self, D3DPRIMITIVETYPE type,
                                          UINT startVertex, UINT primCount) {
    auto origFn = reinterpret_cast<PFN_DP>(g_dpState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return ExecutePatchedDraw(self, DrawKind::DP, "DP", type, 0, 0, 0, startVertex, primCount,
                              nullptr, D3DFMT_UNKNOWN, nullptr, 0,
                              origFn, nullptr, nullptr, nullptr);
}

template <size_t N>
static HRESULT STDMETHODCALLTYPE HookDIP_T(IDirect3DDevice9* self, D3DPRIMITIVETYPE type,
                                           INT baseVert, UINT minVert, UINT numVerts,
                                           UINT startIndex, UINT primCount) {
    auto origFn = reinterpret_cast<PFN_DIP>(g_dipState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return ExecutePatchedDraw(self, DrawKind::DIP, "DIP", type, baseVert, minVert, numVerts, startIndex, primCount,
                              nullptr, D3DFMT_UNKNOWN, nullptr, 0,
                              nullptr, origFn, nullptr, nullptr);
}

template <size_t N>
static HRESULT STDMETHODCALLTYPE HookDPUP_T(IDirect3DDevice9* self, D3DPRIMITIVETYPE type,
                                            UINT primCount, const void* pVertData, UINT vertStride) {
    auto origFn = reinterpret_cast<PFN_DPUP>(g_dpupState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return ExecutePatchedDraw(self, DrawKind::DPUP, "DPUP", type, 0, 0, 0, 0, primCount,
                              nullptr, D3DFMT_UNKNOWN, pVertData, vertStride,
                              nullptr, nullptr, origFn, nullptr);
}

template <size_t N>
static HRESULT STDMETHODCALLTYPE HookDIPUP_T(IDirect3DDevice9* self, D3DPRIMITIVETYPE type,
                                             UINT minVert, UINT numVerts, UINT primCount,
                                             const void* pIndexData, D3DFORMAT idxFmt,
                                             const void* pVertData, UINT vertStride) {
    auto origFn = reinterpret_cast<PFN_DIPUP>(g_dipupState.origs[N].load(std::memory_order_acquire));
    if (!origFn) return D3DERR_INVALIDCALL;
    return ExecutePatchedDraw(self, DrawKind::DIPUP, "DIPUP", type, 0, minVert, numVerts, 0, primCount,
                              pIndexData, idxFmt, pVertData, vertStride,
                              nullptr, nullptr, nullptr, origFn);
}

#define DECL_STUB_ARRAY(arrName, fnName) \
    static void* const arrName[MAX_HOOK_LAYERS] = { \
        reinterpret_cast<void*>(&fnName<0>),  reinterpret_cast<void*>(&fnName<1>),  \
        reinterpret_cast<void*>(&fnName<2>),  reinterpret_cast<void*>(&fnName<3>),  \
        reinterpret_cast<void*>(&fnName<4>),  reinterpret_cast<void*>(&fnName<5>),  \
        reinterpret_cast<void*>(&fnName<6>),  reinterpret_cast<void*>(&fnName<7>),  \
        reinterpret_cast<void*>(&fnName<8>),  reinterpret_cast<void*>(&fnName<9>),  \
        reinterpret_cast<void*>(&fnName<10>), reinterpret_cast<void*>(&fnName<11>), \
        reinterpret_cast<void*>(&fnName<12>), reinterpret_cast<void*>(&fnName<13>), \
        reinterpret_cast<void*>(&fnName<14>), reinterpret_cast<void*>(&fnName<15>)  \
    };

DECL_STUB_ARRAY(k_resetStubs,       HookReset_T)
DECL_STUB_ARRAY(k_updateSurfStubs,  HookUpdateSurface_T)
DECL_STUB_ARRAY(k_updateTexStubs,   HookUpdateTex_T)
DECL_STUB_ARRAY(k_getRTDataStubs,   HookGetRTData_T)
DECL_STUB_ARRAY(k_stretchRectStubs, HookStretchRect_T)
DECL_STUB_ARRAY(k_setRTStubs,       HookSetRT_T)
DECL_STUB_ARRAY(k_setTexStubs,      HookSetTex_T)
DECL_STUB_ARRAY(k_dpStubs,          HookDP_T)
DECL_STUB_ARRAY(k_dipStubs,         HookDIP_T)
DECL_STUB_ARRAY(k_dpupStubs,        HookDPUP_T)
DECL_STUB_ARRAY(k_dipupStubs,       HookDIPUP_T)

static bool PatchVTableSlot(void** vtbl, size_t idx, void* hookFn) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(&vtbl[idx], &mbi, sizeof(mbi)) != sizeof(mbi)) return false;

    DWORD newProt = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                    PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
        ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;

    DWORD oldProt = 0;
    if (!VirtualProtect(&vtbl[idx], sizeof(void*), newProt, &oldProt)) return false;
    InterlockedExchangePointer(&vtbl[idx], hookFn);
    VirtualProtect(&vtbl[idx], sizeof(void*), oldProt, &oldProt);
    return true;
}

static void EnsureVTableHook(void** vtbl, size_t vtblIdx, const char* name,
                             HookSlotState& state, void* const stubs[MAX_HOOK_LAYERS]) {
    void* cur = nullptr;
    if (!SafeReadPtr(reinterpret_cast<uintptr_t>(&vtbl[vtblIdx]), &cur) || !cur) return;

    for (size_t i = 0; i < state.count; ++i) {
        if (cur == stubs[i]) return;
    }

    for (size_t i = 0; i < state.count; ++i) {
        if (reinterpret_cast<uintptr_t>(cur) == state.origs[i].load(std::memory_order_relaxed)) {
            if (PatchVTableSlot(vtbl, vtblIdx, stubs[i])) {
                LogFmt("HOOK %s [reuse layer %u] -> o%s=%s",
                       name, static_cast<unsigned>(i), name, FormatOwnerOffset(cur).c_str());
            }
            return;
        }
    }

    if (state.count >= MAX_HOOK_LAYERS) {
        if (!state.limitLogged) {
            state.limitLogged = true;
            LogFmt("HOOK %s SKIP: reached MAX_HOOK_LAYERS=%u", name, static_cast<unsigned>(MAX_HOOK_LAYERS));
        }
        return;
    }

    size_t idx = state.count;
    // Publish orig BEFORE patching vtable so no thread can ever read nullptr
    state.origs[idx].store(reinterpret_cast<uintptr_t>(cur), std::memory_order_release);
    if (PatchVTableSlot(vtbl, vtblIdx, stubs[idx])) {
        state.count = idx + 1;
        LogFmt("HOOK %s [layer %u] -> o%s=%s",
               name, static_cast<unsigned>(idx), name, FormatOwnerOffset(cur).c_str());
    }
}

static void CheckAndRefreshHooks(IDirect3DDevice9* dev) {
    void* vtblPtr = nullptr;
    if (!SafeReadPtr(reinterpret_cast<uintptr_t>(dev), &vtblPtr) || !vtblPtr) return;
    void** vtbl = reinterpret_cast<void**>(vtblPtr);

    EnsureVTableHook(vtbl, VTBL_RESET,           "Reset",         g_resetState,       k_resetStubs);
    EnsureVTableHook(vtbl, VTBL_UPDATESURFACE,   "UpdateSurface", g_updateSurfState,  k_updateSurfStubs);
    EnsureVTableHook(vtbl, VTBL_UPDATETEXTURE,   "UpdateTex",     g_updateTexState,   k_updateTexStubs);
    EnsureVTableHook(vtbl, VTBL_GETRTDATA,       "GetRTData",     g_getRTDataState,   k_getRTDataStubs);
    EnsureVTableHook(vtbl, VTBL_STRETCHRECT,     "StretchRect",   g_stretchRectState, k_stretchRectStubs);
    EnsureVTableHook(vtbl, VTBL_SETRT,           "SetRT",         g_setRTState,       k_setRTStubs);
    EnsureVTableHook(vtbl, VTBL_SETTEXTURE,      "SetTex",        g_setTexState,      k_setTexStubs);
    EnsureVTableHook(vtbl, VTBL_DRAWPRIMITIVE,   "DP",            g_dpState,          k_dpStubs);
    EnsureVTableHook(vtbl, VTBL_DRAWINDEXED,     "DIP",           g_dipState,         k_dipStubs);
    EnsureVTableHook(vtbl, VTBL_DRAWPRIMITIVEUP, "DPUP",          g_dpupState,        k_dpupStubs);
    EnsureVTableHook(vtbl, VTBL_DRAWINDEXEDUP,   "DIPUP",         g_dipupState,       k_dipupStubs);
}

static DWORD WINAPI WatcherThread(LPVOID) {
    g_baseDir = GetDirOfModule(g_selfMod);
    g_iniPath = g_baseDir + "00_mattext_bypass.ini";
    g_logPath = g_baseDir + "00_mattext_bypass.log";
    LoadConfig();

    g_logFile = std::fopen(g_logPath.c_str(), "a");
    if (!g_logFile) {
        // game folder not writable -> fall back to %TEMP%
        char tmp[MAX_PATH] = {};
        if (GetTempPathA(MAX_PATH, tmp)) {
            g_logPath = std::string(tmp) + "00_mattext_bypass.log";
            g_logFile = std::fopen(g_logPath.c_str(), "a");
        }
    }
    LogFmt("INIT v12 Enabled=%d Mode=%d OffscreenPatch=%d PS3IgnoreVertexColor=%d "
           "EnableDumps=%d UseStackTrace=%d LogUntrackedRT=%d LogNonRtOddAspect=%d",
           g_cfg.enabled, g_cfg.mode, g_cfg.offscreenPatch, g_cfg.ps3IgnoreVertexColor,
           g_cfg.enableDumps, g_cfg.useStackTrace, g_cfg.logUntrackedRT, g_cfg.logNonRtOddAspect);

    // F9: (re)create the log file, write stats now, beep to prove the ASI is loaded
    bool f9Was = false;
    auto PollF9 = [&]() -> bool {
        bool down = (GetAsyncKeyState(VK_F9) & 0x8000) != 0;
        bool pressed = down && !f9Was;
        f9Was = down;
        if (!pressed) return false;

        EnterCriticalSection(&g_logCs);
        if (g_logFile) std::fclose(g_logFile);
        g_logFile = std::fopen(g_logPath.c_str(), "a");
        bool ok = (g_logFile != nullptr);
        LeaveCriticalSection(&g_logCs);

        LogFmt("F9 log=%s device=0x%08X", g_logPath.c_str(),
               static_cast<unsigned>(reinterpret_cast<uintptr_t>(SafeGetGameDevice())));
        DumpGameHooks();
        Beep(ok ? 1200 : 300, ok ? 150 : 600);   // high = written, low = cannot write
        return true;
    };

    IDirect3DDevice9* dev = nullptr;
    while ((dev = SafeGetGameDevice()) == nullptr) {
        PollF9();
        Sleep(50);
    }

    UpdateBackbufferInfo(dev);
    LogFmt("DEVICE=0x%08X bb=%ux%u(f=%u)",
           static_cast<unsigned>(reinterpret_cast<uintptr_t>(dev)),
           g_bbW, g_bbH, static_cast<unsigned>(g_bbFmt));

    DWORD lastBeat = GetTickCount();
    for (;;) {
        IDirect3DDevice9* cur = SafeGetGameDevice();
        if (cur) {
            CheckAndRefreshHooks(cur);
        }

        bool forced = PollF9();
        DWORD now = GetTickCount();
        if (forced || now - lastBeat >= 5000) {
            lastBeat = now;
            LogFmt("STATS trackedRTs=%u offscreenDraws=%u realHits=%u copyHits=%u "
                   "setTexHits=%u mismatches=%u staleEvicted=%u readbacks=%u copies=%u "
                   "untrackedLogs=%d nonRtLogs=%d dumps=%u "
                   "calls(SetTex=%u,DP=%u,DIP=%u,DPUP=%u,DIPUP=%u)",
                   g_trackedCount.load(std::memory_order_relaxed),
                   g_offscreenDraws.load(std::memory_order_relaxed),
                   g_realWorldHits.load(std::memory_order_relaxed),
                   g_copyWorldHits.load(std::memory_order_relaxed),
                   g_setTexHits.load(std::memory_order_relaxed),
                   g_shadowMismatches.load(std::memory_order_relaxed),
                   g_staleEvicted.load(std::memory_order_relaxed),
                   g_readbacks.load(std::memory_order_relaxed),
                   g_copiesTracked.load(std::memory_order_relaxed),
                   g_untrackedLogs.load(std::memory_order_relaxed),
                   g_nonRtLogs.load(std::memory_order_relaxed),
                   g_dumpIdx.load(std::memory_order_relaxed),
                   g_totalSetTex.load(std::memory_order_relaxed),
                   g_totalDP.load(std::memory_order_relaxed),
                   g_totalDIP.load(std::memory_order_relaxed),
                   g_totalDPUP.load(std::memory_order_relaxed),
                   g_totalDIPUP.load(std::memory_order_relaxed));
            LogFmt("STATS_TAG live=%u dead=%u binds=%u draws=%u ptrMismatch=%u paintTest=%d",
                   g_liveTags.load(), g_tagDead.load(), g_tagBinds.load(),
                   g_tagDraws.load(), g_tagOnly.load(), g_cfg.paintTest);
            ProbeReport();
        }
        ProbeInstall();
        Sleep(50);
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_selfMod = hModule;
        DisableThreadLibraryCalls(hModule);
        InitializeCriticalSection(&g_logCs);
        InitializeCriticalSection(&g_stateCs);
        g_tlsInReset  = TlsAlloc();
        g_tlsInSetRT  = TlsAlloc();
        g_tlsInSetTex = TlsAlloc();
        g_tlsInDraw   = TlsAlloc();
        g_tlsInCopy   = TlsAlloc();
        HANDLE hThread = CreateThread(nullptr, 0, WatcherThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    } else if (reason == DLL_PROCESS_DETACH) {
        EnterCriticalSection(&g_logCs);
        if (g_logFile) {
            std::fclose(g_logFile);
            g_logFile = nullptr;
        }
        LeaveCriticalSection(&g_logCs);
    }
    return TRUE;
}
