// 00_mattext_bypass.cpp
// ASI plugin (Win32 / x86) yang BENAR-BENAR mem-bypass propershaders.asi
// dengan memanggil pointer fungsi asli d3d9.dll secara langsung untuk render
// MaterialText (baik saat baking ke RenderTarget offscreen maupun saat draw
// tekstur RenderTarget di dunia 3D), tanpa mematikan propershaders.asi di objek lain.
//
// PENTING: Beri nama file hasil compile "00_mattext_bypass.asi" agar di-load
// SEBELUM propershaders.asi oleh ASI loader (urutan alfabetis), sehingga pointer
// asli d3d9.dll bisa ditangkap sebelum vtable IDirect3DDevice9 di-hook.
//
// Kompilasi (MinGW-w64 x86 / GitHub Actions - command sama seperti sebelumnya):
//   i686-w64-mingw32-g++ -std=c++11 -shared -O2 -static -o 00_mattext_bypass.asi 00_mattext_bypass.cpp -ldxguid -Wl,--kill-at

#define _WIN32_WINNT 0x0501
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <d3d9.h>
#include <cstdarg>
#include <cstdio>
#include <cstring>

// ---- VTable indices resmi Direct3D 9 ----
static const int VTBL_ID3D9_CREATEDEVICE = 16;

static const int VTBL_DEV_RESET          = 16;
static const int VTBL_DEV_SETRT          = 37;
static const int VTBL_DEV_SETRS          = 57;
static const int VTBL_DEV_SETTEXTURE     = 65;
static const int VTBL_DEV_SETTSS         = 67;
static const int VTBL_DEV_SETSAMPLER     = 69;
static const int VTBL_DEV_DP             = 81;
static const int VTBL_DEV_DIP            = 82;
static const int VTBL_DEV_DPUP           = 83;
static const int VTBL_DEV_DIPUP          = 84;
static const int VTBL_DEV_SETVDECL       = 87;
static const int VTBL_DEV_SETFVF         = 89;
static const int VTBL_DEV_SETVS          = 92;
static const int VTBL_DEV_SETPS          = 107;

typedef IDirect3D9*(WINAPI* Direct3DCreate9_t)(UINT SDKVersion);

typedef HRESULT(STDMETHODCALLTYPE* CreateDevice_t)(
    IDirect3D9* self, UINT Adapter, D3DDEVTYPE DeviceType, HWND hFocusWindow,
    DWORD BehaviorFlags, D3DPRESENT_PARAMETERS* pPresentationParameters,
    IDirect3DDevice9** ppReturnedDeviceInterface);

typedef HRESULT(STDMETHODCALLTYPE* Reset_t)(
    IDirect3DDevice9* self, D3DPRESENT_PARAMETERS* pPresentationParameters);

typedef HRESULT(STDMETHODCALLTYPE* SetRenderTarget_t)(
    IDirect3DDevice9* self, DWORD RenderTargetIndex, IDirect3DSurface9* pRenderTarget);

typedef HRESULT(STDMETHODCALLTYPE* SetRenderState_t)(
    IDirect3DDevice9* self, D3DRENDERSTATETYPE State, DWORD Value);

typedef HRESULT(STDMETHODCALLTYPE* SetTextureStageState_t)(
    IDirect3DDevice9* self, DWORD Stage, D3DTEXTURESTAGESTATETYPE Type, DWORD Value);

typedef HRESULT(STDMETHODCALLTYPE* SetVertexShader_t)(
    IDirect3DDevice9* self, IDirect3DVertexShader9* pShader);

typedef HRESULT(STDMETHODCALLTYPE* SetPixelShader_t)(
    IDirect3DDevice9* self, IDirect3DPixelShader9* pShader);

typedef HRESULT(STDMETHODCALLTYPE* DrawPrimitive_t)(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE PrimitiveType, UINT StartVertex, UINT PrimitiveCount);

typedef HRESULT(STDMETHODCALLTYPE* DrawIndexedPrimitive_t)(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE Type, INT BaseVertexIndex,
    UINT MinVertexIndex, UINT NumVertices, UINT startIndex, UINT primCount);

typedef HRESULT(STDMETHODCALLTYPE* DrawPrimitiveUP_t)(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE PrimitiveType, UINT PrimitiveCount,
    const void* pVertexStreamZeroData, UINT VertexStreamZeroStride);

typedef HRESULT(STDMETHODCALLTYPE* DrawIndexedPrimitiveUP_t)(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE PrimitiveType, UINT MinVertexIndex,
    UINT NumVertices, UINT PrimitiveCount, const void* pIndexData,
    D3DFORMAT IndexDataFormat, const void* pVertexStreamZeroData, UINT VertexStreamZeroStride);

struct Config {
    int enabled;
    DWORD devicePtrAddr;        // GTA SA 1.0 US: 0xC97C28
    DWORD hookDelayMs;          // Waktu tunggu agar propershaders selesai hook
    int rehookIfChanged;        // Pantau & pasang ulang hook bila tertimpa
    int bypassMode;             // 1=OffscreenRT+WorldRT, 2=+ManagedQuad, 3=GlobalTest
    int enableHotkeys;          // F9=toggle ON/OFF, F10=ganti mode 1/2/3
    int beepOnHotkey;           // Bunyi beep kecil saat pencet F9/F10

    int bypassOffscreenRT;      // Bypass semua draw teks ke RT color pow2 (<=1024)
    int bypassWorldRT;          // Bypass draw di backbuffer yang memakai tex RenderTarget
    int bypassManagedQuad;      // Untuk mode 2: tex MANAGED prim=2,v=4
    int disableVertexShaderMode;// 0=biarkan, 1=selalu matikan, 2=auto (matikan bila vs_3_0+)
    int fixWorldAlphaRef;       // Turunkan AlphaRef bila fn=GREATER dan ref > targetAlphaRef
    int targetAlphaRef;         // default 2
    int fixColorWrite;          // Paksa D3DRS_COLORWRITEENABLE = 0xF

    int enableLog;
    int maxLogEntries;
};

struct BypassSig {
    BYTE kind;    // 1=DIP, 2=DP, 3=DPUP, 4=DIPUP
    BYTE reason;  // 1=OFFSCREEN_RT, 2=WORLD_RT, 3=MANAGED_QUAD, 4=GLOBAL
    BYTE ps, vs, vsMajor;
    BYTE at, ab;
    UINT tw, th;
    int tf, tp;
    DWORD tu;
    UINT rtw, rth;
    int rtf;
    DWORD prim, verts;
};

struct VSCacheEntry {
    IDirect3DVertexShader9* vs;
    BYTE major;
};

static Config g_cfg = {};
static char g_moduleDir[MAX_PATH] = {0};
static char g_iniPath[MAX_PATH] = {0};
static char g_logPath[MAX_PATH] = {0};

static CRITICAL_SECTION g_logCs;
static bool g_logCsInit = false;

static HMODULE g_d3d9Mod = nullptr;
static const char* g_captureSource = "NONE";

// Pointer ASLI dari d3d9.dll (untuk bypass propershaders.asi)
static IDirect3DDevice9* g_realDevice = nullptr;
static Reset_t                  g_realReset  = nullptr;
static SetRenderTarget_t        g_realSetRT  = nullptr;
static SetRenderState_t         g_realSetRS  = nullptr;
static SetTextureStageState_t   g_realSetTSS = nullptr;
static SetVertexShader_t        g_realSetVS  = nullptr;
static SetPixelShader_t         g_realSetPS  = nullptr;
static DrawPrimitive_t          g_realDP     = nullptr;
static DrawIndexedPrimitive_t   g_realDIP    = nullptr;
static DrawPrimitiveUP_t        g_realDPUP   = nullptr;
static DrawIndexedPrimitiveUP_t g_realDIPUP  = nullptr;
static bool g_realCaptured = false;

// Chain asli (biasanya mengarah ke propershaders.asi)
static Direct3DCreate9_t        g_origDirect3DCreate9 = nullptr;
static CreateDevice_t           g_origCreateDevice    = nullptr;
static void**                   g_hookedID3D9Vtbl     = nullptr;
static BYTE*                    g_d3dCreateTrampoline = nullptr;
static BYTE                     g_d3dCreateOrigBytes[5] = {0};
static void*                    g_d3dCreatePatchAddr  = nullptr;

static void**                   g_hookedDevVtbl = nullptr;
static Reset_t                  g_origReset  = nullptr;
static SetRenderTarget_t        g_origSetRT  = nullptr;
static DrawPrimitive_t          g_origDP     = nullptr;
static DrawIndexedPrimitive_t   g_origDIP    = nullptr;
static DrawPrimitiveUP_t        g_origDPUP   = nullptr;
static DrawIndexedPrimitiveUP_t g_origDIPUP  = nullptr;

// Status backbuffer & RT tracking
static volatile UINT g_bbW = 0;
static volatile UINT g_bbH = 0;
static volatile D3DFORMAT g_bbFmt = D3DFMT_UNKNOWN;
static volatile LONG g_curRT0OffscreenColor = 0;
static volatile UINT g_curRTW = 0;
static volatile UINT g_curRTH = 0;
static volatile int  g_curRTFmt = -1;

static void* g_trackedRTTex[64];
static int   g_trackedRTWriteIdx = 0;
static CRITICAL_SECTION g_stateCs;
static bool g_stateCsInit = false;

static VSCacheEntry g_vsCache[64];
static int g_vsCacheWriteIdx = 0;

static volatile LONG g_inDrawHook = 0;
static volatile LONG g_logCount = 0;
static BypassSig g_seenSigs[64];
static int g_numSeenSigs = 0;

static void LogMsg(const char* fmt, ...) {
    if (!g_cfg.enableLog || !g_logPath[0]) return;
    if (g_logCsInit) EnterCriticalSection(&g_logCs);
    FILE* f = std::fopen(g_logPath, "a");
    if (f) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        std::fprintf(f, "[%02u:%02u:%02u.%03u] ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
        va_list ap;
        va_start(ap, fmt);
        std::vfprintf(f, fmt, ap);
        va_end(ap);
        std::fputc('\n', f);
        std::fclose(f);
    }
    if (g_logCsInit) LeaveCriticalSection(&g_logCs);
}

static bool IsReadablePtr(const void* ptr, SIZE_T size) {
    if (!ptr || size == 0) return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(ptr, &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return false;
    const DWORD good = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                       PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if (!(mbi.Protect & good)) return false;
    SIZE_T base = (SIZE_T)mbi.BaseAddress;
    SIZE_T end = base + mbi.RegionSize;
    SIZE_T addr = (SIZE_T)ptr;
    return (addr >= base) && (addr + size <= end) && (addr + size >= addr);
}

static bool IsInModule(const void* addr, HMODULE mod) {
    if (!addr || !mod) return false;
    HMODULE found = nullptr;
    if (GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCSTR)addr, &found)) {
        return found == mod;
    }
    return false;
}

static void DescribeAddress(const void* addr, char* out, size_t outSize) {
    if (!addr) {
        std::snprintf(out, outSize, "NULL");
        return;
    }
    HMODULE mod = nullptr;
    if (GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCSTR)addr, &mod) && mod) {
        char modPath[MAX_PATH] = {0};
        if (GetModuleFileNameA(mod, modPath, MAX_PATH)) {
            const char* name = std::strrchr(modPath, '\\');
            name = name ? (name + 1) : modPath;
            DWORD offset = (DWORD)((BYTE*)addr - (BYTE*)mod);
            std::snprintf(out, outSize, "%s+0x%lX", name, (unsigned long)offset);
            return;
        }
    }
    std::snprintf(out, outSize, "0x%p", addr);
}

static inline REFIID TextureIID() {
#ifdef _MSC_VER
    return __uuidof(IDirect3DTexture9);
#else
    return IID_IDirect3DTexture9;
#endif
}

static bool IsPowerOfTwo(UINT v) {
    return v != 0 && (v & (v - 1)) == 0;
}

static bool IsColorTexFmt(D3DFORMAT fmt) {
    return fmt == D3DFMT_A8R8G8B8 || fmt == D3DFMT_X8R8G8B8 ||
           fmt == D3DFMT_A8 || fmt == D3DFMT_A8L8 || fmt == D3DFMT_L8;
}

static bool IsOffscreenTextRTDesc(const D3DSURFACE_DESC& d) {
    if (d.Format != D3DFMT_A8R8G8B8 && d.Format != D3DFMT_X8R8G8B8 && d.Format != D3DFMT_A4R4G4B4) return false;
    if (g_bbW > 0 && g_bbH > 0 && d.Width == g_bbW && d.Height == g_bbH) return false;
    if (d.Width < 32 || d.Width > 1024 || d.Height < 16 || d.Height > 1024) return false;
    return IsPowerOfTwo(d.Width) && IsPowerOfTwo(d.Height);
}

static bool IsWorldRTTexDesc(const D3DSURFACE_DESC& d) {
    if (d.Format != D3DFMT_A8R8G8B8 && d.Format != D3DFMT_X8R8G8B8 && d.Format != D3DFMT_A4R4G4B4) return false;
    if (g_bbW > 0 && g_bbH > 0 && d.Width == g_bbW && d.Height == g_bbH) return false;
    if (d.Width < 32 || d.Width > 1024 || d.Height < 16 || d.Height > 1024) return false;
    return IsPowerOfTwo(d.Width) && IsPowerOfTwo(d.Height);
}

static void TrackRTTex(void* texPtr) {
    if (!texPtr) return;
    if (g_stateCsInit) EnterCriticalSection(&g_stateCs);
    bool exists = false;
    for (int i = 0; i < 64; ++i) {
        if (g_trackedRTTex[i] == texPtr) {
            exists = true;
            break;
        }
    }
    if (!exists) {
        g_trackedRTTex[g_trackedRTWriteIdx] = texPtr;
        g_trackedRTWriteIdx = (g_trackedRTWriteIdx + 1) & 63;
    }
    if (g_stateCsInit) LeaveCriticalSection(&g_stateCs);
}

static bool IsTrackedRTTex(const void* texPtr) {
    if (!texPtr) return false;
    bool found = false;
    if (g_stateCsInit) EnterCriticalSection(&g_stateCs);
    for (int i = 0; i < 64; ++i) {
        if (g_trackedRTTex[i] == texPtr) {
            found = true;
            break;
        }
    }
    if (g_stateCsInit) LeaveCriticalSection(&g_stateCs);
    return found;
}

static void ClearDynamicCaches() {
    if (g_stateCsInit) EnterCriticalSection(&g_stateCs);
    std::memset(g_trackedRTTex, 0, sizeof(g_trackedRTTex));
    g_trackedRTWriteIdx = 0;
    std::memset(g_vsCache, 0, sizeof(g_vsCache));
    g_vsCacheWriteIdx = 0;
    if (g_stateCsInit) LeaveCriticalSection(&g_stateCs);
}

static BYTE GetVSMajorVersion(IDirect3DVertexShader9* vs) {
    if (!vs) return 0;
    if (g_stateCsInit) EnterCriticalSection(&g_stateCs);
    for (int i = 0; i < 64; ++i) {
        if (g_vsCache[i].vs == vs) {
            BYTE m = g_vsCache[i].major;
            if (g_stateCsInit) LeaveCriticalSection(&g_stateCs);
            return m;
        }
    }
    if (g_stateCsInit) LeaveCriticalSection(&g_stateCs);

    BYTE major = 0;
    UINT sz = 0;
    if (SUCCEEDED(vs->GetFunction(nullptr, &sz)) && sz >= 4 && sz <= 65536) {
        BYTE* buf = (BYTE*)HeapAlloc(GetProcessHeap(), 0, sz);
        if (buf) {
            if (SUCCEEDED(vs->GetFunction(buf, &sz)) && sz >= 4) {
                DWORD ver = *(const DWORD*)buf;
                major = (BYTE)((ver >> 8) & 0xFF);
            }
            HeapFree(GetProcessHeap(), 0, buf);
        }
    }

    if (g_stateCsInit) EnterCriticalSection(&g_stateCs);
    g_vsCache[g_vsCacheWriteIdx].vs = vs;
    g_vsCache[g_vsCacheWriteIdx].major = major;
    g_vsCacheWriteIdx = (g_vsCacheWriteIdx + 1) & 63;
    if (g_stateCsInit) LeaveCriticalSection(&g_stateCs);
    return major;
}

static bool RecordUniqueSig(const BypassSig& sig) {
    bool isNew = false;
    if (g_stateCsInit) EnterCriticalSection(&g_stateCs);
    bool dup = false;
    for (int i = 0; i < g_numSeenSigs; ++i) {
        if (std::memcmp(&g_seenSigs[i], &sig, sizeof(BypassSig)) == 0) {
            dup = true;
            break;
        }
    }
    if (!dup && g_numSeenSigs < 64 && g_numSeenSigs < g_cfg.maxLogEntries) {
        g_seenSigs[g_numSeenSigs++] = sig;
        isNew = true;
    }
    if (g_stateCsInit) LeaveCriticalSection(&g_stateCs);
    return isNew;
}

static int IniInt(const char* section, const char* key, int defVal) {
    return GetPrivateProfileIntA(section, key, defVal, g_iniPath);
}

static DWORD IniHexOrDec(const char* section, const char* key, DWORD defVal) {
    char buf[64] = {0};
    char defStr[32] = {0};
    std::snprintf(defStr, sizeof(defStr), "0x%lX", (unsigned long)defVal);
    GetPrivateProfileStringA(section, key, defStr, buf, sizeof(buf), g_iniPath);
    unsigned long val = defVal;
    if (buf[0] == '0' && (buf[1] == 'x' || buf[1] == 'X')) {
        std::sscanf(buf + 2, "%lx", &val);
    } else {
        std::sscanf(buf, "%lu", &val);
    }
    return (DWORD)val;
}

static void LoadConfig() {
    g_cfg.enabled                 = IniInt("General", "Enabled", 1);
    g_cfg.devicePtrAddr           = IniHexOrDec("General", "DevicePtrAddr", 0xC97C28);
    g_cfg.hookDelayMs             = (DWORD)IniInt("General", "HookDelayMs", 2500);
    g_cfg.rehookIfChanged         = IniInt("General", "RehookIfChanged", 1);
    g_cfg.bypassMode              = IniInt("General", "BypassMode", 1);
    g_cfg.enableHotkeys           = IniInt("General", "EnableHotkeys", 1);
    g_cfg.beepOnHotkey            = IniInt("General", "BeepOnHotkey", 1);

    g_cfg.bypassOffscreenRT       = IniInt("Bypass", "BypassOffscreenRT", 1);
    g_cfg.bypassWorldRT           = IniInt("Bypass", "BypassWorldRT", 1);
    g_cfg.bypassManagedQuad       = IniInt("Bypass", "BypassManagedQuad", 1);
    g_cfg.disableVertexShaderMode = IniInt("Bypass", "DisableVertexShaderMode", 2);
    g_cfg.fixWorldAlphaRef        = IniInt("Bypass", "FixWorldAlphaRef", 1);
    g_cfg.targetAlphaRef          = IniInt("Bypass", "TargetAlphaRef", 2);
    g_cfg.fixColorWrite           = IniInt("Bypass", "FixColorWrite", 1);

    g_cfg.enableLog               = IniInt("Log", "EnableLog", 1);
    g_cfg.maxLogEntries           = IniInt("Log", "MaxLogEntries", 40);

    if (g_cfg.bypassMode < 1 || g_cfg.bypassMode > 3) g_cfg.bypassMode = 1;
}

// ---- Wrapper aman: panggil langsung d3d9.dll asli (bypass propershaders.asi) ----
static inline IDirect3DDevice9* TargetDev(IDirect3DDevice9* self) {
    return g_realDevice ? g_realDevice : self;
}

static inline void RealSetPS(IDirect3DDevice9* dev, IDirect3DPixelShader9* ps) {
    if (g_realSetPS && dev == g_realDevice) g_realSetPS(dev, ps);
    else dev->SetPixelShader(ps);
}

static inline void RealSetVS(IDirect3DDevice9* dev, IDirect3DVertexShader9* vs) {
    if (g_realSetVS && dev == g_realDevice) g_realSetVS(dev, vs);
    else dev->SetVertexShader(vs);
}

static inline void RealSetRS(IDirect3DDevice9* dev, D3DRENDERSTATETYPE s, DWORD v) {
    if (g_realSetRS && dev == g_realDevice) g_realSetRS(dev, s, v);
    else dev->SetRenderState(s, v);
}

static inline void RealSetTSS(IDirect3DDevice9* dev, DWORD stg, D3DTEXTURESTAGESTATETYPE t, DWORD v) {
    if (g_realSetTSS && dev == g_realDevice) g_realSetTSS(dev, stg, t, v);
    else dev->SetTextureStageState(stg, t, v);
}

static bool CaptureRealDeviceVTable(IDirect3DDevice9* dev, const char* sourceTag) {
    if (!dev || !IsReadablePtr(dev, sizeof(void*))) return false;
    void** vtbl = *(void***)dev;
    if (!IsReadablePtr(vtbl, (VTBL_DEV_SETPS + 1) * sizeof(void*))) return false;

    if (!g_d3d9Mod) g_d3d9Mod = GetModuleHandleA("d3d9.dll");
    if (!g_d3d9Mod) return false;

    void* pDIP = vtbl[VTBL_DEV_DIP];
    if (!IsInModule(pDIP, g_d3d9Mod)) {
        return false;
    }

    g_realDevice = dev;
    g_realReset  = (Reset_t)vtbl[VTBL_DEV_RESET];
    g_realSetRT  = (SetRenderTarget_t)vtbl[VTBL_DEV_SETRT];
    g_realSetRS  = (SetRenderState_t)vtbl[VTBL_DEV_SETRS];
    g_realSetTSS = (SetTextureStageState_t)vtbl[VTBL_DEV_SETTSS];
    g_realSetVS  = (SetVertexShader_t)vtbl[VTBL_DEV_SETVS];
    g_realSetPS  = (SetPixelShader_t)vtbl[VTBL_DEV_SETPS];
    g_realDP     = (DrawPrimitive_t)vtbl[VTBL_DEV_DP];
    g_realDIP    = (DrawIndexedPrimitive_t)vtbl[VTBL_DEV_DIP];
    g_realDPUP   = (DrawPrimitiveUP_t)vtbl[VTBL_DEV_DPUP];
    g_realDIPUP  = (DrawIndexedPrimitiveUP_t)vtbl[VTBL_DEV_DIPUP];

    // Validasi setiap setter masih milik d3d9.dll
    if (!IsInModule((void*)g_realSetRS, g_d3d9Mod))  g_realSetRS = nullptr;
    if (!IsInModule((void*)g_realSetTSS, g_d3d9Mod)) g_realSetTSS = nullptr;
    if (!IsInModule((void*)g_realSetVS, g_d3d9Mod))  g_realSetVS = nullptr;
    if (!IsInModule((void*)g_realSetPS, g_d3d9Mod))  g_realSetPS = nullptr;
    if (!IsInModule((void*)g_realDP, g_d3d9Mod))     g_realDP = nullptr;
    if (!IsInModule((void*)g_realDPUP, g_d3d9Mod))   g_realDPUP = nullptr;
    if (!IsInModule((void*)g_realDIPUP, g_d3d9Mod))  g_realDIPUP = nullptr;

    g_captureSource = sourceTag;
    g_realCaptured = true;
    return true;
}

static void CaptureFromDummyDevice() {
    if (g_realCaptured) return;
    if (!g_d3d9Mod) g_d3d9Mod = GetModuleHandleA("d3d9.dll");
    if (!g_d3d9Mod) return;

    Direct3DCreate9_t fnCreate = g_origDirect3DCreate9;
    if (!fnCreate) fnCreate = (Direct3DCreate9_t)GetProcAddress(g_d3d9Mod, "Direct3DCreate9");
    if (!fnCreate) return;

    HWND hwnd = CreateWindowExA(0, "STATIC", "d3d9probe", WS_POPUP, 0, 0, 1, 1,
                                nullptr, nullptr, GetModuleHandleA(nullptr), nullptr);
    if (!hwnd) return;

    IDirect3D9* d3d = fnCreate(D3D_SDK_VERSION);
    if (d3d) {
        D3DPRESENT_PARAMETERS pp;
        std::memset(&pp, 0, sizeof(pp));
        pp.Windowed = TRUE;
        pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
        pp.hDeviceWindow = hwnd;
        pp.BackBufferWidth = 1;
        pp.BackBufferHeight = 1;
        pp.BackBufferFormat = D3DFMT_UNKNOWN;

        IDirect3DDevice9* dummy = nullptr;
        HRESULT hr = d3d->CreateDevice(
            D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, hwnd,
            D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_FPU_PRESERVE,
            &pp, &dummy);
        if (FAILED(hr) || !dummy) {
            hr = d3d->CreateDevice(
                D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, hwnd,
                D3DCREATE_SOFTWARE_VERTEXPROCESSING | D3DCREATE_DISABLE_DRIVER_MANAGEMENT | D3DCREATE_FPU_PRESERVE,
                &pp, &dummy);
        }
        if (SUCCEEDED(hr) && dummy) {
            void** vtbl = *(void***)dummy;
            if (IsReadablePtr(vtbl, (VTBL_DEV_SETPS + 1) * sizeof(void*)) &&
                IsInModule(vtbl[VTBL_DEV_DIP], g_d3d9Mod)) {
                g_realReset  = IsInModule(vtbl[VTBL_DEV_RESET], g_d3d9Mod) ? (Reset_t)vtbl[VTBL_DEV_RESET] : nullptr;
                g_realSetRT  = IsInModule(vtbl[VTBL_DEV_SETRT], g_d3d9Mod) ? (SetRenderTarget_t)vtbl[VTBL_DEV_SETRT] : nullptr;
                g_realSetRS  = IsInModule(vtbl[VTBL_DEV_SETRS], g_d3d9Mod) ? (SetRenderState_t)vtbl[VTBL_DEV_SETRS] : nullptr;
                g_realSetTSS = IsInModule(vtbl[VTBL_DEV_SETTSS], g_d3d9Mod) ? (SetTextureStageState_t)vtbl[VTBL_DEV_SETTSS] : nullptr;
                g_realSetVS  = IsInModule(vtbl[VTBL_DEV_SETVS], g_d3d9Mod) ? (SetVertexShader_t)vtbl[VTBL_DEV_SETVS] : nullptr;
                g_realSetPS  = IsInModule(vtbl[VTBL_DEV_SETPS], g_d3d9Mod) ? (SetPixelShader_t)vtbl[VTBL_DEV_SETPS] : nullptr;
                g_realDP     = IsInModule(vtbl[VTBL_DEV_DP], g_d3d9Mod) ? (DrawPrimitive_t)vtbl[VTBL_DEV_DP] : nullptr;
                g_realDIP    = (DrawIndexedPrimitive_t)vtbl[VTBL_DEV_DIP];
                g_realDPUP   = IsInModule(vtbl[VTBL_DEV_DPUP], g_d3d9Mod) ? (DrawPrimitiveUP_t)vtbl[VTBL_DEV_DPUP] : nullptr;
                g_realDIPUP  = IsInModule(vtbl[VTBL_DEV_DIPUP], g_d3d9Mod) ? (DrawIndexedPrimitiveUP_t)vtbl[VTBL_DEV_DIPUP] : nullptr;
                g_captureSource = "DUMMY_DEVICE";
                g_realCaptured = true;
            }
            dummy->Release();
        }
        d3d->Release();
    }
    DestroyWindow(hwnd);
}

static void RefreshBackBufferInfo(IDirect3DDevice9* dev) {
    if (!dev) return;
    IDirect3DSurface9* bb = nullptr;
    if (SUCCEEDED(dev->GetBackBuffer(0, 0, D3DBACKBUFFER_TYPE_MONO, &bb)) && bb) {
        D3DSURFACE_DESC bd;
        std::memset(&bd, 0, sizeof(bd));
        if (SUCCEEDED(bb->GetDesc(&bd))) {
            g_bbW = bd.Width;
            g_bbH = bd.Height;
            g_bbFmt = bd.Format;
        }
        bb->Release();
    }
}

// ---- Klasifikasi apakah draw call ini harus mem-bypass propershaders.asi ----
// Return: 0=tidak bypass, 1=OFFSCREEN_RT, 2=WORLD_RT, 3=MANAGED_QUAD, 4=GLOBAL
static BYTE ClassifyDraw(
    IDirect3DDevice9* dev,
    D3DPRIMITIVETYPE primType,
    UINT primCount,
    UINT numVertices,
    D3DSURFACE_DESC* outTD,
    bool* outHasTex
) {
    *outHasTex = false;
    std::memset(outTD, 0, sizeof(*outTD));

    if (!g_cfg.enabled) return 0;

    int mode = g_cfg.bypassMode;
    if (mode == 3) return 4; // Global bypass test (F10)

    if (primType != D3DPT_TRIANGLELIST && primType != D3DPT_TRIANGLESTRIP) return 0;

    bool offscreenRT = (g_curRT0OffscreenColor != 0);

    // Ambil texture stage 0
    IDirect3DBaseTexture9* baseTex = nullptr;
    if (FAILED(dev->GetTexture(0, &baseTex)) || !baseTex) return 0;
    if (baseTex->GetType() != D3DRTYPE_TEXTURE) {
        baseTex->Release();
        return 0;
    }

    IDirect3DTexture9* tex = nullptr;
    HRESULT hrQi = baseTex->QueryInterface(TextureIID(), (void**)&tex);
    baseTex->Release();
    if (FAILED(hrQi) || !tex) return 0;

    HRESULT hrDesc = tex->GetLevelDesc(0, outTD);
    void* texPtr = (void*)tex;
    tex->Release();
    if (FAILED(hrDesc)) return 0;
    *outHasTex = true;

    // 1. Offscreen MaterialText baking pass (ID3DXFont / ID3DXSprite ke RT pow2)
    if (offscreenRT && g_cfg.bypassOffscreenRT) {
        if (IsColorTexFmt(outTD->Format)) {
            return 1;
        }
    }

    // 2. World pass yang memakai tekstur RenderTarget (SA-MP / open.mp MaterialText)
    if (!offscreenRT && g_cfg.bypassWorldRT) {
        bool isRT = ((outTD->Usage & D3DUSAGE_RENDERTARGET) != 0) || IsTrackedRTTex(texPtr);
        if (isRT && IsWorldRTTexDesc(*outTD)) {
            return 2;
        }
    }

    // 3. Mode 2: tambahkan quad MANAGED kecil/sedang (termasuk pola 128x16 di log sebelumnya)
    if (mode == 2 && !offscreenRT && g_cfg.bypassManagedQuad) {
        if (outTD->Pool == D3DPOOL_MANAGED && outTD->Usage == 0 &&
            (outTD->Format == D3DFMT_A8R8G8B8 || outTD->Format == D3DFMT_X8R8G8B8) &&
            primCount == 2 && numVertices == 4 &&
            outTD->Width >= 16 && outTD->Width <= 1024 &&
            outTD->Height >= 8 && outTD->Height <= 512) {
            return 3;
        }
    }

    return 0;
}

// ---- Eksekusi bypass langsung ke d3d9.dll + state bersih + restore utuh ----
struct SavedState {
    IDirect3DPixelShader9* ps;
    IDirect3DVertexShader9* vs;
    BYTE vsMajor;
    bool disableVS;
    bool fixAT, fixAB, fixCull, fixLit, fixCW, fixZ, fixFog;

    DWORD cop0, ca1_0, ca2_0, aop0, aa1_0, aa2_0;
    DWORD cop1, aop1;
    DWORD at, aref, afunc;
    DWORD ab, sb, db;
    DWORD cull, lit, cw, z, fog;
};

static void ApplyBypassState(IDirect3DDevice9* dev, BYTE reason, SavedState* st) {
    std::memset(st, 0, sizeof(*st));
    dev->GetPixelShader(&st->ps);
    dev->GetVertexShader(&st->vs);
    st->vsMajor = st->vs ? GetVSMajorVersion(st->vs) : 0;

    dev->GetTextureStageState(0, D3DTSS_COLOROP, &st->cop0);
    dev->GetTextureStageState(0, D3DTSS_COLORARG1, &st->ca1_0);
    dev->GetTextureStageState(0, D3DTSS_COLORARG2, &st->ca2_0);
    dev->GetTextureStageState(0, D3DTSS_ALPHAOP, &st->aop0);
    dev->GetTextureStageState(0, D3DTSS_ALPHAARG1, &st->aa1_0);
    dev->GetTextureStageState(0, D3DTSS_ALPHAARG2, &st->aa2_0);
    dev->GetTextureStageState(1, D3DTSS_COLOROP, &st->cop1);
    dev->GetTextureStageState(1, D3DTSS_ALPHAOP, &st->aop1);

    dev->GetRenderState(D3DRS_ALPHATESTENABLE, &st->at);
    dev->GetRenderState(D3DRS_ALPHAREF, &st->aref);
    dev->GetRenderState(D3DRS_ALPHAFUNC, &st->afunc);
    dev->GetRenderState(D3DRS_ALPHABLENDENABLE, &st->ab);
    dev->GetRenderState(D3DRS_SRCBLEND, &st->sb);
    dev->GetRenderState(D3DRS_DESTBLEND, &st->db);
    dev->GetRenderState(D3DRS_CULLMODE, &st->cull);
    dev->GetRenderState(D3DRS_LIGHTING, &st->lit);
    dev->GetRenderState(D3DRS_COLORWRITEENABLE, &st->cw);
    dev->GetRenderState(D3DRS_ZENABLE, &st->z);
    dev->GetRenderState(D3DRS_FOGENABLE, &st->fog);

    // Matikan Pixel Shader langsung via d3d9.dll
    if (st->ps) RealSetPS(dev, nullptr);

    // Penanganan Vertex Shader
    if (st->vs) {
        if (g_cfg.disableVertexShaderMode == 1 ||
            (g_cfg.disableVertexShaderMode == 2 && st->vsMajor >= 3)) {
            st->disableVS = true;
            RealSetVS(dev, nullptr);
        }
    }

    // Pipeline fixed-function bersih
    RealSetTSS(dev, 0, D3DTSS_COLOROP, D3DTOP_MODULATE);
    RealSetTSS(dev, 0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
    RealSetTSS(dev, 0, D3DTSS_COLORARG2, D3DTA_DIFFUSE);
    RealSetTSS(dev, 0, D3DTSS_ALPHAOP, D3DTOP_MODULATE);
    RealSetTSS(dev, 0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
    RealSetTSS(dev, 0, D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
    RealSetTSS(dev, 1, D3DTSS_COLOROP, D3DTOP_DISABLE);
    RealSetTSS(dev, 1, D3DTSS_ALPHAOP, D3DTOP_DISABLE);

    if (reason == 1) {
        // Offscreen MaterialText baking (ID3DXSprite / font glyph):
        // tanpa AlphaTest, AlphaBlend normal, tanpa culling/depth/lighting
        st->fixAT = true;
        st->fixAB = true;
        st->fixCull = true;
        st->fixLit = true;
        st->fixCW = (g_cfg.fixColorWrite != 0);
        st->fixZ = true;
        st->fixFog = true;
        RealSetRS(dev, D3DRS_ALPHATESTENABLE, FALSE);
        RealSetRS(dev, D3DRS_ALPHABLENDENABLE, TRUE);
        RealSetRS(dev, D3DRS_SRCBLEND, D3DBLEND_SRCALPHA);
        RealSetRS(dev, D3DRS_DESTBLEND, D3DBLEND_INVSRCALPHA);
        RealSetRS(dev, D3DRS_CULLMODE, D3DCULL_NONE);
        RealSetRS(dev, D3DRS_LIGHTING, FALSE);
        RealSetRS(dev, D3DRS_ZENABLE, FALSE);
        RealSetRS(dev, D3DRS_FOGENABLE, FALSE);
        if (st->fixCW) RealSetRS(dev, D3DRS_COLORWRITEENABLE, 0xF);
    } else if (reason == 2 || reason == 3) {
        // World pass MaterialText RT (atau Mode 2 managed quad)
        st->fixAB = true;
        st->fixCW = (g_cfg.fixColorWrite != 0);
        RealSetRS(dev, D3DRS_ALPHABLENDENABLE, TRUE);
        RealSetRS(dev, D3DRS_SRCBLEND, D3DBLEND_SRCALPHA);
        RealSetRS(dev, D3DRS_DESTBLEND, D3DBLEND_INVSRCALPHA);
        if (g_cfg.fixWorldAlphaRef && st->at && st->afunc == D3DCMP_GREATER &&
            (int)st->aref > g_cfg.targetAlphaRef) {
            st->fixAT = true;
            RealSetRS(dev, D3DRS_ALPHAREF, (DWORD)g_cfg.targetAlphaRef);
        }
        if (st->fixCW) RealSetRS(dev, D3DRS_COLORWRITEENABLE, 0xF);
    }
    // reason == 4 (Global Mode 3): cukup bypass PS/VS(3.0+)/TSS0/TSS1
}

static void RestoreBypassState(IDirect3DDevice9* dev, SavedState* st) {
    if (st->ps) RealSetPS(dev, st->ps);
    if (st->disableVS && st->vs) RealSetVS(dev, st->vs);

    RealSetTSS(dev, 0, D3DTSS_COLOROP, st->cop0);
    RealSetTSS(dev, 0, D3DTSS_COLORARG1, st->ca1_0);
    RealSetTSS(dev, 0, D3DTSS_COLORARG2, st->ca2_0);
    RealSetTSS(dev, 0, D3DTSS_ALPHAOP, st->aop0);
    RealSetTSS(dev, 0, D3DTSS_ALPHAARG1, st->aa1_0);
    RealSetTSS(dev, 0, D3DTSS_ALPHAARG2, st->aa2_0);
    RealSetTSS(dev, 1, D3DTSS_COLOROP, st->cop1);
    RealSetTSS(dev, 1, D3DTSS_ALPHAOP, st->aop1);

    if (st->fixAT) {
        RealSetRS(dev, D3DRS_ALPHATESTENABLE, st->at);
        RealSetRS(dev, D3DRS_ALPHAREF, st->aref);
        RealSetRS(dev, D3DRS_ALPHAFUNC, st->afunc);
    }
    if (st->fixAB) {
        RealSetRS(dev, D3DRS_ALPHABLENDENABLE, st->ab);
        RealSetRS(dev, D3DRS_SRCBLEND, st->sb);
        RealSetRS(dev, D3DRS_DESTBLEND, st->db);
    }
    if (st->fixCull) RealSetRS(dev, D3DRS_CULLMODE, st->cull);
    if (st->fixLit)  RealSetRS(dev, D3DRS_LIGHTING, st->lit);
    if (st->fixCW)   RealSetRS(dev, D3DRS_COLORWRITEENABLE, st->cw);
    if (st->fixZ)    RealSetRS(dev, D3DRS_ZENABLE, st->z);
    if (st->fixFog)  RealSetRS(dev, D3DRS_FOGENABLE, st->fog);

    if (st->ps) st->ps->Release();
    if (st->vs) st->vs->Release();
}

static void LogBypassEvent(
    BYTE kind, BYTE reason, bool usedReal, HRESULT hr,
    const D3DSURFACE_DESC& td, bool hasTex,
    const SavedState& st, UINT primCount, UINT numVertices
) {
    if (!g_cfg.enableLog || g_logCount >= g_cfg.maxLogEntries) return;
    BypassSig sig;
    std::memset(&sig, 0, sizeof(sig));
    sig.kind = kind;
    sig.reason = reason;
    sig.ps = st.ps ? 1 : 0;
    sig.vs = st.vs ? 1 : 0;
    sig.vsMajor = st.vsMajor;
    sig.at = st.at ? 1 : 0;
    sig.ab = st.ab ? 1 : 0;
    sig.tw = hasTex ? td.Width : 0;
    sig.th = hasTex ? td.Height : 0;
    sig.tf = hasTex ? (int)td.Format : -1;
    sig.tp = hasTex ? (int)td.Pool : -1;
    sig.tu = hasTex ? td.Usage : 0;
    sig.rtw = g_curRTW ? g_curRTW : g_bbW;
    sig.rth = g_curRTH ? g_curRTH : g_bbH;
    sig.rtf = g_curRTW ? g_curRTFmt : (int)g_bbFmt;
    sig.prim = primCount;
    sig.verts = numVertices;

    if (!FAILED(hr) && !RecordUniqueSig(sig)) return;
    InterlockedIncrement(&g_logCount);

    static const char* kKind[] = {"?", "DIP", "DP", "DPUP", "DIPUP"};
    static const char* kReason[] = {"?", "OFFSCREEN_RT", "WORLD_RT", "MANAGED_QUAD", "GLOBAL"};
    LogMsg("BYPASS[%s] %s via=%s hr=0x%08lX tex=%ux%u(f=%d,p=%d,u=%lu) RT=%ux%u(f=%d) PS=%d VS=%d(v%u,dis=%d) AT=%lu(ref=%lu,fn=%lu) AB=%lu prim=%u,v=%u",
           kKind[kind <= 4 ? kind : 0],
           kReason[reason <= 4 ? reason : 0],
           usedReal ? "REAL_D3D9" : "FALLBACK_CHAIN",
           (unsigned long)hr,
           sig.tw, sig.th, sig.tf, sig.tp, (unsigned long)sig.tu,
           sig.rtw, sig.rth, sig.rtf,
           sig.ps, sig.vs, (unsigned int)sig.vsMajor, st.disableVS ? 1 : 0,
           (unsigned long)st.at, (unsigned long)st.aref, (unsigned long)st.afunc,
           (unsigned long)st.ab, primCount, numVertices);
}

// ---- Hooked IDirect3DDevice9 methods ----
static HRESULT STDMETHODCALLTYPE Hooked_Reset(
    IDirect3DDevice9* self, D3DPRESENT_PARAMETERS* pPP
) {
    HRESULT hr = g_origReset ? g_origReset(self, pPP) : D3DERR_INVALIDCALL;
    if (SUCCEEDED(hr)) {
        ClearDynamicCaches();
        g_curRT0OffscreenColor = 0;
        g_curRTW = 0;
        g_curRTH = 0;
        g_curRTFmt = -1;
        if (pPP && pPP->BackBufferWidth > 0 && pPP->BackBufferHeight > 0) {
            g_bbW = pPP->BackBufferWidth;
            g_bbH = pPP->BackBufferHeight;
            g_bbFmt = pPP->BackBufferFormat;
        } else {
            RefreshBackBufferInfo(self);
        }
        LogMsg("INFO: Device Reset OK, BB=%ux%u(f=%d)", g_bbW, g_bbH, (int)g_bbFmt);
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE Hooked_SetRenderTarget(
    IDirect3DDevice9* self, DWORD RenderTargetIndex, IDirect3DSurface9* pRenderTarget
) {
    HRESULT hr = g_origSetRT ? g_origSetRT(self, RenderTargetIndex, pRenderTarget) : D3DERR_INVALIDCALL;
    if (SUCCEEDED(hr) && RenderTargetIndex == 0) {
        if (g_bbW == 0 || g_bbH == 0) RefreshBackBufferInfo(self);
        if (!pRenderTarget) {
            g_curRT0OffscreenColor = 0;
            g_curRTW = 0;
            g_curRTH = 0;
            g_curRTFmt = -1;
        } else {
            D3DSURFACE_DESC d;
            std::memset(&d, 0, sizeof(d));
            if (SUCCEEDED(pRenderTarget->GetDesc(&d))) {
                g_curRTW = d.Width;
                g_curRTH = d.Height;
                g_curRTFmt = (int)d.Format;
                if (IsOffscreenTextRTDesc(d)) {
                    g_curRT0OffscreenColor = 1;
                    IDirect3DTexture9* rtTex = nullptr;
                    if (SUCCEEDED(pRenderTarget->GetContainer(TextureIID(), (void**)&rtTex)) && rtTex) {
                        TrackRTTex((void*)rtTex);
                        rtTex->Release();
                    }
                } else {
                    g_curRT0OffscreenColor = 0;
                }
            }
        }
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE Hooked_DIP(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE Type, INT BaseVertexIndex,
    UINT MinVertexIndex, UINT NumVertices, UINT startIndex, UINT primCount
) {
    if (!g_origDIP) return D3DERR_INVALIDCALL;
    if (InterlockedIncrement(&g_inDrawHook) > 1) {
        HRESULT hr = g_origDIP(self, Type, BaseVertexIndex, MinVertexIndex, NumVertices, startIndex, primCount);
        InterlockedDecrement(&g_inDrawHook);
        return hr;
    }

    D3DSURFACE_DESC td;
    bool hasTex = false;
    BYTE reason = ClassifyDraw(self, Type, primCount, NumVertices, &td, &hasTex);
    HRESULT hr = S_OK;
    if (reason == 0) {
        hr = g_origDIP(self, Type, BaseVertexIndex, MinVertexIndex, NumVertices, startIndex, primCount);
    } else {
        IDirect3DDevice9* dev = TargetDev(self);
        bool useReal = (g_realDIP != nullptr && g_realDevice != nullptr && dev == g_realDevice);
        SavedState st;
        ApplyBypassState(dev, reason, &st);
        hr = useReal
            ? g_realDIP(dev, Type, BaseVertexIndex, MinVertexIndex, NumVertices, startIndex, primCount)
            : g_origDIP(self, Type, BaseVertexIndex, MinVertexIndex, NumVertices, startIndex, primCount);
        if (FAILED(hr) && st.vs && !st.disableVS && useReal) {
            st.disableVS = true;
            RealSetVS(dev, nullptr);
            hr = g_realDIP(dev, Type, BaseVertexIndex, MinVertexIndex, NumVertices, startIndex, primCount);
        }
        LogBypassEvent(1, reason, useReal, hr, td, hasTex, st, primCount, NumVertices);
        RestoreBypassState(dev, &st);
    }

    InterlockedDecrement(&g_inDrawHook);
    return hr;
}

static HRESULT STDMETHODCALLTYPE Hooked_DP(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE PrimitiveType, UINT StartVertex, UINT PrimitiveCount
) {
    if (!g_origDP) return D3DERR_INVALIDCALL;
    if (InterlockedIncrement(&g_inDrawHook) > 1) {
        HRESULT hr = g_origDP(self, PrimitiveType, StartVertex, PrimitiveCount);
        InterlockedDecrement(&g_inDrawHook);
        return hr;
    }

    D3DSURFACE_DESC td;
    bool hasTex = false;
    BYTE reason = ClassifyDraw(self, PrimitiveType, PrimitiveCount, 0, &td, &hasTex);
    HRESULT hr = S_OK;
    if (reason == 0) {
        hr = g_origDP(self, PrimitiveType, StartVertex, PrimitiveCount);
    } else {
        IDirect3DDevice9* dev = TargetDev(self);
        bool useReal = (g_realDP != nullptr && g_realDevice != nullptr && dev == g_realDevice);
        SavedState st;
        ApplyBypassState(dev, reason, &st);
        hr = useReal
            ? g_realDP(dev, PrimitiveType, StartVertex, PrimitiveCount)
            : g_origDP(self, PrimitiveType, StartVertex, PrimitiveCount);
        if (FAILED(hr) && st.vs && !st.disableVS && useReal) {
            st.disableVS = true;
            RealSetVS(dev, nullptr);
            hr = g_realDP(dev, PrimitiveType, StartVertex, PrimitiveCount);
        }
        LogBypassEvent(2, reason, useReal, hr, td, hasTex, st, PrimitiveCount, 0);
        RestoreBypassState(dev, &st);
    }

    InterlockedDecrement(&g_inDrawHook);
    return hr;
}

static HRESULT STDMETHODCALLTYPE Hooked_DPUP(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE PrimitiveType, UINT PrimitiveCount,
    const void* pVertexStreamZeroData, UINT VertexStreamZeroStride
) {
    if (!g_origDPUP) return D3DERR_INVALIDCALL;
    if (InterlockedIncrement(&g_inDrawHook) > 1) {
        HRESULT hr = g_origDPUP(self, PrimitiveType, PrimitiveCount, pVertexStreamZeroData, VertexStreamZeroStride);
        InterlockedDecrement(&g_inDrawHook);
        return hr;
    }

    D3DSURFACE_DESC td;
    bool hasTex = false;
    BYTE reason = ClassifyDraw(self, PrimitiveType, PrimitiveCount, 0, &td, &hasTex);
    HRESULT hr = S_OK;
    if (reason == 0) {
        hr = g_origDPUP(self, PrimitiveType, PrimitiveCount, pVertexStreamZeroData, VertexStreamZeroStride);
    } else {
        IDirect3DDevice9* dev = TargetDev(self);
        bool useReal = (g_realDPUP != nullptr && g_realDevice != nullptr && dev == g_realDevice);
        SavedState st;
        ApplyBypassState(dev, reason, &st);
        hr = useReal
            ? g_realDPUP(dev, PrimitiveType, PrimitiveCount, pVertexStreamZeroData, VertexStreamZeroStride)
            : g_origDPUP(self, PrimitiveType, PrimitiveCount, pVertexStreamZeroData, VertexStreamZeroStride);
        if (FAILED(hr) && st.vs && !st.disableVS && useReal) {
            st.disableVS = true;
            RealSetVS(dev, nullptr);
            hr = g_realDPUP(dev, PrimitiveType, PrimitiveCount, pVertexStreamZeroData, VertexStreamZeroStride);
        }
        LogBypassEvent(3, reason, useReal, hr, td, hasTex, st, PrimitiveCount, 0);
        RestoreBypassState(dev, &st);
    }

    InterlockedDecrement(&g_inDrawHook);
    return hr;
}

static HRESULT STDMETHODCALLTYPE Hooked_DIPUP(
    IDirect3DDevice9* self, D3DPRIMITIVETYPE PrimitiveType, UINT MinVertexIndex,
    UINT NumVertices, UINT PrimitiveCount, const void* pIndexData,
    D3DFORMAT IndexDataFormat, const void* pVertexStreamZeroData, UINT VertexStreamZeroStride
) {
    if (!g_origDIPUP) return D3DERR_INVALIDCALL;
    if (InterlockedIncrement(&g_inDrawHook) > 1) {
        HRESULT hr = g_origDIPUP(self, PrimitiveType, MinVertexIndex, NumVertices, PrimitiveCount,
                                 pIndexData, IndexDataFormat, pVertexStreamZeroData, VertexStreamZeroStride);
        InterlockedDecrement(&g_inDrawHook);
        return hr;
    }

    D3DSURFACE_DESC td;
    bool hasTex = false;
    BYTE reason = ClassifyDraw(self, PrimitiveType, PrimitiveCount, NumVertices, &td, &hasTex);
    HRESULT hr = S_OK;
    if (reason == 0) {
        hr = g_origDIPUP(self, PrimitiveType, MinVertexIndex, NumVertices, PrimitiveCount,
                         pIndexData, IndexDataFormat, pVertexStreamZeroData, VertexStreamZeroStride);
    } else {
        IDirect3DDevice9* dev = TargetDev(self);
        bool useReal = (g_realDIPUP != nullptr && g_realDevice != nullptr && dev == g_realDevice);
        SavedState st;
        ApplyBypassState(dev, reason, &st);
        hr = useReal
            ? g_realDIPUP(dev, PrimitiveType, MinVertexIndex, NumVertices, PrimitiveCount,
                          pIndexData, IndexDataFormat, pVertexStreamZeroData, VertexStreamZeroStride)
            : g_origDIPUP(self, PrimitiveType, MinVertexIndex, NumVertices, PrimitiveCount,
                          pIndexData, IndexDataFormat, pVertexStreamZeroData, VertexStreamZeroStride);
        if (FAILED(hr) && st.vs && !st.disableVS && useReal) {
            st.disableVS = true;
            RealSetVS(dev, nullptr);
            hr = g_realDIPUP(dev, PrimitiveType, MinVertexIndex, NumVertices, PrimitiveCount,
                             pIndexData, IndexDataFormat, pVertexStreamZeroData, VertexStreamZeroStride);
        }
        LogBypassEvent(4, reason, useReal, hr, td, hasTex, st, PrimitiveCount, NumVertices);
        RestoreBypassState(dev, &st);
    }

    InterlockedDecrement(&g_inDrawHook);
    return hr;
}

// ---- Pre-hook CreateDevice untuk menangkap pointer ASLI d3d9.dll ----
static HRESULT STDMETHODCALLTYPE Hooked_CreateDevice(
    IDirect3D9* self, UINT Adapter, D3DDEVTYPE DeviceType, HWND hFocusWindow,
    DWORD BehaviorFlags, D3DPRESENT_PARAMETERS* pPP, IDirect3DDevice9** ppReturned
) {
    HRESULT hr = g_origCreateDevice(self, Adapter, DeviceType, hFocusWindow, BehaviorFlags, pPP, ppReturned);
    if (SUCCEEDED(hr) && ppReturned && *ppReturned) {
        bool isRealWindow = (pPP && (pPP->BackBufferWidth >= 320 || pPP->BackBufferWidth == 0) &&
                             (pPP->BackBufferHeight >= 200 || pPP->BackBufferHeight == 0));
        if (isRealWindow || !g_realCaptured) {
            CaptureRealDeviceVTable(*ppReturned, "CREATEDEVICE_HOOK");
            if (isRealWindow && pPP && pPP->BackBufferWidth > 0 && pPP->BackBufferHeight > 0) {
                g_bbW = pPP->BackBufferWidth;
                g_bbH = pPP->BackBufferHeight;
                g_bbFmt = pPP->BackBufferFormat;
            }
        }
    }
    return hr;
}

static IDirect3D9* WINAPI Hooked_Direct3DCreate9(UINT SDKVersion) {
    if (!g_origDirect3DCreate9) return nullptr;
    IDirect3D9* d3d = g_origDirect3DCreate9(SDKVersion);
    if (d3d && IsReadablePtr(d3d, sizeof(void*))) {
        void** vtbl = *(void***)d3d;
        if (IsReadablePtr(vtbl, (VTBL_ID3D9_CREATEDEVICE + 1) * sizeof(void*)) &&
            vtbl[VTBL_ID3D9_CREATEDEVICE] != (void*)&Hooked_CreateDevice) {
            DWORD oldProt = 0;
            if (VirtualProtect(&vtbl[VTBL_ID3D9_CREATEDEVICE], sizeof(void*), PAGE_READWRITE, &oldProt)) {
                g_origCreateDevice = (CreateDevice_t)vtbl[VTBL_ID3D9_CREATEDEVICE];
                vtbl[VTBL_ID3D9_CREATEDEVICE] = (void*)&Hooked_CreateDevice;
                VirtualProtect(&vtbl[VTBL_ID3D9_CREATEDEVICE], sizeof(void*), oldProt, &oldProt);
                FlushInstructionCache(GetCurrentProcess(), &vtbl[VTBL_ID3D9_CREATEDEVICE], sizeof(void*));
                g_hookedID3D9Vtbl = vtbl;
            }
        }
    }
    return d3d;
}

static bool TryHookDirect3DCreate9IAT() {
    HMODULE exeMod = GetModuleHandleA(nullptr);
    if (!exeMod) return false;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)exeMod;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)((BYTE*)exeMod + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    DWORD impRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!impRva) return false;

    IMAGE_IMPORT_DESCRIPTOR* imp = (IMAGE_IMPORT_DESCRIPTOR*)((BYTE*)exeMod + impRva);
    for (; imp->Name; ++imp) {
        const char* dllName = (const char*)((BYTE*)exeMod + imp->Name);
        if (_stricmp(dllName, "d3d9.dll") != 0) continue;
        IMAGE_THUNK_DATA* origThunk = (IMAGE_THUNK_DATA*)((BYTE*)exeMod +
            (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
        IMAGE_THUNK_DATA* thunk = (IMAGE_THUNK_DATA*)((BYTE*)exeMod + imp->FirstThunk);
        for (; origThunk->u1.AddressOfData; ++origThunk, ++thunk) {
            if (IMAGE_SNAP_BY_ORDINAL(origThunk->u1.Ordinal)) continue;
            IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)((BYTE*)exeMod + origThunk->u1.AddressOfData);
            if (std::strcmp((const char*)ibn->Name, "Direct3DCreate9") == 0) {
                DWORD oldProt = 0;
                if (VirtualProtect(&thunk->u1.Function, sizeof(ULONG_PTR), PAGE_READWRITE, &oldProt)) {
                    g_origDirect3DCreate9 = (Direct3DCreate9_t)thunk->u1.Function;
                    thunk->u1.Function = (ULONG_PTR)&Hooked_Direct3DCreate9;
                    VirtualProtect(&thunk->u1.Function, sizeof(ULONG_PTR), oldProt, &oldProt);
                    return true;
                }
            }
        }
    }
    return false;
}

// Fallback aman: hanya patch jika prologue persis 5 byte "mov edi,edi; push ebp; mov ebp,esp"
static bool TryDetourDirect3DCreate9Export() {
    if (!g_d3d9Mod) g_d3d9Mod = GetModuleHandleA("d3d9.dll");
    if (!g_d3d9Mod) return false;
    BYTE* fn = (BYTE*)GetProcAddress(g_d3d9Mod, "Direct3DCreate9");
    if (!fn || !IsReadablePtr(fn, 5)) return false;

    static const BYTE kHotpatchPrologue[5] = { 0x8B, 0xFF, 0x55, 0x8B, 0xEC };
    if (std::memcmp(fn, kHotpatchPrologue, 5) != 0) return false;

    BYTE* tramp = (BYTE*)VirtualAlloc(nullptr, 16, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!tramp) return false;

    std::memcpy(tramp, fn, 5);
    tramp[5] = 0xE9;
    *(DWORD*)(tramp + 6) = (DWORD)((fn + 5) - (tramp + 10));

    DWORD oldProt = 0;
    if (!VirtualProtect(fn, 5, PAGE_EXECUTE_READWRITE, &oldProt)) {
        VirtualFree(tramp, 0, MEM_RELEASE);
        return false;
    }
    std::memcpy(g_d3dCreateOrigBytes, fn, 5);
    g_d3dCreatePatchAddr = fn;
    g_d3dCreateTrampoline = tramp;
    g_origDirect3DCreate9 = (Direct3DCreate9_t)tramp;

    fn[0] = 0xE9;
    *(DWORD*)(fn + 1) = (DWORD)((BYTE*)&Hooked_Direct3DCreate9 - (fn + 5));
    VirtualProtect(fn, 5, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), fn, 5);
    return true;
}

static bool PatchVTableSlot(void** vtbl, int idx, void* hookFn, void** outOrig) {
    if (!IsReadablePtr(vtbl, (idx + 1) * sizeof(void*))) return false;
    void* cur = vtbl[idx];
    if (cur == hookFn || !cur) return true;
    DWORD oldProt = 0;
    if (!VirtualProtect(&vtbl[idx], sizeof(void*), PAGE_READWRITE, &oldProt)) return false;
    *outOrig = cur;
    vtbl[idx] = hookFn;
    VirtualProtect(&vtbl[idx], sizeof(void*), oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), &vtbl[idx], sizeof(void*));
    return true;
}

static bool InstallDeviceHooks(IDirect3DDevice9* dev) {
    if (!dev || !IsReadablePtr(dev, sizeof(void*))) return false;
    void** vtbl = *(void***)dev;
    if (!IsReadablePtr(vtbl, (VTBL_DEV_DIPUP + 1) * sizeof(void*))) return false;

    bool ok = true;
    ok &= PatchVTableSlot(vtbl, VTBL_DEV_RESET, (void*)&Hooked_Reset,         (void**)&g_origReset);
    ok &= PatchVTableSlot(vtbl, VTBL_DEV_SETRT, (void*)&Hooked_SetRenderTarget, (void**)&g_origSetRT);
    ok &= PatchVTableSlot(vtbl, VTBL_DEV_DP,    (void*)&Hooked_DP,            (void**)&g_origDP);
    ok &= PatchVTableSlot(vtbl, VTBL_DEV_DIP,   (void*)&Hooked_DIP,           (void**)&g_origDIP);
    ok &= PatchVTableSlot(vtbl, VTBL_DEV_DPUP,  (void*)&Hooked_DPUP,          (void**)&g_origDPUP);
    ok &= PatchVTableSlot(vtbl, VTBL_DEV_DIPUP, (void*)&Hooked_DIPUP,         (void**)&g_origDIPUP);
    g_hookedDevVtbl = vtbl;

    // Jika kebetulan dev ini sendiri belum di-hook propershaders, simpan real ptr juga
    if (!g_realCaptured && g_origDIP && IsInModule((void*)g_origDIP, g_d3d9Mod)) {
        g_realDevice = dev;
        g_realDIP = g_origDIP;
        g_realDP  = g_origDP;
        g_realDPUP = g_origDPUP;
        g_realDIPUP = g_origDIPUP;
        g_realReset = g_origReset;
        g_realSetRT = g_origSetRT;
        g_realSetRS = (SetRenderState_t)vtbl[VTBL_DEV_SETRS];
        g_realSetTSS = (SetTextureStageState_t)vtbl[VTBL_DEV_SETTSS];
        g_realSetVS = (SetVertexShader_t)vtbl[VTBL_DEV_SETVS];
        g_realSetPS = (SetPixelShader_t)vtbl[VTBL_DEV_SETPS];
        g_captureSource = "LIVE_DEVICE_CLEAN";
        g_realCaptured = true;
    }

    char chainDesc[128] = {0}, realDesc[128] = {0};
    DescribeAddress((void*)g_origDIP, chainDesc, sizeof(chainDesc));
    DescribeAddress((void*)g_realDIP, realDesc, sizeof(realDesc));
    LogMsg("OK: Hook device terpasang dev=0x%p vtbl=0x%p oDIP=%s | REAL_DIP=%s (src=%s)",
           dev, vtbl, chainDesc, realDesc, g_captureSource);
    return ok;
}

static DWORD WINAPI InitThread(LPVOID) {
    LoadConfig();
    if (g_cfg.enableLog && g_logPath[0]) {
        FILE* f = std::fopen(g_logPath, "w");
        if (f) std::fclose(f);
    }

    if (g_cfg.hookDelayMs > 0) Sleep(g_cfg.hookDelayMs);

    LogMsg("00_mattext_bypass start | Enabled=%d Mode=%d DevicePtrAddr=0x%lX",
           g_cfg.enabled, g_cfg.bypassMode, (unsigned long)g_cfg.devicePtrAddr);

    IDirect3DDevice9* dev = nullptr;
    for (int tries = 0; tries < 300; ++tries) {
        if (IsReadablePtr((const void*)(SIZE_T)g_cfg.devicePtrAddr, sizeof(void*))) {
            dev = *(IDirect3DDevice9**)(SIZE_T)g_cfg.devicePtrAddr;
            if (dev && IsReadablePtr(dev, sizeof(void*))) break;
            dev = nullptr;
        }
        Sleep(100);
    }

    if (!dev) {
        LogMsg("ERR: IDirect3DDevice9 tidak ditemukan di 0x%lX", (unsigned long)g_cfg.devicePtrAddr);
        return 0;
    }

    if (!g_d3d9Mod) g_d3d9Mod = GetModuleHandleA("d3d9.dll");
    if (!g_realCaptured) CaptureFromDummyDevice();
    if (g_realCaptured && g_realDevice != dev) {
        LogMsg("INFO: Sinkronisasi g_realDevice=0x%p -> dev game=0x%p", g_realDevice, dev);
        g_realDevice = dev;
    }

    RefreshBackBufferInfo(dev);
    LogMsg("INFO: BB=%ux%u(f=%d) | BYPASS_STATUS=%s (src=%s)",
           g_bbW, g_bbH, (int)g_bbFmt,
           g_realCaptured ? "REAL_D3D9_OK" : "FALLBACK_NO_CLEAN_PTR",
           g_captureSource);

    InstallDeviceHooks(dev);

    // Loop hotkey live (F9=toggle, F10=cycle Mode 1/2/3) + auto-rehook bila tertimpa
    bool prevF9 = false, prevF10 = false;
    int tick = 0;
    while (true) {
        Sleep(50);

        if (g_cfg.enableHotkeys) {
            bool f9 = (GetAsyncKeyState(VK_F9) & 0x8000) != 0;
            bool f10 = (GetAsyncKeyState(VK_F10) & 0x8000) != 0;

            if (f9 && !prevF9) {
                g_cfg.enabled = g_cfg.enabled ? 0 : 1;
                LogMsg("HOTKEY F9: Enabled=%d", g_cfg.enabled);
                if (g_cfg.beepOnHotkey) Beep(g_cfg.enabled ? 880 : 420, 60);
            }
            if (f10 && !prevF10) {
                g_cfg.bypassMode = (g_cfg.bypassMode % 3) + 1;
                LogMsg("HOTKEY F10: BypassMode=%d (1=RT, 2=RT+ManagedQuad, 3=GLOBAL)", g_cfg.bypassMode);
                if (g_cfg.beepOnHotkey) Beep(520 + g_cfg.bypassMode * 150, 60);
            }
            prevF9 = f9;
            prevF10 = f10;
        }

        tick++;
        if (g_cfg.rehookIfChanged && tick >= 40) {
            tick = 0;
            if (!IsReadablePtr((const void*)(SIZE_T)g_cfg.devicePtrAddr, sizeof(void*))) continue;
            IDirect3DDevice9* curDev = *(IDirect3DDevice9**)(SIZE_T)g_cfg.devicePtrAddr;
            if (!curDev || !IsReadablePtr(curDev, sizeof(void*))) continue;
            void** vtbl = *(void***)curDev;
            if (IsReadablePtr(vtbl, (VTBL_DEV_DIPUP + 1) * sizeof(void*)) &&
                vtbl[VTBL_DEV_DIP] != (void*)&Hooked_DIP) {
                LogMsg("INFO: vtable[82] tertimpa, memasang ulang hook bypass...");
                InstallDeviceHooks(curDev);
            }
        }
    }
    return 0;
}

static bool FileExists(const char* path) {
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static void InitPaths(HMODULE hMod) {
    char path[MAX_PATH] = {0};
    GetModuleFileNameA(hMod, path, MAX_PATH);
    char* slash = std::strrchr(path, '\\');
    const char* base = slash ? (slash + 1) : path;
    if (slash) {
        *slash = '\0';
        std::snprintf(g_moduleDir, sizeof(g_moduleDir), "%s", path);
    } else {
        std::snprintf(g_moduleDir, sizeof(g_moduleDir), ".");
    }

    char stem[MAX_PATH] = {0};
    std::snprintf(stem, sizeof(stem), "%s", base);
    char* dot = std::strrchr(stem, '.');
    if (dot) *dot = '\0';

    char iniCandidate[MAX_PATH] = {0};
    std::snprintf(iniCandidate, sizeof(iniCandidate), "%s\\%s.ini", g_moduleDir, stem);
    if (FileExists(iniCandidate)) {
        std::snprintf(g_iniPath, sizeof(g_iniPath), "%s", iniCandidate);
    } else {
        std::snprintf(g_iniPath, sizeof(g_iniPath), "%s\\00_mattext_bypass.ini", g_moduleDir);
    }
    std::snprintf(g_logPath, sizeof(g_logPath), "%s\\%s.log", g_moduleDir, stem);
}

static void CleanupHooks() {
    if (g_hookedDevVtbl && IsReadablePtr(g_hookedDevVtbl, (VTBL_DEV_DIPUP + 1) * sizeof(void*))) {
        void* dummy = nullptr;
        if (g_origReset && g_hookedDevVtbl[VTBL_DEV_RESET] == (void*)&Hooked_Reset)
            PatchVTableSlot(g_hookedDevVtbl, VTBL_DEV_RESET, (void*)g_origReset, &dummy);
        if (g_origSetRT && g_hookedDevVtbl[VTBL_DEV_SETRT] == (void*)&Hooked_SetRenderTarget)
            PatchVTableSlot(g_hookedDevVtbl, VTBL_DEV_SETRT, (void*)g_origSetRT, &dummy);
        if (g_origDP && g_hookedDevVtbl[VTBL_DEV_DP] == (void*)&Hooked_DP)
            PatchVTableSlot(g_hookedDevVtbl, VTBL_DEV_DP, (void*)g_origDP, &dummy);
        if (g_origDIP && g_hookedDevVtbl[VTBL_DEV_DIP] == (void*)&Hooked_DIP)
            PatchVTableSlot(g_hookedDevVtbl, VTBL_DEV_DIP, (void*)g_origDIP, &dummy);
        if (g_origDPUP && g_hookedDevVtbl[VTBL_DEV_DPUP] == (void*)&Hooked_DPUP)
            PatchVTableSlot(g_hookedDevVtbl, VTBL_DEV_DPUP, (void*)g_origDPUP, &dummy);
        if (g_origDIPUP && g_hookedDevVtbl[VTBL_DEV_DIPUP] == (void*)&Hooked_DIPUP)
            PatchVTableSlot(g_hookedDevVtbl, VTBL_DEV_DIPUP, (void*)g_origDIPUP, &dummy);
    }
    if (g_hookedID3D9Vtbl && g_origCreateDevice &&
        IsReadablePtr(g_hookedID3D9Vtbl, (VTBL_ID3D9_CREATEDEVICE + 1) * sizeof(void*)) &&
        g_hookedID3D9Vtbl[VTBL_ID3D9_CREATEDEVICE] == (void*)&Hooked_CreateDevice) {
        void* dummy = nullptr;
        PatchVTableSlot(g_hookedID3D9Vtbl, VTBL_ID3D9_CREATEDEVICE, (void*)g_origCreateDevice, &dummy);
    }
    if (g_d3dCreatePatchAddr && g_d3dCreateTrampoline) {
        DWORD oldProt = 0;
        if (VirtualProtect(g_d3dCreatePatchAddr, 5, PAGE_EXECUTE_READWRITE, &oldProt)) {
            std::memcpy(g_d3dCreatePatchAddr, g_d3dCreateOrigBytes, 5);
            VirtualProtect(g_d3dCreatePatchAddr, 5, oldProt, &oldProt);
            FlushInstructionCache(GetCurrentProcess(), g_d3dCreatePatchAddr, 5);
        }
        VirtualFree(g_d3dCreateTrampoline, 0, MEM_RELEASE);
        g_d3dCreateTrampoline = nullptr;
    }
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        InitializeCriticalSection(&g_logCs);
        g_logCsInit = true;
        InitializeCriticalSection(&g_stateCs);
        g_stateCsInit = true;
        InitPaths(hModule);

        // Pasang pre-hook Direct3DCreate9 sedini mungkin (sebelum propershaders.asi jalan)
        g_d3d9Mod = GetModuleHandleA("d3d9.dll");
        if (!TryHookDirect3DCreate9IAT()) {
            TryDetourDirect3DCreate9Export();
        }

        HANDLE hThread = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH && lpReserved == nullptr) {
        CleanupHooks();
        if (g_stateCsInit) {
            DeleteCriticalSection(&g_stateCs);
            g_stateCsInit = false;
        }
        if (g_logCsInit) {
            DeleteCriticalSection(&g_logCs);
            g_logCsInit = false;
        }
    }
    return TRUE;
}
