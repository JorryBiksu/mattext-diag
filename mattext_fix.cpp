// mattext_fix.cpp
// Draft ASI plugin (Win32 / x86) untuk memperbaiki render MaterialText (128x16 A8R8G8B8, p=MAN)
// saat konflik state dengan propershaders.asi / omp-client.dll (berdasarkan potongan log v8).
//
// Kompilasi (MinGW-w64 x86):
//   i686-w64-mingw32-g++ -std=c++11 -shared -O2 -static -o mattext_fix.asi mattext_fix.cpp -ldxguid -Wl,--kill-at
//
// Kompilasi (MSVC Developer Command Prompt x86):
//   cl /LD /O2 /EHsc /MT mattext_fix.cpp /Fe:mattext_fix.asi

#define _WIN32_WINNT 0x0501
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <d3d9.h>
#include <cstdarg>
#include <cstdio>
#include <cstring>

static const int VTABLE_IDX_DIP = 82; // IDirect3DDevice9::DrawIndexedPrimitive

typedef HRESULT(STDMETHODCALLTYPE* DrawIndexedPrimitive_t)(
    IDirect3DDevice9* self,
    D3DPRIMITIVETYPE Type,
    INT BaseVertexIndex,
    UINT MinVertexIndex,
    UINT NumVertices,
    UINT startIndex,
    UINT primCount
);

struct Config {
    // General & hook
    int enabled;
    DWORD devicePtrAddr;         // GTA SA 1.0 US default: 0xC97C28
    DWORD hookDelayMs;
    int rehookIfChanged;

    // Logging
    int enableLog;
    int logMaxMatches;

    // Target draw-call matching (sesuai pola EV 00 di log (1).txt)
    int onlyWhenShaderBound;     // 1 = hanya jika PS != NULL atau VS != NULL
    int requirePixelShader;      // 1 = hanya jika PS != NULL
    int matchPrimCount;          // default 2 (0 = bebas)
    int matchNumVertices;        // default 4 (0 = bebas)
    int matchTexFormat;          // default 21 (D3DFMT_A8R8G8B8, -1 = bebas)
    int matchTexPool;            // default 1 (D3DPOOL_MANAGED, -1 = bebas)
    int requireUsageZero;        // 1 = Usage == 0
    int minTexW, maxTexW;        // default 16..1024 (128 cocok)
    int minTexH, maxTexH;        // default 8..64 (16 cocok)
    int matchRTWidth;            // 0 = bebas (mis. 1024 untuk khusus RT 1024x1024)
    int matchRTHeight;           // 0 = bebas (mis. 1024 untuk khusus RT 1024x1024)
    int matchRTFormat;           // -1 = bebas (mis. 22 untuk D3DFMT_X8R8G8B8)
    int triggerOnlyHighAlphaRef; // 1 = hanya jika AT aktif & AlphaRef > minHighAlphaRef
    int minHighAlphaRef;         // default 2 (log (1).txt menunjukkan ref=140)
    int triggerOnlyBadTSS0;      // 1 = hanya jika COP==3 atau AOP==3 (SELECTARG2)

    // Fixes to apply (lalu di-restore setelah DIP selesai)
    int disablePixelShader;      // default 1
    int disableVertexShader;     // default 0 (aktifkan hanya jika posisi quad tetap benar)
    int fixTSS0;                 // default 1 -> MODULATE(TEXTURE, DIFFUSE) pada color & alpha
    int disableTSS1;             // default 1 -> DISABLE stage 1
    int fixAlphaTest;            // default 1 -> AT=1, func=GREATER(5), ref=targetAlphaRef
    int targetAlphaRef;          // default 2 (sesuai log.txt)
    int fixAlphaBlend;           // default 1 -> AB=1, SRCALPHA(5), INVSRCALPHA(6)
    int fixCullMode;             // default 0 (0 = biarkan CullMode asli)
    int targetCullMode;          // default 2 (D3DCULL_CW)
};

static Config g_cfg = {};
static char g_moduleDir[MAX_PATH] = {0};
static char g_iniPath[MAX_PATH] = {0};
static char g_logPath[MAX_PATH] = {0};

static DrawIndexedPrimitive_t g_origDIP = nullptr;
static void** g_hookedVTable = nullptr;
static volatile LONG g_inHook = 0;
static volatile LONG g_matchLogCount = 0;
static CRITICAL_SECTION g_logCs;
static bool g_logCsInit = false;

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
    const DWORD bad = PAGE_NOACCESS | PAGE_GUARD;
    if (mbi.Protect & bad) return false;
    const DWORD good = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                       PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if (!(mbi.Protect & good)) return false;
    SIZE_T base = (SIZE_T)mbi.BaseAddress;
    SIZE_T end = base + mbi.RegionSize;
    SIZE_T addr = (SIZE_T)ptr;
    return (addr >= base) && (addr + size <= end) && (addr + size >= addr);
}

static void DescribeAddress(const void* addr, char* out, size_t outSize) {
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
    g_cfg.rehookIfChanged         = IniInt("General", "RehookIfChanged", 0);

    g_cfg.enableLog               = IniInt("Log", "EnableLog", 1);
    g_cfg.logMaxMatches           = IniInt("Log", "LogMaxMatches", 40);

    g_cfg.onlyWhenShaderBound     = IniInt("Filter", "OnlyWhenShaderBound", 1);
    g_cfg.requirePixelShader      = IniInt("Filter", "RequirePixelShader", 1);
    g_cfg.matchPrimCount          = IniInt("Filter", "MatchPrimCount", 2);
    g_cfg.matchNumVertices        = IniInt("Filter", "MatchNumVertices", 4);
    g_cfg.matchTexFormat          = IniInt("Filter", "MatchTexFormat", 21); // D3DFMT_A8R8G8B8
    g_cfg.matchTexPool            = IniInt("Filter", "MatchTexPool", 1);    // D3DPOOL_MANAGED
    g_cfg.requireUsageZero        = IniInt("Filter", "RequireUsageZero", 1);
    g_cfg.minTexW                 = IniInt("Filter", "MinTexW", 16);
    g_cfg.maxTexW                 = IniInt("Filter", "MaxTexW", 1024);
    g_cfg.minTexH                 = IniInt("Filter", "MinTexH", 8);
    g_cfg.maxTexH                 = IniInt("Filter", "MaxTexH", 64);
    g_cfg.matchRTWidth            = IniInt("Filter", "MatchRTWidth", 0);
    g_cfg.matchRTHeight           = IniInt("Filter", "MatchRTHeight", 0);
    g_cfg.matchRTFormat           = IniInt("Filter", "MatchRTFormat", -1);
    g_cfg.triggerOnlyHighAlphaRef = IniInt("Filter", "TriggerOnlyHighAlphaRef", 0);
    g_cfg.minHighAlphaRef         = IniInt("Filter", "MinHighAlphaRef", 2);
    g_cfg.triggerOnlyBadTSS0      = IniInt("Filter", "TriggerOnlyBadTSS0", 0);

    g_cfg.disablePixelShader      = IniInt("Fix", "DisablePixelShader", 1);
    g_cfg.disableVertexShader     = IniInt("Fix", "DisableVertexShader", 0);
    g_cfg.fixTSS0                 = IniInt("Fix", "FixTSS0", 1);
    g_cfg.disableTSS1             = IniInt("Fix", "DisableTSS1", 1);
    g_cfg.fixAlphaTest            = IniInt("Fix", "FixAlphaTest", 1);
    g_cfg.targetAlphaRef          = IniInt("Fix", "TargetAlphaRef", 2);
    g_cfg.fixAlphaBlend           = IniInt("Fix", "FixAlphaBlend", 1);
    g_cfg.fixCullMode             = IniInt("Fix", "FixCullMode", 0);
    g_cfg.targetCullMode          = IniInt("Fix", "TargetCullMode", 2);
}

static bool CheckAndFixDraw(
    IDirect3DDevice9* dev,
    D3DPRIMITIVETYPE Type,
    INT BaseVertexIndex,
    UINT MinVertexIndex,
    UINT NumVertices,
    UINT startIndex,
    UINT primCount,
    HRESULT* outHr
) {
    if (!g_cfg.enabled || Type != D3DPT_TRIANGLELIST) return false;
    if (g_cfg.matchPrimCount > 0 && (int)primCount != g_cfg.matchPrimCount) return false;
    if (g_cfg.matchNumVertices > 0 && (int)NumVertices != g_cfg.matchNumVertices) return false;

    // 1. Cek tekstur stage 0
    IDirect3DBaseTexture9* baseTex = nullptr;
    if (FAILED(dev->GetTexture(0, &baseTex)) || !baseTex) return false;

    if (baseTex->GetType() != D3DRTYPE_TEXTURE) {
        baseTex->Release();
        return false;
    }

    IDirect3DTexture9* tex = nullptr;
#ifdef _MSC_VER
    HRESULT hrQi = baseTex->QueryInterface(__uuidof(IDirect3DTexture9), (void**)&tex);
#else
    HRESULT hrQi = baseTex->QueryInterface(IID_IDirect3DTexture9, (void**)&tex);
#endif
    baseTex->Release();
    if (FAILED(hrQi) || !tex) return false;

    D3DSURFACE_DESC td;
    std::memset(&td, 0, sizeof(td));
    HRESULT hrDesc = tex->GetLevelDesc(0, &td);
    tex->Release();
    if (FAILED(hrDesc)) return false;

    if (g_cfg.matchTexFormat >= 0 && (int)td.Format != g_cfg.matchTexFormat) return false;
    if (g_cfg.matchTexPool >= 0 && (int)td.Pool != g_cfg.matchTexPool) return false;
    if (g_cfg.requireUsageZero && td.Usage != 0) return false;
    if ((int)td.Width < g_cfg.minTexW || (int)td.Width > g_cfg.maxTexW) return false;
    if ((int)td.Height < g_cfg.minTexH || (int)td.Height > g_cfg.maxTexH) return false;

    // 2. Filter opsional RT0 (mis. 1024x1024 f=22 di log (1).txt)
    D3DSURFACE_DESC rtd;
    std::memset(&rtd, 0, sizeof(rtd));
    bool hasRT = false;
    IDirect3DSurface9* rt0 = nullptr;
    if (SUCCEEDED(dev->GetRenderTarget(0, &rt0)) && rt0) {
        if (SUCCEEDED(rt0->GetDesc(&rtd))) hasRT = true;
        rt0->Release();
    }
    if (g_cfg.matchRTWidth > 0 && (!hasRT || (int)rtd.Width != g_cfg.matchRTWidth)) return false;
    if (g_cfg.matchRTHeight > 0 && (!hasRT || (int)rtd.Height != g_cfg.matchRTHeight)) return false;
    if (g_cfg.matchRTFormat >= 0 && (!hasRT || (int)rtd.Format != g_cfg.matchRTFormat)) return false;

    // 3. Cek shader aktif
    IDirect3DPixelShader9* origPS = nullptr;
    IDirect3DVertexShader9* origVS = nullptr;
    dev->GetPixelShader(&origPS);
    dev->GetVertexShader(&origVS);

    bool matched = true;
    if (g_cfg.onlyWhenShaderBound && !origPS && !origVS) matched = false;
    if (g_cfg.requirePixelShader && !origPS) matched = false;

    // 4. Cek RenderState & TSS0
    DWORD origAT = 0, origARef = 0, origAFunc = 0;
    DWORD origAB = 0, origSB = 0, origDB = 0, origCull = 0;
    DWORD origCOP0 = 0, origCA1_0 = 0, origCA2_0 = 0;
    DWORD origAOP0 = 0, origAA1_0 = 0, origAA2_0 = 0;
    DWORD origCOP1 = 0, origAOP1 = 0;

    if (matched) {
        dev->GetRenderState(D3DRS_ALPHATESTENABLE, &origAT);
        dev->GetRenderState(D3DRS_ALPHAREF, &origARef);
        dev->GetRenderState(D3DRS_ALPHAFUNC, &origAFunc);
        dev->GetRenderState(D3DRS_ALPHABLENDENABLE, &origAB);
        dev->GetRenderState(D3DRS_SRCBLEND, &origSB);
        dev->GetRenderState(D3DRS_DESTBLEND, &origDB);
        dev->GetRenderState(D3DRS_CULLMODE, &origCull);

        dev->GetTextureStageState(0, D3DTSS_COLOROP, &origCOP0);
        dev->GetTextureStageState(0, D3DTSS_COLORARG1, &origCA1_0);
        dev->GetTextureStageState(0, D3DTSS_COLORARG2, &origCA2_0);
        dev->GetTextureStageState(0, D3DTSS_ALPHAOP, &origAOP0);
        dev->GetTextureStageState(0, D3DTSS_ALPHAARG1, &origAA1_0);
        dev->GetTextureStageState(0, D3DTSS_ALPHAARG2, &origAA2_0);
        dev->GetTextureStageState(1, D3DTSS_COLOROP, &origCOP1);
        dev->GetTextureStageState(1, D3DTSS_ALPHAOP, &origAOP1);

        if (g_cfg.triggerOnlyHighAlphaRef && !(origAT && (int)origARef > g_cfg.minHighAlphaRef)) {
            matched = false;
        }
        if (g_cfg.triggerOnlyBadTSS0 && !(origCOP0 == D3DTOP_SELECTARG2 || origAOP0 == D3DTOP_SELECTARG2)) {
            matched = false;
        }
    }

    if (!matched) {
        if (origPS) origPS->Release();
        if (origVS) origVS->Release();
        return false;
    }

    // 5. Log match (dibatasi agar tidak spam)
    LONG logged = InterlockedIncrement(&g_matchLogCount);
    if (logged <= g_cfg.logMaxMatches) {
        LogMsg("MATCH #%ld tex=%ux%u f=%d p=%d RT=%ux%u(f=%d) PS=%d VS=%d AT=%lu(ref=%lu,fn=%lu) AB=%lu(%lu,%lu) TSS0=C:%lu(%lu,%lu)/A:%lu(%lu,%lu) prim=%u,v=%u",
               (long)logged, td.Width, td.Height, (int)td.Format, (int)td.Pool,
               hasRT ? rtd.Width : 0, hasRT ? rtd.Height : 0, hasRT ? (int)rtd.Format : -1,
               origPS ? 1 : 0, origVS ? 1 : 0,
               (unsigned long)origAT, (unsigned long)origARef, (unsigned long)origAFunc,
               (unsigned long)origAB, (unsigned long)origSB, (unsigned long)origDB,
               (unsigned long)origCOP0, (unsigned long)origCA1_0, (unsigned long)origCA2_0,
               (unsigned long)origAOP0, (unsigned long)origAA1_0, (unsigned long)origAA2_0,
               primCount, NumVertices);
    }

    // 6. Terapkan state perbaikan
    if (g_cfg.disablePixelShader && origPS)  dev->SetPixelShader(nullptr);
    if (g_cfg.disableVertexShader && origVS) dev->SetVertexShader(nullptr);

    if (g_cfg.fixTSS0) {
        dev->SetTextureStageState(0, D3DTSS_COLOROP, D3DTOP_MODULATE);
        dev->SetTextureStageState(0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
        dev->SetTextureStageState(0, D3DTSS_COLORARG2, D3DTA_DIFFUSE);
        dev->SetTextureStageState(0, D3DTSS_ALPHAOP, D3DTOP_MODULATE);
        dev->SetTextureStageState(0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
        dev->SetTextureStageState(0, D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
    }
    if (g_cfg.disableTSS1) {
        dev->SetTextureStageState(1, D3DTSS_COLOROP, D3DTOP_DISABLE);
        dev->SetTextureStageState(1, D3DTSS_ALPHAOP, D3DTOP_DISABLE);
    }
    if (g_cfg.fixAlphaTest) {
        dev->SetRenderState(D3DRS_ALPHATESTENABLE, TRUE);
        dev->SetRenderState(D3DRS_ALPHAREF, (DWORD)g_cfg.targetAlphaRef);
        dev->SetRenderState(D3DRS_ALPHAFUNC, D3DCMP_GREATER);
    }
    if (g_cfg.fixAlphaBlend) {
        dev->SetRenderState(D3DRS_ALPHABLENDENABLE, TRUE);
        dev->SetRenderState(D3DRS_SRCBLEND, D3DBLEND_SRCALPHA);
        dev->SetRenderState(D3DRS_DESTBLEND, D3DBLEND_INVSRCALPHA);
    }
    if (g_cfg.fixCullMode) {
        dev->SetRenderState(D3DRS_CULLMODE, (DWORD)g_cfg.targetCullMode);
    }

    // 7. Eksekusi DrawIndexedPrimitive asli
    *outHr = g_origDIP(dev, Type, BaseVertexIndex, MinVertexIndex, NumVertices, startIndex, primCount);

    // 8. Kembalikan seluruh state ke kondisi semula
    if (g_cfg.disablePixelShader && origPS)  dev->SetPixelShader(origPS);
    if (g_cfg.disableVertexShader && origVS) dev->SetVertexShader(origVS);

    if (g_cfg.fixTSS0) {
        dev->SetTextureStageState(0, D3DTSS_COLOROP, origCOP0);
        dev->SetTextureStageState(0, D3DTSS_COLORARG1, origCA1_0);
        dev->SetTextureStageState(0, D3DTSS_COLORARG2, origCA2_0);
        dev->SetTextureStageState(0, D3DTSS_ALPHAOP, origAOP0);
        dev->SetTextureStageState(0, D3DTSS_ALPHAARG1, origAA1_0);
        dev->SetTextureStageState(0, D3DTSS_ALPHAARG2, origAA2_0);
    }
    if (g_cfg.disableTSS1) {
        dev->SetTextureStageState(1, D3DTSS_COLOROP, origCOP1);
        dev->SetTextureStageState(1, D3DTSS_ALPHAOP, origAOP1);
    }
    if (g_cfg.fixAlphaTest) {
        dev->SetRenderState(D3DRS_ALPHATESTENABLE, origAT);
        dev->SetRenderState(D3DRS_ALPHAREF, origARef);
        dev->SetRenderState(D3DRS_ALPHAFUNC, origAFunc);
    }
    if (g_cfg.fixAlphaBlend) {
        dev->SetRenderState(D3DRS_ALPHABLENDENABLE, origAB);
        dev->SetRenderState(D3DRS_SRCBLEND, origSB);
        dev->SetRenderState(D3DRS_DESTBLEND, origDB);
    }
    if (g_cfg.fixCullMode) {
        dev->SetRenderState(D3DRS_CULLMODE, origCull);
    }

    if (origPS) origPS->Release();
    if (origVS) origVS->Release();
    return true;
}

static HRESULT STDMETHODCALLTYPE Hooked_DIP(
    IDirect3DDevice9* self,
    D3DPRIMITIVETYPE Type,
    INT BaseVertexIndex,
    UINT MinVertexIndex,
    UINT NumVertices,
    UINT startIndex,
    UINT primCount
) {
    if (!g_origDIP) return D3DERR_INVALIDCALL;

    if (InterlockedIncrement(&g_inHook) > 1) {
        HRESULT hr = g_origDIP(self, Type, BaseVertexIndex, MinVertexIndex, NumVertices, startIndex, primCount);
        InterlockedDecrement(&g_inHook);
        return hr;
    }

    HRESULT hr = S_OK;
    if (!CheckAndFixDraw(self, Type, BaseVertexIndex, MinVertexIndex, NumVertices, startIndex, primCount, &hr)) {
        hr = g_origDIP(self, Type, BaseVertexIndex, MinVertexIndex, NumVertices, startIndex, primCount);
    }

    InterlockedDecrement(&g_inHook);
    return hr;
}

static bool InstallVTableHook(IDirect3DDevice9* dev) {
    if (!IsReadablePtr(dev, sizeof(void*))) return false;
    void** vtbl = *(void***)dev;
    if (!IsReadablePtr(vtbl, (VTABLE_IDX_DIP + 1) * sizeof(void*))) return false;

    void* cur = vtbl[VTABLE_IDX_DIP];
    if (cur == (void*)&Hooked_DIP) return true;
    if (!cur) return false;

    DWORD oldProt = 0;
    if (!VirtualProtect(&vtbl[VTABLE_IDX_DIP], sizeof(void*), PAGE_READWRITE, &oldProt)) {
        LogMsg("ERR: VirtualProtect gagal pada vtable[82], err=%lu", GetLastError());
        return false;
    }
    g_origDIP = (DrawIndexedPrimitive_t)cur;
    vtbl[VTABLE_IDX_DIP] = (void*)&Hooked_DIP;
    VirtualProtect(&vtbl[VTABLE_IDX_DIP], sizeof(void*), oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), &vtbl[VTABLE_IDX_DIP], sizeof(void*));
    g_hookedVTable = vtbl;

    char desc[128] = {0};
    DescribeAddress((const void*)g_origDIP, desc, sizeof(desc));
    LogMsg("OK: Hook terpasang di dev=0x%p vtbl=0x%p oDIP=%s", dev, vtbl, desc);
    return true;
}

static DWORD WINAPI InitThread(LPVOID) {
    // Load INI dan reset log di thread terpisah (hindari I/O di dalam loader lock DllMain)
    LoadConfig();
    if (g_cfg.enableLog && g_logPath[0]) {
        FILE* f = std::fopen(g_logPath, "w");
        if (f) std::fclose(f);
    }

    if (g_cfg.hookDelayMs > 0) Sleep(g_cfg.hookDelayMs);

    LogMsg("mattext_fix start | DevicePtrAddr=0x%lX Enabled=%d",
           (unsigned long)g_cfg.devicePtrAddr, g_cfg.enabled);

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

    if (!InstallVTableHook(dev)) return 0;

    if (g_cfg.rehookIfChanged) {
        while (true) {
            Sleep(2000);
            if (!IsReadablePtr((const void*)(SIZE_T)g_cfg.devicePtrAddr, sizeof(void*))) continue;
            IDirect3DDevice9* curDev = *(IDirect3DDevice9**)(SIZE_T)g_cfg.devicePtrAddr;
            if (!curDev || !IsReadablePtr(curDev, sizeof(void*))) continue;
            void** vtbl = *(void***)curDev;
            if (IsReadablePtr(vtbl, (VTABLE_IDX_DIP + 1) * sizeof(void*)) &&
                vtbl[VTABLE_IDX_DIP] != (void*)&Hooked_DIP) {
                LogMsg("INFO: vtable[82] berubah, memasang ulang hook...");
                InstallVTableHook(curDev);
            }
        }
    }
    return 0;
}

static void InitPaths(HMODULE hMod) {
    char path[MAX_PATH] = {0};
    GetModuleFileNameA(hMod, path, MAX_PATH);
    char* slash = std::strrchr(path, '\\');
    if (slash) {
        *slash = '\0';
        std::snprintf(g_moduleDir, sizeof(g_moduleDir), "%s", path);
    } else {
        std::snprintf(g_moduleDir, sizeof(g_moduleDir), ".");
    }
    std::snprintf(g_iniPath, sizeof(g_iniPath), "%s\\mattext_fix.ini", g_moduleDir);
    std::snprintf(g_logPath, sizeof(g_logPath), "%s\\mattext_fix.log", g_moduleDir);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        InitializeCriticalSection(&g_logCs);
        g_logCsInit = true;
        InitPaths(hModule);
        HANDLE hThread = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH && lpReserved == nullptr) {
        if (g_hookedVTable && g_origDIP && IsReadablePtr(g_hookedVTable, (VTABLE_IDX_DIP + 1) * sizeof(void*))) {
            if (g_hookedVTable[VTABLE_IDX_DIP] == (void*)&Hooked_DIP) {
                DWORD oldProt = 0;
                if (VirtualProtect(&g_hookedVTable[VTABLE_IDX_DIP], sizeof(void*), PAGE_READWRITE, &oldProt)) {
                    g_hookedVTable[VTABLE_IDX_DIP] = (void*)g_origDIP;
                    VirtualProtect(&g_hookedVTable[VTABLE_IDX_DIP], sizeof(void*), oldProt, &oldProt);
                }
            }
        }
        if (g_logCsInit) {
            DeleteCriticalSection(&g_logCs);
            g_logCsInit = false;
        }
    }
    return TRUE;
}
