// mattext_diag.cpp v2.8
// MSVC x86: cl /LD /O2 /EHsc /MT mattext_diag.cpp /Fe:mattext_diag.asi /link user32.lib

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <d3d9.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdarg>
#include <cerrno>

#if defined(_MSC_VER)
#include <intrin.h>
#pragma intrinsic(_ReturnAddress)
#define GET_RETADDR() _ReturnAddress()
#else
#define GET_RETADDR() __builtin_return_address(0)
#endif

static const GUID kIID_IDirect3DTexture9 = {
    0x85c31227, 0x3de5, 0x4f00,
    { 0x9b, 0x3a, 0xf1, 0x1a, 0xc3, 0x8c, 0x18, 0xb5 }
};

// ============================================================================
// Konstanta
// ============================================================================
static const uintptr_t GTA_DEVICE_ADDR      = 0xC97C28;
static const int MAX_HOOKS                  = 8;
static const int MAX_SB_HOOKS               = 8;
static const int MAX_MODS                   = 160;
static const int MAX_EXEC_RANGES            = 4;
static const int MAX_RT                     = 64;
static const int MAX_CT                     = 64;
static const int MAX_SB_INFO                = 256;
static const int MAX_SB_CALLERS             = 32;
static const int MAX_ST_RING                = 512;
static const int MAX_SB_RING                = 64;
static const int MAX_DIP_EV                 = 48;
static const int MAX_WATCH_EV               = 32;
static const int MAX_UNCOMP                 = 64;
static const int MAX_BYP                    = 32;
static const int MAX_DX                     = 48;
static const int MAX_DUMPED_TEX             = 128;
static const int MAX_RT_DIP_DET             = 32;
static const int MAX_STACK                  = 6;

// ============================================================================
// Typedefs D3D9
// ============================================================================
typedef HRESULT (STDMETHODCALLTYPE *FnPresent)(
    IDirect3DDevice9*, const RECT*, const RECT*, HWND, const RGNDATA*);
typedef HRESULT (STDMETHODCALLTYPE *FnCreateTexture)(
    IDirect3DDevice9*, UINT, UINT, UINT, DWORD, D3DFORMAT, D3DPOOL, IDirect3DTexture9**, HANDLE*);
typedef HRESULT (STDMETHODCALLTYPE *FnSetRenderTarget)(
    IDirect3DDevice9*, DWORD, IDirect3DSurface9*);
typedef HRESULT (STDMETHODCALLTYPE *FnEndScene)(IDirect3DDevice9*);
typedef HRESULT (STDMETHODCALLTYPE *FnCreateStateBlock)(
    IDirect3DDevice9*, D3DSTATEBLOCKTYPE, IDirect3DStateBlock9**);
typedef HRESULT (STDMETHODCALLTYPE *FnEndStateBlock)(
    IDirect3DDevice9*, IDirect3DStateBlock9**);
typedef HRESULT (STDMETHODCALLTYPE *FnSetTexture)(
    IDirect3DDevice9*, DWORD, IDirect3DBaseTexture9*);
typedef HRESULT (STDMETHODCALLTYPE *FnDP)(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnDIP)(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, INT, UINT, UINT, UINT, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnDPUP)(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, const void*, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnDIPUP)(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, UINT, UINT, UINT, const void*, D3DFORMAT, const void*, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnSBNoArg)(IDirect3DStateBlock9*);

// ============================================================================
// TLS
// ============================================================================
static DWORD g_tlsStDepth  = TLS_OUT_OF_INDEXES;
static DWORD g_tlsRtDepth  = TLS_OUT_OF_INDEXES;
static DWORD g_tlsDipDepth = TLS_OUT_OF_INDEXES;
static DWORD g_tlsInSB     = TLS_OUT_OF_INDEXES;
static DWORD g_tlsInDump   = TLS_OUT_OF_INDEXES;

static int GetTlsInt(DWORD slot) {
    if (slot == TLS_OUT_OF_INDEXES) return 0;
    return (int)(intptr_t)TlsGetValue(slot);
}
static void SetTlsInt(DWORD slot, int v) {
    if (slot == TLS_OUT_OF_INDEXES) return;
    TlsSetValue(slot, (LPVOID)(intptr_t)v);
}

struct ScopedTls {
    DWORD slot;
    explicit ScopedTls(DWORD s) : slot(s) { SetTlsInt(slot, GetTlsInt(slot) + 1); }
    ~ScopedTls() { SetTlsInt(slot, GetTlsInt(slot) - 1); }
};

// ============================================================================
// Structs
// ============================================================================
struct ExecRange {
    uintptr_t start;
    uintptr_t end;
};

struct ModInfo {
    uintptr_t base;
    uintptr_t end;
    int execCount;
    ExecRange exec[MAX_EXEC_RANGES];
    char name[48];
};

struct HookSlot {
    bool used;
    IDirect3DDevice9* dev;
    void** vtbl;
    volatile LONG esHits;
    volatile LONG prHits;
    volatile LONG ctTotal;
    volatile LONG rtTotal;
    // Per-frame counters
    int fST, fDirST, fDP, fDIP, fDPUP, fDIPUP, fCSB, fESB, fRT;
    // Owners
    char prMod[32], ctMod[32], rtMod[32], esMod[32], stMod[32], dipMod[32], csbMod[32], esbMod[32];
    // Original vtable pointers
    FnPresent          origPR;
    FnCreateTexture    origCT;
    FnSetRenderTarget  origRT;
    FnEndScene         origES;
    FnCreateStateBlock origCSB;
    FnEndStateBlock    origESB;
    FnSetTexture       origST;
    FnDP               origDP;
    FnDIP              origDIP;
    FnDPUP             origDPUP;
    FnDIPUP            origDIPUP;
    void* ourPR;
    void* ourES;
};

struct SbVtblSlot {
    bool used;
    void** vtbl;
    char mod[32];
    FnSBNoArg origCapture;
    FnSBNoArg origApply;
};

struct SbInfo {
    IDirect3DStateBlock9* sb;
    int type;
    int createHook;
    uintptr_t createCaller;
    char createMod[32];
};

struct SbCallerStat {
    bool used;
    uintptr_t caller;
    int type;
    char sbMod[32];
    int calls;
    int tex0Changes;
    int targetHits;
};

struct TexMeta {
    bool valid;
    UINT w, h, levels;
    DWORD usage;
    D3DFORMAT fmt;
    D3DPOOL pool;
};

struct BmpStats {
    bool saved;
    HRESULT hr;
    int diffRgb;
    int aMin, aMax;
    int blk, wht;
    char tag[12];
    char path[128];
};

struct DumpedTexRec {
    void* texPtr;
    BmpStats stats;
};

struct RtEntry {
    void* ptr;
    UINT w, h;
    D3DFORMAT fmt;
    DWORD usage;
    D3DPOOL pool;
    unsigned int rtMask;
    int hits;
    DWORD lastTick;
    uintptr_t rtCal;
    uintptr_t stack[MAX_STACK];
    int stackLen;
    int inST;
    unsigned int stMask, dirMask;
    int inDet, detByp, detCalls, detInSB;
    int detStage;
    uintptr_t detCal;
    int inDIP;
    unsigned int dipHookMask;
    int dipCalls, dipStage;
    uintptr_t dipCal;
};

struct CtEntry {
    void* ptr;
    UINT w, h, levels;
    D3DFORMAT fmt;
    DWORD usage;
    D3DPOOL pool;
    int hookIdx;
    DWORD tick;
    uintptr_t caller;
    uintptr_t stack[MAX_STACK];
    int stackLen;
};

struct StRingEntry {
    DWORD frameNo;
    DWORD tick;
    char src[10];
    int inSB;
    DWORD stage;
    void* texPtr;
    TexMeta meta;
    uintptr_t caller;
};

struct SbRingEntry {
    DWORD frameNo;
    void* sbPtr;
    char sbMod[32];
    int sbType;
    void* oldTex0;
    void* newTex0;
    void* newTex1;
    TexMeta meta0;
    TexMeta meta1;
    uintptr_t caller;
    uintptr_t stack[MAX_STACK];
    int stackLen;
    bool targetHit;
};

struct DiagDrawState {
    DWORD rsAlphaBlend, rsSrcBlend, rsDestBlend;
    DWORD rsAlphaTest, rsAlphaRef, rsAlphaFunc;
    DWORD rsZEnable, rsZWrite, rsCull, rsLighting, rsFog, rsTexFactor;
    DWORD tss0ColorOp, tss0ColorArg1, tss0ColorArg2;
    DWORD tss0AlphaOp, tss0AlphaArg1, tss0AlphaArg2;
    DWORD tss0TexCoordIdx, tss0TTFlags;
    DWORD tss1ColorOp, tss1AlphaOp;
    DWORD fvf;
    bool hasPS, hasVS;
    void* psPtr;
    void* vsPtr;
    void* rt0Ptr;
    UINT rt0W, rt0H;
    D3DFORMAT rt0Fmt;
    void* texPtr[2];
    TexMeta texMeta[2];
};

struct DipEvent {
    bool used;
    const char* kind;
    int hookIdx;
    int dipDepth;
    DWORD stage;
    void* texPtr;
    TexMeta meta;
    int rtIdx;
    int calls;
    int primType;
    UINT primCount;
    UINT numVerts;
    uintptr_t caller;
    uintptr_t stack[MAX_STACK];
    int stackLen;
    DiagDrawState ds;
};

struct WatchEvent {
    bool used;
    const char* kind;
    int hookIdx;
    uintptr_t caller;
    DWORD rva;
    int calls;
    int primType;
    UINT primCount;
    UINT numVerts;
    uintptr_t stack[MAX_STACK];
    int stackLen;
    DiagDrawState ds;
};

struct UncompEntry {
    void* ptr;
    unsigned int hookMask, dirMask;
    DWORD stage;
    int calls;
    TexMeta meta;
    bool hasPS, hasVS;
    int rtIdx;
};

struct BypEntry {
    void* ptr;
    DWORD stage;
    int calls;
    int inSB;
    TexMeta meta;
    int rtIdx;
    uintptr_t caller;
};

struct DxEntry {
    void* ptr;
    DWORD stage;
    int calls;
    TexMeta meta;
    bool hasPS, hasVS;
    uintptr_t caller;
    int hookIdx;
};

struct RtDipDetEntry {
    int rtIdx;
    void* ptr;
    DWORD stage;
    int hookIdx;
    int calls;
    bool hasPS, hasVS;
    uintptr_t caller;
};

// ============================================================================
// Global state
// ============================================================================
static CRITICAL_SECTION g_cs;
static HMODULE g_selfMod = nullptr;

static ModInfo g_mods[MAX_MODS];
static int g_modCount = 0;
static DWORD g_lastModRefresh = 0;

static HookSlot g_hooks[MAX_HOOKS];
static int g_hookCount = 0;
static volatile LONG g_activeHook = -1;
static IDirect3DDevice9* g_activeDev = nullptr;

static IDirect3DDevice9* g_d3d9Dev = nullptr;
static void** g_d3d9OrigVtbl = nullptr;

static SbVtblSlot g_sbHooks[MAX_SB_HOOKS];
static int g_sbHookCount = 0;
static SbInfo g_sbInfos[MAX_SB_INFO];
static int g_sbInfoHead = 0;

static FnSetTexture g_origRealST = nullptr;
static bool g_detStOk = false;
static char g_detStPad[8] = "-";
static char g_detStInfo[96] = "not-installed";

static FnSetRenderTarget g_origRealRT = nullptr;
static bool g_detRtOk = false;
static char g_detRtPad[8] = "-";
static char g_detRtInfo[96] = "not-installed";

static RtEntry g_rtList[MAX_RT];
static int g_rtCount = 0;

static CtEntry g_ctList[MAX_CT];
static int g_ctCount = 0;
static int g_ctHead = 0;

static StRingEntry g_stRing[MAX_ST_RING];
static int g_stRingHead = 0;
static int g_stRingCount = 0;

static SbRingEntry g_sbRing[MAX_SB_RING];
static int g_sbRingHead = 0;
static int g_sbRingCount = 0;

static volatile LONG g_sbApplyAllTime = 0;
static volatile LONG g_sbApplyChangedAllTime = 0;
static volatile LONG g_sbApplyTargetAllTime = 0;
static volatile LONG g_sbCapAllTime = 0;

// State machine: 0=idle, 1=armed, 4=resetting, 2=recording, 3=finalizing
static volatile LONG g_dumpState = 0;
static volatile LONG g_finalizing = 0;
static DWORD g_dumpReqTick = 0;
static DWORD g_lastEsTick = 0;
static DWORD g_frameNo = 0;
static int g_dumpSeq = 0;
static int g_stripMode = 0;

static int g_detTotal = 0, g_detBypass = 0, g_detNull = 0, g_detInSB = 0;
static int g_detRtHits = 0, g_detRtByp = 0;
static int g_mode3DropsDet = 0, g_mode3DropsHk = 0;
static int g_dipInspectedOuter = 0, g_dipInspectedAll = 0;
static int g_skipFloat = 0, g_skipNonTex = 0, g_skipQI = 0, g_skipDesc = 0;
static int g_rtSetTexMatches = 0;
static int g_sbApplyFrame = 0, g_sbApplyChangedFrame = 0, g_sbApplyTargetFrame = 0, g_sbCapFrame = 0;
static int g_watchCount35731B = 0, g_watchCount3FA351 = 0;

static SbCallerStat g_sbCallers[MAX_SB_CALLERS];
static int g_sbCallerCount = 0;

static DipEvent g_dipEv[MAX_DIP_EV];
static int g_dipEvCount = 0;

static WatchEvent g_watchEv[MAX_WATCH_EV];
static int g_watchEvCount = 0;

static UncompEntry g_uncomp[MAX_UNCOMP];
static int g_uncompCount = 0;

static BypEntry g_byp[MAX_BYP];
static int g_bypCount = 0;

static DxEntry g_dx[MAX_DX];
static int g_dxCount = 0;

static RtDipDetEntry g_rtDipDet[MAX_RT_DIP_DET];
static int g_rtDipDetCount = 0;

static DumpedTexRec g_dumpedTex[MAX_DUMPED_TEX];
static int g_dumpedTexCount = 0;
static int g_dipBmpSeq = 0;
static int g_dx128x16Dumped = 0;
static int g_dxtCount = 0;

// Forward declarations for thunk comparison


// ============================================================================
// Utility & Logging
// ============================================================================
static void EnsureDumpDir() {
    CreateDirectoryA("mattext_dump", nullptr);
}

static void StartupLog(const char* fmt, ...) {
    EnsureDumpDir();
    FILE* f = fopen("mattext_dump\\startup.txt", "a");
    if (!f) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    fprintf(f, "[%02u:%02u:%02u.%03u] ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fprintf(f, "\n");
    fclose(f);
}

static IDirect3DDevice9* SafeReadGameDev() {
    __try {
        IDirect3DDevice9* d = *(IDirect3DDevice9**)GTA_DEVICE_ADDR;
        if (!d) return nullptr;
        void** v = *(void***)d;
        if (!v || !v[42]) return nullptr;
        return d;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

static void* SafeReadSlot(void** vtbl, int slot) {
    __try {
        if (!vtbl) return nullptr;
        return vtbl[slot];
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

static bool IsFloatFmt(D3DFORMAT fmt) {
    unsigned int v = (unsigned int)fmt;
    return (v >= 111 && v <= 116);
}

static bool IsFourCC(D3DFORMAT fmt) {
    return ((unsigned int)fmt > 0x00FFFFFFu);
}

static bool IsDumpableFmt(D3DFORMAT fmt) {
    return (fmt == D3DFMT_A8R8G8B8 || fmt == D3DFMT_X8R8G8B8);
}

static void FormatFmt(D3DFORMAT fmt, char* out, size_t sz) {
    unsigned int v = (unsigned int)fmt;
    if (IsFourCC(fmt)) {
        char c0 = (char)(v & 0xFF);
        char c1 = (char)((v >> 8) & 0xFF);
        char c2 = (char)((v >> 16) & 0xFF);
        char c3 = (char)((v >> 24) & 0xFF);
        if (c0 >= 32 && c0 < 127 && c1 >= 32 && c1 < 127 && c2 >= 32 && c2 < 127 && c3 >= 32 && c3 < 127) {
            snprintf(out, sz, "%c%c%c%c", c0, c1, c2, c3);
            return;
        }
        snprintf(out, sz, "0x%08X", v);
        return;
    }
    snprintf(out, sz, "%u", v);
}

static const char* PoolName(D3DPOOL p) {
    switch (p) {
        case D3DPOOL_DEFAULT:   return "DEF";
        case D3DPOOL_MANAGED:   return "MAN";
        case D3DPOOL_SYSTEMMEM: return "SYS";
        case D3DPOOL_SCRATCH:   return "SCR";
        default: return "?";
    }
}

static const char* SbTypeName(int t) {
    switch (t) {
        case 1: return "ALL";
        case 2: return "PS";
        case 3: return "VS";
        case 99: return "EndSB";
        default: return "?";
    }
}

static const char* PrimTypeName(int pt) {
    switch (pt) {
        case D3DPT_POINTLIST:     return "PT";
        case D3DPT_LINELIST:      return "LL";
        case D3DPT_LINESTRIP:     return "LS";
        case D3DPT_TRIANGLELIST:  return "TL";
        case D3DPT_TRIANGLESTRIP: return "TS";
        case D3DPT_TRIANGLEFAN:   return "TF";
        default: return "?";
    }
}

static bool IsTargetMatTextSize(UINT w, UINT h) {
    return (w == 512 && h == 128) || (w == 512 && h == 256) || (w == 128 && h == 64);
}

static bool IsWatchTexSize(UINT w, UINT h) {
    return IsTargetMatTextSize(w, h) || (w == 128 && h == 16);
}

static bool IsRtCandidate(const TexMeta& m) {
    if (!m.valid || IsFloatFmt(m.fmt)) return false;
    if (m.w < 16 || m.h < 16 || m.w > 1024 || m.h > 1024) return false;
    return ((m.usage & D3DUSAGE_RENDERTARGET) != 0);
}

static bool IsStRingTarget(const TexMeta& m, int rtIdx, int ctIdx) {
    if (!m.valid || IsFloatFmt(m.fmt)) return false;
    if (rtIdx >= 0 || ctIdx >= 0) return true;
    if (IsTargetMatTextSize(m.w, m.h)) return true;
    if ((m.usage & D3DUSAGE_RENDERTARGET) != 0 && m.w <= 1024 && m.h <= 1024) return true;
    return false;
}

static void MaskToStr(unsigned int mask, char* out, size_t sz) {
    if (!mask) {
        snprintf(out, sz, "-");
        return;
    }
    size_t pos = 0;
    if (pos < sz) out[pos++] = 'h';
    for (int i = 0; i < MAX_HOOKS && pos + 1 < sz; i++) {
        if (mask & (1u << i)) out[pos++] = (char)('0' + i);
    }
    out[pos] = '\0';
}

// ============================================================================
// Module cache & SEH-safe call stack walker
// ============================================================================
static void RefreshModules(bool force) {
    EnterCriticalSection(&g_cs);
    DWORD now = GetTickCount();
    if (!force && g_modCount > 0 && (now - g_lastModRefresh) < 2000) {
        LeaveCriticalSection(&g_cs);
        return;
    }
    g_lastModRefresh = now;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) {
        LeaveCriticalSection(&g_cs);
        return;
    }

    MODULEENTRY32 me;
    memset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);

    int count = 0;
    if (Module32First(snap, &me)) {
        do {
            if (count >= MAX_MODS) break;
            ModInfo& mi = g_mods[count];
            mi.base = (uintptr_t)me.modBaseAddr;
            mi.end  = mi.base + (uintptr_t)me.modBaseSize;
            mi.execCount = 0;
            snprintf(mi.name, sizeof(mi.name), "%s", me.szModule);

            IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)mi.base;
            if (me.modBaseSize >= sizeof(IMAGE_DOS_HEADER) && dos->e_magic == IMAGE_DOS_SIGNATURE) {
                if ((uintptr_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) <= me.modBaseSize) {
                    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(mi.base + dos->e_lfanew);
                    if (nt->Signature == IMAGE_NT_SIGNATURE) {
                        IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
                        WORD nSec = nt->FileHeader.NumberOfSections;
                        if (nSec > 64) nSec = 64;
                        uintptr_t secEndLimit = mi.base + me.modBaseSize;
                        if ((uintptr_t)(sec + nSec) <= secEndLimit) {
                            for (WORD s = 0; s < nSec && mi.execCount < MAX_EXEC_RANGES; s++) {
                                if (sec[s].Characteristics & IMAGE_SCN_MEM_EXECUTE) {
                                    DWORD vsize = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
                                    uintptr_t rs = mi.base + sec[s].VirtualAddress;
                                    uintptr_t re = rs + vsize;
                                    if (re > mi.end) re = mi.end;
                                    if (rs >= mi.base && rs < re) {
                                        mi.exec[mi.execCount].start = rs;
                                        mi.exec[mi.execCount].end   = re;
                                        mi.execCount++;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            count++;
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
    g_modCount = count;
    LeaveCriticalSection(&g_cs);
}

static const ModInfo* FindModule(uintptr_t addr) {
    for (int i = 0; i < g_modCount; i++) {
        if (addr >= g_mods[i].base && addr < g_mods[i].end) return &g_mods[i];
    }
    return nullptr;
}

static void FormatOwnerMod(void* addr, char* out, size_t sz) {
    uintptr_t a = (uintptr_t)addr;
    const ModInfo* mi = FindModule(a);
    if (!mi) {
        RefreshModules(true);
        mi = FindModule(a);
    }
    if (mi) snprintf(out, sz, "%s", mi->name);
    else snprintf(out, sz, "0x%08X", (unsigned int)a);
}

static void FormatAddr(uintptr_t addr, char* out, size_t sz) {
    if (!addr) {
        snprintf(out, sz, "-");
        return;
    }
    const ModInfo* mi = FindModule(addr);
    if (mi) {
        snprintf(out, sz, "%s+0x%X", mi->name, (unsigned int)(addr - mi->base));
    } else {
        snprintf(out, sz, "0x%08X", (unsigned int)addr);
    }
}

static bool IsSelfAddr(uintptr_t addr) {
    if (!g_selfMod) return false;
    const ModInfo* mi = FindModule(addr);
    return (mi && mi->base == (uintptr_t)g_selfMod);
}

static bool IsExecAddr(uintptr_t addr, uintptr_t* outRangeStart) {
    const ModInfo* mi = FindModule(addr);
    if (!mi) return false;
    for (int i = 0; i < mi->execCount; i++) {
        if (addr >= mi->exec[i].start && addr < mi->exec[i].end) {
            if (outRangeStart) *outRangeStart = mi->exec[i].start;
            return true;
        }
    }
    return false;
}

static bool IsValidCallSite(uintptr_t ret) {
    uintptr_t rs = 0;
    if (!IsExecAddr(ret, &rs)) return false;
    const uint8_t* p = (const uint8_t*)ret;
    if (ret >= rs + 5 && p[-5] == 0xE8) return true;
    if (ret >= rs + 2 && p[-2] == 0xFF) {
        uint8_t m = p[-1];
        if ((m & 0xF8) == 0xD0) return true;
        if ((m & 0xF8) == 0x10 && (m & 0x07) != 4 && (m & 0x07) != 5) return true;
    }
    if (ret >= rs + 3 && p[-3] == 0xFF) {
        uint8_t m = p[-2];
        if (m == 0x14) return true;
        if ((m & 0xF8) == 0x50 && (m & 0x07) != 4) return true;
    }
    if (ret >= rs + 4 && p[-4] == 0xFF && p[-3] == 0x54) return true;
    if (ret >= rs + 6 && p[-6] == 0xFF) {
        uint8_t m = p[-5];
        if (m == 0x15) return true;
        if ((m & 0xF8) == 0x90 && (m & 0x07) != 4) return true;
    }
    if (ret >= rs + 7 && p[-7] == 0xFF && p[-6] == 0x94) return true;
    return false;
}

static bool SafeIsValidCallSite(uintptr_t ret) {
    __try {
        return IsValidCallSite(ret);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static int CaptureCallStackInner(void* directRet, uintptr_t* outFrames, int maxFrames) {
    int count = 0;
    uintptr_t d = (uintptr_t)directRet;
    if (d && !IsSelfAddr(d) && FindModule(d)) {
        outFrames[count++] = d;
    }

    uintptr_t anchor = 0;
    uintptr_t* sp = &anchor;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(sp, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT) {
        return count;
    }
    uintptr_t stackEnd = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    int maxScan = 320;
    for (int i = 1; i < maxScan && count < maxFrames; i++) {
        uintptr_t addrSlot = (uintptr_t)(sp + i);
        if (addrSlot + sizeof(uintptr_t) > stackEnd) break;
        uintptr_t cand = sp[i];
        if (cand < 0x00400000u || cand >= 0x7FFF0000u) continue;
        if (IsSelfAddr(cand)) continue;
        if (!SafeIsValidCallSite(cand)) continue;
        if (count > 0 && outFrames[count - 1] == cand) continue;
        outFrames[count++] = cand;
    }
    return count;
}

static int SafeCaptureCallStack(void* directRet, uintptr_t* outFrames, int maxFrames) {
    __try {
        return CaptureCallStackInner(directRet, outFrames, maxFrames);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

static void FormatStack(const uintptr_t* frames, int len, char* out, size_t sz) {
    if (len <= 0) {
        snprintf(out, sz, "-");
        return;
    }
    size_t pos = 0;
    out[0] = '\0';
    for (int i = 0; i < len && pos + 8 < sz; i++) {
        char buf[64];
        FormatAddr(frames[i], buf, sizeof(buf));
        int n = snprintf(out + pos, sz - pos, "%s%s", (i > 0 ? " <- " : ""), buf);
        if (n <= 0) break;
        if ((size_t)n >= sz - pos) {
            pos = sz - 1;
            break;
        }
        pos += (size_t)n;
    }
}

// ============================================================================
// Tracking lookups & SEH-safe texture metadata
// ============================================================================
static int FindRt(void* ptr) {
    for (int i = 0; i < g_rtCount; i++) {
        if (g_rtList[i].ptr == ptr) return i;
    }
    return -1;
}

static int FindCt(void* ptr) {
    for (int i = 0; i < g_ctCount; i++) {
        if (g_ctList[i].ptr == ptr) return i;
    }
    return -1;
}

static bool GetTexMetaInner(IDirect3DBaseTexture9* baseTex, TexMeta& m, IDirect3DTexture9** outTex2D) {
    memset(&m, 0, sizeof(m));
    if (outTex2D) *outTex2D = nullptr;
    if (!baseTex) return false;
    if (baseTex->GetType() != D3DRTYPE_TEXTURE) {
        g_skipNonTex++;
        return false;
    }
    IDirect3DTexture9* tex = nullptr;
    if (FAILED(baseTex->QueryInterface(kIID_IDirect3DTexture9, (void**)&tex)) || !tex) {
        g_skipQI++;
        return false;
    }
    D3DSURFACE_DESC desc;
    memset(&desc, 0, sizeof(desc));
    if (FAILED(tex->GetLevelDesc(0, &desc))) {
        g_skipDesc++;
        tex->Release();
        return false;
    }
    m.valid  = true;
    m.w      = desc.Width;
    m.h      = desc.Height;
    m.levels = tex->GetLevelCount();
    m.usage  = desc.Usage;
    m.fmt    = desc.Format;
    m.pool   = desc.Pool;
    if (outTex2D) *outTex2D = tex;
    else tex->Release();
    return true;
}

static bool SafeGetTexMeta(IDirect3DBaseTexture9* baseTex, TexMeta& m, IDirect3DTexture9** outTex2D) {
    __try {
        return GetTexMetaInner(baseTex, m, outTex2D);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        memset(&m, 0, sizeof(m));
        if (outTex2D) *outTex2D = nullptr;
        return false;
    }
}

// ============================================================================
// BMP Dumper (SEH-safe + D3DUSAGE_RENDERTARGET guard)
// ============================================================================
static int FindDumpedTex(void* texPtr) {
    for (int i = 0; i < g_dumpedTexCount; i++) {
        if (g_dumpedTex[i].texPtr == texPtr) return i;
    }
    return -1;
}

static bool DumpTextureToBmp(IDirect3DTexture9* tex, const TexMeta& meta, const char* path, BmpStats& out) {
    memset(&out, 0, sizeof(out));
    out.aMin = 255;
    out.aMax = 0;
    snprintf(out.path, sizeof(out.path), "%s", path);
    snprintf(out.tag, sizeof(out.tag), "ERR");
    if (!tex || !meta.valid || !IsDumpableFmt(meta.fmt) || meta.w == 0 || meta.h == 0) {
        out.hr = E_INVALIDARG;
        return false;
    }
    if (meta.pool == D3DPOOL_DEFAULT && (meta.usage & D3DUSAGE_RENDERTARGET) == 0) {
        out.hr = D3DERR_INVALIDCALL;
        snprintf(out.tag, sizeof(out.tag), "NORT");
        return false;
    }

    int prevTls = GetTlsInt(g_tlsInDump);
    SetTlsInt(g_tlsInDump, prevTls + 1);
    EnsureDumpDir();

    IDirect3DSurface9* srcSurf = nullptr;
    IDirect3DSurface9* sysSurf = nullptr;
    IDirect3DDevice9* texDev = nullptr;
    D3DLOCKED_RECT lr;
    memset(&lr, 0, sizeof(lr));
    bool lockedDirect = false;
    bool lockedSys = false;

    HRESULT hr = S_OK;
    if (meta.pool == D3DPOOL_DEFAULT) {
        hr = tex->GetDevice(&texDev);
        if (SUCCEEDED(hr) && texDev) hr = tex->GetSurfaceLevel(0, &srcSurf);
        if (SUCCEEDED(hr) && srcSurf) {
            hr = texDev->CreateOffscreenPlainSurface(meta.w, meta.h, meta.fmt, D3DPOOL_SYSTEMMEM, &sysSurf, nullptr);
        }
        if (SUCCEEDED(hr) && sysSurf) hr = texDev->GetRenderTargetData(srcSurf, sysSurf);
        if (SUCCEEDED(hr) && sysSurf) {
            hr = sysSurf->LockRect(&lr, nullptr, D3DLOCK_READONLY);
            if (SUCCEEDED(hr)) lockedSys = true;
        }
        if (FAILED(hr) || !lockedSys) {
            if (sysSurf) sysSurf->Release();
            if (srcSurf) srcSurf->Release();
            if (texDev) texDev->Release();
            SetTlsInt(g_tlsInDump, prevTls);
            out.hr = FAILED(hr) ? hr : E_FAIL;
            return false;
        }
    } else {
        hr = tex->LockRect(0, &lr, nullptr, D3DLOCK_READONLY);
        if (FAILED(hr)) {
            SetTlsInt(g_tlsInDump, prevTls);
            out.hr = hr;
            return false;
        }
        lockedDirect = true;
    }

    FILE* f = fopen(path, "wb");
    if (f) {
        UINT w = meta.w, h = meta.h;
        DWORD imgSize = w * h * 4;
        BITMAPFILEHEADER bfh;
        BITMAPINFOHEADER bih;
        memset(&bfh, 0, sizeof(bfh));
        memset(&bih, 0, sizeof(bih));
        bfh.bfType = 0x4D42;
        bfh.bfOffBits = sizeof(bfh) + sizeof(bih);
        bfh.bfSize = bfh.bfOffBits + imgSize;
        bih.biSize = sizeof(bih);
        bih.biWidth = (LONG)w;
        bih.biHeight = -(LONG)h;
        bih.biPlanes = 1;
        bih.biBitCount = 32;
        bih.biCompression = BI_RGB;
        bih.biSizeImage = imgSize;
        fwrite(&bfh, sizeof(bfh), 1, f);
        fwrite(&bih, sizeof(bih), 1, f);

        const uint8_t* base = (const uint8_t*)lr.pBits;
        for (UINT y = 0; y < h; y++) {
            const uint8_t* row = base + y * (UINT)lr.Pitch;
            fwrite(row, 1, w * 4, f);
            for (UINT x = 0; x < w; x++) {
                uint8_t b = row[x * 4 + 0];
                uint8_t g = row[x * 4 + 1];
                uint8_t r = row[x * 4 + 2];
                uint8_t a = (meta.fmt == D3DFMT_X8R8G8B8) ? 255 : row[x * 4 + 3];
                if (a < out.aMin) out.aMin = a;
                if (a > out.aMax) out.aMax = a;
                int rg = (int)r - (int)g; if (rg < 0) rg = -rg;
                int gb = (int)g - (int)b; if (gb < 0) gb = -gb;
                int rb = (int)r - (int)b; if (rb < 0) rb = -rb;
                if (rg > 8 || gb > 8 || rb > 8) out.diffRgb++;
                if (a > 128) {
                    if (r < 20 && g < 20 && b < 20) out.blk++;
                    if (r > 235 && g > 235 && b > 235) out.wht++;
                }
            }
        }
        fclose(f);
        out.saved = true;
        out.hr = S_OK;
        if (meta.fmt == D3DFMT_X8R8G8B8) snprintf(out.tag, sizeof(out.tag), "XRGB");
        else if (out.aMax == 0) snprintf(out.tag, sizeof(out.tag), "A=0!");
        else if (out.aMin == 255) snprintf(out.tag, sizeof(out.tag), "OPQ");
        else snprintf(out.tag, sizeof(out.tag), "CHK");
    } else {
        out.hr = E_FAIL;
    }

    if (lockedSys) sysSurf->UnlockRect();
    if (lockedDirect) tex->UnlockRect(0);
    if (sysSurf) sysSurf->Release();
    if (srcSurf) srcSurf->Release();
    if (texDev) texDev->Release();
    SetTlsInt(g_tlsInDump, prevTls);
    return out.saved;
}

static bool DumpOnceInner(IDirect3DTexture9* tex, const TexMeta& meta, const char* path, BmpStats& out) {
    int idx = FindDumpedTex((void*)tex);
    if (idx >= 0) {
        out = g_dumpedTex[idx].stats;
        return out.saved;
    }
    bool ok = DumpTextureToBmp(tex, meta, path, out);
    if (g_dumpedTexCount < MAX_DUMPED_TEX) {
        g_dumpedTex[g_dumpedTexCount].texPtr = (void*)tex;
        g_dumpedTex[g_dumpedTexCount].stats = out;
        g_dumpedTexCount++;
    }
    return ok;
}

static bool SafeDumpOnce(IDirect3DTexture9* tex, const TexMeta& meta, const char* path, BmpStats& out) {
    int prev = GetTlsInt(g_tlsInDump);
    __try {
        return DumpOnceInner(tex, meta, path, out);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        SetTlsInt(g_tlsInDump, prev);
        memset(&out, 0, sizeof(out));
        out.hr = (HRESULT)GetExceptionCode();
        snprintf(out.tag, sizeof(out.tag), "AV");
        return false;
    }
}

// ============================================================================
// Snapshot RenderState & TSS
// ============================================================================
static void CaptureDiagDrawStateInner(IDirect3DDevice9* dev, DiagDrawState& ds) {
    memset(&ds, 0, sizeof(ds));
    int prevTls = GetTlsInt(g_tlsInDump);
    SetTlsInt(g_tlsInDump, prevTls + 1);

    dev->GetRenderState(D3DRS_ALPHABLENDENABLE, &ds.rsAlphaBlend);
    dev->GetRenderState(D3DRS_SRCBLEND,         &ds.rsSrcBlend);
    dev->GetRenderState(D3DRS_DESTBLEND,        &ds.rsDestBlend);
    dev->GetRenderState(D3DRS_ALPHATESTENABLE,  &ds.rsAlphaTest);
    dev->GetRenderState(D3DRS_ALPHAREF,         &ds.rsAlphaRef);
    dev->GetRenderState(D3DRS_ALPHAFUNC,        &ds.rsAlphaFunc);
    dev->GetRenderState(D3DRS_ZENABLE,          &ds.rsZEnable);
    dev->GetRenderState(D3DRS_ZWRITEENABLE,     &ds.rsZWrite);
    dev->GetRenderState(D3DRS_CULLMODE,         &ds.rsCull);
    dev->GetRenderState(D3DRS_LIGHTING,         &ds.rsLighting);
    dev->GetRenderState(D3DRS_FOGENABLE,        &ds.rsFog);
    dev->GetRenderState(D3DRS_TEXTUREFACTOR,    &ds.rsTexFactor);

    dev->GetTextureStageState(0, D3DTSS_COLOROP,               &ds.tss0ColorOp);
    dev->GetTextureStageState(0, D3DTSS_COLORARG1,             &ds.tss0ColorArg1);
    dev->GetTextureStageState(0, D3DTSS_COLORARG2,             &ds.tss0ColorArg2);
    dev->GetTextureStageState(0, D3DTSS_ALPHAOP,               &ds.tss0AlphaOp);
    dev->GetTextureStageState(0, D3DTSS_ALPHAARG1,             &ds.tss0AlphaArg1);
    dev->GetTextureStageState(0, D3DTSS_ALPHAARG2,             &ds.tss0AlphaArg2);
    dev->GetTextureStageState(0, D3DTSS_TEXCOORDINDEX,         &ds.tss0TexCoordIdx);
    dev->GetTextureStageState(0, D3DTSS_TEXTURETRANSFORMFLAGS, &ds.tss0TTFlags);
    dev->GetTextureStageState(1, D3DTSS_COLOROP,               &ds.tss1ColorOp);
    dev->GetTextureStageState(1, D3DTSS_ALPHAOP,               &ds.tss1AlphaOp);

    dev->GetFVF(&ds.fvf);

    IDirect3DPixelShader9* ps = nullptr;
    if (SUCCEEDED(dev->GetPixelShader(&ps)) && ps) {
        ds.hasPS = true;
        ds.psPtr = (void*)ps;
        ps->Release();
    }
    IDirect3DVertexShader9* vs = nullptr;
    if (SUCCEEDED(dev->GetVertexShader(&vs)) && vs) {
        ds.hasVS = true;
        ds.vsPtr = (void*)vs;
        vs->Release();
    }

    IDirect3DSurface9* rt0 = nullptr;
    if (SUCCEEDED(dev->GetRenderTarget(0, &rt0)) && rt0) {
        D3DSURFACE_DESC rtd;
        memset(&rtd, 0, sizeof(rtd));
        if (SUCCEEDED(rt0->GetDesc(&rtd))) {
            ds.rt0Ptr = (void*)rt0;
            ds.rt0W   = rtd.Width;
            ds.rt0H   = rtd.Height;
            ds.rt0Fmt = rtd.Format;
        }
        rt0->Release();
    }

    for (DWORD st = 0; st < 2; st++) {
        IDirect3DBaseTexture9* bt = nullptr;
        if (SUCCEEDED(dev->GetTexture(st, &bt)) && bt) {
            ds.texPtr[st] = (void*)bt;
            SafeGetTexMeta(bt, ds.texMeta[st], nullptr);
            bt->Release();
        }
    }
    SetTlsInt(g_tlsInDump, prevTls);
}

static void SafeCaptureDiagDrawState(IDirect3DDevice9* dev, DiagDrawState& ds) {
    int prev = GetTlsInt(g_tlsInDump);
    __try {
        CaptureDiagDrawStateInner(dev, ds);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        SetTlsInt(g_tlsInDump, prev);
    }
}

// ============================================================================
// Ring Buffers & Trackers
// ============================================================================
static void RecordStRing(const char* src, int inSB, DWORD stage, void* texPtr, const TexMeta& meta, uintptr_t caller) {
    StRingEntry& e = g_stRing[g_stRingHead];
    e.frameNo = g_frameNo;
    e.tick    = GetTickCount();
    snprintf(e.src, sizeof(e.src), "%s", src);
    e.inSB    = inSB;
    e.stage   = stage;
    e.texPtr  = texPtr;
    e.meta    = meta;
    e.caller  = caller;
    g_stRingHead = (g_stRingHead + 1) % MAX_ST_RING;
    if (g_stRingCount < MAX_ST_RING) g_stRingCount++;
}

static void TrackCreateTexture(IDirect3DTexture9* tex, UINT w, UINT h, UINT levels, DWORD usage, D3DFORMAT fmt, D3DPOOL pool, int hookIdx, void* retAddr) {
    if (!tex || IsFloatFmt(fmt)) return;
    bool keep = IsTargetMatTextSize(w, h) ||
                ((usage & D3DUSAGE_RENDERTARGET) != 0 && w >= 16 && h >= 16 && w <= 1024 && h <= 1024);
    if (!keep) return;

    EnterCriticalSection(&g_cs);
    int idx = FindCt((void*)tex);
    if (idx < 0) {
        idx = g_ctHead;
        g_ctHead = (g_ctHead + 1) % MAX_CT;
        if (g_ctCount < MAX_CT) g_ctCount++;
    }
    CtEntry& e = g_ctList[idx];
    e.ptr      = (void*)tex;
    e.w        = w;
    e.h        = h;
    e.levels   = levels;
    e.fmt      = fmt;
    e.usage    = usage;
    e.pool     = pool;
    e.hookIdx  = hookIdx;
    e.tick     = GetTickCount();
    e.caller   = (uintptr_t)retAddr;
    e.stackLen = IsTargetMatTextSize(w, h) ? SafeCaptureCallStack(retAddr, e.stack, MAX_STACK) : 0;
    LeaveCriticalSection(&g_cs);
}

static void TrackRtSurface(IDirect3DSurface9* rt, int hookIdx, void* retAddr) {
    if (!rt) return;
    IDirect3DTexture9* tex = nullptr;
    if (FAILED(rt->GetContainer(kIID_IDirect3DTexture9, (void**)&tex)) || !tex) return;

    D3DSURFACE_DESC desc;
    memset(&desc, 0, sizeof(desc));
    if (SUCCEEDED(tex->GetLevelDesc(0, &desc))) {
        if (!IsFloatFmt(desc.Format) && desc.Width >= 16 && desc.Height >= 16 && desc.Width <= 1024 && desc.Height <= 1024) {
            EnterCriticalSection(&g_cs);
            int idx = FindRt((void*)tex);
            if (idx < 0 && g_rtCount < MAX_RT) {
                idx = g_rtCount++;
                memset(&g_rtList[idx], 0, sizeof(RtEntry));
                g_rtList[idx].ptr      = (void*)tex;
                g_rtList[idx].w        = desc.Width;
                g_rtList[idx].h        = desc.Height;
                g_rtList[idx].fmt      = desc.Format;
                g_rtList[idx].usage    = desc.Usage;
                g_rtList[idx].pool     = desc.Pool;
                g_rtList[idx].rtCal    = (uintptr_t)retAddr;
                g_rtList[idx].stackLen = IsTargetMatTextSize(desc.Width, desc.Height)
                                         ? SafeCaptureCallStack(retAddr, g_rtList[idx].stack, MAX_STACK) : 0;
            }
            if (idx >= 0) {
                RtEntry& re = g_rtList[idx];
                if (hookIdx >= 0 && hookIdx < MAX_HOOKS) re.rtMask |= (1u << hookIdx);
                re.hits++;
                re.lastTick = GetTickCount();
            }
            LeaveCriticalSection(&g_cs);
        }
    }
    tex->Release();
}

static bool IsMode3DropTarget(int rtIdx, const TexMeta& m) {
    if (rtIdx >= 0) {
        if (IsTargetMatTextSize(m.w, m.h) || (m.w == 128 && m.h == 128) || (m.w == 512 && m.h == 512)) {
            char mod[48];
            FormatOwnerMod((void*)g_rtList[rtIdx].rtCal, mod, sizeof(mod));
            if (lstrcmpiA(mod, "gta_sa.exe") != 0 && lstrcmpiA(mod, "propershaders.asi") != 0) return true;
        }
    }
    return false;
}

static bool ShouldStrip(DWORD stage, int rtIdx, const TexMeta& m) {
    if (g_stripMode == 0 || !m.valid || IsFourCC(m.fmt) || IsFloatFmt(m.fmt)) return false;
    if (g_stripMode == 1) return (stage == 0 && rtIdx < 0 && m.w >= 16 && m.h >= 16);
    if (g_stripMode == 2) return (stage >= 1 && rtIdx < 0);
    if (g_stripMode == 3) return IsMode3DropTarget(rtIdx, m);
    if (g_stripMode == 4) return (m.w == 128 && m.h == 16 && m.fmt == D3DFMT_A8R8G8B8);
    return false;
}

// ============================================================================
// StateBlock tracking & hooking (ZERO heavy work before F9!)
// ============================================================================
static void RecordSbInfo(IDirect3DStateBlock9* sb, int type, int hookIdx, void* retAddr) {
    if (!sb) return;
    EnterCriticalSection(&g_cs);
    SbInfo& s = g_sbInfos[g_sbInfoHead];
    s.sb = sb;
    s.type = type;
    s.createHook = hookIdx;
    s.createCaller = (uintptr_t)retAddr;
    FormatOwnerMod(retAddr, s.createMod, sizeof(s.createMod));
    g_sbInfoHead = (g_sbInfoHead + 1) % MAX_SB_INFO;
    LeaveCriticalSection(&g_cs);
}

static const SbInfo* FindSbInfo(IDirect3DStateBlock9* sb) {
    for (int i = 0; i < MAX_SB_INFO; i++) {
        if (g_sbInfos[i].sb == sb) return &g_sbInfos[i];
    }
    return nullptr;
}

static HRESULT STDMETHODCALLTYPE OnSB_Capture(int idx, IDirect3DStateBlock9* sb);
static HRESULT STDMETHODCALLTYPE OnSB_Apply(int idx, IDirect3DStateBlock9* sb);

template<int IDX> static HRESULT STDMETHODCALLTYPE Thunk_SB_Cap(IDirect3DStateBlock9* sb) { return OnSB_Capture(IDX, sb); }
template<int IDX> static HRESULT STDMETHODCALLTYPE Thunk_SB_App(IDirect3DStateBlock9* sb) { return OnSB_Apply(IDX, sb); }

static FnSBNoArg g_sbCapThunks[MAX_SB_HOOKS] = {
    Thunk_SB_Cap<0>, Thunk_SB_Cap<1>, Thunk_SB_Cap<2>, Thunk_SB_Cap<3>,
    Thunk_SB_Cap<4>, Thunk_SB_Cap<5>, Thunk_SB_Cap<6>, Thunk_SB_Cap<7>
};
static FnSBNoArg g_sbAppThunks[MAX_SB_HOOKS] = {
    Thunk_SB_App<0>, Thunk_SB_App<1>, Thunk_SB_App<2>, Thunk_SB_App<3>,
    Thunk_SB_App<4>, Thunk_SB_App<5>, Thunk_SB_App<6>, Thunk_SB_App<7>
};

static bool PatchVtblSlot(void** vtbl, int slot, void* newFn, void** outOrig) {
    DWORD oldProt = 0;
    if (!VirtualProtect(&vtbl[slot], sizeof(void*), PAGE_EXECUTE_READWRITE, &oldProt)) return false;
    if (outOrig) *outOrig = vtbl[slot];
    vtbl[slot] = newFn;
    VirtualProtect(&vtbl[slot], sizeof(void*), oldProt, &oldProt);
    return true;
}

static void PatchStateBlockVtbl(IDirect3DStateBlock9* sb) {
    if (!sb) return;
    void** vtbl = *(void***)sb;
    if (!vtbl) return;

    EnterCriticalSection(&g_cs);
    for (int i = 0; i < g_sbHookCount; i++) {
        if (g_sbHooks[i].used && g_sbHooks[i].vtbl == vtbl) {
            LeaveCriticalSection(&g_cs);
            return;
        }
    }
    if (g_sbHookCount >= MAX_SB_HOOKS) {
        LeaveCriticalSection(&g_cs);
        return;
    }
    int idx = g_sbHookCount++;
    SbVtblSlot& sl = g_sbHooks[idx];
    sl.used = true;
    sl.vtbl = vtbl;
    FormatOwnerMod(vtbl[5], sl.mod, sizeof(sl.mod));
    void* oCap = nullptr;
    void* oApp = nullptr;
    PatchVtblSlot(vtbl, 4, (void*)g_sbCapThunks[idx], &oCap);
    PatchVtblSlot(vtbl, 5, (void*)g_sbAppThunks[idx], &oApp);
    sl.origCapture = (FnSBNoArg)oCap;
    sl.origApply   = (FnSBNoArg)oApp;
    StartupLog("Patched SB vtbl [sb%d] vtbl=0x%08X mod=%s cap=0x%08X app=0x%08X",
               idx, (unsigned int)(uintptr_t)vtbl, sl.mod,
               (unsigned int)(uintptr_t)oCap, (unsigned int)(uintptr_t)oApp);
    LeaveCriticalSection(&g_cs);
}

static HRESULT STDMETHODCALLTYPE OnSB_Capture(int idx, IDirect3DStateBlock9* sb) {
    InterlockedIncrement(&g_sbCapAllTime);
    if (g_dumpState == 2) {
        EnterCriticalSection(&g_cs);
        g_sbCapFrame++;
        LeaveCriticalSection(&g_cs);
    }
    ScopedTls guard(g_tlsInSB);
    return g_sbHooks[idx].origCapture(sb);
}

static HRESULT STDMETHODCALLTYPE OnSB_Apply(int idx, IDirect3DStateBlock9* sb) {
    InterlockedIncrement(&g_sbApplyAllTime);
    if (g_dumpState != 2 || GetTlsInt(g_tlsInDump) > 0) {
        ScopedTls guard(g_tlsInSB);
        return g_sbHooks[idx].origApply(sb);
    }

    void* retAddr = GET_RETADDR();
    IDirect3DDevice9* dev = nullptr;
    void* oldTex0 = nullptr;
    if (SUCCEEDED(sb->GetDevice(&dev)) && dev) {
        ScopedTls dguard(g_tlsInDump);
        IDirect3DBaseTexture9* bt = nullptr;
        if (SUCCEEDED(dev->GetTexture(0, &bt)) && bt) {
            oldTex0 = (void*)bt;
            bt->Release();
        }
    }

    HRESULT hr = S_OK;
    {
        ScopedTls guard(g_tlsInSB);
        hr = g_sbHooks[idx].origApply(sb);
    }

    if (dev) {
        TexMeta m0, m1;
        memset(&m0, 0, sizeof(m0));
        memset(&m1, 0, sizeof(m1));
        void* newTex0 = nullptr;
        void* newTex1 = nullptr;
        {
            ScopedTls dguard(g_tlsInDump);
            IDirect3DBaseTexture9* bt0 = nullptr;
            if (SUCCEEDED(dev->GetTexture(0, &bt0)) && bt0) {
                newTex0 = (void*)bt0;
                SafeGetTexMeta(bt0, m0, nullptr);
                bt0->Release();
            }
            IDirect3DBaseTexture9* bt1 = nullptr;
            if (SUCCEEDED(dev->GetTexture(1, &bt1)) && bt1) {
                newTex1 = (void*)bt1;
                SafeGetTexMeta(bt1, m1, nullptr);
                bt1->Release();
            }
        }

        bool changed0 = (oldTex0 != newTex0);
        if (changed0) InterlockedIncrement(&g_sbApplyChangedAllTime);

        EnterCriticalSection(&g_cs);
        int rtIdx0 = newTex0 ? FindRt(newTex0) : -1;
        int ctIdx0 = newTex0 ? FindCt(newTex0) : -1;
        int rtIdx1 = newTex1 ? FindRt(newTex1) : -1;
        int ctIdx1 = newTex1 ? FindCt(newTex1) : -1;

        bool hit0 = newTex0 && (IsStRingTarget(m0, rtIdx0, ctIdx0) || IsWatchTexSize(m0.w, m0.h));
        bool hit1 = newTex1 && (IsStRingTarget(m1, rtIdx1, ctIdx1) || IsWatchTexSize(m1.w, m1.h));
        bool targetHit = (hit0 || hit1);
        if (targetHit) InterlockedIncrement(&g_sbApplyTargetAllTime);

        const SbInfo* info = FindSbInfo(sb);
        int sbType = info ? info->type : 0;

        g_sbApplyFrame++;
        if (changed0) g_sbApplyChangedFrame++;
        if (targetHit) g_sbApplyTargetFrame++;

        int ci = -1;
        for (int k = 0; k < g_sbCallerCount; k++) {
            if (g_sbCallers[k].caller == (uintptr_t)retAddr && g_sbCallers[k].type == sbType) {
                ci = k;
                break;
            }
        }
        if (ci < 0 && g_sbCallerCount < MAX_SB_CALLERS) {
            ci = g_sbCallerCount++;
            g_sbCallers[ci].used = true;
            g_sbCallers[ci].caller = (uintptr_t)retAddr;
            g_sbCallers[ci].type = sbType;
            snprintf(g_sbCallers[ci].sbMod, sizeof(g_sbCallers[ci].sbMod), "%s", g_sbHooks[idx].mod);
            g_sbCallers[ci].calls = 0;
            g_sbCallers[ci].tex0Changes = 0;
            g_sbCallers[ci].targetHits = 0;
        }
        if (ci >= 0) {
            g_sbCallers[ci].calls++;
            if (changed0) g_sbCallers[ci].tex0Changes++;
            if (targetHit) g_sbCallers[ci].targetHits++;
        }

        if (targetHit || changed0) {
            SbRingEntry& sr = g_sbRing[g_sbRingHead];
            sr.frameNo = g_frameNo;
            sr.sbPtr   = (void*)sb;
            snprintf(sr.sbMod, sizeof(sr.sbMod), "%s", g_sbHooks[idx].mod);
            sr.sbType  = sbType;
            sr.oldTex0 = oldTex0;
            sr.newTex0 = newTex0;
            sr.newTex1 = newTex1;
            sr.meta0   = m0;
            sr.meta1   = m1;
            sr.caller  = (uintptr_t)retAddr;
            sr.targetHit = targetHit;
            sr.stackLen = targetHit ? SafeCaptureCallStack(retAddr, sr.stack, MAX_STACK) : 0;
            g_sbRingHead = (g_sbRingHead + 1) % MAX_SB_RING;
            if (g_sbRingCount < MAX_SB_RING) g_sbRingCount++;
        }
        LeaveCriticalSection(&g_cs);

        dev->Release();
    }
    return hr;
}

// ============================================================================
// Device hook handlers
// ============================================================================
static HRESULT STDMETHODCALLTYPE OnCreateTexture(
    int idx, IDirect3DDevice9* dev, UINT w, UINT h, UINT levels,
    DWORD usage, D3DFORMAT fmt, D3DPOOL pool, IDirect3DTexture9** ppTex, HANDLE* pShared)
{
    void* retAddr = GET_RETADDR();
    InterlockedIncrement(&g_hooks[idx].ctTotal);
    HRESULT hr = g_hooks[idx].origCT(dev, w, h, levels, usage, fmt, pool, ppTex, pShared);
    if (SUCCEEDED(hr) && ppTex && *ppTex && GetTlsInt(g_tlsInDump) == 0) {
        TrackCreateTexture(*ppTex, w, h, levels, usage, fmt, pool, idx, retAddr);
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE OnSetRenderTarget(
    int idx, IDirect3DDevice9* dev, DWORD rtIdx, IDirect3DSurface9* pRT)
{
    void* retAddr = GET_RETADDR();
    int depth = GetTlsInt(g_tlsRtDepth);
    InterlockedIncrement(&g_hooks[idx].rtTotal);
    if (g_dumpState == 2) {
        EnterCriticalSection(&g_cs);
        g_hooks[idx].fRT++;
        LeaveCriticalSection(&g_cs);
    }
    if (depth == 0 && pRT && GetTlsInt(g_tlsInDump) == 0) {
        TrackRtSurface(pRT, idx, retAddr);
    }
    ScopedTls guard(g_tlsRtDepth);
    return g_hooks[idx].origRT(dev, rtIdx, pRT);
}

static HRESULT STDMETHODCALLTYPE Detour_RealSetRenderTarget(
    IDirect3DDevice9* dev, DWORD rtIdx, IDirect3DSurface9* pRT)
{
    void* retAddr = GET_RETADDR();
    if (GetTlsInt(g_tlsRtDepth) == 0 && pRT && GetTlsInt(g_tlsInDump) == 0) {
        TrackRtSurface(pRT, -1, retAddr);
    }
    return g_origRealRT(dev, rtIdx, pRT);
}

static HRESULT STDMETHODCALLTYPE OnCreateStateBlock(
    int idx, IDirect3DDevice9* dev, D3DSTATEBLOCKTYPE type, IDirect3DStateBlock9** ppSB)
{
    void* retAddr = GET_RETADDR();
    if (g_dumpState == 2) {
        EnterCriticalSection(&g_cs);
        g_hooks[idx].fCSB++;
        LeaveCriticalSection(&g_cs);
    }
    HRESULT hr = g_hooks[idx].origCSB(dev, type, ppSB);
    if (SUCCEEDED(hr) && ppSB && *ppSB) {
        PatchStateBlockVtbl(*ppSB);
        RecordSbInfo(*ppSB, (int)type, idx, retAddr);
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE OnEndStateBlock(
    int idx, IDirect3DDevice9* dev, IDirect3DStateBlock9** ppSB)
{
    void* retAddr = GET_RETADDR();
    if (g_dumpState == 2) {
        EnterCriticalSection(&g_cs);
        g_hooks[idx].fESB++;
        LeaveCriticalSection(&g_cs);
    }
    HRESULT hr = g_hooks[idx].origESB(dev, ppSB);
    if (SUCCEEDED(hr) && ppSB && *ppSB) {
        PatchStateBlockVtbl(*ppSB);
        RecordSbInfo(*ppSB, 99, idx, retAddr);
    }
    return hr;
}

static void HandleSetTextureMetrics(
    int idx, bool isDetour, DWORD stage, IDirect3DBaseTexture9* pTex,
    void* retAddr, bool& outDrop)
{
    outDrop = false;
    if (GetTlsInt(g_tlsInDump) > 0) return;

    int depth = GetTlsInt(g_tlsStDepth);
    int inSB  = GetTlsInt(g_tlsInSB);

    if (g_dumpState == 2) {
        EnterCriticalSection(&g_cs);
        if (isDetour) {
            g_detTotal++;
            if (depth == 0) g_detBypass++;
            if (!pTex) g_detNull++;
            if (inSB > 0) g_detInSB++;
        } else {
            g_hooks[idx].fST++;
            if (depth == 0) g_hooks[idx].fDirST++;
        }
        LeaveCriticalSection(&g_cs);
    }

    if (!pTex) return;

    TexMeta m;
    IDirect3DTexture9* tex2d = nullptr;
    if (!SafeGetTexMeta(pTex, m, &tex2d) || !tex2d) return;

    EnterCriticalSection(&g_cs);
    int rtIdx = FindRt((void*)tex2d);
    int ctIdx = FindCt((void*)tex2d);

    if (IsStRingTarget(m, rtIdx, ctIdx)) {
        char srcBuf[10];
        if (isDetour && depth == 0) snprintf(srcBuf, sizeof(srcBuf), "byp");
        else if (isDetour) snprintf(srcBuf, sizeof(srcBuf), "det");
        else snprintf(srcBuf, sizeof(srcBuf), "h%d", idx);
        RecordStRing(srcBuf, inSB, stage, (void*)tex2d, m, (uintptr_t)retAddr);
    }

    if (rtIdx >= 0 && g_dumpState == 2) {
        RtEntry& re = g_rtList[rtIdx];
        if (isDetour) {
            g_detRtHits++;
            if (depth == 0) g_detRtByp++;
            re.inDet = 1;
            if (depth == 0) re.detByp = 1;
            if (inSB > 0) re.detInSB = 1;
            re.detCalls++;
            re.detStage = (int)stage;
            re.detCal = (uintptr_t)retAddr;
        } else {
            g_rtSetTexMatches++;
            re.inST = 1;
            if (idx >= 0 && idx < MAX_HOOKS) re.stMask |= (1u << idx);
            if (depth == 0 && idx >= 0 && idx < MAX_HOOKS) re.dirMask |= (1u << idx);
        }
    }

    if (ShouldStrip(stage, rtIdx, m)) {
        outDrop = true;
        if (g_stripMode == 3) {
            if (isDetour) g_mode3DropsDet++;
            else g_mode3DropsHk++;
        }
    }

    if (g_dumpState == 2) {
        if (isDetour && depth == 0) {
            int bi = -1;
            for (int i = 0; i < g_bypCount; i++) {
                if (g_byp[i].ptr == (void*)tex2d && g_byp[i].stage == stage) { bi = i; break; }
            }
            if (bi < 0 && g_bypCount < MAX_BYP) {
                bi = g_bypCount++;
                g_byp[bi].ptr = (void*)tex2d;
                g_byp[bi].stage = stage;
                g_byp[bi].calls = 0;
                g_byp[bi].inSB = inSB;
                g_byp[bi].meta = m;
                g_byp[bi].rtIdx = rtIdx;
                g_byp[bi].caller = (uintptr_t)retAddr;
            }
            if (bi >= 0) g_byp[bi].calls++;
        } else if (!isDetour) {
            if (IsFourCC(m.fmt)) {
                g_dxtCount++;
            } else if (!IsFloatFmt(m.fmt)) {
                int ui = -1;
                for (int i = 0; i < g_uncompCount; i++) {
                    if (g_uncomp[i].ptr == (void*)tex2d) { ui = i; break; }
                }
                if (ui < 0 && g_uncompCount < MAX_UNCOMP) {
                    ui = g_uncompCount++;
                    memset(&g_uncomp[ui], 0, sizeof(UncompEntry));
                    g_uncomp[ui].ptr = (void*)tex2d;
                    g_uncomp[ui].stage = stage;
                    g_uncomp[ui].meta = m;
                    g_uncomp[ui].rtIdx = rtIdx;
                }
                if (ui >= 0) {
                    g_uncomp[ui].calls++;
                    if (idx >= 0 && idx < MAX_HOOKS) {
                        g_uncomp[ui].hookMask |= (1u << idx);
                        if (depth == 0) g_uncomp[ui].dirMask |= (1u << idx);
                    }
                }
            }
        }
    }
    LeaveCriticalSection(&g_cs);

    tex2d->Release();
}

static HRESULT STDMETHODCALLTYPE OnSetTexture(
    int idx, IDirect3DDevice9* dev, DWORD stage, IDirect3DBaseTexture9* pTex)
{
    void* retAddr = GET_RETADDR();
    bool drop = false;
    HandleSetTextureMetrics(idx, false, stage, pTex, retAddr, drop);
    ScopedTls guard(g_tlsStDepth);
    return g_hooks[idx].origST(dev, stage, drop ? nullptr : pTex);
}

static HRESULT STDMETHODCALLTYPE Detour_RealSetTexture(
    IDirect3DDevice9* dev, DWORD stage, IDirect3DBaseTexture9* pTex)
{
    void* retAddr = GET_RETADDR();
    bool drop = false;
    HandleSetTextureMetrics(-1, true, stage, pTex, retAddr, drop);
    return g_origRealST(dev, stage, drop ? nullptr : pTex);
}

static void InspectDrawCall(
    int idx, IDirect3DDevice9* dev, const char* kind,
    int primType, UINT primCount, UINT numVerts, void* retAddr)
{
    if (GetTlsInt(g_tlsInDump) > 0 || g_dumpState != 2) return;
    int dipDepth = GetTlsInt(g_tlsDipDepth);

    EnterCriticalSection(&g_cs);
    if (strcmp(kind, "DP") == 0) g_hooks[idx].fDP++;
    else if (strcmp(kind, "DIP") == 0) g_hooks[idx].fDIP++;
    else if (strcmp(kind, "DPUP") == 0) g_hooks[idx].fDPUP++;
    else g_hooks[idx].fDIPUP++;
    g_dipInspectedAll++;
    if (dipDepth == 0) g_dipInspectedOuter++;
    LeaveCriticalSection(&g_cs);

    uintptr_t cAddr = (uintptr_t)retAddr;
    const ModInfo* cMod = FindModule(cAddr);
    DWORD cRva = (cMod ? (DWORD)(cAddr - cMod->base) : 0);
    bool isWatchCaller = (cMod && lstrcmpiA(cMod->name, "gta_sa.exe") == 0 &&
                          (cRva == 0x35731Bu || cRva == 0x3FA351u));
    if (isWatchCaller) {
        EnterCriticalSection(&g_cs);
        if (cRva == 0x35731Bu) g_watchCount35731B++;
        if (cRva == 0x3FA351u) g_watchCount3FA351++;
        LeaveCriticalSection(&g_cs);
    }

    bool hasPS = false, hasVS = false;
    {
        ScopedTls guard(g_tlsInDump);
        IDirect3DPixelShader9* ps = nullptr;
        if (SUCCEEDED(dev->GetPixelShader(&ps)) && ps) { hasPS = true; ps->Release(); }
        IDirect3DVertexShader9* vs = nullptr;
        if (SUCCEEDED(dev->GetVertexShader(&vs)) && vs) { hasVS = true; vs->Release(); }
    }

    bool capturedState = false;
    DiagDrawState ds;
    memset(&ds, 0, sizeof(ds));

    for (DWORD st = 0; st < 2; st++) {
        IDirect3DBaseTexture9* bt = nullptr;
        {
            ScopedTls guard(g_tlsInDump);
            if (FAILED(dev->GetTexture(st, &bt)) || !bt) continue;
        }
        TexMeta m;
        IDirect3DTexture9* tex2d = nullptr;
        bool ok = SafeGetTexMeta(bt, m, &tex2d);
        bt->Release();
        if (!ok || !tex2d) continue;

        EnterCriticalSection(&g_cs);
        int rtIdx = FindRt((void*)tex2d);
        if (rtIdx >= 0) {
            RtEntry& re = g_rtList[rtIdx];
            re.inDIP = 1;
            if (idx >= 0 && idx < MAX_HOOKS) re.dipHookMask |= (1u << idx);
            re.dipCalls++;
            re.dipStage = (int)st;
            re.dipCal = cAddr;

            int rdi = -1;
            for (int k = 0; k < g_rtDipDetCount; k++) {
                if (g_rtDipDet[k].rtIdx == rtIdx && g_rtDipDet[k].stage == st && g_rtDipDet[k].hookIdx == idx) {
                    rdi = k; break;
                }
            }
            if (rdi < 0 && g_rtDipDetCount < MAX_RT_DIP_DET) {
                rdi = g_rtDipDetCount++;
                g_rtDipDet[rdi].rtIdx = rtIdx;
                g_rtDipDet[rdi].ptr = (void*)tex2d;
                g_rtDipDet[rdi].stage = st;
                g_rtDipDet[rdi].hookIdx = idx;
                g_rtDipDet[rdi].calls = 0;
                g_rtDipDet[rdi].hasPS = hasPS;
                g_rtDipDet[rdi].hasVS = hasVS;
                g_rtDipDet[rdi].caller = cAddr;
            }
            if (rdi >= 0) g_rtDipDet[rdi].calls++;
        }

        if (rtIdx < 0 && (IsRtCandidate(m) || IsWatchTexSize(m.w, m.h))) {
            int xi = -1;
            for (int k = 0; k < g_dxCount; k++) {
                if (g_dx[k].ptr == (void*)tex2d && g_dx[k].stage == st && g_dx[k].caller == cAddr) {
                    xi = k; break;
                }
            }
            if (xi < 0 && g_dxCount < MAX_DX) {
                xi = g_dxCount++;
                g_dx[xi].ptr = (void*)tex2d;
                g_dx[xi].stage = st;
                g_dx[xi].calls = 0;
                g_dx[xi].meta = m;
                g_dx[xi].hasPS = hasPS;
                g_dx[xi].hasVS = hasVS;
                g_dx[xi].caller = cAddr;
                g_dx[xi].hookIdx = idx;
            }
            if (xi >= 0) g_dx[xi].calls++;
        }

        bool isTargetTex = (rtIdx >= 0) || IsTargetMatTextSize(m.w, m.h) || (m.w == 128 && m.h == 16);
        if (isTargetTex) {
            int di = -1;
            for (int k = 0; k < g_dipEvCount; k++) {
                if (g_dipEv[k].texPtr == (void*)tex2d && g_dipEv[k].stage == st &&
                    g_dipEv[k].caller == cAddr && g_dipEv[k].hookIdx == idx) {
                    di = k; break;
                }
            }
            bool needNew = (di < 0 && g_dipEvCount < MAX_DIP_EV);
            LeaveCriticalSection(&g_cs);

            bool shouldDumpBmp = (rtIdx >= 0) || IsTargetMatTextSize(m.w, m.h) ||
                                 (m.w == 128 && m.h == 16 && g_dx128x16Dumped < 2);
            if (shouldDumpBmp && IsDumpableFmt(m.fmt) && FindDumpedTex((void*)tex2d) < 0) {
                char bmpPath[128];
                snprintf(bmpPath, sizeof(bmpPath), "mattext_dump\\v8_dip_%02d_%ux%u_f%u_st%u_h%d.bmp",
                         g_dipBmpSeq++, m.w, m.h, (unsigned int)m.fmt, (unsigned int)st, idx);
                BmpStats stOut;
                SafeDumpOnce(tex2d, m, bmpPath, stOut);
                if (m.w == 128 && m.h == 16) g_dx128x16Dumped++;
            }

            if (needNew) {
                if (!capturedState) {
                    SafeCaptureDiagDrawState(dev, ds);
                    capturedState = true;
                }
                EnterCriticalSection(&g_cs);
                if (g_dipEvCount < MAX_DIP_EV) {
                    DipEvent& de = g_dipEv[g_dipEvCount++];
                    de.used = true;
                    de.kind = kind;
                    de.hookIdx = idx;
                    de.dipDepth = dipDepth;
                    de.stage = st;
                    de.texPtr = (void*)tex2d;
                    de.meta = m;
                    de.rtIdx = rtIdx;
                    de.calls = 1;
                    de.primType = primType;
                    de.primCount = primCount;
                    de.numVerts = numVerts;
                    de.caller = cAddr;
                    de.stackLen = SafeCaptureCallStack(retAddr, de.stack, MAX_STACK);
                    de.ds = ds;
                }
                LeaveCriticalSection(&g_cs);
            } else if (di >= 0) {
                EnterCriticalSection(&g_cs);
                g_dipEv[di].calls++;
                LeaveCriticalSection(&g_cs);
            }
        } else {
            LeaveCriticalSection(&g_cs);
        }

        EnterCriticalSection(&g_cs);
        for (int u = 0; u < g_uncompCount; u++) {
            if (g_uncomp[u].ptr == (void*)tex2d) {
                if (hasPS) g_uncomp[u].hasPS = true;
                if (hasVS) g_uncomp[u].hasVS = true;
                break;
            }
        }
        LeaveCriticalSection(&g_cs);

        tex2d->Release();
    }

    if (isWatchCaller) {
        if (!capturedState) {
            SafeCaptureDiagDrawState(dev, ds);
            capturedState = true;
        }
        EnterCriticalSection(&g_cs);
        int wi = -1;
        for (int k = 0; k < g_watchEvCount; k++) {
            WatchEvent& we = g_watchEv[k];
            if (we.rva == cRva &&
                we.ds.texMeta[0].w == ds.texMeta[0].w &&
                we.ds.texMeta[0].h == ds.texMeta[0].h &&
                we.ds.texMeta[0].fmt == ds.texMeta[0].fmt &&
                we.ds.hasPS == ds.hasPS && we.ds.hasVS == ds.hasVS &&
                we.ds.fvf == ds.fvf &&
                we.ds.rsAlphaBlend == ds.rsAlphaBlend &&
                we.ds.rsAlphaTest == ds.rsAlphaTest &&
                we.ds.tss0ColorOp == ds.tss0ColorOp) {
                wi = k; break;
            }
        }
        if (wi < 0 && g_watchEvCount < MAX_WATCH_EV) {
            wi = g_watchEvCount++;
            WatchEvent& we = g_watchEv[wi];
            we.used = true;
            we.kind = kind;
            we.hookIdx = idx;
            we.caller = cAddr;
            we.rva = cRva;
            we.calls = 0;
            we.primType = primType;
            we.primCount = primCount;
            we.numVerts = numVerts;
            we.stackLen = SafeCaptureCallStack(retAddr, we.stack, MAX_STACK);
            we.ds = ds;
        }
        if (wi >= 0) g_watchEv[wi].calls++;
        LeaveCriticalSection(&g_cs);
    }
}

static HRESULT STDMETHODCALLTYPE OnDP(int idx, IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, UINT sv, UINT pc) {
    InspectDrawCall(idx, dev, "DP", (int)pt, pc, pc * 3, GET_RETADDR());
    ScopedTls guard(g_tlsDipDepth);
    return g_hooks[idx].origDP(dev, pt, sv, pc);
}

static HRESULT STDMETHODCALLTYPE OnDIP(int idx, IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, INT bvi, UINT minV, UINT numV, UINT si, UINT pc) {
    InspectDrawCall(idx, dev, "DIP", (int)pt, pc, numV, GET_RETADDR());
    ScopedTls guard(g_tlsDipDepth);
    return g_hooks[idx].origDIP(dev, pt, bvi, minV, numV, si, pc);
}

static HRESULT STDMETHODCALLTYPE OnDPUP(int idx, IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, UINT pc, const void* vdata, UINT stride) {
    InspectDrawCall(idx, dev, "DPUP", (int)pt, pc, pc * 3, GET_RETADDR());
    ScopedTls guard(g_tlsDipDepth);
    return g_hooks[idx].origDPUP(dev, pt, pc, vdata, stride);
}

static HRESULT STDMETHODCALLTYPE OnDIPUP(int idx, IDirect3DDevice9* dev, D3DPRIMITIVETYPE pt, UINT minV, UINT numV, UINT pc, const void* idata, D3DFORMAT ifmt, const void* vdata, UINT stride) {
    InspectDrawCall(idx, dev, "DIPUP", (int)pt, pc, numV, GET_RETADDR());
    ScopedTls guard(g_tlsDipDepth);
    return g_hooks[idx].origDIPUP(dev, pt, minV, numV, pc, idata, ifmt, vdata, stride);
}

// ============================================================================
// Dump Reset & Finalize
// ============================================================================
static void ResetDumpFrame() {
    EnterCriticalSection(&g_cs);
    g_detTotal = g_detBypass = g_detNull = g_detInSB = 0;
    g_detRtHits = g_detRtByp = 0;
    g_mode3DropsDet = g_mode3DropsHk = 0;
    g_dipInspectedOuter = g_dipInspectedAll = 0;
    g_skipFloat = g_skipNonTex = g_skipQI = g_skipDesc = 0;
    g_rtSetTexMatches = 0;
    g_sbApplyFrame = g_sbApplyChangedFrame = g_sbApplyTargetFrame = g_sbCapFrame = 0;
    g_watchCount35731B = g_watchCount3FA351 = 0;
    g_sbCallerCount = 0;
    g_dipEvCount = 0;
    g_watchEvCount = 0;
    g_uncompCount = 0;
    g_bypCount = 0;
    g_dxCount = 0;
    g_rtDipDetCount = 0;
    g_dumpedTexCount = 0;
    g_dipBmpSeq = 0;
    g_dx128x16Dumped = 0;
    g_dxtCount = 0;

    for (int i = 0; i < g_hookCount; i++) {
        g_hooks[i].fST = g_hooks[i].fDirST = 0;
        g_hooks[i].fDP = g_hooks[i].fDIP = g_hooks[i].fDPUP = g_hooks[i].fDIPUP = 0;
        g_hooks[i].fCSB = g_hooks[i].fESB = g_hooks[i].fRT = 0;
    }
    for (int i = 0; i < g_rtCount; i++) {
        g_rtList[i].inST = 0;
        g_rtList[i].stMask = g_rtList[i].dirMask = 0;
        g_rtList[i].inDet = g_rtList[i].detByp = g_rtList[i].detCalls = g_rtList[i].detInSB = 0;
        g_rtList[i].detStage = -1;
        g_rtList[i].detCal = 0;
        g_rtList[i].inDIP = 0;
        g_rtList[i].dipHookMask = 0;
        g_rtList[i].dipCalls = 0;
        g_rtList[i].dipStage = -1;
        g_rtList[i].dipCal = 0;
    }
    LeaveCriticalSection(&g_cs);
}

static void WriteDiagDrawStateLine(FILE* log, const DiagDrawState& ds) {
    char f0[16] = "-", f1[16] = "-", rtF[16] = "-";
    if (ds.texMeta[0].valid) FormatFmt(ds.texMeta[0].fmt, f0, sizeof(f0));
    if (ds.texMeta[1].valid) FormatFmt(ds.texMeta[1].fmt, f1, sizeof(f1));
    if (ds.rt0Ptr) FormatFmt(ds.rt0Fmt, rtF, sizeof(rtF));

    fprintf(log, "   RS: AB=%lu(%lu,%lu) AT=%lu(ref=%lu,fn=%lu) Z=%lu/%lu Cull=%lu Light=%lu Fog=%lu TF=0x%08lX\n",
            (unsigned long)ds.rsAlphaBlend, (unsigned long)ds.rsSrcBlend, (unsigned long)ds.rsDestBlend,
            (unsigned long)ds.rsAlphaTest, (unsigned long)ds.rsAlphaRef, (unsigned long)ds.rsAlphaFunc,
            (unsigned long)ds.rsZEnable, (unsigned long)ds.rsZWrite, (unsigned long)ds.rsCull,
            (unsigned long)ds.rsLighting, (unsigned long)ds.rsFog, (unsigned long)ds.rsTexFactor);
    fprintf(log, "   TSS0: COP=%lu(%lu,%lu) AOP=%lu(%lu,%lu) TCIdx=%lu TTF=%lu | TSS1: COP=%lu AOP=%lu | FVF=0x%lX PS=%d VS=%d\n",
            (unsigned long)ds.tss0ColorOp, (unsigned long)ds.tss0ColorArg1, (unsigned long)ds.tss0ColorArg2,
            (unsigned long)ds.tss0AlphaOp, (unsigned long)ds.tss0AlphaArg1, (unsigned long)ds.tss0AlphaArg2,
            (unsigned long)ds.tss0TexCoordIdx, (unsigned long)ds.tss0TTFlags,
            (unsigned long)ds.tss1ColorOp, (unsigned long)ds.tss1AlphaOp,
            (unsigned long)ds.fvf, ds.hasPS ? 1 : 0, ds.hasVS ? 1 : 0);
    fprintf(log, "   T0=0x%08X(%ux%u f=%s u=0x%lX p=%s) | T1=0x%08X(%ux%u f=%s u=0x%lX p=%s) | RT0=0x%08X(%ux%u f=%s)\n",
            (unsigned int)(uintptr_t)ds.texPtr[0], ds.texMeta[0].w, ds.texMeta[0].h, f0,
            (unsigned long)ds.texMeta[0].usage, PoolName(ds.texMeta[0].pool),
            (unsigned int)(uintptr_t)ds.texPtr[1], ds.texMeta[1].w, ds.texMeta[1].h, f1,
            (unsigned long)ds.texMeta[1].usage, PoolName(ds.texMeta[1].pool),
            (unsigned int)(uintptr_t)ds.rt0Ptr, ds.rt0W, ds.rt0H, rtF);
}

static void FinalizeDump(IDirect3DDevice9* dev, const char* trigger) {
    if (InterlockedCompareExchange(&g_finalizing, 1, 0) != 0) return;

    EnsureDumpDir();
    g_dumpSeq++;

    UINT bbW = 0, bbH = 0;
    if (dev) {
        ScopedTls guard(g_tlsInDump);
        IDirect3DSurface9* bb = nullptr;
        if (SUCCEEDED(dev->GetBackBuffer(0, 0, D3DBACKBUFFER_TYPE_MONO, &bb)) && bb) {
            D3DSURFACE_DESC d;
            memset(&d, 0, sizeof(d));
            if (SUCCEEDED(bb->GetDesc(&d))) { bbW = d.Width; bbH = d.Height; }
            bb->Release();
        }
    }

    int savedRT = 0, dipMatchedRTs = 0;
    void* currVtbl = g_d3d9Dev ? SafeReadSlot((void**)g_d3d9Dev, 0) : nullptr;
    int swapped = (g_d3d9Dev && g_d3d9OrigVtbl && currVtbl != (void*)g_d3d9OrigVtbl) ? 1 : 0;

    FILE* log = fopen("mattext_dump\\log.txt", "w");
    if (!log) {
        StartupLog("FAIL fopen log.txt errno=%d", errno);
        InterlockedExchange(&g_finalizing, 0);
        return;
    }

    SYSTEMTIME st;
    GetLocalTime(&st);
    void* gameDev = SafeReadGameDev();
    fprintf(log, "=== DIAG v2.8 (%02u:%02u:%02u) trigger=%s frame=%lu ===\n",
            st.wHour, st.wMinute, st.wSecond, trigger, (unsigned long)g_frameNo);
    fprintf(log, "activeHook=h%ld activeDev=0x%08X curr 0xC97C28=0x%08X bb=%ux%u stripMode=%d\n",
            (long)g_activeHook, (unsigned int)(uintptr_t)g_activeDev,
            (unsigned int)(uintptr_t)gameDev, bbW, bbH, g_stripMode);
    fprintf(log, "d3d9Dev=0x%08X origVtbl=0x%08X currVtbl=0x%08X swapped=%d\n",
            (unsigned int)(uintptr_t)g_d3d9Dev,
            (unsigned int)(uintptr_t)g_d3d9OrigVtbl,
            (unsigned int)(uintptr_t)currVtbl, swapped);
    fprintf(log, "detourST: %s | total=%d bypass=%d null=%d inSB=%d rtHits=%d rtByp=%d mode3Drops(det=%d hk=%d)\n",
            g_detStInfo, g_detTotal, g_detBypass, g_detNull, g_detInSB,
            g_detRtHits, g_detRtByp, g_mode3DropsDet, g_mode3DropsHk);
    fprintf(log, "detourRT: %s | dipInspected(outer=%d all=%d)\n",
            g_detRtInfo, g_dipInspectedOuter, g_dipInspectedAll);
    fprintf(log, "stateBlock: vtbls=%d | frame(cap=%d app=%d chgT0=%d tgtHit=%d) | allTime(cap=%ld app=%ld chgT0=%ld tgtHit=%ld)\n",
            g_sbHookCount, g_sbCapFrame, g_sbApplyFrame, g_sbApplyChangedFrame, g_sbApplyTargetFrame,
            (long)g_sbCapAllTime, (long)g_sbApplyAllTime, (long)g_sbApplyChangedAllTime, (long)g_sbApplyTargetAllTime);

    for (int i = 0; i < g_hookCount; i++) {
        HookSlot& hk = g_hooks[i];
        void* s42 = SafeReadSlot(hk.vtbl, 42);
        void* s17 = SafeReadSlot(hk.vtbl, 17);
        int v42ok = (s42 == g_hooks[i].ourES) ? 1 : 0;
        int v17ok = (s17 == g_hooks[i].ourPR) ? 1 : 0;
        char v42m[32] = "?", v17m[32] = "?";
        if (!v42ok && s42) FormatOwnerMod(s42, v42m, sizeof(v42m));
        if (!v17ok && s17) FormatOwnerMod(s17, v17m, sizeof(v17m));
        fprintf(log, "[h%d] vtbl=0x%08X esHits=%ld prHits=%ld ctTot=%ld rtTot=%ld v42=%s v17=%s | PR=%s CT=%s RT=%s ES=%s CSB=%s ST=%s DIP=%s | frame: ST=%d dirST=%d DP=%d DIP=%d DPUP=%d DIPUP=%d cSB=%d eSB=%d RT=%d\n",
                i, (unsigned int)(uintptr_t)hk.vtbl, (long)hk.esHits, (long)hk.prHits,
                (long)hk.ctTotal, (long)hk.rtTotal,
                v42ok ? "OK" : v42m, v17ok ? "OK" : v17m,
                hk.prMod, hk.ctMod, hk.rtMod, hk.esMod, hk.csbMod, hk.stMod, hk.dipMod,
                hk.fST, hk.fDirST, hk.fDP, hk.fDIP, hk.fDPUP, hk.fDIPUP, hk.fCSB, hk.fESB, hk.fRT);
    }
    fprintf(log, "frame skipFloat=%d skipNonTex=%d skipQI=%d skipDesc=%d rtSetTexMatches=%d watchHits(0x35731B=%d 0x3FA351=%d)\n",
            g_skipFloat, g_skipNonTex, g_skipQI, g_skipDesc, g_rtSetTexMatches,
            g_watchCount35731B, g_watchCount3FA351);
    fflush(log);

    fprintf(log, "\n--- Tracked SetRenderTarget non-float 16..1024 (%d) ---\n", g_rtCount);
    for (int i = 0; i < g_rtCount; i++) {
        RtEntry& re = g_rtList[i];
        char rtM[16], stM[16], dirM[16], dipM[16], rtCal[64], detCal[64], fStr[16];
        MaskToStr(re.rtMask, rtM, sizeof(rtM));
        MaskToStr(re.stMask, stM, sizeof(stM));
        MaskToStr(re.dirMask, dirM, sizeof(dirM));
        MaskToStr(re.dipHookMask, dipM, sizeof(dipM));
        FormatAddr(re.rtCal, rtCal, sizeof(rtCal));
        FormatAddr(re.detCal, detCal, sizeof(detCal));
        FormatFmt(re.fmt, fStr, sizeof(fStr));
        if (re.inDIP) dipMatchedRTs++;

        char bmpNote[200];
        snprintf(bmpNote, sizeof(bmpNote), "(skip-no-dev)");
        if (dev && IsDumpableFmt(re.fmt)) {
            TexMeta tm;
            tm.valid = true; tm.w = re.w; tm.h = re.h; tm.levels = 1;
            tm.usage = re.usage; tm.fmt = re.fmt; tm.pool = re.pool;
            char path[128];
            snprintf(path, sizeof(path), "mattext_dump\\v8_rt_%02d_%ux%u_f%u.bmp",
                     i, re.w, re.h, (unsigned int)re.fmt);
            BmpStats bs;
            if (SafeDumpOnce((IDirect3DTexture9*)re.ptr, tm, path, bs)) {
                savedRT++;
                snprintf(bmpNote, sizeof(bmpNote), "%s [%s diffRgb=%d A=%d..%d blk=%d wht=%d]",
                         bs.path, bs.tag, bs.diffRgb, bs.aMin, bs.aMax, bs.blk, bs.wht);
            } else {
                snprintf(bmpNote, sizeof(bmpNote), "FAIL[%s] hr=0x%08lX", bs.tag, (unsigned long)bs.hr);
            }
        }
        fprintf(log, "[RT %02d] rt=%s rtCal=%s ptr=0x%08X %ux%u f=%s u=0x%lX p=%s hits=%d tick=%lu inST=%d(%s/%s) inDet=%d(byp=%d sb=%d c=%d s=%d cal=%s) inDIP=%d(%s c=%d s=%d) -> %s\n",
                i, rtM, rtCal, (unsigned int)(uintptr_t)re.ptr, re.w, re.h, fStr,
                (unsigned long)re.usage, PoolName(re.pool), re.hits, (unsigned long)re.lastTick,
                re.inST, stM, dirM, re.inDet, re.detByp, re.detInSB, re.detCalls, re.detStage, detCal,
                re.inDIP, dipM, re.dipCalls, re.dipStage, bmpNote);
        if (IsTargetMatTextSize(re.w, re.h) && re.stackLen > 0) {
            char stk[384];
            FormatStack(re.stack, re.stackLen, stk, sizeof(stk));
            fprintf(log, "   rtStack: %s\n", stk);
        }
    }

    fprintf(log, "\n--- DIP/DP Draw-Time Target Events (%d) [BMP dumped right inside draw call] ---\n", g_dipEvCount);
    for (int i = 0; i < g_dipEvCount; i++) {
        DipEvent& de = g_dipEv[i];
        char cal[64], stk[384], fStr[16];
        FormatAddr(de.caller, cal, sizeof(cal));
        FormatStack(de.stack, de.stackLen, stk, sizeof(stk));
        FormatFmt(de.meta.fmt, fStr, sizeof(fStr));
        int dIdx = FindDumpedTex(de.texPtr);
        char bmpStr[200];
        if (dIdx >= 0) {
            const BmpStats& bs = g_dumpedTex[dIdx].stats;
            if (bs.saved) {
                snprintf(bmpStr, sizeof(bmpStr), "%s [%s diffRgb=%d A=%d..%d blk=%d wht=%d]",
                         bs.path, bs.tag, bs.diffRgb, bs.aMin, bs.aMax, bs.blk, bs.wht);
            } else {
                snprintf(bmpStr, sizeof(bmpStr), "FAIL[%s] hr=0x%08lX", bs.tag, (unsigned long)bs.hr);
            }
        } else {
            snprintf(bmpStr, sizeof(bmpStr), "(not dumped)");
        }
        fprintf(log, "[EV %02d] %s h%d(d=%d) st=%lu calls=%d ptr=0x%08X %ux%u f=%s u=0x%lX p=%s rtIdx=%d prim=%s(%u,v=%u) cal=%s\n",
                i, de.kind, de.hookIdx, de.dipDepth, (unsigned long)de.stage, de.calls,
                (unsigned int)(uintptr_t)de.texPtr, de.meta.w, de.meta.h, fStr,
                (unsigned long)de.meta.usage, PoolName(de.meta.pool), de.rtIdx,
                PrimTypeName(de.primType), de.primCount, de.numVerts, cal);
        fprintf(log, "   BMP: %s\n", bmpStr);
        WriteDiagDrawStateLine(log, de.ds);
        fprintf(log, "   Stack: %s\n", stk);
    }

    fprintf(log, "\n--- Watch Caller Draw States (0x35731B & 0x3FA351) (unique=%d) ---\n", g_watchEvCount);
    for (int i = 0; i < g_watchEvCount; i++) {
        WatchEvent& we = g_watchEv[i];
        char cal[64], stk[384];
        FormatAddr(we.caller, cal, sizeof(cal));
        FormatStack(we.stack, we.stackLen, stk, sizeof(stk));
        fprintf(log, "[WC %02d] %s h%d cal=%s calls=%d prim=%s(%u,v=%u)\n",
                i, we.kind, we.hookIdx, cal, we.calls,
                PrimTypeName(we.primType), we.primCount, we.numVerts);
        WriteDiagDrawStateLine(log, we.ds);
        fprintf(log, "   Stack: %s\n", stk);
    }

    fprintf(log, "\n--- CreateTexture RT / 512x128 / 512x256 / 128x64 History (%d) ---\n", g_ctCount);
    for (int i = 0; i < g_ctCount; i++) {
        CtEntry& ce = g_ctList[i];
        char cal[64], stk[384], fStr[16];
        FormatAddr(ce.caller, cal, sizeof(cal));
        FormatStack(ce.stack, ce.stackLen, stk, sizeof(stk));
        FormatFmt(ce.fmt, fStr, sizeof(fStr));
        fprintf(log, "[CT %02d] h%d ptr=0x%08X %ux%u L=%u f=%s u=0x%lX p=%s tick=%lu cal=%s\n",
                i, ce.hookIdx, (unsigned int)(uintptr_t)ce.ptr, ce.w, ce.h, ce.levels,
                fStr, (unsigned long)ce.usage, PoolName(ce.pool), (unsigned long)ce.tick, cal);
        if (IsTargetMatTextSize(ce.w, ce.h) && ce.stackLen > 0) {
            fprintf(log, "   Stack: %s\n", stk);
        }
    }

    fprintf(log, "\n--- StateBlock Apply Summary (this frame, %d callers) ---\n", g_sbCallerCount);
    for (int i = 0; i < g_sbCallerCount; i++) {
        SbCallerStat& sc = g_sbCallers[i];
        char cal[64];
        FormatAddr(sc.caller, cal, sizeof(cal));
        fprintf(log, "[SBC %02d] sbMod=%s type=%s calls=%d tex0Chg=%d targetHits=%d cal=%s\n",
                i, sc.sbMod, SbTypeName(sc.type), sc.calls, sc.tex0Changes, sc.targetHits, cal);
    }

    fprintf(log, "\n--- StateBlock Apply Events Ring (count=%d) ---\n", g_sbRingCount);
    int sbStart = (g_sbRingCount == MAX_SB_RING) ? g_sbRingHead : 0;
    for (int k = 0; k < g_sbRingCount; k++) {
        SbRingEntry& sr = g_sbRing[(sbStart + k) % MAX_SB_RING];
        char cal[64], stk[384], f0[16] = "-";
        FormatAddr(sr.caller, cal, sizeof(cal));
        FormatStack(sr.stack, sr.stackLen, stk, sizeof(stk));
        if (sr.meta0.valid) FormatFmt(sr.meta0.fmt, f0, sizeof(f0));
        fprintf(log, "[SBA %02d] fr=%lu sb=0x%08X(%s/%s) tgt=%d T0:0x%08X->0x%08X(%ux%u f=%s u=0x%lX p=%s) T1=0x%08X(%ux%u) cal=%s\n",
                k, (unsigned long)sr.frameNo, (unsigned int)(uintptr_t)sr.sbPtr,
                sr.sbMod, SbTypeName(sr.sbType), sr.targetHit ? 1 : 0,
                (unsigned int)(uintptr_t)sr.oldTex0, (unsigned int)(uintptr_t)sr.newTex0,
                sr.meta0.w, sr.meta0.h, f0, (unsigned long)sr.meta0.usage, PoolName(sr.meta0.pool),
                (unsigned int)(uintptr_t)sr.newTex1, sr.meta1.w, sr.meta1.h, cal);
        if (sr.targetHit && sr.stackLen > 0) {
            fprintf(log, "   Stack: %s\n", stk);
        }
    }

    fprintf(log, "\n--- SetTexture RT/Target Ring Buffer (last %d of %d) ---\n",
            (g_stRingCount < 64 ? g_stRingCount : 64), g_stRingCount);
    int stShow = (g_stRingCount < 64) ? g_stRingCount : 64;
    int stBase = (g_stRingHead - stShow + MAX_ST_RING) % MAX_ST_RING;
    for (int k = 0; k < stShow; k++) {
        StRingEntry& se = g_stRing[(stBase + k) % MAX_ST_RING];
        char cal[64], fStr[16];
        FormatAddr(se.caller, cal, sizeof(cal));
        FormatFmt(se.meta.fmt, fStr, sizeof(fStr));
        fprintf(log, "[STR %02d] fr=%lu src=%s sb=%d st=%lu ptr=0x%08X %ux%u f=%s u=0x%lX p=%s cal=%s\n",
                k, (unsigned long)se.frameNo, se.src, se.inSB, (unsigned long)se.stage,
                (unsigned int)(uintptr_t)se.texPtr, se.meta.w, se.meta.h, fStr,
                (unsigned long)se.meta.usage, PoolName(se.meta.pool), cal);
    }

    fprintf(log, "\n--- Real d3d9::SetTexture BYPASS calls (depth==0) (%d) ---\n", g_bypCount);
    for (int i = 0; i < g_bypCount; i++) {
        BypEntry& be = g_byp[i];
        char cal[64], fStr[16];
        FormatAddr(be.caller, cal, sizeof(cal));
        FormatFmt(be.meta.fmt, fStr, sizeof(fStr));
        fprintf(log, "[BYP %02d] ptr=0x%08X st=%lu calls=%d inSB=%d %ux%u f=%s u=0x%lX p=%s rtIdx=%d cal=%s\n",
                i, (unsigned int)(uintptr_t)be.ptr, (unsigned long)be.stage, be.calls, be.inSB,
                be.meta.w, be.meta.h, fStr, (unsigned long)be.meta.usage, PoolName(be.meta.pool),
                be.rtIdx, cal);
    }

    fprintf(log, "\n--- DIP/DP extra RT/MaterialText candidates (%d) ---\n", g_dxCount);
    for (int i = 0; i < g_dxCount; i++) {
        DxEntry& xe = g_dx[i];
        char cal[64], fStr[16];
        FormatAddr(xe.caller, cal, sizeof(cal));
        FormatFmt(xe.meta.fmt, fStr, sizeof(fStr));
        fprintf(log, "[DX %02d] h%d ptr=0x%08X st=%lu calls=%d %ux%u f=%s u=0x%lX p=%s PS=%d VS=%d cal=%s\n",
                i, xe.hookIdx, (unsigned int)(uintptr_t)xe.ptr, (unsigned long)xe.stage, xe.calls,
                xe.meta.w, xe.meta.h, fStr, (unsigned long)xe.meta.usage, PoolName(xe.meta.pool),
                xe.hasPS ? 1 : 0, xe.hasVS ? 1 : 0, cal);
    }

    fprintf(log, "\n--- Uncompressed textures bound this frame (%d) | FourCC/DXT calls=%d ---\n",
            g_uncompCount, g_dxtCount);
    for (int i = 0; i < g_uncompCount; i++) {
        UncompEntry& ue = g_uncomp[i];
        char hm[16], dm[16], fStr[16];
        MaskToStr(ue.hookMask, hm, sizeof(hm));
        MaskToStr(ue.dirMask, dm, sizeof(dm));
        FormatFmt(ue.meta.fmt, fStr, sizeof(fStr));
        fprintf(log, "[U %02d] m=%s dir=%s ptr=0x%08X st=%lu calls=%d %ux%u L=%u f=%s u=0x%lX p=%s PS=%d VS=%d rtIdx=%d\n",
                i, hm, dm, (unsigned int)(uintptr_t)ue.ptr, (unsigned long)ue.stage, ue.calls,
                ue.meta.w, ue.meta.h, ue.meta.levels, fStr, (unsigned long)ue.meta.usage,
                PoolName(ue.meta.pool), ue.hasPS ? 1 : 0, ue.hasVS ? 1 : 0, ue.rtIdx);
    }
    fclose(log);

    StartupLog("Dump #%d (%s) selesai [h%ld]: hooks=%d sbVtbl=%d rt=%d(saved=%d) ct=%d dipEv=%d watch=%d sbApp=%d(chg=%d,tgt=%d) stRing=%d dipRT=%d",
               g_dumpSeq, trigger, (long)g_activeHook, g_hookCount, g_sbHookCount,
               g_rtCount, savedRT, g_ctCount, g_dipEvCount, g_watchEvCount,
               g_sbApplyFrame, g_sbApplyChangedFrame, g_sbApplyTargetFrame,
               g_stRingCount, dipMatchedRTs);
    Beep(1500, 80);
    InterlockedExchange(&g_finalizing, 0);
}

// ============================================================================
// Device Vtable Installation & Real d3d9 Hotpatch
// ============================================================================
static int InstallVtblHook(IDirect3DDevice9* dev, const char* reason);

static void CheckDeviceChange() {
    IDirect3DDevice9* currGameDev = SafeReadGameDev();
    if (currGameDev && currGameDev != g_activeDev) {
        void* oldDev = g_activeDev;
        int newIdx = InstallVtblHook(currGameDev, "device-change");
        if (newIdx >= 0) {
            g_activeDev = currGameDev;
            InterlockedExchange(&g_activeHook, newIdx);
            StartupLog("activeDev pindah: 0x%08X -> 0x%08X [h%d]",
                       (unsigned int)(uintptr_t)oldDev,
                       (unsigned int)(uintptr_t)currGameDev, newIdx);
        }
    }
}

static void TickFrameEnd(int idx, IDirect3DDevice9* dev, const char* from) {
    if (idx != g_activeHook) return;
    g_frameNo++;

    LONG st = g_dumpState;
    if (st == 2) {
        if (InterlockedCompareExchange(&g_dumpState, 3, 2) == 2) {
            RefreshModules(false);
            FinalizeDump(dev, from);
            InterlockedExchange(&g_dumpState, 0);
        }
    } else if (st == 1) {
        if (InterlockedCompareExchange(&g_dumpState, 4, 1) == 1) {
            RefreshModules(true);
            ResetDumpFrame();
            InterlockedExchange(&g_dumpState, 2);
        }
    }
}

static HRESULT STDMETHODCALLTYPE OnEndScene(int idx, IDirect3DDevice9* dev) {
    static bool s_firstLogged[MAX_HOOKS] = {};
    if (!s_firstLogged[idx]) {
        s_firstLogged[idx] = true;
        StartupLog("First EndScene hit [h%d]! dev=0x%08X owner=%s",
                   idx, (unsigned int)(uintptr_t)dev, g_hooks[idx].esMod);
    }
    InterlockedIncrement(&g_hooks[idx].esHits);
    g_lastEsTick = GetTickCount();
    CheckDeviceChange();
    TickFrameEnd(idx, dev, "EndScene");
    return g_hooks[idx].origES(dev);
}

static HRESULT STDMETHODCALLTYPE OnPresent(int idx, IDirect3DDevice9* dev, const RECT* sr, const RECT* dr, HWND h, const RGNDATA* rg) {
    static bool s_firstPrLogged[MAX_HOOKS] = {};
    if (!s_firstPrLogged[idx]) {
        s_firstPrLogged[idx] = true;
        StartupLog("First Present hit [h%d]! dev=0x%08X owner=%s",
                   idx, (unsigned int)(uintptr_t)dev, g_hooks[idx].prMod);
    }
    InterlockedIncrement(&g_hooks[idx].prHits);
    CheckDeviceChange();
    if ((GetTickCount() - g_lastEsTick) > 250) {
        TickFrameEnd(idx, dev, "Present-fallback");
    }
    return g_hooks[idx].origPR(dev, sr, dr, h, rg);
}

// ============================================================================
// Template Thunks (MAX_HOOKS = 8)
// ============================================================================
#define DEFINE_DEV_THUNKS(IDX) \
static HRESULT STDMETHODCALLTYPE T_PR_##IDX(IDirect3DDevice9* d, const RECT* s, const RECT* dr, HWND h, const RGNDATA* r) { return OnPresent(IDX, d, s, dr, h, r); } \
static HRESULT STDMETHODCALLTYPE T_CT_##IDX(IDirect3DDevice9* d, UINT w, UINT h, UINT l, DWORD u, D3DFORMAT f, D3DPOOL p, IDirect3DTexture9** t, HANDLE* sh) { return OnCreateTexture(IDX, d, w, h, l, u, f, p, t, sh); } \
static HRESULT STDMETHODCALLTYPE T_RT_##IDX(IDirect3DDevice9* d, DWORD ri, IDirect3DSurface9* s) { return OnSetRenderTarget(IDX, d, ri, s); } \
static HRESULT STDMETHODCALLTYPE T_ES_##IDX(IDirect3DDevice9* d) { return OnEndScene(IDX, d); } \
static HRESULT STDMETHODCALLTYPE T_CSB_##IDX(IDirect3DDevice9* d, D3DSTATEBLOCKTYPE ty, IDirect3DStateBlock9** sb) { return OnCreateStateBlock(IDX, d, ty, sb); } \
static HRESULT STDMETHODCALLTYPE T_ESB_##IDX(IDirect3DDevice9* d, IDirect3DStateBlock9** sb) { return OnEndStateBlock(IDX, d, sb); } \
static HRESULT STDMETHODCALLTYPE T_ST_##IDX(IDirect3DDevice9* d, DWORD st, IDirect3DBaseTexture9* tx) { return OnSetTexture(IDX, d, st, tx); } \
static HRESULT STDMETHODCALLTYPE T_DP_##IDX(IDirect3DDevice9* d, D3DPRIMITIVETYPE pt, UINT sv, UINT pc) { return OnDP(IDX, d, pt, sv, pc); } \
static HRESULT STDMETHODCALLTYPE T_DIP_##IDX(IDirect3DDevice9* d, D3DPRIMITIVETYPE pt, INT bvi, UINT mv, UINT nv, UINT si, UINT pc) { return OnDIP(IDX, d, pt, bvi, mv, nv, si, pc); } \
static HRESULT STDMETHODCALLTYPE T_DPUP_##IDX(IDirect3DDevice9* d, D3DPRIMITIVETYPE pt, UINT pc, const void* vd, UINT sr) { return OnDPUP(IDX, d, pt, pc, vd, sr); } \
static HRESULT STDMETHODCALLTYPE T_DIPUP_##IDX(IDirect3DDevice9* d, D3DPRIMITIVETYPE pt, UINT mv, UINT nv, UINT pc, const void* id, D3DFORMAT ifm, const void* vd, UINT sr) { return OnDIPUP(IDX, d, pt, mv, nv, pc, id, ifm, vd, sr); }

DEFINE_DEV_THUNKS(0)
DEFINE_DEV_THUNKS(1)
DEFINE_DEV_THUNKS(2)
DEFINE_DEV_THUNKS(3)
DEFINE_DEV_THUNKS(4)
DEFINE_DEV_THUNKS(5)
DEFINE_DEV_THUNKS(6)
DEFINE_DEV_THUNKS(7)

#define ARR8(pfx) { pfx##0, pfx##1, pfx##2, pfx##3, pfx##4, pfx##5, pfx##6, pfx##7 }

static FnPresent          g_tPR[MAX_HOOKS]    = ARR8(T_PR_);
static FnCreateTexture    g_tCT[MAX_HOOKS]    = ARR8(T_CT_);
static FnSetRenderTarget  g_tRT[MAX_HOOKS]    = ARR8(T_RT_);
static FnEndScene         g_tES[MAX_HOOKS]    = ARR8(T_ES_);
static FnCreateStateBlock g_tCSB[MAX_HOOKS]   = ARR8(T_CSB_);
static FnEndStateBlock    g_tESB[MAX_HOOKS]   = ARR8(T_ESB_);
static FnSetTexture       g_tST[MAX_HOOKS]    = ARR8(T_ST_);
static FnDP               g_tDP[MAX_HOOKS]    = ARR8(T_DP_);
static FnDIP              g_tDIP[MAX_HOOKS]   = ARR8(T_DIP_);
static FnDPUP             g_tDPUP[MAX_HOOKS]  = ARR8(T_DPUP_);
static FnDIPUP            g_tDIPUP[MAX_HOOKS] = ARR8(T_DIPUP_);

static bool HotpatchFunction(void* target, void* detour, void** outOrig, char* outPad, size_t padSz, char* outInfo, size_t infoSz, const char* label) {
    uint8_t* p = (uint8_t*)target;
    if (!p) {
        snprintf(outInfo, infoSz, "null-target");
        return false;
    }
    char owner[48];
    FormatOwnerMod(target, owner, sizeof(owner));
    if (lstrcmpiA(owner, "d3d9.dll") != 0) {
        snprintf(outInfo, infoSz, "skip(owner=%s)", owner);
        return false;
    }
    if (p[0] != 0x8B || p[1] != 0xFF) {
        snprintf(outInfo, infoSz, "no-hotpatch-prolog(%02X %02X)", p[0], p[1]);
        StartupLog("Detour %s gagal: prolog=%02X %02X addr=0x%08X", label, p[0], p[1], (unsigned int)(uintptr_t)target);
        return false;
    }
    uint8_t padByte = p[-5];
    bool padOk = (padByte == 0xCC || padByte == 0x90);
    for (int i = -5; i <= -1 && padOk; i++) {
        if (p[i] != padByte) padOk = false;
    }
    if (!padOk) {
        snprintf(outInfo, infoSz, "bad-pad(%02X %02X %02X %02X %02X)", p[-5], p[-4], p[-3], p[-2], p[-1]);
        StartupLog("Detour %s gagal: %s addr=0x%08X", label, outInfo, (unsigned int)(uintptr_t)target);
        return false;
    }

    DWORD oldProt = 0;
    if (!VirtualProtect(p - 5, 7, PAGE_EXECUTE_READWRITE, &oldProt)) {
        snprintf(outInfo, infoSz, "VirtualProtect-fail");
        return false;
    }
    *outOrig = (void*)(p + 2);
    int32_t rel = (int32_t)((uintptr_t)detour - (uintptr_t)p);
    p[-5] = 0xE9;
    memcpy(p - 4, &rel, 4);
    p[0] = 0xEB;
    p[1] = 0xF9;
    VirtualProtect(p - 5, 7, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), p - 5, 7);

    snprintf(outPad, padSz, "%02X", padByte);
    snprintf(outInfo, infoSz, "hotpatch-OK(addr=0x%08X pad=%s)", (unsigned int)(uintptr_t)target, outPad);
    StartupLog("Detour %s hotpatch OK! addr=0x%08X pad=%s", label, (unsigned int)(uintptr_t)target, outPad);
    return true;
}

static int InstallVtblHook(IDirect3DDevice9* dev, const char* reason) {
    if (!dev) return -1;
    void** vtbl = (void**)SafeReadSlot((void**)dev, 0);
    if (!vtbl) return -1;

    EnterCriticalSection(&g_cs);
    for (int i = 0; i < g_hookCount; i++) {
        if (g_hooks[i].used && g_hooks[i].vtbl == vtbl) {
            g_hooks[i].dev = dev;
            LeaveCriticalSection(&g_cs);
            return i;
        }
    }
    if (g_hookCount >= MAX_HOOKS) {
        LeaveCriticalSection(&g_cs);
        return -1;
    }
    int idx = g_hookCount++;
    HookSlot& hk = g_hooks[idx];
    memset(&hk, 0, sizeof(hk));
    hk.used = true;
    hk.dev  = dev;
    hk.vtbl = vtbl;

    FormatOwnerMod(vtbl[17], hk.prMod,  sizeof(hk.prMod));
    FormatOwnerMod(vtbl[23], hk.ctMod,  sizeof(hk.ctMod));
    FormatOwnerMod(vtbl[37], hk.rtMod,  sizeof(hk.rtMod));
    FormatOwnerMod(vtbl[42], hk.esMod,  sizeof(hk.esMod));
    FormatOwnerMod(vtbl[59], hk.csbMod, sizeof(hk.csbMod));
    FormatOwnerMod(vtbl[61], hk.esbMod, sizeof(hk.esbMod));
    FormatOwnerMod(vtbl[65], hk.stMod,  sizeof(hk.stMod));
    FormatOwnerMod(vtbl[82], hk.dipMod, sizeof(hk.dipMod));

    void *oPR=nullptr, *oCT=nullptr, *oRT=nullptr, *oES=nullptr, *oCSB=nullptr, *oESB=nullptr;
    void *oST=nullptr, *oDP=nullptr, *oDIP=nullptr, *oDPUP=nullptr, *oDIPUP=nullptr;

    PatchVtblSlot(vtbl, 17, (void*)g_tPR[idx],    &oPR);
    PatchVtblSlot(vtbl, 23, (void*)g_tCT[idx],    &oCT);
    PatchVtblSlot(vtbl, 37, (void*)g_tRT[idx],    &oRT);
    PatchVtblSlot(vtbl, 42, (void*)g_tES[idx],    &oES);
    PatchVtblSlot(vtbl, 59, (void*)g_tCSB[idx],   &oCSB);
    PatchVtblSlot(vtbl, 61, (void*)g_tESB[idx],   &oESB);
    bool stOk = PatchVtblSlot(vtbl, 65, (void*)g_tST[idx], &oST);
    PatchVtblSlot(vtbl, 81, (void*)g_tDP[idx],    &oDP);
    PatchVtblSlot(vtbl, 82, (void*)g_tDIP[idx],   &oDIP);
    PatchVtblSlot(vtbl, 83, (void*)g_tDPUP[idx],  &oDPUP);
    PatchVtblSlot(vtbl, 84, (void*)g_tDIPUP[idx], &oDIPUP);

    hk.origPR    = (FnPresent)oPR;
    hk.origCT    = (FnCreateTexture)oCT;
    hk.origRT    = (FnSetRenderTarget)oRT;
    hk.origES    = (FnEndScene)oES;
    hk.origCSB   = (FnCreateStateBlock)oCSB;
    hk.origESB   = (FnEndStateBlock)oESB;
    hk.origST    = (FnSetTexture)oST;
    hk.origDP    = (FnDP)oDP;
    hk.origDIP   = (FnDIP)oDIP;
    hk.origDPUP  = (FnDPUP)oDPUP;
    hk.origDIPUP = (FnDIPUP)oDIPUP;
    hk.ourPR = (void*)g_tPR[idx];
    hk.ourES = (void*)g_tES[idx];

    if (lstrcmpiA(hk.stMod, "d3d9.dll") == 0) {
        if (!g_d3d9Dev) {
            g_d3d9Dev = dev;
            g_d3d9OrigVtbl = vtbl;
        }
        if (!g_detStOk) {
            void* origFn = nullptr;
            g_detStOk = HotpatchFunction(oST, (void*)Detour_RealSetTexture, &origFn,
                                         g_detStPad, sizeof(g_detStPad),
                                         g_detStInfo, sizeof(g_detStInfo), "d3d9::SetTexture");
            g_origRealST = (FnSetTexture)origFn;
        }
        if (!g_detRtOk) {
            void* origFn = nullptr;
            g_detRtOk = HotpatchFunction(oRT, (void*)Detour_RealSetRenderTarget, &origFn,
                                         g_detRtPad, sizeof(g_detRtPad),
                                         g_detRtInfo, sizeof(g_detRtInfo), "d3d9::SetRenderTarget");
            g_origRealRT = (FnSetRenderTarget)origFn;
        }
    }

    StartupLog("Patched [h%d] (%s) dev=0x%08X vtbl=0x%08X stOk=%d | PR=%s CT=%s RT=%s ES=%s CSB=%s ST=%s DIP=%s",
               idx, reason, (unsigned int)(uintptr_t)dev, (unsigned int)(uintptr_t)vtbl, stOk ? 1 : 0,
               hk.prMod, hk.ctMod, hk.rtMod, hk.esMod, hk.csbMod, hk.stMod, hk.dipMod);
    LeaveCriticalSection(&g_cs);
    return idx;
}

static void DiscoverAndHookRealD3D9(IDirect3DDevice9* dev) {
    ScopedTls guard(g_tlsInDump);
    IDirect3DTexture9* tmp = nullptr;
    if (SUCCEEDED(dev->CreateTexture(4, 4, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_DEFAULT, &tmp, nullptr)) && tmp) {
        IDirect3DDevice9* realDev = nullptr;
        if (SUCCEEDED(tmp->GetDevice(&realDev)) && realDev) {
            InstallVtblHook(realDev, "stTex-GetDevice");
            realDev->Release();
        }
        tmp->Release();
    }
}

static void LogHeartbeat(const char* label) {
    IDirect3DDevice9* gdev = SafeReadGameDev();
    StartupLog("HB(%s) active=h%ld hooks=%d sbVtbl=%d sbApp=%ld dev0xC97C28=0x%08X",
               label, (long)g_activeHook, g_hookCount, g_sbHookCount,
               (long)g_sbApplyAllTime, (unsigned int)(uintptr_t)gdev);
    for (int i = 0; i < g_hookCount; i++) {
        void* s42 = SafeReadSlot(g_hooks[i].vtbl, 42);
        void* s17 = SafeReadSlot(g_hooks[i].vtbl, 17);
        int ok42 = (s42 == g_hooks[i].ourES) ? 1 : 0;
        int ok17 = (s17 == g_hooks[i].ourPR) ? 1 : 0;
        char m42[32] = "OK", m17[32] = "OK";
        if (!ok42 && s42) FormatOwnerMod(s42, m42, sizeof(m42));
        if (!ok17 && s17) FormatOwnerMod(s17, m17, sizeof(m17));
        StartupLog("  [h%d] esHits=%ld prHits=%ld ct=%ld rt=%ld v42=%s v17=%s",
                   i, (long)g_hooks[i].esHits, (long)g_hooks[i].prHits,
                   (long)g_hooks[i].ctTotal, (long)g_hooks[i].rtTotal, m42, m17);
    }
}

static DWORD WINAPI WorkerThread(LPVOID) {
    char cwd[MAX_PATH] = {};
    GetCurrentDirectoryA(MAX_PATH, cwd);
    StartupLog("=== mattext_diag v2.8 loaded === cwd=%s tls=(%lu,%lu,%lu,%lu,%lu)",
               cwd, (unsigned long)g_tlsStDepth, (unsigned long)g_tlsRtDepth,
               (unsigned long)g_tlsDipDepth, (unsigned long)g_tlsInSB, (unsigned long)g_tlsInDump);

    IDirect3DDevice9* dev = nullptr;
    for (int i = 0; i < 1200; i++) {
        dev = SafeReadGameDev();
        if (dev) break;
        Sleep(50);
    }
    if (!dev) {
        StartupLog("Timeout menunggu device 0xC97C28");
        return 0;
    }

    RefreshModules(true);
    int h0 = InstallVtblHook(dev, "init");
    InterlockedExchange(&g_activeHook, h0);
    g_activeDev = dev;
    g_lastEsTick = GetTickCount();
    DiscoverAndHookRealD3D9(dev);

    DWORD initTick = GetTickCount();
    bool hb5 = false, hb15 = false;
    bool prevF9 = false, prevF8 = false, prevF11 = false;

    while (true) {
        Sleep(20);
        DWORD now = GetTickCount();

        CheckDeviceChange();

        if (!hb5 && (now - initTick) >= 5000) { hb5 = true; LogHeartbeat("5s"); }
        if (!hb15 && (now - initTick) >= 15000) { hb15 = true; LogHeartbeat("15s"); }

        bool curF9  = (GetAsyncKeyState(VK_F9)  & 0x8000) != 0;
        bool curF8  = (GetAsyncKeyState(VK_F8)  & 0x8000) != 0;
        bool curF11 = (GetAsyncKeyState(VK_F11) & 0x8000) != 0;

        if ((curF9 && !prevF9) || (curF8 && !prevF8)) {
            const char* keyName = (curF9 && !prevF9) ? "F9" : "F8";
            if (InterlockedCompareExchange(&g_dumpState, 1, 0) == 0) {
                g_dumpReqTick = now;
                StartupLog("Hotkey %s diterima! (stripMode=%d frame=%lu)", keyName, g_stripMode, (unsigned long)g_frameNo);
                Beep(1000, 90);
            } else {
                StartupLog("Hotkey %s diabaikan, g_dumpState=%ld", keyName, (long)g_dumpState);
            }
        }
        if (curF11 && !prevF11) {
            g_stripMode = (g_stripMode + 1) % 5;
            StartupLog("Hotkey F11 stripMode -> %d", g_stripMode);
            if (g_stripMode == 0) Beep(1800, 80);
            else { for (int i = 0; i < g_stripMode; i++) Beep(600 + i * 150, 60); }
        }
        prevF9 = curF9; prevF8 = curF8; prevF11 = curF11;

        LONG st = g_dumpState;
        if ((st == 1 || st == 2) && (now - g_dumpReqTick) > 2000) {
            if (InterlockedCompareExchange(&g_dumpState, 3, st) == st) {
                StartupLog("TIMEOUT dump (state=%ld >2s), paksa tulis log.txt!", (long)st);
                LogHeartbeat("timeout");
                RefreshModules(true);
                FinalizeDump(nullptr, "timeout");
                InterlockedExchange(&g_dumpState, 0);
            }
        }
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_selfMod = hMod;
        DisableThreadLibraryCalls(hMod);
        InitializeCriticalSection(&g_cs);
        g_tlsStDepth  = TlsAlloc();
        g_tlsRtDepth  = TlsAlloc();
        g_tlsDipDepth = TlsAlloc();
        g_tlsInSB     = TlsAlloc();
        g_tlsInDump   = TlsAlloc();
        HANDLE th = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
        if (th) CloseHandle(th);
    }
    return TRUE;
}
