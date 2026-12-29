#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d9.h>
#include <cstdio>
#include <vector>
#include <algorithm>

typedef HRESULT(WINAPI* SetTextureFn)(IDirect3DDevice9*, DWORD, IDirect3DBaseTexture9*);
typedef HRESULT(WINAPI* EndSceneFn)(IDirect3DDevice9*);

static SetTextureFn g_origSetTexture = nullptr;
static EndSceneFn   g_origEndScene   = nullptr;
static bool         g_capturing      = false;

struct Entry {
    IDirect3DTexture9* tex;
    D3DSURFACE_DESC    desc;
    bool               hasPS;
};
static std::vector<Entry> g_entries;

static void SaveBmp32(IDirect3DDevice9* dev, IDirect3DTexture9* tex, const D3DSURFACE_DESC& desc, const char* path) {
    if (desc.Format != D3DFMT_A8R8G8B8 && desc.Format != D3DFMT_X8R8G8B8) return;
    if (desc.MultiSampleType != D3DMULTISAMPLE_NONE) return;

    IDirect3DSurface9* src = nullptr;
    if (FAILED(tex->GetSurfaceLevel(0, &src)) || !src) return;

    IDirect3DSurface9* sys = nullptr;
    if (FAILED(dev->CreateOffscreenPlainSurface(desc.Width, desc.Height, desc.Format, D3DPOOL_SYSTEMMEM, &sys, nullptr)) || !sys) {
        src->Release();
        return;
    }

    if (SUCCEEDED(dev->GetRenderTargetData(src, sys))) {
        D3DLOCKED_RECT lr{};
        if (SUCCEEDED(sys->LockRect(&lr, nullptr, D3DLOCK_READONLY))) {
            FILE* f = fopen(path, "wb");
            if (f) {
                DWORD rowBytes = desc.Width * 4;
                DWORD imgBytes = rowBytes * desc.Height;

                BITMAPFILEHEADER bfh{};
                bfh.bfType = 0x4D42;
                bfh.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
                bfh.bfSize = bfh.bfOffBits + imgBytes;

                BITMAPINFOHEADER bih{};
                bih.biSize = sizeof(BITMAPINFOHEADER);
                bih.biWidth = (LONG)desc.Width;
                bih.biHeight = -(LONG)desc.Height; // top-down
                bih.biPlanes = 1;
                bih.biBitCount = 32;
                bih.biCompression = BI_RGB;
                bih.biSizeImage = imgBytes;

                fwrite(&bfh, sizeof(bfh), 1, f);
                fwrite(&bih, sizeof(bih), 1, f);
                const BYTE* p = (const BYTE*)lr.pBits;
                for (UINT y = 0; y < desc.Height; ++y) {
                    fwrite(p + y * lr.Pitch, 1, rowBytes, f);
                }
                fclose(f);
            }
            sys->UnlockRect();
        }
    }

    sys->Release();
    src->Release();
}

static HRESULT WINAPI Hook_SetTexture(IDirect3DDevice9* dev, DWORD stage, IDirect3DBaseTexture9* pTex) {
    if (g_capturing && stage == 0 && pTex && g_entries.size() < 64) {
        if (pTex->GetType() == D3DRTYPE_TEXTURE) {
            IDirect3DTexture9* tex = nullptr;
            if (SUCCEEDED(pTex->QueryInterface(__uuidof(IDirect3DTexture9), (void**)&tex)) && tex) {
                auto it = std::find_if(g_entries.begin(), g_entries.end(),
                    [tex](const Entry& e) { return e.tex == tex; });
                if (it == g_entries.end()) {
                    D3DSURFACE_DESC desc{};
                    if (SUCCEEDED(tex->GetLevelDesc(0, &desc)) &&
                        (desc.Usage & D3DUSAGE_RENDERTARGET) &&
                        desc.Width <= 512 && desc.Height <= 512) {
                        IDirect3DPixelShader9* ps = nullptr;
                        dev->GetPixelShader(&ps);
                        bool hasPS = (ps != nullptr);
                        if (ps) ps->Release();
                        g_entries.push_back({ tex, desc, hasPS });
                        tex = nullptr;
                    }
                }
                if (tex) tex->Release();
            }
        }
    }
    return g_origSetTexture(dev, stage, pTex);
}

static HRESULT WINAPI Hook_EndScene(IDirect3DDevice9* dev) {
    if (g_capturing) {
        g_capturing = false;
        CreateDirectoryA("mattext_dump", nullptr);
        FILE* log = fopen("mattext_dump\\log.txt", "w");
        for (size_t i = 0; i < g_entries.size(); ++i) {
            auto& e = g_entries[i];
            char path[128];
            snprintf(path, sizeof(path), "mattext_dump\\tex_%02zu_%ux%u.bmp", i, e.desc.Width, e.desc.Height);
            if (log) {
                fprintf(log, "[%02zu] %ux%u fmt=%u usage=0x%lX pool=%u hasPS=%d -> %s\n",
                    i, e.desc.Width, e.desc.Height, (unsigned)e.desc.Format,
                    (unsigned long)e.desc.Usage, (unsigned)e.desc.Pool, e.hasPS ? 1 : 0, path);
            }
            SaveBmp32(dev, e.tex, e.desc, path);
            e.tex->Release();
        }
        if (log) {
            fprintf(log, "Total render-target <=512x512: %zu\n", g_entries.size());
            fclose(log);
        }
        g_entries.clear();
        Beep(800, 120);
    } else if (GetAsyncKeyState(VK_F9) & 1) {
        g_capturing = true;
    }
    return g_origEndScene(dev);
}

static DWORD WINAPI InitThread(LPVOID) {
    IDirect3DDevice9* dev = nullptr;
    for (int i = 0; i < 600; ++i) {
        dev = *(IDirect3DDevice9**)0xC97C28;
        if (dev) break;
        Sleep(100);
    }
    if (!dev) return 0;

    Sleep(3000); // tunggu proxy/shader selesai pasang hook
    dev = *(IDirect3DDevice9**)0xC97C28;
    if (!dev) return 0;

    void** vtbl = *(void***)dev;
    DWORD oldProt = 0;
    if (VirtualProtect(&vtbl[42], sizeof(void*), PAGE_EXECUTE_READWRITE, &oldProt)) {
        g_origEndScene = (EndSceneFn)vtbl[42];
        vtbl[42] = (void*)&Hook_EndScene;
        VirtualProtect(&vtbl[42], sizeof(void*), oldProt, &oldProt);
    }
    if (VirtualProtect(&vtbl[65], sizeof(void*), PAGE_EXECUTE_READWRITE, &oldProt)) {
        g_origSetTexture = (SetTextureFn)vtbl[65];
        vtbl[65] = (void*)&Hook_SetTexture;
        VirtualProtect(&vtbl[65], sizeof(void*), oldProt, &oldProt);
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
