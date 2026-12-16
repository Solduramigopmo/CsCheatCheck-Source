// src/util/win_util.cpp
#include "util/win_util.h"
#include "util/json_util.h"

#include <bcrypt.h>
#include <shellapi.h>
#include <shlobj.h>
#include <softpub.h>
#include <wincodec.h>
#include <wintrust.h>

#include <cstdio>
#include <ctime>
#include <filesystem>
#include <mutex>
#include <unordered_map>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "windowscodecs.lib")
#pragma comment(lib, "shell32.lib")

namespace cscc::util {

namespace {

std::string FormatSystemTime(const SYSTEMTIME& st) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

} // namespace

std::string FileTimeToIsoString(FILETIME ft) {
    if (ft.dwHighDateTime == 0 && ft.dwLowDateTime == 0) return {};
    FILETIME localFt{};
    SYSTEMTIME st{};
    if (!FileTimeToLocalFileTime(&ft, &localFt)) localFt = ft;
    if (!FileTimeToSystemTime(&localFt, &st)) return {};
    if (st.wYear < 1970 || st.wYear > 2100) return {};
    return FormatSystemTime(st);
}

std::string UnixSecondsToIsoString(int64_t secs) {
    if (secs <= 0) return {};
    // Convert Unix epoch seconds to Windows FILETIME (100ns intervals since 1601-01-01)
    uint64_t ticks = (static_cast<uint64_t>(secs) + 11644473600ULL) * 10000000ULL;
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
    return FileTimeToIsoString(ft);
}

std::string ChromeTimeToIsoString(int64_t chromeMicros) {
    if (chromeMicros <= 0) return {};
    // Chrome WebKit epoch: microseconds since 1601-01-01 UTC
    uint64_t ticks = static_cast<uint64_t>(chromeMicros) * 10ULL;
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
    return FileTimeToIsoString(ft);
}

std::string NowIsoString() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    return FormatSystemTime(st);
}

std::string GetRegString(HKEY root, const wchar_t* subkey, const wchar_t* valueName) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) {
        if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hk) != ERROR_SUCCESS) {
            return {};
        }
    }
    DWORD type = 0, cb = 0;
    std::string result;
    if (RegQueryValueExW(hk, valueName, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && cb >= sizeof(wchar_t)) {
        std::wstring buf(cb / sizeof(wchar_t), L'\0');
        if (RegQueryValueExW(hk, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb) == ERROR_SUCCESS) {
            while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
            result = WideToUtf8(buf);
        }
    }
    RegCloseKey(hk);
    return result;
}

bool GetRegDword(HKEY root, const wchar_t* subkey, const wchar_t* valueName, DWORD& out) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) {
        if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    }
    DWORD type = 0, cb = sizeof(DWORD);
    bool ok = (RegQueryValueExW(hk, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&out), &cb) == ERROR_SUCCESS && type == REG_DWORD);
    RegCloseKey(hk);
    return ok;
}

std::string GetExeDirectory() {
    wchar_t path[MAX_PATH * 2]{};
    DWORD n = GetModuleFileNameW(nullptr, path, static_cast<DWORD>(std::size(path)));
    if (n == 0) return ".";
    std::filesystem::path p(path);
    return WideToUtf8(p.parent_path().wstring());
}

bool PathExistsUtf8(const std::string& path) {
    if (path.empty()) return false;
    std::wstring w = Utf8ToWide(path);
    return GetFileAttributesW(w.c_str()) != INVALID_FILE_ATTRIBUTES;
}

std::string ComputeFileSha256(const std::string& utf8Path) {
    std::wstring wpath = Utf8ToWide(utf8Path);
    UniqueHandle fh(CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!fh.valid()) return {};

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return {};

    DWORD hashObjLen = 0, cbData = 0, hashLen = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjLen), sizeof(hashObjLen), &cbData, 0);
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cbData, 0);

    std::vector<unsigned char> hashObj(hashObjLen);
    std::vector<unsigned char> digest(hashLen);
    std::string hex;

    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), hashObjLen, nullptr, 0, 0) == 0) {
        std::vector<unsigned char> buf(65536);
        DWORD read = 0;
        bool ok = true;
        while (ReadFile(fh.get(), buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr) && read > 0) {
            if (BCryptHashData(hHash, buf.data(), read, 0) != 0) { ok = false; break; }
        }
        if (ok && BCryptFinishHash(hHash, digest.data(), hashLen, 0) == 0) {
            static constexpr char kHex[] = "0123456789abcdef";
            hex.reserve(hashLen * 2);
            for (unsigned char b : digest) {
                hex.push_back(kHex[b >> 4]);
                hex.push_back(kHex[b & 0x0F]);
            }
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return hex;
}

bool IsFileDigitallySigned(const std::wstring& path) {
    if (path.empty()) return false;
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();

    WINTRUST_DATA wtd{};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &fileInfo;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &action, &wtd);
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wtd);
    return status == ERROR_SUCCESS;
}

std::vector<unsigned char> EncodeHBitmapToPng(HBITMAP hbm, int width, int height) {
    std::vector<unsigned char> png;
    if (!hbm || width <= 0 || height <= 0) return png;

    IWICImagingFactory* factory = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory));
    if (FAILED(hr) || !factory) return png;

    IWICBitmap* wicBmp = nullptr;
    if (SUCCEEDED(factory->CreateBitmapFromHBITMAP(hbm, nullptr, WICBitmapIgnoreAlpha, &wicBmp)) && wicBmp) {
        IStream* stream = nullptr;
        if (SUCCEEDED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) && stream) {
            IWICBitmapEncoder* encoder = nullptr;
            if (SUCCEEDED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) && encoder) {
                if (SUCCEEDED(encoder->Initialize(stream, WICBitmapEncoderNoCache))) {
                    IWICBitmapFrameEncode* frame = nullptr;
                    if (SUCCEEDED(encoder->CreateNewFrame(&frame, nullptr)) && frame) {
                        if (SUCCEEDED(frame->Initialize(nullptr))) {
                            frame->SetSize(static_cast<UINT>(width), static_cast<UINT>(height));
                            WICPixelFormatGUID fmt = GUID_WICPixelFormat32bppBGRA;
                            frame->SetPixelFormat(&fmt);
                            if (SUCCEEDED(frame->WriteSource(wicBmp, nullptr)) && SUCCEEDED(frame->Commit())) {
                                encoder->Commit();
                                HGLOBAL hMem = nullptr;
                                if (SUCCEEDED(GetHGlobalFromStream(stream, &hMem)) && hMem) {
                                    SIZE_T sz = GlobalSize(hMem);
                                    void* ptr = GlobalLock(hMem);
                                    if (ptr && sz > 0) {
                                        png.assign(static_cast<unsigned char*>(ptr), static_cast<unsigned char*>(ptr) + sz);
                                    }
                                    if (ptr) GlobalUnlock(hMem);
                                }
                            }
                        }
                        frame->Release();
                    }
                }
                encoder->Release();
            }
            stream->Release();
        }
        wicBmp->Release();
    }
    factory->Release();
    return png;
}

std::string ExtractFileIconDataUrl(const std::string& utf8Path) {
    if (utf8Path.empty()) return {};
    std::wstring wpath = Utf8ToWide(utf8Path);
    SHFILEINFOW sfi{};
    if (!SHGetFileInfoW(wpath.c_str(), 0, &sfi, sizeof(sfi), SHGFI_ICON | SHGFI_SMALLICON) || !sfi.hIcon) {
        return {};
    }

    std::string dataUrl;
    IWICImagingFactory* factory = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))) && factory) {
        IWICBitmap* wicBmp = nullptr;
        if (SUCCEEDED(factory->CreateBitmapFromHICON(sfi.hIcon, &wicBmp)) && wicBmp) {
            IStream* stream = nullptr;
            if (SUCCEEDED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) && stream) {
                IWICBitmapEncoder* enc = nullptr;
                if (SUCCEEDED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &enc)) && enc) {
                    if (SUCCEEDED(enc->Initialize(stream, WICBitmapEncoderNoCache))) {
                        IWICBitmapFrameEncode* frame = nullptr;
                        if (SUCCEEDED(enc->CreateNewFrame(&frame, nullptr)) && frame) {
                            if (SUCCEEDED(frame->Initialize(nullptr)) &&
                                SUCCEEDED(frame->WriteSource(wicBmp, nullptr)) &&
                                SUCCEEDED(frame->Commit()) &&
                                SUCCEEDED(enc->Commit())) {
                                HGLOBAL hMem = nullptr;
                                if (SUCCEEDED(GetHGlobalFromStream(stream, &hMem)) && hMem) {
                                    SIZE_T sz = GlobalSize(hMem);
                                    void* p = GlobalLock(hMem);
                                    if (p && sz > 0) {
                                        dataUrl = "data:image/png;base64," + Base64Encode(static_cast<unsigned char*>(p), sz);
                                    }
                                    if (p) GlobalUnlock(hMem);
                                }
                            }
                            frame->Release();
                        }
                    }
                    enc->Release();
                }
                stream->Release();
            }
            wicBmp->Release();
        }
        factory->Release();
    }
    DestroyIcon(sfi.hIcon);
    return dataUrl;
}

std::string ExtractExtensionIconDataUrl(const std::string& extWithDot, bool isDir) {
    static std::mutex sMtx;
    static std::unordered_map<std::string, std::string> sCache;

    std::string key = isDir ? "<dir>" : ToLowerAscii(extWithDot);
    if (key.empty()) key = ".__none__";
    {
        std::lock_guard<std::mutex> lk(sMtx);
        if (auto it = sCache.find(key); it != sCache.end()) return it->second;
    }

    // Ensure COM is initialized on calling thread for WIC
    HRESULT coHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    std::wstring dummyName = isDir ? L"folder" : (key == ".__none__" ? L"file" : (L"file" + Utf8ToWide(key)));
    DWORD attrs = isDir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    SHFILEINFOW sfi{};
    std::string dataUrl;
    if (SHGetFileInfoW(dummyName.c_str(), attrs, &sfi, sizeof(sfi),
                       SHGFI_ICON | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES) && sfi.hIcon) {
        IWICImagingFactory* factory = nullptr;
        if (SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))) && factory) {
            IWICBitmap* wicBmp = nullptr;
            if (SUCCEEDED(factory->CreateBitmapFromHICON(sfi.hIcon, &wicBmp)) && wicBmp) {
                IStream* stream = nullptr;
                if (SUCCEEDED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) && stream) {
                    IWICBitmapEncoder* enc = nullptr;
                    if (SUCCEEDED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &enc)) && enc) {
                        if (SUCCEEDED(enc->Initialize(stream, WICBitmapEncoderNoCache))) {
                            IWICBitmapFrameEncode* frame = nullptr;
                            if (SUCCEEDED(enc->CreateNewFrame(&frame, nullptr)) && frame) {
                                if (SUCCEEDED(frame->Initialize(nullptr)) &&
                                    SUCCEEDED(frame->WriteSource(wicBmp, nullptr)) &&
                                    SUCCEEDED(frame->Commit()) &&
                                    SUCCEEDED(enc->Commit())) {
                                    HGLOBAL hMem = nullptr;
                                    if (SUCCEEDED(GetHGlobalFromStream(stream, &hMem)) && hMem) {
                                        SIZE_T sz = GlobalSize(hMem);
                                        void* p = GlobalLock(hMem);
                                        if (p && sz > 0) {
                                            dataUrl = "data:image/png;base64," + Base64Encode(static_cast<unsigned char*>(p), sz);
                                        }
                                        if (p) GlobalUnlock(hMem);
                                    }
                                }
                                frame->Release();
                            }
                        }
                        enc->Release();
                    }
                    stream->Release();
                }
                wicBmp->Release();
            }
            factory->Release();
        }
        DestroyIcon(sfi.hIcon);
    }
    if (SUCCEEDED(coHr)) CoUninitialize();

    {
        std::lock_guard<std::mutex> lk(sMtx);
        sCache.emplace(key, dataUrl);
    }
    return dataUrl;
}

void RevealPathInExplorer(const std::string& utf8Path) {
    if (utf8Path.empty()) return;
    std::wstring wpath = Utf8ToWide(utf8Path);
    PIDLIST_ABSOLUTE pidl = nullptr;
    if (SUCCEEDED(SHParseDisplayName(wpath.c_str(), nullptr, &pidl, 0, nullptr)) && pidl) {
        SHOpenFolderAndSelectItems(pidl, 0, nullptr, 0);
        CoTaskMemFree(pidl);
        return;
    }
    std::wstring args = L"/select,\"" + wpath + L"\"";
    ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
}

void OpenFolderInExplorer(const std::string& utf8Path) {
    if (utf8Path.empty()) return;
    std::wstring wpath = Utf8ToWide(utf8Path);
    ShellExecuteW(nullptr, L"open", wpath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void OpenExternalUrl(const std::string& utf8Url) {
    if (utf8Url.empty()) return;
    std::wstring wurl = Utf8ToWide(utf8Url);
    ShellExecuteW(nullptr, L"open", wurl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void OpenUrlInBrowser(const std::string& /*browserName*/, const std::string& utf8Url) {
    OpenExternalUrl(utf8Url);
}

} // namespace cscc::util
