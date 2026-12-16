// src/util/win_util.h
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cscc::util {

struct UniqueHandle {
    HANDLE h = nullptr;
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE handle) : h(handle) {}
    ~UniqueHandle() { reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& o) noexcept : h(o.h) { o.h = nullptr; }
    UniqueHandle& operator=(UniqueHandle&& o) noexcept {
        if (this != &o) { reset(); h = o.h; o.h = nullptr; }
        return *this;
    }
    void reset(HANDLE nh = nullptr) {
        if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
        h = nh;
    }
    bool valid() const { return h != nullptr && h != INVALID_HANDLE_VALUE; }
    HANDLE get() const { return h; }
};

std::string FileTimeToIsoString(FILETIME ft);
std::string UnixSecondsToIsoString(int64_t secs);
std::string ChromeTimeToIsoString(int64_t chromeMicros);
std::string NowIsoString();

std::string GetRegString(HKEY root, const wchar_t* subkey, const wchar_t* valueName);
bool GetRegDword(HKEY root, const wchar_t* subkey, const wchar_t* valueName, DWORD& out);

std::string GetExeDirectory();
bool PathExistsUtf8(const std::string& path);
std::string ComputeFileSha256(const std::string& utf8Path);
bool IsFileDigitallySigned(const std::wstring& path);
std::string ExtractFileIconDataUrl(const std::string& utf8Path);
std::string ExtractExtensionIconDataUrl(const std::string& extWithDot, bool isDir);

void RevealPathInExplorer(const std::string& utf8Path);
void OpenFolderInExplorer(const std::string& utf8Path);
void OpenExternalUrl(const std::string& utf8Url);
void OpenUrlInBrowser(const std::string& browserName, const std::string& utf8Url);

std::vector<unsigned char> EncodeHBitmapToPng(HBITMAP hbm, int width, int height);

} // namespace cscc::util
