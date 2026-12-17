// src/scanners/recent_actions.cpp
#include "scanners/recent_actions.h"
#include "scanners/forensic_collectors.h"
#include "util/json_util.h"
#include "util/win_util.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <oleauto.h>
#define JET_VERSION 0x0600
#include <esent.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace fs = std::filesystem;

namespace cscc::scanners {
namespace {

// ============================================================================
// Common Utilities
// ============================================================================
std::string GetEnvUtf8(const wchar_t* name) {
    wchar_t buf[32768];
    DWORD n = GetEnvironmentVariableW(name, buf, 32768);
    if (!n || n >= 32768) return {};
    return util::WideToUtf8(std::wstring_view(buf, n));
}

std::string BaseNameUtf8(const std::string& p) {
    size_t pos = p.find_last_of("\\/");
    return (pos == std::string::npos) ? p : p.substr(pos + 1);
}

std::string FileTime64ToIso(uint64_t ft64) {
    if (ft64 < 116444736000000000ULL) return {};
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(ft64 & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>(ft64 >> 32);
    return util::FileTimeToIsoString(ft);
}

std::string DosDateTimeToIso(uint16_t dosDate, uint16_t dosTime) {
    if (dosDate == 0) return {};
    int year = ((dosDate >> 9) & 0x7F) + 1980;
    int month = (dosDate >> 5) & 0x0F;
    int day = dosDate & 0x1F;
    int hour = (dosTime >> 11) & 0x1F;
    int min = (dosTime >> 5) & 0x3F;
    int sec = (dosTime & 0x1F) * 2;
    if (month < 1 || month > 12 || day < 1 || day > 31) return {};
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d", year, month, day, hour, min, sec);
    return buf;
}

std::string OleDateToIso(double oleDate) {
    if (oleDate <= 0.0) return {};
    SYSTEMTIME st{};
    if (!VariantTimeToSystemTime(oleDate, &st)) return {};
    if (st.wYear < 1990 || st.wYear > 2100) return {};
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

// Convert MM/DD/YYYY HH:MM:SS (Amcache LinkDate) or YYYYMMDD (Uninstall InstallDate) to ISO
std::string NormalizeDateString(const std::string& raw) {
    if (raw.empty()) return {};
    // YYYY-MM-DD... already ISO
    if (raw.size() >= 10 && raw[4] == '-' && raw[7] == '-') return raw;
    // MM/DD/YYYY HH:MM:SS
    int m = 0, d = 0, y = 0, H = 0, M = 0, S = 0;
    if (std::sscanf(raw.c_str(), "%d/%d/%d %d:%d:%d", &m, &d, &y, &H, &M, &S) >= 3) {
        if (y >= 1980 && y <= 2100 && m >= 1 && m <= 12 && d >= 1 && d <= 31) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d", y, m, d, H, M, S);
            return buf;
        }
    }
    // YYYYMMDD
    if (raw.size() == 8 && std::all_of(raw.begin(), raw.end(), [](unsigned char c) { return std::isdigit(c); })) {
        return raw.substr(0, 4) + "-" + raw.substr(4, 2) + "-" + raw.substr(6, 2) + " 00:00:00";
    }
    return {};
}

bool IsSelfToolPath(const std::string& name, const std::string& path) {
    std::string nl = util::ToLowerAscii(name);
    std::string pl = util::ToLowerAscii(path);
    return nl.find("cscheatcheck") != std::string::npos || pl.find("cscheatcheck") != std::string::npos;
}

bool CheckSusSafe(const core::DetectionDatabase& db, const std::string& name, const std::string& path, std::string* reason = nullptr) {
    if (IsSelfToolPath(name, path)) return false;
    auto m = db.MatchFileNameOrPath(name, path, false);
    if (m.suspicious) {
        if (reason) *reason = m.rule;
        return true;
    }
    return false;
}

std::unordered_map<std::string, std::string> BuildDeviceToDriveMap() {
    std::unordered_map<std::string, std::string> m;
    wchar_t drives[512]{};
    DWORD n = GetLogicalDriveStringsW(511, drives);
    for (const wchar_t* p = drives; p < drives + n && *p; p += wcslen(p) + 1) {
        wchar_t drv[3] = {p[0], L':', 0};
        wchar_t target[512]{};
        if (QueryDosDeviceW(drv, target, 511) > 0) {
            m[util::ToLowerAscii(util::WideToUtf8(target))] = util::WideToUtf8(drv);
        }
    }
    return m;
}

std::string TranslateNtDevicePath(const std::string& path,
                                  const std::unordered_map<std::string, std::string>& devMap) {
    std::string lower = util::ToLowerAscii(path);
    for (const auto& [dev, drv] : devMap) {
        if (lower.rfind(dev, 0) == 0 && (path.size() == dev.size() || path[dev.size()] == '\\')) {
            return drv + path.substr(dev.size());
        }
    }
    // Strip \??\ prefix if present
    if (path.rfind("\\??\\", 0) == 0) return path.substr(4);
    return path;
}

std::string GetCachedIcon(const std::string& path, std::unordered_map<std::string, std::string>& cache) {
    if (path.empty()) return {};
    // Strip quotes & ,index from DisplayIcon strings
    std::string clean = path;
    if (!clean.empty() && clean.front() == '"') {
        size_t q = clean.find('"', 1);
        if (q != std::string::npos) clean = clean.substr(1, q - 1);
    }
    size_t comma = clean.rfind(',');
    if (comma != std::string::npos && comma > clean.find_last_of("\\/")) {
        clean = clean.substr(0, comma);
    }
    std::string key = util::ToLowerAscii(clean);
    auto it = cache.find(key);
    if (it != cache.end()) return it->second;
    if (cache.size() > 2500) return {}; // avoid unbounded memory growth
    std::string icon;
    if (util::PathExistsUtf8(clean)) {
        icon = util::ExtractFileIconDataUrl(clean);
    }
    cache.emplace(std::move(key), icon);
    return icon;
}

// ============================================================================
// 1. NVIDIA nvAppTimestamps Binary Parser (GPU & UWP processes)
// ============================================================================
void ScanNvidiaCache(const core::DetectionDatabase& db,
                     const std::string& detectedGpu,
                     const RecentActionsCallbacks& cb) {
    std::string gpuLow = util::ToLowerAscii(detectedGpu);
    if (!gpuLow.empty() &&
        gpuLow.find("nvidia") == std::string::npos &&
        gpuLow.find("geforce") == std::string::npos &&
        gpuLow.find("rtx") == std::string::npos &&
        gpuLow.find("gtx") == std::string::npos &&
        gpuLow.find("quadro") == std::string::npos) {
        if (cb.onNvidiaUnavailable) cb.onNvidiaUnavailable(detectedGpu);
        return;
    }

    if (cb.onNvidiaProgress) cb.onNvidiaProgress("Reading NVIDIA DRS nvAppTimestamps...");

    std::string programData = GetEnvUtf8(L"ProgramData");
    if (programData.empty()) programData = "C:\\ProgramData";
    std::wstring tsFile = util::Utf8ToWide(programData + "\\NVIDIA Corporation\\Drs\\nvAppTimestamps");

    std::vector<uint8_t> buf;
    {
        HANDLE h = CreateFileW(tsFile.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz{};
            if (GetFileSizeEx(h, &sz) && sz.QuadPart > 2 && sz.QuadPart < 64 * 1024 * 1024) {
                buf.resize(static_cast<size_t>(sz.QuadPart));
                DWORD read = 0;
                if (!ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr)) {
                    buf.clear();
                } else {
                    buf.resize(read);
                }
            }
            CloseHandle(h);
        }
    }

    struct NvParsed {
        uint64_t ft64 = 0;
        RecentActionEntry entry;
    };
    std::vector<NvParsed> entries;
    std::unordered_map<std::string, std::string> iconCache;

    if (buf.size() >= 14) {
        // Binary format:
        //   uint16 version (0x0001)
        //   repeated records:
        //     uint16 recType (1 = Win32 EXE, 2 = UWP Package)
        //     uint16 byteLen (UTF-16LE bytes excluding null terminator)
        //     wchar_t str[byteLen / 2]
        //     uint16 nullTerm (0x0000)
        //     uint64 filetime
        size_t pos = 2;
        while (pos + 4 <= buf.size()) {
            uint16_t recType = 0, byteLen = 0;
            std::memcpy(&recType, buf.data() + pos, 2);
            std::memcpy(&byteLen, buf.data() + pos + 2, 2);
            pos += 4;
            if ((recType != 1 && recType != 2) || byteLen == 0 || (byteLen & 1) != 0) break;
            if (pos + byteLen + 8 > buf.size()) break;

            std::wstring wpath(byteLen / 2, L'\0');
            std::memcpy(wpath.data(), buf.data() + pos, byteLen);
            while (!wpath.empty() && wpath.back() == L'\0') wpath.pop_back();
            pos += byteLen;

            uint64_t ft64 = 0;
            std::memcpy(&ft64, buf.data() + pos, 8);
            pos += 8;

            std::string pathUtf8 = util::WideToUtf8(wpath);
            if (recType == 1) {
                for (char& ch : pathUtf8) {
                    if (ch == '/') ch = '\\';
                }
            }

            NvParsed np;
            np.ft64 = ft64;
            np.entry.path = pathUtf8;
            np.entry.name = (recType == 1) ? BaseNameUtf8(pathUtf8) : pathUtf8;
            np.entry.event = (recType == 1) ? "nvidia_exe" : "nvidia_uwp";
            np.entry.date = FileTime64ToIso(ft64);
            np.entry.icon = (recType == 1) ? "exe" : "uwp";
            if (recType == 1) {
                np.entry.iconBase64 = GetCachedIcon(pathUtf8, iconCache);
            }
            np.entry.sus = CheckSusSafe(db, np.entry.name, np.entry.path);
            entries.push_back(std::move(np));
        }
    }

    std::sort(entries.begin(), entries.end(), [](const NvParsed& a, const NvParsed& b) {
        return a.ft64 > b.ft64;
    });

    for (const auto& np : entries) {
        if (cb.onRecentAction) cb.onRecentAction(np.entry);
    }

    if (cb.onNvidiaComplete) cb.onNvidiaComplete();
}

// ============================================================================
// 2. ShellBags (Real Recursive Windows Registry BagMRU SHITEMID Parser)
// ============================================================================
std::string FormatGuidLower(const uint8_t* b) {
    uint32_t d1; uint16_t d2, d3;
    std::memcpy(&d1, b, 4);
    std::memcpy(&d2, b + 4, 2);
    std::memcpy(&d3, b + 6, 2);
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return buf;
}

struct ParsedShellItem {
    std::string name;
    std::string absPath; // non-empty if item resets path (drive or known root folder)
    bool hasAbsPath = false;
    std::string modDate;
    std::string accDate;
};

ParsedShellItem ParseShellItemId(const std::vector<uint8_t>& raw,
                                 const std::unordered_map<std::string, std::pair<std::string, std::string>>& knownGuids) {
    ParsedShellItem out;
    if (raw.size() < 4) return out;
    uint8_t typ = raw[2];

    // Root folder GUID (0x1F)
    if (typ == 0x1F && raw.size() >= 20) {
        std::string g = FormatGuidLower(raw.data() + 4);
        auto it = knownGuids.find(g);
        if (it != knownGuids.end()) {
            out.name = it->second.first;
            out.absPath = it->second.second;
            out.hasAbsPath = true;
            return out;
        }
        out.name = "Shell:{" + g.substr(0, 8) + "}";
        out.absPath = "";
        out.hasAbsPath = true;
        return out;
    }

    // Delegate / UsersFiles folder (0x2E, 0x74)
    if ((typ == 0x2E || typ == 0x74) && raw.size() >= 20) {
        for (size_t off = 4; off + 16 <= raw.size(); ++off) {
            std::string g = FormatGuidLower(raw.data() + off);
            auto it = knownGuids.find(g);
            if (it != knownGuids.end()) {
                out.name = it->second.first;
                out.absPath = it->second.second;
                out.hasAbsPath = true;
                return out;
            }
        }
    }

    // Drive root (0x2F, 0x23, 0x25, 0x29)
    if ((typ & 0x70) == 0x20 && raw.size() >= 5) {
        std::string s;
        for (size_t i = 3; i < raw.size() && raw[i] != 0; ++i) {
            if (raw[i] >= 32 && raw[i] < 127) s.push_back(static_cast<char>(raw[i]));
            else break;
        }
        if (s.size() >= 2 && s[1] == ':') {
            std::string drv;
            drv.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(s[0]))));
            drv += ":\\";
            out.name = drv;
            out.absPath = drv;
            out.hasAbsPath = true;
            return out;
        }
    }

    // DOS Modified Date/Time in standard File/Folder item (offset 8..11)
    if ((typ & 0x70) == 0x30 && raw.size() >= 14) {
        uint16_t dDate = 0, dTime = 0;
        std::memcpy(&dDate, raw.data() + 8, 2);
        std::memcpy(&dTime, raw.data() + 10, 2);
        out.modDate = DosDateTimeToIso(dDate, dTime);
    }

    // Search for 0xBEEF0004 extension block (UTF-16LE long name + creation/access DOS dates)
    for (size_t i = 4; i + 4 <= raw.size(); ++i) {
        if (raw[i] == 0x04 && raw[i + 1] == 0x00 && raw[i + 2] == 0xEF && raw[i + 3] == 0xBE) {
            uint16_t bsize = 0, ver = 0;
            std::memcpy(&bsize, raw.data() + i - 4, 2);
            std::memcpy(&ver, raw.data() + i - 2, 2);
            size_t bstart = i - 4;
            size_t bend = std::min(raw.size(), bstart + static_cast<size_t>(bsize));

            if (i + 12 <= bend) {
                uint16_t aDate = 0, aTime = 0;
                std::memcpy(&aDate, raw.data() + i + 8, 2);
                std::memcpy(&aTime, raw.data() + i + 10, 2);
                std::string ad = DosDateTimeToIso(aDate, aTime);
                if (!ad.empty()) out.accDate = ad;
            }

            size_t noff = 0x2E;
            if (ver == 3) noff = 0x14;
            else if (ver == 7) noff = 0x26;
            else if (ver == 8) noff = 0x2A;
            else if (ver >= 9) noff = 0x2E;

            if (bstart + noff + 2 <= bend) {
                std::wstring wname;
                for (size_t p = bstart + noff; p + 1 < bend; p += 2) {
                    wchar_t wc = static_cast<wchar_t>(raw[p] | (raw[p + 1] << 8));
                    if (wc == 0) break;
                    wname.push_back(wc);
                }
                if (!wname.empty()) {
                    bool ok = true;
                    for (wchar_t wc : wname) {
                        if (wc < 32) { ok = false; break; }
                    }
                    if (ok) {
                        out.name = util::WideToUtf8(wname);
                        return out;
                    }
                }
            }
            break;
        }
    }

    // Fallback short ASCII name at offset 14 for 0x30..0x3F
    if ((typ & 0x70) == 0x30 && raw.size() > 14) {
        std::string s;
        for (size_t i = 14; i < raw.size() && raw[i] != 0; ++i) {
            if (raw[i] >= 32 && raw[i] < 127) s.push_back(static_cast<char>(raw[i]));
            else { s.clear(); break; }
        }
        if (!s.empty()) out.name = s;
    }

    return out;
}

void WalkBagMruKey(const std::wstring& subkey,
                   const std::string& prefix,
                   int depth,
                   const std::unordered_map<std::string, std::pair<std::string, std::string>>& knownGuids,
                   const core::DetectionDatabase& db,
                   std::vector<ShellBagEntry>& out) {
    if (depth > 20 || out.size() > 5000) return;

    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey.c_str(), 0, KEY_READ, &hk) != ERROR_SUCCESS) return;

    FILETIME keyWriteFt{};
    RegQueryInfoKeyW(hk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                     nullptr, nullptr, nullptr, nullptr, &keyWriteFt);
    std::string keyDate = util::FileTimeToIsoString(keyWriteFt);

    // Collect numeric binary values ("0", "1", ...)
    struct ChildVal {
        int num;
        std::wstring valName;
        std::vector<uint8_t> data;
    };
    std::vector<ChildVal> children;

    DWORD idx = 0;
    wchar_t vname[256];
    DWORD vnLen = 256, vtype = 0, dLen = 0;
    while (true) {
        vnLen = 256;
        dLen = 0;
        LONG rc = RegEnumValueW(hk, idx++, vname, &vnLen, nullptr, &vtype, nullptr, &dLen);
        if (rc != ERROR_SUCCESS) break;
        if (vtype != REG_BINARY || vnLen == 0 || dLen < 4 || dLen > 65536) continue;
        bool allDigits = true;
        for (DWORD i = 0; i < vnLen; ++i) {
            if (vname[i] < L'0' || vname[i] > L'9') { allDigits = false; break; }
        }
        if (!allDigits) continue;

        ChildVal cv;
        cv.valName.assign(vname, vnLen);
        cv.num = _wtoi(cv.valName.c_str());
        cv.data.resize(dLen);
        DWORD actualLen = dLen;
        if (RegQueryValueExW(hk, cv.valName.c_str(), nullptr, nullptr, cv.data.data(), &actualLen) == ERROR_SUCCESS) {
            cv.data.resize(actualLen);
            children.push_back(std::move(cv));
        }
    }
    RegCloseKey(hk);

    std::sort(children.begin(), children.end(), [](const ChildVal& a, const ChildVal& b) {
        return a.num < b.num;
    });

    for (const auto& ch : children) {
        auto item = ParseShellItemId(ch.data, knownGuids);
        std::string fullPath;
        if (item.hasAbsPath) {
            fullPath = item.absPath;
        } else if (!item.name.empty()) {
            if (!prefix.empty()) {
                fullPath = prefix;
                if (fullPath.back() != '\\') fullPath.push_back('\\');
                fullPath += item.name;
            } else {
                fullPath = item.name;
            }
        } else {
            fullPath = prefix;
        }

        if (!item.name.empty()) {
            ShellBagEntry e;
            e.name = item.name;
            e.fullPath = fullPath.empty() ? item.name : fullPath;
            e.depth = depth;
            e.modifiedDate = !item.modDate.empty() ? item.modDate : keyDate;
            e.accessDate = !item.accDate.empty() ? item.accDate : keyDate;

            bool isRealFsPath = (e.fullPath.size() >= 2 && e.fullPath[1] == ':');
            if (isRealFsPath) {
                DWORD attrs = GetFileAttributesW(util::Utf8ToWide(e.fullPath).c_str());
                e.status = (attrs != INVALID_FILE_ATTRIBUTES) ? "exists" : "deleted";
            } else {
                e.status = "exists";
            }
            e.sus = CheckSusSafe(db, e.name, e.fullPath);
            out.push_back(std::move(e));
        }

        WalkBagMruKey(subkey + L"\\" + ch.valName, fullPath, depth + 1, knownGuids, db, out);
    }
}

void ScanShellBags(const core::DetectionDatabase& db, const RecentActionsCallbacks& cb) {
    std::string up = GetEnvUtf8(L"USERPROFILE");
    if (up.empty()) up = "C:\\Users\\Public";

    std::unordered_map<std::string, std::pair<std::string, std::string>> knownGuids = {
        {"20d04fe0-3aea-1069-a2d8-08002b30309d", {"This PC", ""}},
        {"59031a47-3f72-44a7-89c5-5595fe6b30ee", {"User", up}},
        {"374de290-123f-4565-9164-39c4925e467b", {"Downloads", up + "\\Downloads"}},
        {"088e3905-0323-4b02-9826-5d99428e115f", {"Downloads", up + "\\Downloads"}},
        {"b4bfcc3a-db2c-424c-b029-7fe99a87c641", {"Desktop", up + "\\Desktop"}},
        {"fdd39ad0-238f-46af-adb4-6c85480369c7", {"Documents", up + "\\Documents"}},
        {"d3162b92-9365-467a-956b-92703aca08af", {"Documents", up + "\\Documents"}},
        {"33e28130-4e1e-4676-835a-98395c3bc3bb", {"Pictures", up + "\\Pictures"}},
        {"24ad3ad4-a569-4530-98e1-ab02f9417aa8", {"Pictures", up + "\\Pictures"}},
        {"18989b1d-99b5-455b-841c-ab7c74e4ddfc", {"Videos", up + "\\Videos"}},
        {"f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a", {"Videos", up + "\\Videos"}},
        {"4bd8d571-6d19-48d3-be97-422220080e43", {"Music", up + "\\Music"}},
        {"3dfdf296-dbec-4fb4-81d1-6a3438bcf4de", {"Music", up + "\\Music"}},
        {"645ff040-5081-101b-9f08-00aa002f954e", {"Recycle Bin", "Recycle Bin"}},
        {"031e4825-7b94-4dc3-b131-e946b44c8dd5", {"Libraries", "Libraries"}},
        {"f02c1a0d-be21-4350-88b0-7367fc96ef3c", {"Network", "Network"}},
        {"f874310e-b6b7-47dc-bc84-b9e6b38f5903", {"Home", "Home"}},
        {"f02c1a0d-be21-4350-88b0-7367fc96ef3d", {"Network", "Network"}},
    };

    std::vector<ShellBagEntry> items;
    WalkBagMruKey(L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
                  "", 0, knownGuids, db, items);
    WalkBagMruKey(L"Software\\Microsoft\\Windows\\Shell\\BagMRU",
                  "", 0, knownGuids, db, items);

    for (const auto& e : items) {
        if (cb.onShellBag) cb.onShellBag(e);
    }
    if (cb.onShellBagComplete) cb.onShellBagComplete();
}

// ============================================================================
// 3. Data Usage (Native Windows ESE SRUM SRUDB.dat Parser + Fallback)
// ============================================================================
bool IsWindowsServiceRunning(const wchar_t* svcName) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, svcName, SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc) {
        SERVICE_STATUS ss{};
        if (QueryServiceStatus(svc, &ss)) {
            running = (ss.dwCurrentState == SERVICE_RUNNING);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

bool ReadSrumNetworkUsage(const core::DetectionDatabase& db,
                          std::vector<DataUsageEntry>& outEntries,
                          std::string& minDate,
                          std::string& maxDate) {
    wchar_t tempBase[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tempBase)) return false;
    std::wstring tmpDir = std::wstring(tempBase) + L"cscc_sru_" + std::to_wstring(GetCurrentProcessId());
    std::error_code ec;
    fs::create_directories(tmpDir, ec);

    std::wstring srcDir = L"C:\\Windows\\System32\\sru";
    bool copiedDb = false;
    for (const auto& de : fs::directory_iterator(srcDir, fs::directory_options::skip_permission_denied, ec)) {
        if (!de.is_regular_file(ec)) continue;
        std::wstring fn = de.path().filename().wstring();
        std::string fnLow = util::ToLowerAscii(util::WideToUtf8(fn));
        if (fnLow.rfind("sru", 0) != 0) continue;
        std::wstring dst = tmpDir + L"\\" + fn;
        if (CopyFileW(de.path().c_str(), dst.c_str(), FALSE)) {
            if (fnLow == "srudb.dat") copiedDb = true;
        }
    }

    auto cleanup = [&]() {
        std::error_code cec;
        fs::remove_all(tmpDir, cec);
    };

    if (!copiedDb) {
        cleanup();
        return false;
    }

    std::wstring dbPath = tmpDir + L"\\SRUDB.dat";
    std::wstring dirWithSlash = tmpDir + L"\\";

    JET_INSTANCE inst = 0;
    JET_SESID ses = 0;
    JET_DBID dbid = 0;

    JET_ERR err = JetCreateInstanceW(&inst, L"CsccSrumInst");
    if (err != JET_errSuccess) {
        cleanup();
        return false;
    }

    auto setStrParam = [&](unsigned long paramId, const std::wstring& val) {
        JetSetSystemParameterW(&inst, JET_sesidNil, paramId, 0, val.c_str());
    };
    auto setNumParam = [&](unsigned long paramId, JET_API_PTR val) {
        JetSetSystemParameterW(&inst, JET_sesidNil, paramId, val, nullptr);
    };

    setStrParam(JET_paramLogFilePath, dirWithSlash);
    setStrParam(JET_paramSystemPath, dirWithSlash);
    setStrParam(JET_paramTempPath, dirWithSlash);
    setStrParam(JET_paramBaseName, L"SRU");
    setStrParam(JET_paramRecovery, L"On");
    setNumParam(JET_paramCircularLog, 1);
    setNumParam(JET_paramDatabasePageSize, 4096);

    err = JetInit2(&inst, JET_bitNil);
    if (err != JET_errSuccess) {
        // Retry with recovery off / soft read if log files conflicted
        JetTerm2(inst, JET_bitTermAbrupt);
        inst = 0;
        if (JetCreateInstanceW(&inst, L"CsccSrumInst2") == JET_errSuccess) {
            setStrParam(JET_paramLogFilePath, dirWithSlash);
            setStrParam(JET_paramSystemPath, dirWithSlash);
            setStrParam(JET_paramTempPath, dirWithSlash);
            setStrParam(JET_paramBaseName, L"SRU");
            setStrParam(JET_paramRecovery, L"Off");
            err = JetInit2(&inst, JET_bitNil);
        }
    }

    if (err != JET_errSuccess) {
        if (inst) JetTerm2(inst, JET_bitTermAbrupt);
        cleanup();
        return false;
    }

    auto devMap = BuildDeviceToDriveMap();
    std::unordered_map<int32_t, std::string> idMap;

    struct Agg {
        uint64_t sent = 0;
        uint64_t recvd = 0;
        double maxTs = 0.0;
    };
    std::unordered_map<std::string, Agg> aggByKey;
    std::unordered_map<std::string, std::string> rawPathByKey;
    double globalMinTs = 1e18, globalMaxTs = 0.0;

    if (JetBeginSessionW(inst, &ses, nullptr, nullptr) == JET_errSuccess) {
        JET_ERR att = JetAttachDatabaseW(ses, dbPath.c_str(), JET_bitDbReadOnly);
        if (att == JET_errSuccess || att == JET_wrnDatabaseAttached) {
            if (JetOpenDatabaseW(ses, dbPath.c_str(), nullptr, &dbid, JET_bitDbReadOnly) == JET_errSuccess) {
                // 1. Read SruDbIdMapTable
                JET_TABLEID tbl = 0;
                if (JetOpenTableW(ses, dbid, L"SruDbIdMapTable", nullptr, 0, JET_bitTableReadOnly, &tbl) == JET_errSuccess) {
                    JET_COLUMNDEF cType{}, cIdx{}, cBlob{};
                    bool okCols =
                        JetGetTableColumnInfoW(ses, tbl, L"IdType", &cType, sizeof(cType), JET_ColInfo) == JET_errSuccess &&
                        JetGetTableColumnInfoW(ses, tbl, L"IdIndex", &cIdx, sizeof(cIdx), JET_ColInfo) == JET_errSuccess &&
                        JetGetTableColumnInfoW(ses, tbl, L"IdBlob", &cBlob, sizeof(cBlob), JET_ColInfo) == JET_errSuccess;
                    if (okCols && JetMove(ses, tbl, JET_MoveFirst, 0) == JET_errSuccess) {
                        std::vector<uint8_t> blob(4096);
                        do {
                            uint8_t idType = 255;
                            int32_t idIndex = 0;
                            unsigned long actual = 0;
                            JetRetrieveColumn(ses, tbl, cType.columnid, &idType, sizeof(idType), &actual, 0, nullptr);
                            JetRetrieveColumn(ses, tbl, cIdx.columnid, &idIndex, sizeof(idIndex), &actual, 0, nullptr);
                            if (idType == 0 || idType == 1 || idType == 2) {
                                unsigned long bActual = 0;
                                JET_ERR r = JetRetrieveColumn(ses, tbl, cBlob.columnid, blob.data(),
                                                              static_cast<unsigned long>(blob.size()), &bActual, 0, nullptr);
                                if ((r == JET_errSuccess || r == JET_wrnBufferTruncated) && bActual >= 2) {
                                    size_t bytes = std::min<size_t>(bActual, blob.size());
                                    size_t wlen = bytes / 2;
                                    std::wstring ws(wlen, L'\0');
                                    std::memcpy(ws.data(), blob.data(), wlen * 2);
                                    while (!ws.empty() && ws.back() == L'\0') ws.pop_back();
                                    if (!ws.empty()) {
                                        std::string utf8 = TranslateNtDevicePath(util::WideToUtf8(ws), devMap);
                                        idMap[idIndex] = std::move(utf8);
                                    }
                                }
                            }
                        } while (JetMove(ses, tbl, JET_MoveNext, 0) == JET_errSuccess);
                    }
                    JetCloseTable(ses, tbl);
                }

                // 2. Read Network Data Usage Monitor table {973F5D5C-1D90-4944-BE8E-24B94231A174}
                JET_TABLEID netTbl = 0;
                if (JetOpenTableW(ses, dbid, L"{973F5D5C-1D90-4944-BE8E-24B94231A174}", nullptr, 0, JET_bitTableReadOnly, &netTbl) == JET_errSuccess) {
                    JET_COLUMNDEF cTs{}, cApp{}, cSent{}, cRecvd{};
                    bool okCols =
                        JetGetTableColumnInfoW(ses, netTbl, L"TimeStamp", &cTs, sizeof(cTs), JET_ColInfo) == JET_errSuccess &&
                        JetGetTableColumnInfoW(ses, netTbl, L"AppId", &cApp, sizeof(cApp), JET_ColInfo) == JET_errSuccess &&
                        JetGetTableColumnInfoW(ses, netTbl, L"BytesSent", &cSent, sizeof(cSent), JET_ColInfo) == JET_errSuccess &&
                        JetGetTableColumnInfoW(ses, netTbl, L"BytesRecvd", &cRecvd, sizeof(cRecvd), JET_ColInfo) == JET_errSuccess;

                    if (okCols && JetMove(ses, netTbl, JET_MoveFirst, 0) == JET_errSuccess) {
                        do {
                            double ts = 0.0;
                            int32_t appId = 0;
                            int64_t sent = 0, recvd = 0;
                            unsigned long actual = 0;
                            JetRetrieveColumn(ses, netTbl, cTs.columnid, &ts, sizeof(ts), &actual, 0, nullptr);
                            JetRetrieveColumn(ses, netTbl, cApp.columnid, &appId, sizeof(appId), &actual, 0, nullptr);
                            JetRetrieveColumn(ses, netTbl, cSent.columnid, &sent, sizeof(sent), &actual, 0, nullptr);
                            JetRetrieveColumn(ses, netTbl, cRecvd.columnid, &recvd, sizeof(recvd), &actual, 0, nullptr);

                            if (ts > 30000.0 && ts < 80000.0) {
                                if (ts < globalMinTs) globalMinTs = ts;
                                if (ts > globalMaxTs) globalMaxTs = ts;
                            }

                            auto it = idMap.find(appId);
                            std::string appPath;
                            if (it != idMap.end() && !it->second.empty()) {
                                appPath = it->second;
                            } else {
                                appPath = "System";
                            }

                            std::string key = util::ToLowerAscii(appPath);
                            auto& a = aggByKey[key];
                            if (sent > 0) a.sent += static_cast<uint64_t>(sent);
                            if (recvd > 0) a.recvd += static_cast<uint64_t>(recvd);
                            if (ts > a.maxTs) a.maxTs = ts;
                            rawPathByKey[key] = appPath;
                        } while (JetMove(ses, netTbl, JET_MoveNext, 0) == JET_errSuccess);
                    }
                    JetCloseTable(ses, netTbl);
                }

                JetCloseDatabase(ses, dbid, 0);
            }
            JetDetachDatabaseW(ses, dbPath.c_str());
        }
        JetEndSession(ses, 0);
    }

    JetTerm2(inst, JET_bitTermComplete);
    cleanup();

    if (aggByKey.empty()) return false;

    if (globalMinTs < 1e17) {
        std::string s = OleDateToIso(globalMinTs);
        minDate = s.size() >= 10 ? s.substr(0, 10) : s;
    }
    if (globalMaxTs > 0.0) {
        std::string s = OleDateToIso(globalMaxTs);
        maxDate = s.size() >= 10 ? s.substr(0, 10) : s;
    }

    std::unordered_map<std::string, std::string> iconCache;
    for (const auto& [key, a] : aggByKey) {
        const std::string& p = rawPathByKey[key];
        DataUsageEntry e;
        e.path = p;
        e.name = BaseNameUtf8(p);
        if (e.name.empty()) e.name = p;
        e.bytesSent = a.sent;
        e.bytesRecvd = a.recvd;
        e.totalBytes = a.sent + a.recvd;
        e.lastActivity = OleDateToIso(a.maxTs);
        bool isRealPath = (p.size() >= 2 && p[1] == ':');
        e.exists = isRealPath ? util::PathExistsUtf8(p) : true;
        std::string nl = util::ToLowerAscii(e.name);
        e.isService = (nl == "svchost.exe" || nl == "system" || nl == "services.exe" ||
                       nl.find("service") != std::string::npos || p.rfind("!!", 0) == 0);
        if (isRealPath && e.exists) {
            e.iconBase64 = GetCachedIcon(p, iconCache);
        }
        e.sus = CheckSusSafe(db, e.name, e.path);
        outEntries.push_back(std::move(e));
    }

    std::sort(outEntries.begin(), outEntries.end(), [](const DataUsageEntry& a, const DataUsageEntry& b) {
        return a.totalBytes > b.totalBytes;
    });
    return true;
}

void ScanDataUsage(const core::DetectionDatabase& db, const RecentActionsCallbacks& cb) {
    if (cb.onDataUsageProgress) cb.onDataUsageProgress("Reading SRUM network database...");

    bool dpsRunning = IsWindowsServiceRunning(L"DPS");
    std::vector<DataUsageEntry> entries;
    std::string fromDate, toDate;

    bool srumOk = ReadSrumNetworkUsage(db, entries, fromDate, toDate);
    if (!srumOk || entries.empty()) {
        // Fallback: active processes with I/O counters
        if (cb.onDataUsageProgress) cb.onDataUsageProgress("Collecting active process I/O...");
        std::string nowIso = util::NowIsoString();
        fromDate = nowIso.substr(0, 10);
        toDate = nowIso.substr(0, 10);
        std::unordered_map<std::string, DataUsageEntry> byExe;
        std::unordered_map<std::string, std::string> iconCache;

        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    std::string name = util::WideToUtf8(pe.szExeFile);
                    std::string path;
                    uint64_t rBytes = 0, wBytes = 0;
                    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                    if (hp) {
                        wchar_t buf[MAX_PATH * 2]{};
                        DWORD sz = MAX_PATH * 2;
                        if (QueryFullProcessImageNameW(hp, 0, buf, &sz)) path = util::WideToUtf8(buf);
                        IO_COUNTERS io{};
                        if (GetProcessIoCounters(hp, &io)) {
                            rBytes = io.ReadTransferCount;
                            wBytes = io.WriteTransferCount;
                        }
                        CloseHandle(hp);
                    }
                    std::string key = util::ToLowerAscii(path.empty() ? name : path);
                    auto& e = byExe[key];
                    if (e.name.empty()) {
                        e.name = name;
                        e.path = path.empty() ? name : path;
                        e.lastActivity = nowIso;
                        e.exists = path.empty() ? true : util::PathExistsUtf8(path);
                        std::string nl = util::ToLowerAscii(name);
                        e.isService = (nl == "svchost.exe" || nl == "services.exe" || nl == "system");
                        if (!path.empty()) e.iconBase64 = GetCachedIcon(path, iconCache);
                        e.sus = CheckSusSafe(db, e.name, e.path);
                    }
                    e.bytesSent += wBytes;
                    e.bytesRecvd += rBytes;
                    e.totalBytes = e.bytesSent + e.bytesRecvd;
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
        for (auto& [k, v] : byExe) entries.push_back(std::move(v));
        std::sort(entries.begin(), entries.end(), [](const DataUsageEntry& a, const DataUsageEntry& b) {
            return a.totalBytes > b.totalBytes;
        });
    }

    if (fromDate.empty()) {
        std::string nowIso = util::NowIsoString();
        fromDate = nowIso.substr(0, 10);
        toDate = nowIso.substr(0, 10);
    }

    if (cb.onDataUsageMeta) {
        cb.onDataUsageMeta(fromDate, toDate, dpsRunning, static_cast<int>(entries.size()));
    }
    for (const auto& e : entries) {
        if (cb.onDataUsageItem) cb.onDataUsageItem(e);
    }
    if (cb.onDataUsageComplete) cb.onDataUsageComplete();
}

// ============================================================================
// 4. Last Activity (Multi-Source Forensic Collector)
// ============================================================================

// --- 4A. Amcache.hve direct regf binary hive parser ---
void CollectAmcache(const core::DetectionDatabase& db,
                    std::unordered_map<std::string, std::string>& iconCache,
                    std::vector<LastActivityEntry>& out) {
    HANDLE h = CreateFileW(L"C:\\Windows\\AppCompat\\Programs\\Amcache.hve",
                           GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart < 0x2000 || fsz.QuadPart > 128LL * 1024 * 1024) {
        CloseHandle(h);
        return;
    }
    std::vector<uint8_t> data(static_cast<size_t>(fsz.QuadPart));
    DWORD got = 0;
    bool readOk = ReadFile(h, data.data(), static_cast<DWORD>(data.size()), &got, nullptr) != FALSE;
    CloseHandle(h);
    if (!readOk || got < 0x2000) return;
    data.resize(got);

    if (std::memcmp(data.data(), "regf", 4) != 0) return;

    constexpr size_t kBase = 0x1000;
    uint32_t rootOff = 0;
    std::memcpy(&rootOff, data.data() + 0x24, 4);

    auto readCell = [&](uint32_t off, const uint8_t*& ptr, size_t& len) -> bool {
        if (off == 0xFFFFFFFF) return false;
        size_t pos = kBase + static_cast<size_t>(off);
        if (pos + 4 > data.size()) return false;
        int32_t sz = 0;
        std::memcpy(&sz, data.data() + pos, 4);
        if (sz >= 0) return false; // unallocated cell
        size_t absSz = static_cast<size_t>(-static_cast<int64_t>(sz));
        if (absSz <= 4 || pos + absSz > data.size()) return false;
        ptr = data.data() + pos + 4;
        len = absSz - 4;
        return true;
    };

    std::function<void(uint32_t, std::vector<uint32_t>&, int)> collectList =
        [&](uint32_t listOff, std::vector<uint32_t>& acc, int guard) {
        if (guard > 8) return;
        const uint8_t* p = nullptr; size_t len = 0;
        if (!readCell(listOff, p, len) || len < 4) return;
        uint16_t cnt = 0;
        std::memcpy(&cnt, p + 2, 2);
        if ((p[0] == 'l' && p[1] == 'f') || (p[0] == 'l' && p[1] == 'h')) {
            for (uint16_t i = 0; i < cnt && 4 + (i + 1) * 8 <= len; ++i) {
                uint32_t ko = 0;
                std::memcpy(&ko, p + 4 + i * 8, 4);
                acc.push_back(ko);
            }
        } else if (p[0] == 'l' && p[1] == 'i') {
            for (uint16_t i = 0; i < cnt && 4 + (i + 1) * 4 <= len; ++i) {
                uint32_t ko = 0;
                std::memcpy(&ko, p + 4 + i * 4, 4);
                acc.push_back(ko);
            }
        } else if (p[0] == 'r' && p[1] == 'i') {
            for (uint16_t i = 0; i < cnt && 4 + (i + 1) * 4 <= len; ++i) {
                uint32_t lo = 0;
                std::memcpy(&lo, p + 4 + i * 4, 4);
                collectList(lo, acc, guard + 1);
            }
        }
    };

    struct NkInfo {
        bool valid = false;
        std::string name;
        uint64_t ts = 0;
        uint32_t subCnt = 0;
        uint32_t subList = 0xFFFFFFFF;
        uint32_t valCnt = 0;
        uint32_t valList = 0xFFFFFFFF;
    };

    auto parseNk = [&](uint32_t nkOff) -> NkInfo {
        NkInfo info;
        const uint8_t* p = nullptr; size_t len = 0;
        if (!readCell(nkOff, p, len) || len < 0x4C || p[0] != 'n' || p[1] != 'k') return info;
        uint16_t flags = 0, nlen = 0;
        std::memcpy(&flags, p + 2, 2);
        std::memcpy(&info.ts, p + 4, 8);
        std::memcpy(&info.subCnt, p + 0x14, 4);
        std::memcpy(&info.subList, p + 0x1C, 4);
        std::memcpy(&info.valCnt, p + 0x24, 4);
        std::memcpy(&info.valList, p + 0x28, 4);
        std::memcpy(&nlen, p + 0x48, 2);
        if (0x4C + nlen > len) return info;
        if (flags & 0x20) {
            info.name.assign(reinterpret_cast<const char*>(p + 0x4C), nlen);
        } else {
            std::wstring ws(nlen / 2, L'\0');
            std::memcpy(ws.data(), p + 0x4C, (nlen / 2) * 2);
            info.name = util::WideToUtf8(ws);
        }
        info.valid = true;
        return info;
    };

    auto iterSubkeys = [&](uint32_t nkOff) -> std::vector<uint32_t> {
        std::vector<uint32_t> subs;
        auto nk = parseNk(nkOff);
        if (nk.valid && nk.subCnt > 0 && nk.subList != 0xFFFFFFFF) {
            collectList(nk.subList, subs, 0);
        }
        return subs;
    };

    // Locate InventoryApplicationFile under Root
    uint32_t invOff = 0xFFFFFFFF;
    for (uint32_t sk : iterSubkeys(rootOff)) {
        auto nk = parseNk(sk);
        if (nk.valid && util::ToLowerAscii(nk.name) == "inventoryapplicationfile") {
            invOff = sk;
            break;
        }
        if (nk.valid && util::ToLowerAscii(nk.name) == "root") {
            for (uint32_t sk2 : iterSubkeys(sk)) {
                auto nk2 = parseNk(sk2);
                if (nk2.valid && util::ToLowerAscii(nk2.name) == "inventoryapplicationfile") {
                    invOff = sk2;
                    break;
                }
            }
            if (invOff != 0xFFFFFFFF) break;
        }
    }
    if (invOff == 0xFFFFFFFF) return;

    auto readStrValues = [&](const NkInfo& nk) -> std::unordered_map<std::string, std::string> {
        std::unordered_map<std::string, std::string> vals;
        if (nk.valCnt == 0 || nk.valList == 0xFFFFFFFF) return vals;
        const uint8_t* vl = nullptr; size_t vlLen = 0;
        if (!readCell(nk.valList, vl, vlLen)) return vals;
        uint32_t maxV = std::min<uint32_t>(nk.valCnt, static_cast<uint32_t>(vlLen / 4));
        for (uint32_t i = 0; i < maxV; ++i) {
            uint32_t voff = 0;
            std::memcpy(&voff, vl + i * 4, 4);
            const uint8_t* vc = nullptr; size_t vcLen = 0;
            if (!readCell(voff, vc, vcLen) || vcLen < 20 || vc[0] != 'v' || vc[1] != 'k') continue;
            uint16_t nlen = 0, flags = 0;
            uint32_t dlen = 0, doff = 0, dtype = 0;
            std::memcpy(&nlen, vc + 2, 2);
            std::memcpy(&dlen, vc + 4, 4);
            std::memcpy(&doff, vc + 8, 4);
            std::memcpy(&dtype, vc + 12, 4);
            std::memcpy(&flags, vc + 16, 2);
            if (dtype != 1 && dtype != 2) continue;
            if (20u + nlen > vcLen) continue;
            std::string vname;
            if (flags & 1) {
                vname.assign(reinterpret_cast<const char*>(vc + 20), nlen);
            } else {
                std::wstring ws(nlen / 2, L'\0');
                std::memcpy(ws.data(), vc + 20, (nlen / 2) * 2);
                vname = util::WideToUtf8(ws);
            }
            if (vname != "LowerCaseLongPath" && vname != "Name" &&
                vname != "LinkDate" && vname != "Publisher" && vname != "Version") continue;

            bool isInline = (dlen & 0x80000000U) != 0;
            uint32_t rlen = dlen & 0x7FFFFFFFU;
            const uint8_t* dp = nullptr;
            size_t dAvail = 0;
            if (isInline) {
                dp = vc + 8;
                dAvail = std::min<size_t>(rlen, 4);
            } else {
                if (readCell(doff, dp, dAvail)) {
                    dAvail = std::min<size_t>(dAvail, rlen);
                }
            }
            if (dp && dAvail >= 2) {
                std::wstring wv(dAvail / 2, L'\0');
                std::memcpy(wv.data(), dp, (dAvail / 2) * 2);
                while (!wv.empty() && wv.back() == L'\0') wv.pop_back();
                vals[vname] = util::WideToUtf8(wv);
            }
        }
        return vals;
    };

    auto subkeys = iterSubkeys(invOff);
    for (uint32_t ek : subkeys) {
        auto nk = parseNk(ek);
        if (!nk.valid) continue;
        auto vals = readStrValues(nk);
        auto itPath = vals.find("LowerCaseLongPath");
        if (itPath == vals.end() || itPath->second.empty()) continue;

        LastActivityEntry e;
        e.type = "Amcache Entry";
        e.source = "Amcache";
        e.path = itPath->second;
        auto itName = vals.find("Name");
        e.name = (itName != vals.end() && !itName->second.empty()) ? itName->second : BaseNameUtf8(e.path);

        auto itLink = vals.find("LinkDate");
        if (itLink != vals.end() && !itLink->second.empty()) {
            std::string nd = NormalizeDateString(itLink->second);
            // Reject future/garbage deterministic-PE timestamps (e.g. 2093 / 2100)
            if (!nd.empty() && nd <= util::NowIsoString()) {
                e.date = nd;
            }
        }
        if (e.date.empty()) e.date = FileTime64ToIso(nk.ts);

        std::string pub = vals.count("Publisher") ? vals["Publisher"] : "";
        std::string ver = vals.count("Version") ? vals["Version"] : "";
        if (!pub.empty() && !ver.empty()) e.details = pub + " v" + ver;
        else if (!pub.empty()) e.details = pub;
        else if (!ver.empty()) e.details = "v" + ver;
        else e.details = "Amcache InventoryApplicationFile";

        std::string reason;
        e.sus = CheckSusSafe(db, e.name, e.path, &reason);
        if (e.sus && !reason.empty()) e.details = reason;

        // Extract icons for suspicious items and first 400 existing exes to stay blazing fast
        if (e.sus || iconCache.size() < 600) {
            e.iconBase64 = GetCachedIcon(e.path, iconCache);
        }
        out.push_back(std::move(e));
    }
}

// --- 4B. ShimCache (AppCompatCache Win10/11 10ts binary parser) ---
void CollectShimCache(const core::DetectionDatabase& db,
                      std::unordered_map<std::string, std::string>& iconCache,
                      std::vector<LastActivityEntry>& out) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
                      0, KEY_READ, &hk) != ERROR_SUCCESS) return;

    DWORD type = 0, sz = 0;
    if (RegQueryValueExW(hk, L"AppCompatCache", nullptr, &type, nullptr, &sz) != ERROR_SUCCESS || sz < 64) {
        RegCloseKey(hk);
        return;
    }
    std::vector<uint8_t> data(sz);
    if (RegQueryValueExW(hk, L"AppCompatCache", nullptr, &type, data.data(), &sz) != ERROR_SUCCESS) {
        RegCloseKey(hk);
        return;
    }
    RegCloseKey(hk);
    data.resize(sz);

    uint32_t hdrOff = 0;
    std::memcpy(&hdrOff, data.data(), 4);
    if (hdrOff >= data.size()) return;

    size_t pos = hdrOff;
    while (pos + 12 <= data.size()) {
        if (std::memcmp(data.data() + pos, "10ts", 4) != 0) break;
        uint32_t entrySz = 0;
        std::memcpy(&entrySz, data.data() + pos + 8, 4);
        size_t epos = pos + 12;
        if (epos + entrySz > data.size() || entrySz < 10) break;

        uint16_t pathBytes = 0;
        std::memcpy(&pathBytes, data.data() + epos, 2);
        if (2u + pathBytes + 8u <= entrySz && (pathBytes & 1) == 0 && pathBytes > 0) {
            std::wstring wp(pathBytes / 2, L'\0');
            std::memcpy(wp.data(), data.data() + epos + 2, pathBytes);
            uint64_t ft64 = 0;
            std::memcpy(&ft64, data.data() + epos + 2 + pathBytes, 8);

            std::string p = util::WideToUtf8(wp);
            if (p.rfind("SYSVOL\\", 0) == 0) p = "C:\\" + p.substr(7);

            LastActivityEntry e;
            e.type = "ShimCache Entry";
            e.source = "ShimCache";
            e.path = p;
            e.name = BaseNameUtf8(p);
            e.date = FileTime64ToIso(ft64);
            e.details = "AppCompatCache";
            std::string reason;
            e.sus = CheckSusSafe(db, e.name, e.path, &reason);
            if (e.sus && !reason.empty()) e.details = reason;
            e.iconBase64 = GetCachedIcon(e.path, iconCache);
            out.push_back(std::move(e));
        }
        pos = epos + entrySz;
    }
}

// --- 4C. Uninstall Registry (UNI) & MSI Installer Products (INS) ---
void CollectUninstallAndMsi(const core::DetectionDatabase& db,
                            std::unordered_map<std::string, std::string>& iconCache,
                            std::vector<LastActivityEntry>& out) {
    struct RootSub { HKEY root; const wchar_t* sub; };
    const RootSub roots[] = {
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"},
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"},
        {HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"},
    };

    std::unordered_set<std::string> seen;
    for (const auto& rs : roots) {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(rs.root, rs.sub, 0, KEY_READ, &hk) != ERROR_SUCCESS) continue;
        DWORD idx = 0;
        wchar_t skName[256];
        DWORD skLen = 256;
        while (RegEnumKeyExW(hk, idx++, skName, &skLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            skLen = 256;
            HKEY sub = nullptr;
            if (RegOpenKeyExW(hk, skName, 0, KEY_READ, &sub) == ERROR_SUCCESS) {
                FILETIME ft{};
                RegQueryInfoKeyW(sub, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                                 nullptr, nullptr, nullptr, nullptr, &ft);
                auto readStr = [&](const wchar_t* vn) -> std::string {
                    wchar_t buf[1024]{};
                    DWORD cb = sizeof(buf);
                    DWORD t = 0;
                    if (RegQueryValueExW(sub, vn, nullptr, &t, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS &&
                        (t == REG_SZ || t == REG_EXPAND_SZ)) {
                        return util::WideToUtf8(buf);
                    }
                    return {};
                };

                std::string dn = readStr(L"DisplayName");
                if (!dn.empty()) {
                    std::string key = util::ToLowerAscii(dn);
                    if (seen.insert(key).second) {
                        std::string pub = readStr(L"Publisher");
                        std::string ver = readStr(L"DisplayVersion");
                        std::string loc = readStr(L"InstallLocation");
                        std::string iconPath = readStr(L"DisplayIcon");
                        std::string idate = NormalizeDateString(readStr(L"InstallDate"));
                        if (idate.empty()) idate = util::FileTimeToIsoString(ft);

                        LastActivityEntry e;
                        e.type = "Installed Program";
                        e.source = "UninstallReg";
                        e.name = dn;
                        e.path = !loc.empty() ? loc : iconPath;
                        e.date = idate;
                        e.details = pub + (!ver.empty() ? (" " + ver) : "");
                        std::string reason;
                        e.sus = CheckSusSafe(db, e.name, e.path, &reason);
                        if (e.sus && !reason.empty()) e.details = reason;
                        if (!iconPath.empty()) e.iconBase64 = GetCachedIcon(iconPath, iconCache);
                        out.push_back(std::move(e));
                    }
                }
                RegCloseKey(sub);
            }
        }
        RegCloseKey(hk);
    }

    // MSI InstallerReg
    HKEY msiRoot = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products",
                      0, KEY_READ, &msiRoot) == ERROR_SUCCESS) {
        DWORD idx = 0;
        wchar_t prodName[256];
        DWORD pLen = 256;
        while (RegEnumKeyExW(msiRoot, idx++, prodName, &pLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            pLen = 256;
            std::wstring propKey = std::wstring(prodName) + L"\\InstallProperties";
            HKEY pk = nullptr;
            if (RegOpenKeyExW(msiRoot, propKey.c_str(), 0, KEY_READ, &pk) == ERROR_SUCCESS) {
                FILETIME ft{};
                RegQueryInfoKeyW(pk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                                 nullptr, nullptr, nullptr, nullptr, &ft);
                auto readStr = [&](const wchar_t* vn) -> std::string {
                    wchar_t buf[1024]{};
                    DWORD cb = sizeof(buf);
                    DWORD t = 0;
                    if (RegQueryValueExW(pk, vn, nullptr, &t, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS &&
                        (t == REG_SZ || t == REG_EXPAND_SZ)) {
                        return util::WideToUtf8(buf);
                    }
                    return {};
                };
                std::string dn = readStr(L"DisplayName");
                if (!dn.empty()) {
                    std::string pub = readStr(L"Publisher");
                    std::string ver = readStr(L"DisplayVersion");
                    std::string loc = readStr(L"InstallLocation");
                    std::string idate = NormalizeDateString(readStr(L"InstallDate"));
                    if (idate.empty()) idate = util::FileTimeToIsoString(ft);

                    LastActivityEntry e;
                    e.type = "Installed Program";
                    e.source = "InstallerReg";
                    e.name = dn;
                    e.path = loc;
                    e.date = idate;
                    e.details = pub + (!ver.empty() ? (" " + ver) : "");
                    std::string reason;
                    e.sus = CheckSusSafe(db, e.name, e.path, &reason);
                    if (e.sus && !reason.empty()) e.details = reason;
                    out.push_back(std::move(e));
                }
                RegCloseKey(pk);
            }
        }
        RegCloseKey(msiRoot);
    }
}

// --- 4D. AppCompat PCA, BAM, Prefetch, Registry (UserAssist, MuiCache, RunMRU, Autoruns), Startup, PSHistory ---
void CollectWindowsArtifacts(const core::DetectionDatabase& db,
                             std::unordered_map<std::string, std::string>& iconCache,
                             std::vector<LastActivityEntry>& out) {
    auto devMap = BuildDeviceToDriveMap();
    std::string nowIso = util::NowIsoString();

    // 1. Prefetch (*.pf)
    {
        std::error_code ec;
        for (const auto& de : fs::directory_iterator("C:\\Windows\\Prefetch",
                                                     fs::directory_options::skip_permission_denied, ec)) {
            if (!de.is_regular_file(ec)) continue;
            std::string fn = de.path().filename().string();
            if (fn.size() < 4 || util::ToLowerAscii(fn.substr(fn.size() - 3)) != ".pf") continue;
            std::string exeName = fn;
            size_t dash = fn.rfind('-');
            if (dash != std::string::npos) exeName = fn.substr(0, dash);

            WIN32_FILE_ATTRIBUTE_DATA fad{};
            std::string date;
            if (GetFileAttributesExW(de.path().c_str(), GetFileExInfoStandard, &fad)) {
                date = util::FileTimeToIsoString(fad.ftLastWriteTime);
            }

            LastActivityEntry e;
            e.type = "Prefetch Ref";
            e.source = "Prefetch";
            e.name = exeName;
            e.path = de.path().string();
            e.date = date;
            e.details = fn;
            std::string reason;
            e.sus = CheckSusSafe(db, e.name, e.path, &reason);
            if (e.sus && !reason.empty()) e.details = reason;
            out.push_back(std::move(e));
        }
    }

    // 2. BAM (Background Activity Moderator)
    {
        HKEY bamRoot = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
                          0, KEY_READ, &bamRoot) == ERROR_SUCCESS) {
            DWORD idx = 0;
            wchar_t sidName[256];
            DWORD sidLen = 256;
            while (RegEnumKeyExW(bamRoot, idx++, sidName, &sidLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                sidLen = 256;
                HKEY sidKey = nullptr;
                if (RegOpenKeyExW(bamRoot, sidName, 0, KEY_READ, &sidKey) == ERROR_SUCCESS) {
                    DWORD vIdx = 0;
                    wchar_t valName[1024];
                    DWORD vnLen = 1024, vtype = 0, dLen = 64;
                    BYTE data[64];
                    while (true) {
                        vnLen = 1024;
                        dLen = sizeof(data);
                        LONG rc = RegEnumValueW(sidKey, vIdx++, valName, &vnLen, nullptr, &vtype, data, &dLen);
                        if (rc != ERROR_SUCCESS) break;
                        if (vtype == REG_BINARY && dLen >= 8 && vnLen > 2) {
                            uint64_t ft64 = 0;
                            std::memcpy(&ft64, data, 8);
                            std::string full = TranslateNtDevicePath(util::WideToUtf8(std::wstring_view(valName, vnLen)), devMap);
                            LastActivityEntry e;
                            e.type = "BAM Execution";
                            e.source = "BAM";
                            e.path = full;
                            e.name = BaseNameUtf8(full);
                            e.date = FileTime64ToIso(ft64);
                            e.details = "BAM UserSettings";
                            std::string reason;
                            e.sus = CheckSusSafe(db, e.name, e.path, &reason);
                            if (e.sus && !reason.empty()) e.details = reason;
                            e.iconBase64 = GetCachedIcon(e.path, iconCache);
                            out.push_back(std::move(e));
                        }
                    }
                    RegCloseKey(sidKey);
                }
            }
            RegCloseKey(bamRoot);
        }
    }

    // 3. AppCompat PCA Store & Compatibility Layers (source = "AppCompat" -> APP badge)
    {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER,
                          L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
                          0, KEY_READ, &hk) == ERROR_SUCCESS) {
            FILETIME ft{};
            RegQueryInfoKeyW(hk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr, &ft);
            std::string fallbackDate = util::FileTimeToIsoString(ft);
            DWORD idx = 0;
            wchar_t vn[1024];
            DWORD vnLen = 1024, vt = 0, dLen = 0;
            while (true) {
                vnLen = 1024; dLen = 0;
                if (RegEnumValueW(hk, idx++, vn, &vnLen, nullptr, &vt, nullptr, &dLen) != ERROR_SUCCESS) break;
                if (vnLen < 3) continue;
                std::string p = util::WideToUtf8(std::wstring_view(vn, vnLen));
                LastActivityEntry e;
                e.type = "PCA Execution";
                e.source = "AppCompat";
                e.path = p;
                e.name = BaseNameUtf8(p);
                e.date = fallbackDate;
                e.details = "Program Compatibility Assistant";
                std::string reason;
                e.sus = CheckSusSafe(db, e.name, e.path, &reason);
                if (e.sus && !reason.empty()) e.details = reason;
                e.iconBase64 = GetCachedIcon(e.path, iconCache);
                out.push_back(std::move(e));
            }
            RegCloseKey(hk);
        }

        const std::pair<HKEY, const wchar_t*> layerKeys[] = {
            {HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers"},
            {HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers"},
        };
        for (const auto& [root, sub] : layerKeys) {
            HKEY lk = nullptr;
            if (RegOpenKeyExW(root, sub, 0, KEY_READ, &lk) != ERROR_SUCCESS) continue;
            FILETIME ft{};
            RegQueryInfoKeyW(lk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr, &ft);
            std::string dt = util::FileTimeToIsoString(ft);
            DWORD idx = 0;
            wchar_t vn[1024], vd[512];
            DWORD vnLen = 1024, vdLen = sizeof(vd), vt = 0;
            while (true) {
                vnLen = 1024; vdLen = sizeof(vd);
                if (RegEnumValueW(lk, idx++, vn, &vnLen, nullptr, &vt, reinterpret_cast<LPBYTE>(vd), &vdLen) != ERROR_SUCCESS) break;
                if (vt != REG_SZ || vnLen < 3) continue;
                std::string p = util::WideToUtf8(std::wstring_view(vn, vnLen));
                std::string fl = util::WideToUtf8(vd);
                LastActivityEntry e;
                e.type = (util::ToLowerAscii(fl).find("runasadmin") != std::string::npos) ? "Run as Admin" : "Compat Flags";
                e.source = "AppCompat";
                e.path = p;
                e.name = BaseNameUtf8(p);
                e.date = dt;
                e.details = fl;
                std::string reason;
                e.sus = CheckSusSafe(db, e.name, e.path, &reason);
                if (e.sus && !reason.empty()) e.details = reason;
                e.iconBase64 = GetCachedIcon(e.path, iconCache);
                out.push_back(std::move(e));
            }
            RegCloseKey(lk);
        }
    }

    // 4. UserAssist (ROT-13 -> "Explorer Launch", source = "Registry")
    {
        auto rot13 = [](const std::string& s) {
            std::string r = s;
            for (char& c : r) {
                if (c >= 'a' && c <= 'z') c = static_cast<char>('a' + (c - 'a' + 13) % 26);
                else if (c >= 'A' && c <= 'Z') c = static_cast<char>('A' + (c - 'A' + 13) % 26);
            }
            return r;
        };
        const wchar_t* guids[] = {
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count",
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}\\Count",
        };
        for (const wchar_t* sub : guids) {
            HKEY hk = nullptr;
            if (RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_READ, &hk) != ERROR_SUCCESS) continue;
            DWORD idx = 0;
            wchar_t vn[1024];
            BYTE data[128];
            DWORD vnLen = 1024, dLen = sizeof(data), vt = 0;
            while (true) {
                vnLen = 1024; dLen = sizeof(data);
                if (RegEnumValueW(hk, idx++, vn, &vnLen, nullptr, &vt, data, &dLen) != ERROR_SUCCESS) break;
                if (vt != REG_BINARY || dLen < 68) continue;
                std::string decoded = rot13(util::WideToUtf8(std::wstring_view(vn, vnLen)));
                if (decoded.find("UEME_") != std::string::npos) continue;
                uint32_t runCount = 0;
                uint64_t ft64 = 0;
                std::memcpy(&runCount, data + 4, 4);
                std::memcpy(&ft64, data + 60, 8);
                LastActivityEntry e;
                e.type = "Explorer Launch";
                e.source = "Registry";
                e.path = decoded;
                e.name = BaseNameUtf8(decoded);
                e.date = FileTime64ToIso(ft64);
                e.details = "Runs: " + std::to_string(runCount);
                std::string reason;
                e.sus = CheckSusSafe(db, e.name, e.path, &reason);
                if (e.sus && !reason.empty()) e.details = reason;
                e.iconBase64 = GetCachedIcon(e.path, iconCache);
                out.push_back(std::move(e));
            }
            RegCloseKey(hk);
        }
    }

    // 5. MuiCache ("MUI Internal Name", source = "Registry")
    {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER,
                          L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
                          0, KEY_READ, &hk) == ERROR_SUCCESS) {
            FILETIME ft{};
            RegQueryInfoKeyW(hk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr, &ft);
            std::string dt = util::FileTimeToIsoString(ft);
            DWORD idx = 0;
            wchar_t vn[1024], vd[512];
            DWORD vnLen = 1024, vdLen = sizeof(vd), vt = 0;
            while (true) {
                vnLen = 1024; vdLen = sizeof(vd);
                if (RegEnumValueW(hk, idx++, vn, &vnLen, nullptr, &vt, reinterpret_cast<LPBYTE>(vd), &vdLen) != ERROR_SUCCESS) break;
                if (vt != REG_SZ) continue;
                std::string k = util::WideToUtf8(std::wstring_view(vn, vnLen));
                if (k.find(".FriendlyAppName") == std::string::npos) continue;
                std::string p = k.substr(0, k.find(".FriendlyAppName"));
                LastActivityEntry e;
                e.type = "MUI Internal Name";
                e.source = "Registry";
                e.path = p;
                e.name = BaseNameUtf8(p);
                e.date = dt;
                e.details = util::WideToUtf8(vd);
                std::string reason;
                e.sus = CheckSusSafe(db, e.name, e.path, &reason);
                if (e.sus && !reason.empty()) e.details = reason;
                e.iconBase64 = GetCachedIcon(e.path, iconCache);
                out.push_back(std::move(e));
            }
            RegCloseKey(hk);
        }
    }

    // 6. RunMRU ("Run Command") & Autoruns ("Autorun Entry")
    {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER,
                          L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
                          0, KEY_READ, &hk) == ERROR_SUCCESS) {
            FILETIME ft{};
            RegQueryInfoKeyW(hk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr, &ft);
            std::string dt = util::FileTimeToIsoString(ft);
            DWORD idx = 0;
            wchar_t vn[64], vd[1024];
            DWORD vnLen = 64, vdLen = sizeof(vd), vt = 0;
            while (true) {
                vnLen = 64; vdLen = sizeof(vd);
                if (RegEnumValueW(hk, idx++, vn, &vnLen, nullptr, &vt, reinterpret_cast<LPBYTE>(vd), &vdLen) != ERROR_SUCCESS) break;
                if (vt != REG_SZ || wcscmp(vn, L"MRUList") == 0) continue;
                std::string cmd = util::WideToUtf8(vd);
                if (cmd.size() >= 2 && cmd.substr(cmd.size() - 2) == "\\1") cmd.resize(cmd.size() - 2);
                LastActivityEntry e;
                e.type = "Run Command";
                e.source = "Registry";
                e.name = cmd;
                e.path = cmd;
                e.date = dt;
                e.details = "Win+R RunMRU";
                e.sus = CheckSusSafe(db, e.name, e.path);
                out.push_back(std::move(e));
            }
            RegCloseKey(hk);
        }

        const std::pair<HKEY, const wchar_t*> runKeys[] = {
            {HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
            {HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"},
            {HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"},
        };
        for (const auto& [root, sub] : runKeys) {
            HKEY rk = nullptr;
            if (RegOpenKeyExW(root, sub, 0, KEY_READ, &rk) != ERROR_SUCCESS) continue;
            FILETIME ft{};
            RegQueryInfoKeyW(rk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr, &ft);
            std::string dt = util::FileTimeToIsoString(ft);
            DWORD idx = 0;
            wchar_t vn[256], vd[1024];
            DWORD vnLen = 256, vdLen = sizeof(vd), vt = 0;
            while (true) {
                vnLen = 256; vdLen = sizeof(vd);
                if (RegEnumValueW(rk, idx++, vn, &vnLen, nullptr, &vt, reinterpret_cast<LPBYTE>(vd), &vdLen) != ERROR_SUCCESS) break;
                if (vt != REG_SZ && vt != REG_EXPAND_SZ) continue;
                std::string name = util::WideToUtf8(std::wstring_view(vn, vnLen));
                std::string cmd = util::WideToUtf8(vd);
                LastActivityEntry e;
                e.type = "Autorun Entry";
                e.source = "Registry";
                e.name = name;
                e.path = cmd;
                e.date = dt;
                e.details = "Windows Run Key";
                e.sus = CheckSusSafe(db, e.name, e.path);
                e.iconBase64 = GetCachedIcon(cmd, iconCache);
                out.push_back(std::move(e));
            }
            RegCloseKey(rk);
        }
    }

    // 7. Startup Folders & Recent / JumpList
    {
        std::string appData = GetEnvUtf8(L"APPDATA");
        std::string progData = GetEnvUtf8(L"ProgramData");
        std::vector<std::string> startupDirs = {
            appData + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            progData + "\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
        };
        std::error_code ec;
        for (const auto& d : startupDirs) {
            if (d.empty() || !fs::exists(d, ec)) continue;
            for (const auto& de : fs::directory_iterator(d, fs::directory_options::skip_permission_denied, ec)) {
                if (!de.is_regular_file(ec)) continue;
                std::string fn = de.path().filename().string();
                if (util::ToLowerAscii(fn) == "desktop.ini") continue;
                WIN32_FILE_ATTRIBUTE_DATA fad{};
                std::string dt;
                if (GetFileAttributesExW(de.path().c_str(), GetFileExInfoStandard, &fad)) {
                    dt = util::FileTimeToIsoString(fad.ftLastWriteTime);
                }
                LastActivityEntry e;
                e.type = "Startup Entry";
                e.source = "StartupFolder";
                e.name = fn;
                e.path = de.path().string();
                e.date = dt;
                e.details = "Startup Folder";
                e.sus = CheckSusSafe(db, e.name, e.path);
                e.iconBase64 = GetCachedIcon(e.path, iconCache);
                out.push_back(std::move(e));
            }
        }

        // PowerShell ConsoleHost_history.txt
        std::string psHist = appData + "\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt";
        if (fs::exists(psHist, ec)) {
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            std::string dt = nowIso;
            if (GetFileAttributesExW(util::Utf8ToWide(psHist).c_str(), GetFileExInfoStandard, &fad)) {
                dt = util::FileTimeToIsoString(fad.ftLastWriteTime);
            }
            std::ifstream ifs(psHist);
            std::vector<std::string> lines;
            std::string line;
            while (std::getline(ifs, line)) {
                if (!line.empty()) lines.push_back(line);
            }
            size_t start = lines.size() > 250 ? lines.size() - 250 : 0;
            for (size_t i = start; i < lines.size(); ++i) {
                LastActivityEntry e;
                e.type = "PS History";
                e.source = "PSHistory";
                e.name = lines[i].size() > 140 ? lines[i].substr(0, 140) : lines[i];
                e.path = psHist;
                e.date = dt;
                e.details = "PowerShell Command";
                e.sus = CheckSusSafe(db, e.name, e.name);
                out.push_back(std::move(e));
            }
        }
    }
}

// --- 4E. NTFS USN Journal Reader (Streams recent File Created / Deleted / Renamed) ---
bool IsInterestingUsnExt(const std::string& lowerName) {
    size_t dot = lowerName.rfind('.');
    if (dot == std::string::npos || dot + 1 >= lowerName.size()) return false;
    std::string ext = lowerName.substr(dot);
    static const std::unordered_set<std::string> kExts = {
        ".exe", ".dll", ".sys", ".asi", ".msi", ".zip", ".rar", ".7z", ".tar", ".gz",
        ".bat", ".cmd", ".ps1", ".py", ".ahk", ".cfg", ".lnk", ".dmp", ".i64", ".idb",
        ".ct", ".lua", ".jar", ".pdb", ".vbs", ".js", ".ts", ".cpp", ".h", ".cs", ".rs",
        ".go", ".sln", ".vcxproj", ".json", ".ini", ".xml", ".bin", ".dat", ".iso", ".apk"
    };
    return kExts.count(ext) > 0;
}

void CollectUsnJournal(const core::DetectionDatabase& db,
                       const RecentActionsCallbacks& cb,
                       std::vector<LastActivityEntry>& out) {
    // Enumerate fixed NTFS volumes
    std::vector<std::wstring> ntfsVolumes;
    wchar_t drives[512]{};
    DWORD n = GetLogicalDriveStringsW(511, drives);
    for (const wchar_t* p = drives; p < drives + n && *p; p += wcslen(p) + 1) {
        if (GetDriveTypeW(p) != DRIVE_FIXED) continue;
        wchar_t fsName[32]{};
        if (GetVolumeInformationW(p, nullptr, 0, nullptr, nullptr, nullptr, fsName, 32)) {
            if (_wcsicmp(fsName, L"NTFS") == 0) {
                ntfsVolumes.push_back(std::wstring(p, 2)); // e.g. L"C:"
            }
        }
    }
    if (ntfsVolumes.empty()) return;

    constexpr size_t kMaxUsnEvents = 42000;
    std::vector<LastActivityEntry> usnRing;
    usnRing.reserve(kMaxUsnEvents + 4096);

    std::vector<uint8_t> buf(256 * 1024);

    for (size_t vi = 0; vi < ntfsVolumes.size(); ++vi) {
        std::wstring volName = L"\\\\.\\" + ntfsVolumes[vi];
        std::string drivePrefix = util::WideToUtf8(ntfsVolumes[vi]) + "\\";

        HANDLE hVol = CreateFileW(volName.c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, 0, nullptr);
        if (hVol == INVALID_HANDLE_VALUE) continue;

        USN_JOURNAL_DATA_V0 jdata{};
        DWORD bytesRet = 0;
        if (!DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, nullptr, 0,
                             &jdata, sizeof(jdata), &bytesRet, nullptr)) {
            CloseHandle(hVol);
            continue;
        }

        // Read the tail of the USN journal (last ~35 MB of journal space per volume -> fast & fresh!)
        USN startUsn = jdata.FirstUsn;
        constexpr LONGLONG kTailWindow = 40LL * 1024 * 1024;
        if (jdata.NextUsn - startUsn > kTailWindow) {
            startUsn = jdata.NextUsn - kTailWindow;
        }

        READ_USN_JOURNAL_DATA_V0 rjd{};
        rjd.StartUsn = startUsn;
        rjd.ReasonMask = USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE |
                         USN_REASON_RENAME_NEW_NAME | USN_REASON_RENAME_OLD_NAME;
        rjd.ReturnOnlyOnClose = 0;
        rjd.Timeout = 0;
        rjd.BytesToWaitFor = 0;
        rjd.UsnJournalID = jdata.UsnJournalID;

        USN totalSpan = std::max<USN>(1, jdata.NextUsn - startUsn);
        int lastPct = -1;
        int iterCount = 0;
        std::unordered_map<uint64_t, std::string> pendingRenameOld;

        while (iterCount++ < 800) {
            DWORD got = 0;
            if (!DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL,
                                 &rjd, sizeof(rjd),
                                 buf.data(), static_cast<DWORD>(buf.size()),
                                 &got, nullptr) || got <= sizeof(USN)) {
                break;
            }

            USN nextUsn = 0;
            std::memcpy(&nextUsn, buf.data(), sizeof(USN));
            if (nextUsn <= rjd.StartUsn) break;
            rjd.StartUsn = nextUsn;

            int pct = static_cast<int>(((vi * 100) + static_cast<size_t>((nextUsn - startUsn) * 100 / totalSpan)) / ntfsVolumes.size());
            pct = std::clamp(pct, 1, 99);
            if (pct != lastPct && (pct - lastPct >= 3 || lastPct < 0)) {
                lastPct = pct;
                if (cb.onLastActivityProgress) {
                    cb.onLastActivityProgress("Reading USN Journal...", pct, 100);
                }
            }

            DWORD offset = sizeof(USN);
            while (offset + sizeof(USN_RECORD_V2) <= got) {
                auto* rec = reinterpret_cast<const USN_RECORD_V2*>(buf.data() + offset);
                if (rec->RecordLength == 0 || offset + rec->RecordLength > got) break;

                if (rec->MajorVersion == 2 && rec->FileNameLength > 0 &&
                    rec->FileNameOffset + rec->FileNameLength <= rec->RecordLength) {
                    const wchar_t* fnPtr = reinterpret_cast<const wchar_t*>(
                        reinterpret_cast<const uint8_t*>(rec) + rec->FileNameOffset);
                    std::wstring wname(fnPtr, rec->FileNameLength / 2);
                    std::string name = util::WideToUtf8(wname);
                    std::string lower = util::ToLowerAscii(name);
                    uint64_t frn = rec->FileReferenceNumber & 0x0000FFFFFFFFFFFFULL;

                    if (rec->Reason & USN_REASON_RENAME_OLD_NAME) {
                        pendingRenameOld[frn] = name;
                    } else if (rec->Reason & USN_REASON_RENAME_NEW_NAME) {
                        auto itOld = pendingRenameOld.find(frn);
                        std::string oldName = (itOld != pendingRenameOld.end()) ? itOld->second : "";
                        if (itOld != pendingRenameOld.end()) pendingRenameOld.erase(itOld);
                        std::string oldLower = util::ToLowerAscii(oldName);
                        if (!oldName.empty() && oldName != name &&
                            (IsInterestingUsnExt(lower) || IsInterestingUsnExt(oldLower))) {
                            LastActivityEntry e;
                            e.type = "File Renamed";
                            e.source = "USN Journal";
                            std::string arrowLabel = oldName + " \xE2\x86\x92 " + name;
                            e.name = arrowLabel;
                            e.path = drivePrefix + name;
                            e.date = FileTime64ToIso(static_cast<uint64_t>(rec->TimeStamp.QuadPart));
                            e.details = arrowLabel;
                            std::string reason;
                            e.sus = CheckSusSafe(db, name, e.path, &reason) ||
                                    CheckSusSafe(db, oldName, drivePrefix + oldName, &reason);
                            usnRing.push_back(std::move(e));
                        }
                    } else if (IsInterestingUsnExt(lower)) {
                        LastActivityEntry e;
                        if (rec->Reason & USN_REASON_FILE_DELETE) e.type = "File Deleted";
                        else e.type = "File Created";

                        e.source = "USN Journal";
                        e.name = name;
                        e.path = drivePrefix + name;
                        e.date = FileTime64ToIso(static_cast<uint64_t>(rec->TimeStamp.QuadPart));
                        e.details = "USN " + std::to_string(rec->Usn);
                        std::string reason;
                        e.sus = CheckSusSafe(db, e.name, e.path, &reason);
                        if (e.sus && !reason.empty()) e.details = reason;

                        usnRing.push_back(std::move(e));
                    }
                }
                offset += rec->RecordLength;
            }
        }
        CloseHandle(hVol);
    }

    // Keep the most recent kMaxUsnEvents (plus ALL suspicious events)
    if (usnRing.size() > kMaxUsnEvents) {
        size_t keepStart = usnRing.size() - kMaxUsnEvents;
        for (size_t i = 0; i < keepStart; ++i) {
            if (usnRing[i].sus) out.push_back(std::move(usnRing[i]));
        }
        for (size_t i = keepStart; i < usnRing.size(); ++i) {
            out.push_back(std::move(usnRing[i]));
        }
    } else {
        for (auto& e : usnRing) out.push_back(std::move(e));
    }
}

void ScanLastActivity(const core::DetectionDatabase& db, const RecentActionsCallbacks& cb) {
    std::vector<LastActivityEntry> items;
    items.reserve(50000);
    std::unordered_map<std::string, std::string> iconCache;

    if (cb.onLastActivityProgress) cb.onLastActivityProgress("Reading ShimCache...", 5, 100);
    CollectShimCache(db, iconCache, items);

    if (cb.onLastActivityProgress) cb.onLastActivityProgress("Reading Amcache...", 15, 100);
    CollectAmcache(db, iconCache, items);

    if (cb.onLastActivityProgress) cb.onLastActivityProgress("Reading Registry & Installed Apps...", 28, 100);
    CollectUninstallAndMsi(db, iconCache, items);
    CollectWindowsArtifacts(db, iconCache, items);
    CollectExtendedForensicArtifacts(db, cb, items);

    if (cb.onLastActivityProgress) cb.onLastActivityProgress("Reading USN Journal...", 40, 100);
    CollectUsnJournal(db, cb, items);

    if (cb.onLastActivityProgress) cb.onLastActivityProgress("Sorting timeline...", 95, 100);
    std::sort(items.begin(), items.end(), [](const LastActivityEntry& a, const LastActivityEntry& b) {
        return a.date > b.date;
    });

    // Emit in fast batches so WebView2 ingests 40,000+ rows in < 1 second
    if (cb.onLastActivityBatch) {
        constexpr size_t kBatch = 500;
        for (size_t i = 0; i < items.size(); i += kBatch) {
            size_t end = std::min(items.size(), i + kBatch);
            std::vector<LastActivityEntry> chunk(
                std::make_move_iterator(items.begin() + i),
                std::make_move_iterator(items.begin() + end));
            cb.onLastActivityBatch(chunk);
        }
    } else if (cb.onLastActivityItem) {
        for (const auto& e : items) cb.onLastActivityItem(e);
    }

    if (cb.onLastActivityProgress) cb.onLastActivityProgress("Done", 100, 100);
    if (cb.onLastActivityComplete) cb.onLastActivityComplete();
}

} // namespace

void RunRecentActionsScan(const core::DetectionDatabase& db,
                          const std::string& detectedGpu,
                          const RecentActionsCallbacks& cb) {
    ScanNvidiaCache(db, detectedGpu, cb);
    ScanShellBags(db, cb);
    ScanDataUsage(db, cb);
    ScanLastActivity(db, cb);
}

} // namespace cscc::scanners
