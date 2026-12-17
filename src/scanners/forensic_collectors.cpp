// src/scanners/forensic_collectors.cpp
#include "scanners/forensic_collectors.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <ctime>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <psapi.h>
#include <shlobj.h>
#include <wincrypt.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_set>

#pragma comment(lib, "version.lib")
#pragma comment(lib, "crypt32.lib")

namespace fs = std::filesystem;

namespace cscc::scanners {
namespace {

std::string BaseNameOf(const std::string& p) {
    auto pos = p.find_last_of("\\/");
    return pos == std::string::npos ? p : p.substr(pos + 1);
}

std::string FileTime64Iso(uint64_t ft64) {
    if (ft64 < 116444736000000000ULL) return {};
    FILETIME ft{static_cast<DWORD>(ft64 & 0xFFFFFFFFULL), static_cast<DWORD>(ft64 >> 32)};
    return util::FileTimeToIsoString(ft);
}

std::string PathWriteIso(const fs::path& p) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &fad)) return {};
    return util::FileTimeToIsoString(fad.ftLastWriteTime);
}

std::string KeyWriteIso(HKEY hKey) {
    FILETIME ft{};
    if (RegQueryInfoKeyW(hKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                         nullptr, nullptr, nullptr, nullptr, &ft) == ERROR_SUCCESS) {
        return util::FileTimeToIsoString(ft);
    }
    return {};
}

bool CheckSus(const core::DetectionDatabase& db, const std::string& name, const std::string& path, std::string* rule = nullptr) {
    std::string nl = util::ToLowerAscii(name);
    std::string pl = util::ToLowerAscii(path);
    if (nl.find("cscheatcheck") != std::string::npos || pl.find("cscheatcheck") != std::string::npos) return false;
    auto m = db.MatchFileNameOrPath(name, path, false);
    if (m.suspicious) {
        if (rule) *rule = m.rule;
        return true;
    }
    return false;
}

std::wstring GetKnownFolder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    std::wstring res;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &p)) && p) {
        res = p;
        CoTaskMemFree(p);
    }
    return res;
}

std::wstring GetWinDirW() {
    wchar_t buf[MAX_PATH]{};
    GetWindowsDirectoryW(buf, MAX_PATH);
    return buf;
}

std::string RegReadStringW(HKEY root, const wchar_t* sub, const wchar_t* valName) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return {};
    DWORD type = 0, cb = 0;
    std::string res;
    if (RegQueryValueExW(h, valName, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && cb >= 2) {
        std::wstring buf(cb / 2, L'\0');
        if (RegQueryValueExW(h, valName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb) == ERROR_SUCCESS) {
            while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
            res = util::WideToUtf8(buf);
        }
    }
    RegCloseKey(h);
    return res;
}

bool RegReadDwordW(HKEY root, const wchar_t* sub, const wchar_t* valName, DWORD& outVal) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return false;
    DWORD type = 0, cb = sizeof(DWORD);
    bool ok = (RegQueryValueExW(h, valName, nullptr, &type, reinterpret_cast<LPBYTE>(&outVal), &cb) == ERROR_SUCCESS && type == REG_DWORD);
    RegCloseKey(h);
    return ok;
}

std::vector<std::string> RegReadMultiSzW(HKEY root, const wchar_t* sub, const wchar_t* valName) {
    std::vector<std::string> out;
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return out;
    DWORD type = 0, cb = 0;
    if (RegQueryValueExW(h, valName, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS && cb >= 2) {
        std::wstring buf(cb / 2 + 2, L'\0');
        if (RegQueryValueExW(h, valName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb) == ERROR_SUCCESS) {
            if (type == REG_MULTI_SZ) {
                const wchar_t* p = buf.c_str();
                while (*p) {
                    out.push_back(util::WideToUtf8(p));
                    p += wcslen(p) + 1;
                }
            } else if (type == REG_SZ || type == REG_EXPAND_SZ) {
                while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
                if (!buf.empty()) out.push_back(util::WideToUtf8(buf));
            }
        }
    }
    RegCloseKey(h);
    return out;
}

void PushEntry(std::vector<LastActivityEntry>& out,
               const std::string& type, const std::string& source,
               const std::string& name, const std::string& path,
               const std::string& date, const std::string& details, bool sus) {
    LastActivityEntry e;
    e.type = type;
    e.source = source;
    e.name = name;
    e.path = path;
    e.date = date;
    e.details = details;
    e.sus = sus;
    out.push_back(std::move(e));
}

// ============================================================================
// 1. Windows Event Log Reader via wevtapi.dll (EvtQuery/EvtNext/EvtRender)
// ============================================================================
struct WevtApi {
    HMODULE mod = nullptr;
    using fn_query  = HANDLE (WINAPI*)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
    using fn_next   = BOOL (WINAPI*)(HANDLE, DWORD, HANDLE*, DWORD, DWORD, PDWORD);
    using fn_render = BOOL (WINAPI*)(HANDLE, HANDLE, DWORD, DWORD, PVOID, PDWORD, PDWORD);
    using fn_close  = BOOL (WINAPI*)(HANDLE);

    fn_query  evtQuery  = nullptr;
    fn_next   evtNext   = nullptr;
    fn_render evtRender = nullptr;
    fn_close  evtClose  = nullptr;

    bool Load() {
        mod = LoadLibraryW(L"wevtapi.dll");
        if (!mod) return false;
        evtQuery  = reinterpret_cast<fn_query>(GetProcAddress(mod, "EvtQuery"));
        evtNext   = reinterpret_cast<fn_next>(GetProcAddress(mod, "EvtNext"));
        evtRender = reinterpret_cast<fn_render>(GetProcAddress(mod, "EvtRender"));
        evtClose  = reinterpret_cast<fn_close>(GetProcAddress(mod, "EvtClose"));
        return evtQuery && evtNext && evtRender && evtClose;
    }
    ~WevtApi() { if (mod) FreeLibrary(mod); }

    std::string RenderXml(HANDLE hEvt) const {
        DWORD used = 0, propCount = 0;
        evtRender(nullptr, hEvt, 1 /*EvtRenderEventXml*/, 0, nullptr, &used, &propCount);
        if (used < 4 || used > 256 * 1024) return {};
        std::wstring wbuf(used / 2 + 1, L'\0');
        if (!evtRender(nullptr, hEvt, 1, used, wbuf.data(), &used, &propCount)) return {};
        while (!wbuf.empty() && wbuf.back() == L'\0') wbuf.pop_back();
        return util::WideToUtf8(wbuf);
    }
};

std::string ExtractXmlAttr(const std::string& xml, const std::string& attr) {
    std::string pat = attr + "='";
    size_t p = xml.find(pat);
    char q = '\'';
    if (p == std::string::npos) {
        pat = attr + "=\"";
        p = xml.find(pat);
        q = '"';
    }
    if (p == std::string::npos) return {};
    p += pat.size();
    size_t e = xml.find(q, p);
    return e == std::string::npos ? std::string() : xml.substr(p, e - p);
}

std::string ExtractXmlTag(const std::string& xml, const std::string& tag) {
    std::string open = "<" + tag;
    size_t p = xml.find(open);
    if (p == std::string::npos) return {};
    size_t gt = xml.find('>', p + open.size());
    if (gt == std::string::npos) return {};
    std::string close = "</" + tag + ">";
    size_t end = xml.find(close, gt + 1);
    if (end == std::string::npos) return {};
    return xml.substr(gt + 1, end - (gt + 1));
}

std::string ExtractEventDataField(const std::string& xml, const std::string& fieldName) {
    std::string pat1 = "Name='" + fieldName + "'>";
    std::string pat2 = "Name=\"" + fieldName + "\">";
    size_t p = xml.find(pat1);
    size_t len = pat1.size();
    if (p == std::string::npos) { p = xml.find(pat2); len = pat2.size(); }
    if (p == std::string::npos) return {};
    p += len;
    size_t e = xml.find("</Data>", p);
    return e == std::string::npos ? std::string() : xml.substr(p, e - p);
}

std::string NormalizeIsoTime(const std::string& t) {
    if (t.size() < 19) return t;
    std::string s = t.substr(0, 19);
    if (s[10] == 'T') s[10] = ' ';
    return s;
}

void QueryEventChannel(const WevtApi& wevt, const wchar_t* channel, const wchar_t* xpath,
                       size_t maxEvents,
                       const std::function<void(const std::string& xml, const std::string& timeIso, const std::string& eventId)>& onEvt) {
    // EvtQueryChannelPath (0x1) | EvtQueryReverseDirection (0x200)
    HANDLE hQ = wevt.evtQuery(nullptr, channel, xpath, 0x201);
    if (!hQ) return;
    HANDLE batch[32]{};
    DWORD returned = 0;
    size_t count = 0;
    while (count < maxEvents && wevt.evtNext(hQ, 32, batch, 2000, 0, &returned) && returned > 0) {
        for (DWORD i = 0; i < returned; ++i) {
            if (count < maxEvents) {
                std::string xml = wevt.RenderXml(batch[i]);
                if (!xml.empty()) {
                    std::string ts = NormalizeIsoTime(ExtractXmlAttr(xml, "SystemTime"));
                    std::string eid = ExtractXmlTag(xml, "EventID");
                    onEvt(xml, ts, eid);
                    ++count;
                }
            }
            wevt.evtClose(batch[i]);
        }
    }
    wevt.evtClose(hQ);
}

void CollectEventLogs(const core::DetectionDatabase& db, std::vector<LastActivityEntry>& out) {
    WevtApi wevt;
    if (!wevt.Load()) return;

    // 1. Security Event 1102 (Log Cleared)
    QueryEventChannel(wevt, L"Security", L"*[System[(EventID=1102)]]", 20,
        [&](const std::string&, const std::string& ts, const std::string&) {
            PushEntry(out, "Tamper Alert", "LogCleared", "Security log CLEARED (Event 1102)",
                      "Security EventLog", ts, "Audit log was cleared (Event 1102)", true);
        });

    // 2. System Events: 104 (Log Cleared), 7045 (Service/Driver Installed)
    QueryEventChannel(wevt, L"System", L"*[System[(EventID=104 or EventID=7045)]]", 120,
        [&](const std::string& xml, const std::string& ts, const std::string& eid) {
            if (eid == "104") {
                std::string ch = ExtractEventDataField(xml, "Channel");
                PushEntry(out, "Tamper Alert", "LogCleared", "System log CLEARED (Event 104)",
                          ch.empty() ? "System EventLog" : ch, ts, "Event log cleared: " + ch, true);
            } else if (eid == "7045") {
                std::string svc = ExtractEventDataField(xml, "ServiceName");
                std::string img = ExtractEventDataField(xml, "ImagePath");
                std::string stype = ExtractEventDataField(xml, "ServiceType");
                std::string rule;
                bool sus = CheckSus(db, svc, img, &rule) ||
                           util::ToLowerAscii(img).find("\\temp\\") != std::string::npos ||
                           util::ToLowerAscii(img).find("kdmapper") != std::string::npos;
                PushEntry(out, "Service", "EventID 7045", svc.empty() ? BaseNameOf(img) : svc,
                          img, ts, rule.empty() ? stype : rule, sus);
            }
        });

    // 3. CodeIntegrity Operational (3001/3004/3033/3076/3077/3089 — unsigned/blocked drivers & DLLs)
    QueryEventChannel(wevt, L"Microsoft-Windows-CodeIntegrity/Operational",
        L"*[System[(EventID=3001 or EventID=3004 or EventID=3033 or EventID=3076 or EventID=3077)]]", 80,
        [&](const std::string& xml, const std::string& ts, const std::string& eid) {
            std::string file = ExtractEventDataField(xml, "FileNameBuffer");
            if (file.empty()) file = ExtractEventDataField(xml, "File Name");
            if (file.empty()) return;
            std::string sha = ExtractEventDataField(xml, "SHA256Hash");
            std::string rule;
            bool sus = CheckSus(db, BaseNameOf(file), file, &rule);
            std::string det = !rule.empty() ? rule : ("EventID=" + eid + (sha.empty() ? "" : (" SHA256:" + sha.substr(0, 16))));
            PushEntry(out, "Code Integrity", "CodeIntegrity", BaseNameOf(file), file, ts, det, sus);
        });

    // 4. Windows Defender Operational (1116/1117 detections, 5001/5007 disabled/config changed)
    QueryEventChannel(wevt, L"Microsoft-Windows-Windows Defender/Operational",
        L"*[System[(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007)]]", 80,
        [&](const std::string& xml, const std::string& ts, const std::string& eid) {
            if (eid == "1116" || eid == "1117") {
                std::string threat = ExtractEventDataField(xml, "Threat Name");
                std::string path = ExtractEventDataField(xml, "Path");
                std::string rule;
                std::string lowT = util::ToLowerAscii(threat);
                bool sus = CheckSus(db, BaseNameOf(path), path, &rule) ||
                           lowT.find("cheat") != std::string::npos ||
                           lowT.find("injector") != std::string::npos;
                PushEntry(out, "AV Detection", "Defender EventLog", threat.empty() ? "Defender Detection" : threat,
                          path, ts, "EventID=" + eid, sus);
            } else {
                std::string nv = ExtractEventDataField(xml, "New Value");
                PushEntry(out, "Defender Config", "DefenderCfg", "Defender config changed (Event " + eid + ")",
                          nv, ts, "EventID=" + eid, false);
            }
        });

    // 5. NTFS Operational Event 501 (USN Journal Deleted)
    QueryEventChannel(wevt, L"Microsoft-Windows-Ntfs/Operational", L"*[System[(EventID=501)]]", 20,
        [&](const std::string& xml, const std::string& ts, const std::string&) {
            std::string vol = ExtractEventDataField(xml, "VolumeName");
            PushEntry(out, "USN Journal Delete", "NtfsEvt501", "NTFS USN Journal Deleted (Event 501)",
                      vol, ts, "USN journal was deleted on volume " + vol, true);
        });

    // 6. WLAN-AutoConfig Operational (8001 connected, 8002 failed, 8003 disconnected)
    QueryEventChannel(wevt, L"Microsoft-Windows-WLAN-AutoConfig/Operational",
        L"*[System[(EventID=8001 or EventID=8002 or EventID=8003)]]", 40,
        [&](const std::string& xml, const std::string& ts, const std::string& eid) {
            std::string ssid = ExtractEventDataField(xml, "SSID");
            std::string typ = (eid == "8001") ? "WiFi Connected" : (eid == "8003" ? "WiFi Disconnected" : "WiFi Auth Failed");
            PushEntry(out, typ, "WLAN-AutoConfig/Operational", ssid.empty() ? typ : ssid, ssid, ts, "EventID=" + eid, false);
        });

    // 7. PowerShell ScriptBlock Logging (Event 4104)
    QueryEventChannel(wevt, L"Microsoft-Windows-PowerShell/Operational", L"*[System[(EventID=4104)]]", 50,
        [&](const std::string& xml, const std::string& ts, const std::string&) {
            std::string script = ExtractEventDataField(xml, "ScriptBlockText");
            std::string path = ExtractEventDataField(xml, "Path");
            std::string low = util::ToLowerAscii(script);
            bool sus = (low.find("iex") != std::string::npos || low.find("downloadstring") != std::string::npos ||
                        low.find("add-mppreference") != std::string::npos || low.find("wevtutil") != std::string::npos ||
                        low.find("fsutil usn deletejournal") != std::string::npos || low.find("disable-realtime") != std::string::npos);
            if (script.size() > 140) script = script.substr(0, 140) + "...";
            PushEntry(out, "PS Script", "PSScript", path.empty() ? "PowerShell ScriptBlock" : BaseNameOf(path),
                      path, ts, script, sus);
        });

    // 8. BITS Client Operational (59/60 transfer attribution)
    QueryEventChannel(wevt, L"Microsoft-Windows-Bits-Client/Operational", L"*[System[(EventID=59 or EventID=60)]]", 40,
        [&](const std::string& xml, const std::string& ts, const std::string&) {
            std::string url = ExtractEventDataField(xml, "url");
            std::string title = ExtractEventDataField(xml, "jobTitle");
            bool sus = db.MatchDomainOrUrl(url).suspicious;
            PushEntry(out, "BITS Transfer", "BITSTransfer", title.empty() ? "BITS Job" : title, url, ts, url, sus);
        });

    // 9. TaskScheduler Operational (106 registered, 200 executed)
    QueryEventChannel(wevt, L"Microsoft-Windows-TaskScheduler/Operational", L"*[System[(EventID=106 or EventID=200)]]", 60,
        [&](const std::string& xml, const std::string& ts, const std::string& eid) {
            std::string task = ExtractEventDataField(xml, "TaskName");
            std::string act = ExtractEventDataField(xml, "ActionName");
            std::string rule;
            bool sus = CheckSus(db, BaseNameOf(act), act, &rule);
            PushEntry(out, "Task Scheduler", "TaskSchedOp", task.empty() ? BaseNameOf(act) : task,
                      act, ts, rule.empty() ? ("EventID=" + eid) : rule, sus);
        });

    // 10. Security Mitigations (CIG DLL Block)
    QueryEventChannel(wevt, L"Microsoft-Windows-Security-Mitigations/KernelMode", L"*", 30,
        [&](const std::string& xml, const std::string& ts, const std::string& eid) {
            std::string proc = ExtractEventDataField(xml, "ProcessPath");
            std::string img = ExtractEventDataField(xml, "ImageName");
            if (img.empty()) return;
            std::string rule;
            bool sus = CheckSus(db, BaseNameOf(img), img, &rule);
            PushEntry(out, "CIG DLL Block", "SecMitigations", BaseNameOf(img), img, ts,
                      rule.empty() ? ("Blocked in " + BaseNameOf(proc) + " (Event " + eid + ")") : rule, sus);
        });

    // 11. Partition Diagnostic (Disk Model / Serial / BusType)
    QueryEventChannel(wevt, L"Microsoft-Windows-Partition/Diagnostic", L"*[System[(EventID=1006)]]", 30,
        [&](const std::string& xml, const std::string& ts, const std::string&) {
            std::string model = ExtractEventDataField(xml, "Model");
            std::string serial = ExtractEventDataField(xml, "SerialNumber");
            std::string bus = ExtractEventDataField(xml, "BusType");
            if (!model.empty() || !serial.empty()) {
                PushEntry(out, "Disk Event", "PartitionDiag", model.empty() ? "Disk" : model,
                          serial, ts, "BusType=" + bus + " Serial=" + serial, false);
            }
        });
}

// ============================================================================
// 2. TamperInspector + Security Config + TestSignRoot
// ============================================================================
void CollectTamperInspector(std::vector<LastActivityEntry>& out) {
    // 1. EnablePrefetcher == 0
    DWORD pfVal = 3;
    if (RegReadDwordW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
                      L"EnablePrefetcher", pfVal) && pfVal == 0) {
        PushEntry(out, "Tamper Alert", "TamperInspector", "Prefetch DISABLED",
                  "HKLM\\...\\PrefetchParameters\\EnablePrefetcher = 0", "",
                  "Prefetcher is disabled in registry", true);
    }

    // 2. Prefetch nearly empty on an established OS
    DWORD installSec = 0;
    if (RegReadDwordW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate", installSec) && installSec > 0) {
        auto nowSec = static_cast<uint64_t>(std::time(nullptr));
        if (nowSec > installSec) {
            uint64_t ageDays = (nowSec - installSec) / 86400ULL;
            if (ageDays >= 7) {
                fs::path pfDir = fs::path(GetWinDirW()) / L"Prefetch";
                size_t pfCount = 0;
                std::error_code ec;
                if (fs::exists(pfDir, ec)) {
                    for (const auto& ent : fs::directory_iterator(pfDir, ec)) {
                        if (util::ToLowerAscii(util::WideToUtf8(ent.path().extension().wstring())) == ".pf") ++pfCount;
                    }
                    if (pfCount < 15) {
                        PushEntry(out, "Tamper Alert", "TamperInspector",
                                  "Prefetch nearly empty (" + std::to_string(pfCount) + " files)",
                                  util::WideToUtf8(pfDir.wstring()), "",
                                  "OS installed " + std::to_string(ageDays) + " days ago — A normal active system has 100+ prefetch files", true);
                    }
                }
            }
        }
    }

    // 3. Cleaner tool execution check in BAM
    static const char* kCleaners[] = {
        "ccleaner", "bleachbit", "privazer", "r-wipe", "eraser.exe", "sdelete",
        "wevtutil.exe", "fsutil.exe", "cipher.exe", "cleanmgr.exe", "regdelete", "evtxclear"
    };
    HKEY hBam = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
                      0, KEY_READ | KEY_WOW64_64KEY, &hBam) == ERROR_SUCCESS) {
        wchar_t sid[256];
        for (DWORD idx = 0; ; ++idx) {
            DWORD sidLen = 256;
            if (RegEnumKeyExW(hBam, idx, sid, &sidLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY hSid = nullptr;
            if (RegOpenKeyExW(hBam, sid, 0, KEY_READ | KEY_WOW64_64KEY, &hSid) != ERROR_SUCCESS) continue;
            wchar_t vname[1024];
            BYTE data[64];
            for (DWORD vi = 0; ; ++vi) {
                DWORD vnLen = 1024, dLen = sizeof(data), vtype = 0;
                if (RegEnumValueW(hSid, vi, vname, &vnLen, nullptr, &vtype, data, &dLen) != ERROR_SUCCESS) break;
                std::string p = util::WideToUtf8(std::wstring_view(vname, vnLen));
                std::string lp = util::ToLowerAscii(p);
                for (const char* cl : kCleaners) {
                    if (lp.find(cl) != std::string::npos) {
                        uint64_t ft = (vtype == REG_BINARY && dLen >= 8) ? *reinterpret_cast<const uint64_t*>(data) : 0;
                        PushEntry(out, "Tamper Alert", "TamperInspector", "Cleaner tool: " + BaseNameOf(p),
                                  p, FileTime64Iso(ft), "Anti-forensic cleanup tool was executed (BAM)", true);
                        break;
                    }
                }
            }
            RegCloseKey(hSid);
        }
        RegCloseKey(hBam);
    }

    // 4. Vulnerable Driver Blocklist & Smart App Control
    DWORD vdb = 1;
    if (RegReadDwordW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
                      L"VulnerableDriverBlocklistEnable", vdb) && vdb == 0) {
        PushEntry(out, "CI Config", "CIVulnBlocklist", "VulnerableDriverBlocklist DISABLED",
                  "HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config", "",
                  "VulnerableDriverBlocklistEnable = 0", true);
    }
    DWORD sac = 0;
    if (RegReadDwordW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\CI\\Policy",
                      L"VerifiedAndReputablePolicyState", sac)) {
        const char* state = (sac == 1) ? "Enforced" : (sac == 2 ? "Evaluation" : "Off");
        PushEntry(out, "Smart App Control", "SmartAppCtrl", std::string("Smart App Control: ") + state,
                  "HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy", "",
                  "VerifiedAndReputablePolicyState = " + std::to_string(sac), false);
    }

    // 5. DiagTrack / Defender AutoLogger tampering check
    const wchar_t* loggers[] = {
        L"SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\Diagtrack-Listener",
        L"SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\EventLog-Security",
        L"SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\DefenderApiLogger",
    };
    for (const wchar_t* lk : loggers) {
        DWORD st = 1;
        if (RegReadDwordW(HKEY_LOCAL_MACHINE, lk, L"Start", st) && st == 0) {
            std::string name = BaseNameOf(util::WideToUtf8(lk));
            PushEntry(out, "DiagTrack Disabled", "DiagTrackAL", name + " disabled",
                      "HKLM\\" + util::WideToUtf8(lk), "", "Provider disabled (Start=0)", true);
        }
    }

    // 6. Test-Signing / Suspicious Root Certificates (TestSignRoot)
    if (HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                          CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"ROOT")) {
        PCCERT_CONTEXT ctx = nullptr;
        while ((ctx = CertEnumCertificatesInStore(hStore, ctx)) != nullptr) {
            wchar_t subj[256]{};
            CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, subj, 256);
            std::string s = util::WideToUtf8(subj);
            std::string sl = util::ToLowerAscii(s);
            if (sl.find("test") != std::string::npos || sl.find("cheat") != std::string::npos ||
                sl.find("driver") != std::string::npos || sl.find("kdmapper") != std::string::npos ||
                sl.find("wdk") != std::string::npos) {
                PushEntry(out, "Root Certificate", "TestSignRoot", s, "LocalMachine\\ROOT", "",
                          "Test/custom root certificate in LocalMachine\\ROOT", true);
            }
        }
        CertCloseStore(hStore, 0);
    }
}

// ============================================================================
// 3. Persistence, Injection Points, LSA Packages (0x14021DE50), IFEO, AppInit, Filters
// ============================================================================
void CollectPersistenceAndSecurity(const core::DetectionDatabase& db, std::vector<LastActivityEntry>& out) {
    // 1. IFEO Debugger
    HKEY hIfeo = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
                      0, KEY_READ | KEY_WOW64_64KEY, &hIfeo) == ERROR_SUCCESS) {
        wchar_t sub[256];
        for (DWORD i = 0; ; ++i) {
            DWORD len = 256;
            if (RegEnumKeyExW(hIfeo, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring full = std::wstring(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\") + sub;
            std::string dbg = RegReadStringW(HKEY_LOCAL_MACHINE, full.c_str(), L"Debugger");
            if (!dbg.empty()) {
                PushEntry(out, "IFEO Debugger", "IFEODebugger", util::WideToUtf8(sub), dbg, "",
                          "Debugger attached via IFEO — highly suspicious", true);
            }
        }
        RegCloseKey(hIfeo);
    }

    // 2. AppInit_DLLs & ExcludeFromKnownDlls
    for (const wchar_t* key : {
            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
            L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows"}) {
        std::string dlls = RegReadStringW(HKEY_LOCAL_MACHINE, key, L"AppInit_DLLs");
        if (!dlls.empty()) {
            PushEntry(out, "AppInit DLLs", "AppInitDLLs", dlls, "HKLM\\" + util::WideToUtf8(key), "",
                      "AppInit_DLLs injection hook configured", true);
        }
    }
    for (const auto& ex : RegReadMultiSzW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", L"ExcludeFromKnownDlls")) {
        if (!ex.empty()) {
            PushEntry(out, "ExcludeKnownDLL", "AppInitDLLs", ex, "Session Manager\\ExcludeFromKnownDlls", "",
                      "Excluded from KnownDLLs", true);
        }
    }

    // 3. LSA Security / Authentication / Notification Packages (sub_14021DE50)
    static const std::unordered_set<std::string> kDefaultLsa = {
        "", "\"\"", "kerberos", "msv1_0", "msv1_0.dll", "schannel", "wdigest", "tspkg",
        "pku2u", "cloudap", "negoextender", "livessp", "credssp.dll", "negotiate", "rassfm", "scecli"
    };
    for (const wchar_t* vname : {L"Security Packages", L"Authentication Packages", L"Notification Packages"}) {
        for (const auto& pkg : RegReadMultiSzW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", vname)) {
            std::string lp = util::ToLowerAscii(pkg);
            bool isDef = kDefaultLsa.count(lp) > 0;
            PushEntry(out, "LSA Package", "LSA", pkg, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\" + util::WideToUtf8(vname),
                      "", isDef ? "Default" : "NON-DEFAULT", !isDef);
        }
    }

    // 4. PrintMonitors, FontDrivers, ShellServiceObjectDelayLoad, ActiveSetup, LogonScript
    auto scanSubkeyValue = [&](HKEY root, const wchar_t* path, const wchar_t* valName,
                               const char* type, const char* src, bool flagSus) {
        HKEY h = nullptr;
        if (RegOpenKeyExW(root, path, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return;
        wchar_t sub[256];
        for (DWORD i = 0; ; ++i) {
            DWORD len = 256;
            if (RegEnumKeyExW(h, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring full = std::wstring(path) + L"\\" + sub;
            std::string v = RegReadStringW(root, full.c_str(), valName);
            if (!v.empty()) {
                std::string rule;
                bool sus = flagSus || CheckSus(db, BaseNameOf(v), v, &rule);
                PushEntry(out, type, src, util::WideToUtf8(sub), v, "", rule.empty() ? v : rule, sus);
            }
        }
        RegCloseKey(h);
    };
    scanSubkeyValue(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors", L"Driver", "Print Monitor", "PrintMonitors", false);
    scanSubkeyValue(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Active Setup\\Installed Components", L"StubPath", "Active Setup", "ActiveSetup", false);

    std::string logonScript = RegReadStringW(HKEY_CURRENT_USER, L"Environment", L"UserInitMprLogonScript");
    if (!logonScript.empty()) {
        PushEntry(out, "Logon Script", "LogonScript", BaseNameOf(logonScript), logonScript, "", "UserInitMprLogonScript", true);
    }

    // 5. Device Class Filter Drivers (Mouse / Keyboard / HID UpperFilters & LowerFilters)
    struct ClassDef { const char* label; const wchar_t* guid; };
    static const ClassDef kClasses[] = {
        {"Mouse",    L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e96f-e325-11ce-bfc1-08002be10318}"},
        {"Keyboard", L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e96b-e325-11ce-bfc1-08002be10318}"},
        {"HID",      L"SYSTEM\\CurrentControlSet\\Control\\Class\\{745a17a0-74d3-11d0-b6fe-00a0c90f57da}"},
    };
    static const std::unordered_set<std::string> kStdFilters = {"mouclass", "kbdclass", "mshidkmdf", "hidusb"};
    for (const auto& c : kClasses) {
        for (const wchar_t* fn : {L"UpperFilters", L"LowerFilters"}) {
            for (const auto& drv : RegReadMultiSzW(HKEY_LOCAL_MACHINE, c.guid, fn)) {
                std::string ld = util::ToLowerAscii(drv);
                bool nonStd = !ld.empty() && kStdFilters.count(ld) == 0;
                PushEntry(out, "Filter Driver", "ClassFilters", drv, std::string(c.label) + "\\" + util::WideToUtf8(fn),
                          "", nonStd ? "Non-standard input class filter driver" : "Standard class filter", nonStd);
            }
        }
    }

    // 6. Loaded Kernel Modules via EnumDeviceDrivers
    LPVOID drivers[512]{};
    DWORD cbNeeded = 0;
    if (EnumDeviceDrivers(drivers, sizeof(drivers), &cbNeeded)) {
        DWORD count = std::min<DWORD>(cbNeeded / sizeof(LPVOID), 512);
        for (DWORD i = 0; i < count; ++i) {
            wchar_t pathBuf[MAX_PATH]{};
            if (GetDeviceDriverFileNameW(drivers[i], pathBuf, MAX_PATH)) {
                std::string p = util::WideToUtf8(pathBuf);
                std::string name = BaseNameOf(p);
                std::string rule;
                bool sus = CheckSus(db, name, p, &rule);
                if (sus) {
                    PushEntry(out, "KernelMod", "Kernel", name, p, "", rule, true);
                }
            }
        }
    }
}

// ============================================================================
// 4. Renamed Executable Detector (PE OriginalFilename — sub_140203860)
// ============================================================================
std::string ReadPeOriginalFilename(const fs::path& exePath) {
    DWORD handle = 0;
    DWORD sz = GetFileVersionInfoSizeW(exePath.c_str(), &handle);
    if (sz == 0 || sz > 2 * 1024 * 1024) return {};
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(exePath.c_str(), 0, sz, buf.data())) return {};

    struct LangCodePage { WORD lang; WORD cp; };
    LangCodePage* trans = nullptr;
    UINT transLen = 0;
    if (VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<LPVOID*>(&trans), &transLen) &&
        trans && transLen >= sizeof(LangCodePage)) {
        wchar_t subBlock[128];
        std::swprintf(subBlock, 128, L"\\StringFileInfo\\%04x%04x\\OriginalFilename", trans[0].lang, trans[0].cp);
        LPWSTR val = nullptr;
        UINT valLen = 0;
        if (VerQueryValueW(buf.data(), subBlock, reinterpret_cast<LPVOID*>(&val), &valLen) && val && valLen > 0) {
            return util::WideToUtf8(val);
        }
    }
    return {};
}

void CollectRenamedExecutables(const core::DetectionDatabase& db, std::vector<LastActivityEntry>& out) {
    std::vector<fs::path> dirs = {
        fs::path(GetKnownFolder(FOLDERID_Downloads)),
        fs::path(GetKnownFolder(FOLDERID_Desktop)),
    };
    wchar_t tmp[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tmp)) dirs.emplace_back(tmp);

    size_t checked = 0;
    std::error_code ec;
    for (const auto& dir : dirs) {
        if (dir.empty() || !fs::exists(dir, ec)) continue;
        for (const auto& ent : fs::directory_iterator(dir, ec)) {
            if (checked >= 250) return;
            if (!ent.is_regular_file(ec)) continue;
            if (util::ToLowerAscii(util::WideToUtf8(ent.path().extension().wstring())) != ".exe") continue;
            ++checked;
            std::string diskName = util::WideToUtf8(ent.path().filename().wstring());
            std::string origName = ReadPeOriginalFilename(ent.path());
            if (origName.empty()) continue;
            std::string ld = util::ToLowerAscii(diskName);
            std::string lo = util::ToLowerAscii(origName);
            if (lo.find(".exe") == std::string::npos) lo += ".exe";
            if (ld != lo) {
                std::string rule;
                bool sus = CheckSus(db, origName, util::WideToUtf8(ent.path().wstring()), &rule);
                // Ignore harmless versioned installers like "setup (1).exe"
                bool copySuffix = (ld.rfind(lo.substr(0, lo.size() - 4), 0) == 0);
                if (sus || !copySuffix) {
                    PushEntry(out, "Renamed Executable", "PE OriginalFilename", diskName,
                              util::WideToUtf8(ent.path().wstring()), PathWriteIso(ent.path()),
                              "PE OriginalFilename: " + origName + (rule.empty() ? "" : (" | " + rule)), sus);
                }
            }
        }
    }
}

// ============================================================================
// 5. Scheduled Tasks XML (<Command> — sub_1402098B0) + PCA + WER + ADS + RecycleBin + Pipes
// ============================================================================
void CollectScheduledTasksXml(const core::DetectionDatabase& db, std::vector<LastActivityEntry>& out) {
    fs::path tasksRoot = fs::path(GetWinDirW()) / L"System32" / L"Tasks";
    std::error_code ec;
    if (!fs::exists(tasksRoot, ec)) return;
    size_t count = 0;
    for (const auto& ent : fs::recursive_directory_iterator(tasksRoot, fs::directory_options::skip_permission_denied, ec)) {
        if (count >= 400) break;
        if (!ent.is_regular_file(ec)) continue;
        std::string rel = util::WideToUtf8(ent.path().lexically_relative(tasksRoot).wstring());
        if (util::ToLowerAscii(rel).rfind("microsoft\\", 0) == 0) continue; // skip built-in OS tasks
        std::ifstream in(ent.path(), std::ios::binary);
        if (!in) continue;
        std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        // Handle UTF-16LE XML tasks
        std::string xml;
        if (raw.size() >= 4 && static_cast<unsigned char>(raw[0]) == 0xFF && static_cast<unsigned char>(raw[1]) == 0xFE) {
            std::wstring ws(reinterpret_cast<const wchar_t*>(raw.data() + 2), (raw.size() - 2) / 2);
            xml = util::WideToUtf8(ws);
        } else {
            xml = raw;
        }
        std::string cmd = ExtractXmlTag(xml, "Command");
        if (cmd.empty()) continue;
        ++count;
        std::string args = ExtractXmlTag(xml, "Arguments");
        std::string rule;
        bool sus = CheckSus(db, BaseNameOf(cmd), cmd + " " + args, &rule);
        PushEntry(out, "Scheduled Task", "TaskCache", rel, cmd, PathWriteIso(ent.path()),
                  args.empty() ? rule : (args + (rule.empty() ? "" : " | " + rule)), sus);
    }
}

void CollectPcaAndRegistryTelemetry(const core::DetectionDatabase& db, std::vector<LastActivityEntry>& out) {
    // 1. PCA: PcaAppLaunchDic.txt & PcaGeneralDb0.txt
    fs::path pcaDir = fs::path(GetWinDirW()) / L"appcompat" / L"pca";
    std::error_code ec;
    if (fs::exists(pcaDir / L"PcaAppLaunchDic.txt", ec)) {
        std::ifstream in(pcaDir / L"PcaAppLaunchDic.txt");
        std::string line;
        while (std::getline(in, line)) {
            auto bar = line.find('|');
            if (bar == std::string::npos) continue;
            std::string p = line.substr(0, bar);
            std::string dt = line.substr(bar + 1);
            while (!dt.empty() && (dt.back() == '\r' || dt.back() == '\n' || dt.back() == ' ')) dt.pop_back();
            std::string rule;
            bool sus = CheckSus(db, BaseNameOf(p), p, &rule);
            PushEntry(out, "PCA Launch", "PcaAppLaunchDic", BaseNameOf(p), p, dt.substr(0, 19),
                      rule.empty() ? "Logged by Compatibility Assistant" : rule, sus);
        }
    }
    if (fs::exists(pcaDir / L"PcaGeneralDb0.txt", ec)) {
        std::ifstream in(pcaDir / L"PcaGeneralDb0.txt", std::ios::binary);
        std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        std::string text;
        if (raw.size() >= 4 && raw[1] == '\0') {
            std::wstring ws(reinterpret_cast<const wchar_t*>(raw.data()), raw.size() / 2);
            text = util::WideToUtf8(ws);
        } else {
            text = raw;
        }
        std::istringstream iss(text);
        std::string line;
        size_t cnt = 0;
        while (std::getline(iss, line) && cnt < 300) {
            auto bar = line.find('|');
            if (bar == std::string::npos) continue;
            ++cnt;
            std::string dt = line.substr(0, bar);
            auto bar2 = line.find('|', bar + 1);
            auto bar3 = (bar2 != std::string::npos) ? line.find('|', bar2 + 1) : std::string::npos;
            std::string p = (bar2 != std::string::npos && bar3 != std::string::npos)
                            ? line.substr(bar2 + 1, bar3 - bar2 - 1) : line.substr(bar + 1);
            std::string rule;
            bool sus = CheckSus(db, BaseNameOf(p), p, &rule);
            PushEntry(out, "PCA Event", "PCAGeneralDb", BaseNameOf(p), p, dt.substr(0, 19), rule, sus);
        }
    }

    // 2. Explorer FeatureUsage (AppSwitched / ShowJumpView)
    for (const wchar_t* sub : {
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage\\AppSwitched",
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage\\ShowJumpView"}) {
        HKEY h = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_READ, &h) != ERROR_SUCCESS) continue;
        std::string kw = KeyWriteIso(h);
        wchar_t vn[512];
        DWORD val = 0;
        for (DWORD i = 0; i < 300; ++i) {
            DWORD vnLen = 512, dLen = sizeof(DWORD), vt = 0;
            if (RegEnumValueW(h, i, vn, &vnLen, nullptr, &vt, reinterpret_cast<LPBYTE>(&val), &dLen) != ERROR_SUCCESS) break;
            std::string p = util::WideToUtf8(std::wstring_view(vn, vnLen));
            std::string rule;
            bool sus = CheckSus(db, BaseNameOf(p), p, &rule);
            PushEntry(out, "Feature Usage", "FeatureUsage", BaseNameOf(p), p, kw,
                      "Count: " + std::to_string(val) + (rule.empty() ? "" : " | " + rule), sus);
        }
        RegCloseKey(h);
    }

    // 3. GameConfigStore (D3D Apps)
    HKEY hGcs = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"System\\GameConfigStore\\Children", 0, KEY_READ, &hGcs) == ERROR_SUCCESS) {
        wchar_t sub[128];
        for (DWORD i = 0; i < 200; ++i) {
            DWORD len = 128;
            if (RegEnumKeyExW(hGcs, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring full = std::wstring(L"System\\GameConfigStore\\Children\\") + sub;
            std::string exe = RegReadStringW(HKEY_CURRENT_USER, full.c_str(), L"MatchedExeFullPath");
            if (exe.empty()) continue;
            std::string rule;
            bool sus = CheckSus(db, BaseNameOf(exe), exe, &rule);
            PushEntry(out, "D3D App", "GameConfigStore", BaseNameOf(exe), exe, "", rule, sus);
        }
        RegCloseKey(hGcs);
    }

    // 4. WordWheelQuery (Explorer Search History) & TypedPaths & RunMRU
    HKEY hWwq = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery",
                      0, KEY_READ, &hWwq) == ERROR_SUCCESS) {
        std::string kw = KeyWriteIso(hWwq);
        wchar_t vn[64];
        BYTE data[512];
        for (DWORD i = 0; i < 100; ++i) {
            DWORD vnLen = 64, dLen = sizeof(data), vt = 0;
            if (RegEnumValueW(hWwq, i, vn, &vnLen, nullptr, &vt, data, &dLen) != ERROR_SUCCESS) break;
            if (vt != REG_BINARY || dLen < 4 || wcscmp(vn, L"MRUListEx") == 0) continue;
            std::wstring q(reinterpret_cast<const wchar_t*>(data), dLen / 2);
            while (!q.empty() && q.back() == L'\0') q.pop_back();
            std::string qs = util::WideToUtf8(q);
            if (!qs.empty()) {
                bool sus = CheckSus(db, qs + ".exe", qs);
                PushEntry(out, "Explorer Search", "WordWheelQuery", qs, "Query #" + util::WideToUtf8(vn), kw, qs, sus);
            }
        }
        RegCloseKey(hWwq);
    }

    HKEY hRunMru = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
                      0, KEY_READ, &hRunMru) == ERROR_SUCCESS) {
        std::string kw = KeyWriteIso(hRunMru);
        wchar_t vn[64], val[512];
        for (DWORD i = 0; i < 64; ++i) {
            DWORD vnLen = 64, dLen = sizeof(val), vt = 0;
            if (RegEnumValueW(hRunMru, i, vn, &vnLen, nullptr, &vt, reinterpret_cast<LPBYTE>(val), &dLen) != ERROR_SUCCESS) break;
            if (vt != REG_SZ || wcscmp(vn, L"MRUList") == 0) continue;
            std::string cmd = util::WideToUtf8(val);
            if (cmd.size() >= 2 && cmd.substr(cmd.size() - 2) == "\\1") cmd.resize(cmd.size() - 2);
            bool sus = CheckSus(db, BaseNameOf(cmd), cmd);
            PushEntry(out, "Run Command", "RunMRU", cmd, "Win+R slot " + util::WideToUtf8(vn), kw, cmd, sus);
        }
        RegCloseKey(hRunMru);
    }

    // 5. Windows Defender Exclusions
    for (const wchar_t* sub : {
            L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths",
            L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes",
            L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions"}) {
        HKEY h = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) continue;
        wchar_t vn[512];
        for (DWORD i = 0; i < 200; ++i) {
            DWORD vnLen = 512, vt = 0;
            if (RegEnumValueW(h, i, vn, &vnLen, nullptr, &vt, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::string ex = util::WideToUtf8(std::wstring_view(vn, vnLen));
            PushEntry(out, "Defender Exclusion", "Windows Defender", ex, util::WideToUtf8(sub), "",
                      "Excluded from Windows Defender", true);
        }
        RegCloseKey(h);
    }

    // 6. AppCompatFlags Layers (RUNASADMIN)
    HKEY hLay = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers",
                      0, KEY_READ, &hLay) == ERROR_SUCCESS) {
        wchar_t vn[512], val[256];
        for (DWORD i = 0; i < 200; ++i) {
            DWORD vnLen = 512, dLen = sizeof(val), vt = 0;
            if (RegEnumValueW(hLay, i, vn, &vnLen, nullptr, &vt, reinterpret_cast<LPBYTE>(val), &dLen) != ERROR_SUCCESS) break;
            std::string p = util::WideToUtf8(std::wstring_view(vn, vnLen));
            std::string flags = (vt == REG_SZ) ? util::WideToUtf8(val) : "";
            std::string rule;
            bool sus = CheckSus(db, BaseNameOf(p), p, &rule);
            PushEntry(out, "AppCompatFlags", "AppCompatFlags", BaseNameOf(p), p, "", flags + (rule.empty() ? "" : " | " + rule), sus);
        }
        RegCloseKey(hLay);
    }

    // 7. CapabilityAccessManager (NonPackaged mic/cam/location timestamps)
    for (const wchar_t* cap : {L"microphone", L"webcam"}) {
        std::wstring key = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\") + cap + L"\\NonPackaged";
        HKEY h = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, key.c_str(), 0, KEY_READ, &h) != ERROR_SUCCESS) continue;
        wchar_t sub[512];
        for (DWORD i = 0; i < 150; ++i) {
            DWORD len = 512;
            if (RegEnumKeyExW(h, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::string p = util::WideToUtf8(sub);
            std::replace(p.begin(), p.end(), '#', '\\');
            std::string rule;
            bool sus = CheckSus(db, BaseNameOf(p), p, &rule);
            PushEntry(out, "Capability Access", "CapabilityAccess", BaseNameOf(p), p, "", util::WideToUtf8(cap), sus);
        }
        RegCloseKey(h);
    }
}

void CollectPipesAdsRecycleWerAndScripts(const core::DetectionDatabase& db, std::vector<LastActivityEntry>& out) {
    // 1. Named Pipes
    WIN32_FIND_DATAW fd{};
    HANDLE hPipe = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    if (hPipe != INVALID_HANDLE_VALUE) {
        size_t pcnt = 0;
        do {
            std::string name = util::WideToUtf8(fd.cFileName);
            std::string low = util::ToLowerAscii(name);
            bool sus = (low.find("cheat") != std::string::npos || low.find("inject") != std::string::npos ||
                        low.find("neverlose") != std::string::npos || low.find("nixware") != std::string::npos ||
                        low.find("midnight") != std::string::npos || low.find("kmbox") != std::string::npos ||
                        low.find("dma") != std::string::npos || low.find("aimbot") != std::string::npos);
            if (sus || pcnt < 40) {
                PushEntry(out, "Named Pipe", "IPC", name, "\\\\.\\pipe\\" + name, "", "Active named pipe", sus);
                ++pcnt;
            }
        } while (FindNextFileW(hPipe, &fd));
        FindClose(hPipe);
    }

    // 2. NTFS Alternate Data Streams (Zone.Identifier + hidden streams in Downloads & Desktop)
    std::error_code ec;
    for (const auto& dir : {fs::path(GetKnownFolder(FOLDERID_Downloads)), fs::path(GetKnownFolder(FOLDERID_Desktop))}) {
        if (dir.empty() || !fs::exists(dir, ec)) continue;
        size_t scanned = 0;
        for (const auto& ent : fs::directory_iterator(dir, ec)) {
            if (scanned >= 150) break;
            if (!ent.is_regular_file(ec)) continue;
            ++scanned;
            std::string ext = util::ToLowerAscii(util::WideToUtf8(ent.path().extension().wstring()));
            if (ext != ".exe" && ext != ".dll" && ext != ".zip" && ext != ".rar" && ext != ".7z" && ext != ".bat" && ext != ".ps1") continue;
            std::wstring zonePath = ent.path().wstring() + L":Zone.Identifier";
            std::ifstream zin(zonePath);
            if (zin) {
                std::string line, hostUrl, refUrl;
                while (std::getline(zin, line)) {
                    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
                    if (line.rfind("HostUrl=", 0) == 0) hostUrl = line.substr(8);
                    else if (line.rfind("ReferrerUrl=", 0) == 0) refUrl = line.substr(12);
                }
                if (!hostUrl.empty() || !refUrl.empty()) {
                    std::string fn = util::WideToUtf8(ent.path().filename().wstring());
                    std::string rule;
                    bool sus = CheckSus(db, fn, util::WideToUtf8(ent.path().wstring()), &rule) ||
                               db.MatchDomainOrUrl(hostUrl).suspicious || db.MatchDomainOrUrl(refUrl).suspicious;
                    std::string det = (!hostUrl.empty() ? ("URL: " + hostUrl) : "") +
                                      (!refUrl.empty() ? (" | Ref: " + refUrl) : "");
                    PushEntry(out, "Downloaded Executable", "Zone.Identifier", fn,
                              util::WideToUtf8(ent.path().wstring()), PathWriteIso(ent.path()), det, sus);
                }
            }
        }
    }

    // 3. Recycle Bin ($I* metadata files)
    wchar_t sysDrive[4] = {GetWinDirW()[0], L':', L'\\', L'\0'};
    fs::path rbRoot = fs::path(sysDrive) / L"$Recycle.Bin";
    if (fs::exists(rbRoot, ec)) {
        size_t rcnt = 0;
        for (const auto& sidDir : fs::directory_iterator(rbRoot, fs::directory_options::skip_permission_denied, ec)) {
            if (!sidDir.is_directory(ec)) continue;
            for (const auto& ent : fs::directory_iterator(sidDir.path(), fs::directory_options::skip_permission_denied, ec)) {
                if (rcnt >= 200) break;
                std::wstring fn = ent.path().filename().wstring();
                if (fn.rfind(L"$I", 0) != 0) continue;
                std::ifstream in(ent.path(), std::ios::binary);
                if (!in) continue;
                std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
                if (buf.size() < 28) continue;
                uint64_t ver = *reinterpret_cast<const uint64_t*>(buf.data());
                uint64_t fsz = *reinterpret_cast<const uint64_t*>(buf.data() + 8);
                uint64_t delFt = *reinterpret_cast<const uint64_t*>(buf.data() + 16);
                std::wstring origPath;
                if (ver == 2 && buf.size() >= 28) {
                    uint32_t chars = *reinterpret_cast<const uint32_t*>(buf.data() + 24);
                    if (chars > 0 && 28 + chars * 2 <= buf.size()) {
                        origPath.assign(reinterpret_cast<const wchar_t*>(buf.data() + 28), chars);
                    }
                } else if (ver == 1 && buf.size() > 24) {
                    origPath.assign(reinterpret_cast<const wchar_t*>(buf.data() + 24), (buf.size() - 24) / 2);
                }
                while (!origPath.empty() && origPath.back() == L'\0') origPath.pop_back();
                if (origPath.empty()) continue;
                ++rcnt;
                std::string op = util::WideToUtf8(origPath);
                std::string rule;
                bool sus = CheckSus(db, BaseNameOf(op), op, &rule);
                std::string szStr = (fsz >= 1048576ULL)
                    ? ("Size: " + std::to_string(fsz / 1048576ULL) + " MB")
                    : ("Size: " + std::to_string((fsz + 1023ULL) / 1024ULL) + " KB");
                PushEntry(out, "Deleted File", "Recycle Bin", BaseNameOf(op), op, FileTime64Iso(delFt),
                          rule.empty() ? szStr : (szStr + " | " + rule), sus);
            }
        }
    }

    // 4. WER Crash Reports (ReportArchive + ReportQueue) & Minidumps
    fs::path progData(GetKnownFolder(FOLDERID_ProgramData));
    for (const wchar_t* sub : {L"Microsoft\\Windows\\WER\\ReportArchive", L"Microsoft\\Windows\\WER\\ReportQueue"}) {
        fs::path wdir = progData / sub;
        if (!fs::exists(wdir, ec)) continue;
        size_t wcnt = 0;
        for (const auto& ent : fs::directory_iterator(wdir, ec)) {
            if (wcnt >= 100) break;
            if (!ent.is_directory(ec)) continue;
            fs::path werFile = ent.path() / L"Report.wer";
            if (!fs::exists(werFile, ec)) continue;
            std::ifstream in(werFile, std::ios::binary);
            std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            std::string text;
            if (raw.size() >= 4 && static_cast<unsigned char>(raw[0]) == 0xFF && static_cast<unsigned char>(raw[1]) == 0xFE) {
                std::wstring ws(reinterpret_cast<const wchar_t*>(raw.data() + 2), (raw.size() - 2) / 2);
                text = util::WideToUtf8(ws);
            } else {
                text = raw;
            }
            std::string appName, appPath, evtType;
            std::istringstream iss(text);
            std::string line;
            while (std::getline(iss, line)) {
                while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
                if (line.rfind("AppName=", 0) == 0) appName = line.substr(8);
                else if (line.rfind("AppPath=", 0) == 0) appPath = line.substr(8);
                else if (line.rfind("EventType=", 0) == 0) evtType = line.substr(10);
            }
            if (appName.empty() && appPath.empty()) continue;
            ++wcnt;
            std::string rule;
            bool sus = CheckSus(db, appName, appPath, &rule);
            PushEntry(out, "WER Crash Report", "WERArchive", appName.empty() ? BaseNameOf(appPath) : appName,
                      appPath, PathWriteIso(werFile), evtType + (rule.empty() ? "" : " | " + rule), sus);
        }
    }
    fs::path miniDir = fs::path(GetWinDirW()) / L"Minidump";
    if (fs::exists(miniDir, ec)) {
        for (const auto& ent : fs::directory_iterator(miniDir, ec)) {
            if (util::ToLowerAscii(util::WideToUtf8(ent.path().extension().wstring())) == ".dmp") {
                PushEntry(out, "BSOD Crash", "Minidump", util::WideToUtf8(ent.path().filename().wstring()),
                          util::WideToUtf8(ent.path().wstring()), PathWriteIso(ent.path()), "Kernel crash minidump", false);
            }
        }
    }

    // 5. PowerShell PSReadLine History + Python History + PyInstaller _MEI* Temp Artifacts
    fs::path psHist = fs::path(GetKnownFolder(FOLDERID_RoamingAppData)) /
                      L"Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt";
    if (fs::exists(psHist, ec)) {
        std::ifstream in(psHist);
        std::vector<std::string> lines;
        std::string l;
        while (std::getline(in, l)) {
            if (!l.empty()) lines.push_back(l);
        }
        size_t start = lines.size() > 80 ? lines.size() - 80 : 0;
        std::string ts = PathWriteIso(psHist);
        for (size_t i = start; i < lines.size(); ++i) {
            std::string low = util::ToLowerAscii(lines[i]);
            bool sus = (low.find("iex") != std::string::npos || low.find("downloadstring") != std::string::npos ||
                        low.find("wevtutil") != std::string::npos || low.find("fsutil") != std::string::npos ||
                        low.find("add-mppreference") != std::string::npos || low.find("cheat") != std::string::npos);
            PushEntry(out, "PS History", "PS History", lines[i].substr(0, 80),
                      util::WideToUtf8(psHist.wstring()), ts, lines[i], sus);
        }
    }

    wchar_t tmpBuf[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tmpBuf)) {
        for (const auto& ent : fs::directory_iterator(fs::path(tmpBuf), ec)) {
            if (!ent.is_directory(ec)) continue;
            std::string dn = util::WideToUtf8(ent.path().filename().wstring());
            if (dn.rfind("_MEI", 0) == 0) {
                PushEntry(out, "PyInstaller Artifact", "PyInstaller", dn,
                          util::WideToUtf8(ent.path().wstring()), PathWriteIso(ent.path()),
                          "PyInstaller temporary extraction directory", false);
            }
        }
    }
}

} // namespace

void CollectExtendedForensicArtifacts(const core::DetectionDatabase& db,
                                      const RecentActionsCallbacks& cb,
                                      std::vector<LastActivityEntry>& out) {
    if (cb.onLastActivityProgress) cb.onLastActivityProgress("Checking for anti-forensics...", 32, 100);
    CollectTamperInspector(out);

    if (cb.onLastActivityProgress) cb.onLastActivityProgress("Reading Event Logs...", 34, 100);
    CollectEventLogs(db, out);

    if (cb.onLastActivityProgress) cb.onLastActivityProgress("Scanning persistence & injection points...", 36, 100);
    CollectPersistenceAndSecurity(db, out);
    CollectRenamedExecutables(db, out);
    CollectScheduledTasksXml(db, out);

    if (cb.onLastActivityProgress) cb.onLastActivityProgress("Reading PCA, FeatureUsage, WER, ADS, Recycle Bin...", 38, 100);
    CollectPcaAndRegistryTelemetry(db, out);
    CollectPipesAdsRecycleWerAndScripts(db, out);
}

} // namespace cscc::scanners
