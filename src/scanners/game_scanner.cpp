// src/scanners/game_scanner.cpp
#include "scanners/game_scanner.h"
#include "scanners/steam_scanner.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <shlobj.h>
#include <tlhelp32.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <random>
#include <regex>
#include <unordered_set>

namespace cscc::scanners {

namespace {

std::string QueryProcessPath(DWORD pid) {
    util::UniqueHandle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!h.valid()) return {};
    wchar_t buf[MAX_PATH * 2]{};
    DWORD sz = static_cast<DWORD>(std::size(buf));
    if (QueryFullProcessImageNameW(h.get(), 0, buf, &sz)) {
        return util::WideToUtf8(std::wstring_view(buf, sz));
    }
    return {};
}

bool IsProcessWow64(DWORD pid) {
    util::UniqueHandle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!h.valid()) return false;
    BOOL wow64 = FALSE;
    if (IsWow64Process(h.get(), &wow64)) {
        return wow64 != FALSE;
    }
    return false;
}

std::string VirtualKeyToLabel(UINT vk) {
    if (vk >= 'A' && vk <= 'Z') return std::string(1, static_cast<char>(vk));
    if (vk >= '0' && vk <= '9') return std::string(1, static_cast<char>(vk));
    if (vk >= VK_F1 && vk <= VK_F12) return "F" + std::to_string(vk - VK_F1 + 1);
    if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9) return "Num" + std::to_string(vk - VK_NUMPAD0);
    switch (vk) {
        case VK_ESCAPE: return "ESC";
        case VK_TAB: return "TAB";
        case VK_CAPITAL: return "CAPS";
        case VK_SPACE: return "SPACE";
        case VK_RETURN: return "ENTER";
        case VK_BACK: return "BACKSPACE";
        case VK_INSERT: return "INSERT";
        case VK_DELETE: return "DELETE";
        case VK_HOME: return "HOME";
        case VK_END: return "END";
        case VK_PRIOR: return "PGUP";
        case VK_NEXT: return "PGDN";
        case VK_LEFT: return "LEFT";
        case VK_UP: return "UP";
        case VK_RIGHT: return "RIGHT";
        case VK_DOWN: return "DOWN";
        case VK_LSHIFT: return "LSHIFT";
        case VK_RSHIFT: return "RSHIFT";
        case VK_LCONTROL: return "LCTRL";
        case VK_RCONTROL: return "RCTRL";
        case VK_LMENU: return "LALT";
        case VK_RMENU: return "RALT";
        case VK_MULTIPLY: return "Num*";
        case VK_ADD: return "Num+";
        case VK_SUBTRACT: return "Num-";
        case VK_DECIMAL: return "Num.";
        case VK_DIVIDE: return "Num/";
        case VK_NUMLOCK: return "NUMLOCK";
        case VK_OEM_1: return ";";
        case VK_OEM_PLUS: return "=";
        case VK_OEM_COMMA: return ",";
        case VK_OEM_MINUS: return "-";
        case VK_OEM_PERIOD: return ".";
        case VK_OEM_2: return "/";
        case VK_OEM_3: return "~";
        case VK_OEM_4: return "[";
        case VK_OEM_5: return "\\";
        case VK_OEM_6: return "]";
        case VK_OEM_7: return "'";
        case VK_SCROLL: return "SCROLL";
        case VK_SNAPSHOT: return "PRTSC";
        case VK_PAUSE: return "PAUSE";
        case VK_LWIN: return "LWIN";
        case VK_RWIN: return "RWIN";
        default: {
            char buf[16];
            std::snprintf(buf, sizeof(buf), "VK_%02X", vk);
            return buf;
        }
    }
}

// Small topmost HUD overlay painted bottom-right while automated key check runs (mirrors sub_140106A40)
class KeyCheckHud {
public:
    KeyCheckHud() {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = L"CsccKeyCheckHudClass";
        RegisterClassExW(&wc);

        int x = GetSystemMetrics(SM_CXSCREEN) - 324;
        int y = GetSystemMetrics(SM_CYSCREEN) - 136;
        hwnd_ = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            L"CsccKeyCheckHudClass", L"", WS_POPUP | WS_VISIBLE,
            x, y, 300, 88, nullptr, nullptr, wc.hInstance, nullptr);
        if (hwnd_) {
            SetLayeredWindowAttributes(hwnd_, 0, 230, LWA_ALPHA);
        }
        fontSmall_ = CreateFontW(12, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        fontKey_ = CreateFontW(18, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        bgBrush_ = CreateSolidBrush(RGB(12, 16, 24));
        barBgBrush_ = CreateSolidBrush(RGB(22, 30, 44));
        accentBrush_ = CreateSolidBrush(RGB(83, 109, 254));
        borderPen_ = CreatePen(PS_SOLID, 1, RGB(28, 40, 58));
    }

    ~KeyCheckHud() {
        if (hwnd_ && IsWindow(hwnd_)) DestroyWindow(hwnd_);
        if (fontSmall_) DeleteObject(fontSmall_);
        if (fontKey_) DeleteObject(fontKey_);
        if (bgBrush_) DeleteObject(bgBrush_);
        if (barBgBrush_) DeleteObject(barBgBrush_);
        if (accentBrush_) DeleteObject(accentBrush_);
        if (borderPen_) DeleteObject(borderPen_);
    }

    HWND Hwnd() const { return hwnd_; }

    void Update(const std::string& keyLabel, int current, int total) {
        if (!hwnd_) return;
        HDC hdc = GetDC(hwnd_);
        if (!hdc) return;
        RECT rc{0, 0, 300, 88};
        FillRect(hdc, &rc, bgBrush_);
        HGDIOBJ oldPen = SelectObject(hdc, borderPen_);
        HGDIOBJ oldBr = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        Rectangle(hdc, 0, 0, 300, 88);
        SelectObject(hdc, oldBr);
        SelectObject(hdc, oldPen);

        SetBkMode(hdc, TRANSPARENT);
        HGDIOBJ oldFont = SelectObject(hdc, fontSmall_);
        SetTextColor(hdc, RGB(148, 163, 184));
        std::wstring title = L"CS Cheat Check  •  " + std::to_wstring(current) + L"/" + std::to_wstring(total);
        RECT tr{14, 10, 286, 28};
        DrawTextW(hdc, title.c_str(), -1, &tr, DT_LEFT | DT_SINGLELINE | DT_VCENTER);

        SelectObject(hdc, fontKey_);
        SetTextColor(hdc, RGB(241, 245, 249));
        std::wstring kl = util::Utf8ToWide(keyLabel);
        RECT kr{14, 30, 286, 56};
        DrawTextW(hdc, kl.c_str(), -1, &kr, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        SelectObject(hdc, oldFont);

        RECT barBg{14, 66, 286, 74};
        FillRect(hdc, &barBg, barBgBrush_);
        int pct = total > 0 ? (std::min)(100, (current * 100) / total) : 0;
        int fillW = (272 * pct) / 100;
        if (fillW > 0) {
            RECT barFill{14, 66, 14 + fillW, 74};
            FillRect(hdc, &barFill, accentBrush_);
        }
        ReleaseDC(hwnd_, hdc);
    }

private:
    HWND hwnd_ = nullptr;
    HFONT fontSmall_ = nullptr;
    HFONT fontKey_ = nullptr;
    HBRUSH bgBrush_ = nullptr;
    HBRUSH barBgBrush_ = nullptr;
    HBRUSH accentBrush_ = nullptr;
    HPEN borderPen_ = nullptr;
};

void DrawRectBorderBgra(unsigned char* bits, int imgW, int imgH, int rx, int ry, int rw, int rh,
                        unsigned char r, unsigned char g, unsigned char b, int thickness) {
    auto putPx = [&](int x, int y) {
        if (x < 0 || y < 0 || x >= imgW || y >= imgH) return;
        unsigned char* p = bits + (static_cast<size_t>(y) * imgW + x) * 4;
        p[0] = b; p[1] = g; p[2] = r; p[3] = 255;
    };
    for (int t = 0; t < thickness; ++t) {
        for (int x = rx + t; x < rx + rw - t; ++x) {
            putPx(x, ry + t);
            putPx(x, ry + rh - 1 - t);
        }
        for (int y = ry + t; y < ry + rh - t; ++y) {
            putPx(rx + t, y);
            putPx(rx + rw - 1 - t, y);
        }
    }
}

void PaintOverlayMarkersOnMonitor(unsigned char* bits, int imgW, int imgH, int monLeft, int monTop,
                                  const std::vector<OverlayWindowItem>& overlays) {
    if (!bits || overlays.empty()) return;
    for (const auto& ov : overlays) {
        int rx = ov.left - monLeft;
        int ry = ov.top - monTop;
        int rw = ov.width;
        int rh = ov.height;
        if (rw <= 0 || rh <= 0) continue;
        if (rx + rw <= 0 || ry + rh <= 0 || rx >= imgW || ry >= imgH) continue;

        int x0 = (std::max)(0, rx);
        int y0 = (std::max)(0, ry);
        int x1 = (std::min)(imgW, rx + rw);
        int y1 = (std::min)(imgH, ry + rh);

        // 1. Semi-transparent red tint (mirrors original sub_140348300 blend factors)
        for (int y = y0; y < y1; ++y) {
            unsigned char* row = bits + (static_cast<size_t>(y) * imgW + x0) * 4;
            for (int x = x0; x < x1; ++x) {
                row[0] = static_cast<unsigned char>((155u * row[0] + 2000u) / 255u);
                row[1] = static_cast<unsigned char>((155u * row[1] + 2000u) / 255u);
                row[2] = static_cast<unsigned char>((155u * row[2] + 20000u) / 255u);
                row[3] = 255;
                row += 4;
            }
        }

        // 2. Diagonal white hatch stripes every 16 pixels
        for (int y = y0; y < y1; ++y) {
            for (int x = x0; x < x1; ++x) {
                if (((x - rx) + (y - ry)) % 16 == 0) {
                    unsigned char* p = bits + (static_cast<size_t>(y) * imgW + x) * 4;
                    p[0] = static_cast<unsigned char>((215u * p[0] + 10200u) / 255u);
                    p[1] = static_cast<unsigned char>((215u * p[1] + 10200u) / 255u);
                    p[2] = static_cast<unsigned char>((215u * p[2] + 10200u) / 255u);
                    p[3] = 255;
                }
            }
        }

        // 3. 3px red outer border + 1px yellow inner border
        DrawRectBorderBgra(bits, imgW, imgH, rx, ry, rw, rh, 239, 68, 68, 3);
        if (rw > 10 && rh > 10) {
            DrawRectBorderBgra(bits, imgW, imgH, rx + 4, ry + 4, rw - 8, rh - 8, 250, 204, 21, 1);
        }
    }
}

bool IsSafeSystemOverlayProcess(const std::string& lowPath, const std::string& lowProc) {
    if (lowPath.find("\\windows\\system32\\") != std::string::npos ||
        lowPath.find("\\windows\\syswow64\\") != std::string::npos ||
        lowPath.find("\\windows\\systemapps\\") != std::string::npos ||
        lowPath.find("\\windows\\immersivecontrolpanel\\") != std::string::npos) {
        return true;
    }
    static const char* kSafe[] = {
        "explorer.exe", "dwm.exe", "searchhost.exe", "shellexperiencehost.exe",
        "startmenuexperiencehost.exe", "textinputhost.exe", "applicationframehost.exe",
        "lockapp.exe", "widgets.exe", "taskmgr.exe", "ctfmon.exe", "sihost.exe",
        "runtimebroker.exe", "gamebar.exe", "nvidia overlay.exe", "nvsphelper64.exe"
    };
    for (const char* s : kSafe) {
        if (lowProc == s) return true;
    }
    return false;
}

bool IsTargetCrashAppOrModule(const std::string& appName, const std::string& faultMod) {
    std::string a = util::ToLowerAscii(appName);
    std::string m = util::ToLowerAscii(faultMod);
    return a.find("cs2") != std::string::npos ||
           a.find("csgo") != std::string::npos ||
           a.find("steam") != std::string::npos ||
           a.find("faceit") != std::string::npos ||
           m.find("client.dll") != std::string::npos ||
           m.find("engine2.dll") != std::string::npos ||
           m.find("engine.dll") != std::string::npos ||
           m.find("tier0.dll") != std::string::npos ||
           m.find("panorama.dll") != std::string::npos ||
           m.find("rendersystemdx11.dll") != std::string::npos ||
           m.find("shaderapidx9.dll") != std::string::npos;
}

bool IsSuspiciousCrashFault(const std::string& faultMod, const std::string& excCode, const std::string& appName) {
    std::string m = util::ToLowerAscii(faultMod);
    std::string e = util::ToLowerAscii(excCode);
    std::string a = util::ToLowerAscii(appName);
    bool isGame = (a.find("cs2") != std::string::npos || a.find("csgo") != std::string::npos);
    if (e.find("80000003") != std::string::npos) return true; // Breakpoint / debugger / anti-debug
    if (!isGame) return false;
    if (m.empty() || m == "unknown" || m.find("unknown") != std::string::npos) return true; // Unbacked shellcode/manual-map crash!
    if (m.find("cheat") != std::string::npos || m.find("hook") != std::string::npos ||
        m.find("inject") != std::string::npos || m.find("overlay") != std::string::npos ||
        m.find("neverlose") != std::string::npos || m.find("nixware") != std::string::npos ||
        m.find("midnight") != std::string::npos || m.find("memesense") != std::string::npos ||
        m.find("osiris") != std::string::npos || m.find("aimware") != std::string::npos ||
        m.find("fatality") != std::string::npos || m.find("interium") != std::string::npos) {
        return true;
    }
    if (e.find("c0000374") != std::string::npos || e.find("c0000409") != std::string::npos) return true; // Heap corruption / stack cookie
    return false;
}

void ParseWerArchiveDir(const std::filesystem::path& archiveDir, std::vector<GameCrashItem>& out,
                        std::unordered_set<std::string>& seenKeys) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(archiveDir, ec)) return;

    for (const auto& dirEnt : fs::directory_iterator(archiveDir, ec)) {
        if (!dirEnt.is_directory()) continue;
        std::string folderName = util::WideToUtf8(dirEnt.path().filename().wstring());
        std::string lowFolder = util::ToLowerAscii(folderName);
        if (lowFolder.find("cs2") == std::string::npos &&
            lowFolder.find("csgo") == std::string::npos &&
            lowFolder.find("steam") == std::string::npos) {
            continue;
        }
        fs::path werPath = dirEnt.path() / L"Report.wer";
        if (!fs::is_regular_file(werPath, ec)) continue;

        std::ifstream f(werPath, std::ios::binary);
        if (!f) continue;
        std::string raw((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (raw.empty()) continue;

        // Report.wer is typically UTF-16LE with BOM (FF FE) or UTF-8
        std::string text;
        if (raw.size() >= 2 && static_cast<unsigned char>(raw[0]) == 0xFF && static_cast<unsigned char>(raw[1]) == 0xFE) {
            std::wstring ws(reinterpret_cast<const wchar_t*>(raw.data() + 2), (raw.size() - 2) / 2);
            text = util::WideToUtf8(ws);
        } else {
            text = raw;
        }

        auto getVal = [&](const std::string& key) -> std::string {
            size_t pos = 0;
            std::string needle = key + "=";
            while ((pos = text.find(needle, pos)) != std::string::npos) {
                if (pos == 0 || text[pos - 1] == '\n' || text[pos - 1] == '\r') {
                    size_t vStart = pos + needle.size();
                    size_t vEnd = text.find_first_of("\r\n", vStart);
                    return (vEnd == std::string::npos) ? text.substr(vStart) : text.substr(vStart, vEnd - vStart);
                }
                pos += needle.size();
            }
            return {};
        };

        GameCrashItem ci;
        ci.appName = getVal("AppName");
        if (ci.appName.empty()) ci.appName = getVal("Sig[0].Value");
        ci.appVersion = getVal("Sig[1].Value");
        ci.faultModule = getVal("Sig[3].Value");
        ci.exceptionCode = getVal("Sig[6].Value");
        ci.faultOffset = getVal("Sig[7].Value");
        ci.appPath = getVal("AppPath");
        ci.eventType = getVal("EventType");
        if (ci.eventType.empty()) ci.eventType = "APPCRASH (WER)";
        if (ci.appName.empty()) continue;

        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (GetFileAttributesExW(werPath.c_str(), GetFileExInfoStandard, &fad)) {
            ci.timestamp = util::FileTimeToIsoString(fad.ftLastWriteTime);
        }
        std::string dedup = util::ToLowerAscii(ci.appName + "|" + ci.faultModule + "|" + ci.timestamp.substr(0, 16));
        if (!seenKeys.insert(dedup).second) continue;

        ci.suspicious = IsSuspiciousCrashFault(ci.faultModule, ci.exceptionCode, ci.appName);
        ci.description = (ci.faultModule.empty() ? "unknown" : ci.faultModule) +
                         " | Exception: " + (ci.exceptionCode.empty() ? "?" : ci.exceptionCode) +
                         " (WER Report)";
        out.push_back(std::move(ci));
    }
}

std::string StripHexPrefix(std::string s) {
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) return s.substr(2);
    return s;
}

} // namespace

std::vector<RunningGameInfo> FindAllRunningGames() {
    std::vector<RunningGameInfo> games;
    util::UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.valid()) return games;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap.get(), &pe)) {
        do {
            std::string low = util::ToLowerAscii(util::WideToUtf8(pe.szExeFile));
            if (low == "cs2.exe" || low == "csgo.exe") {
                RunningGameInfo g;
                g.pid = pe.th32ProcessID;
                g.exeName = pe.szExeFile;
                g.exePath = util::Utf8ToWide(QueryProcessPath(pe.th32ProcessID));
                g.isCsGo = (low == "csgo.exe");
                g.isWow64 = IsProcessWow64(pe.th32ProcessID);
                games.push_back(std::move(g));
            }
        } while (Process32NextW(snap.get(), &pe));
    }
    // Prefer CS2 first if both happen to be running
    std::stable_sort(games.begin(), games.end(), [](const RunningGameInfo& a, const RunningGameInfo& b) {
        return a.isCsGo < b.isCsGo;
    });
    return games;
}

DWORD FindGameProcessId(std::wstring* outName, std::wstring* outPath) {
    auto games = FindAllRunningGames();
    if (games.empty()) return 0;
    if (outName) *outName = games.front().exeName;
    if (outPath) *outPath = games.front().exePath;
    return games.front().pid;
}

HWND FindGameWindow(DWORD pid) {
    if (pid == 0) return nullptr;
    struct Ctx {
        DWORD pid;
        HWND best = nullptr;
        int64_t bestArea = 0;
    } ctx{pid, nullptr, 0};

    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<Ctx*>(lp);
        DWORD wpid = 0;
        GetWindowThreadProcessId(hwnd, &wpid);
        if (wpid != c->pid || !IsWindowVisible(hwnd)) return TRUE;
        RECT rc{};
        if (!GetWindowRect(hwnd, &rc)) return TRUE;
        int64_t w = rc.right - rc.left;
        int64_t h = rc.bottom - rc.top;
        if (w > 200 && h > 200 && (w * h) > c->bestArea) {
            c->bestArea = w * h;
            c->best = hwnd;
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));

    return ctx.best;
}

bool ActivateGameWindow(HWND hwnd) {
    if (!hwnd || !IsWindow(hwnd)) return false;
    if (IsIconic(hwnd)) ShowWindow(hwnd, SW_RESTORE);
    else ShowWindow(hwnd, SW_SHOW);

    SetForegroundWindow(hwnd);
    BringWindowToTop(hwnd);

    HWND fg = GetForegroundWindow();
    if (fg != hwnd) {
        DWORD fgTid = GetWindowThreadProcessId(fg, nullptr);
        DWORD curTid = GetCurrentThreadId();
        DWORD gameTid = GetWindowThreadProcessId(hwnd, nullptr);
        if (fgTid != curTid) AttachThreadInput(curTid, fgTid, TRUE);
        if (gameTid != curTid && gameTid != fgTid) AttachThreadInput(curTid, gameTid, TRUE);
        SetForegroundWindow(hwnd);
        BringWindowToTop(hwnd);
        SetFocus(hwnd);
        if (gameTid != curTid && gameTid != fgTid) AttachThreadInput(curTid, gameTid, FALSE);
        if (fgTid != curTid) AttachThreadInput(curTid, fgTid, FALSE);
    }
    return true;
}

std::vector<GameCheckItem> RunGameProcessCheck(const core::DetectionDatabase& db) {
    std::vector<GameCheckItem> results;

    // 1. Report all running CS2 / CS:GO game processes
    auto games = FindAllRunningGames();
    for (const auto& g : games) {
        std::string label = g.isCsGo ? "CS:GO (x86/WOW64)" : "CS2 (x64)";
        results.push_back({
            util::WideToUtf8(g.exeName), "clean",
            label + " running (PID " + std::to_string(g.pid) + ")",
            util::WideToUtf8(g.exePath)
        });
    }

    // 2. Scan all running processes against DetectionDatabase
    util::UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (snap.valid()) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap.get(), &pe)) {
            do {
                std::string name = util::WideToUtf8(pe.szExeFile);
                std::string path = QueryProcessPath(pe.th32ProcessID);
                auto m = db.MatchProcessOrModule(name, path);
                if (m.suspicious) {
                    results.push_back({name, "dangerous", "Detected process: " + m.rule, path});
                }
            } while (Process32NextW(snap.get(), &pe));
        }
    }

    // 3. Check Steam CS2/CS:GO launch options for risky flags (-insecure, -allow_third_party_software, -untrusted)
    auto steamAccs = ScanSteamAccounts();
    for (const auto& acc : steamAccs) {
        if (acc.csLaunchOptions.empty()) continue;
        std::string lowOpts = util::ToLowerAscii(acc.csLaunchOptions);
        if (lowOpts.find("-insecure") != std::string::npos ||
            lowOpts.find("-allow_third_party_software") != std::string::npos ||
            lowOpts.find("-untrusted") != std::string::npos) {
            results.push_back({
                "LaunchOptions (" + acc.name + ")",
                "suspicious",
                "Suspicious CS2/CS:GO launch options: " + acc.csLaunchOptions,
                "Steam App 730"
            });
        }
    }

    // 4. Inspect CS2 (game/bin/win64) & CS:GO (root + bin) folders for unsigned third-party DLL/ASI files
    std::string steamPath = FindSteamInstallPath();
    std::string csRoot = FindCs2GamePath(steamPath);
    if (!csRoot.empty()) {
        namespace fs = std::filesystem;
        std::vector<fs::path> checkDirs = {
            fs::path(util::Utf8ToWide(csRoot)) / L"game" / L"bin" / L"win64",
            fs::path(util::Utf8ToWide(csRoot)),
            fs::path(util::Utf8ToWide(csRoot)) / L"bin"
        };
        std::error_code ec;
        for (const auto& dir : checkDirs) {
            if (!fs::exists(dir, ec)) continue;
            for (const auto& ent : fs::directory_iterator(dir, ec)) {
                if (!ent.is_regular_file()) continue;
                std::string fn = util::WideToUtf8(ent.path().filename().wstring());
                std::string low = util::ToLowerAscii(fn);
                if (low.size() < 4) continue;
                bool isAsi = (low.rfind(".asi") == low.size() - 4);
                bool isDll = (low.rfind(".dll") == low.size() - 4);
                if (!isAsi && !isDll) continue;
                std::string fullPath = util::WideToUtf8(ent.path().wstring());
                auto m = db.MatchProcessOrModule(fn, fullPath);
                if (m.suspicious) {
                    results.push_back({fn, "dangerous", "Suspicious module in game folder: " + m.rule, fullPath});
                } else if (isAsi) {
                    results.push_back({fn, "suspicious", "ASI plugin in CS2/CS:GO directory", fullPath});
                }
            }
        }
    }

    return results;
}

std::vector<OverlayWindowItem> EnumerateOverlayWindows(HWND excludeHwnd) {
    std::vector<OverlayWindowItem> overlays;
    DWORD selfPid = GetCurrentProcessId();

    using FnGetWindowDisplayAffinity = BOOL(WINAPI*)(HWND, DWORD*);
    auto pGetAffinity = reinterpret_cast<FnGetWindowDisplayAffinity>(
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetWindowDisplayAffinity"));

    struct Ctx {
        std::vector<OverlayWindowItem>* out;
        DWORD selfPid;
        HWND excludeHwnd;
        FnGetWindowDisplayAffinity getAffinity;
    } ctx{&overlays, selfPid, excludeHwnd, pGetAffinity};

    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<Ctx*>(lp);
        if (hwnd == c->excludeHwnd) return TRUE;
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        if (pid == 0 || pid == c->selfPid) return TRUE;

        // Exact mirror of original sub_1400A3700: detect windows actively hidden from screen capture
        // via SetWindowDisplayAffinity (WDA_EXCLUDEFROMCAPTURE = 0x11 or WDA_MONITOR = 0x01).
        DWORD affinity = 0;
        if (!c->getAffinity || !c->getAffinity(hwnd, &affinity)) return TRUE;
        if (affinity != WDA_EXCLUDEFROMCAPTURE && affinity != WDA_MONITOR) return TRUE;

        RECT rc{};
        if (!GetWindowRect(hwnd, &rc)) return TRUE;
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;
        if (w <= 0 || h <= 0) return TRUE;

        std::string exePath = QueryProcessPath(pid);
        std::string procName;
        if (!exePath.empty()) {
            auto slash = exePath.rfind('\\');
            procName = (slash != std::string::npos) ? exePath.substr(slash + 1) : exePath;
        }
        std::string lowPath = util::ToLowerAscii(exePath);
        std::string lowProc = util::ToLowerAscii(procName);

        // Exclude Windows system components (mirrors sub_1400A3700 \windows\system filter)
        if (IsSafeSystemOverlayProcess(lowPath, lowProc)) return TRUE;
        if (lowProc == "cs2.exe" || lowProc == "csgo.exe") return TRUE;

        wchar_t titleBuf[256]{};
        GetWindowTextW(hwnd, titleBuf, static_cast<DWORD>(std::size(titleBuf)));
        std::string title = util::WideToUtf8(titleBuf);
        if (title.empty()) title = procName.empty() ? "Hidden Overlay" : procName;

        std::string flag = (affinity == WDA_EXCLUDEFROMCAPTURE) ? "WDA_EXCLUDEFROMCAPTURE" : "WDA_MONITOR";

        c->out->push_back({title, procName, exePath, flag, w, h, rc.left, rc.top});
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));

    return overlays;
}

std::vector<MonitorScreenshot> CaptureAllMonitorScreenshots(
    const std::string& gpuName,
    const std::vector<OverlayWindowItem>& overlays) {
    struct MonRect { RECT rc; };
    std::vector<MonRect> rects;
    EnumDisplayMonitors(nullptr, nullptr, [](HMONITOR, HDC, LPRECT lprc, LPARAM lp) -> BOOL {
        auto* vec = reinterpret_cast<std::vector<MonRect>*>(lp);
        vec->push_back({*lprc});
        return TRUE;
    }, reinterpret_cast<LPARAM>(&rects));

    std::vector<MonitorScreenshot> shots;
    HDC hScreen = GetDC(nullptr);
    if (!hScreen) return shots;

    wchar_t tmpDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmpDir);

    for (size_t i = 0; i < rects.size(); ++i) {
        const RECT& r = rects[i].rc;
        int w = r.right - r.left;
        int h = r.bottom - r.top;
        if (w <= 0 || h <= 0 || static_cast<uint64_t>(w) * static_cast<uint64_t>(h) > 0x2000000ULL) continue;

        HDC hMem = CreateCompatibleDC(hScreen);
        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = w;
        bmi.bmiHeader.biHeight = -h; // top-down 32bpp BGRA
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        void* ppvBits = nullptr;
        HBITMAP hBmp = CreateDIBSection(hScreen, &bmi, DIB_RGB_COLORS, &ppvBits, nullptr, 0);
        if (!hBmp || !ppvBits) {
            if (hBmp) DeleteObject(hBmp);
            DeleteDC(hMem);
            continue;
        }

        HGDIOBJ old = SelectObject(hMem, hBmp);
        BitBlt(hMem, 0, 0, w, h, hScreen, r.left, r.top, SRCCOPY | CAPTUREBLT);
        SelectObject(hMem, old);

        // Paint red overlay markers directly over hidden/streamproof overlay bounds (mirrors sub_140348300)
        PaintOverlayMarkersOnMonitor(static_cast<unsigned char*>(ppvBits), w, h, r.left, r.top, overlays);

        auto png = util::EncodeHBitmapToPng(hBmp, w, h);
        DeleteObject(hBmp);
        DeleteDC(hMem);

        if (!png.empty()) {
            MonitorScreenshot ms;
            ms.monitorIndex = static_cast<int>(i);
            ms.totalMonitors = static_cast<int>(rects.size());
            ms.width = w;
            ms.height = h;
            ms.method = "GDI BitBlt";
            ms.gpuName = gpuName;
            ms.dataUrl = "data:image/png;base64," + util::Base64Encode(png.data(), png.size());

            std::wstring outFile = std::wstring(tmpDir) + L"cscc_shot_" + std::to_wstring(i) + L".png";
            std::ofstream ofs(outFile, std::ios::binary);
            if (ofs) ofs.write(reinterpret_cast<const char*>(png.data()), static_cast<std::streamsize>(png.size()));
            ms.savedFilePath = util::WideToUtf8(outFile);
            shots.push_back(std::move(ms));
        }
    }

    ReleaseDC(nullptr, hScreen);
    return shots;
}

bool RunGameKeyCheckSequence(const std::atomic<bool>& cancelFlag,
                             const KeyCheckCallbacks& cb) {
    DWORD gPid = FindGameProcessId();
    HWND gHwnd = FindGameWindow(gPid);
    if (!gHwnd) {
        if (cb.onWindowActivated) cb.onWindowActivated(false);
        return false;
    }

    ActivateGameWindow(gHwnd);
    if (cb.onWindowActivated) cb.onWindowActivated(true);
    Sleep(400);
    if (cb.onKeyCheckReady) cb.onKeyCheckReady();

    // Exact 102 virtual keys from original sub_140592510 (aAbcdefghijklmn_2).
    // Deterministic safe prefix: [~, F10, ESC] so console opens first, F10 is swallowed safely
    // (never triggering CS:GO/CS2 quit prompt!), and ESC closes console cleanly before the
    // remaining 99 shuffled cheat hotkeys so ESC never closes an opened cheat menu before screenshot!
    static const UINT kShuffledKeys[] = {
        0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4A,0x4B,0x4C,0x4D,
        0x4E,0x4F,0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5A,
        0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,
        0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,     0x7A,0x7B,
             0x09,0x14,0x20,0x0D,0x08,0x2D,0x2E,0x24,0x23,0x21,0x22,
        0x25,0x26,0x27,0x28,0xA0,0xA1,0xA2,0xA3,0xA4,0xA5,
        0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6A,0x6B,0x6D,0x6E,0x6F,
        0x90,0xBA,0xBB,0xBC,0xBD,0xBE,0xBF,0xDB,0xDC,0xDD,0xDE,
        0x91,0x2C,0x13,0x5B,0x5C
    };

    std::vector<UINT> keys(std::begin(kShuffledKeys), std::end(kShuffledKeys));
    std::random_device rd;
    std::mt19937 rng(rd());
    std::shuffle(keys.begin(), keys.end(), rng);
    keys.insert(keys.begin(), {VK_OEM_3, VK_F10, VK_ESCAPE});

    const int totalSteps = static_cast<int>(keys.size()) + 7; // 102 keys + 5 mouse btns + 2 scrolls
    int step = 0;

    KeyCheckHud hud;
    hud.Update("...", 0, totalSteps);

    for (UINT vk : keys) {
        if (cancelFlag.load() || !IsWindow(gHwnd)) break;
        UINT sc = MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
        PostMessageW(gHwnd, WM_KEYDOWN, vk, (static_cast<LPARAM>(sc) << 16) | 1);
        Sleep(25);
        PostMessageW(gHwnd, WM_KEYUP, vk, (static_cast<LPARAM>(sc) << 16) | static_cast<LPARAM>(0xC0000001u));
        Sleep(25);

        ++step;
        std::string label = VirtualKeyToLabel(vk);
        hud.Update(label, step, totalSteps);
        if (cb.onKeyPress) cb.onKeyPress(label, false);
    }

    // Target center of game client area for mouse events so LMB never clicks a window close/quit button
    RECT clientRc{};
    GetClientRect(gHwnd, &clientRc);
    LPARAM centerLp = MAKELPARAM((clientRc.right - clientRc.left) / 2, (clientRc.bottom - clientRc.top) / 2);

    // Mouse buttons (mirrors sub_140592510: LMB, RMB, MMB, Mouse4, Mouse5)
    struct MouseBtn { const char* name; UINT downMsg; UINT upMsg; WPARAM wp; };
    static const MouseBtn kMouseBtns[] = {
        {"LMB",    WM_LBUTTONDOWN, WM_LBUTTONUP, MK_LBUTTON},
        {"RMB",    WM_RBUTTONDOWN, WM_RBUTTONUP, MK_RBUTTON},
        {"MMB",    WM_MBUTTONDOWN, WM_MBUTTONUP, MK_MBUTTON},
        {"Mouse4", WM_XBUTTONDOWN, WM_XBUTTONUP, MAKEWPARAM(MK_XBUTTON1, XBUTTON1)},
        {"Mouse5", WM_XBUTTONDOWN, WM_XBUTTONUP, MAKEWPARAM(MK_XBUTTON2, XBUTTON2)},
    };
    for (const auto& mb : kMouseBtns) {
        if (cancelFlag.load() || !IsWindow(gHwnd)) break;
        PostMessageW(gHwnd, mb.downMsg, mb.wp, centerLp);
        Sleep(25);
        PostMessageW(gHwnd, mb.upMsg, mb.wp, centerLp);
        Sleep(25);

        ++step;
        hud.Update(mb.name, step, totalSteps);
        if (cb.onKeyPress) cb.onKeyPress(mb.name, true);
    }

    // ScrollUp and ScrollDown
    if (!cancelFlag.load() && IsWindow(gHwnd)) {
        PostMessageW(gHwnd, WM_MOUSEWHEEL, MAKEWPARAM(0, WHEEL_DELTA), centerLp);
        Sleep(50);
        hud.Update("ScrollUp", ++step, totalSteps);
        if (cb.onKeyPress) cb.onKeyPress("ScrollUp", true);

        PostMessageW(gHwnd, WM_MOUSEWHEEL, MAKEWPARAM(0, -WHEEL_DELTA), centerLp);
        Sleep(50);
        hud.Update("ScrollDown", ++step, totalSteps);
        if (cb.onKeyPress) cb.onKeyPress("ScrollDown", true);
    }

    // HUD is destroyed on scope exit before screenshots are taken!
    return true;
}

std::vector<GameCrashItem> ScanGameCrashes() {
    std::vector<GameCrashItem> crashes;
    std::unordered_set<std::string> seenKeys;

    // 1. Read Windows Application Event Log for Event ID 1000 (Application Error) filtered to CS2/CS:GO/Steam
    HANDLE hLog = OpenEventLogW(nullptr, L"Application");
    if (hLog) {
        std::vector<BYTE> buf(65536);
        DWORD read = 0, needed = 0;
        int inspected = 0;
        while (ReadEventLogW(hLog, EVENTLOG_BACKWARDS_READ | EVENTLOG_SEQUENTIAL_READ, 0,
                             buf.data(), static_cast<DWORD>(buf.size()), &read, &needed) &&
               crashes.size() < 120 && inspected < 8000) {
            DWORD offset = 0;
            while (offset < read && crashes.size() < 120) {
                auto* rec = reinterpret_cast<EVENTLOGRECORD*>(buf.data() + offset);
                ++inspected;
                DWORD eventId = rec->EventID & 0xFFFF;
                if (eventId == 1000 && rec->NumStrings >= 7) {
                    const wchar_t* s = reinterpret_cast<const wchar_t*>(reinterpret_cast<BYTE*>(rec) + rec->StringOffset);
                    std::vector<std::string> fields;
                    for (WORD k = 0; k < rec->NumStrings; ++k) {
                        fields.push_back(util::WideToUtf8(s));
                        s += wcslen(s) + 1;
                    }
                    std::string appName = fields.size() > 0 ? fields[0] : "";
                    std::string faultMod = fields.size() > 3 ? fields[3] : "";
                    if (IsTargetCrashAppOrModule(appName, faultMod)) {
                        GameCrashItem ci;
                        ci.appName = appName;
                        ci.appVersion = fields.size() > 1 ? fields[1] : "";
                        ci.faultModule = faultMod;
                        ci.exceptionCode = StripHexPrefix(fields.size() > 6 ? fields[6] : "");
                        ci.faultOffset = StripHexPrefix(fields.size() > 7 ? fields[7] : "");
                        ci.appPath = fields.size() > 10 ? fields[10] : "";
                        ci.eventType = "Application Crash";
                        ci.timestamp = util::UnixSecondsToIsoString(static_cast<int64_t>(rec->TimeGenerated));
                        std::string dedup = util::ToLowerAscii(ci.appName + "|" + ci.faultModule + "|" + ci.timestamp.substr(0, 16));
                        if (seenKeys.insert(dedup).second) {
                            ci.suspicious = IsSuspiciousCrashFault(ci.faultModule, ci.exceptionCode, ci.appName);
                            ci.description = (ci.faultModule.empty() ? "unknown" : ci.faultModule) +
                                             " | Exception: " + (ci.exceptionCode.empty() ? "?" : ci.exceptionCode);
                            crashes.push_back(std::move(ci));
                        }
                    }
                }
                offset += rec->Length;
            }
        }
        CloseEventLog(hLog);
    }

    // 2. Windows Error Reporting (WER) ReportArchive & ReportQueue (System + LocalAppData)
    // Strictly analyze WER reports for CS2/CS:GO/Steam (do NOT flag raw Valve .mdmp files as injections)
    ParseWerArchiveDir(L"C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive", crashes, seenKeys);
    ParseWerArchiveDir(L"C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportQueue", crashes, seenKeys);

    PWSTR localApp = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localApp)) && localApp) {
        std::filesystem::path localRoot(localApp);
        CoTaskMemFree(localApp);
        ParseWerArchiveDir(localRoot / L"Microsoft" / L"Windows" / L"WER" / L"ReportArchive", crashes, seenKeys);
        ParseWerArchiveDir(localRoot / L"Microsoft" / L"Windows" / L"WER" / L"ReportQueue", crashes, seenKeys);
    }

    // Sort newest first
    std::sort(crashes.begin(), crashes.end(), [](const GameCrashItem& a, const GameCrashItem& b) {
        return a.timestamp > b.timestamp;
    });
    if (crashes.size() > 150) crashes.resize(150);
    return crashes;
}

} // namespace cscc::scanners
