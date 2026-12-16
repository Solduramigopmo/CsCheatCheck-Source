// src/scanners/dev_env_scanner.cpp
#include "scanners/dev_env_scanner.h"
#include "util/json_util.h"
#include "util/win_util.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <winver.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <regex>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace fs = std::filesystem;

namespace cscc::scanners {
namespace {

std::string GetEnvUtf8(const wchar_t* name) {
    wchar_t buf[32768];
    DWORD n = GetEnvironmentVariableW(name, buf, 32768);
    if (!n || n >= 32768) return {};
    return util::WideToUtf8(std::wstring_view(buf, n));
}

std::string FileModTimeIso(const fs::path& p) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &fad)) {
        return util::FileTimeToIsoString(fad.ftLastWriteTime);
    }
    return {};
}

std::string ExtractExeVersion(const std::string& exePath) {
    if (exePath.empty()) return {};
    std::wstring wp = util::Utf8ToWide(exePath);
    DWORD handle = 0;
    DWORD sz = GetFileVersionInfoSizeW(wp.c_str(), &handle);
    if (!sz) return {};
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(wp.c_str(), 0, sz, buf.data())) return {};

    // Try StringFileInfo ProductVersion first
    struct LangCp { WORD lang; WORD cp; };
    LangCp* trans = nullptr;
    UINT tlen = 0;
    if (VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<void**>(&trans), &tlen) &&
        trans && tlen >= sizeof(LangCp)) {
        wchar_t q[128];
        std::swprintf(q, 128, L"\\StringFileInfo\\%04x%04x\\ProductVersion", trans[0].lang, trans[0].cp);
        wchar_t* pv = nullptr;
        UINT pvLen = 0;
        if (VerQueryValueW(buf.data(), q, reinterpret_cast<void**>(&pv), &pvLen) && pv && pvLen > 1) {
            std::string s = util::WideToUtf8(pv);
            // Trim trailing spaces / commit hashes
            size_t sp = s.find_first_of(" +(");
            if (sp != std::string::npos && sp > 0) s = s.substr(0, sp);
            if (!s.empty() && std::isdigit(static_cast<unsigned char>(s[0]))) return s;
        }
    }

    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT flen = 0;
    if (VerQueryValueW(buf.data(), L"\\", reinterpret_cast<void**>(&ffi), &flen) && ffi && flen >= sizeof(VS_FIXEDFILEINFO)) {
        DWORD ms = ffi->dwProductVersionMS ? ffi->dwProductVersionMS : ffi->dwFileVersionMS;
        DWORD ls = ffi->dwProductVersionLS ? ffi->dwProductVersionLS : ffi->dwFileVersionLS;
        if (ms || ls) {
            char vbuf[64];
            WORD maj = HIWORD(ms), min = LOWORD(ms), bld = HIWORD(ls), rev = LOWORD(ls);
            if (rev > 0) std::snprintf(vbuf, sizeof(vbuf), "%u.%u.%u.%u", maj, min, bld, rev);
            else if (bld > 0) std::snprintf(vbuf, sizeof(vbuf), "%u.%u.%u", maj, min, bld);
            else std::snprintf(vbuf, sizeof(vbuf), "%u.%u", maj, min);
            return vbuf;
        }
    }
    return {};
}

std::string ExtractVersionFromString(const std::string& s) {
    static const std::regex re(R"((\d+\.\d+(?:\.\d+)?(?:\.\d+)?))");
    std::smatch m;
    if (std::regex_search(s, m, re)) return m[1].str();
    return {};
}

std::string FindInPath(const std::wstring& exe) {
    wchar_t out[MAX_PATH * 2]{};
    if (SearchPathW(nullptr, exe.c_str(), nullptr, MAX_PATH * 2, out, nullptr) > 0) {
        return util::WideToUtf8(out);
    }
    return {};
}

std::unordered_set<std::string> GetRunningProcessesLower() {
    std::unordered_set<std::string> procs;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return procs;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            procs.insert(util::ToLowerAscii(util::WideToUtf8(pe.szExeFile)));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return procs;
}

struct UninstallEntry {
    std::string displayName;
    std::string displayNameLower;
    std::string version;
    std::string installLocation;
    std::string displayIcon;
};

std::vector<UninstallEntry> CollectUninstallEntries() {
    std::vector<UninstallEntry> list;
    const std::pair<HKEY, const wchar_t*> keys[] = {
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"},
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"},
        {HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"},
    };
    for (const auto& [root, sub] : keys) {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(root, sub, 0, KEY_READ, &hk) != ERROR_SUCCESS) continue;
        DWORD idx = 0;
        wchar_t sk[256];
        DWORD skLen = 256;
        while (RegEnumKeyExW(hk, idx++, sk, &skLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            skLen = 256;
            HKEY eh = nullptr;
            if (RegOpenKeyExW(hk, sk, 0, KEY_READ, &eh) == ERROR_SUCCESS) {
                auto rs = [&](const wchar_t* vn) -> std::string {
                    wchar_t buf[1024]{};
                    DWORD cb = sizeof(buf), t = 0;
                    if (RegQueryValueExW(eh, vn, nullptr, &t, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS &&
                        (t == REG_SZ || t == REG_EXPAND_SZ)) {
                        return util::WideToUtf8(buf);
                    }
                    return {};
                };
                std::string dn = rs(L"DisplayName");
                if (!dn.empty()) {
                    UninstallEntry u;
                    u.displayName = dn;
                    u.displayNameLower = util::ToLowerAscii(dn);
                    u.version = rs(L"DisplayVersion");
                    u.installLocation = rs(L"InstallLocation");
                    u.displayIcon = rs(L"DisplayIcon");
                    // strip quotes from InstallLocation/DisplayIcon
                    auto stripQ = [](std::string& s) {
                        if (s.size() >= 2 && s.front() == '"' && s.back() == '"') s = s.substr(1, s.size() - 2);
                    };
                    stripQ(u.installLocation);
                    stripQ(u.displayIcon);
                    list.push_back(std::move(u));
                }
                RegCloseKey(eh);
            }
        }
        RegCloseKey(hk);
    }
    return list;
}

std::string CleanDisplayIconPath(const std::string& raw) {
    std::string s = raw;
    if (!s.empty() && s.front() == '"') {
        size_t q = s.find('"', 1);
        if (q != std::string::npos) s = s.substr(1, q - 1);
    }
    size_t comma = s.rfind(',');
    if (comma != std::string::npos && comma > s.find_last_of("\\/")) s = s.substr(0, comma);
    return s;
}

std::string DecodeFileUri(const std::string& uri) {
    std::string s = uri;
    if (s.rfind("file:///", 0) == 0) s = s.substr(8);
    else if (s.rfind("file://", 0) == 0) s = s.substr(7);
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            char hex[3] = {s[i + 1], s[i + 2], 0};
            char* endp = nullptr;
            long v = std::strtol(hex, &endp, 16);
            if (endp == hex + 2) {
                out.push_back(static_cast<char>(v));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i] == '/' ? '\\' : s[i]);
    }
    if (out.size() >= 2 && out[1] == ':' && std::islower(static_cast<unsigned char>(out[0]))) {
        out[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(out[0])));
    }
    return out;
}

bool CheckDevSuspicious(const core::DetectionDatabase& db,
                        const std::string& name,
                        const std::string& path,
                        std::string& ruleOut) {
    std::string nl = util::ToLowerAscii(name);
    std::string pl = util::ToLowerAscii(path);
    if (nl.find("cscheatcheck") != std::string::npos || pl.find("cscheatcheck") != std::string::npos) {
        return false;
    }
    auto m = db.MatchFileNameOrPath(name, path, false);
    if (m.suspicious) {
        ruleOut = m.rule;
        return true;
    }
    auto dm = db.MatchDevProject(name, path);
    if (dm.suspicious) {
        ruleOut = dm.rule;
        return true;
    }

    static const std::pair<const char*, const char*> kHints[] = {
        {"aimbot", "Aimbot / targeting project"},
        {"wallhack", "Wallhack / ESP project"},
        {"triggerbot", "Triggerbot project"},
        {"cheat", "Game cheat project"},
        {"bypass", "Anti-cheat bypass"},
        {"injector", "DLL injection project"},
        {"kdmapper", "Kernel driver mapper"},
        {"dumper", "Game memory / offset dumper"},
        {"spoofer", "HWID / device spoofer"},
        {"hysteria", "Game hack / loader binary"},
        {"anti_lung", "Suspicious RE / skid script"},
        {"reclass", "Memory class reconstruction"},
        {"scyllahide", "Anti-anti-debug plugin"},
        {"vac", "VAC analysis artifact"},
    };
    for (const auto& [pat, msg] : kHints) {
        if (nl.find(pat) != std::string::npos || pl.find(pat) != std::string::npos) {
            ruleOut = msg;
            return true;
        }
    }
    return false;
}

std::string GuessLanguage(const fs::path& dir, const std::string& marker) {
    std::string ml = util::ToLowerAscii(marker);
    if (ml == "cargo.toml") return "Rust";
    if (ml == "go.mod") return "Go";
    if (ml == "cmakelists.txt") return "C/C++";
    if (ml == "package.json") return "JavaScript/TypeScript";
    if (ml == "pyproject.toml" || ml == "requirements.txt") return "Python";
    if (ml == "build.gradle" || ml == "build.gradle.kts" || ml == "pom.xml") return "Java/Kotlin";
    if (ml == "project.godot") return "GDScript";
    if (ml.size() > 4 && ml.substr(ml.size() - 4) == ".sln") return "C++/C#";
    if (ml.size() > 8 && ml.substr(ml.size() - 8) == ".vcxproj") return "C++";
    if (ml.size() > 7 && ml.substr(ml.size() - 7) == ".csproj") return "C#";
    if (ml.size() > 9 && ml.substr(ml.size() - 9) == ".uproject") return "C++ (Unreal)";

    std::error_code ec;
    if (fs::exists(dir / "Cargo.toml", ec)) return "Rust";
    if (fs::exists(dir / "CMakeLists.txt", ec)) return "C/C++";
    if (fs::exists(dir / "package.json", ec)) return "TypeScript/JS";
    if (fs::exists(dir / "pyproject.toml", ec) || fs::exists(dir / "requirements.txt", ec)) return "Python";
    if (fs::exists(dir / "go.mod", ec)) return "Go";
    if (fs::exists(dir / "build.gradle", ec) || fs::exists(dir / "build.gradle.kts", ec)) return "Java/Kotlin";
    if (fs::exists(dir / "project.godot", ec)) return "GDScript";
    return "";
}

} // namespace

DevEnvScanResult ScanDevEnvironment(const core::DetectionDatabase& db,
                                    const std::function<void(int, int, const std::string&)>& progressCb) {
    DevEnvScanResult res;
    auto runningProcs = GetRunningProcessesLower();
    auto uninstallList = CollectUninstallEntries();

    std::string up = GetEnvUtf8(L"USERPROFILE");
    std::string la = GetEnvUtf8(L"LOCALAPPDATA");
    std::string ro = GetEnvUtf8(L"APPDATA");
    std::string pf = GetEnvUtf8(L"ProgramFiles");
    std::string pf86 = GetEnvUtf8(L"ProgramFiles(x86)");
    if (pf.empty()) pf = "C:\\Program Files";
    if (pf86.empty()) pf86 = "C:\\Program Files (x86)";

    if (progressCb) progressCb(1, 6, "Scanning installed IDEs & compilers...");

    std::unordered_set<std::string> addedIds;
    std::error_code ec;

    auto addTool = [&](const std::string& id,
                       const std::string& name,
                       const std::string& category,
                       const std::string& installPath,
                       const std::string& exePath,
                       std::string version,
                       bool suspicious = false,
                       const std::string& matchedRule = "") {
        if (!addedIds.insert(id).second) return;
        DevToolInfo t;
        t.id = id;
        t.name = name;
        t.category = category;
        t.installPath = installPath;
        if (!exePath.empty()) {
            size_t sl = exePath.find_last_of("\\/");
            t.exeName = (sl == std::string::npos) ? exePath : exePath.substr(sl + 1);
            if (version.empty()) version = ExtractExeVersion(exePath);
            if (util::PathExistsUtf8(exePath)) {
                t.iconData = util::ExtractFileIconDataUrl(exePath);
            }
        }
        if (version.empty()) version = ExtractVersionFromString(installPath);
        t.version = version;
        if (!t.exeName.empty()) {
            t.running = runningProcs.count(util::ToLowerAscii(t.exeName)) > 0;
        }
        t.suspicious = suspicious;
        t.matchedRule = matchedRule;
        res.tools.push_back(std::move(t));
    };

    auto findUninstall = [&](const std::string& substrLower, const std::string& excludeLower = "") -> const UninstallEntry* {
        for (const auto& u : uninstallList) {
            if (u.displayNameLower.find(substrLower) != std::string::npos) {
                if (!excludeLower.empty() && u.displayNameLower.find(excludeLower) != std::string::npos) continue;
                return &u;
            }
        }
        return nullptr;
    };

    auto firstExisting = [&](const std::vector<std::string>& paths) -> std::string {
        for (const auto& p : paths) {
            if (!p.empty() && fs::exists(p, ec)) return p;
        }
        return {};
    };

    // ==================== 1. IDEs ("ide") ====================
    // Visual Studio (2026 / 18, 2022 / 17, 2019, 2017)
    {
        std::string vsRoot = pf + "\\Microsoft Visual Studio";
        bool foundVs = false;
        if (fs::exists(vsRoot, ec)) {
            for (const auto& verDir : fs::directory_iterator(vsRoot, fs::directory_options::skip_permission_denied, ec)) {
                if (!verDir.is_directory(ec)) continue;
                for (const auto& edDir : fs::directory_iterator(verDir.path(), fs::directory_options::skip_permission_denied, ec)) {
                    if (!edDir.is_directory(ec)) continue;
                    fs::path devenv = edDir.path() / "Common7" / "IDE" / "devenv.exe";
                    if (fs::exists(devenv, ec)) {
                        std::string vFolder = verDir.path().filename().string();
                        std::string edName = edDir.path().filename().string();
                        std::string vsLabel = (vFolder == "18") ? "2026" : vFolder;
                        std::string ver;
                        if (auto* u = findUninstall("visual studio " + util::ToLowerAscii(edName))) ver = u->version;
                        addTool("vs20" + (vsLabel.size() >= 2 ? vsLabel.substr(vsLabel.size() - 2) : "22"),
                                "Visual Studio " + edName + " " + vsLabel,
                                "ide",
                                edDir.path().string(),
                                devenv.string(),
                                ver);
                        foundVs = true;

                        // Also detect bundled MSVC, MSBuild, Ninja, Clang!
                        fs::path msvcDir = edDir.path() / "VC" / "Tools" / "MSVC";
                        if (fs::exists(msvcDir, ec)) {
                            for (const auto& mv : fs::directory_iterator(msvcDir, fs::directory_options::skip_permission_denied, ec)) {
                                fs::path cl = mv.path() / "bin" / "Hostx64" / "x64" / "cl.exe";
                                if (fs::exists(cl, ec)) {
                                    addTool("msvc", "MSVC Compiler", "compiler", mv.path().string(), cl.string(),
                                            mv.path().filename().string());
                                    break;
                                }
                            }
                        }
                        fs::path msbuild = edDir.path() / "MSBuild" / "Current" / "Bin" / "MSBuild.exe";
                        if (fs::exists(msbuild, ec)) {
                            addTool("msbuild", "MSBuild", "build_tool", msbuild.parent_path().string(), msbuild.string(), "");
                        }
                        fs::path ninja = edDir.path() / "Common7" / "IDE" / "CommonExtensions" / "Microsoft" / "CMake" / "Ninja" / "ninja.exe";
                        if (fs::exists(ninja, ec)) {
                            addTool("ninja", "Ninja", "build_tool", ninja.parent_path().string(), ninja.string(), "");
                        }
                        fs::path llvmCl = edDir.path() / "VC" / "Tools" / "Llvm" / "x64" / "bin" / "clang.exe";
                        if (fs::exists(llvmCl, ec)) {
                            addTool("clang", "Clang / LLVM", "compiler", llvmCl.parent_path().parent_path().string(), llvmCl.string(), "");
                        }
                    }
                }
            }
        }
        if (!foundVs) {
            if (auto* u = findUninstall("visual studio community")) {
                std::string loc = u->installLocation;
                std::string exe = !loc.empty() ? (loc + "\\Common7\\IDE\\devenv.exe") : "";
                addTool("vs2026", u->displayName, "ide", loc, fs::exists(exe, ec) ? exe : "", u->version);
            }
        }
    }

    // Android Studio
    {
        auto* u = findUninstall("android studio");
        std::string exe = firstExisting({
            u && !u->installLocation.empty() ? (u->installLocation + "\\bin\\studio64.exe") : "",
            u && !u->displayIcon.empty() ? CleanDisplayIconPath(u->displayIcon) : "",
            pf + "\\Android\\Android Studio\\bin\\studio64.exe",
            la + "\\Programs\\Android Studio\\bin\\studio64.exe",
        });
        if (!exe.empty() || u) {
            std::string dir = !exe.empty() ? fs::path(exe).parent_path().parent_path().string() : (u ? u->installLocation : "");
            std::string ver = u ? u->version : "";
            addTool("jb-androidstudio", "Android Studio", "ide", dir, exe, ver);
        }
    }

    // Google Antigravity IDE
    {
        auto* u = findUninstall("antigravity");
        std::string exe = firstExisting({
            u && !u->displayIcon.empty() ? CleanDisplayIconPath(u->displayIcon) : "",
            la + "\\Programs\\Antigravity\\Antigravity.exe",
            la + "\\antigravity\\Antigravity.exe",
            pf + "\\Antigravity\\Antigravity.exe",
        });
        std::string dir = !exe.empty() ? fs::path(exe).parent_path().string()
                                       : firstExisting({ro + "\\Antigravity IDE", ro + "\\antigravity", la + "\\antigravity"});
        if (!dir.empty() || u) {
            addTool("antigravity", "Google Antigravity", "ide", dir, exe, u ? u->version : "");
        }
    }

    // Windsurf
    {
        auto* u = findUninstall("windsurf");
        std::string exe = firstExisting({
            u && !u->displayIcon.empty() ? CleanDisplayIconPath(u->displayIcon) : "",
            la + "\\Programs\\Windsurf\\Windsurf.exe",
            pf + "\\Windsurf\\Windsurf.exe",
        });
        std::string dir = !exe.empty() ? fs::path(exe).parent_path().string()
                                       : firstExisting({ro + "\\Windsurf"});
        if (!dir.empty() || u) {
            addTool("windsurf", "Windsurf", "ide", dir, exe, u ? u->version : "");
        }
    }

    // VS Code
    {
        auto* u = findUninstall("visual studio code");
        std::string exe = firstExisting({
            u && !u->displayIcon.empty() ? CleanDisplayIconPath(u->displayIcon) : "",
            la + "\\Programs\\Microsoft VS Code\\Code.exe",
            pf + "\\Microsoft VS Code\\Code.exe",
        });
        std::string dir = !exe.empty() ? fs::path(exe).parent_path().string()
                                       : firstExisting({ro + "\\Code", up + "\\.vscode"});
        if (!exe.empty() || u) {
            addTool("vscode", "Visual Studio Code", "ide", dir, exe, u ? u->version : "");
        }
    }

    // Cursor
    {
        auto* u = findUninstall("cursor", "mouse");
        std::string exe = firstExisting({
            la + "\\Programs\\cursor\\Cursor.exe",
            u && !u->displayIcon.empty() ? CleanDisplayIconPath(u->displayIcon) : "",
        });
        if (!exe.empty()) {
            addTool("cursor", "Cursor", "ide", fs::path(exe).parent_path().string(), exe, u ? u->version : "");
        }
    }

    // ZCode / Kiro IDE
    {
        std::string zDir = firstExisting({ro + "\\ZCode", up + "\\.zcode"});
        if (!zDir.empty()) {
            addTool("zcode", "ZCode", "ide", zDir, "", "");
        }
        std::string kiroDir = firstExisting({la + "\\Kiro-Cli", up + "\\.kiro"});
        if (!kiroDir.empty()) {
            addTool("kiro", "Kiro", "ai_tool", kiroDir, "", "");
        }
    }

    // JetBrains IDEs (CLion, IntelliJ, PyCharm, WebStorm, GoLand, Rider, PhpStorm, RustRover)
    {
        struct JbSpec { const char* id; const char* name; const char* key; const char* exe; };
        const JbSpec jbs[] = {
            {"jb-clion", "CLion", "clion", "clion64.exe"},
            {"jb-intellij", "IntelliJ IDEA", "intellij", "idea64.exe"},
            {"jb-pycharm", "PyCharm", "pycharm", "pycharm64.exe"},
            {"jb-webstorm", "WebStorm", "webstorm", "webstorm64.exe"},
            {"jb-goland", "GoLand", "goland", "goland64.exe"},
            {"jb-rider", "Rider", "rider", "rider64.exe"},
            {"jb-phpstorm", "PhpStorm", "phpstorm", "phpstorm64.exe"},
            {"jb-rustrover", "RustRover", "rustrover", "rustrover64.exe"},
        };
        for (const auto& jb : jbs) {
            auto* u = findUninstall(jb.key);
            if (u) {
                std::string exe = !u->installLocation.empty() ? (u->installLocation + "\\bin\\" + jb.exe) : CleanDisplayIconPath(u->displayIcon);
                addTool(jb.id, jb.name, "ide", u->installLocation, fs::exists(exe, ec) ? exe : "", u->version);
            }
        }
    }

    if (progressCb) progressCb(2, 6, "Scanning compilers, build tools & toolchains...");

    // ==================== 2. COMPILERS & BUILD TOOLS ("compiler" / "build_tool") ====================
    // CMake
    {
        std::string exe = firstExisting({pf + "\\CMake\\bin\\cmake.exe", FindInPath(L"cmake.exe")});
        auto* u = findUninstall("cmake");
        if (!exe.empty() || u) {
            std::string dir = !exe.empty() ? fs::path(exe).parent_path().parent_path().string() : (u ? u->installLocation : "");
            addTool("cmake", "CMake", "build_tool", dir, exe, u ? u->version : "");
        }
    }

    // GCC / MinGW
    {
        std::string exe = firstExisting({
            FindInPath(L"gcc.exe"),
            "C:\\msys64\\ucrt64\\bin\\gcc.exe",
            "C:\\msys64\\mingw64\\bin\\gcc.exe",
            "C:\\mingw64\\bin\\gcc.exe",
            "C:\\MinGW\\bin\\gcc.exe",
        });
        if (!exe.empty()) {
            addTool("gcc", "GCC / MinGW", "compiler", fs::path(exe).parent_path().parent_path().string(), exe, "");
        }
    }

    // Standalone Clang / LLVM
    {
        std::string exe = firstExisting({pf + "\\LLVM\\bin\\clang.exe", FindInPath(L"clang.exe")});
        if (!exe.empty()) {
            addTool("clang", "Clang / LLVM", "compiler", fs::path(exe).parent_path().parent_path().string(), exe, "");
        }
    }

    // Gradle
    {
        std::string grDir = up + "\\.gradle";
        std::string exe = FindInPath(L"gradle.bat");
        if (!exe.empty() || fs::exists(grDir, ec)) {
            addTool("gradle", "Gradle", "build_tool", !exe.empty() ? fs::path(exe).parent_path().parent_path().string() : grDir, exe, "");
        }
    }

    // vcpkg
    {
        std::string vp = firstExisting({"C:\\vcpkg\\vcpkg.exe", "C:\\tools\\vcpkg\\vcpkg.exe", "C:\\vcpkg", "C:\\tools\\vcpkg"});
        if (!vp.empty()) {
            bool isExe = fs::is_regular_file(vp, ec);
            addTool("vcpkg", "vcpkg", "build_tool", isExe ? fs::path(vp).parent_path().string() : vp, isExe ? vp : "", "");
        }
    }

    // WinGet
    {
        std::string exe = FindInPath(L"winget.exe");
        if (!exe.empty()) {
            addTool("winget", "WinGet", "build_tool", fs::path(exe).parent_path().string(), exe, "");
        }
    }

    // ==================== 3. TOOLCHAINS ("toolchain") ====================
    // Rust / Cargo
    {
        std::string exe = firstExisting({up + "\\.cargo\\bin\\rustc.exe", FindInPath(L"rustc.exe")});
        auto* u = findUninstall("rustup");
        if (!exe.empty() || u) {
            addTool("rust", "Rust Toolchain", "toolchain",
                    !exe.empty() ? fs::path(exe).parent_path().parent_path().string() : (up + "\\.cargo"),
                    exe, u ? u->version : "");
        }
    }

    // Python
    {
        auto* u = findUninstall("python 3.");
        std::string exe = firstExisting({
            "D:\\Python312\\python.exe",
            la + "\\Programs\\Python\\Python313\\python.exe",
            la + "\\Programs\\Python\\Python312\\python.exe",
            la + "\\Programs\\Python\\Python311\\python.exe",
            la + "\\Programs\\Python\\Python310\\python.exe",
            "C:\\Python312\\python.exe",
            "C:\\Python311\\python.exe",
            FindInPath(L"python.exe"),
        });
        if (!exe.empty() || u) {
            std::string ver = u ? u->version : "";
            // Clean 3.12.10150.0 -> 3.12.10
            if (u && u->displayName.find("Python ") != std::string::npos) {
                std::string pv = ExtractVersionFromString(u->displayName);
                if (!pv.empty()) ver = pv;
            }
            addTool("python", "Python", "toolchain",
                    !exe.empty() ? fs::path(exe).parent_path().string() : "",
                    exe, ver);
        }
    }

    // Node.js
    {
        auto* u = findUninstall("node.js");
        std::string exe = firstExisting({pf + "\\nodejs\\node.exe", FindInPath(L"node.exe")});
        if (!exe.empty() || u) {
            addTool("nodejs", "Node.js", "toolchain",
                    !exe.empty() ? fs::path(exe).parent_path().string() : "",
                    exe, u ? u->version : "");
        }
    }

    // .NET SDK
    {
        auto* u = findUninstall(".net sdk");
        std::string exe = firstExisting({pf + "\\dotnet\\dotnet.exe", FindInPath(L"dotnet.exe")});
        if (!exe.empty() || u) {
            std::string ver = u ? ExtractVersionFromString(u->displayName) : "";
            addTool("dotnet-sdk", ".NET SDK", "toolchain",
                    !exe.empty() ? fs::path(exe).parent_path().string() : "",
                    exe, ver);
        }
    }

    // Java / JDK
    {
        std::string javac = FindInPath(L"javac.exe");
        std::string java = FindInPath(L"java.exe");
        std::string exe = !javac.empty() ? javac : java;
        auto* u = findUninstall("java 8");
        if (!exe.empty() || u) {
            std::string dir = !exe.empty() ? fs::path(exe).parent_path().parent_path().string() : (u ? u->installLocation : "");
            std::string ver = ExtractVersionFromString(dir);
            if (ver.empty() && u) ver = u->version;
            addTool("jdk", "Java / JDK", "toolchain", dir, exe, ver);
        }
    }

    // Windows SDK
    {
        std::string sdkDir = pf86 + "\\Windows Kits\\10";
        auto* u = findUninstall("windows sdk");
        if (fs::exists(sdkDir, ec) || u) {
            std::string ver = u ? u->version : "";
            if (ver.empty() && fs::exists(sdkDir + "\\Include", ec)) {
                for (const auto& de : fs::directory_iterator(sdkDir + "\\Include", fs::directory_options::skip_permission_denied, ec)) {
                    if (de.is_directory(ec)) ver = de.path().filename().string();
                }
            }
            addTool("winsdk", "Windows SDK", "toolchain", sdkDir, "", ver);
        }
    }

    // Go
    {
        std::string exe = firstExisting({pf + "\\Go\\bin\\go.exe", FindInPath(L"go.exe")});
        if (!exe.empty()) {
            addTool("go", "Go", "toolchain", fs::path(exe).parent_path().parent_path().string(), exe, "");
        }
    }

    // Bun
    {
        std::string bunExe = firstExisting({up + "\\.bun\\bin\\bun.exe", FindInPath(L"bun.exe")});
        if (!bunExe.empty() || fs::exists(up + "\\.bun", ec)) {
            addTool("bun", "Bun", "toolchain", up + "\\.bun", bunExe, "");
        }
    }

    if (progressCb) progressCb(3, 6, "Scanning RE tools, debuggers & engines...");

    // ==================== 4. REVERSE ENGINEERING TOOLS ("re_tool") ====================
    // IDA Pro
    {
        auto* u = findUninstall("ida pro");
        if (!u) u = findUninstall("ida free");
        std::string exe = firstExisting({
            u && !u->installLocation.empty() ? (u->installLocation + "\\ida.exe") : "",
            u && !u->installLocation.empty() ? (u->installLocation + "\\ida64.exe") : "",
            "D:\\ida\\ida.exe", "D:\\ida\\ida64.exe",
            "C:\\Program Files\\IDA Pro 9.0\\ida.exe",
            "C:\\Program Files\\IDA Pro 8.3\\ida64.exe",
            "C:\\Program Files\\IDA Freeware 8.4\\ida64.exe",
        });
        if (!exe.empty() || u) {
            std::string dir = !exe.empty() ? fs::path(exe).parent_path().string() : (u ? u->installLocation : "");
            addTool("ida", u ? u->displayName : "IDA Pro", "re_tool", dir, exe, u ? u->version : "",
                    true, "Disassembler / reverse engineering tool");
        }
    }

    // Ghidra
    {
        std::string ghDir;
        for (const std::string& root : {"D:\\", "C:\\", "C:\\tools\\"}) {
            if (!fs::exists(root, ec)) continue;
            for (const auto& de : fs::directory_iterator(root, fs::directory_options::skip_permission_denied, ec)) {
                if (!de.is_directory(ec)) continue;
                std::string fn = util::ToLowerAscii(de.path().filename().string());
                if (fn.rfind("ghidra", 0) == 0) { ghDir = de.path().string(); break; }
            }
            if (!ghDir.empty()) break;
        }
        if (ghDir.empty()) ghDir = firstExisting({ro + "\\ghidra", la + "\\ghidra"});
        if (!ghDir.empty()) {
            std::string exe = firstExisting({ghDir + "\\ghidraRun.bat"});
            addTool("ghidra", "Ghidra", "re_tool", ghDir, exe, ExtractVersionFromString(ghDir),
                    true, "NSA reverse engineering suite");
        }
    }

    // Resource Hacker
    {
        auto* u = findUninstall("resource hacker");
        std::string exe = firstExisting({
            u && !u->installLocation.empty() ? (u->installLocation + "\\ResourceHacker.exe") : "",
            pf86 + "\\Resource Hacker\\ResourceHacker.exe",
            pf + "\\Resource Hacker\\ResourceHacker.exe",
        });
        if (!exe.empty() || u) {
            addTool("reshacker", "Resource Hacker", "re_tool",
                    !exe.empty() ? fs::path(exe).parent_path().string() : (u ? u->installLocation : ""),
                    exe, u ? u->version : "");
        }
    }

    // Godot RE Tools
    {
        auto* u = findUninstall("godot re tools");
        if (u) {
            std::string exe = firstExisting({
                !u->installLocation.empty() ? (u->installLocation + "\\gdre_tools.exe") : "",
                CleanDisplayIconPath(u->displayIcon),
            });
            addTool("godot-re", "Godot RE Tools", "re_tool", u->installLocation, exe, u->version,
                    true, "Reverse engineering decompiler");
        }
    }

    // PE-bear
    {
        std::string exe = firstExisting({
            "C:\\tools\\PE-bear\\PE-bear.exe",
            "C:\\Tools\\PE-bear\\PE-bear.exe",
            pf + "\\PE-bear\\PE-bear.exe",
        });
        if (!exe.empty() || fs::exists("C:\\tools\\PE-bear", ec)) {
            addTool("pebear", "PE-bear", "re_tool",
                    !exe.empty() ? fs::path(exe).parent_path().string() : "C:\\tools\\PE-bear",
                    exe, "", true, "PE binary analysis tool");
        }
    }

    // Cheat Engine / Process Hacker / ReClass / dnSpy / ILSpy / HxD / Wireshark
    {
        struct ReSpec { const char* id; const char* name; const char* regKey; std::vector<std::string> exes; bool sus; const char* rule; };
        std::vector<ReSpec> reSpecs = {
            {"cheat-engine", "Cheat Engine", "cheat engine",
             {pf + "\\Cheat Engine 7.5\\cheatengine-x86_64.exe", pf + "\\Cheat Engine 7.4\\cheatengine-x86_64.exe"},
             true, "Memory scanner / game cheat tool"},
            {"process-hacker", "System Informer / Process Hacker", "process hacker",
             {pf + "\\SystemInformer\\SystemInformer.exe", pf + "\\Process Hacker 2\\ProcessHacker.exe"},
             true, "Kernel / process inspection tool"},
            {"reclass", "ReClass.NET", "reclass",
             {"C:\\tools\\ReClass.NET\\x64\\ReClass.NET.exe", "C:\\Tools\\ReClass.NET\\ReClass.NET.exe"},
             true, "Memory class reconstruction tool"},
            {"dnspy", "dnSpy", "dnspy",
             {"C:\\tools\\dnSpy\\dnSpy.exe", "C:\\Tools\\dnSpy\\dnSpy.exe"},
             true, ".NET debugger / assembly editor"},
            {"ilspy", "ILSpy", "ilspy",
             {"C:\\tools\\ILSpy\\ILSpy.exe", "C:\\Tools\\ILSpy\\ILSpy.exe"},
             false, ""},
            {"hxd", "HxD Hex Editor", "hxd",
             {pf + "\\HxD\\HxD.exe", pf86 + "\\HxD\\HxD.exe"},
             false, ""},
            {"wireshark", "Wireshark", "wireshark",
             {pf + "\\Wireshark\\Wireshark.exe"},
             false, ""},
        };
        for (const auto& rs : reSpecs) {
            auto* u = findUninstall(rs.regKey);
            std::string exe = firstExisting(rs.exes);
            if (exe.empty() && u && !u->displayIcon.empty()) {
                std::string cand = CleanDisplayIconPath(u->displayIcon);
                if (fs::exists(cand, ec)) exe = cand;
            }
            if (!exe.empty() || u) {
                addTool(rs.id, rs.name, "re_tool",
                        !exe.empty() ? fs::path(exe).parent_path().string() : (u ? u->installLocation : ""),
                        exe, u ? u->version : "", rs.sus, rs.rule);
            }
        }
    }

    // ==================== 5. DEBUGGERS ("debugger") ====================
    // x64dbg
    {
        std::string exe = firstExisting({
            "C:\\tools\\x64dbg\\release\\x96dbg.exe",
            "C:\\tools\\x64dbg\\release\\x64\\x64dbg.exe",
            "C:\\tools\\x64dbg\\x96dbg.exe",
            "C:\\tools\\x64dbg\\x64\\x64dbg.exe",
            "C:\\Tools\\x64dbg\\release\\x96dbg.exe",
            "C:\\x64dbg\\release\\x96dbg.exe",
        });
        if (!exe.empty() || fs::exists("C:\\tools\\x64dbg", ec)) {
            addTool("x64dbg", "x64dbg", "debugger",
                    !exe.empty() ? fs::path(exe).parent_path().string() : "C:\\tools\\x64dbg",
                    exe, "", true, "Native x64/x86 debugger");
        }
    }

    // WinDbg
    {
        std::string exe = firstExisting({
            pf86 + "\\Windows Kits\\10\\Debuggers\\x64\\windbg.exe",
            la + "\\Microsoft\\WindowsApps\\WinDbgX.exe",
            FindInPath(L"windbg.exe"),
        });
        if (!exe.empty() || fs::exists(pf86 + "\\Windows Kits\\10\\Debuggers\\x64", ec)) {
            addTool("windbg", "WinDbg", "debugger",
                    !exe.empty() ? fs::path(exe).parent_path().string() : (pf86 + "\\Windows Kits\\10\\Debuggers\\x64"),
                    exe, "");
        }
    }

    // ==================== 6. ENGINES ("engine") ====================
    // Godot / Unreal / Unity
    {
        std::string gd = firstExisting({ro + "\\Godot", la + "\\Godot"});
        if (!gd.empty()) addTool("godot", "Godot Engine", "engine", gd, "", "");

        std::string ue = firstExisting({la + "\\UnrealEngine", pf + "\\Epic Games"});
        if (!ue.empty() && fs::exists(la + "\\UnrealEngine", ec)) {
            addTool("unreal", "Unreal Engine", "engine", la + "\\UnrealEngine", "", "");
        }
        std::string unity = firstExisting({pf + "\\Unity Hub\\Unity Hub.exe", ro + "\\UnityHub"});
        if (!unity.empty()) {
            addTool("unity", "Unity", "engine", fs::is_regular_file(unity, ec) ? fs::path(unity).parent_path().string() : unity,
                    fs::is_regular_file(unity, ec) ? unity : "", "");
        }
    }

    // ==================== 7. EDITORS ("editor") ====================
    // Notepad++, Sublime Text, AutoHotkey
    {
        auto* uNpp = findUninstall("notepad++");
        std::string npp = firstExisting({pf + "\\Notepad++\\notepad++.exe", pf86 + "\\Notepad++\\notepad++.exe"});
        if (!npp.empty() || uNpp) {
            addTool("notepadpp", "Notepad++", "editor",
                    !npp.empty() ? fs::path(npp).parent_path().string() : (uNpp ? uNpp->installLocation : ""),
                    npp, uNpp ? uNpp->version : "");
        }
        auto* uSub = findUninstall("sublime text");
        std::string sub = firstExisting({pf + "\\Sublime Text\\sublime_text.exe", pf + "\\Sublime Text 3\\sublime_text.exe"});
        if (!sub.empty() || uSub) {
            addTool("sublime", "Sublime Text", "editor",
                    !sub.empty() ? fs::path(sub).parent_path().string() : (uSub ? uSub->installLocation : ""),
                    sub, uSub ? uSub->version : "");
        }
        auto* uAhk = findUninstall("autohotkey");
        std::string ahk = firstExisting({
            uAhk && !uAhk->installLocation.empty() ? (uAhk->installLocation + "\\v2\\AutoHotkey64.exe") : "",
            pf + "\\AutoHotkey\\v2\\AutoHotkey64.exe",
            pf + "\\AutoHotkey\\AutoHotkey.exe",
        });
        if (!ahk.empty() || uAhk) {
            addTool("autohotkey", "AutoHotkey", "editor",
                    uAhk && !uAhk->installLocation.empty() ? uAhk->installLocation : fs::path(ahk).parent_path().string(),
                    ahk, uAhk ? uAhk->version : "", true, "Macro / automation scripting engine");
        }
    }

    // ==================== 8. VCS ("vcs") ====================
    // Git
    {
        auto* u = findUninstall("git", "github");
        std::string exe = firstExisting({pf + "\\Git\\bin\\git.exe", pf + "\\Git\\cmd\\git.exe", FindInPath(L"git.exe")});
        if (!exe.empty() || u) {
            addTool("git", "Git", "vcs",
                    u && !u->installLocation.empty() ? u->installLocation : fs::path(exe).parent_path().parent_path().string(),
                    exe, u ? u->version : "");
        }
    }
    // GitHub Desktop
    {
        auto* u = findUninstall("github desktop");
        std::string exe = firstExisting({
            la + "\\GitHubDesktop\\GitHubDesktop.exe",
            u && !u->installLocation.empty() ? (u->installLocation + "\\GitHubDesktop.exe") : "",
        });
        if (!exe.empty() || u) {
            addTool("github-desktop", "GitHub Desktop", "vcs",
                    !exe.empty() ? fs::path(exe).parent_path().string() : (u ? u->installLocation : ""),
                    exe, u ? u->version : "");
        }
    }

    // ==================== 9. DESIGN ("design") ====================
    // Figma, Blender
    {
        auto* u = findUninstall("figma", "agent");
        std::string exe = firstExisting({
            la + "\\Figma\\Figma.exe",
            u && !u->installLocation.empty() ? (u->installLocation + "\\Figma.exe") : "",
        });
        if (!exe.empty() || u) {
            addTool("figma", "Figma", "design",
                    !exe.empty() ? fs::path(exe).parent_path().string() : (u ? u->installLocation : ""),
                    exe, u ? u->version : "");
        }
        auto* uBl = findUninstall("blender");
        if (uBl) {
            std::string exeB = !uBl->installLocation.empty() ? (uBl->installLocation + "\\blender.exe") : "";
            addTool("blender", "Blender", "design", uBl->installLocation, fs::exists(exeB, ec) ? exeB : "", uBl->version);
        }
    }

    // ==================== 10. AI TOOLS ("ai_tool") ====================
    // Claude Code
    {
        std::string exe = firstExisting({ro + "\\npm\\claude.cmd", FindInPath(L"claude.exe"), FindInPath(L"claude.cmd")});
        std::string dir = firstExisting({up + "\\.claude"});
        if (!exe.empty() || !dir.empty()) {
            addTool("claude-code", "Claude Code", "ai_tool", !dir.empty() ? dir : fs::path(exe).parent_path().string(), exe, "");
        }
    }
    // Claude Desktop
    {
        std::string exe = firstExisting({la + "\\AnthropicClaude\\claude.exe", ro + "\\Claude"});
        if (!exe.empty()) {
            addTool("claude-desktop", "Claude Desktop", "ai_tool", fs::is_regular_file(exe, ec) ? fs::path(exe).parent_path().string() : exe,
                    fs::is_regular_file(exe, ec) ? exe : "", "");
        }
    }
    // ChatGPT Codex
    {
        std::string dir = firstExisting({up + "\\.codex", ro + "\\Codex", la + "\\Codex"});
        if (!dir.empty()) {
            addTool("chatgpt-codex", "ChatGPT Codex", "ai_tool", dir, "", "");
        }
    }
    // GitHub Copilot
    {
        std::string dir = firstExisting({up + "\\.copilot", la + "\\github-copilot"});
        if (!dir.empty()) {
            addTool("github-copilot", "GitHub Copilot", "ai_tool", dir, "", "");
        }
    }
    // Gemini CLI
    {
        std::string dir = firstExisting({up + "\\.gemini"});
        if (!dir.empty()) {
            addTool("gemini-cli", "Gemini CLI", "ai_tool", dir, "", "");
        }
    }
    // Kimi Code
    {
        std::string dir = firstExisting({up + "\\.kimi-code", la + "\\kimi-code"});
        if (!dir.empty()) {
            addTool("kimi-code", "Kimi Code", "ai_tool", dir, "", "");
        }
    }
    // DeepSeek / Perplexity
    {
        std::string ds = firstExisting({up + "\\.deepseek"});
        if (!ds.empty()) addTool("deepseek", "DeepSeek", "ai_tool", ds, "", "");
    }

    if (progressCb) progressCb(4, 6, "Scanning IDE recent workspaces & projects...");

    // ==================== 11. PROJECTS (IDE Recent Stores + Disk Workspaces) ====================
    std::unordered_set<std::string> seenProjects;
    auto pushProject = [&](const std::string& toolId,
                           const std::string& name,
                           const std::string& path,
                           const std::string& lastOpened,
                           const std::string& language,
                           const std::string& type) {
        if (path.empty()) return;
        std::string key = toolId + "|" + util::ToLowerAscii(path);
        if (!seenProjects.insert(key).second) return;
        DevProjectInfo p;
        p.toolId = toolId;
        p.name = name.empty() ? fs::path(path).filename().string() : name;
        p.path = path;
        p.lastOpened = lastOpened;
        p.language = language;
        p.type = type;
        p.suspicious = CheckDevSuspicious(db, p.name, p.path, p.matchedRule);
        res.projects.push_back(std::move(p));
    };

    // 11A. Electron IDE storage (VS Code, Windsurf, Cursor, Antigravity, ZCode)
    const std::pair<std::string, std::string> electronStores[] = {
        {"vscode",      ro + "\\Code\\User"},
        {"windsurf",    ro + "\\Windsurf\\User"},
        {"cursor",      ro + "\\Cursor\\User"},
        {"antigravity", ro + "\\Antigravity\\User"},
        {"antigravity", ro + "\\Antigravity IDE\\User"},
        {"zcode",       ro + "\\ZCode\\User"},
    };
    static const std::regex uriRe(R"(file:///[^"'\s<>\\]+)");
    for (const auto& [tid, userDir] : electronStores) {
        if (!fs::exists(userDir, ec)) continue;
        // workspaceStorage/*/workspace.json
        fs::path wsRoot = fs::path(userDir) / "workspaceStorage";
        if (fs::exists(wsRoot, ec)) {
            for (const auto& sub : fs::directory_iterator(wsRoot, fs::directory_options::skip_permission_denied, ec)) {
                if (!sub.is_directory(ec)) continue;
                fs::path wj = sub.path() / "workspace.json";
                if (!fs::exists(wj, ec)) continue;
                std::ifstream ifs(wj);
                std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
                std::smatch m;
                if (std::regex_search(content, m, uriRe)) {
                    std::string localPath = DecodeFileUri(m[0].str());
                    if (localPath.size() >= 3) {
                        pushProject(tid, fs::path(localPath).filename().string(), localPath,
                                    FileModTimeIso(wj), GuessLanguage(localPath, ""), "workspace");
                    }
                }
            }
        }
        // globalStorage/storage.json
        fs::path stJson = fs::path(userDir) / "globalStorage" / "storage.json";
        if (fs::exists(stJson, ec)) {
            std::ifstream ifs(stJson);
            std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            std::string dt = FileModTimeIso(stJson);
            auto begin = std::sregex_iterator(content.begin(), content.end(), uriRe);
            auto end = std::sregex_iterator();
            for (auto it = begin; it != end; ++it) {
                std::string localPath = DecodeFileUri((*it)[0].str());
                if (localPath.size() >= 3 && localPath.find(":\\") != std::string::npos) {
                    pushProject(tid, fs::path(localPath).filename().string(), localPath,
                                dt, GuessLanguage(localPath, ""), "folder");
                }
            }
        }
    }

    // 11B. JetBrains & Android Studio recentProjects.xml
    for (const std::pair<std::string, std::string>& jbBase : std::vector<std::pair<std::string, std::string>>{
             {"jb-androidstudio", ro + "\\Google"},
             {"jb-intellij", ro + "\\JetBrains"},
         }) {
        if (!fs::exists(jbBase.second, ec)) continue;
        for (const auto& verDir : fs::directory_iterator(jbBase.second, fs::directory_options::skip_permission_denied, ec)) {
            if (!verDir.is_directory(ec)) continue;
            fs::path rp = verDir.path() / "options" / "recentProjects.xml";
            if (!fs::exists(rp, ec)) continue;
            std::ifstream ifs(rp);
            std::string xml((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            static const std::regex keyRe(R"RE(<entry\s+key="([^"]+)")RE");
            std::string dt = FileModTimeIso(rp);
            for (auto it = std::sregex_iterator(xml.begin(), xml.end(), keyRe); it != std::sregex_iterator(); ++it) {
                std::string p = (*it)[1].str();
                size_t uh = p.find("$USER_HOME$");
                if (uh != std::string::npos) p.replace(uh, 11, up);
                for (char& c : p) if (c == '/') c = '\\';
                if (p.size() >= 3 && p.find(":\\") != std::string::npos) {
                    pushProject(jbBase.first, fs::path(p).filename().string(), p,
                                dt, GuessLanguage(p, ""), "project");
                }
            }
        }
    }

    // 11C. Visual Studio recent solutions (ApplicationPrivateSettings.xml)
    {
        fs::path vsLa = fs::path(la) / "Microsoft" / "VisualStudio";
        if (fs::exists(vsLa, ec)) {
            static const std::regex slnRe(R"([A-Za-z]:\\[^"<>\r\n]+?\.(?:sln|vcxproj|csproj))");
            for (const auto& d : fs::directory_iterator(vsLa, fs::directory_options::skip_permission_denied, ec)) {
                if (!d.is_directory(ec)) continue;
                fs::path aps = d.path() / "ApplicationPrivateSettings.xml";
                if (!fs::exists(aps, ec)) continue;
                std::ifstream ifs(aps);
                std::string xml((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
                std::string dt = FileModTimeIso(aps);
                for (auto it = std::sregex_iterator(xml.begin(), xml.end(), slnRe); it != std::sregex_iterator(); ++it) {
                    std::string p = (*it)[0].str();
                    std::string tid = addedIds.count("vs2026") ? "vs2026" : "vs2022";
                    pushProject(tid, fs::path(p).filename().string(), p, dt, GuessLanguage(fs::path(p).parent_path(), fs::path(p).filename().string()), "solution");
                }
            }
        }
    }

    // 11D. Disk project scan (user project roots + C:\tools + D:\ top 3 levels)
    std::vector<std::string> projRoots = {
        up + "\\source",
        up + "\\Projects",
        up + "\\Desktop",
        up + "\\Downloads",
        up + "\\Documents",
        up + "\\AndroidStudioProjects",
        "C:\\tools",
        "D:\\",
    };

    static const std::unordered_set<std::string> kSkipDirs = {
        "node_modules", ".git", ".vs", ".idea", "bin", "obj", "target", "build", "dist", "out",
        "__pycache__", ".venv", "venv", "packages", "windows", "program files", "program files (x86)",
        "steam", "steamapps", "$recycle.bin", "system volume information", "appdata"
    };

    auto scanDirForProjects = [&](const std::string& rootStr, int maxDepth) {
        if (!fs::exists(rootStr, ec)) return;
        std::vector<std::pair<fs::path, int>> stack;
        stack.emplace_back(rootStr, 0);
        size_t visited = 0;
        while (!stack.empty() && visited < 4000 && res.projects.size() < 800) {
            auto [cur, depth] = stack.back();
            stack.pop_back();
            visited++;

            bool foundMarkerHere = false;
            for (const auto& de : fs::directory_iterator(cur, fs::directory_options::skip_permission_denied, ec)) {
                std::string fn = de.path().filename().string();
                std::string fnl = util::ToLowerAscii(fn);
                if (de.is_directory(ec)) {
                    if (fnl == ".git") {
                        pushProject("git", cur.filename().string(), cur.string(),
                                    FileModTimeIso(de.path()), GuessLanguage(cur, ""), "git");
                        foundMarkerHere = true;
                    } else if (depth < maxDepth && !kSkipDirs.count(fnl) && !fnl.empty() && fnl[0] != '$') {
                        stack.emplace_back(de.path(), depth + 1);
                    }
                } else if (de.is_regular_file(ec)) {
                    std::string ext = util::ToLowerAscii(de.path().extension().string());
                    if (ext == ".sln") {
                        std::string tid = addedIds.count("vs2026") ? "vs2026" : "vs2022";
                        pushProject(tid, fn, de.path().string(), FileModTimeIso(de.path()), "C++/C#", "solution");
                        foundMarkerHere = true;
                    } else if (fnl == "cmakelists.txt") {
                        pushProject("cmake", cur.filename().string(), de.path().string(), FileModTimeIso(de.path()), "C/C++", "cmake");
                        foundMarkerHere = true;
                    } else if (fnl == "cargo.toml") {
                        pushProject("rust", cur.filename().string(), de.path().string(), FileModTimeIso(de.path()), "Rust", "cargo");
                        foundMarkerHere = true;
                    } else if (fnl == "package.json") {
                        pushProject("nodejs", cur.filename().string(), de.path().string(), FileModTimeIso(de.path()), "JavaScript/TypeScript", "npm");
                        foundMarkerHere = true;
                    } else if (fnl == "pyproject.toml") {
                        pushProject("python", cur.filename().string(), de.path().string(), FileModTimeIso(de.path()), "Python", "python");
                        foundMarkerHere = true;
                    } else if (fnl == "build.gradle" || fnl == "build.gradle.kts") {
                        pushProject("gradle", cur.filename().string(), de.path().string(), FileModTimeIso(de.path()), "Java/Kotlin", "gradle");
                        foundMarkerHere = true;
                    } else if (fnl == "project.godot") {
                        pushProject("godot", cur.filename().string(), de.path().string(), FileModTimeIso(de.path()), "GDScript", "godot");
                        foundMarkerHere = true;
                    }
                }
            }
            (void)foundMarkerHere;
        }
    };

    for (const auto& r : projRoots) {
        int depth = (r == "D:\\") ? 2 : 3;
        scanDirForProjects(r, depth);
    }

    if (progressCb) progressCb(5, 6, "Collecting RE, build & AI artifacts...");

    // ==================== 12. ARTIFACTS ====================
    std::unordered_set<std::string> seenArtifacts;
    auto pushArtifact = [&](const std::string& toolId,
                            const fs::path& p,
                            const std::string& type) {
        if (res.artifacts.size() >= 500) return;
        std::string ps = p.string();
        if (!seenArtifacts.insert(util::ToLowerAscii(ps)).second) return;
        DevArtifactInfo a;
        a.toolId = toolId;
        a.name = p.filename().string();
        a.path = ps;
        a.modified = FileModTimeIso(p);
        a.type = type;
        a.size = fs::is_regular_file(p, ec) ? fs::file_size(p, ec) : 0;
        a.suspicious = CheckDevSuspicious(db, a.name, a.path, a.matchedRule);
        res.artifacts.push_back(std::move(a));
    };

    // 12A. Direct config & history files from AI/VCS/RE tools
    const std::vector<std::tuple<std::string, std::string, std::string>> directArtifacts = {
        {"git", up + "\\.gitconfig", "Config"},
        {"claude-code", up + "\\.claude.json", "Config"},
        {"claude-code", up + "\\.claude\\settings.json", "Config"},
        {"chatgpt-codex", up + "\\.codex\\config.toml", "Config"},
        {"gemini-cli", up + "\\.gemini\\GEMINI.md", "Config"},
        {"gemini-cli", up + "\\.gemini\\settings.json", "Config"},
    };
    for (const auto& [tid, pathStr, type] : directArtifacts) {
        if (fs::exists(pathStr, ec)) pushArtifact(tid, pathStr, type);
    }

    // 12B. Scan tool-specific artifact directories (Hex-Rays/IDA, Ghidra, x64dbg, C:\tools, .claude, .codex, .gemini, .vscode/extensions)
    struct ArtDir { std::string toolId; std::string dir; std::string defaultType; int maxFiles; };
    std::vector<ArtDir> artDirs = {
        {"ida", ro + "\\Hex-Rays\\IDA Pro", "Config", 40},
        {"ghidra", ro + "\\ghidra", "Ghidra Project", 40},
        {"ghidra", la + "\\ghidra", "Ghidra Project", 40},
        {"x64dbg", "C:\\tools\\x64dbg", "Debugger Artifact", 35},
        {"claude-code", up + "\\.claude", "AI History", 40},
        {"chatgpt-codex", up + "\\.codex", "AI History", 35},
        {"gemini-cli", up + "\\.gemini", "AI Config", 35},
        {"github-copilot", up + "\\.copilot", "AI Config", 25},
        {"windsurf", ro + "\\Windsurf\\User", "Config", 25},
        {"antigravity", ro + "\\Antigravity\\User", "Config", 25},
        {"vscode", up + "\\.vscode\\extensions", "Extension", 30},
        {"gradle", up + "\\.gradle", "Cache", 20},
    };
    for (const auto& ad : artDirs) {
        if (!fs::exists(ad.dir, ec)) continue;
        int added = 0;
        for (const auto& de : fs::directory_iterator(ad.dir, fs::directory_options::skip_permission_denied, ec)) {
            if (added >= ad.maxFiles) break;
            if (de.is_regular_file(ec)) {
                std::string ext = util::ToLowerAscii(de.path().extension().string());
                std::string tp = ad.defaultType;
                if (ext == ".log") tp = "Log";
                else if (ext == ".json" || ext == ".cfg" || ext == ".ini" || ext == ".toml" || ext == ".xml") tp = "Config";
                else if (ext == ".db" || ext == ".sqlite" || ext == ".vscdb") tp = "Database";
                else if (ext == ".dmp") tp = "Memory Dump";
                pushArtifact(ad.toolId, de.path(), tp);
                added++;
            } else if (ad.defaultType == "Extension" && de.is_directory(ec)) {
                pushArtifact(ad.toolId, de.path(), "Extension");
                added++;
            }
        }
    }

    // 12C. Scan C:\tools, Downloads, Desktop, source for RE/binary/build artifacts
    for (const std::string& scanRoot : std::vector<std::string>{"C:\\tools", up + "\\Downloads", up + "\\Desktop", up + "\\source"}) {
        if (!fs::exists(scanRoot, ec)) continue;
        std::vector<std::pair<fs::path, int>> stack;
        stack.emplace_back(scanRoot, 0);
        size_t visited = 0;
        while (!stack.empty() && visited < 2000 && res.artifacts.size() < 450) {
            auto [cur, depth] = stack.back();
            stack.pop_back();
            visited++;
            for (const auto& de : fs::directory_iterator(cur, fs::directory_options::skip_permission_denied, ec)) {
                std::string fn = de.path().filename().string();
                std::string fnl = util::ToLowerAscii(fn);
                if (de.is_directory(ec)) {
                    if (depth < 2 && !kSkipDirs.count(fnl)) stack.emplace_back(de.path(), depth + 1);
                    continue;
                }
                if (!de.is_regular_file(ec)) continue;
                std::string ext = util::ToLowerAscii(de.path().extension().string());
                if (ext == ".i64" || ext == ".idb") pushArtifact("ida", de.path(), "IDA Database");
                else if (ext == ".gzf" || ext == ".gpr") pushArtifact("ghidra", de.path(), "Ghidra Project");
                else if (ext == ".dmp" || ext == ".dd64" || ext == ".dd32") pushArtifact("x64dbg", de.path(), "Memory Dump");
                else if (ext == ".rcnet") pushArtifact("reclass", de.path(), "ReClass Project");
                else if (ext == ".sys") pushArtifact("msvc", de.path(), "Kernel Driver");
                else if (ext == ".pdb") pushArtifact("msvc", de.path(), "Debug Symbols");
                else if (ext == ".vsix") pushArtifact("vscode", de.path(), "Extension");
                else if (ext == ".ahk") pushArtifact("autohotkey", de.path(), "Script");
                else if (ext == ".ct") pushArtifact("cheat-engine", de.path(), "Cheat Table");
                else if (scanRoot == "C:\\tools" && (ext == ".exe" || ext == ".py" || ext == ".java" || ext == ".txt")) {
                    pushArtifact(ext == ".java" ? "ghidra" : (ext == ".py" ? "python" : "ida"),
                                 de.path(), ext == ".exe" ? "Build Output" : "Script");
                }
            }
        }
    }

    if (progressCb) progressCb(6, 6, "Done");
    return res;
}

std::string DevToolsToJson(const std::vector<DevToolInfo>& tools) {
    std::string out = "[";
    for (size_t i = 0; i < tools.size(); ++i) {
        if (i) out += ",";
        const auto& t = tools[i];
        out += "{";
        out += "\"id\":" + util::JsonQuote(t.id) + ",";
        out += "\"name\":" + util::JsonQuote(t.name) + ",";
        out += "\"version\":" + util::JsonQuote(t.version) + ",";
        out += "\"installPath\":" + util::JsonQuote(t.installPath) + ",";
        out += "\"category\":" + util::JsonQuote(t.category) + ",";
        out += "\"exeName\":" + util::JsonQuote(t.exeName) + ",";
        if (!t.iconData.empty()) {
            out += "\"iconData\":" + util::JsonQuote(t.iconData) + ",";
        }
        out += "\"running\":" + util::JsonBool(t.running) + ",";
        out += "\"suspicious\":" + util::JsonBool(t.suspicious);
        if (!t.matchedRule.empty()) out += ",\"matchedRule\":" + util::JsonQuote(t.matchedRule);
        out += "}";
    }
    out += "]";
    return out;
}

std::string DevProjectsToJson(const std::vector<DevProjectInfo>& projects) {
    std::string out = "[";
    for (size_t i = 0; i < projects.size(); ++i) {
        if (i) out += ",";
        const auto& p = projects[i];
        out += "{";
        out += "\"toolId\":" + util::JsonQuote(p.toolId) + ",";
        out += "\"name\":" + util::JsonQuote(p.name) + ",";
        out += "\"path\":" + util::JsonQuote(p.path) + ",";
        out += "\"lastOpened\":" + util::JsonQuote(p.lastOpened) + ",";
        out += "\"language\":" + util::JsonQuote(p.language) + ",";
        out += "\"type\":" + util::JsonQuote(p.type) + ",";
        out += "\"suspicious\":" + util::JsonBool(p.suspicious);
        if (!p.matchedRule.empty()) out += ",\"matchedRule\":" + util::JsonQuote(p.matchedRule);
        out += "}";
    }
    out += "]";
    return out;
}

std::string DevArtifactsToJson(const std::vector<DevArtifactInfo>& artifacts) {
    std::string out = "[";
    for (size_t i = 0; i < artifacts.size(); ++i) {
        if (i) out += ",";
        const auto& a = artifacts[i];
        out += "{";
        out += "\"toolId\":" + util::JsonQuote(a.toolId) + ",";
        out += "\"name\":" + util::JsonQuote(a.name) + ",";
        out += "\"path\":" + util::JsonQuote(a.path) + ",";
        out += "\"modified\":" + util::JsonQuote(a.modified) + ",";
        out += "\"type\":" + util::JsonQuote(a.type) + ",";
        out += "\"size\":" + std::to_string(a.size) + ",";
        out += "\"suspicious\":" + util::JsonBool(a.suspicious);
        if (!a.matchedRule.empty()) out += ",\"matchedRule\":" + util::JsonQuote(a.matchedRule);
        out += "}";
    }
    out += "]";
    return out;
}

} // namespace cscc::scanners
