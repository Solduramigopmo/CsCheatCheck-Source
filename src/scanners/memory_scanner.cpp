// src/scanners/memory_scanner.cpp
#include "scanners/memory_scanner.h"
#include "scanners/game_scanner.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <unordered_set>

#pragma comment(lib, "psapi.lib")

namespace cscc::scanners {

namespace {

struct ModuleRange {
    uintptr_t base = 0;
    size_t size = 0;
    std::string name;
    std::string path;
    bool isValveOrSystem = false;
};

std::string GetProcExePath(HANDLE hProc) {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD sz = static_cast<DWORD>(std::size(buf));
    if (QueryFullProcessImageNameW(hProc, 0, buf, &sz)) {
        return util::WideToUtf8(std::wstring_view(buf, sz));
    }
    return {};
}

uint64_t GetProcWorkingSet(HANDLE hProc) {
    PROCESS_MEMORY_COUNTERS pmc{};
    if (GetProcessMemoryInfo(hProc, &pmc, sizeof(pmc))) {
        return static_cast<uint64_t>(pmc.WorkingSetSize);
    }
    return 0;
}

bool AddressInAnyModule(uintptr_t addr, const std::vector<ModuleRange>& mods, const ModuleRange** outMod = nullptr) {
    for (const auto& m : mods) {
        if (addr >= m.base && addr < m.base + m.size) {
            if (outMod) *outMod = &m;
            return true;
        }
    }
    return false;
}

bool IsSystemOrGameModulePath(const std::string& lowPath) {
    return lowPath.find("\\windows\\system32\\") != std::string::npos ||
           lowPath.find("\\windows\\syswow64\\") != std::string::npos ||
           lowPath.find("\\windows\\winsxs\\") != std::string::npos ||
           lowPath.find("\\program files\\windowsapps\\") != std::string::npos ||
           lowPath.find("\\counter-strike global offensive\\") != std::string::npos ||
           lowPath.find("\\steam\\") != std::string::npos;
}

// Fast ASCII lowercase in-place buffer matcher for in-memory cheat strings (CS2 + CS:GO)
struct MemSig {
    const char* cheatName;
    const char* pattern; // lowercase ASCII
    size_t len;
};

const std::vector<MemSig>& GetMemorySignatures() {
    static const std::vector<MemSig> sigs = []() {
        const std::pair<const char*, const char*> raw[] = {
            {"Neverlose",       "neverlose.cc"},
            {"Neverlose",       "neverlose_cs2"},
            {"Gamesense",       "gamesense.pub"},
            {"Gamesense",       "skeet.cc"},
            {"Aimware",         "aimware.net"},
            {"Nixware",         "nixware.cc"},
            {"Fatality",        "fatality.win"},
            {"Onetap",          "onetap.com"},
            {"Onetap",          "onetap.su"},
            {"Midnight",        "midnight.im"},
            {"Memesense",       "memesense.gg"},
            {"Interium",        "interium.ooo"},
            {"PlagueCheat",     "plaguecheat.cc"},
            {"Primordial",      "primordial.dev"},
            {"SpirtHack",       "spirthack.me"},
            {"Weave",           "weave.su"},
            {"Legendware",      "legendware.pw"},
            {"Rawetrip",        "rawetrip.com"},
            {"SharkHack",       "sharkhack"},
            {"Osiris Cheat",    "osiris.dll"},
            {"ExLoader",        "exloader.net"},
            {"VRedux",          "vredux.cc"},
            {"XONE Cheat",      "xone.fun"},
            {"Baimless",        "baimless.xyz"},
            {"Inuria",          "iniuria.us"},
            {"Pellix",          "pellix.xyz"},
            {"Predator.systems","predator.systems"},
            {"Compkiller",      "compkiller.net"},
            {"VanityCheats",    "vanitycheats.xyz"},
            {"Cheat Config",    "aimbot_fov_circle"},
            {"Cheat Config",    "triggerbot_delay"},
            {"Cheat Config",    "chams_invisible"},
            {"Cheat Config",    "glow_esp_enabled"},
            {"Cheat Config",    "esp_skeleton_color"},
            {"Cheat Config",    "antiaim_pitch"},
            {"Cheat Config",    "ragebot_hitchance"},
            {"Cheat Config",    "legitbot_smooth"},
            {"ManualMap",       "manualmap_stub"},
        };
        std::vector<MemSig> out;
        out.reserve(std::size(raw));
        for (const auto& [name, pat] : raw) {
            out.push_back({name, pat, std::strlen(pat)});
        }
        return out;
    }();
    return sigs;
}

bool ValidatePeHeader(const unsigned char* buf, size_t len) {
    if (len < 0x100 || buf[0] != 'M' || buf[1] != 'Z') return false;
    uint32_t e_lfanew = 0;
    std::memcpy(&e_lfanew, buf + 0x3C, sizeof(e_lfanew));
    if (e_lfanew < 0x40 || e_lfanew + 4 > len) return false;
    return buf[e_lfanew] == 'P' && buf[e_lfanew + 1] == 'E' && buf[e_lfanew + 2] == 0 && buf[e_lfanew + 3] == 0;
}

void InspectSingleGame(const RunningGameInfo& game,
                       const core::DetectionDatabase& db,
                       std::atomic<bool>& cancelFlag,
                       const MemoryScanCallbacks& cb,
                       uint64_t& progressProcessed,
                       uint64_t progressTotal,
                       std::unordered_set<std::string>& emittedKeys) {
    const std::string gameTag = game.isCsGo ? "CS:GO" : "CS2";
    auto emitUnique = [&](const MemoryProcessItem& item) {
        std::string key = util::ToLowerAscii(item.name + "|" + item.detectionReason + "|" + std::to_string(item.pid));
        if (emittedKeys.insert(key).second && cb.onItem) {
            cb.onItem(item);
        }
    };

    util::UniqueHandle hProc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, game.pid));
    if (!hProc.valid()) return;

    // 1. Enumerate ALL loaded modules (TH32CS_SNAPMODULE32 handles 32-bit WOW64 csgo.exe too!)
    std::vector<ModuleRange> mods;
    {
        util::UniqueHandle modSnap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, game.pid));
        if (modSnap.valid()) {
            MODULEENTRY32W me{};
            me.dwSize = sizeof(me);
            if (Module32FirstW(modSnap.get(), &me)) {
                do {
                    if (cancelFlag.load()) return;
                    std::string modName = util::WideToUtf8(me.szModule);
                    std::string modPath = util::WideToUtf8(me.szExePath);
                    std::string lowPath = util::ToLowerAscii(modPath);

                    ModuleRange mr;
                    mr.base = reinterpret_cast<uintptr_t>(me.modBaseAddr);
                    mr.size = static_cast<size_t>(me.modBaseSize);
                    mr.name = modName;
                    mr.path = modPath;
                    mr.isValveOrSystem = IsSystemOrGameModulePath(lowPath);
                    mods.push_back(mr);

                    auto m = db.MatchProcessOrModule(modName, modPath);
                    bool inUserDir = (lowPath.find("\\temp\\") != std::string::npos ||
                                      lowPath.find("\\downloads\\") != std::string::npos ||
                                      lowPath.find("\\desktop\\") != std::string::npos ||
                                      lowPath.find("\\appdata\\") != std::string::npos);
                    if (m.suspicious) {
                        emitUnique({modName, static_cast<uint64_t>(me.modBaseSize),
                                    "Module (" + gameTag + ")", game.pid, "Matched: " + m.rule});
                    } else if (inUserDir && !util::IsFileDigitallySigned(me.szExePath)) {
                        emitUnique({modName, static_cast<uint64_t>(me.modBaseSize),
                                    "Unsigned Module (" + gameTag + ")", game.pid,
                                    "Unsigned DLL loaded from " + modPath});
                    }
                } while (Module32NextW(modSnap.get(), &me));
            }
        }
    }

    progressProcessed += 5;
    if (cb.onProgress) cb.onProgress((std::min)(progressProcessed, progressTotal), progressTotal);

    // 2. Collect committed MEM_PRIVATE / MEM_MAPPED regions to scan
    struct ScanRegion {
        uintptr_t base = 0;
        size_t size = 0;
        DWORD protect = 0;
        DWORD type = 0;
    };
    std::vector<ScanRegion> regions;
    {
        MEMORY_BASIC_INFORMATION mbi{};
        uintptr_t addr = 0;
        const uintptr_t maxAddr = game.isWow64 ? 0xFFFF0000ULL : 0x00007FFFFFFF0000ULL;
        while (!cancelFlag.load() && addr < maxAddr &&
               VirtualQueryEx(hProc.get(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
            uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            if (next <= addr) break;
            addr = next;

            if (mbi.State != MEM_COMMIT) continue;
            if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) continue;
            bool isReadable = (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                              PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
            if (!isReadable) continue;

            // Focus on MEM_PRIVATE (manual-mapped cheats, heap configs) & executable MEM_MAPPED
            bool isExec = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
            if (mbi.Type == MEM_PRIVATE || (mbi.Type == MEM_MAPPED && isExec)) {
                if (mbi.RegionSize >= 4096 && mbi.RegionSize <= 32 * 1024 * 1024) {
                    regions.push_back({reinterpret_cast<uintptr_t>(mbi.BaseAddress), mbi.RegionSize, mbi.Protect, mbi.Type});
                }
            }
        }
    }

    // 3. Scan regions for manual-mapped PE headers & cheat memory strings
    const auto& sigs = GetMemorySignatures();
    constexpr size_t kChunk = 256 * 1024;
    std::vector<unsigned char> buf(kChunk);
    std::vector<char> lowerBuf(kChunk);
    int peHits = 0;
    int sigHits = 0;
    size_t totalScannedBytes = 0;
    constexpr size_t kMaxTotalBytes = 192 * 1024 * 1024; // cap at 192 MB for snappy 2-4s completion

    const size_t regCount = regions.size();
    for (size_t ri = 0; ri < regCount; ++ri) {
        if (cancelFlag.load()) return;
        const auto& reg = regions[ri];
        bool isExec = (reg.protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;

        // 3a. Manual-mapped PE detection in executable private memory
        if (isExec && reg.type == MEM_PRIVATE && peHits < 8) {
            unsigned char hdr[512]{};
            SIZE_T got = 0;
            if (ReadProcessMemory(hProc.get(), reinterpret_cast<LPCVOID>(reg.base), hdr, sizeof(hdr), &got) && got >= 256) {
                if (ValidatePeHeader(hdr, got)) {
                    char addrStr[96];
                    std::snprintf(addrStr, sizeof(addrStr), "Manual-mapped PE @ 0x%llX (%zu KB)",
                                  static_cast<unsigned long long>(reg.base), reg.size / 1024);
                    emitUnique({"[Manual-Mapped PE]", static_cast<uint64_t>(reg.size),
                                "Injected PE (" + gameTag + ")", game.pid, addrStr});
                    ++peHits;
                }
            }
        }

        // 3b. In-memory signature string scan (prioritize executable regions + modest RW regions <= 4MB)
        if ((isExec || reg.size <= 4 * 1024 * 1024) && totalScannedBytes < kMaxTotalBytes && sigHits < 25) {
            size_t off = 0;
            while (off < reg.size && totalScannedBytes < kMaxTotalBytes && !cancelFlag.load()) {
                size_t toRead = (std::min)(kChunk, reg.size - off);
                SIZE_T got = 0;
                if (!ReadProcessMemory(hProc.get(), reinterpret_cast<LPCVOID>(reg.base + off), buf.data(), toRead, &got) || got < 16) {
                    break;
                }
                totalScannedBytes += got;
                for (size_t k = 0; k < got; ++k) {
                    unsigned char c = buf[k];
                    lowerBuf[k] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : static_cast<char>(c);
                }
                const char* begin = lowerBuf.data();
                const char* end = begin + got;
                for (const auto& sig : sigs) {
                    auto it = std::search(begin, end, sig.pattern, sig.pattern + sig.len);
                    if (it != end) {
                        char detail[128];
                        std::snprintf(detail, sizeof(detail), "Pattern \"%s\" @ 0x%llX",
                                      sig.pattern, static_cast<unsigned long long>(reg.base + off + (it - begin)));
                        emitUnique({sig.cheatName, static_cast<uint64_t>(reg.size),
                                    "Memory Pattern (" + gameTag + ")", game.pid, detail});
                        ++sigHits;
                        break;
                    }
                }
                off += (got > 64) ? (got - 64) : got;
            }
        }

        if (cb.onProgress && (ri % 12 == 0 || ri + 1 == regCount)) {
            uint64_t stepPct = progressProcessed + (regCount ? ((ri + 1) * 65ULL) / regCount : 65ULL);
            cb.onProgress((std::min)(stepPct, progressTotal), progressTotal);
        }
    }
    progressProcessed += 65;

    // 4. Thread Start Address + Unbacked RIP/EIP + Hardware Breakpoint (DR0..DR3) check
    // Mirrors original sub_1405AD4C0 and sub_1405AFF10 — extended to support BOTH x64 CS2 and x86 WOW64 CS:GO!
    using FnNtQueryInformationThread = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    auto pNtQIT = reinterpret_cast<FnNtQueryInformationThread>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));

    util::UniqueHandle thSnap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (thSnap.valid()) {
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        int hwbpHits = 0;
        int unbackedThreadHits = 0;

        if (Thread32First(thSnap.get(), &te)) {
            do {
                if (cancelFlag.load()) return;
                if (te.th32OwnerProcessID != game.pid) continue;

                util::UniqueHandle hTh(OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                                                  FALSE, te.th32ThreadID));
                if (!hTh.valid()) continue;

                // 4a. Check Win32 start address (NtQueryInformationThread class 9)
                if (pNtQIT && unbackedThreadHits < 6) {
                    uintptr_t startAddr = 0;
                    ULONG retLen = 0;
                    if (pNtQIT(hTh.get(), 9 /*ThreadQuerySetWin32StartAddress*/, &startAddr, sizeof(startAddr), &retLen) >= 0 &&
                        startAddr != 0) {
                        if (!mods.empty() && !AddressInAnyModule(startAddr, mods)) {
                            MEMORY_BASIC_INFORMATION tmbi{};
                            if (VirtualQueryEx(hProc.get(), reinterpret_cast<LPCVOID>(startAddr), &tmbi, sizeof(tmbi)) == sizeof(tmbi) &&
                                tmbi.Type == MEM_PRIVATE) {
                                char detail[128];
                                std::snprintf(detail, sizeof(detail), "TID %lu unbacked start @ 0x%llX",
                                              te.th32ThreadID, static_cast<unsigned long long>(startAddr));
                                emitUnique({"[Unbacked Thread]", static_cast<uint64_t>(tmbi.RegionSize),
                                            "Thread Injection (" + gameTag + ")", game.pid, detail});
                                ++unbackedThreadHits;
                            }
                        }
                    }
                }

                // 4b. Check Hardware Breakpoints (DR0..DR3 / DR7) for both x64 CS2 and WOW64 x86 CS:GO
                if (hwbpHits < 4 && SuspendThread(hTh.get()) != static_cast<DWORD>(-1)) {
                    if (game.isWow64) {
                        WOW64_CONTEXT wctx{};
                        wctx.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS | WOW64_CONTEXT_CONTROL;
                        if (Wow64GetThreadContext(hTh.get(), &wctx)) {
                            DWORD drs[4] = {wctx.Dr0, wctx.Dr1, wctx.Dr2, wctx.Dr3};
                            for (int di = 0; di < 4; ++di) {
                                bool enabled = ((wctx.Dr7 >> (di * 2)) & 1) != 0;
                                bool execBp = ((wctx.Dr7 >> (16 + di * 4)) & 3) == 0;
                                if (enabled && execBp && drs[di] != 0) {
                                    const ModuleRange* mod = nullptr;
                                    if (AddressInAnyModule(drs[di], mods, &mod)) {
                                        char detail[128];
                                        std::snprintf(detail, sizeof(detail), "hwbp_hook: TID %lu DR%d=0x%08lX (%s)",
                                                      te.th32ThreadID, di, drs[di], mod ? mod->name.c_str() : "unknown");
                                        emitUnique({"[HWBP Hook]", 0, "Debug Register (" + gameTag + ")", game.pid, detail});
                                        ++hwbpHits;
                                        break;
                                    }
                                }
                            }
                        }
                    } else {
                        CONTEXT ctx{};
                        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS | CONTEXT_CONTROL;
                        if (GetThreadContext(hTh.get(), &ctx)) {
                            DWORD64 drs[4] = {ctx.Dr0, ctx.Dr1, ctx.Dr2, ctx.Dr3};
                            for (int di = 0; di < 4; ++di) {
                                bool enabled = ((ctx.Dr7 >> (di * 2)) & 1) != 0;
                                bool execBp = ((ctx.Dr7 >> (16 + di * 4)) & 3) == 0;
                                if (enabled && execBp && drs[di] != 0) {
                                    const ModuleRange* mod = nullptr;
                                    if (AddressInAnyModule(static_cast<uintptr_t>(drs[di]), mods, &mod)) {
                                        char detail[128];
                                        std::snprintf(detail, sizeof(detail), "hwbp_hook: TID %lu DR%d=0x%llX (%s)",
                                                      te.th32ThreadID, di, static_cast<unsigned long long>(drs[di]),
                                                      mod ? mod->name.c_str() : "unknown");
                                        emitUnique({"[HWBP Hook]", 0, "Debug Register (" + gameTag + ")", game.pid, detail});
                                        ++hwbpHits;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    ResumeThread(hTh.get());
                }
            } while (Thread32Next(thSnap.get(), &te));
        }
    }

    progressProcessed += 15;
    if (cb.onProgress) cb.onProgress((std::min)(progressProcessed, progressTotal), progressTotal);
}

} // namespace

bool RunMemoryScan(const core::DetectionDatabase& db,
                   std::atomic<bool>& cancelFlag,
                   const MemoryScanCallbacks& cb) {
    // Require either CS2 (cs2.exe) OR CS:GO (csgo.exe) to be running
    auto games = FindAllRunningGames();
    if (games.empty()) {
        if (cb.onNoGame) cb.onNoGame();
        return false;
    }

    const uint64_t totalUnits = static_cast<uint64_t>(games.size()) * 85ULL + 15ULL;
    uint64_t processed = 0;
    if (cb.onProgress) cb.onProgress(2, totalUnits);

    std::unordered_set<std::string> emittedKeys;

    // 1. Deep-inspect every running CS2 / CS:GO game process
    for (const auto& game : games) {
        if (cancelFlag.load()) return true;
        InspectSingleGame(game, db, cancelFlag, cb, processed, totalUnits, emittedKeys);
    }

    if (cancelFlag.load()) return true;

    // 2. Also scan all running external processes for known cheats / loaders / injectors
    util::UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (snap.valid()) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap.get(), &pe)) {
            do {
                if (cancelFlag.load()) return true;
                if (pe.th32ProcessID <= 4) continue;
                std::string name = util::WideToUtf8(pe.szExeFile);
                std::string path;
                uint64_t mem = 0;
                util::UniqueHandle hp(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID));
                if (hp.valid()) {
                    path = GetProcExePath(hp.get());
                    mem = GetProcWorkingSet(hp.get());
                }
                auto m = db.MatchProcessOrModule(name, path);
                if (m.suspicious) {
                    std::string key = util::ToLowerAscii(name + "|" + m.rule + "|" + std::to_string(pe.th32ProcessID));
                    if (emittedKeys.insert(key).second && cb.onItem) {
                        cb.onItem({name, mem, "External Process", pe.th32ProcessID, "Matched: " + m.rule});
                    }
                }
            } while (Process32NextW(snap.get(), &pe));
        }
    }

    if (cb.onProgress) cb.onProgress(totalUnits, totalUnits);
    return true;
}

} // namespace cscc::scanners
