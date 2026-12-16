// src/util/detection_db.cpp
#include "util/detection_db.h"
#include "util/json_util.h"

namespace cscc::core {

void DetectionDatabase::LoadOfflineDefaults() {
    suspiciousDomains_ = {
        "unknowncheats.me", "unkn0wncheats.me", "mpgh.net", "neverlose.cc", "gamesense.pub",
        "skeet.cc", "aimware.net", "fatality.win", "primordial.dev", "onetap.com",
        "nixware.cc", "midnight.im", "iniuria.us", "memesense.gg", "plaguecheat.cc",
        "legendware.pw", "interium.ooo", "exloader.net", "myhacks.store", "gamebreaker.ru",
        "insanitycheats.com", "100cheats.ru", "cheater.world", "hells-hack.com", "cheatermad.com",
        "420cheats.com", "millex.xyz", "boohack.ru", "elitehacks.ru", "box-cheat.ru",
        "novamacro", "securecheats", "darkaim", "invision.gg", "cosmocheats",
        "skycheats.com", "kitchenhack.ru", "extrimhack.ru", "botmek.ru", "aimstar",
        "cheatengine.org", "guidedhacking.com", "yougame.biz", "lolz.live", "blast.hk",
        "xone.fun", "spirthack.me", "undetek.com", "dragonburn",
        "kernel-bypass.io", "cheat-forum.xyz", "dma-cheats", "clutch-solution.com", "lone-dma",
        "kmbox", "makcu", "ferrum-dma"
    };

    // Exact filename matches (zero false positives on unrelated system/project files!)
    exactFileNames_ = {
        {"run.bat", "Suspicious launcher script (run.bat)"},
        {"inject.exe", "DLL Injector"},
        {"injector.exe", "DLL Injector"},
        {"xenos.exe", "DLL Injector (Xenos)"},
        {"xenos64.exe", "DLL Injector (Xenos x64)"},
        {"extreme injector v3.exe", "DLL Injector (Extreme Injector)"},
        {"kdmapper.exe", "Kernel Driver Mapper (kdmapper)"},
        {"kdu.exe", "Kernel Driver Utility (KDU)"},
        {"osiris.dll", "CS2/CSGO Cheat (Osiris)"},
        {"neverlose.exe", "CS2 Cheat (Neverlose)"},
        {"neverlose_loader.exe", "CS2 Cheat Loader (Neverlose)"},
        {"nixware.exe", "CS2 Cheat (Nixware)"},
        {"midnight.exe", "CS2 Cheat (Midnight)"},
        {"aimware.exe", "CS2 Cheat (Aimware)"},
        {"fatality.exe", "CS2 Cheat (Fatality)"},
        {"primordial.exe", "CS2 Cheat (Primordial)"},
        {"memesense.exe", "CS2 Cheat (Memesense)"},
        {"iniuria.exe", "CS2 Cheat (Iniuria)"},
        {"interium.exe", "CS2 Cheat (Interium)"},
        {"exloader.exe", "Cheat Loader (ExLoader)"},
        {"plaguecheat.exe", "CS2 Cheat (PlagueCheat)"},
        {"undetek.exe", "CS2 Cheat (Undetek)"},
        {"dragonburn.exe", "CS2 Cheat (DragonBurn)"},
        {"aimstar.exe", "CS2 External Cheat (AimStar)"},
        {"pcileech.exe", "DMA Memory Tool (PCILeech)"},
        {"vmm.dll", "DMA VMM Library (MemProcFS)"},
        {"leechcore.dll", "DMA Library (LeechCore)"},
        {"cheatengine-x86_64.exe", "Memory Editor (Cheat Engine)"},
        {"cheatengine-i386.exe", "Memory Editor (Cheat Engine)"},
        {"processhacker.exe", "Process Inspection Tool (Process Hacker)"},
        {"systeminformer.exe", "Process Inspection Tool (System Informer)"},
        {"reclass.net.exe", "Memory Class Reconstruction (ReClass.NET)"},
        {"scyllahide.dll", "Anti-Anti-Debug (ScyllaHide)"},
        {"spoofer.exe", "HWID/Device Spoofer"},
        {"vacbypass.exe", "VAC Bypass Tool"},
        {"vac_bypass.exe", "VAC Bypass Tool"},
        {"botmek.exe", "Macro Tool (BotMek)"},
        {"keyran.exe", "Macro Tool (Keyran)"}
    };

    // High-signal filename-only substrings (checked ONLY on executable/library/script filenames!)
    fileNameSubstrings_ = {
        {"neverlose", "CS2 Cheat (Neverlose)"},
        {"gamesense", "CS2 Cheat (Gamesense/Skeet)"},
        {"aimware", "CS2 Cheat (Aimware)"},
        {"nixware", "CS2 Cheat (Nixware)"},
        {"fatality", "CS2 Cheat (Fatality)"},
        {"primordial", "CS2 Cheat (Primordial)"},
        {"memesense", "CS2 Cheat (Memesense)"},
        {"iniuria", "CS2 Cheat (Iniuria)"},
        {"interium", "CS2 Cheat (Interium)"},
        {"exloader", "Cheat Loader (ExLoader)"},
        {"plaguecheat", "CS2 Cheat (PlagueCheat)"},
        {"undetek", "CS2 Cheat (Undetek)"},
        {"dragonburn", "CS2 Cheat (DragonBurn)"},
        {"aimstar", "CS2 External Cheat (AimStar)"},
        {"wallhack", "Wallhack Artifact"},
        {"aimbot", "Aimbot Artifact"},
        {"triggerbot", "Triggerbot Artifact"},
        {"spinbot", "Spinbot Artifact"},
        {"bhop_script", "Bhop Script"},
        {"vac_bypass", "VAC Bypass Tool"},
        {"vacbypass", "VAC Bypass Tool"},
        {"kdmapper", "Kernel Driver Mapper (kdmapper)"},
        {"extremeinjector", "DLL Injector (Extreme Injector)"},
        {"extreme injector", "DLL Injector (Extreme Injector)"},
        {"cheatengine", "Memory Editor (Cheat Engine)"},
        {"cheat-engine", "Memory Editor (Cheat Engine)"},
        {"scyllahide", "Anti-Anti-Debug (ScyllaHide)"},
        {"kmbox", "Hardware Aimbot Device (KMBox)"},
        {"makcu", "Hardware Mouse Spoofer (Makcu)"},
        {"pcileech", "DMA Memory Tool (PCILeech)"},
        {"leechcore", "DMA Library (LeechCore)"},
        {"memprocfs", "DMA Memory Analysis (MemProcFS)"},
        {"esp_overlay", "ESP Overlay"},
        {"cs2_external", "CS2 External Cheat"},
        {"cs2_internal", "CS2 Internal Cheat"},
        {"cs2_cheat", "CS2 Cheat Artifact"},
        {"recoil_macro", "No-Recoil Macro"},
        {"bloody_macro", "Bloody Macro"}
    };

    // Curated suspicious directory path indicators (specific cheat config/install folders)
    pathPatterns_ = {
        {"\\neverlose\\", "Neverlose folder"},
        {"\\nixware\\", "Nixware folder"},
        {"\\midnight\\", "Midnight folder"},
        {"\\aimware\\", "Aimware folder"},
        {"\\memesense\\", "Memesense folder"},
        {"\\exloader\\", "ExLoader folder"},
        {"\\interium\\", "Interium folder"},
        {"\\plaguecheat\\", "PlagueCheat folder"},
        {"\\fatality\\", "Fatality folder"},
        {"\\primordial\\", "Primordial folder"},
        {"\\iniuria\\", "Iniuria folder"},
        {"\\undetek\\", "Undetek folder"},
        {"\\pcileech\\", "PCILeech DMA folder"},
        {"\\kdmapper\\", "kdmapper folder"}
    };

    processPatterns_ = fileNameSubstrings_;
    processPatterns_.insert(processPatterns_.end(), {
        {"processhacker", "Process Inspection Tool (Process Hacker)"},
        {"systeminformer", "Process Inspection Tool (System Informer)"},
        {"reclass", "Memory Inspector (ReClass)"},
        {"x64dbg", "Debugger (x64dbg)"},
        {"x32dbg", "Debugger (x32dbg)"},
        {"ollydbg", "Debugger (OllyDbg)"},
        {"ida64", "Disassembler (IDA Pro)"},
        {"ida.exe", "Disassembler (IDA Pro)"},
        {"ghidra", "Disassembler (Ghidra)"},
        {"dnspy", ".NET Decompiler (dnSpy)"},
        {"httpdebugger", "Traffic Inspector (HTTP Debugger)"},
        {"fiddler", "Traffic Inspector (Fiddler)"},
        {"wireshark", "Packet Analyzer (Wireshark)"},
        {"autohotkey", "Automation/Macro (AutoHotkey)"},
        {"botmek", "Macro Tool (BotMek)"},
        {"keyran", "Macro Tool (Keyran)"}
    });

    devProjectPatterns_ = {
        {"aimbot", "Aimbot source project"},
        {"wallhack", "Wallhack source project"},
        {"triggerbot", "Triggerbot source project"},
        {"cs2-cheat", "CS2 cheat project"},
        {"cs2_cheat", "CS2 cheat project"},
        {"gamehack", "Game hacking project"},
        {"anticheat", "Anti-cheat research/bypass project"},
        {"acbypass", "Anti-cheat bypass project"},
        {"vacbypass", "VAC bypass project"},
        {"injector", "DLL injection project"},
        {"manualmap", "Manual PE mapping project"},
        {"kdmapper", "Kernel driver mapping project"},
        {"imgui-overlay", "Overlay rendering project"},
        {"memoryscanner", "Memory scanning project"},
        {"cs2-dumper", "CS2 offset dumper project"},
        {"driverproject", "Kernel driver project"}
    };

    usbRules_ = {
        {"0403", "601F", "FTDI FT601 USB 3.0 Bridge (DMA Card)", false, true},
        {"0403", "601E", "FTDI FT600 USB 3.0 Bridge (DMA Card)", false, true},
        {"10EE", "",     "Xilinx FPGA / PCIe DMA Device", false, true},
        {"1A86", "7523", "CH340 Serial Bridge (KMBox / Arduino)", false, true},
        {"1A86", "55D4", "CH9102 Serial Bridge (KMBox / Makcu)", false, true},
        {"10C4", "EA60", "CP210x UART Bridge (KMBox / ESP32)", false, true},
        {"2341", "",     "Arduino Microcontroller (HID Spoof Capable)", false, true},
        {"2A03", "",     "Arduino.org Microcontroller", false, true},
        {"16C0", "0483", "PJRC Teensy (HID Spoof Capable)", false, true},
        {"16C0", "0486", "PJRC Teensy RawHID", false, true},
        {"2E8A", "",     "Raspberry Pi Pico RP2040 (HID Spoof Capable)", false, true},
        {"DEAD", "BEEF", "Spoofed/Custom USB VID:PID (DEAD:BEEF)", false, true},
        {"0FD9", "",     "Elgato Capture Card", true, false},
        {"07CA", "",     "AVerMedia Capture Card", true, false},
        {"2935", "",     "Magewell Capture Card", true, false},
        {"1E4E", "",     "USB Video Capture Device", true, false},
        {"534D", "2109", "MacroSilicon HDMI Capture Card", true, false},
        {"1532", "0E03", "Razer Ripsaw Capture Card", true, false}
    };
}

DetectionMatch DetectionDatabase::MatchFileNameOrPath(std::string_view name, std::string_view fullPath, bool isDir) const {
    if (isDir) return {}; // Do not flag directories themselves as suspicious files
    std::string ln = util::ToLowerAscii(name);

    // 1. Exact filename match (highest precision — zero false positives!)
    for (const auto& [exact, rule] : exactFileNames_) {
        if (ln == exact) return {true, 1, rule};
    }

    // 2. Check filename substrings ONLY for executable / library / script / config / archive extensions
    auto dot = ln.rfind('.');
    if (dot != std::string::npos) {
        std::string_view ext(ln.data() + dot, ln.size() - dot);
        bool interestingExt = (ext == ".exe" || ext == ".dll" || ext == ".sys" || ext == ".bat" ||
                               ext == ".cmd" || ext == ".ps1" || ext == ".ahk" || ext == ".lua" ||
                               ext == ".asi" || ext == ".zip" || ext == ".rar" || ext == ".7z" ||
                               ext == ".cfg" || ext == ".ini");
        if (interestingExt) {
            for (const auto& [pat, rule] : fileNameSubstrings_) {
                if (ln.find(pat) != std::string::npos) {
                    return {true, 1, rule};
                }
            }
        }
    }

    // 3. Curated explicit cheat directory path match (only for executable/config files inside)
    if (!fullPath.empty() && dot != std::string::npos) {
        std::string_view ext(ln.data() + dot, ln.size() - dot);
        if (ext == ".exe" || ext == ".dll" || ext == ".sys" || ext == ".cfg" || ext == ".lua") {
            std::string lp = util::ToLowerAscii(fullPath);
            for (const auto& [ppat, rule] : pathPatterns_) {
                if (lp.find(ppat) != std::string::npos) {
                    return {true, 1, rule};
                }
            }
        }
    }

    return {};
}

DetectionMatch DetectionDatabase::MatchProcessOrModule(std::string_view name, std::string_view path) const {
    std::string ln = util::ToLowerAscii(name);
    for (const auto& [exact, rule] : exactFileNames_) {
        if (ln == exact) return {true, 1, rule};
    }
    for (const auto& [pat, rule] : processPatterns_) {
        if (ln.find(pat) != std::string::npos) {
            return {true, 1, rule};
        }
    }
    if (!path.empty()) {
        std::string lp = util::ToLowerAscii(path);
        for (const auto& [ppat, rule] : pathPatterns_) {
            if (lp.find(ppat) != std::string::npos) return {true, 1, rule};
        }
    }
    return {};
}

DetectionMatch DetectionDatabase::MatchDomainOrUrl(std::string_view urlOrHost) const {
    std::string low = util::ToLowerAscii(urlOrHost);
    for (const auto& dom : suspiciousDomains_) {
        if (low.find(dom) != std::string::npos) {
            return {true, 1, "Suspicious domain: " + dom};
        }
    }
    return {};
}

DetectionMatch DetectionDatabase::MatchDevProject(std::string_view name, std::string_view path) const {
    std::string ln = util::ToLowerAscii(name);
    std::string lp = util::ToLowerAscii(path);
    for (const auto& [pat, rule] : devProjectPatterns_) {
        if (ln.find(pat) != std::string::npos || lp.find(pat) != std::string::npos) {
            return {true, 1, rule};
        }
    }
    return {};
}

const UsbThreatRule* DetectionDatabase::MatchUsbDevice(std::string_view vid, std::string_view pid, std::string_view desc) const {
    std::string lv = util::ToLowerAscii(vid);
    std::string lp = util::ToLowerAscii(pid);
    for (const auto& r : usbRules_) {
        if (util::ToLowerAscii(r.vid) == lv && (r.pid.empty() || util::ToLowerAscii(r.pid) == lp)) {
            return &r;
        }
    }
    std::string ld = util::ToLowerAscii(desc);
    if (ld.find("capture") != std::string::npos || ld.find("elgato") != std::string::npos || ld.find("avermedia") != std::string::npos) {
        static const UsbThreatRule kGenericCap{"", "", "Video Capture Device", true, false};
        return &kGenericCap;
    }
    if (ld.find("kmbox") != std::string::npos || ld.find("makcu") != std::string::npos || ld.find("arduino") != std::string::npos || ld.find("teensy") != std::string::npos) {
        static const UsbThreatRule kGenericHid{"", "", "HID / Serial Hardware Device", false, true};
        return &kGenericHid;
    }
    return nullptr;
}

std::string DetectionDatabase::BuildSummaryJson() const {
    return "{\"mode\":\"offline_standalone\",\"version\":\"2.8.3.0-local\","
           "\"domains\":" + std::to_string(suspiciousDomains_.size()) + ","
           "\"signatures\":" + std::to_string(CatalogNameCount() + processPatterns_.size()) + ","
           "\"usbRules\":" + std::to_string(usbRules_.size()) + "}";
}

} // namespace cscc::core
