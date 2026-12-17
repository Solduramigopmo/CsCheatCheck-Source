// src/scanners/system_info.cpp
#include "scanners/system_info.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <dxgi.h>
#include <intrin.h>
#include <setupapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdio>
#include <sstream>

#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "setupapi.lib")

namespace cscc::scanners {

namespace {

bool DetectVirtualMachine(const std::string& boardVendor, const std::string& boardProduct) {
    int cpuInfo[4]{};
    __cpuid(cpuInfo, 1);
    bool hvPresent = (cpuInfo[2] & (1 << 31)) != 0;
    if (hvPresent) {
        int hvInfo[4]{};
        __cpuid(hvInfo, 0x40000000);
        char vendor[13]{};
        std::memcpy(vendor + 0, &hvInfo[1], 4);
        std::memcpy(vendor + 4, &hvInfo[2], 4);
        std::memcpy(vendor + 8, &hvInfo[3], 4);
        std::string v = util::ToLowerAscii(vendor);
        // Hyper-V on Windows host sets "Microsoft Hv" even on bare metal with VBS/WSL2,
        // so only flag known guest hypervisors or VM BIOS strings.
        if (v.find("vmware") != std::string::npos ||
            v.find("vbox") != std::string::npos ||
            v.find("kvm") != std::string::npos ||
            v.find("xen") != std::string::npos ||
            v.find("qemu") != std::string::npos) {
            return true;
        }
    }
    std::string combined = util::ToLowerAscii(boardVendor + " " + boardProduct);
    return combined.find("vmware") != std::string::npos ||
           combined.find("virtualbox") != std::string::npos ||
           combined.find("qemu") != std::string::npos ||
           combined.find("innotek") != std::string::npos ||
           combined.find("parallels") != std::string::npos ||
           combined.find("bochs") != std::string::npos;
}

std::string DetectGpuString() {
    IDXGIFactory* factory = nullptr;
    if (SUCCEEDED(CreateDXGIFactory(__uuidof(IDXGIFactory), reinterpret_cast<void**>(&factory))) && factory) {
        IDXGIAdapter* adapter = nullptr;
        std::string bestName;
        SIZE_T bestVram = 0;
        for (UINT i = 0; factory->EnumAdapters(i, &adapter) != DXGI_ERROR_NOT_FOUND; ++i) {
            DXGI_ADAPTER_DESC desc{};
            if (SUCCEEDED(adapter->GetDesc(&desc))) {
                std::string name = util::WideToUtf8(desc.Description);
                if (util::ToLowerAscii(name).find("microsoft basic") == std::string::npos) {
                    if (desc.DedicatedVideoMemory >= bestVram || bestName.empty()) {
                        bestVram = desc.DedicatedVideoMemory;
                        bestName = name;
                    }
                }
            }
            adapter->Release();
        }
        factory->Release();
        if (!bestName.empty()) {
            return bestName;
        }
    }
    DISPLAY_DEVICEW dd{};
    dd.cb = sizeof(dd);
    if (EnumDisplayDevicesW(nullptr, 0, &dd, 0)) {
        return util::WideToUtf8(dd.DeviceString);
    }
    return "Unknown GPU";
}

} // namespace

SystemInfoData CollectSystemInfo() {
    SystemInfoData info;

    // OS
    std::string prod = util::GetRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductName");
    std::string disp = util::GetRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"DisplayVersion");
    std::string build = util::GetRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuild");
    DWORD ubr = 0;
    util::GetRegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"UBR", ubr);
    int buildNum = build.empty() ? 0 : std::atoi(build.c_str());
    if (buildNum >= 22000) {
        auto pos = prod.find("Windows 10");
        if (pos != std::string::npos) prod.replace(pos, 10, "Windows 11");
    }
    info.os = prod;
    if (!disp.empty()) info.os += " " + disp;

    // Install Date
    DWORD installTs = 0;
    if (util::GetRegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate", installTs)) {
        info.osInstallDate = util::UnixSecondsToIsoString(static_cast<int64_t>(installTs));
    }

    // RAM (matches original "15 GB" integer floor display)
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        unsigned long long totalGb = ms.ullTotalPhys / (1024ULL * 1024ULL * 1024ULL);
        info.ram = std::to_string(totalGb) + " GB";
    }

    // CPU
    info.cpu = util::GetRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString");
    while (!info.cpu.empty() && info.cpu.back() == ' ') info.cpu.pop_back();

    // GPU
    info.gpu = DetectGpuString();

    // Motherboard (matches original crisp single-line board identifier like "MS-7C96")
    std::string mfr = util::GetRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardManufacturer");
    std::string board = util::GetRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardProduct");
    if (!board.empty()) {
        // Extract concise model token inside parentheses if present (e.g., "A520M-A PRO (MS-7C96)" -> "MS-7C96")
        auto lp = board.rfind('(');
        auto rp = board.rfind(')');
        if (lp != std::string::npos && rp != std::string::npos && rp > lp + 1) {
            info.motherboard = board.substr(lp + 1, rp - lp - 1);
        } else {
            info.motherboard = board;
        }
    } else {
        info.motherboard = mfr;
    }

    // Drives — pipe-delimited format expected by frontend: "C:|NTFS|Label|freeGB|totalGB"
    wchar_t driveBuf[512]{};
    DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(driveBuf) - 1), driveBuf);
    for (wchar_t* p = driveBuf; p < driveBuf + len && *p; p += wcslen(p) + 1) {
        UINT dtype = GetDriveTypeW(p);
        if (dtype == DRIVE_FIXED || dtype == DRIVE_REMOVABLE) {
            wchar_t volName[128]{};
            wchar_t fsName[64]{};
            GetVolumeInformationW(p, volName, static_cast<DWORD>(std::size(volName)),
                                  nullptr, nullptr, nullptr,
                                  fsName, static_cast<DWORD>(std::size(fsName)));
            ULARGE_INTEGER totalBytes{}, freeBytes{};
            std::string rootUtf8 = util::WideToUtf8(p);
            if (!rootUtf8.empty() && rootUtf8.back() == '\\') rootUtf8.pop_back();
            std::string fsUtf8 = fsName[0] ? util::WideToUtf8(fsName) : "NTFS";
            std::string label = util::WideToUtf8(volName);
            if (GetDiskFreeSpaceExW(p, nullptr, &totalBytes, &freeBytes)) {
                double freeGb = static_cast<double>(freeBytes.QuadPart) / (1024.0 * 1024.0 * 1024.0);
                double totGb = static_cast<double>(totalBytes.QuadPart) / (1024.0 * 1024.0 * 1024.0);
                char buf[128];
                std::snprintf(buf, sizeof(buf), "%.1f|%.1f", freeGb, totGb);
                info.drives.push_back(rootUtf8 + "|" + fsUtf8 + "|" + label + "|" + buf);
            } else {
                info.drives.push_back(rootUtf8 + "|" + fsUtf8 + "|" + label + "|0|0");
            }
        }
    }

    info.isVirtualMachine = DetectVirtualMachine(mfr, board);
    return info;
}

std::string SystemInfoToJson(const SystemInfoData& info) {
    std::string j = "{";
    j += "\"os\":" + util::JsonQuote(info.os) + ",";
    j += "\"ram\":" + util::JsonQuote(info.ram) + ",";
    j += "\"cpu\":" + util::JsonQuote(info.cpu) + ",";
    j += "\"gpu\":" + util::JsonQuote(info.gpu) + ",";
    j += "\"motherboard\":" + util::JsonQuote(info.motherboard) + ",";
    j += "\"drives\":[";
    for (size_t i = 0; i < info.drives.size(); ++i) {
        if (i) j += ",";
        j += util::JsonQuote(info.drives[i]);
    }
    j += "],";
    j += "\"osInstallDate\":" + util::JsonQuote(info.osInstallDate) + ",";
    j += "\"isVirtualMachine\":" + util::JsonBool(info.isVirtualMachine);
    j += "}";
    return j;
}

MouseInfoData CollectMouseInfo() {
    MouseInfoData m;
    m.name = "HID-compliant mouse";
    m.manufacturer = "Unknown";
    m.buttons = GetSystemMetrics(SM_CMOUSEBUTTONS);
    m.sampleRate = 1000;

    UINT nDevices = 0;
    if (GetRawInputDeviceList(nullptr, &nDevices, sizeof(RAWINPUTDEVICELIST)) == 0 && nDevices > 0) {
        std::vector<RAWINPUTDEVICELIST> list(nDevices);
        if (GetRawInputDeviceList(list.data(), &nDevices, sizeof(RAWINPUTDEVICELIST)) != static_cast<UINT>(-1)) {
            for (const auto& dev : list) {
                if (dev.dwType != RIM_TYPEMOUSE) continue;
                RID_DEVICE_INFO rdi{};
                rdi.cbSize = sizeof(rdi);
                UINT cb = sizeof(rdi);
                if (GetRawInputDeviceInfoW(dev.hDevice, RIDI_DEVICEINFO, &rdi, &cb) != static_cast<UINT>(-1)) {
                    if (rdi.mouse.dwNumberOfButtons > 0) m.buttons = static_cast<int>(rdi.mouse.dwNumberOfButtons);
                    if (rdi.mouse.dwSampleRate > 0) m.sampleRate = static_cast<int>(rdi.mouse.dwSampleRate);
                }
                UINT nameChars = 0;
                if (GetRawInputDeviceInfoW(dev.hDevice, RIDI_DEVICENAME, nullptr, &nameChars) == 0 && nameChars > 0) {
                    std::wstring devName(nameChars, L'\0');
                    if (GetRawInputDeviceInfoW(dev.hDevice, RIDI_DEVICENAME, devName.data(), &nameChars) != static_cast<UINT>(-1)) {
                        std::string s = util::WideToUtf8(devName);
                        std::string upper = s;
                        std::transform(upper.begin(), upper.end(), upper.begin(), ::toupper);
                        auto vPos = upper.find("VID_");
                        auto pPos = upper.find("PID_");
                        if (vPos != std::string::npos && vPos + 8 <= upper.size()) m.vid = upper.substr(vPos + 4, 4);
                        if (pPos != std::string::npos && pPos + 8 <= upper.size()) m.pid = upper.substr(pPos + 4, 4);
                        if (m.vid == "046D") m.manufacturer = "Logitech";
                        else if (m.vid == "1532") m.manufacturer = "Razer";
                        else if (m.vid == "1038") m.manufacturer = "SteelSeries";
                        else if (m.vid == "1B1C") m.manufacturer = "Corsair";
                        else if (m.vid == "09DA") { m.manufacturer = "A4Tech / Bloody"; m.blacklisted = true; m.blacklistReason = "Bloody / A4Tech onboard macro capable mouse"; }
                        else if (m.vid == "258A" || m.vid == "373B") m.manufacturer = "Gaming Mouse";
                        if (!m.vid.empty() && !m.pid.empty()) {
                            m.name = m.manufacturer + " Mouse (VID_" + m.vid + "&PID_" + m.pid + ")";
                            break;
                        }
                    }
                }
            }
        }
    }

    // Check running macro/mouse software
    static const std::pair<const char*, const char*> kMacroProcs[] = {
        {"autohotkey", "AutoHotkey"},
        {"xmousebuttoncontrol", "X-Mouse Button Control"},
        {"lghub", "Logitech G HUB"},
        {"rzsynapse", "Razer Synapse"},
        {"bloody", "Bloody Mouse Software"},
        {"botmek", "BotMek"},
        {"keyran", "Keyran"},
        {"rewasd", "reWASD"},
        {"interception", "Interception Driver"},
        {"rawaccel", "RawAccel"}
    };
    util::UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (snap.valid()) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap.get(), &pe)) {
            do {
                std::string pn = util::ToLowerAscii(util::WideToUtf8(pe.szExeFile));
                for (const auto& [pat, label] : kMacroProcs) {
                    if (pn.find(pat) != std::string::npos) {
                        if (std::find(m.macroSoftware.begin(), m.macroSoftware.end(), label) == m.macroSoftware.end()) {
                            m.macroSoftware.push_back(label);
                        }
                    }
                }
            } while (Process32NextW(snap.get(), &pe));
        }
    }
    return m;
}

std::string MouseInfoToJson(const MouseInfoData& m) {
    std::string j = "{";
    j += "\"name\":" + util::JsonQuote(m.name) + ",";
    j += "\"manufacturer\":" + util::JsonQuote(m.manufacturer) + ",";
    j += "\"vid\":" + util::JsonQuote(m.vid) + ",";
    j += "\"pid\":" + util::JsonQuote(m.pid) + ",";
    j += "\"buttons\":" + std::to_string(m.buttons) + ",";
    j += "\"sampleRate\":" + std::to_string(m.sampleRate) + ",";
    j += "\"blacklisted\":" + util::JsonBool(m.blacklisted) + ",";
    j += "\"blacklistReason\":" + util::JsonQuote(m.blacklistReason) + ",";
    j += "\"macroSoftware\":[";
    for (size_t i = 0; i < m.macroSoftware.size(); ++i) {
        if (i) j += ",";
        j += util::JsonQuote(m.macroSoftware[i]);
    }
    j += "]}";
    return j;
}

std::string CollectEnvironmentInfoJson() {
    wchar_t userBuf[256]{}, compBuf[256]{};
    DWORD uLen = static_cast<DWORD>(std::size(userBuf));
    DWORD cLen = static_cast<DWORD>(std::size(compBuf));
    GetUserNameW(userBuf, &uLen);
    GetComputerNameW(compBuf, &cLen);

    std::string j = "{";
    j += "\"username\":" + util::JsonQuote(util::WideToUtf8(userBuf)) + ",";
    j += "\"computerName\":" + util::JsonQuote(util::WideToUtf8(compBuf)) + ",";
    j += "\"version\":\"2.8.3.0\",";
    j += "\"offline\":true";
    j += "}";
    return j;
}

} // namespace cscc::scanners
