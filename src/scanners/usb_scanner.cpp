// src/scanners/usb_scanner.cpp
#include "scanners/usb_scanner.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <initguid.h>
#include <cfgmgr32.h>
#include <devpkey.h>
#include <setupapi.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <unordered_set>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")

namespace cscc::scanners {

namespace {

std::string GetDevPropString(HDEVINFO hDevInfo, SP_DEVINFO_DATA* did, const DEVPROPKEY& key) {
    DEVPROPTYPE type = 0;
    DWORD cb = 0;
    SetupDiGetDevicePropertyW(hDevInfo, did, &key, &type, nullptr, 0, &cb, 0);
    if (cb < sizeof(wchar_t)) return {};
    std::wstring buf(cb / sizeof(wchar_t), L'\0');
    if (SetupDiGetDevicePropertyW(hDevInfo, did, &key, &type, reinterpret_cast<PBYTE>(buf.data()), cb, nullptr, 0)) {
        while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
        return util::WideToUtf8(buf);
    }
    return {};
}

std::string GetDevPropFileTime(HDEVINFO hDevInfo, SP_DEVINFO_DATA* did, const DEVPROPKEY& key) {
    DEVPROPTYPE type = 0;
    FILETIME ft{};
    DWORD cb = sizeof(ft);
    if (SetupDiGetDevicePropertyW(hDevInfo, did, &key, &type, reinterpret_cast<PBYTE>(&ft), cb, nullptr, 0) &&
        type == DEVPROP_TYPE_FILETIME) {
        return util::FileTimeToIsoString(ft);
    }
    return {};
}

void ParseVidPidSerial(const std::string& instanceId, std::string& vid, std::string& pid, std::string& serial) {
    std::string upper = instanceId;
    std::transform(upper.begin(), upper.end(), upper.begin(), ::toupper);
    auto vp = upper.find("VID_");
    if (vp != std::string::npos && vp + 8 <= upper.size()) vid = upper.substr(vp + 4, 4);
    auto pp = upper.find("PID_");
    if (pp != std::string::npos && pp + 8 <= upper.size()) pid = upper.substr(pp + 4, 4);
    auto slash = instanceId.rfind('\\');
    if (slash != std::string::npos && slash + 1 < instanceId.size()) serial = instanceId.substr(slash + 1);
}

void InspectMonitorEdid(const std::string& instanceId, MonitorDeviceEntry& m) {
    std::wstring regPath = L"SYSTEM\\CurrentControlSet\\Enum\\" + util::Utf8ToWide(instanceId) + L"\\Device Parameters";
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, regPath.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) return;
    BYTE edid[256]{};
    DWORD cb = sizeof(edid);
    DWORD type = 0;
    LONG rc = RegQueryValueExW(hKey, L"EDID", nullptr, &type, edid, &cb);
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS || cb < 128) return;

    // 1. Validate 8-byte EDID header (00 FF FF FF FF FF FF 00)
    static const BYTE kEdidHdr[8] = {0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00};
    if (std::memcmp(edid, kEdidHdr, 8) != 0) {
        m.edidSpoofed = true;
        m.spoofDetail = "Invalid EDID header";
        return;
    }

    // 2. Validate 128-byte EDID checksum
    uint8_t sum = 0;
    for (int i = 0; i < 128; ++i) sum = static_cast<uint8_t>(sum + edid[i]);
    if (sum != 0) {
        m.edidSpoofed = true;
        m.spoofDetail = "EDID checksum mismatch";
    }

    // 3. Decode 3-letter PNP manufacturer ID from bytes 8..9 (big-endian 5-bit packed ASCII)
    uint16_t mfgWord = static_cast<uint16_t>((edid[8] << 8) | edid[9]);
    char mfgId[4]{};
    mfgId[0] = static_cast<char>('A' - 1 + ((mfgWord >> 10) & 0x1F));
    mfgId[1] = static_cast<char>('A' - 1 + ((mfgWord >> 5) & 0x1F));
    mfgId[2] = static_cast<char>('A' - 1 + (mfgWord & 0x1F));
    std::string edidMfg(mfgId);

    // 4. Parse 4x 18-byte descriptor blocks (offsets 54, 72, 90, 108) for monitor name (0xFC)
    std::string edidName;
    for (int off = 54; off <= 108; off += 18) {
        if (edid[off] == 0 && edid[off + 1] == 0 && edid[off + 2] == 0 && edid[off + 3] == 0xFC) {
            for (int k = 5; k < 18; ++k) {
                char c = static_cast<char>(edid[off + k]);
                if (c == '\n' || c == '\r' || c == '\0') break;
                edidName.push_back(c);
            }
            while (!edidName.empty() && edidName.back() == ' ') edidName.pop_back();
        }
    }
    if (!edidName.empty() && (m.name.empty() || m.name == m.pnpId || m.name.find("Generic") != std::string::npos)) {
        m.name = edidName;
    }

    // 5. Flag capture cards / HDMI passthrough / dummy plugs / EDID spoofers
    std::string lowAll = util::ToLowerAscii(edidMfg + " " + edidName + " " + m.pnpId);
    if (edidMfg == "ELG" || edidMfg == "AVR" || edidMfg == "BMD" || edidMfg == "MGW" || edidMfg == "EPC" ||
        lowAll.find("elgato") != std::string::npos || lowAll.find("avermedia") != std::string::npos ||
        lowAll.find("capture") != std::string::npos || lowAll.find("hdmi") != std::string::npos && lowAll.find("dummy") != std::string::npos) {
        m.isCaptureCard = true;
    }
    if (m.pnpId.size() >= 3) {
        std::string regMfg = m.pnpId.substr(0, 3);
        std::transform(regMfg.begin(), regMfg.end(), regMfg.begin(), ::toupper);
        if (regMfg != edidMfg && edidMfg[0] >= 'A' && edidMfg[0] <= 'Z') {
            m.edidSpoofed = true;
            m.spoofDetail = "EDID vendor mismatch (" + edidMfg + " vs " + regMfg + ")";
        }
    }
}

} // namespace

UsbScanResult ScanUsbAndMonitors(const core::DetectionDatabase& db) {
    UsbScanResult out;

    // 1. Collect currently connected USB instance IDs
    std::unordered_set<std::string> presentIds;
    {
        HDEVINFO hPres = SetupDiGetClassDevsW(nullptr, L"USB", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
        if (hPres != INVALID_HANDLE_VALUE) {
            SP_DEVINFO_DATA did{};
            did.cbSize = sizeof(did);
            for (DWORD i = 0; SetupDiEnumDeviceInfo(hPres, i, &did); ++i) {
                wchar_t idBuf[512]{};
                if (SetupDiGetDeviceInstanceIdW(hPres, &did, idBuf, static_cast<DWORD>(std::size(idBuf)), nullptr)) {
                    presentIds.insert(util::ToLowerAscii(util::WideToUtf8(idBuf)));
                }
            }
            SetupDiDestroyDeviceInfoList(hPres);
        }
    }

    // 2. Enumerate ALL USB devices (present + historical)
    HDEVINFO hAll = SetupDiGetClassDevsW(nullptr, L"USB", nullptr, DIGCF_ALLCLASSES);
    if (hAll != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA did{};
        did.cbSize = sizeof(did);
        for (DWORD i = 0; SetupDiEnumDeviceInfo(hAll, i, &did); ++i) {
            wchar_t idBuf[512]{};
            if (!SetupDiGetDeviceInstanceIdW(hAll, &did, idBuf, static_cast<DWORD>(std::size(idBuf)), nullptr)) continue;
            UsbDeviceEntry e;
            e.instanceId = util::WideToUtf8(idBuf);
            if (util::ToLowerAscii(e.instanceId).find("root_hub") != std::string::npos) continue;

            e.connected = presentIds.count(util::ToLowerAscii(e.instanceId)) > 0;
            ParseVidPidSerial(e.instanceId, e.vendorId, e.productId, e.serialNumber);

            std::string friendly = GetDevPropString(hAll, &did, DEVPKEY_Device_FriendlyName);
            std::string desc = GetDevPropString(hAll, &did, DEVPKEY_Device_DeviceDesc);
            e.name = !friendly.empty() ? friendly : (!desc.empty() ? desc : e.instanceId);
            e.description = desc;
            e.driverDesc = !desc.empty() ? desc : friendly;
            e.manufacturer = GetDevPropString(hAll, &did, DEVPKEY_Device_Manufacturer);
            e.service = GetDevPropString(hAll, &did, DEVPKEY_Device_Service);
            e.deviceClass = GetDevPropString(hAll, &did, DEVPKEY_Device_Class);
            e.firstInstall = GetDevPropFileTime(hAll, &did, DEVPKEY_Device_FirstInstallDate);
            e.installDate = GetDevPropFileTime(hAll, &did, DEVPKEY_Device_InstallDate);
            if (e.installDate.empty()) e.installDate = e.firstInstall;
            e.lastArrival = GetDevPropFileTime(hAll, &did, DEVPKEY_Device_LastArrivalDate);
            e.lastRemoval = GetDevPropFileTime(hAll, &did, DEVPKEY_Device_LastRemovalDate);

            if (const auto* rule = db.MatchUsbDevice(e.vendorId, e.productId, e.name + " " + e.description)) {
                e.isCaptureCard = rule->isCaptureCard;
                e.isHidSpoofer = rule->isHidSpoofer;
                e.threatReason = rule->label;
                if (e.isHidSpoofer) e.spooferType = rule->label;
            }
            if (e.isCaptureCard) out.captureCards.push_back(e);
            if (e.isHidSpoofer) out.hidSpoofers.push_back(e);
            out.usbDevices.push_back(std::move(e));
        }
        SetupDiDestroyDeviceInfoList(hAll);
    }

    // 3. Enumerate Monitors (connected + display settings)
    std::vector<std::string> activeResolutions;
    DISPLAY_DEVICEW dd{};
    dd.cb = sizeof(dd);
    for (DWORD i = 0; EnumDisplayDevicesW(nullptr, i, &dd, 0); ++i) {
        if (!(dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP)) continue;
        DEVMODEW dm{};
        dm.dmSize = sizeof(dm);
        if (EnumDisplaySettingsW(dd.DeviceName, ENUM_CURRENT_SETTINGS, &dm)) {
            char rbuf[64];
            std::snprintf(rbuf, sizeof(rbuf), "%lux%lu @ %luHz", dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency);
            activeResolutions.emplace_back(rbuf);
        }
    }

    HDEVINFO hMon = SetupDiGetClassDevsW(nullptr, L"DISPLAY", nullptr, DIGCF_ALLCLASSES);
    if (hMon != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA did{};
        did.cbSize = sizeof(did);
        size_t resIdx = 0;
        for (DWORD i = 0; SetupDiEnumDeviceInfo(hMon, i, &did); ++i) {
            wchar_t idBuf[512]{};
            if (!SetupDiGetDeviceInstanceIdW(hMon, &did, idBuf, static_cast<DWORD>(std::size(idBuf)), nullptr)) continue;
            MonitorDeviceEntry m;
            m.instanceId = util::WideToUtf8(idBuf);
            auto s1 = m.instanceId.find('\\');
            auto s2 = (s1 != std::string::npos) ? m.instanceId.find('\\', s1 + 1) : std::string::npos;
            if (s1 != std::string::npos && s2 != std::string::npos) {
                m.pnpId = m.instanceId.substr(s1 + 1, s2 - s1 - 1);
            }
            std::string friendly = GetDevPropString(hMon, &did, DEVPKEY_Device_FriendlyName);
            std::string desc = GetDevPropString(hMon, &did, DEVPKEY_Device_DeviceDesc);
            m.name = !friendly.empty() ? friendly : (!desc.empty() ? desc : m.pnpId);
            m.driverDesc = desc;
            m.manufacturer = GetDevPropString(hMon, &did, DEVPKEY_Device_Manufacturer);
            m.installDate = GetDevPropFileTime(hMon, &did, DEVPKEY_Device_InstallDate);
            m.lastArrival = GetDevPropFileTime(hMon, &did, DEVPKEY_Device_LastArrivalDate);
            m.lastRemoval = GetDevPropFileTime(hMon, &did, DEVPKEY_Device_LastRemovalDate);

            ULONG status = 0, problem = 0;
            m.connected = (CM_Get_DevNode_Status(&status, &problem, did.DevInst, 0) == CR_SUCCESS);
            if (m.connected && resIdx < activeResolutions.size()) {
                m.resolution = activeResolutions[resIdx++];
            }
            InspectMonitorEdid(m.instanceId, m);
            std::string lowPnp = util::ToLowerAscii(m.pnpId + " " + m.name);
            if (lowPnp.find("elg") != std::string::npos || lowPnp.find("avr") != std::string::npos || lowPnp.find("capture") != std::string::npos) {
                m.isCaptureCard = true;
            }
            out.monitors.push_back(std::move(m));
        }
        SetupDiDestroyDeviceInfoList(hMon);
    }

    // 4. Enumerate PCI devices for DMA / FPGA hardware (Xilinx VEN_10EE, Lattice VEN_1204, Screamer/PCILeech)
    HDEVINFO hPci = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (hPci != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA did{};
        did.cbSize = sizeof(did);
        for (DWORD i = 0; SetupDiEnumDeviceInfo(hPci, i, &did); ++i) {
            wchar_t idBuf[512]{};
            if (!SetupDiGetDeviceInstanceIdW(hPci, &did, idBuf, static_cast<DWORD>(std::size(idBuf)), nullptr)) continue;
            std::string inst = util::WideToUtf8(idBuf);
            std::string upInst = inst;
            std::transform(upInst.begin(), upInst.end(), upInst.begin(), ::toupper);
            bool isFpga = (upInst.find("VEN_10EE") != std::string::npos || upInst.find("VEN_1204") != std::string::npos);
            std::string desc = GetDevPropString(hPci, &did, DEVPKEY_Device_DeviceDesc);
            std::string lowDesc = util::ToLowerAscii(desc);
            if (isFpga || lowDesc.find("pcileech") != std::string::npos || lowDesc.find("screamer") != std::string::npos ||
                lowDesc.find("captaindma") != std::string::npos) {
                UsbDeviceEntry dma;
                dma.connected = true;
                dma.instanceId = inst;
                dma.name = desc.empty() ? inst : desc;
                dma.description = desc;
                dma.driverDesc = desc;
                dma.deviceClass = "PCI/FPGA";
                dma.isHidSpoofer = true;
                dma.spooferType = "DMA / FPGA";
                dma.threatReason = "PCIe FPGA / Potential DMA Card";
                out.hidSpoofers.push_back(std::move(dma));
            }
        }
        SetupDiDestroyDeviceInfoList(hPci);
    }

    // 5. Detect Interception kernel input filter driver (matching original "Interception driver" / "Interception")
    {
        auto regKeyExists = [](const wchar_t* subkey) -> bool {
            HKEY hk = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
                RegCloseKey(hk);
                return true;
            }
            return false;
        };
        wchar_t sysDir[MAX_PATH]{};
        GetSystemDirectoryW(sysDir, MAX_PATH);
        std::wstring kbdSys = std::wstring(sysDir) + L"\\drivers\\keyboard.sys";
        std::wstring mouSys = std::wstring(sysDir) + L"\\drivers\\mouse.sys";
        bool hasKbdSvc = regKeyExists(L"SYSTEM\\CurrentControlSet\\Services\\keyboard");
        bool hasMouSvc = regKeyExists(L"SYSTEM\\CurrentControlSet\\Services\\mouse");
        bool hasKbdFile = (GetFileAttributesW(kbdSys.c_str()) != INVALID_FILE_ATTRIBUTES);
        bool hasMouFile = (GetFileAttributesW(mouSys.c_str()) != INVALID_FILE_ATTRIBUTES);
        if ((hasKbdSvc && hasMouSvc) || (hasKbdFile && hasMouFile)) {
            UsbDeviceEntry ic;
            ic.connected = false;
            ic.name = "Interception driver";
            ic.description = "Interception keyboard/mouse input driver";
            ic.instanceId = "DRIVER\\INTERCEPTION";
            ic.service = "keyboard/mouse";
            ic.deviceClass = "HID";
            ic.driverDesc = "Interception";
            ic.isHidSpoofer = true;
            ic.spooferType = "Interception";
            ic.threatReason = "Interception";
            out.hidSpoofers.push_back(std::move(ic));
        }
    }

    return out;
}

std::string UsbDeviceToJson(const UsbDeviceEntry& d) {
    std::string j = "{";
    j += "\"connected\":" + util::JsonBool(d.connected) + ",";
    j += "\"name\":" + util::JsonQuote(d.name) + ",";
    j += "\"description\":" + util::JsonQuote(d.description) + ",";
    j += "\"firstInstall\":" + util::JsonQuote(d.firstInstall) + ",";
    j += "\"installDate\":" + util::JsonQuote(d.installDate) + ",";
    j += "\"lastArrival\":" + util::JsonQuote(d.lastArrival) + ",";
    j += "\"lastRemoval\":" + util::JsonQuote(d.lastRemoval) + ",";
    j += "\"instanceId\":" + util::JsonQuote(d.instanceId) + ",";
    j += "\"vendorId\":" + util::JsonQuote(d.vendorId) + ",";
    j += "\"productId\":" + util::JsonQuote(d.productId) + ",";
    j += "\"serialNumber\":" + util::JsonQuote(d.serialNumber) + ",";
    j += "\"manufacturer\":" + util::JsonQuote(d.manufacturer) + ",";
    j += "\"service\":" + util::JsonQuote(d.service) + ",";
    j += "\"deviceClass\":" + util::JsonQuote(d.deviceClass) + ",";
    j += "\"driverDesc\":" + util::JsonQuote(d.driverDesc);
    if (!d.spooferType.empty()) {
        j += ",\"spooferType\":" + util::JsonQuote(d.spooferType);
    }
    if (!d.threatReason.empty()) {
        j += ",\"reason\":" + util::JsonQuote(d.threatReason);
    }
    j += "}";
    return j;
}

std::string UsbListToJson(const std::vector<UsbDeviceEntry>& list) {
    std::string j = "[";
    for (size_t i = 0; i < list.size(); ++i) {
        if (i) j += ",";
        j += UsbDeviceToJson(list[i]);
    }
    j += "]";
    return j;
}

std::string MonitorListToJson(const std::vector<MonitorDeviceEntry>& list) {
    std::string j = "[";
    for (size_t i = 0; i < list.size(); ++i) {
        if (i) j += ",";
        const auto& m = list[i];
        j += "{";
        j += "\"name\":" + util::JsonQuote(m.name) + ",";
        j += "\"manufacturer\":" + util::JsonQuote(m.manufacturer) + ",";
        j += "\"instanceId\":" + util::JsonQuote(m.instanceId) + ",";
        j += "\"pnpId\":" + util::JsonQuote(m.pnpId) + ",";
        j += "\"installDate\":" + util::JsonQuote(m.installDate) + ",";
        j += "\"lastArrival\":" + util::JsonQuote(m.lastArrival) + ",";
        j += "\"lastRemoval\":" + util::JsonQuote(m.lastRemoval) + ",";
        j += "\"resolution\":" + util::JsonQuote(m.resolution) + ",";
        j += "\"driverDesc\":" + util::JsonQuote(m.driverDesc) + ",";
        j += "\"connected\":" + util::JsonBool(m.connected) + ",";
        j += "\"isCaptureCard\":" + util::JsonBool(m.isCaptureCard) + ",";
        j += "\"edidSpoofed\":" + util::JsonBool(m.edidSpoofed) + ",";
        j += "\"spoofDetail\":" + util::JsonQuote(m.spoofDetail);
        j += "}";
    }
    j += "]";
    return j;
}

} // namespace cscc::scanners
