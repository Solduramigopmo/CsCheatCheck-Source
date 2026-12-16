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
            std::string lowPnp = util::ToLowerAscii(m.pnpId + " " + m.name);
            if (lowPnp.find("elg") != std::string::npos || lowPnp.find("avr") != std::string::npos || lowPnp.find("capture") != std::string::npos) {
                m.isCaptureCard = true;
            }
            out.monitors.push_back(std::move(m));
        }
        SetupDiDestroyDeviceInfoList(hMon);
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
