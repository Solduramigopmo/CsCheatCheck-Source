// src/scanners/usb_scanner.h
#pragma once

#include "util/detection_db.h"

#include <string>
#include <vector>

namespace cscc::scanners {

struct UsbDeviceEntry {
    bool connected = false;
    std::string name;
    std::string description;
    std::string firstInstall;
    std::string installDate;
    std::string lastArrival;
    std::string lastRemoval;
    std::string instanceId;
    std::string vendorId;
    std::string productId;
    std::string serialNumber;
    std::string manufacturer;
    std::string service;
    std::string deviceClass;
    std::string driverDesc;
    bool isCaptureCard = false;
    bool isHidSpoofer = false;
    std::string spooferType;
    std::string threatReason;
};

struct MonitorDeviceEntry {
    std::string name;
    std::string manufacturer;
    std::string instanceId;
    std::string pnpId;
    std::string installDate;
    std::string lastArrival;
    std::string lastRemoval;
    std::string resolution;
    std::string driverDesc;
    bool connected = true;
    bool isCaptureCard = false;
    bool edidSpoofed = false;
    std::string spoofDetail;
};

struct UsbScanResult {
    std::vector<UsbDeviceEntry> usbDevices;
    std::vector<UsbDeviceEntry> captureCards;
    std::vector<UsbDeviceEntry> hidSpoofers;
    std::vector<MonitorDeviceEntry> monitors;
};

UsbScanResult ScanUsbAndMonitors(const core::DetectionDatabase& db);
std::string UsbDeviceToJson(const UsbDeviceEntry& d);
std::string UsbListToJson(const std::vector<UsbDeviceEntry>& list);
std::string MonitorListToJson(const std::vector<MonitorDeviceEntry>& list);

} // namespace cscc::scanners
