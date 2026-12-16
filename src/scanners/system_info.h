// src/scanners/system_info.h
#pragma once

#include <string>
#include <vector>

namespace cscc::scanners {

struct SystemInfoData {
    std::string os;
    std::string ram;
    std::string cpu;
    std::string gpu;
    std::string motherboard;
    std::vector<std::string> drives;
    std::string osInstallDate;
    bool isVirtualMachine = false;
};

struct MouseInfoData {
    std::string name;
    std::string manufacturer;
    std::string vid;
    std::string pid;
    int buttons = 0;
    int sampleRate = 0;
    bool blacklisted = false;
    std::string blacklistReason;
    std::vector<std::string> macroSoftware;
};

SystemInfoData CollectSystemInfo();
std::string SystemInfoToJson(const SystemInfoData& info);

MouseInfoData CollectMouseInfo();
std::string MouseInfoToJson(const MouseInfoData& info);

std::string CollectEnvironmentInfoJson();

} // namespace cscc::scanners
