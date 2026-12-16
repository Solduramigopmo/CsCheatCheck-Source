// src/scanners/dev_env_scanner.h
#pragma once

#include "util/detection_db.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cscc::scanners {

struct DevToolInfo {
    std::string id;
    std::string name;
    std::string version;
    std::string installPath;
    std::string category; // ide, compiler, build_tool, toolchain, re_tool, debugger, engine, editor, vcs, design, ai_tool
    std::string exeName;
    std::string iconData;
    bool running = false;
    bool suspicious = false;
    std::string matchedRule;
};

struct DevProjectInfo {
    std::string toolId;
    std::string name;
    std::string path;
    std::string lastOpened;
    std::string language;
    std::string type;
    bool suspicious = false;
    std::string matchedRule;
};

struct DevArtifactInfo {
    std::string toolId;
    std::string name;
    std::string path;
    std::string modified;
    std::string type;
    uint64_t size = 0;
    bool suspicious = false;
    std::string matchedRule;
};

struct DevEnvScanResult {
    std::vector<DevToolInfo> tools;
    std::vector<DevProjectInfo> projects;
    std::vector<DevArtifactInfo> artifacts;
};

DevEnvScanResult ScanDevEnvironment(const core::DetectionDatabase& db,
                                    const std::function<void(int, int, const std::string&)>& progressCb);

std::string DevToolsToJson(const std::vector<DevToolInfo>& tools);
std::string DevProjectsToJson(const std::vector<DevProjectInfo>& projects);
std::string DevArtifactsToJson(const std::vector<DevArtifactInfo>& artifacts);

} // namespace cscc::scanners
