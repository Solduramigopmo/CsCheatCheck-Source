// src/scanners/recent_actions.h
#pragma once

#include "util/detection_db.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cscc::scanners {

struct RecentActionEntry {
    std::string name;
    std::string event;
    std::string path;
    std::string date;
    std::string icon = "file";
    std::string iconBase64;
    bool sus = false;
};

struct ShellBagEntry {
    std::string name;
    std::string fullPath;
    std::string modifiedDate;
    std::string accessDate;
    std::string status; // "exists" or "deleted"
    int depth = 0;
    bool sus = false;
};

struct DataUsageEntry {
    std::string name;
    std::string path;
    uint64_t bytesSent = 0;
    uint64_t bytesRecvd = 0;
    uint64_t totalBytes = 0;
    std::string lastActivity;
    std::string iconBase64;
    bool exists = true;
    bool isService = false;
    bool sus = false;
};

struct LastActivityEntry {
    std::string type;
    std::string name;
    std::string path;
    std::string date;
    std::string details;
    std::string source;
    bool sus = false;
    std::string iconBase64;
};

struct RecentActionsCallbacks {
    std::function<void(const std::string&)> onNvidiaProgress;
    std::function<void(const RecentActionEntry&)> onRecentAction;
    std::function<void(const std::string& gpuName)> onNvidiaUnavailable;
    std::function<void()> onNvidiaComplete;

    std::function<void(const ShellBagEntry&)> onShellBag;
    std::function<void()> onShellBagComplete;

    std::function<void(const std::string&)> onDataUsageProgress;
    std::function<void(const std::string& from, const std::string& to, bool svcRunning, int count)> onDataUsageMeta;
    std::function<void(const DataUsageEntry&)> onDataUsageItem;
    std::function<void()> onDataUsageComplete;

    std::function<void(const std::string& stage, int done, int total)> onLastActivityProgress;
    std::function<void(const LastActivityEntry&)> onLastActivityItem;
    std::function<void(const std::vector<LastActivityEntry>&)> onLastActivityBatch;
    std::function<void()> onLastActivityComplete;
};

void RunRecentActionsScan(const core::DetectionDatabase& db,
                          const std::string& detectedGpu,
                          const RecentActionsCallbacks& cb);

} // namespace cscc::scanners
