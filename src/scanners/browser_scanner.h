// src/scanners/browser_scanner.h
#pragma once

#include "util/detection_db.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cscc::scanners {

struct BrowserHistoryItem {
    int64_t id = 0;
    std::string title;
    std::string url;
    std::string lastVisit;
    int64_t visitCount = 0;
    std::string browser;
    bool suspicious = false;
};

struct BrowserDownloadItem {
    int64_t id = 0;
    std::string filename;
    std::string targetPath;
    std::string url;
    std::string startTime;
    std::string endTime;
    int64_t totalBytes = 0;
    int64_t receivedBytes = 0;
    int state = 1;
    std::string browser;
    bool catalogSuspicious = false;
};

struct HostsEntry {
    std::string ip;
    std::string hostname;
    bool isBlock = false;
};

struct DnsCacheEntry {
    std::string domain;
    std::string recordType;
    bool suspicious = false;
};

struct BrowserScanResult {
    std::vector<BrowserHistoryItem> history;
    std::vector<BrowserDownloadItem> downloads;
    std::vector<HostsEntry> hosts;
    std::vector<DnsCacheEntry> dns;
};

BrowserScanResult ScanBrowsersHostsAndDns(const core::DetectionDatabase& db);
std::string HistoryBatchToJson(const std::vector<BrowserHistoryItem>& items, size_t offset, size_t count);
std::string DownloadsBatchToJson(const std::vector<BrowserDownloadItem>& items, size_t offset, size_t count);
std::string HostsBatchToJson(const std::vector<HostsEntry>& items);
std::string DnsBatchToJson(const std::vector<DnsCacheEntry>& items);

} // namespace cscc::scanners
