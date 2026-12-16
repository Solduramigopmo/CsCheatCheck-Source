// src/util/detection_db.h
#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace cscc::core {

struct DetectionMatch {
    bool suspicious = false;
    int level = 0; // 1 = SUSPECT (name/path), 2 = confirmed signature
    std::string rule;
};

struct UsbThreatRule {
    std::string vid;
    std::string pid; // empty matches any PID for that VID
    std::string label;
    bool isCaptureCard = false;
    bool isHidSpoofer = false;
};

class DetectionDatabase {
public:
    void LoadOfflineDefaults();

    DetectionMatch MatchFileNameOrPath(std::string_view name, std::string_view fullPath = {}, bool isDir = false) const;
    DetectionMatch MatchProcessOrModule(std::string_view name, std::string_view path = {}) const;
    DetectionMatch MatchDomainOrUrl(std::string_view urlOrHost) const;
    DetectionMatch MatchDevProject(std::string_view name, std::string_view path) const;
    const UsbThreatRule* MatchUsbDevice(std::string_view vid, std::string_view pid, std::string_view desc) const;

    const std::vector<std::string>& SuspiciousDomains() const { return suspiciousDomains_; }
    size_t CatalogNameCount() const { return exactFileNames_.size() + fileNameSubstrings_.size(); }
    size_t CatalogPathCount() const { return pathPatterns_.size(); }
    std::string BuildSummaryJson() const;

private:
    std::vector<std::string> suspiciousDomains_;
    std::vector<std::pair<std::string, std::string>> exactFileNames_;
    std::vector<std::pair<std::string, std::string>> fileNameSubstrings_;
    std::vector<std::pair<std::string, std::string>> pathPatterns_;
    std::vector<std::pair<std::string, std::string>> processPatterns_;
    std::vector<std::pair<std::string, std::string>> devProjectPatterns_;
    std::vector<UsbThreatRule> usbRules_;
};

} // namespace cscc::core
