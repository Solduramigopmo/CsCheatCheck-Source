// src/util/dossier_store.h
#pragma once

#include "scanners/steam_scanner.h"

#include <mutex>
#include <string>
#include <vector>

namespace cscc::core {

struct DossierDetection {
    std::string project;     // category / rule group
    std::string type;        // "file", "memory", "process", "browser", "usb", "dev", "action"
    std::string name;
    std::string path;
    std::string matched;
    std::string details;
    std::string scan_type;   // "file_search", "game_check", "memory_scanner", "browser_history", "recent_actions"
    std::string first_seen;
    std::string last_seen;
    int seen_count = 1;
};

struct DossierSession {
    std::string ts;
    std::vector<std::string> steam;
};

struct DossierSteamAccount {
    std::string steam_id;
    std::string persona_name;
    bool current = true;
};

class DossierStore {
public:
    void LoadAndRecordLaunch();
    void UpdateSteamAccounts(const std::vector<scanners::SteamAccountInfo>& accounts);
    void RecordDetection(const std::string& project, const std::string& type,
                         const std::string& name, const std::string& path,
                         const std::string& matched, const std::string& details,
                         const std::string& scanType);
    void Save() const;
    void ClearAll();
    std::string BuildDetectionHistoryJson() const;
    std::string BuildCleanupDetectionsJson() const;

private:
    std::wstring GetStorePath() const;
    void SaveLocked() const;

    mutable std::mutex mtx_;
    std::string firstSeen_;
    std::string lastSeen_;
    std::vector<DossierSteamAccount> steamAccounts_;
    std::vector<DossierSession> sessions_;
    std::vector<DossierDetection> detections_;
};

} // namespace cscc::core
