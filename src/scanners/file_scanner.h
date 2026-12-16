// src/scanners/file_scanner.h
#pragma once

#include "util/detection_db.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace cscc::scanners {

struct RenameEvent {
    std::string oldName;
    std::string newName;
    std::string time;
    uint64_t oldUsn = 0;
    uint64_t newUsn = 0;
    std::string matchedRule;
    std::string matchedName;
};

struct IndexedFile {
    uint32_t id = 0;
    uint32_t dirIndex = 0;     // index into dirPaths_ table (saves ~100MB RAM on 1.2M MFT files!)
    std::string name;
    std::string ext;           // with leading dot (".exe", ".bat") or "<dir>" or ""
    int64_t size = -1;         // -1 = not yet queried from disk
    int sus = 0;               // 0 = clean, 1 = SUSPECT, 2 = confirmed
    bool isDir = false;
    uint16_t historyCount = 0; // >0 => renamed in USN journal (shows yellow ПЕРЕМ badge)
    std::string matchedBy;     // "historical_name" if renamed from suspicious name
    std::string matchedName;
    std::string matchedRule;
};

struct FileScanCallbacks {
    std::function<void(const std::vector<std::string>& volumes)> onVolumes;
    std::function<void(const std::string& vol, int idx, const std::string& fs)> onVolumeStart;
    std::function<void(const std::string& vol, uint64_t count)> onVolumeDone;
    std::function<void(uint64_t count)> onMftRead;
    std::function<void(uint64_t count)> onProgress;
    std::function<void(const std::string& phase)> onPhase;
    std::function<void(uint64_t renameFiles, uint64_t renameSus)> onRenameStats;
    std::function<void(const std::string& statsJson)> onStats;
    std::function<void(const std::string& name, const std::string& path, const std::string& rule)> onSuspiciousFound;
    std::function<void()> onComplete;
};

class FileIndexManager {
public:
    void StartScan(const core::DetectionDatabase& db, const FileScanCallbacks& cb);
    bool IsScanning() const { return scanning_.load(); }
    uint64_t TotalCount() const;
    std::string BuildStatsJson() const;
    std::string QueryPageJson(const std::string& queryArg) const;
    std::string QueryRenameHistoryJson(const std::string& arg) const;
    void Clear();

private:
    std::string FullPathLocked(const IndexedFile& f) const;

    mutable std::mutex mtx_;
    std::vector<std::string> dirPaths_;
    std::vector<IndexedFile> files_;
    std::unordered_map<uint32_t, std::vector<RenameEvent>> renameHistories_;
    uint64_t suspiciousCount_ = 0;
    uint64_t renameFilesCount_ = 0;
    uint64_t renameSusCount_ = 0;
    size_t catNamesCount_ = 0;
    size_t catPathsCount_ = 0;
    std::vector<std::pair<std::string, uint64_t>> topTypes_;
    std::string scanId_ = "scan1";
    std::atomic<bool> scanning_{false};
};

} // namespace cscc::scanners
