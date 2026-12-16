// src/scanners/memory_scanner.h
#pragma once

#include "util/detection_db.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cscc::scanners {

struct MemoryProcessItem {
    std::string name;
    uint64_t memoryBytes = 0;
    std::string path;            // displayed in UI "Тип" column (e.g. "Module (CS2)", "Memory Pattern (CS:GO)", "HWBP Hook")
    uint32_t pid = 0;
    std::string detectionReason; // displayed in UI "Сигнатура" column
};

struct MemoryScanCallbacks {
    // Frontend onMemoryScanProgress(processed, total) computes pct = round(processed * 100 / total)
    std::function<void(uint64_t processed, uint64_t total)> onProgress;
    std::function<void(const MemoryProcessItem& item)> onItem;
    std::function<void()> onNoGame;
};

// Deep memory scan targeting both CS2 (cs2.exe, x64) and CS:GO (csgo.exe, x86/WOW64).
// Returns false if neither CS2 nor CS:GO is running (after invoking cb.onNoGame).
bool RunMemoryScan(const core::DetectionDatabase& db,
                   std::atomic<bool>& cancelFlag,
                   const MemoryScanCallbacks& cb);

} // namespace cscc::scanners
