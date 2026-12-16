// src/scanners/game_scanner.h
#pragma once

#include "util/detection_db.h"

#include <windows.h>
#include <atomic>
#include <functional>
#include <string>
#include <vector>

namespace cscc::scanners {

struct RunningGameInfo {
    DWORD pid = 0;
    std::wstring exeName;   // "cs2.exe" or "csgo.exe"
    std::wstring exePath;
    bool isCsGo = false;
    bool isWow64 = false;
};

struct GameCheckItem {
    std::string processName;
    std::string status;      // "dangerous", "suspicious", "clean"
    std::string description;
    std::string filePath;
};

struct OverlayWindowItem {
    std::string title;
    std::string processName;
    std::string exePath;
    std::string flag;
    int width = 0;
    int height = 0;
    int left = 0;
    int top = 0;
};

struct MonitorScreenshot {
    int monitorIndex = 0;
    int totalMonitors = 0;
    int width = 0;
    int height = 0;
    std::string method = "GDI BitBlt";
    std::string gpuName;
    std::string dataUrl;
    std::string savedFilePath;
};

struct GameCrashItem {
    std::string appName;
    std::string appPath;
    std::string faultModule;
    std::string exceptionCode;
    std::string eventType;
    std::string timestamp;
    bool suspicious = false;
    std::string description;
    std::string faultOffset;
    std::string appVersion;
};

struct KeyCheckCallbacks {
    std::function<void(bool activated)> onWindowActivated;
    std::function<void()> onKeyCheckReady;
    std::function<void(const std::string& keyName, bool isMouse)> onKeyPress;
};

std::vector<RunningGameInfo> FindAllRunningGames();
DWORD FindGameProcessId(std::wstring* outName = nullptr, std::wstring* outPath = nullptr);
HWND FindGameWindow(DWORD pid);
bool ActivateGameWindow(HWND hwnd);

std::vector<GameCheckItem> RunGameProcessCheck(const core::DetectionDatabase& db);
std::vector<OverlayWindowItem> EnumerateOverlayWindows(HWND excludeHwnd = nullptr);
std::vector<MonitorScreenshot> CaptureAllMonitorScreenshots(
    const std::string& gpuName,
    const std::vector<OverlayWindowItem>& overlays = {});

// Mirrors original StartGameKeyCheck (sub_140106A40 + sub_140592510):
// Activates CS2 or CS:GO window, shows progress HUD, dispatches shuffled 102 keyboard keys +
// 5 mouse buttons + ScrollUp/ScrollDown to game HWND via PostMessageW to expose hidden menus.
bool RunGameKeyCheckSequence(const std::atomic<bool>& cancelFlag,
                             const KeyCheckCallbacks& cb);

std::vector<GameCrashItem> ScanGameCrashes();

} // namespace cscc::scanners
