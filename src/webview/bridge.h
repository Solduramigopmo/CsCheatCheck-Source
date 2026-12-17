// src/webview/bridge.h
#pragma once

#include "scanners/file_scanner.h"
#include "scanners/game_scanner.h"
#include "scanners/steam_scanner.h"
#include "scanners/system_info.h"
#include "util/detection_db.h"
#include "util/dossier_store.h"
#include "webview/webview_window.h"

#include <atomic>
#include <mutex>
#include <string>
#include <vector>

namespace cscc::webview {

class Bridge {
public:
    explicit Bridge(WebViewWindow& window);
    ~Bridge();

    void OnPageReady();
    void OnMessage(const std::string& msg);

private:
    void CallJs(const std::string& js);
    void PushDossierToUi();

    void SendSystemInfo();
    void SendUserInfo();
    void SendEnvironmentInfo();
    void SendMouseInfo();

    void StartSteamScan();
    void StartUsbScan();
    void StartBrowserHistoryScan();
    void StartDevEnvScan();
    void StartGameCheck();
    void StartGameKeyCheck();
    void StartCrashScan();
    void StartMemoryScan();
    void StopMemoryScan();
    void StartFileSearch();
    void StartRecentActionsScan();

    WebViewWindow& win_;
    core::DetectionDatabase db_;
    core::DossierStore dossier_;
    scanners::FileIndexManager fileIndex_;

    std::mutex stateMtx_;
    scanners::SystemInfoData cachedSysInfo_;
    std::vector<scanners::SteamAccountInfo> cachedSteam_;
    std::vector<scanners::MonitorScreenshot> cachedScreenshots_;

    std::atomic<bool> shuttingDown_{false};
    std::atomic<bool> memoryScanCancel_{false};
    std::atomic<bool> browserScanCancel_{false};
    std::atomic<bool> memoryScanRunning_{false};
    std::atomic<bool> recentActionsRunning_{false};
    std::atomic<bool> browserScanRunning_{false};
    std::atomic<bool> usbScanRunning_{false};
    std::atomic<bool> devEnvScanRunning_{false};
    std::atomic<bool> keyCheckRunning_{false};
    std::atomic<bool> steamScanRunning_{false};
    std::atomic<bool> steamEnriched_{false};
    std::atomic<bool> mainWindowActive_{false};
    std::atomic<bool> cleanupApproved_{false};
};

} // namespace cscc::webview
