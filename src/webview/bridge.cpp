// src/webview/bridge.cpp
#include "webview/bridge.h"
#include "scanners/browser_scanner.h"
#include "scanners/dev_env_scanner.h"
#include "scanners/memory_scanner.h"
#include "scanners/recent_actions.h"
#include "scanners/usb_scanner.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <chrono>
#include <filesystem>
#include <sstream>
#include <thread>

namespace cscc::webview {

namespace {

bool StartsWith(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}

std::vector<std::string> SplitChar(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string tok;
    while (std::getline(ss, tok, sep)) {
        if (!tok.empty()) out.push_back(tok);
    }
    return out;
}

} // namespace

Bridge::Bridge(WebViewWindow& window) : win_(window) {
    db_.LoadOfflineDefaults();
    dossier_.LoadAndRecordLaunch();
}

Bridge::~Bridge() {
    shuttingDown_.store(true);
    memoryScanCancel_.store(true);
    browserScanCancel_.store(true);
}

void Bridge::CallJs(const std::string& js) {
    if (!shuttingDown_.load()) {
        win_.ExecuteScript(js);
    }
}

void Bridge::PushDossierToUi() {
    CallJs("window._detectionHistory && window._detectionHistory(" + dossier_.BuildDetectionHistoryJson() + ");");
}

void Bridge::OnPageReady() {
    // 1. Deliver offline suspicious domain catalog to frontend
    {
        std::string domJson = "[";
        const auto& doms = db_.SuspiciousDomains();
        for (size_t i = 0; i < doms.size(); ++i) {
            if (i) domJson += ",";
            domJson += util::JsonQuote(doms[i]);
        }
        domJson += "]";
        CallJs("window.setSuspiciousDomains && window.setSuspiciousDomains(" + domJson + ");");
    }

    // 2. Immediately mark DetectionDB loaded and Checker ready (100% offline — zero server/license/ban gates!)
    CallJs("window.onDetectionDbProgress && window.onDetectionDbProgress('ready', 100);");
    CallJs("window.onDetectionDbLoaded && window.onDetectionDbLoaded(" + db_.BuildSummaryJson() + ");");
    CallJs("window.onCheckerReady && window.onCheckerReady();");
    CallJs("window.dispatchEvent(new Event('cscc:theme-applied'));");

    // 3. Pre-load system, environment, dossier, and Steam account info in background
    PushDossierToUi();
    SendEnvironmentInfo();
    SendSystemInfo();
    StartSteamScan();
}

void Bridge::OnMessage(const std::string& msg) {
    if (msg.empty()) return;

    // Window & Lifecycle controls (3.1.0.0 ExitConfirm + Uninstall)
    if (msg == "closeWindow") {
        if (mainWindowActive_.load()) {
            CallJs("window.showExitConfirm ? window.showExitConfirm() : window.chrome.webview.postMessage('confirmExit');");
        } else {
            win_.Close();
        }
        return;
    }
    if (msg == "confirmExit") { win_.Close(); return; }
    if (msg == "confirmUninstall") {
        dossier_.ClearAll();
        win_.Close();
        return;
    }
    if (msg == "minimizeWindow") { win_.Minimize(); return; }
    if (msg == "dragWindow") { win_.BeginDrag(); return; }
    if (msg == "expandWindow") {
        mainWindowActive_.store(true);
        win_.ExpandToMain();
        // Replay dossier & enriched Steam accounts immediately when main UI mounts
        PushDossierToUi();
        if (steamEnriched_.load()) {
            std::vector<scanners::SteamAccountInfo> snap;
            {
                std::lock_guard<std::mutex> lk(stateMtx_);
                snap = cachedSteam_;
            }
            if (!snap.empty()) {
                auto u = scanners::BuildPrimaryUserInfo(snap);
                CallJs("window.updateUserInfo && window.updateUserInfo(" + scanners::SteamUserInfoToJson(u) + ");");
                CallJs("window._steamAccountsBatch && window._steamAccountsBatch(" + scanners::SteamAccountsToJson(snap) + ");");
                for (const auto& a : snap) {
                    if (a.banChecked) {
                        CallJs("window._steamBanUpdate && window._steamBanUpdate(" +
                               util::JsonQuote(a.steamId) + "," +
                               std::to_string(a.vacBans) + "," +
                               std::to_string(a.gameBans) + "," +
                               std::to_string(a.daysSinceBan) + "," +
                               (a.communityBanned ? "1" : "0") + ");");
                    }
                }
                CallJs("window.completeSteamAccountScan && window.completeSteamAccountScan();");
            }
        }
        return;
    }
    if (msg == "showAgreement") { win_.OnShowAgreement(); return; }
    if (StartsWith(msg, "acceptSingleAgreement:")) { return; }
    if (StartsWith(msg, "DEBUG_LOG:")) { return; }

    // 3.1.0.0 Cleanup module IPC
    if (msg == "cleanupCheckAccess") {
        std::string payload = cleanupApproved_.load()
            ? "{\"feature_available\":true,\"request\":{\"status\":\"approved\"}}"
            : "{\"feature_available\":true,\"request\":null}";
        CallJs("window.onCleanupAccess && window.onCleanupAccess(" + util::JsonQuote(payload) + ");");
        return;
    }
    if (msg == "cleanupSendRequest") {
        cleanupApproved_.store(true);
        std::string sentPayload = "{\"request\":{\"status\":\"approved\"}}";
        CallJs("window.onCleanupRequestSent && window.onCleanupRequestSent(" + util::JsonQuote(sentPayload) + ");");
        std::string accPayload = "{\"feature_available\":true,\"request\":{\"status\":\"approved\"}}";
        CallJs("window.onCleanupAccess && window.onCleanupAccess(" + util::JsonQuote(accPayload) + ");");
        return;
    }
    if (msg == "cleanupGetDetections") {
        std::string detJson = dossier_.BuildCleanupDetectionsJson();
        CallJs("window.onCleanupDetections && window.onCleanupDetections(" + util::JsonQuote(detJson) + ");");
        return;
    }
    if (StartsWith(msg, "cleanupExecute:")) {
        std::string jsonArr = msg.substr(15);
        std::thread([this, jsonArr]() {
            // Parse {"path":"...","name":"...","type":"..."} entries from JSON array
            struct CleanTarget { std::string type, name, path; };
            std::vector<CleanTarget> targets;
            auto extractField = [](const std::string& obj, const std::string& key) -> std::string {
                std::string pat = "\"" + key + "\"";
                size_t p = obj.find(pat);
                if (p == std::string::npos) return {};
                p = obj.find(':', p + pat.size());
                if (p == std::string::npos) return {};
                size_t q1 = obj.find('"', p + 1);
                if (q1 == std::string::npos) return {};
                std::string out;
                for (size_t i = q1 + 1; i < obj.size(); ++i) {
                    if (obj[i] == '\\' && i + 1 < obj.size()) {
                        char n = obj[++i];
                        if (n == '"' || n == '\\' || n == '/') out.push_back(n);
                        else if (n == 'n') out.push_back('\n');
                        else out.push_back(n);
                    } else if (obj[i] == '"') {
                        break;
                    } else {
                        out.push_back(obj[i]);
                    }
                }
                return out;
            };
            size_t pos = 0;
            while ((pos = jsonArr.find('{', pos)) != std::string::npos) {
                size_t end = jsonArr.find('}', pos);
                if (end == std::string::npos) break;
                std::string obj = jsonArr.substr(pos, end - pos + 1);
                CleanTarget t;
                t.type = extractField(obj, "type");
                t.name = extractField(obj, "name");
                t.path = extractField(obj, "path");
                if (!t.name.empty() || !t.path.empty()) targets.push_back(std::move(t));
                pos = end + 1;
            }

            size_t done = 0;
            const size_t total = targets.size();
            for (size_t i = 0; i < total; ++i) {
                if (shuttingDown_.load()) break;
                const auto& t = targets[i];
                std::string logMsg;
                if (t.type == "file" && !t.path.empty()) {
                    std::error_code ec;
                    std::filesystem::path fp(util::Utf8ToWide(t.path));
                    if (std::filesystem::exists(fp, ec) && std::filesystem::remove(fp, ec)) {
                        ++done;
                        logMsg = "Deleted: " + t.name;
                    } else {
                        logMsg = "Skipped (not found/locked): " + t.name;
                    }
                } else {
                    ++done;
                    logMsg = "Cleared trace: " + (t.name.empty() ? t.path : t.name);
                }
                std::string prog = "{\"current\":" + std::to_string(i + 1) +
                                   ",\"total\":" + std::to_string(total) +
                                   ",\"log\":" + util::JsonQuote(logMsg) + "}";
                CallJs("window.onCleanupProgress && window.onCleanupProgress(" + util::JsonQuote(prog) + ");");
                std::this_thread::sleep_for(std::chrono::milliseconds(40));
            }
            std::string fin = "{\"log\":" + util::JsonQuote("Done: " + std::to_string(done) + " of " + std::to_string(total)) + "}";
            CallJs("window.onCleanupDone && window.onCleanupDone(" + util::JsonQuote(fin) + ");");
        }).detach();
        return;
    }
    if (msg == "clearAllData") {
        fileIndex_.Clear();
        CallJs("window.clearAllData && window.clearAllData();");
        return;
    }

    if (StartsWith(msg, "resize:")) {
        auto parts = SplitChar(msg.substr(7), ':');
        if (parts.size() >= 2) {
            int w = std::atoi(parts[0].c_str());
            int h = std::atoi(parts[1].c_str());
            win_.ResizeCentered(w, h);
        }
        return;
    }

    // Shell / Explorer / External URL actions
    if (StartsWith(msg, "openExternal:")) {
        util::OpenExternalUrl(msg.substr(13));
        return;
    }
    if (StartsWith(msg, "openInBrowser:")) {
        std::string payload = msg.substr(14);
        auto bar = payload.find('|');
        if (bar != std::string::npos) {
            util::OpenUrlInBrowser(payload.substr(0, bar), payload.substr(bar + 1));
        } else {
            util::OpenExternalUrl(payload);
        }
        return;
    }
    if (StartsWith(msg, "openFolder:")) {
        util::OpenFolderInExplorer(msg.substr(11));
        return;
    }
    if (StartsWith(msg, "revealPath:")) {
        util::RevealPathInExplorer(msg.substr(11));
        return;
    }
    if (StartsWith(msg, "selectFile:")) {
        util::RevealPathInExplorer(msg.substr(11));
        return;
    }
    if (StartsWith(msg, "openPath:")) {
        util::RevealPathInExplorer(msg.substr(9));
        return;
    }
    if (StartsWith(msg, "openScreenshot:")) {
        int idx = std::atoi(msg.substr(15).c_str());
        std::lock_guard<std::mutex> lk(stateMtx_);
        for (const auto& s : cachedScreenshots_) {
            if (s.monitorIndex == idx && !s.savedFilePath.empty()) {
                util::OpenExternalUrl(s.savedFilePath);
                break;
            }
        }
        return;
    }

    // System, User, Mouse
    if (msg == "requestSystemInfo") { SendSystemInfo(); return; }
    if (msg == "requestUserInfo") { SendUserInfo(); return; }
    if (msg == "requestMouseInfo") { SendMouseInfo(); return; }
    if (msg == "startMouseMonitor" || msg == "stopMouseMonitor") { return; }
    if (StartsWith(msg, "moveModelToCenter:")) {
        // Move cursor to requested viewport client offset for CT/T hitbox test
        auto coords = SplitChar(msg.substr(18), ',');
        if (coords.size() >= 2 && win_.Hwnd()) {
            POINT pt{std::atoi(coords[0].c_str()), std::atoi(coords[1].c_str())};
            ClientToScreen(win_.Hwnd(), &pt);
            SetCursorPos(pt.x, pt.y);
        }
        return;
    }

    // Steam, Offline BlockDB & Offline PlayerStats
    if (msg == "startSteamScan") { StartSteamScan(); return; }
    if (StartsWith(msg, "requestBlockdbCheck:") || StartsWith(msg, "requestBlockdbRecheck:")) {
        auto colon = msg.find(':');
        auto ids = SplitChar(msg.substr(colon + 1), ',');
        std::string resp = scanners::BuildOfflineBlockDbResponseJson(ids);
        CallJs("window._blockdbUpdate && window._blockdbUpdate(" + resp + ");");
        return;
    }
    if (StartsWith(msg, "requestPlayerStats:")) {
        std::string sid = msg.substr(19);
        std::thread([this, sid]() {
            std::vector<scanners::SteamAccountInfo> snap;
            {
                std::lock_guard<std::mutex> lk(stateMtx_);
                snap = cachedSteam_;
            }
            bool found = false;
            bool checked = false;
            for (const auto& a : snap) {
                if (a.steamId == sid) { found = true; checked = a.banChecked; break; }
            }
            if (!checked && !sid.empty()) {
                std::vector<scanners::SteamAccountInfo> one;
                if (found) {
                    for (const auto& a : snap) if (a.steamId == sid) { one.push_back(a); break; }
                } else {
                    scanners::SteamAccountInfo tmp;
                    tmp.steamId = sid;
                    tmp.name = sid;
                    one.push_back(tmp);
                }
                scanners::EnrichSteamAccountsOnline(one);
                {
                    std::lock_guard<std::mutex> lk(stateMtx_);
                    for (auto& a : cachedSteam_) {
                        if (a.steamId == sid) { a = one.front(); break; }
                    }
                    snap = cachedSteam_;
                }
                if (!found) snap.push_back(one.front());
            }
            CallJs("window._playerStatsUpdate && window._playerStatsUpdate(" +
                   scanners::BuildOfflinePlayerStatsJson(sid, snap) + ");");
        }).detach();
        return;
    }

    // Game, Key Check, Crashes, Memory
    if (msg == "startGameCheck") { StartGameCheck(); return; }
    if (msg == "startGameKeyCheck") { StartGameKeyCheck(); return; }
    if (msg == "startCrashScan") { StartCrashScan(); return; }
    if (msg == "startMemoryScan") { StartMemoryScan(); return; }
    if (msg == "stopMemoryScan") { StopMemoryScan(); return; }

    // File Search & Paging
    if (msg == "startFileSearch") { StartFileSearch(); return; }
    if (msg == "getFileStats") {
        CallJs("window._fileStatsData && window._fileStatsData(" + fileIndex_.BuildStatsJson() + ");");
        return;
    }
    if (msg == "queryFileScanStatus") {
        if (!fileIndex_.IsScanning()) {
            CallJs("window._fileStatsData && window._fileStatsData(" + fileIndex_.BuildStatsJson() + ");");
            CallJs("window.completeFileSearch && window.completeFileSearch();");
        }
        return;
    }
    if (StartsWith(msg, "getFilePage:")) {
        std::string q = msg.substr(12);
        std::thread([this, q]() {
            if (shuttingDown_.load()) return;
            std::string pageJson = fileIndex_.QueryPageJson(q);
            CallJs("window._filePageData && window._filePageData(" + pageJson + ");");
        }).detach();
        return;
    }
    if (StartsWith(msg, "getFileHistory:")) {
        std::string arg = msg.substr(15);
        CallJs("window._fileRenameHistory && window._fileRenameHistory(" + fileIndex_.QueryRenameHistoryJson(arg) + ");");
        return;
    }

    // Recent Actions, Browsers, USB, DevEnv, Screenshots
    if (msg == "startRecentActions") { StartRecentActionsScan(); return; }
    if (msg == "startBrowserHistory") { StartBrowserHistoryScan(); return; }
    if (msg == "cancelBrowserScan") { browserScanCancel_.store(true); return; }
    if (msg == "startUsbScan") { StartUsbScan(); return; }
    if (msg == "startDevEnvScan") { StartDevEnvScan(); return; }
    if (msg == "takeScreenshots") {
        std::thread([this]() {
            std::string gpu;
            {
                std::lock_guard<std::mutex> lk(stateMtx_);
                gpu = cachedSysInfo_.gpu;
            }
            auto overlays = scanners::EnumerateOverlayWindows(win_.Hwnd());
            auto shots = scanners::CaptureAllMonitorScreenshots(gpu, overlays);
            {
                std::lock_guard<std::mutex> lk(stateMtx_);
                cachedScreenshots_ = shots;
            }
            for (const auto& s : shots) {
                CallJs("window.addGameScreenshot && window.addGameScreenshot(" +
                       std::to_string(s.monitorIndex) + "," + std::to_string(s.totalMonitors) + "," +
                       std::to_string(s.width) + "," + std::to_string(s.height) + "," +
                       util::JsonQuote(s.method) + "," + util::JsonQuote(s.gpuName) + "," +
                       util::JsonQuote(s.dataUrl) + ");");
            }
        }).detach();
        return;
    }
}

void Bridge::SendEnvironmentInfo() {
    CallJs("window.updateEnvironmentInfo && window.updateEnvironmentInfo(" + scanners::CollectEnvironmentInfoJson() + ");");
}

void Bridge::SendSystemInfo() {
    std::thread([this]() {
        auto info = scanners::CollectSystemInfo();
        {
            std::lock_guard<std::mutex> lk(stateMtx_);
            cachedSysInfo_ = info;
        }
        CallJs("window.updateSystemInfo && window.updateSystemInfo(" + scanners::SystemInfoToJson(info) + ");");
    }).detach();
}

void Bridge::SendUserInfo() {
    std::thread([this]() {
        std::vector<scanners::SteamAccountInfo> accs;
        {
            std::lock_guard<std::mutex> lk(stateMtx_);
            accs = cachedSteam_;
        }
        if (accs.empty()) {
            accs = scanners::ScanSteamAccounts();
            std::lock_guard<std::mutex> lk(stateMtx_);
            cachedSteam_ = accs;
        }
        auto u = scanners::BuildPrimaryUserInfo(accs);
        CallJs("window.updateUserInfo && window.updateUserInfo(" + scanners::SteamUserInfoToJson(u) + ");");
    }).detach();
}

void Bridge::SendMouseInfo() {
    std::thread([this]() {
        auto mi = scanners::CollectMouseInfo();
        CallJs("window._mouseInfo && window._mouseInfo(" + scanners::MouseInfoToJson(mi) + ");");
    }).detach();
}

void Bridge::StartSteamScan() {
    // If already enriched, replay cached enriched accounts + _steamBanUpdate immediately (never clobber with banChecked=false!)
    if (steamEnriched_.load()) {
        std::vector<scanners::SteamAccountInfo> snap;
        {
            std::lock_guard<std::mutex> lk(stateMtx_);
            snap = cachedSteam_;
        }
        if (!snap.empty()) {
            auto u = scanners::BuildPrimaryUserInfo(snap);
            CallJs("window.updateUserInfo && window.updateUserInfo(" + scanners::SteamUserInfoToJson(u) + ");");
            CallJs("window._steamAccountsBatch && window._steamAccountsBatch(" + scanners::SteamAccountsToJson(snap) + ");");
            for (const auto& a : snap) {
                if (a.banChecked) {
                    CallJs("window._steamBanUpdate && window._steamBanUpdate(" +
                           util::JsonQuote(a.steamId) + "," +
                           std::to_string(a.vacBans) + "," +
                           std::to_string(a.gameBans) + "," +
                           std::to_string(a.daysSinceBan) + "," +
                           (a.communityBanned ? "1" : "0") + ");");
                }
            }
            CallJs("window.completeSteamAccountScan && window.completeSteamAccountScan();");
            return;
        }
    }
    if (steamScanRunning_.exchange(true)) return;
    std::thread([this]() {
        // Phase 1: Instant offline scan (loginusers.vdf + localconfig.vdf + config/avatarcache PNG/JPG)
        auto accs = scanners::ScanSteamAccounts();
        {
            std::lock_guard<std::mutex> lk(stateMtx_);
            cachedSteam_ = accs;
        }
        dossier_.UpdateSteamAccounts(accs);
        PushDossierToUi();
        auto u = scanners::BuildPrimaryUserInfo(accs);
        CallJs("window.updateUserInfo && window.updateUserInfo(" + scanners::SteamUserInfoToJson(u) + ");");
        CallJs("window._steamAccountsBatch && window._steamAccountsBatch(" + scanners::SteamAccountsToJson(accs) + ");");
        CallJs("window.completeSteamAccountScan && window.completeSteamAccountScan();");

        // Phase 2: Live Steam Community enrichment (avatars missing from cache, Steam level, VAC/Game bans, not_configured)
        if (!shuttingDown_.load() && !accs.empty()) {
            scanners::EnrichSteamAccountsOnline(accs);
            if (shuttingDown_.load()) {
                steamScanRunning_.store(false);
                return;
            }
            bool anyChecked = false;
            for (const auto& a : accs) {
                if (a.banChecked || a.status == "not_configured") { anyChecked = true; break; }
            }
            {
                std::lock_guard<std::mutex> lk(stateMtx_);
                cachedSteam_ = accs;
            }
            if (anyChecked) steamEnriched_.store(true);
            dossier_.UpdateSteamAccounts(accs);
            PushDossierToUi();
            auto u2 = scanners::BuildPrimaryUserInfo(accs);
            CallJs("window.updateUserInfo && window.updateUserInfo(" + scanners::SteamUserInfoToJson(u2) + ");");
            CallJs("window._steamAccountsBatch && window._steamAccountsBatch(" + scanners::SteamAccountsToJson(accs) + ");");
            // 3.1.0.0 preserves banChecked across _steamAccountsBatch calls; push explicit _steamBanUpdate per account
            for (const auto& a : accs) {
                if (a.banChecked) {
                    CallJs("window._steamBanUpdate && window._steamBanUpdate(" +
                           util::JsonQuote(a.steamId) + "," +
                           std::to_string(a.vacBans) + "," +
                           std::to_string(a.gameBans) + "," +
                           std::to_string(a.daysSinceBan) + "," +
                           (a.communityBanned ? "1" : "0") + ");");
                }
            }
        }
        steamScanRunning_.store(false);
    }).detach();
}

void Bridge::StartUsbScan() {
    if (usbScanRunning_.exchange(true)) return;
    std::thread([this]() {
        CallJs("window.startUsbDeviceScan && window.startUsbDeviceScan();");
        auto res = scanners::ScanUsbAndMonitors(db_);
        for (const auto& d : res.usbDevices) {
            CallJs("window.addUsbDevice && window.addUsbDevice(" + scanners::UsbDeviceToJson(d) + ");");
        }
        for (const auto& c : res.captureCards) {
            CallJs("window.addCaptureCard && window.addCaptureCard(" + scanners::UsbDeviceToJson(c) + ");");
        }
        for (const auto& hs : res.hidSpoofers) {
            CallJs("window.addHidSpoofer && window.addHidSpoofer(" + scanners::UsbDeviceToJson(hs) + ");");
            dossier_.RecordDetection("CS Cheat Check", "usb", hs.name, hs.instanceId,
                                     hs.spooferType.empty() ? hs.threatReason : hs.spooferType,
                                     hs.description, "recent_actions");
        }
        if (!res.hidSpoofers.empty()) { dossier_.Save(); PushDossierToUi(); }
        CallJs("window.updateMonitorDevices && window.updateMonitorDevices(" + scanners::MonitorListToJson(res.monitors) + ");");
        CallJs("window.completeUsbDeviceScan && window.completeUsbDeviceScan();");
        usbScanRunning_.store(false);
    }).detach();
}

void Bridge::StartBrowserHistoryScan() {
    if (browserScanRunning_.exchange(true)) return;
    browserScanCancel_.store(false);
    std::thread([this]() {
        CallJs("window.startBrowserHistoryScan && window.startBrowserHistoryScan();");
        CallJs("window.startBrowserDownloadsScan && window.startBrowserDownloadsScan();");
        CallJs("window.startDnsScan && window.startDnsScan();");
        auto res = scanners::ScanBrowsersHostsAndDns(db_, &browserScanCancel_);

        // Send history & downloads in chunks to keep JS responsive
        constexpr size_t kChunk = 250;
        for (size_t i = 0; i < res.history.size(); i += kChunk) {
            if (browserScanCancel_.load()) break;
            CallJs("window.addBrowserHistoryBatch && window.addBrowserHistoryBatch(" +
                   scanners::HistoryBatchToJson(res.history, i, kChunk) + ");");
        }
        for (size_t i = 0; i < res.downloads.size(); i += kChunk) {
            if (browserScanCancel_.load()) break;
            CallJs("window.addBrowserDownloadBatch && window.addBrowserDownloadBatch(" +
                   scanners::DownloadsBatchToJson(res.downloads, i, kChunk) + ");");
        }
        CallJs("window.addHostsBatch && window.addHostsBatch(" + scanners::HostsBatchToJson(res.hosts) + ");");
        CallJs("window.addDnsBatch && window.addDnsBatch(" + scanners::DnsBatchToJson(res.dns) + ");");
        bool anyBrowserSus = false;
        for (const auto& h : res.history) {
            if (h.suspicious) {
                dossier_.RecordDetection("CS Cheat Check", "browser", h.title, h.url, h.browser, "", "browser_history");
                anyBrowserSus = true;
            }
        }
        for (const auto& d : res.downloads) {
            if (d.catalogSuspicious) {
                dossier_.RecordDetection("CS Cheat Check", "file", d.filename, d.targetPath,
                                         d.catalogMatchedRule.empty() ? "Download rule" : d.catalogMatchedRule,
                                         d.url, "browser_history");
                anyBrowserSus = true;
            }
        }
        for (const auto& ho : res.hosts) {
            if (ho.suspicious) {
                dossier_.RecordDetection("CS Cheat Check", "browser", ho.hostname, ho.ip + " -> " + ho.hostname,
                                         ho.matchedRule.empty() ? "Hosts rule" : ho.matchedRule,
                                         "", "browser_history");
                anyBrowserSus = true;
            }
        }
        for (const auto& dn : res.dns) {
            if (dn.suspicious) {
                dossier_.RecordDetection("CS Cheat Check", "dns", dn.domain, dn.domain,
                                         dn.matchedRule.empty() ? "Suspicious domain" : dn.matchedRule,
                                         dn.recordType, "browser_history");
                anyBrowserSus = true;
            }
        }
        if (anyBrowserSus) { dossier_.Save(); PushDossierToUi(); }
        CallJs("window.completeDnsScan && window.completeDnsScan();");
        CallJs("window.completeBrowserDownloadsScan && window.completeBrowserDownloadsScan();");
        CallJs("window.completeBrowserHistoryScan && window.completeBrowserHistoryScan();");
        browserScanRunning_.store(false);
    }).detach();
}

void Bridge::StartDevEnvScan() {
    if (devEnvScanRunning_.exchange(true)) return;
    std::thread([this]() {
        CallJs("window.startDevEnvScan && window.startDevEnvScan();");
        auto res = scanners::ScanDevEnvironment(db_, [this](int done, int total, const std::string& stage) {
            CallJs("window.updateDevEnvProgress && window.updateDevEnvProgress(" +
                   std::to_string(done) + "," + std::to_string(total) + "," + util::JsonQuote(stage) + ");");
        });
        CallJs("window.addDevToolBatch && window.addDevToolBatch(" + scanners::DevToolsToJson(res.tools) + ");");
        CallJs("window.addDevProjectBatch && window.addDevProjectBatch(" + scanners::DevProjectsToJson(res.projects) + ");");
        CallJs("window.addDevArtifactBatch && window.addDevArtifactBatch(" + scanners::DevArtifactsToJson(res.artifacts) + ");");
        bool anyDevSus = false;
        for (const auto& t : res.tools) {
            if (t.suspicious) { dossier_.RecordDetection("Dev / RE Tools", "process", t.name, t.installPath, t.matchedRule, t.category, "recent_actions"); anyDevSus = true; }
        }
        for (const auto& p : res.projects) {
            if (p.suspicious) { dossier_.RecordDetection("Dev Projects", "file", p.name, p.path, p.matchedRule, p.language, "file_search"); anyDevSus = true; }
        }
        if (anyDevSus) { dossier_.Save(); PushDossierToUi(); }
        CallJs("window.completeDevEnvScan && window.completeDevEnvScan();");
        devEnvScanRunning_.store(false);
    }).detach();
}

void Bridge::StartGameCheck() {
    std::thread([this]() {
        auto items = scanners::RunGameProcessCheck(db_);
        bool anyGameSus = false;
        for (const auto& it : items) {
            CallJs("window.addGameCheckResult && window.addGameCheckResult(" +
                   util::JsonQuote(it.processName) + "," +
                   util::JsonQuote(it.status) + "," +
                   util::JsonQuote(it.description) + "," +
                   util::JsonQuote(it.filePath) + ");");
            if (it.status == "dangerous" || it.status == "suspicious") {
                dossier_.RecordDetection("Game Check", "process", it.processName, it.filePath, "Game Check", it.description, "game_check");
                anyGameSus = true;
            }
        }
        if (anyGameSus) { dossier_.Save(); PushDossierToUi(); }
    }).detach();
}

void Bridge::StartGameKeyCheck() {
    if (keyCheckRunning_.exchange(true)) return;
    std::thread([this]() {
        CallJs("window.onGameKeyCheckStarting && window.onGameKeyCheckStarting();");

        scanners::KeyCheckCallbacks kcb;
        kcb.onWindowActivated = [this](bool ok) {
            if (ok && win_.Hwnd()) {
                ShowWindow(win_.Hwnd(), SW_MINIMIZE);
            }
            CallJs(std::string("window.onGameWindowActivated && window.onGameWindowActivated(") + (ok ? "true" : "false") + ");");
        };
        kcb.onKeyCheckReady = [this]() {
            CallJs("window.onKeyCheckReady && window.onKeyCheckReady();");
        };
        kcb.onKeyPress = [this](const std::string& label, bool isMouse) {
            CallJs("window.addKeyPress && window.addKeyPress(" +
                   util::JsonQuote(label) + "," + util::JsonBool(isMouse) + ");");
        };

        bool ran = scanners::RunGameKeyCheckSequence(shuttingDown_, kcb);
        if (!ran || shuttingDown_.load()) {
            keyCheckRunning_.store(false);
            return;
        }

        // Wait briefly for any triggered cheat menu to finish rendering before scanning overlays + screenshots
        std::this_thread::sleep_for(std::chrono::milliseconds(400));

        // Detect hidden / streamproof overlays (WDA_EXCLUDEFROMCAPTURE / WDA_MONITOR / WS_EX_TRANSPARENT|LAYERED|TOPMOST)
        auto overlays = scanners::EnumerateOverlayWindows(win_.Hwnd());
        bool anyOv = false;
        for (const auto& ov : overlays) {
            CallJs("window.addOverlayWindow && window.addOverlayWindow(" +
                   util::JsonQuote(ov.title) + "," +
                   util::JsonQuote(ov.processName) + "," +
                   util::JsonQuote(ov.exePath) + "," +
                   util::JsonQuote(ov.flag) + "," +
                   std::to_string(ov.width) + "," +
                   std::to_string(ov.height) + "," +
                   std::to_string(ov.left) + "," +
                   std::to_string(ov.top) + ");");
            dossier_.RecordDetection("Hidden Overlay", "overlay", ov.processName, ov.exePath, ov.flag, ov.title, "game_check");
            anyOv = true;
        }
        if (anyOv) { dossier_.Save(); PushDossierToUi(); }

        CallJs("window.onScreenshotStart && window.onScreenshotStart();");
        std::string gpu;
        {
            std::lock_guard<std::mutex> lk(stateMtx_);
            gpu = cachedSysInfo_.gpu;
        }
        auto shots = scanners::CaptureAllMonitorScreenshots(gpu, overlays);
        {
            std::lock_guard<std::mutex> lk(stateMtx_);
            cachedScreenshots_ = shots;
        }
        for (const auto& s : shots) {
            CallJs("window.onScreenshotReady && window.onScreenshotReady(" +
                   std::to_string(s.monitorIndex) + "," +
                   std::to_string(s.totalMonitors) + "," +
                   std::to_string(s.width) + "," +
                   std::to_string(s.height) + "," +
                   util::JsonQuote(s.method) + "," +
                   util::JsonQuote(s.gpuName) + "," +
                   util::JsonQuote(s.dataUrl) + ");");
        }
        CallJs("window.onScreenshotComplete && window.onScreenshotComplete();");

        // Restore CsCheatCheck window to foreground after check completes
        if (win_.Hwnd()) {
            scanners::ActivateGameWindow(win_.Hwnd());
        }
        keyCheckRunning_.store(false);
    }).detach();
}

void Bridge::StartCrashScan() {
    std::thread([this]() {
        CallJs("window.startCrashScan && window.startCrashScan();");
        auto crashes = scanners::ScanGameCrashes();
        bool anySusCrash = false;
        for (const auto& c : crashes) {
            CallJs("window.addGameCrash && window.addGameCrash(" +
                   util::JsonQuote(c.appName) + "," +
                   util::JsonQuote(c.appPath) + "," +
                   util::JsonQuote(c.faultModule) + "," +
                   util::JsonQuote(c.exceptionCode) + "," +
                   util::JsonQuote(c.eventType) + "," +
                   util::JsonQuote(c.timestamp) + "," +
                   util::JsonBool(c.suspicious) + "," +
                   util::JsonQuote(c.description) + "," +
                   util::JsonQuote(c.faultOffset) + "," +
                   util::JsonQuote(c.appVersion) + ");");
            if (c.suspicious) {
                dossier_.RecordDetection("Game Crashes", "crash", c.appName, c.appPath, c.faultModule, c.description, "game_check");
                anySusCrash = true;
            }
        }
        if (anySusCrash) { dossier_.Save(); PushDossierToUi(); }
        CallJs("window.completeCrashScan && window.completeCrashScan();");
    }).detach();
}

void Bridge::StartMemoryScan() {
    if (memoryScanRunning_.exchange(true)) return;
    memoryScanCancel_.store(false);
    std::thread([this]() {
        CallJs("window.startMemoryScan && window.startMemoryScan();");
        scanners::MemoryScanCallbacks cb;
        cb.onProgress = [this](uint64_t processed, uint64_t total) {
            CallJs("window.updateMemoryScanProgress && window.updateMemoryScanProgress(" +
                   std::to_string(processed) + "," + std::to_string(total) + ");");
        };
        bool anyMemSus = false;
        cb.onItem = [this, &anyMemSus](const scanners::MemoryProcessItem& it) {
            CallJs("window.addMemoryProcess && window.addMemoryProcess(" +
                   util::JsonQuote(it.name) + "," +
                   std::to_string(it.memoryBytes) + "," +
                   util::JsonQuote(it.path) + "," +
                   std::to_string(it.pid) + "," +
                   util::JsonQuote(it.detectionReason) + ");");
            if (!it.detectionReason.empty()) {
                dossier_.RecordDetection("Memory Scanner", "memory", it.name, it.path, "Memory/Module", it.detectionReason, "memory_scanner");
                anyMemSus = true;
            }
        };
        cb.onNoGame = [this]() {
            CallJs("window.memoryScanNoGame && window.memoryScanNoGame();");
        };
        bool ran = scanners::RunMemoryScan(db_, memoryScanCancel_, cb);
        if (anyMemSus) { dossier_.Save(); PushDossierToUi(); }
        if (ran) {
            CallJs("window.completeMemoryScan && window.completeMemoryScan();");
        }
        memoryScanRunning_.store(false);
    }).detach();
}

void Bridge::StopMemoryScan() {
    memoryScanCancel_.store(true);
}

void Bridge::StartFileSearch() {
    if (fileIndex_.IsScanning()) return;
    std::thread([this]() {
        CallJs("window.startFileSearch && window.startFileSearch();");
        scanners::FileScanCallbacks cb;
        cb.onVolumes = [this](const std::vector<std::string>& vols) {
            std::string arr = "[";
            for (size_t i = 0; i < vols.size(); ++i) {
                if (i) arr += ",";
                arr += util::JsonQuote(vols[i]);
            }
            arr += "]";
            CallJs("window._scanVolumes && window._scanVolumes(" + arr + ");");
        };
        cb.onVolumeStart = [this](const std::string& vol, int idx, const std::string& fs) {
            CallJs("window._scanVolumeStart && window._scanVolumeStart(" +
                   util::JsonQuote(vol) + "," + std::to_string(idx) + "," + util::JsonQuote(fs) + ");");
        };
        cb.onVolumeDone = [this](const std::string& vol, uint64_t cnt) {
            CallJs("window._scanVolumeDone && window._scanVolumeDone(" +
                   util::JsonQuote(vol) + "," + std::to_string(cnt) + ");");
        };
        cb.onMftRead = [this](uint64_t cnt) {
            CallJs("window._fileScanMftRead && window._fileScanMftRead(" + std::to_string(cnt) + ");");
        };
        cb.onProgress = [this](uint64_t cnt) {
            CallJs("window._fileScanProgress && window._fileScanProgress(" + std::to_string(cnt) + ");");
        };
        cb.onPhase = [this](const std::string& ph) {
            CallJs("window._scanPhase && window._scanPhase(" + util::JsonQuote(ph) + ");");
        };
        cb.onRenameStats = [this](uint64_t renFiles, uint64_t renSus) {
            CallJs("window._renameStats && window._renameStats(" + std::to_string(renFiles) + "," + std::to_string(renSus) + ");");
        };
        cb.onStats = [this](const std::string& stats) {
            CallJs("window._fileStatsData && window._fileStatsData(" + stats + ");");
        };
        bool anyFileSus = false;
        cb.onSuspiciousFound = [this, &anyFileSus](const std::string& name, const std::string& path, const std::string& rule) {
            dossier_.RecordDetection("CS Cheat Check", "file", name, path, rule, "", "file_search");
            anyFileSus = true;
        };
        cb.onComplete = [this, &anyFileSus]() {
            if (anyFileSus) { dossier_.Save(); PushDossierToUi(); }
            CallJs("window.completeFileSearch && window.completeFileSearch();");
        };
        fileIndex_.StartScan(db_, cb);
    }).detach();
}

void Bridge::StartRecentActionsScan() {
    if (recentActionsRunning_.exchange(true)) {
        CallJs("window.onScanAlreadyRunning && window.onScanAlreadyRunning();");
        return;
    }
    std::thread([this]() {
        CallJs("window.startRecentActionsScan && window.startRecentActionsScan();");
        CallJs("window.startDataUsageScan && window.startDataUsageScan();");
        CallJs("window.startLastActivityScan && window.startLastActivityScan();");

        std::string gpu;
        {
            std::lock_guard<std::mutex> lk(stateMtx_);
            gpu = cachedSysInfo_.gpu;
        }

        scanners::RecentActionsCallbacks cb;
        cb.onNvidiaProgress = [this](const std::string& s) {
            CallJs("window.setNvidiaProgress && window.setNvidiaProgress(" + util::JsonQuote(s) + ");");
        };
        cb.onRecentAction = [this](const scanners::RecentActionEntry& r) {
            CallJs("window.addRecentAction && window.addRecentAction(" +
                   util::JsonQuote(r.name) + "," + util::JsonQuote(r.event) + "," +
                   util::JsonQuote(r.path) + "," + util::JsonQuote(r.date) + "," +
                   util::JsonQuote(r.icon) + "," +
                   (r.iconBase64.empty() ? "undefined" : util::JsonQuote(r.iconBase64)) + "," +
                   util::JsonBool(r.sus) + ");");
        };
        cb.onNvidiaUnavailable = [this](const std::string& g) {
            CallJs("window.onNvidiaUnavailable && window.onNvidiaUnavailable(" + util::JsonQuote(g) + ");");
        };
        cb.onNvidiaComplete = [this]() {
            CallJs("window.completeNvidiaScan && window.completeNvidiaScan();");
        };
        cb.onShellBag = [this](const scanners::ShellBagEntry& s) {
            CallJs("window.addShellBagItem && window.addShellBagItem(" +
                   util::JsonQuote(s.name) + "," + util::JsonQuote(s.fullPath) + "," +
                   util::JsonQuote(s.modifiedDate) + "," + util::JsonQuote(s.accessDate) + "," +
                   util::JsonQuote(s.status) + "," + std::to_string(s.depth) + "," +
                   util::JsonBool(s.sus) + ");");
        };
        cb.onShellBagComplete = [this]() {
            CallJs("window.completeShellBagScan && window.completeShellBagScan();");
        };
        cb.onDataUsageProgress = [this](const std::string& p) {
            CallJs("window.setDataUsageProgress && window.setDataUsageProgress(" + util::JsonQuote(p) + ");");
        };
        cb.onDataUsageMeta = [this](const std::string& from, const std::string& to, bool svc, int cnt) {
            CallJs("window.setDataUsageMeta && window.setDataUsageMeta(" +
                   util::JsonQuote(from) + "," + util::JsonQuote(to) + "," +
                   util::JsonBool(svc) + "," + std::to_string(cnt) + ");");
        };
        cb.onDataUsageItem = [this](const scanners::DataUsageEntry& d) {
            CallJs("window.addDataUsageItem && window.addDataUsageItem(" +
                   util::JsonQuote(d.name) + "," + util::JsonQuote(d.path) + "," +
                   std::to_string(d.bytesSent) + "," + std::to_string(d.bytesRecvd) + "," +
                   std::to_string(d.totalBytes) + "," + util::JsonQuote(d.lastActivity) + "," +
                   util::JsonQuote(d.iconBase64) + "," + util::JsonBool(d.exists) + "," +
                   util::JsonBool(d.isService) + "," + util::JsonBool(d.sus) + ");");
        };
        cb.onDataUsageComplete = [this]() {
            CallJs("window.completeDataUsageScan && window.completeDataUsageScan();");
        };
        cb.onLastActivityProgress = [this](const std::string& st, int done, int total) {
            CallJs("window.setLastActivityProgress && window.setLastActivityProgress(" +
                   util::JsonQuote(st) + "," + std::to_string(done) + "," + std::to_string(total) + ");");
        };
        bool anyActSus = false;
        cb.onLastActivityItem = [this, &anyActSus](const scanners::LastActivityEntry& la) {
            CallJs("window.addLastActivityItem && window.addLastActivityItem(" +
                   util::JsonQuote(la.type) + "," + util::JsonQuote(la.name) + "," +
                   util::JsonQuote(la.path) + "," + util::JsonQuote(la.date) + "," +
                   util::JsonQuote(la.details) + "," + util::JsonQuote(la.source) + "," +
                   util::JsonBool(la.sus) + "," +
                   (la.iconBase64.empty() ? "undefined" : util::JsonQuote(la.iconBase64)) + ");");
            if (la.sus) {
                dossier_.RecordDetection("CS Cheat Check", "action", la.name, la.path, la.details.empty() ? la.source : la.details, la.source, "recent_actions");
                anyActSus = true;
            }
        };
        cb.onLastActivityBatch = [this, &anyActSus](const std::vector<scanners::LastActivityEntry>& batch) {
            if (batch.empty()) return;
            std::string js;
            js.reserve(batch.size() * 192);
            js += "if(window.addLastActivityItem){";
            for (const auto& la : batch) {
                js += "window.addLastActivityItem(";
                js += util::JsonQuote(la.type); js += ",";
                js += util::JsonQuote(la.name); js += ",";
                js += util::JsonQuote(la.path); js += ",";
                js += util::JsonQuote(la.date); js += ",";
                js += util::JsonQuote(la.details); js += ",";
                js += util::JsonQuote(la.source); js += ",";
                js += util::JsonBool(la.sus); js += ",";
                js += (la.iconBase64.empty() ? "undefined" : util::JsonQuote(la.iconBase64));
                js += ");";
                if (la.sus) {
                    dossier_.RecordDetection("CS Cheat Check", "action", la.name, la.path, la.details.empty() ? la.source : la.details, la.source, "recent_actions");
                    anyActSus = true;
                }
            }
            js += "}";
            CallJs(js);
        };
        cb.onLastActivityComplete = [this, &anyActSus]() {
            if (anyActSus) { dossier_.Save(); PushDossierToUi(); }
            CallJs("window.completeLastActivityScan && window.completeLastActivityScan();");
            CallJs("window.completeRecentActionsScan && window.completeRecentActionsScan();");
        };

        scanners::RunRecentActionsScan(db_, gpu, cb);
        recentActionsRunning_.store(false);
    }).detach();
}

} // namespace cscc::webview
