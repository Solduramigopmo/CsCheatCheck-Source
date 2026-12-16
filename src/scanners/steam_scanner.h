// src/scanners/steam_scanner.h
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace cscc::scanners {

struct SteamAccountInfo {
    std::string id;
    std::string name;
    std::string accountName;
    std::string avatarUrl;
    std::string steamId;
    std::string status = "active";
    int profileLevel = 0;
    std::string lastLogin;
    int64_t totalPlaytime = 0; // minutes
    bool current = false;

    int vacBans = 0;
    int gameBans = 0;
    int daysSinceBan = 0;
    bool communityBanned = false;
    bool isLimited = false;
    bool banChecked = false;
    std::string tradeBan = "None";
    int friendsCount = 0;
    std::string registered;
    std::string csLaunchOptions;
};

struct SteamUserSummary {
    std::string steamId;
    std::string purchaseDate;
    std::string registrationDate;
    std::string gamePath;
    int steamLevel = 0;
    std::string nickname;
    std::string avatar;
    std::string lastLogin;
    int64_t totalPlaytime = 0;
    std::string status = "active";
};

std::string FindSteamInstallPath();
std::string FindCs2GamePath(const std::string& steamPath);
std::vector<std::string> FindSteamLibraryPaths(const std::string& steamPath);

// Fast offline scan: loginusers.vdf + userdata localconfig.vdf + config/avatarcache PNG/JPG
std::vector<SteamAccountInfo> ScanSteamAccounts();
// Enriches accounts from public Steam Community profile pages via WinHTTP (no API key required)
void EnrichSteamAccountsOnline(std::vector<SteamAccountInfo>& accounts);

SteamUserSummary BuildPrimaryUserInfo(const std::vector<SteamAccountInfo>& accounts);

std::string SteamAccountsToJson(const std::vector<SteamAccountInfo>& accounts);
std::string SteamUserInfoToJson(const SteamUserSummary& u);
std::string BuildOfflineBlockDbResponseJson(const std::vector<std::string>& steamIds);
std::string BuildOfflinePlayerStatsJson(const std::string& steamId, const std::vector<SteamAccountInfo>& cached);

} // namespace cscc::scanners
