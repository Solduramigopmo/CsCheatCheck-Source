// src/scanners/steam_scanner.cpp
#include "scanners/steam_scanner.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <regex>
#include <thread>

#pragma comment(lib, "winhttp.lib")

namespace cscc::scanners {

namespace {

constexpr const char* kDefaultSteamAvatar =
    "https://avatars.steamstatic.com/fef49e7fa7e1997310d705b2a6158ff8dc1cdfeb_full.jpg";

std::string Trim(std::string s) {
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
    return s.substr(i);
}

bool ExtractQuotedPair(const std::string& line, std::string& k, std::string& v) {
    std::vector<std::string> tokens;
    size_t pos = 0;
    while (pos < line.size()) {
        auto q1 = line.find('"', pos);
        if (q1 == std::string::npos) break;
        size_t q2 = q1 + 1;
        std::string cur;
        while (q2 < line.size()) {
            if (line[q2] == '\\' && q2 + 1 < line.size()) {
                cur.push_back(line[q2 + 1]);
                q2 += 2;
                continue;
            }
            if (line[q2] == '"') break;
            cur.push_back(line[q2]);
            ++q2;
        }
        tokens.push_back(cur);
        pos = q2 + 1;
    }
    if (tokens.size() >= 2) {
        k = tokens[0];
        v = tokens[1];
        return true;
    }
    if (tokens.size() == 1) {
        k = tokens[0];
        v.clear();
        return true;
    }
    return false;
}

std::string LoadLocalCachedAvatarDataUrl(const std::filesystem::path& steamRoot, const std::string& steamId64) {
    namespace fs = std::filesystem;
    if (steamRoot.empty() || steamId64.empty()) return {};

    const std::wstring wSid = util::Utf8ToWide(steamId64);
    const std::pair<std::wstring, const char*> candidates[] = {
        {wSid + L".png", "image/png"},
        {wSid + L".jpg", "image/jpeg"},
        {wSid + L".jpeg", "image/jpeg"},
    };
    fs::path cacheDir = steamRoot / L"config" / L"avatarcache";
    std::error_code ec;
    for (const auto& [fname, mime] : candidates) {
        fs::path p = cacheDir / fname;
        if (!fs::is_regular_file(p, ec)) continue;
        std::ifstream f(p, std::ios::binary | std::ios::ate);
        if (!f) continue;
        auto sz = f.tellg();
        if (sz <= 0 || sz > 2 * 1024 * 1024) continue;
        std::vector<unsigned char> buf(static_cast<size_t>(sz));
        f.seekg(0, std::ios::beg);
        if (!f.read(reinterpret_cast<char*>(buf.data()), sz)) continue;
        return std::string("data:") + mime + ";base64," + util::Base64Encode(buf.data(), buf.size());
    }
    return {};
}

struct LocalConfigMeta {
    std::string personaName;
    int64_t csPlaytimeMin = 0;
    std::string csLaunchOptions;
};

LocalConfigMeta ParseUserLocalConfig(const std::filesystem::path& steamRoot, uint64_t steamId64) {
    LocalConfigMeta meta;
    if (steamId64 <= 76561197960265728ULL) return meta;
    uint64_t acc32 = steamId64 - 76561197960265728ULL;
    std::filesystem::path cfgPath = steamRoot / L"userdata" / std::to_wstring(acc32) / L"config" / L"localconfig.vdf";
    std::ifstream in(cfgPath);
    if (!in) return meta;

    std::string line;
    bool inApp730 = false;
    int app730Depth = 0;
    int braceDepth = 0;
    bool nextBraceIs730 = false;

    while (std::getline(in, line)) {
        std::string t = Trim(line);
        if (t == "{") {
            ++braceDepth;
            if (nextBraceIs730) {
                inApp730 = true;
                app730Depth = braceDepth;
                nextBraceIs730 = false;
            }
            continue;
        }
        if (t == "}") {
            if (inApp730 && braceDepth == app730Depth) {
                inApp730 = false;
            }
            --braceDepth;
            continue;
        }
        nextBraceIs730 = false;

        std::string k, v;
        if (!ExtractQuotedPair(t, k, v)) continue;
        std::string lk = util::ToLowerAscii(k);

        if (lk == "personaname" && !v.empty() && meta.personaName.empty()) {
            meta.personaName = v;
        } else if (k == "730" && v.empty()) {
            nextBraceIs730 = true;
        } else if (inApp730 && braceDepth == app730Depth) {
            if (lk == "playtime" && !v.empty()) {
                int64_t mins = std::strtoll(v.c_str(), nullptr, 10);
                if (mins > meta.csPlaytimeMin) meta.csPlaytimeMin = mins;
            } else if (lk == "launchoptions" && !v.empty()) {
                meta.csLaunchOptions = v;
            }
        }
    }
    return meta;
}

std::string HtmlUnescape(std::string s) {
    auto replaceAll = [](std::string& str, const std::string& from, const std::string& to) {
        size_t pos = 0;
        while ((pos = str.find(from, pos)) != std::string::npos) {
            str.replace(pos, from.size(), to);
            pos += to.size();
        }
    };
    replaceAll(s, "&amp;", "&");
    replaceAll(s, "&lt;", "<");
    replaceAll(s, "&gt;", ">");
    replaceAll(s, "&quot;", "\"");
    replaceAll(s, "&#39;", "'");
    replaceAll(s, "&apos;", "'");
    return s;
}

std::string FetchHttpsText(const std::wstring& host, const std::wstring& path) {
    HINTERNET hSession = WinHttpOpen(
        L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return {};
    WinHttpSetTimeouts(hSession, 10000, 10000, 12000, 15000);

    HINTERNET hConnect = WinHttpConnect(hSession, host.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return {};
    }

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return {};
    }

    const wchar_t* headers = L"Accept-Language: en-US,en;q=0.9\r\n";
    WinHttpAddRequestHeaders(hRequest, headers, static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_ADD);

    std::string body;
    if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);
        if (statusCode == 200) {
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
                if (body.size() > 512 * 1024) break; // cap at 512 KB
                std::string chunk(avail, '\0');
                DWORD got = 0;
                if (WinHttpReadData(hRequest, chunk.data(), avail, &got) && got > 0) {
                    chunk.resize(got);
                    body += chunk;
                } else {
                    break;
                }
            }
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return body;
}

std::string FetchHttpsTextWithRetry(const std::wstring& host, const std::wstring& path) {
    std::string body = FetchHttpsText(host, path);
    if (body.empty()) {
        body = FetchHttpsText(host, path);
    }
    return body;
}

void EnrichSingleAccountFromSteamHtml(SteamAccountInfo& acc) {
    if (acc.steamId.size() < 15) return;
    std::wstring path = L"/profiles/" + util::Utf8ToWide(acc.steamId);
    std::string html = FetchHttpsTextWithRetry(L"steamcommunity.com", path);
    if (html.empty()) {
        // Fallback to lightweight Steam XML profile endpoint if full HTML timed out
        std::string xml = FetchHttpsTextWithRetry(L"steamcommunity.com", path + L"/?xml=1");
        if (xml.empty()) return;
        if (util::ContainsCI(xml, "not yet set up")) {
            acc.status = "not_configured";
            acc.avatarUrl.clear();
            acc.banChecked = false;
            return;
        }
        acc.banChecked = true;
        if (util::ContainsCI(xml, "<vacBanned>1</vacBanned>")) {
            acc.vacBans = 1;
            acc.status = "vac";
        }
        return;
    }

    // Detect unconfigured Steam Community profiles ("This user has not yet set up their Steam Community profile.")
    if (util::ContainsCI(html, "not yet set up")) {
        acc.status = "not_configured";
        acc.avatarUrl.clear();
        acc.banChecked = false;
        return;
    }

    // 1. Avatar URL (prefer Steam avatars CDN; ignore generic steam_share_image fallback)
    try {
        std::smatch m;
        std::string fetchedAvatar;
        static const std::regex reImageSrc(R"re(<link\s+rel="image_src"\s+href="([^"]+)")re", std::regex::icase);
        if (std::regex_search(html, m, reImageSrc)) {
            fetchedAvatar = m[1].str();
        }
        if (fetchedAvatar.empty() || fetchedAvatar.find("steam_share_image") != std::string::npos) {
            static const std::regex reAvatarImg(R"re(playerAvatarAutoSizeInner[\s\S]{0,600}?<img[^>]+src="([^"]+)")re", std::regex::icase);
            if (std::regex_search(html, m, reAvatarImg)) {
                fetchedAvatar = m[1].str();
            }
        }
        if (!fetchedAvatar.empty() && fetchedAvatar.find("steam_share_image") == std::string::npos) {
            // If we didn't have a local cached PNG, use the live CDN avatar URL
            if (acc.avatarUrl.empty() || acc.avatarUrl == kDefaultSteamAvatar) {
                acc.avatarUrl = fetchedAvatar;
            }
        }

        // 2. Persona name (only replace placeholder SteamUser_* or empty name)
        static const std::regex rePersona(R"re(actual_persona_name">([^<]+)<)re", std::regex::icase);
        if (std::regex_search(html, m, rePersona)) {
            std::string pname = Trim(HtmlUnescape(m[1].str()));
            if (!pname.empty() && (acc.name.empty() || acc.name.rfind("SteamUser_", 0) == 0)) {
                acc.name = pname;
            }
        }

        // 3. Steam profile level
        static const std::regex reLevel(R"re(friendPlayerLevelNum">(\d+)<)re", std::regex::icase);
        if (std::regex_search(html, m, reLevel)) {
            acc.profileLevel = std::atoi(m[1].str().c_str());
        }

        // 4. Friends count
        static const std::regex reFriends(R"re(profile_friend_link[\s\S]{0,400}?profile_count_link_total">\s*([\d,]+)\s*<)re", std::regex::icase);
        if (std::regex_search(html, m, reFriends)) {
            std::string digits;
            for (char c : m[1].str()) if (std::isdigit(static_cast<unsigned char>(c))) digits.push_back(c);
            if (!digits.empty()) acc.friendsCount = std::atoi(digits.c_str());
        }

        // 5. VAC bans, Game bans, and days since last ban
        acc.banChecked = true;
        auto banPos = html.find("profile_ban_status");
        if (banPos != std::string::npos) {
            std::string banBlock = html.substr(banPos, (std::min)(static_cast<size_t>(2500), html.size() - banPos));
            static const std::regex reVac(R"re((Multiple|\d+)\s+VAC\s+ban(?:s)?\s+on\s+record)re", std::regex::icase);
            static const std::regex reGame(R"re((Multiple|\d+)\s+game\s+ban(?:s)?\s+on\s+record)re", std::regex::icase);
            static const std::regex reDays(R"re((\d+)\s+day\(s\)\s+since\s+last\s+ban)re", std::regex::icase);

            if (std::regex_search(banBlock, m, reVac)) {
                std::string tok = util::ToLowerAscii(m[1].str());
                acc.vacBans = (tok == "multiple") ? 2 : (std::max)(1, std::atoi(tok.c_str()));
            }
            if (std::regex_search(banBlock, m, reGame)) {
                std::string tok = util::ToLowerAscii(m[1].str());
                acc.gameBans = (tok == "multiple") ? 2 : (std::max)(1, std::atoi(tok.c_str()));
            }
            if (std::regex_search(banBlock, m, reDays)) {
                acc.daysSinceBan = std::atoi(m[1].str().c_str());
            }
            if (util::ContainsCI(banBlock, "community ban")) {
                acc.communityBanned = true;
            }
            if (acc.vacBans > 0) acc.status = "vac";
            else if (acc.gameBans > 0) acc.status = "ow";
            else if (acc.communityBanned) acc.status = "banned";
        }
    } catch (...) {
        // Ignore regex edge cases on unusual profile HTML
    }
}

} // namespace

std::string FindSteamInstallPath() {
    std::string p = util::GetRegString(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath");
    if (p.empty()) p = util::GetRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Valve\\Steam", L"InstallPath");
    if (p.empty()) p = util::GetRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Valve\\Steam", L"InstallPath");
    for (char& c : p) if (c == '/') c = '\\';
    return p;
}

std::vector<std::string> FindSteamLibraryPaths(const std::string& steamPath) {
    std::vector<std::string> out;
    if (steamPath.empty()) return out;
    namespace fs = std::filesystem;
    out.push_back(steamPath);

    fs::path vdf = fs::path(util::Utf8ToWide(steamPath)) / L"steamapps" / L"libraryfolders.vdf";
    std::ifstream in(vdf);
    if (in) {
        std::string line;
        while (std::getline(in, line)) {
            std::string k, v;
            if (ExtractQuotedPair(line, k, v) && util::ToLowerAscii(k) == "path" && !v.empty()) {
                std::string norm = v;
                for (char& c : norm) if (c == '/') c = '\\';
                bool dup = false;
                for (const auto& existing : out) {
                    if (util::ToLowerAscii(existing) == util::ToLowerAscii(norm)) { dup = true; break; }
                }
                if (!dup) out.push_back(norm);
            }
        }
    }
    return out;
}

std::string FindCs2GamePath(const std::string& steamPath) {
    if (steamPath.empty()) return {};
    namespace fs = std::filesystem;
    for (const auto& lib : FindSteamLibraryPaths(steamPath)) {
        fs::path cand = fs::path(util::Utf8ToWide(lib)) / L"steamapps" / L"common" / L"Counter-Strike Global Offensive";
        std::error_code ec;
        if (fs::exists(cand, ec)) return util::WideToUtf8(cand.wstring());
    }
    return {};
}

std::vector<SteamAccountInfo> ScanSteamAccounts() {
    std::vector<SteamAccountInfo> accounts;
    std::string steamPath = FindSteamInstallPath();
    if (steamPath.empty()) return accounts;

    DWORD activeUser32 = 0;
    util::GetRegDword(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", L"ActiveUser", activeUser32);
    uint64_t activeSteam64 = activeUser32 ? (76561197960265728ULL + activeUser32) : 0ULL;

    namespace fs = std::filesystem;
    fs::path steamRoot(util::Utf8ToWide(steamPath));
    fs::path loginVdf = steamRoot / L"config" / L"loginusers.vdf";
    std::ifstream in(loginVdf);
    if (in) {
        std::string line;
        int depth = 0;
        SteamAccountInfo cur;
        bool inUser = false;
        while (std::getline(in, line)) {
            std::string t = Trim(line);
            if (t == "{") {
                ++depth;
                continue;
            }
            if (t == "}") {
                if (depth == 2 && inUser) {
                    if (!cur.steamId.empty()) {
                        if (cur.name.empty()) cur.name = cur.accountName.empty() ? cur.steamId : cur.accountName;
                        if (activeSteam64 != 0 && cur.steamId == std::to_string(activeSteam64)) cur.current = true;
                        accounts.push_back(cur);
                    }
                    cur = SteamAccountInfo{};
                    inUser = false;
                }
                --depth;
                continue;
            }
            std::string k, v;
            if (!ExtractQuotedPair(t, k, v)) continue;
            if (depth == 1 && v.empty() && k.size() >= 15 && k.rfind("7656119", 0) == 0) {
                cur = SteamAccountInfo{};
                cur.steamId = k;
                cur.id = std::to_string(accounts.size() + 1);
                inUser = true;
            } else if (depth == 2 && inUser) {
                std::string lk = util::ToLowerAscii(k);
                if (lk == "personaname") cur.name = v;
                else if (lk == "accountname") cur.accountName = v;
                else if (lk == "mostrecent" && v == "1") cur.current = true;
                else if (lk == "timestamp") cur.lastLogin = util::UnixSecondsToIsoString(std::strtoll(v.c_str(), nullptr, 10));
            }
        }
    }

    // Supplement with userdata directory Steam3 IDs not in loginusers.vdf
    fs::path userData = steamRoot / L"userdata";
    std::error_code ec;
    if (fs::exists(userData, ec)) {
        for (const auto& entry : fs::directory_iterator(userData, ec)) {
            if (!entry.is_directory()) continue;
            std::string folder = util::WideToUtf8(entry.path().filename().wstring());
            uint64_t acc32 = std::strtoull(folder.c_str(), nullptr, 10);
            if (acc32 == 0) continue;
            std::string sid64 = std::to_string(76561197960265728ULL + acc32);
            bool exists = false;
            for (const auto& a : accounts) if (a.steamId == sid64) { exists = true; break; }
            if (!exists) {
                SteamAccountInfo acc;
                acc.id = std::to_string(accounts.size() + 1);
                acc.steamId = sid64;
                acc.name = "SteamUser_" + folder;
                acc.current = (activeSteam64 != 0 && sid64 == std::to_string(activeSteam64));
                // Pull folder last-write timestamp as fallback lastLogin
                WIN32_FILE_ATTRIBUTE_DATA fad{};
                if (GetFileAttributesExW(entry.path().c_str(), GetFileExInfoStandard, &fad)) {
                    acc.lastLogin = util::FileTimeToIsoString(fad.ftLastWriteTime);
                }
                accounts.push_back(acc);
            }
        }
    }

    // Populate offline local avatars (config/avatarcache/<steam64>.png) and localconfig.vdf metadata
    for (auto& acc : accounts) {
        acc.avatarUrl = LoadLocalCachedAvatarDataUrl(steamRoot, acc.steamId);
        uint64_t sid64 = std::strtoull(acc.steamId.c_str(), nullptr, 10);
        if (sid64 > 76561197960265728ULL) {
            auto meta = ParseUserLocalConfig(steamRoot, sid64);
            if (!meta.personaName.empty() && (acc.name.empty() || acc.name.rfind("SteamUser_", 0) == 0)) {
                acc.name = meta.personaName;
            }
            if (meta.csPlaytimeMin > 0) {
                acc.totalPlaytime = meta.csPlaytimeMin;
            }
            acc.csLaunchOptions = meta.csLaunchOptions;
        }
    }

    // Sort: current first, then newest login
    std::sort(accounts.begin(), accounts.end(), [](const SteamAccountInfo& a, const SteamAccountInfo& b) {
        if (a.current != b.current) return a.current > b.current;
        return a.lastLogin > b.lastLogin;
    });
    for (size_t i = 0; i < accounts.size(); ++i) accounts[i].id = std::to_string(i + 1);
    return accounts;
}

void EnrichSteamAccountsOnline(std::vector<SteamAccountInfo>& accounts) {
    if (accounts.empty()) return;
    const size_t maxFetch = (std::min)(accounts.size(), static_cast<size_t>(24));
    std::vector<std::thread> workers;
    workers.reserve(maxFetch);
    for (size_t i = 0; i < maxFetch; ++i) {
        workers.emplace_back([&acc = accounts[i]]() {
            EnrichSingleAccountFromSteamHtml(acc);
        });
    }
    for (auto& t : workers) {
        if (t.joinable()) t.join();
    }
    // Keep empty avatarUrl for unconfigured/missing avatars so 3.1.0.0 renders native initial letter monogram (e.g. "B")
    for (auto& acc : accounts) {
        if (acc.status == "not_configured" && acc.avatarUrl == kDefaultSteamAvatar) {
            acc.avatarUrl.clear();
        }
    }
}

SteamUserSummary BuildPrimaryUserInfo(const std::vector<SteamAccountInfo>& accounts) {
    SteamUserSummary u;
    std::string steamPath = FindSteamInstallPath();
    u.gamePath = FindCs2GamePath(steamPath);
    if (!accounts.empty()) {
        const auto& a = accounts.front();
        u.steamId = a.steamId;
        u.nickname = a.name;
        u.avatar = a.avatarUrl;
        u.steamLevel = a.profileLevel;
        u.lastLogin = a.lastLogin;
        u.totalPlaytime = a.totalPlaytime;
        u.status = a.status;
        u.registrationDate = a.registered;
    }
    return u;
}

std::string SteamAccountsToJson(const std::vector<SteamAccountInfo>& accounts) {
    std::string j = "[";
    for (size_t i = 0; i < accounts.size(); ++i) {
        if (i) j += ",";
        const auto& a = accounts[i];
        j += "{";
        j += "\"id\":" + util::JsonQuote(a.id) + ",";
        j += "\"name\":" + util::JsonQuote(a.name) + ",";
        j += "\"avatarUrl\":" + util::JsonQuote(a.avatarUrl) + ",";
        j += "\"avatar\":" + util::JsonQuote(a.avatarUrl) + ",";
        j += "\"steamId\":" + util::JsonQuote(a.steamId) + ",";
        j += "\"status\":" + util::JsonQuote(a.status) + ",";
        j += "\"profileLevel\":" + std::to_string(a.profileLevel) + ",";
        j += "\"lastLogin\":" + util::JsonQuote(a.lastLogin) + ",";
        j += "\"totalPlaytime\":" + std::to_string(a.totalPlaytime) + ",";
        j += "\"vacBans\":" + std::to_string(a.vacBans) + ",";
        j += "\"gameBans\":" + std::to_string(a.gameBans) + ",";
        j += "\"daysSinceBan\":" + std::to_string(a.daysSinceBan) + ",";
        j += "\"communityBanned\":" + util::JsonBool(a.communityBanned) + ",";
        j += "\"isLimited\":" + util::JsonBool(a.isLimited) + ",";
        j += "\"banChecked\":" + util::JsonBool(a.banChecked) + ",";
        j += "\"tradeBan\":" + util::JsonQuote(a.tradeBan) + ",";
        j += "\"current\":" + util::JsonBool(a.current) + ",";
        j += "\"isCurrentAccount\":" + util::JsonBool(a.current);
        j += "}";
    }
    j += "]";
    return j;
}

std::string SteamUserInfoToJson(const SteamUserSummary& u) {
    std::string j = "{";
    j += "\"id\":\"1\",";
    j += "\"steamId\":" + util::JsonQuote(u.steamId) + ",";
    j += "\"purchaseDate\":" + util::JsonQuote(u.purchaseDate) + ",";
    j += "\"registrationDate\":" + util::JsonQuote(u.registrationDate) + ",";
    j += "\"gamePath\":" + util::JsonQuote(u.gamePath) + ",";
    j += "\"steamLevel\":" + std::to_string(u.steamLevel) + ",";
    j += "\"nickname\":" + util::JsonQuote(u.nickname) + ",";
    j += "\"avatar\":" + util::JsonQuote(u.avatar) + ",";
    j += "\"profileLevel\":" + std::to_string(u.steamLevel) + ",";
    j += "\"lastLogin\":" + util::JsonQuote(u.lastLogin) + ",";
    j += "\"totalPlaytime\":" + std::to_string(u.totalPlaytime) + ",";
    j += "\"status\":" + util::JsonQuote(u.status);
    j += "}";
    return j;
}

std::string BuildOfflineBlockDbResponseJson(const std::vector<std::string>& steamIds) {
    std::string j = "{\"provider\":{\"name\":\"Offline Local Mode\",\"site\":\"\",\"configured\":false,\"reason\":\"offline_standalone\"},\"results\":{";
    for (size_t i = 0; i < steamIds.size(); ++i) {
        if (i) j += ",";
        j += util::JsonQuote(steamIds[i]) + ":{\"steamid\":" + util::JsonQuote(steamIds[i]) +
             ",\"state\":\"none\",\"records\":[],\"cached\":true,\"checked_at\":" + util::JsonQuote(util::NowIsoString()) + "}";
    }
    j += "}}";
    return j;
}

std::string BuildOfflinePlayerStatsJson(const std::string& steamId, const std::vector<SteamAccountInfo>& cached) {
    SteamAccountInfo found;
    found.steamId = steamId;
    found.name = steamId;
    for (const auto& a : cached) {
        if (a.steamId == steamId) { found = a; break; }
    }

    // Live public Leetify mini-profile enrichment (matching sub_1403142D0; graceful offline fallback)
    int premierRank = 0;
    int faceitLevel = 0;
    int faceitElo = 0;
    std::string faceitNickname;
    double leetifyAim = 0.0, leetifyUtil = 0.0, leetifyPos = 0.0, leetifyClutch = 0.0, leetifyOpening = 0.0;
    double winrate = 0.0;
    int totalMatches = 0;
    bool hasLeetify = false;

    if (!steamId.empty() && steamId.size() >= 15) {
        std::wstring path = L"/api/mini-profiles/" + util::Utf8ToWide(steamId);
        std::string body = FetchHttpsText(L"api.cs-prod.leetify.com", path);
        if (!body.empty() && body.find("\"ratings\"") != std::string::npos) {
            hasLeetify = true;
            auto extractNum = [&](const std::string& key) -> double {
                std::string pat = "\"" + key + "\"";
                size_t p = body.find(pat);
                if (p == std::string::npos) return 0.0;
                p = body.find(':', p + pat.size());
                if (p == std::string::npos) return 0.0;
                ++p;
                while (p < body.size() && (body[p] == ' ' || body[p] == '\t')) ++p;
                return std::strtod(body.c_str() + p, nullptr);
            };
            auto extractStr = [&](const std::string& key) -> std::string {
                std::string pat = "\"" + key + "\"";
                size_t p = body.find(pat);
                if (p == std::string::npos) return {};
                p = body.find(':', p + pat.size());
                if (p == std::string::npos) return {};
                size_t q1 = body.find('"', p + 1);
                if (q1 == std::string::npos) return {};
                size_t q2 = body.find('"', q1 + 1);
                if (q2 == std::string::npos) return {};
                return body.substr(q1 + 1, q2 - q1 - 1);
            };
            leetifyAim     = extractNum("aim");
            leetifyUtil    = extractNum("utility");
            leetifyPos     = extractNum("positioning");
            leetifyClutch  = extractNum("clutch");
            leetifyOpening = extractNum("opening");
            premierRank    = static_cast<int>(extractNum("premier"));
            faceitLevel    = static_cast<int>(extractNum("skillLevel"));
            faceitElo      = static_cast<int>(extractNum("faceit_elo"));
            faceitNickname = extractStr("faceitNickname");
            winrate        = extractNum("winrate");
            totalMatches   = static_cast<int>(extractNum("totalMatches"));
            if (totalMatches == 0) totalMatches = static_cast<int>(extractNum("total_matches"));
        }
    }

    auto fmt2 = [](double v) -> std::string {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%.2f", v);
        return buf;
    };

    std::string j = "{";
    j += "\"steamId\":" + util::JsonQuote(found.steamId) + ",";
    j += "\"name\":" + util::JsonQuote(found.name) + ",";
    j += "\"avatar\":" + util::JsonQuote(found.avatarUrl) + ",";
    j += "\"steamLevel\":" + std::to_string(found.profileLevel) + ",";
    j += "\"profileLevel\":" + std::to_string(found.profileLevel) + ",";
    j += "\"friendsCount\":" + std::to_string(found.friendsCount) + ",";
    j += "\"registered\":" + util::JsonQuote(found.registered) + ",";
    j += "\"lastLogin\":" + util::JsonQuote(found.lastLogin) + ",";
    j += "\"totalPlaytime\":" + std::to_string(found.totalPlaytime) + ",";
    j += "\"vacBans\":" + std::to_string(found.vacBans) + ",";
    j += "\"gameBans\":" + std::to_string(found.gameBans) + ",";
    j += "\"communityBanned\":" + util::JsonBool(found.communityBanned) + ",";
    j += "\"daysSinceBan\":" + std::to_string(found.daysSinceBan) + ",";
    j += "\"banChecked\":" + util::JsonBool(found.banChecked);
    if (hasLeetify) {
        j += ",\"premier\":" + std::to_string(premierRank);
        j += ",\"faceitLevel\":" + std::to_string(faceitLevel);
        j += ",\"faceitElo\":" + std::to_string(faceitElo);
        j += ",\"faceitNickname\":" + util::JsonQuote(faceitNickname);
        j += ",\"totalMatches\":" + std::to_string(totalMatches);
        j += ",\"winrate\":" + fmt2(winrate);
        j += ",\"leetify\":{\"aim\":" + fmt2(leetifyAim) +
             ",\"utility\":" + fmt2(leetifyUtil) +
             ",\"positioning\":" + fmt2(leetifyPos) +
             ",\"clutch\":" + fmt2(leetifyClutch) +
             ",\"opening\":" + fmt2(leetifyOpening) + "}";
    }
    j += "}";
    return j;
}

} // namespace cscc::scanners
