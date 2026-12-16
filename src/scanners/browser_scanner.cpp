// src/scanners/browser_scanner.cpp
#include "scanners/browser_scanner.h"
#include "util/json_util.h"
#include "util/win_util.h"

#include <shlobj.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_set>

namespace cscc::scanners {

namespace {

// Dynamically loaded Windows built-in winsqlite3.dll (zero external DLL dependency)
struct SqliteApi {
    HMODULE mod = nullptr;
    using fn_open_v2 = int (__stdcall*)(const char*, void**, int, const char*);
    using fn_close = int (__stdcall*)(void*);
    using fn_prepare_v2 = int (__stdcall*)(void*, const char*, int, void**, const char**);
    using fn_step = int (__stdcall*)(void*);
    using fn_finalize = int (__stdcall*)(void*);
    using fn_column_text = const unsigned char* (__stdcall*)(void*, int);
    using fn_column_int64 = int64_t (__stdcall*)(void*, int);

    fn_open_v2 open_v2 = nullptr;
    fn_close close = nullptr;
    fn_prepare_v2 prepare_v2 = nullptr;
    fn_step step = nullptr;
    fn_finalize finalize = nullptr;
    fn_column_text column_text = nullptr;
    fn_column_int64 column_int64 = nullptr;

    bool Load() {
        mod = LoadLibraryW(L"winsqlite3.dll");
        if (!mod) mod = LoadLibraryW(L"sqlite3.dll");
        if (!mod) return false;
        open_v2 = reinterpret_cast<fn_open_v2>(GetProcAddress(mod, "sqlite3_open_v2"));
        close = reinterpret_cast<fn_close>(GetProcAddress(mod, "sqlite3_close"));
        prepare_v2 = reinterpret_cast<fn_prepare_v2>(GetProcAddress(mod, "sqlite3_prepare_v2"));
        step = reinterpret_cast<fn_step>(GetProcAddress(mod, "sqlite3_step"));
        finalize = reinterpret_cast<fn_finalize>(GetProcAddress(mod, "sqlite3_finalize"));
        column_text = reinterpret_cast<fn_column_text>(GetProcAddress(mod, "sqlite3_column_text"));
        column_int64 = reinterpret_cast<fn_column_int64>(GetProcAddress(mod, "sqlite3_column_int64"));
        return open_v2 && close && prepare_v2 && step && finalize && column_text && column_int64;
    }
    ~SqliteApi() { if (mod) FreeLibrary(mod); }
};

std::string SafeColStr(SqliteApi& api, void* stmt, int col) {
    const unsigned char* p = api.column_text(stmt, col);
    return p ? reinterpret_cast<const char*>(p) : std::string();
}

std::wstring GetKnownDir(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    std::wstring res;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &p)) && p) {
        res = p;
        CoTaskMemFree(p);
    }
    return res;
}

std::wstring CopyDbToTemp(const std::filesystem::path& src, int tag) {
    wchar_t tmpDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmpDir);
    std::wstring dst = std::wstring(tmpDir) + L"cscc_hist_" + std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(tag) + L".db";
    if (CopyFileW(src.c_str(), dst.c_str(), FALSE)) return dst;
    return {};
}

void ScanChromiumDb(SqliteApi& sql, const std::filesystem::path& histDb, const std::string& browserName,
                    const core::DetectionDatabase& db, BrowserScanResult& out, int& tag, int64_t& nextHistId, int64_t& nextDlId) {
    std::error_code ec;
    if (!std::filesystem::exists(histDb, ec)) return;
    std::wstring tmp = CopyDbToTemp(histDb, ++tag);
    if (tmp.empty()) return;

    void* conn = nullptr;
    std::string tmpUtf8 = util::WideToUtf8(tmp);
    // SQLITE_OPEN_READONLY = 1
    if (sql.open_v2(tmpUtf8.c_str(), &conn, 1, nullptr) == 0 && conn) {
        // History
        void* stmt = nullptr;
        const char* qHist = "SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 1500";
        if (sql.prepare_v2(conn, qHist, -1, &stmt, nullptr) == 0 && stmt) {
            while (sql.step(stmt) == 100) { // SQLITE_ROW
                BrowserHistoryItem item;
                item.id = ++nextHistId;
                item.url = SafeColStr(sql, stmt, 0);
                item.title = SafeColStr(sql, stmt, 1);
                if (item.title.empty()) item.title = item.url;
                item.visitCount = sql.column_int64(stmt, 2);
                item.lastVisit = util::ChromeTimeToIsoString(sql.column_int64(stmt, 3));
                item.browser = browserName;
                item.suspicious = db.MatchDomainOrUrl(item.url).suspicious;
                out.history.push_back(std::move(item));
            }
            sql.finalize(stmt);
        }
        // Downloads
        stmt = nullptr;
        const char* qDl = "SELECT d.target_path, d.start_time, d.end_time, d.total_bytes, d.received_bytes, d.state, d.tab_url, "
                          "(SELECT url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1) "
                          "FROM downloads d ORDER BY d.start_time DESC LIMIT 500";
        if (sql.prepare_v2(conn, qDl, -1, &stmt, nullptr) == 0 && stmt) {
            while (sql.step(stmt) == 100) {
                BrowserDownloadItem dl;
                dl.id = ++nextDlId;
                dl.targetPath = SafeColStr(sql, stmt, 0);
                std::filesystem::path tp(util::Utf8ToWide(dl.targetPath));
                dl.filename = util::WideToUtf8(tp.filename().wstring());
                dl.startTime = util::ChromeTimeToIsoString(sql.column_int64(stmt, 1));
                dl.endTime = util::ChromeTimeToIsoString(sql.column_int64(stmt, 2));
                dl.totalBytes = sql.column_int64(stmt, 3);
                dl.receivedBytes = sql.column_int64(stmt, 4);
                dl.state = static_cast<int>(sql.column_int64(stmt, 5));
                std::string chainUrl = SafeColStr(sql, stmt, 7);
                dl.url = !chainUrl.empty() ? chainUrl : SafeColStr(sql, stmt, 6);
                dl.browser = browserName;
                dl.catalogSuspicious = db.MatchFileNameOrPath(dl.filename, dl.targetPath).suspicious ||
                                       db.MatchDomainOrUrl(dl.url).suspicious;
                out.downloads.push_back(std::move(dl));
            }
            sql.finalize(stmt);
        }
        sql.close(conn);
    }
    DeleteFileW(tmp.c_str());
}

void ScanGeckoProfile(SqliteApi& sql, const std::filesystem::path& placesDb, const std::string& browserName,
                      const core::DetectionDatabase& db, BrowserScanResult& out, int& tag, int64_t& nextHistId) {
    std::error_code ec;
    if (!std::filesystem::exists(placesDb, ec)) return;
    std::wstring tmp = CopyDbToTemp(placesDb, ++tag);
    if (tmp.empty()) return;

    void* conn = nullptr;
    std::string tmpUtf8 = util::WideToUtf8(tmp);
    if (sql.open_v2(tmpUtf8.c_str(), &conn, 1, nullptr) == 0 && conn) {
        void* stmt = nullptr;
        const char* q = "SELECT url, title, visit_count, last_visit_date FROM moz_places WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date DESC LIMIT 1500";
        if (sql.prepare_v2(conn, q, -1, &stmt, nullptr) == 0 && stmt) {
            while (sql.step(stmt) == 100) {
                BrowserHistoryItem item;
                item.id = ++nextHistId;
                item.url = SafeColStr(sql, stmt, 0);
                item.title = SafeColStr(sql, stmt, 1);
                if (item.title.empty()) item.title = item.url;
                item.visitCount = sql.column_int64(stmt, 2);
                int64_t unixMicros = sql.column_int64(stmt, 3);
                item.lastVisit = util::UnixSecondsToIsoString(unixMicros / 1000000LL);
                item.browser = browserName;
                item.suspicious = db.MatchDomainOrUrl(item.url).suspicious;
                out.history.push_back(std::move(item));
            }
            sql.finalize(stmt);
        }
        sql.close(conn);
    }
    DeleteFileW(tmp.c_str());
}

void ScanHostsFile(BrowserScanResult& out) {
    wchar_t sysDir[MAX_PATH]{};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::filesystem::path hostsPath = std::filesystem::path(sysDir) / L"drivers" / L"etc" / L"hosts";
    std::ifstream in(hostsPath);
    if (!in) return;
    std::string line;
    while (std::getline(in, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        std::istringstream iss(line);
        std::string ip, host;
        if (!(iss >> ip)) continue;
        while (iss >> host) {
            HostsEntry he;
            he.ip = ip;
            he.hostname = host;
            he.isBlock = (ip == "0.0.0.0" || ip == "::" || (ip == "127.0.0.1" && util::ToLowerAscii(host) != "localhost"));
            out.hosts.push_back(std::move(he));
        }
    }
}

struct DNS_CACHE_ENTRY_LOCAL {
    DNS_CACHE_ENTRY_LOCAL* pNext;
    PWSTR pszName;
    WORD wType;
    WORD wDataLength;
    DWORD dwFlags;
};

void ScanDnsCache(const core::DetectionDatabase& db, BrowserScanResult& out) {
    HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
    if (!hDns) return;
    using fn_get_cache = BOOL (WINAPI*)(DNS_CACHE_ENTRY_LOCAL**);
    using fn_free = void (WINAPI*)(void*, int);
    auto getCache = reinterpret_cast<fn_get_cache>(GetProcAddress(hDns, "DnsGetCacheDataTable"));
    auto dnsFree = reinterpret_cast<fn_free>(GetProcAddress(hDns, "DnsFree"));
    if (getCache) {
        DNS_CACHE_ENTRY_LOCAL* head = nullptr;
        if (getCache(&head) && head) {
            std::unordered_set<std::string> seen;
            DNS_CACHE_ENTRY_LOCAL* cur = head;
            while (cur) {
                DNS_CACHE_ENTRY_LOCAL* next = cur->pNext;
                if (cur->pszName) {
                    std::string dom = util::WideToUtf8(cur->pszName);
                    std::string key = util::ToLowerAscii(dom) + ":" + std::to_string(cur->wType);
                    if (!dom.empty() && seen.insert(key).second) {
                        DnsCacheEntry e;
                        e.domain = dom;
                        switch (cur->wType) {
                            case 1: e.recordType = "A"; break;
                            case 5: e.recordType = "CNAME"; break;
                            case 12: e.recordType = "PTR"; break;
                            case 16: e.recordType = "TXT"; break;
                            case 28: e.recordType = "AAAA"; break;
                            case 33: e.recordType = "SRV"; break;
                            case 65: e.recordType = "HTTPS"; break;
                            default: e.recordType = "TYPE" + std::to_string(cur->wType); break;
                        }
                        e.suspicious = db.MatchDomainOrUrl(dom).suspicious;
                        out.dns.push_back(std::move(e));
                    }
                    if (dnsFree) dnsFree(cur->pszName, 0);
                }
                if (dnsFree) dnsFree(cur, 0);
                cur = next;
            }
        }
    }
    FreeLibrary(hDns);
}

} // namespace

BrowserScanResult ScanBrowsersHostsAndDns(const core::DetectionDatabase& db) {
    BrowserScanResult out;
    ScanHostsFile(out);
    ScanDnsCache(db, out);

    SqliteApi sql;
    if (!sql.Load()) return out;

    namespace fs = std::filesystem;
    fs::path localApp(GetKnownDir(FOLDERID_LocalAppData));
    fs::path roamingApp(GetKnownDir(FOLDERID_RoamingAppData));

    struct ChromiumDef { const char* name; fs::path userData; };
    std::vector<ChromiumDef> chromiums = {
        {"Chrome",        localApp / L"Google\\Chrome\\User Data"},
        {"Chrome Beta",   localApp / L"Google\\Chrome Beta\\User Data"},
        {"Chrome Canary", localApp / L"Google\\Chrome SxS\\User Data"},
        {"Edge",          localApp / L"Microsoft\\Edge\\User Data"},
        {"Brave",         localApp / L"BraveSoftware\\Brave-Browser\\User Data"},
        {"Opera",         roamingApp / L"Opera Software\\Opera Stable"},
        {"Opera GX",      roamingApp / L"Opera Software\\Opera GX Stable"},
        {"Vivaldi",       localApp / L"Vivaldi\\User Data"},
        {"Yandex",        localApp / L"Yandex\\YandexBrowser\\User Data"},
        {"Chromium",      localApp / L"Chromium\\User Data"},
        {"Arc",           localApp / L"Packages\\TheBrowserCompany.Arc_ttt1ap7aakyb4\\LocalCache\\Local\\Arc\\User Data"},
        {"Thorium",       localApp / L"Thorium\\User Data"},
        {"CentBrowser",   localApp / L"CentBrowser\\User Data"},
        {"SRWare Iron",   localApp / L"Chromium\\User Data"}
    };

    int tag = 0;
    int64_t nextHistId = 0, nextDlId = 0;
    std::error_code ec;

    for (const auto& br : chromiums) {
        if (!fs::exists(br.userData, ec)) continue;
        // Direct History file (Opera / Opera GX)
        if (fs::exists(br.userData / L"History", ec)) {
            ScanChromiumDb(sql, br.userData / L"History", br.name, db, out, tag, nextHistId, nextDlId);
        }
        // Profiles (Default, Profile 1, Profile 2...)
        for (const auto& ent : fs::directory_iterator(br.userData, ec)) {
            if (!ent.is_directory()) continue;
            std::wstring fn = ent.path().filename().wstring();
            if (fn == L"Default" || fn.rfind(L"Profile ", 0) == 0) {
                ScanChromiumDb(sql, ent.path() / L"History", br.name, db, out, tag, nextHistId, nextDlId);
            }
        }
    }

    // Gecko browsers (Firefox, Waterfox, LibreWolf, Floorp, Zen)
    struct GeckoDef { const char* name; fs::path profilesDir; };
    std::vector<GeckoDef> geckos = {
        {"Firefox",   roamingApp / L"Mozilla\\Firefox\\Profiles"},
        {"Waterfox",  roamingApp / L"Waterfox\\Profiles"},
        {"LibreWolf", roamingApp / L"librewolf\\Profiles"},
        {"Floorp",    roamingApp / L"Floorp\\Profiles"},
        {"Zen",       roamingApp / L"zen\\Profiles"}
    };
    for (const auto& g : geckos) {
        if (!fs::exists(g.profilesDir, ec)) continue;
        for (const auto& ent : fs::directory_iterator(g.profilesDir, ec)) {
            if (!ent.is_directory()) continue;
            ScanGeckoProfile(sql, ent.path() / L"places.sqlite", g.name, db, out, tag, nextHistId);
        }
    }

    return out;
}

std::string HistoryBatchToJson(const std::vector<BrowserHistoryItem>& items, size_t offset, size_t count) {
    std::string j = "[";
    size_t end = (std::min)(items.size(), offset + count);
    for (size_t i = offset; i < end; ++i) {
        if (i > offset) j += ",";
        const auto& h = items[i];
        j += "{\"i\":" + std::to_string(h.id) +
             ",\"t\":" + util::JsonQuote(h.title) +
             ",\"u\":" + util::JsonQuote(h.url) +
             ",\"v\":" + util::JsonQuote(h.lastVisit) +
             ",\"c\":" + std::to_string(h.visitCount) +
             ",\"b\":" + util::JsonQuote(h.browser) + "}";
    }
    j += "]";
    return j;
}

std::string DownloadsBatchToJson(const std::vector<BrowserDownloadItem>& items, size_t offset, size_t count) {
    std::string j = "[";
    size_t end = (std::min)(items.size(), offset + count);
    for (size_t i = offset; i < end; ++i) {
        if (i > offset) j += ",";
        const auto& d = items[i];
        j += "{\"id\":" + std::to_string(d.id) +
             ",\"filename\":" + util::JsonQuote(d.filename) +
             ",\"targetPath\":" + util::JsonQuote(d.targetPath) +
             ",\"url\":" + util::JsonQuote(d.url) +
             ",\"startTime\":" + util::JsonQuote(d.startTime) +
             ",\"endTime\":" + util::JsonQuote(d.endTime) +
             ",\"totalBytes\":" + std::to_string(d.totalBytes) +
             ",\"receivedBytes\":" + std::to_string(d.receivedBytes) +
             ",\"state\":" + std::to_string(d.state) +
             ",\"browser\":" + util::JsonQuote(d.browser) +
             ",\"catalogSuspicious\":" + util::JsonBool(d.catalogSuspicious) + "}";
    }
    j += "]";
    return j;
}

std::string HostsBatchToJson(const std::vector<HostsEntry>& items) {
    std::string j = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) j += ",";
        j += "{\"i\":" + util::JsonQuote(items[i].ip) +
             ",\"h\":" + util::JsonQuote(items[i].hostname) +
             ",\"b\":" + util::JsonBool(items[i].isBlock) + "}";
    }
    j += "]";
    return j;
}

std::string DnsBatchToJson(const std::vector<DnsCacheEntry>& items) {
    std::string j = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) j += ",";
        j += "{\"d\":" + util::JsonQuote(items[i].domain) +
             ",\"t\":" + util::JsonQuote(items[i].recordType) +
             ",\"s\":" + util::JsonBool(items[i].suspicious) + "}";
    }
    j += "]";
    return j;
}

} // namespace cscc::scanners
